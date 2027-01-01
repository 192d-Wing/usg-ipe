use super::*;
use std::{hint::black_box, thread};

const STACK_RESERVE: usize = 1024 * 1024;

#[cfg(target_os = "macos")]
fn worker_stack() -> (usize, usize) {
    // SAFETY: pthread_self returns the valid handle of this live worker.
    unsafe {
        let thread = libc::pthread_self();
        let size = libc::pthread_get_stacksize_np(thread);
        let top = libc::pthread_get_stackaddr_np(thread) as usize;
        (top.checked_sub(size).unwrap(), size)
    }
}

#[cfg(target_os = "linux")]
fn worker_stack() -> (usize, usize) {
    let mut attr = std::mem::MaybeUninit::uninit();
    let mut bytes = 0;
    let mut base = std::ptr::null_mut();
    // SAFETY: the current worker stays live. Only a successful query
    // initializes attr, and the owned attributes are destroyed once.
    unsafe {
        assert_eq!(
            libc::pthread_getattr_np(libc::pthread_self(), attr.as_mut_ptr()),
            0
        );
        let mut attr = attr.assume_init();
        let status = libc::pthread_attr_getstack(&attr, &mut base, &mut bytes);
        assert_eq!(libc::pthread_attr_destroy(&mut attr), 0);
        assert_eq!(status, 0);
    }
    (base as usize, bytes)
}

#[inline(never)]
fn run_with_reserve(lifecycle: &mut Lifecycle, phase: Phase) {
    // Keep the reservation live across just the selected phase. Earlier phases
    // use the full worker stack, including key generation and provisioning.
    let mut reserve = [0_u8; STACK_RESERVE];
    black_box(&mut reserve);
    lifecycle.run(phase);
    black_box(&reserve);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Hybrid,
    ChildRekey,
    IkeRekey,
}

struct Lifecycle {
    left: FixedEndpoint,
    right: FixedEndpoint,
    outgoing: FixedFlight,
    incoming: FixedFlight,
}

impl Lifecycle {
    // Provisioning uses the full worker stack. Keep its frame separate from
    // the measured phase, even when the size of Peer changes.
    #[inline(never)]
    fn new() -> Self {
        let groups = match std::env::var("IKE_STACK_PROFILE").as_deref() {
            Ok("pure") => vec![Group::Kem1024],
            Ok("hybrid") | Err(std::env::VarError::NotPresent) => vec![Group::P384, Group::Kem1024],
            _ => panic!("unknown stack profile"),
        };
        let (mut left, mut right) = pair(groups, false);
        left.set_esp_iv_policy(EspIvPolicy::PreferImplicit).unwrap();
        right.set_esp_iv_policy(EspIvPolicy::ExplicitOnly).unwrap();
        let address = "127.0.0.1:500".parse().unwrap();
        left.endpoints(address, address);
        right.endpoints(address, address);
        Self {
            left: FixedEndpoint::new(left),
            right: FixedEndpoint::new(right),
            outgoing: FixedFlight::new(),
            incoming: FixedFlight::new(),
        }
    }

    fn exchange(&mut self, event: Event<'_>, now: u64) {
        without_allocations(|| {
            fixed_exchange(
                &mut self.left,
                &mut self.right,
                event,
                now,
                &mut self.outgoing,
                &mut self.incoming,
            );
        });
        assert!(self.left.peer.established() && self.right.peer.established());
        assert_eq!(self.left.peer.spis(), self.right.peer.spis());
    }

    fn run(&mut self, phase: Phase) {
        match phase {
            Phase::Hybrid => {
                self.exchange(Event::Control(Command::Start), 0);
                assert!(self.left.fragmented && self.right.fragmented);
                assert_eq!((self.left.installs, self.right.installs), (1, 1));
                self.esp(1);
            }
            Phase::ChildRekey => {
                let old_spi = self.esp(59);
                let mut soft = None;
                without_allocations(|| self.left.plane.poll_with(60, |expiry| soft = Some(expiry)));
                assert!(matches!(soft, Some(Expiry::Soft(_))));
                self.exchange(Event::Lifetime(soft.unwrap()), 60);
                assert_eq!((self.left.installs, self.right.installs), (2, 2));
                assert_eq!((self.left.retires, self.right.retires), (1, 1));
                assert_ne!(self.esp(61), old_spi);
            }
            Phase::IkeRekey => {
                let child_spi = self.esp(61);
                let old_ike = self.left.peer.spis();
                self.exchange(Event::Control(Command::RekeyIke), 62);
                assert_ne!(self.left.peer.spis(), old_ike);
                assert_eq!(self.esp(63), child_spi);
            }
        }
    }

    fn esp(&mut self, now: u64) -> u32 {
        without_allocations(|| fixed_esp(&mut self.left, &mut self.right, now))
    }
}

#[test]
#[ignore = "run one phase and stack size per process because overflow aborts"]
fn guarded_stack_budget() {
    let phase = match std::env::var("IKE_STACK_PHASE").unwrap().as_str() {
        "hybrid" => Phase::Hybrid,
        "child" => Phase::ChildRekey,
        "ike" => Phase::IkeRekey,
        _ => panic!("IKE_STACK_PHASE must be hybrid, child, or ike"),
    };
    let requested: usize = std::env::var("IKE_STACK_BYTES").unwrap().parse().unwrap();
    thread::Builder::new()
        .name("ike-stack-budget".into())
        .stack_size(STACK_RESERVE.checked_add(requested).unwrap())
        .spawn(move || {
            let (_, actual) = worker_stack();
            let budget = actual.checked_sub(STACK_RESERVE).unwrap();
            assert!(budget >= requested);
            eprintln!("requested={requested} actual={actual} budget={budget} provision");
            let mut lifecycle = Lifecycle::new();
            for step in [Phase::Hybrid, Phase::ChildRekey, Phase::IkeRekey] {
                if step == phase {
                    eprintln!("phase={step:?} budget={budget} begin");
                    run_with_reserve(&mut lifecycle, step);
                    eprintln!("phase={step:?} budget={budget} complete");
                    break;
                }
                lifecycle.run(step);
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

// Estimate the downward span of resident pages in this worker's own stack.
// No stack bytes are read. Residency can change and includes runtime frames.
fn resident_span() -> usize {
    let (base, len) = worker_stack();
    // SAFETY: sysconf takes a constant query and no memory arguments.
    let page = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
    assert!(page.is_power_of_two());
    let start = base.checked_next_multiple_of(page).unwrap();
    let end = base.checked_add(len).unwrap();
    let size = end.checked_sub(start).unwrap();
    let mut pages = vec![0u8; size.div_ceil(page)];
    // SAFETY: the range belongs to this live pthread and starts on a page
    // boundary. mincore writes one status byte per page, including a partial tail.
    let result =
        unsafe { libc::mincore(start as *mut libc::c_void, size, pages.as_mut_ptr().cast()) };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    let first = pages.iter().position(|status| status & 1 != 0).unwrap();
    size - first * page
}

#[test]
#[ignore = "sample one profile per process on a fresh worker"]
fn resident_stack() {
    thread::Builder::new()
        .stack_size(2 * STACK_RESERVE)
        .spawn(|| {
            let baseline = resident_span();
            let mut life = Lifecycle::new();
            let provision = resident_span();
            eprintln!("resident stack baseline={baseline} provision={provision}");
            for phase in [Phase::Hybrid, Phase::ChildRekey, Phase::IkeRekey] {
                life.run(phase);
                eprintln!("after {phase:?} cumulative={}", resident_span());
            }
        })
        .unwrap()
        .join()
        .unwrap();
}

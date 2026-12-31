use super::*;
use std::{ffi::c_void, hint::black_box, thread};

const STACK_RESERVE: usize = 1024 * 1024;

unsafe extern "C" {
    fn pthread_self() -> *mut c_void;
    fn pthread_get_stacksize_np(thread: *mut c_void) -> usize;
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
        let (mut left, mut right) = pair(vec![Group::P384, Group::Kem1024], false);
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
            // SAFETY: pthread_self returns the valid handle of this live worker.
            let actual = unsafe { pthread_get_stacksize_np(pthread_self()) };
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

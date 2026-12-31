//! Native CI reference host for the documented KEYMAT and runtime policy.
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;

mod auth_scratch;
mod esp_scratch;
mod owned_keymat;
mod peer_config;
mod ppk;
mod schedule_inputs;
mod secret_constructors;
mod wipe_check;

const ZERO: libc::c_ulong = 0;

#[inline(never)]
fn relocate_peer(source: usg_ipe::ike_fsm::Peer, destination: &mut Option<usg_ipe::ike_fsm::Peer>) {
    assert!(destination.is_none());
    *destination = Some(source);
}

fn run_peer_relocation() {
    use usg_ipe::ike_fsm::Peer;
    assert_eq!(size_of::<Peer>(), size_of::<usize>());
    tunnel::reference_live_relocation(|peer| {
        let mut destination = None;
        relocate_peer(std::hint::black_box(peer), &mut destination);
        destination.take().unwrap()
    });
    println!(
        "PASS live Peer relocation during KEX, established session, both rekeys, rollback and close with zero exchange allocations"
    );
}

// Reuse the exact callback and lifecycle fixtures checked by the Rust tests.
#[path = "../tests/tunnel.rs"]
#[allow(dead_code, reason = "the integration test module has extra scenarios")]
mod tunnel;

struct ContextPolicy {
    diagnostic: libc::sigset_t,
}

impl ContextPolicy {
    fn establish() -> io::Result<Self> {
        let mut diagnostic = MaybeUninit::uninit();
        // SAFETY: Linux initializes the signal set before sigaddset or its
        // use as an input. The pthread call changes only the current thread.
        let diagnostic = unsafe {
            if libc::prctl(libc::PR_SET_DUMPABLE, ZERO, ZERO, ZERO, ZERO) != 0
                || libc::sigemptyset(diagnostic.as_mut_ptr()) != 0
                || libc::sigaddset(diagnostic.as_mut_ptr(), libc::SIGUSR1) != 0
            {
                return Err(io::Error::last_os_error());
            }
            let diagnostic = diagnostic.assume_init();
            let error = libc::pthread_sigmask(libc::SIG_BLOCK, &diagnostic, std::ptr::null_mut());
            if error != 0 {
                return Err(io::Error::from_raw_os_error(error));
            }
            diagnostic
        };
        let policy = Self { diagnostic };
        policy.verify()?;
        Ok(policy)
    }

    fn verify(&self) -> io::Result<()> {
        let mut current = MaybeUninit::zeroed();
        // SAFETY: PR_GET_DUMPABLE takes no output pointer. pthread_sigmask
        // initializes the output set when given a null input and returns 0.
        unsafe {
            if libc::prctl(libc::PR_GET_DUMPABLE, ZERO, ZERO, ZERO, ZERO) != 0 {
                return Err(io::Error::other("reference host is dumpable"));
            }
            let error =
                libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), current.as_mut_ptr());
            if error != 0 {
                return Err(io::Error::from_raw_os_error(error));
            }
            if libc::sigismember(current.as_ptr(), libc::SIGUSR1) != 1 {
                return Err(io::Error::other("diagnostic signal is unblocked"));
            }
        }
        Ok(())
    }

    fn consume_diagnostic(&self) -> io::Result<()> {
        let timeout = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        self.verify()?;
        // SAFETY: The set and zero timeout are live. No siginfo is requested.
        // With SIGUSR1 blocked, this consumes a pending signal synchronously.
        let received =
            unsafe { libc::sigtimedwait(&self.diagnostic, std::ptr::null_mut(), &timeout) };
        if received != libc::SIGUSR1 {
            return Err(io::Error::other(
                "no pending diagnostic signal on the worker",
            ));
        }
        self.verify()
    }
}

fn run_lifecycle(policy: &ContextPolicy, mut probe_live: bool) {
    tunnel::reference_lifecycle(|| {
        policy.verify().expect("verify live worker policy");
        if probe_live {
            println!("READY live synthetic Child SA");
            io::stdout().flush().expect("flush readiness");
            let mut command = [0; 6];
            io::stdin()
                .read_exact(&mut command)
                .expect("read probe command");
            assert_eq!(&command, b"check\n");
            policy
                .consume_diagnostic()
                .expect("consume blocked diagnostic signal");
            println!("PASS host consumed pending SIGUSR1 with worker mask intact");
            probe_live = false;
        }
    });
    policy.verify().expect("verify policy after lifecycle");
    println!("PASS linked negotiation, ESP, both rekeys and delete");
}

fn crash_fixture(policy: &ContextPolicy) -> ! {
    policy.verify().expect("verify crash fixture policy");
    let mut limit = MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: getrlimit initializes the rlimit on success. This mode owns
    // only an isolated synthetic session. Abort intentionally ends it.
    unsafe {
        assert_eq!(libc::getrlimit(libc::RLIMIT_CORE, limit.as_mut_ptr()), 0);
        assert!(limit.assume_init().rlim_cur > 0);
    }
    println!("READY synthetic live SA crash with nonzero core limit");
    io::stdout().flush().expect("flush crash readiness");
    std::hint::black_box([0x57u8; 64]);
    std::process::abort()
}

fn main() {
    let policy = ContextPolicy::establish().expect("establish reference host policy before keys");
    println!("PASS pre-key policy dumpable=0 SIGUSR1=blocked");
    match std::env::args().nth(1).as_deref() {
        Some("lifecycle") => run_lifecycle(&policy, false),
        Some("live-context") => run_lifecycle(&policy, true),
        Some("rollback-and-unwind") => {
            tunnel::reference_rollback();
            tunnel::reference_auth_rejection();
            println!(
                "PASS allocation-free authenticated Child policy, install and activation rejection"
            );
            tunnel::reference_unwind();
            policy
                .verify()
                .expect("verify policy after rollback and unwind");
            println!("PASS linked rollback and callback unwind");
        }
        Some("synthetic-crash") => tunnel::reference_lifecycle(|| crash_fixture(&policy)),
        Some("ppk") => {
            ppk::run();
            policy.verify().expect("verify policy after PPK fixtures");
        }
        Some("secret-constructors") => {
            secret_constructors::run();
            ppk::signed_octets();
            ppk::live_transcript();
            policy
                .verify()
                .expect("verify policy after constructor fixtures");
        }
        Some("peer-config") => {
            peer_config::run();
            policy
                .verify()
                .expect("verify policy after peer credential fixtures");
        }
        Some("owned-keymat") => {
            owned_keymat::run();
            policy
                .verify()
                .expect("verify policy after owned KEYMAT fixture");
        }
        Some("auth-scratch") => {
            auth_scratch::run();
            policy
                .verify()
                .expect("verify policy after AUTH scratch fixture");
        }
        Some("nonce-paths") => auth_scratch::nonce_paths(),
        Some("plaintext-paths") => auth_scratch::plaintext_paths(),
        Some("esp-scratch") => esp_scratch::run(),
        Some("followup-rollback") => {
            tunnel::reference_followup_rollback(auth_scratch::assert_cleared);
            println!(
                "PASS IKE_FOLLOWUP_KE original secret wipe, nonce consumption and allocation-free retry or host abort for both rekeys"
            );
        }
        Some("create-reply-rollback") => {
            tunnel::reference_create_reply_rollback(auth_scratch::assert_cleared);
            println!(
                "PASS CREATE_CHILD_SA original secret wipe, old SA traffic and allocation-free fresh-nonce retry or host abort for both rekeys"
            );
        }
        Some("create-request-rollback") => {
            tunnel::reference_create_request_rollback(auth_scratch::assert_cleared);
            println!(
                "PASS CREATE_CHILD_SA initiator private key wipe, old SA traffic and allocation-free fresh-nonce retry or host abort for both rekeys"
            );
        }
        Some("followup-request-rollback") => {
            tunnel::reference_followup_request_rollback(auth_scratch::assert_cleared);
            println!(
                "PASS IKE_FOLLOWUP_KE initiator private and shared secret wipe, old SA traffic, no stale retransmit and allocation-free restart for both rekeys"
            );
        }
        Some("rekey-link-rejection") => {
            tunnel::reference_rekey_link_rejection(auth_scratch::assert_cleared);
            println!(
                "PASS rekey link rejection before KEX, original plaintext wipe, old SA traffic and allocation-free recovery for both rekeys"
            );
        }
        Some("inbound-kex-rollback") => {
            tunnel::reference_inbound_kex_rollback(auth_scratch::assert_cleared);
            println!(
                "PASS inbound rekey KEX rollback, original key erasure, no stale retransmit, old SA traffic and zero allocation for both rekeys"
            );
        }
        Some("final-rekey-rollback") => {
            tunnel::reference_final_rekey_rollback(auth_scratch::assert_cleared);
            println!(
                "PASS responder final rekey rollback, original shared key erasure, cache consistency and allocation-free recovery for both rekeys"
            );
        }
        Some("initiator-final-rekey-rollback") => {
            tunnel::reference_initiator_final_rekey_rollback(auth_scratch::assert_cleared);
            println!(
                "PASS initiator final rekey PRF and DELETE seal rollback, original shared key erasure, no stale retransmits, old-SA ESP and local teardown for both rekeys"
            );
        }
        Some("transitive-unwind") => {
            tunnel::reference_transitive_unwind(auth_scratch::assert_cleared);
            policy.verify().expect("verify host context policy after transitive unwind");
        }
        Some("rekey-erasure-witness") => {
            tunnel::reference_rekey_erasure_witness(auth_scratch::assert_cleared);
        }
        Some("child-delete-unwind") => {
            tunnel::reference_child_delete_unwind(auth_scratch::assert_cleared);
            println!(
                "PASS Child SA teardown before and after callback unwind, four live SAD key slots erased, retired ESP rejected"
            );
        }
        Some("skeyseed-width") => {
            tunnel::reference_skeyseed_width(auth_scratch::assert_cleared);
            println!(
                "PASS SKEYSEED widths for initial, stir, mixed PRF and both IKE rekey roles, with rollback and KEX erasure"
            );
        }
        Some("auth-identity-mac") => {
            tunnel::reference_auth_identity_mac_width();
            ppk::signed_octets();
            println!("PASS IKE_AUTH identity MAC width rejection and allocation-free valid authentication");
        }
        Some("cookie-prf-width") => {
            tunnel::reference_cookie_prf_width();
            println!("PASS responder COOKIE PRF width rejection and allocation-free retry");
        }
        Some("init-prf-rollback") => {
            tunnel::reference_init_prf_rollback(auth_scratch::assert_cleared);
            println!("PASS IKE_SA_INIT PRF rollback, private key erasure, stale action suppression and allocation-free fresh negotiation");
        }
        Some("intermediate-rollback") => {
            tunnel::reference_intermediate_rollback(auth_scratch::assert_cleared);
            println!(
                "PASS IKE_INTERMEDIATE PRF and stir rollback, transcript and private key erasure, no stale timer or cached reply"
            );
        }
        Some("schedule-inputs") => {
            schedule_inputs::run();
            policy
                .verify()
                .expect("verify policy after schedule input fixture");
        }
        Some("peer-relocation") => {
            run_peer_relocation();
            policy
                .verify()
                .expect("verify policy after live peer relocation");
        }
        _ => std::process::exit(2),
    }
}

//! Constructor fault injection belongs to the CI host, outside the provider.
use std::panic::{catch_unwind, panic_any};
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};
use usg_ipe::crypto::Secret;

const KERNEL: u8 = 0;
const SHORT_READ: u8 = 1;
const FAIL_READ: u8 = 2;
const FAILED: u8 = 3;
static ENTROPY: AtomicU8 = AtomicU8::new(KERNEL);

/// Interpose only for the synthetic fixture. All other calls reach the kernel.
#[unsafe(no_mangle)]
unsafe extern "C" fn getrandom(
    bytes: *mut libc::c_void,
    len: libc::size_t,
    flags: libc::c_uint,
) -> libc::ssize_t {
    match (ENTROPY.load(Relaxed), len) {
        (SHORT_READ, 2..) => {
            let written = len / 2;
            // SAFETY: The getrandom caller supplies a buffer of at least len bytes.
            unsafe { bytes.cast::<u8>().write_bytes(0x91, written) };
            ENTROPY.store(FAIL_READ, Relaxed);
            written as libc::ssize_t
        }
        (FAIL_READ, 1..) => {
            ENTROPY.store(FAILED, Relaxed);
            // SAFETY: errno is writable thread-local storage.
            unsafe { *libc::__errno_location() = libc::EIO };
            -1
        }
        // SAFETY: Forward the Linux getrandom arguments unchanged.
        _ => unsafe { libc::syscall(libc::SYS_getrandom, bytes, len, flags) as libc::ssize_t },
    }
}

#[derive(Debug)]
struct AfterConstruction;

#[inline(never)]
fn unwind_after_construction(source: &[u8]) -> ! {
    let imported = Secret::new(source);
    let random = Secret::random(source.len()).unwrap();
    std::hint::black_box((imported.expose(), random.expose()));
    panic_any(AfterConstruction);
}

pub(super) fn run() {
    let input = [0x63; 1024];
    for len in [0, 1, 128, 129, 1024] {
        let source = &input[..len];
        let imported = Secret::new(source);
        assert!(imported.expose() == source);
        let random = Secret::random(len).unwrap();
        assert_eq!(random.expose().len(), len);
        drop((imported, random));
    }

    for len in [128, 129, 1024] {
        ENTROPY.store(SHORT_READ, Relaxed);
        let result = Secret::random(len);
        let final_state = ENTROPY.swap(KERNEL, Relaxed);
        assert!(result.is_err());
        assert_eq!(final_state, FAILED);
    }

    let error = catch_unwind(|| unwind_after_construction(&input[..128])).unwrap_err();
    assert!(error.is::<AfterConstruction>());
    println!("PASS external Secret constructors return, partial entropy error and caller unwind");
}

//! Inspect fixture-owned bytes immediately before glibc frees the allocation.
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering::Relaxed};

const PENDING: u8 = 0;
const CLEARED: u8 = 1;
const RETAINED: u8 = 2;
static WATCHED: AtomicUsize = AtomicUsize::new(0);
static OFFSETS: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];
static LENGTHS: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];
static OUTCOME: AtomicU8 = AtomicU8::new(PENDING);

unsafe extern "C" {
    fn __libc_free(pointer: *mut libc::c_void);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn free(pointer: *mut libc::c_void) {
    if !pointer.is_null() && WATCHED.load(Relaxed) == pointer.addr() {
        WATCHED.store(0, Relaxed);
        let mut residual = 0;
        for (offset, len) in OFFSETS.iter().zip(&LENGTHS) {
            let offset = offset.load(Relaxed);
            for index in offset..offset + len.load(Relaxed) {
                // SAFETY: The fixture registers initialized, in-bounds byte
                // ranges and the allocation is live until __libc_free below.
                residual |= unsafe { pointer.cast::<u8>().add(index).read_volatile() };
            }
        }
        OUTCOME.store(if residual == 0 { CLEARED } else { RETAINED }, Relaxed);
    }
    // SAFETY: Forward the original glibc free argument unchanged.
    unsafe { __libc_free(pointer) };
}

/// The single-threaded fixture must supply the actual allocation base and
/// at most three in-bounds initialized byte ranges valid until deallocation.
pub(super) unsafe fn watch(base: usize, ranges: &[(usize, usize)]) {
    assert_ne!(base, 0);
    assert!(!ranges.is_empty() && ranges.len() <= OFFSETS.len());
    for (index, (offset, len)) in OFFSETS.iter().zip(&LENGTHS).enumerate() {
        let (start, size) = ranges.get(index).copied().unwrap_or_default();
        offset.store(start, Relaxed);
        len.store(size, Relaxed);
    }
    OUTCOME.store(PENDING, Relaxed);
    assert_eq!(WATCHED.swap(base, Relaxed), 0);
}

pub(super) fn assert_pending() {
    assert_eq!(OUTCOME.load(Relaxed), PENDING);
}

pub(super) fn assert_cleared() {
    assert_eq!(WATCHED.load(Relaxed), 0, "watched allocation must be freed");
    assert_eq!(
        OUTCOME.load(Relaxed),
        CLEARED,
        "watch bytes must be cleared before free"
    );
}

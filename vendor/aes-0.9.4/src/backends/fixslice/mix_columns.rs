use super::{State, Word, scratch::Scratch};

/// Computation of the MixColumns transformation in the fixsliced representation,
/// with different rotations used according to the round number mod 4.
///
/// Based on Käsper-Schwabe, similar to https://github.com/Ko-/aes-armcortexm.
macro_rules! define_mix_columns {
    (
        $name:ident,
        $name_inv:ident,
        $first_rotate:path,
        $second_rotate:path
    ) => {
        #[inline(never)]
        pub(super) fn $name<W: Word>(state: &mut State<W>) {
            #[cfg(feature = "zeroize")]
            let _registers = crate::ExitRegisters::new();
            let mut work = Scratch::<W, 16>::new();
            for (index, &word) in state.iter().enumerate() {
                let rotated = $first_rotate(word);
                work.put(index, rotated);
                work.put(index + 8, word ^ rotated);
            }
            let b = |index| work.get(index);
            let c = |index: usize| work.get(index + 8);
            state[0] = b(0) ^ c(7) ^ $second_rotate(c(0));
            state[1] = b(1) ^ c(0) ^ c(7) ^ $second_rotate(c(1));
            state[2] = b(2) ^ c(1) ^ $second_rotate(c(2));
            state[3] = b(3) ^ c(2) ^ c(7) ^ $second_rotate(c(3));
            state[4] = b(4) ^ c(3) ^ c(7) ^ $second_rotate(c(4));
            state[5] = b(5) ^ c(4) ^ $second_rotate(c(5));
            state[6] = b(6) ^ c(5) ^ $second_rotate(c(6));
            state[7] = b(7) ^ c(6) ^ $second_rotate(c(7));
        }

        #[inline(never)]
        pub(super) fn $name_inv<W: Word>(state: &mut State<W>) {
            #[cfg(feature = "zeroize")]
            let _registers = crate::ExitRegisters::new();
            let mut work = Scratch::<W, 16>::new();
            for (index, &word) in state.iter().enumerate() {
                work.put(index, word ^ $first_rotate(word));
            }
            let c = |work: &Scratch<W, 16>, index| work.get(index);
            work.put(8, state[0] ^ c(&work, 7));
            work.put(9, state[1] ^ c(&work, 0) ^ c(&work, 7));
            work.put(10, state[2] ^ c(&work, 1));
            work.put(11, state[3] ^ c(&work, 2) ^ c(&work, 7));
            work.put(12, state[4] ^ c(&work, 3) ^ c(&work, 7));
            work.put(13, state[5] ^ c(&work, 4));
            work.put(14, state[6] ^ c(&work, 5));
            work.put(15, state[7] ^ c(&work, 6));

            let c = |index| work.get(index);
            let d = |index: usize| work.get(index + 8);
            let write = |output: &mut W, column: W, mixed: W| {
                *output = column ^ mixed ^ $second_rotate(mixed);
            };
            write(&mut state[0], d(0), c(0) ^ d(6));
            write(&mut state[1], d(1), c(1) ^ d(6) ^ d(7));
            write(&mut state[2], d(2), c(2) ^ d(0) ^ d(7));
            write(&mut state[3], d(3), c(3) ^ d(1) ^ d(6));
            write(&mut state[4], d(4), c(4) ^ d(2) ^ d(6) ^ d(7));
            write(&mut state[5], d(5), c(5) ^ d(3) ^ d(7));
            write(&mut state[6], d(6), c(6) ^ d(4));
            write(&mut state[7], d(7), c(7) ^ d(5));
        }
    };
}

define_mix_columns!(
    mix_columns_0,
    inv_mix_columns_0,
    rotate_rows_1,
    rotate_rows_2
);

define_mix_columns!(
    mix_columns_1,
    inv_mix_columns_1,
    rotate_rows_and_columns_1_1,
    rotate_rows_and_columns_2_2
);

#[cfg(not(aes_backend_soft = "compact"))]
define_mix_columns!(
    mix_columns_2,
    inv_mix_columns_2,
    rotate_rows_and_columns_1_2,
    rotate_rows_2
);

#[cfg(not(aes_backend_soft = "compact"))]
define_mix_columns!(
    mix_columns_3,
    inv_mix_columns_3,
    rotate_rows_and_columns_1_3,
    rotate_rows_and_columns_2_2
);

#[inline(always)]
fn rotate_rows_1<W: Word>(x: W) -> W {
    x.ror(W::ror_distance(1, 0))
}

#[inline(always)]
fn rotate_rows_2<W: Word>(x: W) -> W {
    x.ror(W::ror_distance(2, 0))
}

#[inline(always)]
fn rotate_rows_and_columns_1_1<W: Word>(x: W) -> W {
    let a = x.ror(W::ror_distance(1, 1)) & W::uniform_row(0x7);
    let b = x.ror(W::ror_distance(0, 1)) & W::uniform_row(0x8);
    a | b
}

#[cfg(not(aes_backend_soft = "compact"))]
#[inline(always)]
fn rotate_rows_and_columns_1_2<W: Word>(x: W) -> W {
    let a = x.ror(W::ror_distance(1, 2)) & W::uniform_row(0x3);
    let b = x.ror(W::ror_distance(0, 2)) & W::uniform_row(0xc);
    a | b
}

#[cfg(not(aes_backend_soft = "compact"))]
#[inline(always)]
fn rotate_rows_and_columns_1_3<W: Word>(x: W) -> W {
    let a = x.ror(W::ror_distance(1, 3)) & W::uniform_row(0x1);
    let b = x.ror(W::ror_distance(0, 3)) & W::uniform_row(0xe);
    a | b
}

#[inline(always)]
fn rotate_rows_and_columns_2_2<W: Word>(x: W) -> W {
    let a = x.ror(W::ror_distance(2, 2)) & W::uniform_row(0x3);
    let b = x.ror(W::ror_distance(1, 2)) & W::uniform_row(0xc);
    a | b
}

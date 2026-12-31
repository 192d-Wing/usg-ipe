use super::scratch::Scratch;
use super::{
    BatchBlocks, MinWord, State, Word,
    mix_columns::*,
    sbox::*,
    utils::*,
    word::{bitslice_one, inv_bitslice_one},
};
use crate::Block;

/// AES-256 round keys
pub(crate) type RoundKeys<W> = [W; 120];

/// Fully bitsliced AES-256 key schedule to match the fully-fixsliced representation.
pub(crate) fn key_schedule(key: &[u8; 32]) -> RoundKeys<MinWord> {
    let mut rkeys = [MinWord::default(); 120];

    key_schedule_into(key, &mut rkeys);
    rkeys
}

pub(crate) fn key_schedule_into(key: &[u8; 32], rkeys: &mut RoundKeys<MinWord>) {
    #[cfg(feature = "zeroize")]
    let _registers = crate::ExitRegisters::new();
    rkeys.fill(MinWord::default());
    bitslice_one(&mut rkeys[..8], &key[..16]);
    bitslice_one(&mut rkeys[8..16], &key[16..]);

    let mut rk_off = 8;

    let mut rcon = 0;
    loop {
        memshift32(rkeys, rk_off);
        rk_off += 8;

        sub_bytes(&mut rkeys[rk_off..(rk_off + 8)]);
        sub_bytes_nots(&mut rkeys[rk_off..(rk_off + 8)]);

        add_round_constant_bit(&mut rkeys[rk_off..(rk_off + 8)], rcon);
        xor_columns(rkeys, rk_off, 16, MinWord::ror_distance(1, 3));
        rcon += 1;

        if rcon == 7 {
            break;
        }

        memshift32(rkeys, rk_off);
        rk_off += 8;

        sub_bytes(&mut rkeys[rk_off..(rk_off + 8)]);
        sub_bytes_nots(&mut rkeys[rk_off..(rk_off + 8)]);

        xor_columns(rkeys, rk_off, 16, MinWord::ror_distance(0, 3));
    }

    // Adjust to match fixslicing format
    #[cfg(aes_backend_soft = "compact")]
    {
        for i in (8..120).step_by(16) {
            inv_shift_rows_1(&mut rkeys[i..(i + 8)]);
        }
    }
    #[cfg(not(aes_backend_soft = "compact"))]
    {
        for i in (8..104).step_by(32) {
            inv_shift_rows_1(&mut rkeys[i..(i + 8)]);
            inv_shift_rows_2(&mut rkeys[(i + 8)..(i + 16)]);
            inv_shift_rows_3(&mut rkeys[(i + 16)..(i + 24)]);
        }
        inv_shift_rows_1(&mut rkeys[104..112]);
    }

    // Account for NOTs removed from sub_bytes
    for i in 1..15 {
        sub_bytes_nots(&mut rkeys[(i * 8)..(i * 8 + 8)]);
    }
}

/// Encrypt a full batch, writing the inverse bitslice directly to the output.
pub(crate) fn encrypt_parallel<W: Word>(
    rkeys: &RoundKeys<W>,
    mut blocks: cipher::inout::InOut<'_, '_, BatchBlocks<W>>,
) {
    #[cfg(feature = "zeroize")]
    let _registers = crate::ExitRegisters::new();
    let mut scratch = Scratch::<W, 8>::new();
    let state = scratch.words_mut();
    encrypt_state(rkeys, blocks.get_in(), state);
    W::inv_bitslice_into(state, blocks.get_out());
}

/// Encrypt the public zero block into the consumer's guarded output.
pub(crate) fn encrypt_zero_block(rkeys: &RoundKeys<MinWord>, output: &mut Block) {
    output.fill(0);
    encrypt_block(rkeys, output.into());
}

/// Encrypt one block, borrowing the input before writing to the possibly aliased output.
pub(crate) fn encrypt_block(
    rkeys: &RoundKeys<MinWord>,
    mut block: cipher::inout::InOut<'_, '_, Block>,
) {
    #[cfg(feature = "zeroize")]
    let _registers = crate::ExitRegisters::new();
    #[cfg(feature = "zeroize")]
    let mut state = zeroize::Zeroizing::new(State::<MinWord>::default());
    #[cfg(not(feature = "zeroize"))]
    let mut state = State::<MinWord>::default();
    bitslice_one(&mut state[..], block.get_in().as_slice());
    encrypt_bitsliced(rkeys, &mut state);
    inv_bitslice_one(&state[..], block.get_out());
}

fn encrypt_state<W: Word>(rkeys: &RoundKeys<W>, blocks: &BatchBlocks<W>, state: &mut State<W>) {
    W::bitslice(state, blocks);
    encrypt_bitsliced(rkeys, state);
}

fn encrypt_bitsliced<W: Word>(rkeys: &RoundKeys<W>, state: &mut State<W>) {
    add_round_key(state, &rkeys[..8]);

    let mut rk_off = 8;
    loop {
        sub_bytes(state);
        mix_columns_1(state);
        add_round_key(state, &rkeys[rk_off..(rk_off + 8)]);
        rk_off += 8;

        #[cfg(aes_backend_soft = "compact")]
        {
            shift_rows_2(state);
        }

        if rk_off == 112 {
            break;
        }

        #[cfg(not(aes_backend_soft = "compact"))]
        {
            sub_bytes(state);
            mix_columns_2(state);
            add_round_key(state, &rkeys[rk_off..(rk_off + 8)]);
            rk_off += 8;

            sub_bytes(state);
            mix_columns_3(state);
            add_round_key(state, &rkeys[rk_off..(rk_off + 8)]);
            rk_off += 8;
        }

        sub_bytes(state);
        mix_columns_0(state);
        add_round_key(state, &rkeys[rk_off..(rk_off + 8)]);
        rk_off += 8;
    }

    #[cfg(not(aes_backend_soft = "compact"))]
    {
        shift_rows_2(state);
    }

    sub_bytes(state);
    add_round_key(state, &rkeys[112..]);
}

/// Fully-fixsliced AES-256 decryption (the InvShiftRows is completely omitted).
///
/// Decrypts four blocks in-place and in parallel.
pub(crate) fn decrypt<W: Word>(rkeys: &RoundKeys<W>, blocks: &BatchBlocks<W>) -> BatchBlocks<W> {
    let mut state = State::<W>::default();

    W::bitslice(&mut state, blocks);

    add_round_key(&mut state, &rkeys[112..]);
    inv_sub_bytes(&mut state);

    #[cfg(not(aes_backend_soft = "compact"))]
    {
        inv_shift_rows_2(&mut state);
    }

    let mut rk_off = 104;
    loop {
        #[cfg(aes_backend_soft = "compact")]
        {
            inv_shift_rows_2(&mut state);
        }

        add_round_key(&mut state, &rkeys[rk_off..(rk_off + 8)]);
        inv_mix_columns_1(&mut state);
        inv_sub_bytes(&mut state);
        rk_off -= 8;

        if rk_off == 0 {
            break;
        }

        add_round_key(&mut state, &rkeys[rk_off..(rk_off + 8)]);
        inv_mix_columns_0(&mut state);
        inv_sub_bytes(&mut state);
        rk_off -= 8;

        #[cfg(not(aes_backend_soft = "compact"))]
        {
            add_round_key(&mut state, &rkeys[rk_off..(rk_off + 8)]);
            inv_mix_columns_3(&mut state);
            inv_sub_bytes(&mut state);
            rk_off -= 8;

            add_round_key(&mut state, &rkeys[rk_off..(rk_off + 8)]);
            inv_mix_columns_2(&mut state);
            inv_sub_bytes(&mut state);
            rk_off -= 8;
        }
    }

    add_round_key(&mut state, &rkeys[..8]);

    W::inv_bitslice(&state)
}

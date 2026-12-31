//! Check external KEX input ownership against the shipped Rust provider.
use super::{
    ppk::{Fault, FaultingPrf, is_injected},
    wipe_check,
};
use std::panic::{AssertUnwindSafe, catch_unwind};
use usg_ipe::crypto::{Group, Prf, Provider, Result, RustCrypto, Secret, matches_tag};
use usg_ipe::schedule::{KexInputs, Schedule};

#[derive(Clone, Copy)]
enum Operation {
    Child,
    Rekey,
}

#[derive(Clone, Copy)]
enum Outcome {
    Success,
    Reject,
    ShortPrf,
    Unwind,
}

fn fill_p384(slot: &mut Secret) {
    let mut private = Secret::empty();
    let mut offer = [0; 96];
    let len = RustCrypto
        .initiate_into(Group::P384, &mut offer, &mut private)
        .unwrap();
    let mut reply = [0; 96];
    let mut responder = Secret::empty();
    let len = RustCrypto
        .respond_into(Group::P384, &offer[..len], &mut reply, &mut responder)
        .unwrap();
    RustCrypto
        .finish_into(Group::P384, &private, &reply[..len], slot)
        .unwrap();
    assert!(matches_tag(responder.expose(), slot.expose()));
}

fn watch_heap(secret: &Secret) {
    let bytes = secret.expose();
    assert!(bytes.iter().any(|&byte| byte != 0));
    // SAFETY: Each heap owner used here exposes its initialized allocation from
    // offset zero. The fixture only passes the owner to the consumer or drops it.
    unsafe { wipe_check::watch(bytes.as_ptr().addr(), &[(0, bytes.len())]) };
}

#[inline(never)]
fn prepare_inputs(inline: bool, reject: bool) -> KexInputs {
    let count = if inline || reject { 2 } else { 1 };
    let mut inputs = KexInputs::new(count).unwrap();
    if inline {
        fill_p384(inputs.slot(0).unwrap());
        if !reject {
            inputs
                .slot(1)
                .unwrap()
                .inline_output(32)
                .unwrap()
                .fill(0x95);
        }
        let base = std::ptr::from_ref(inputs.slot(0).unwrap()).addr();
        let mut ranges = [(0, 0); 2];
        for (index, range) in ranges
            .iter_mut()
            .enumerate()
            .take(if reject { 1 } else { 2 })
        {
            let bytes = inputs.slot(index).unwrap().expose();
            assert!(bytes.iter().any(|&byte| byte != 0));
            let offset = bytes.as_ptr().addr().checked_sub(base).unwrap();
            assert!(offset + bytes.len() <= count * size_of::<Secret>());
            *range = (offset, bytes.len());
        }
        // SAFETY: The fixture initialized these payload ranges inside the
        // fixed slot allocation. Moving KexInputs keeps their addresses stable.
        unsafe { wipe_check::watch(base, &ranges) };
    } else {
        let slot = inputs.slot(0).unwrap();
        *slot = Secret::new(&[0x76; 48]);
        watch_heap(slot);
    }
    inputs
}

#[inline(never)]
fn derive(
    schedule: &Schedule<'_>,
    operation: Operation,
    old_prf: Prf,
    old_d: &Secret,
    inputs: KexInputs,
) -> Result<()> {
    match operation {
        Operation::Child => {
            let keys = schedule.child(old_d, inputs)?;
            wipe_check::assert_cleared();
            assert_eq!(keys.expose().len(), 72);
            watch_heap(&keys);
            drop(keys);
        }
        Operation::Rekey => {
            let keys = schedule.rekey(old_prf, old_d, inputs)?;
            wipe_check::assert_cleared();
            let width = match schedule.prf {
                Prf::Sha384 => 48,
                Prf::Sha512 => 64,
            };
            assert_eq!(keys.d.expose().len(), width);
            watch_heap(&keys.d);
            drop(keys);
        }
    }
    wipe_check::assert_cleared();
    Ok(())
}

fn exercise(prf: Prf, old_prf: Prf, operation: Operation, outcome: Outcome, inline: bool) {
    // Inject after one PRF+ block. Rekey has a preceding SKEYSEED PRF call.
    let fault_call = match operation {
        Operation::Child => 2,
        Operation::Rekey => 3,
    };
    let fault = match outcome {
        Outcome::ShortPrf => Some(FaultingPrf::new(fault_call, Fault::ShortOutput)),
        Outcome::Unwind => Some(FaultingPrf::new(fault_call, Fault::Unwind)),
        _ => None,
    };
    let provider: &dyn Provider = match &fault {
        Some(provider) => provider,
        None => &RustCrypto,
    };
    let schedule = Schedule {
        provider,
        prf,
        ni: &[1; 32],
        nr: &[2; 32],
        spi_i: 3,
        spi_r: 4,
    };
    let old_d = Secret::new(&[0x62; 64]);
    let inputs = prepare_inputs(inline, matches!(outcome, Outcome::Reject));
    let result = catch_unwind(AssertUnwindSafe(|| {
        derive(&schedule, operation, old_prf, &old_d, inputs)
    }));
    match outcome {
        Outcome::Success => assert!(result.unwrap().is_ok()),
        Outcome::Reject | Outcome::ShortPrf => assert!(result.unwrap().is_err()),
        Outcome::Unwind => assert!(matches!(result, Err(error) if is_injected(error.as_ref()))),
    }
    if let Some(provider) = &fault {
        assert_eq!(provider.calls(), fault_call);
    }
    wipe_check::assert_cleared();
}

pub(super) fn run() {
    assert!(KexInputs::new(9).is_err());
    assert!(KexInputs::new(8).unwrap().slot(8).is_none());
    for (prf, old_prf) in [(Prf::Sha384, Prf::Sha512), (Prf::Sha512, Prf::Sha384)] {
        for operation in [Operation::Child, Operation::Rekey] {
            for inline in [false, true] {
                for outcome in [
                    Outcome::Success,
                    Outcome::Reject,
                    Outcome::ShortPrf,
                    Outcome::Unwind,
                ] {
                    exercise(prf, old_prf, operation, outcome, inline);
                }
            }
        }
    }
    println!(
        "PASS owned KEX inputs cleared before free for child and rekey, both PRFs and storage kinds, on success, rejection, PRF error and caught unwind"
    );
}

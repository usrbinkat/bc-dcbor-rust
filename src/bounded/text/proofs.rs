//! Strict text validation through the shared parser, over every UTF-8 payload
//! of at most six bytes and one refusal at any admission or allocation.
//! Physical allocator failure is outside Kani's allocation model.
//!
//! The verification unwind limit is independent of the production bound.
//! Enabled unwinding assertions must establish that parsing and cleanup fit
//! it; a driver exhausting the production bound is rejected as PlanMismatch.

use super::super::proof_budget::Counting;
use crate::bounded::BoundedError;
use crate::bounded::decode::{DecodeError, decode, decode_bound};

const TEXT: usize = 6;

fn any_index() -> Option<u64> {
    if kani::any() { Some(kani::any()) } else { None }
}

#[kani::proof]
#[kani::unwind(1024)]
fn the_validation_bound_covers_every_text() {
    let bytes: [u8; TEXT] = kani::any();
    let length: usize = kani::any();
    kani::assume(length <= TEXT);
    kani::assume(core::str::from_utf8(&bytes[..length]).is_ok());
    let mut input = [0u8; TEXT + 1];
    input[0] = 0x60 | length as u8;
    input[1..=length].copy_from_slice(&bytes[..length]);
    let bound =
        decode_bound::<Counting, ()>(length as u64 + 1, 0).expect("the domain's bound fits");
    let mut policy = Counting::scheduled(any_index(), any_index());
    let validated = decode(&input[..=length], 0, &mut policy);
    let returned_refusal = matches!(
        validated,
        Err(DecodeError::Resource(BoundedError::Refused(())))
    );
    let valid_outcome = matches!(
        validated,
        Ok(_) | Err(DecodeError::Invalid(crate::Error::NonCanonicalString))
    );
    drop(validated);
    assert!(
        policy.live() == 0,
        "the validation releases everything it allocated"
    );
    if policy.foreground_refused {
        assert!(returned_refusal, "a refused validation returns its refusal");
    } else {
        assert!(valid_outcome, "an unrefusing validation completes");
    }
    assert!(
        bound.work().covers(&policy.admitted),
        "the validation admits no more work than its bound"
    );
    assert!(
        policy.granted <= bound.allocated,
        "the validation requests no more than its bound"
    );
    assert!(
        u128::from(policy.requested) <= u128::from(bound.allocated) + u128::from(bound.peak),
        "the validation's attempted requests, a refused one included, are within its bound and one request more"
    );
    assert!(
        policy.peak <= bound.peak,
        "the validation holds no more at once than its bound"
    );
}

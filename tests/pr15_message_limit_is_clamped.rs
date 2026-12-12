//! S4 / T6 — the message ceiling is a maximum, not a suggestion.
//!
//! `new_with_message_limit` exists so a test can reach the cut-off without a 2^30 loop. The first
//! version validated only `max_messages == 0`, which let any downstream caller pass `u64::MAX` and
//! silently switch off the very control the seam was added to test — the commit message claimed the
//! seam could only shorten a channel while the code said otherwise. The verifier found it; these
//! tests keep it found.
//!
//! These are genuine RED against that version, but the RED is a **compile failure**, not a runtime
//! assertion: `MAX_MESSAGES_PER_KEY` was not exported from the crate root at that commit, so this
//! file failed with `E0432: unresolved import` before it could run a single test. Stated precisely
//! because "RED" is easy to claim, and this is exactly what was observed.

use cripto_endevs_comunity::{Error, MAX_MESSAGES_PER_KEY, MasterSeed, ReplayWindowChannel, Role};

#[test]
fn the_test_seam_cannot_raise_the_ceiling_above_the_documented_bound() {
    let seed = MasterSeed::generate();

    let outcome = ReplayWindowChannel::new_with_message_limit(&seed, Role::Initiator, 64, u64::MAX);

    assert!(
        matches!(outcome, Err(Error::ModoInvalido)),
        "a ceiling above {MAX_MESSAGES_PER_KEY} must be refused, got {outcome:?}"
    );
}

#[test]
fn the_documented_bound_itself_is_accepted() {
    let seed = MasterSeed::generate();

    let channel = ReplayWindowChannel::new_with_message_limit(
        &seed,
        Role::Initiator,
        64,
        MAX_MESSAGES_PER_KEY,
    );

    assert!(channel.is_ok(), "the documented bound must be usable");
}

#[test]
fn a_zero_ceiling_is_still_refused() {
    let seed = MasterSeed::generate();

    let outcome = ReplayWindowChannel::new_with_message_limit(&seed, Role::Initiator, 64, 0);

    assert!(matches!(outcome, Err(Error::ModoInvalido)));
}

#[test]
fn the_public_constant_is_the_documented_value() {
    // `docs/USAGE.md` and the CHANGELOG name this constant through the public path, so it has to be
    // reachable from outside the crate and it has to mean what they say: 2^30, four times below the
    // ~2^32 birthday bound for a random 96-bit nonce.
    assert_eq!(MAX_MESSAGES_PER_KEY, 1 << 30);
}

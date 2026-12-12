//! S6 — a breaking code change must be recorded in both documents, not only in a commit body.
//!
//! The verifier found both gaps this file closes: `CN_ERR_IO` appeared in neither `CHANGELOG.md`
//! nor `MIGRATION-0.3.md`, and `-32` appeared in neither, so two breaking C-ABI changes were
//! discoverable only by reading `git log`. These assertions are genuine RED against that commit.
//!
//! Textual on purpose: the artefact under test *is* the text, and `include_str!` reads the real file
//! rather than a copy.

const CHANGELOG: &str = include_str!("../CHANGELOG.md");
const MIGRATION: &str = include_str!("../MIGRATION-0.3.md");

#[test]
fn changelog_records_the_new_c_abi_code() {
    assert!(
        CHANGELOG.contains("-32"),
        "CHANGELOG must record the new -32 / LimiteMensajesPorClave code"
    );
    assert!(
        CHANGELOG.contains("LimiteMensajesPorClave"),
        "CHANGELOG must name the variant, not only its number"
    );
}

#[test]
fn both_documents_record_the_io_code_move() {
    for (name, document) in [("CHANGELOG.md", CHANGELOG), ("MIGRATION-0.3.md", MIGRATION)] {
        assert!(
            document.contains("CN_ERR_IO"),
            "{name} must record the CN_ERR_IO -17 -> -31 change"
        );
    }
}

#[test]
fn migration_records_the_message_ceiling() {
    assert!(
        MIGRATION.contains("MAX_MESSAGES_PER_KEY"),
        "MIGRATION must document the replay message ceiling"
    );
    assert!(
        MIGRATION.contains("-32"),
        "MIGRATION must carry the -32 code alongside the ceiling it belongs to"
    );
}

#[test]
fn changelog_records_the_gated_string_export() {
    // The `String` export moving behind `insecure-string-export` is the one change that can break a
    // build, so it cannot be described as merely deprecated.
    assert!(
        CHANGELOG.contains("insecure-string-export"),
        "CHANGELOG must name the feature that gates the non-zeroizable export"
    );
}

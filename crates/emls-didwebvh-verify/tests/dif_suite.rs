//! Logs from the DIF did:webvh test suite (`tests/fixtures/dif`, see its
//! PROVENANCE), written by six other did:webvh implementations, through
//! [`verify`].
//!
//! Oracle: the suite's outcomes, valid for the positive scenarios and
//! invalid for the `negative-*` ones, adjusted where the draft changes
//! them: a log without a final LF fails the profile's Encoding item, a
//! deactivated log fails §Log Verification change 5, and a `versionTime`
//! far in the future is not compared with a clock (change 3), so
//! `negative-versiontime-future` fails only where its time goes
//! backwards. The expected authorized keys follow the draft's definition:
//! the python implementation writes methods without `controller`, and
//! java-eecc keeps the old DID as `controller` after a move, so neither
//! authorizes a key.

use std::path::Path;

use emls_didwebvh::DidWebvhCredential;
use emls_didwebvh_verify::{ErrorKind, verify};
use serde_json::Value;

/// Reads a scenario's credential.
fn credential(scenario: &str) -> DidWebvhCredential {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/dif")
        .join(scenario);
    DidWebvhCredential {
        did_log: std::fs::read(dir.join("did.jsonl")).expect("did.jsonl"),
        witness_file: std::fs::read(dir.join("did-witness.json")).unwrap_or_default(),
    }
}

/// Valid scenarios verify, with the versionIds, SCID and head DID their
/// lines hold, and as many authorized keys as the draft's definition
/// finds in the head document.
#[test]
fn positive_scenarios() {
    for (scenario, authorized) in [
        ("basic-update/ts", 1),
        ("key-rotation/python", 0),
        ("multi-update/rust", 1),
        ("multiple-update-keys/java-eecc", 2),
        ("pre-rotation-consume/ts", 1),
        ("portable-move/rust", 1),
        ("portable-move/java-eecc", 0),
        ("services/java-eecc", 1),
        ("witness-threshold/python", 0),
        ("witness-update/ts", 1),
    ] {
        let credential = credential(scenario);
        let log = verify(&credential).unwrap_or_else(|e| panic!("{scenario}: {e}"));
        let entries: Vec<Value> = credential
            .did_log
            .split(|&b| b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).expect("a JSON line"))
            .collect();
        let version_ids: Vec<&str> = entries
            .iter()
            .map(|e| e["versionId"].as_str().expect("a versionId"))
            .collect();
        assert_eq!(log.version_ids, version_ids, "{scenario}");
        assert_eq!(
            Some(log.scid.as_str()),
            entries[0]["parameters"]["scid"].as_str(),
            "{scenario}"
        );
        let head = entries.last().expect("an entry");
        assert_eq!(
            Some(log.did.as_str()),
            head["state"]["id"].as_str(),
            "{scenario}"
        );
        assert_eq!(log.authorized_keys.len(), authorized, "{scenario}");
    }
}

/// Scenarios the suite or the draft makes invalid are refused, each for
/// the rule it breaks, at the entry that breaks it.
#[test]
fn refused_scenarios() {
    for (scenario, kind, line) in [
        ("basic-create/dart", ErrorKind::LineFormat, Some(1)),
        ("deactivate/rust", ErrorKind::Deactivated, Some(2)),
        (
            "negative-cross-did-witness-replay/ts",
            ErrorKind::Witnesses,
            Some(2),
        ),
        (
            "negative-did-key-body-fragment-mismatch/ts",
            ErrorKind::Proof,
            Some(1),
        ),
        (
            "negative-duplicate-witness-ids/ts",
            ErrorKind::Parameter,
            Some(1),
        ),
        (
            "negative-portable-scid-swap/ts",
            ErrorKind::DocumentId,
            Some(2),
        ),
        (
            "negative-pre-rotation-omit-updatekeys/ts",
            ErrorKind::PreRotation,
            Some(2),
        ),
        (
            "negative-scid-mismatch-genesis/ts",
            ErrorKind::DocumentId,
            Some(1),
        ),
        (
            "negative-unknown-method-version/ts",
            ErrorKind::Parameter,
            Some(1),
        ),
        (
            "negative-versiontime-future/ts",
            ErrorKind::VersionTime,
            Some(3),
        ),
        (
            "negative-versiontime-non-monotonic/ts",
            ErrorKind::VersionTime,
            Some(2),
        ),
        (
            "negative-witness-update-threshold-not-met/ts",
            ErrorKind::Witnesses,
            Some(2),
        ),
        ("negative-wrong-cryptosuite/ts", ErrorKind::Proof, Some(1)),
        (
            "negative-zero-witness-threshold/ts",
            ErrorKind::Parameter,
            Some(1),
        ),
    ] {
        let error = verify(&credential(scenario)).expect_err(scenario);
        assert_eq!(
            (error.kind(), error.line()),
            (kind, line),
            "{scenario}: {error}"
        );
    }
}

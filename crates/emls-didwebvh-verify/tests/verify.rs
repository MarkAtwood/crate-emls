//! did:webvh v1.0 logs built in the test (see `support`), each valid or
//! breaking one rule, through [`verify`]. Section names are did:webvh
//! v1.0's unless marked "draft".

mod support;

extern crate alloc;

use alloc::collections::BTreeSet;

use emls_didwebvh::{DidWebvhCredential, LogVerifier, MAX_LOG_LENGTH};
use emls_didwebvh_verify::{ErrorKind, LogError, Verifier, verify};
use emls_test_vectors::TestRng;
use serde_json::{Value, json};
use support::{Key, Log, PLACEHOLDER_DID, document, keys, multihash, time};

/// Returns the rule `credential` breaks and the line where.
#[track_caller]
fn refusal_of(credential: &DidWebvhCredential) -> (ErrorKind, Option<usize>) {
    let error = verify(credential).expect_err("the log should be refused");
    (error.kind(), error.line())
}

/// Returns the rule `log` breaks and the line where.
#[track_caller]
fn refusal(log: &Log) -> (ErrorKind, Option<usize>) {
    refusal_of(&log.credential())
}

/// Asserts that `log` verifies, returning its version count.
#[track_caller]
fn accepted(log: &Log) -> usize {
    let verified = verify(&log.credential()).unwrap_or_else(|e| panic!("refused: {e}"));
    assert_eq!(verified.version_ids, log.version_ids());
    assert_eq!(verified.scid, log.scid());
    assert_eq!(verified.did, log.did());
    verified.version_ids.len()
}

/// Returns the entry at `index` as a mutable object.
fn object(log: &mut Log, index: usize) -> &mut serde_json::Map<String, Value> {
    log.entries[index]
        .as_object_mut()
        .expect("an entry is an object")
}

/// A one-entry log verifies, and reports its SCID, versionId, DID and the
/// keys of its document's authentication methods; [`Verifier`] agrees.
#[test]
fn one_entry_log() {
    let mut rng = TestRng::new(1);
    let [update, d1, d2] = <[Key; 3]>::try_from(keys(&mut rng, 3)).expect("three keys");
    let log = Log::simple(json!({}), &[d1.public(), d2.public()], &update);
    let verified = verify(&log.credential()).expect("a valid log");
    assert_eq!(verified.scid, log.scid());
    assert_eq!(verified.version_ids, log.version_ids());
    assert_eq!(
        verified.did,
        format!("did:webvh:{}:example.com", log.scid())
    );
    assert_eq!(
        verified.authorized_keys,
        BTreeSet::from([d1.public(), d2.public()])
    );
    assert_eq!(Verifier.verify(&log.credential()), Ok(verified));
}

/// Without pre-rotation, an entry is signed by the update keys active
/// before it (§Authorized Keys, No Key Prerotation): a rotation's new
/// keys sign only from the next entry, and the old keys stop there.
#[test]
fn rotation_without_pre_rotation() {
    let mut rng = TestRng::new(2);
    let [u1, u2, device] = <[Key; 3]>::try_from(keys(&mut rng, 3)).expect("three keys");
    let devices = [device.public()];
    let mut log = Log::simple(json!({}), &devices, &u1);
    log.update(json!({"updateKeys": [u2.multikey()]}), &devices, &u1);
    log.update(json!({}), &devices, &u2);
    assert_eq!(accepted(&log), 3);

    let mut own_keys = Log::simple(json!({}), &devices, &u1);
    own_keys.update(json!({"updateKeys": [u2.multikey()]}), &devices, &u2);
    assert_eq!(refusal(&own_keys), (ErrorKind::Unauthorized, Some(2)));

    let mut old_keys = Log::simple(json!({}), &devices, &u1);
    old_keys.update(json!({"updateKeys": [u2.multikey()]}), &devices, &u1);
    old_keys.update(json!({}), &devices, &u1);
    assert_eq!(refusal(&old_keys), (ErrorKind::Unauthorized, Some(3)));
}

/// A key outside the active update keys cannot sign an entry, first or
/// later; [`Verifier`]'s refusal carries the same [`LogError`].
#[test]
fn unauthorized_signer() {
    let mut rng = TestRng::new(3);
    let [update, stranger, device] = <[Key; 3]>::try_from(keys(&mut rng, 3)).expect("three keys");
    let devices = [device.public()];
    let mut later = Log::simple(json!({}), &devices, &update);
    later.update(json!({}), &devices, &stranger);
    assert_eq!(refusal(&later), (ErrorKind::Unauthorized, Some(2)));
    let refused = Verifier
        .verify(&later.credential())
        .expect_err("the log should be refused");
    let error = refused
        .downcast_ref::<LogError>()
        .expect("the verifier's refusal is a LogError");
    assert_eq!(
        (error.kind(), error.line()),
        (ErrorKind::Unauthorized, Some(2))
    );

    let first = Log::create(
        json!({"updateKeys": [update.multikey()]}),
        document(PLACEHOLDER_DID, &devices),
        &time(0),
        &stranger,
    );
    assert_eq!(refusal(&first), (ErrorKind::Unauthorized, Some(1)));
}

/// Pre-rotation (§Pre-Rotation Key Hash Generation and Verification):
/// while the previous entry's nextKeyHashes is non-empty, an entry lists
/// updateKeys and nextKeyHashes, every update key is committed, and the
/// entry is signed by its own keys; `[]` ends it after that entry, and
/// unused hashes, even random strings, are ignored.
#[test]
fn pre_rotation() {
    let mut rng = TestRng::new(4);
    let [u1, u2, u3, u4, device] = <[Key; 5]>::try_from(keys(&mut rng, 5)).expect("five keys");
    let devices = [device.public()];
    let genesis = || {
        Log::simple(
            json!({"nextKeyHashes": [u2.key_hash(), "not a hash"]}),
            &devices,
            &u1,
        )
    };
    let mut log = genesis();
    log.update(
        json!({"updateKeys": [u2.multikey()], "nextKeyHashes": [u3.key_hash()]}),
        &devices,
        &u2,
    );
    log.update(
        json!({"updateKeys": [u3.multikey()], "nextKeyHashes": []}),
        &devices,
        &u3,
    );
    // Pre-rotation is off: an uncommitted key, signed by the previous one.
    log.update(json!({"updateKeys": [u4.multikey()]}), &devices, &u3);
    log.update(json!({}), &devices, &u4);
    assert_eq!(accepted(&log), 5);

    let refused = |parameters: Value, signer: &Key| {
        let mut log = genesis();
        log.update(parameters, &devices, signer);
        refusal(&log)
    };
    let next = json!([u4.key_hash()]);
    assert_eq!(
        refused(json!({"nextKeyHashes": next}), &u1),
        (ErrorKind::PreRotation, Some(2)),
        "updateKeys inherited"
    );
    assert_eq!(
        refused(json!({"updateKeys": [u2.multikey()]}), &u2),
        (ErrorKind::PreRotation, Some(2)),
        "nextKeyHashes omitted"
    );
    assert_eq!(
        refused(
            json!({"updateKeys": [u2.multikey(), u3.multikey()], "nextKeyHashes": next}),
            &u2
        ),
        (ErrorKind::PreRotation, Some(2)),
        "an uncommitted key beside a committed one"
    );
    assert_eq!(
        refused(
            json!({"updateKeys": [u2.multikey()], "nextKeyHashes": next}),
            &u1
        ),
        (ErrorKind::Unauthorized, Some(2)),
        "signed by the previous key"
    );
}

/// Every entry's versionId is `<n>-<entryHash>` with n its position from
/// 1, and its entryHash the hash of the entry with its predecessor's
/// versionId (§Entry Hash Generation and Verification); breaking the
/// chain anywhere refuses the log.
#[test]
fn entry_hash_chain() {
    let mut rng = TestRng::new(5);
    let [update, device] = <[Key; 2]>::try_from(keys(&mut rng, 2)).expect("two keys");
    let devices = [device.public()];
    let mut base = Log::simple(json!({}), &devices, &update);
    base.update(json!({}), &devices, &update);

    // Altered after hashing, signed again.
    let mut altered = base.clone();
    altered.entries[1]["state"]["alsoKnownAs"] = json!(["https://example.com/alice"]);
    altered.sign(1, &update);
    assert_eq!(refusal(&altered), (ErrorKind::EntryHash, Some(2)));

    // Chained to another branch's entry 2.
    let mut branch = base.clone();
    branch.entries.truncate(1);
    branch.update(json!({"ttl": 60}), &devices, &update);
    branch.update(json!({}), &devices, &update);
    let mut spliced = base.clone();
    spliced.entries.push(branch.entries[2].clone());
    assert_eq!(refusal(&spliced), (ErrorKind::EntryHash, Some(3)));

    // An entry dropped from the middle.
    let mut gap = branch.clone();
    gap.entries.remove(1);
    assert_eq!(refusal(&gap), (ErrorKind::VersionId, Some(2)));

    // Wrong numbers, a leading zero, a missing or second dash, and a hash
    // that is not a SHA-256 multihash, each signed again.
    for (version_id, kind) in [
        (format!("3-{}", multihash(b"x")), ErrorKind::VersionId),
        (format!("02-{}", multihash(b"x")), ErrorKind::VersionId),
        (multihash(b"x"), ErrorKind::VersionId),
        (format!("2-{}-x", multihash(b"x")), ErrorKind::VersionId),
        ("2-QmNotAHash".to_owned(), ErrorKind::EntryHash),
    ] {
        let mut wrong = base.clone();
        wrong.entries[1]["versionId"] = version_id.clone().into();
        wrong.sign(1, &update);
        assert_eq!(refusal(&wrong), (kind, Some(2)), "{version_id}");
    }
}

/// The first entry's scid is its hash with the placeholder (§Verify
/// SCID), and every DID document's id carries it (§Read (Resolve) step
/// 6).
#[test]
fn scid() {
    let mut rng = TestRng::new(6);
    let [update, device] = <[Key; 2]>::try_from(keys(&mut rng, 2)).expect("two keys");
    let devices = [device.public()];
    let log = Log::simple(json!({}), &devices, &update);

    // Another SCID everywhere, entry hash and proof made consistent.
    let other = multihash(b"another inception");
    let mut swapped = support::replace(&log.entries[0], &log.scid(), &other);
    swapped["versionId"] = "".into();
    let mut forged = Log {
        entries: vec![swapped],
        witness_file: Vec::new(),
    };
    forged.seal(0, &update);
    assert_eq!(refusal(&forged), (ErrorKind::Scid, Some(1)));

    // An SCID that is not a SHA-256 multihash.
    let mut short = log.clone();
    short.entries[0]["parameters"]["scid"] = "QmShort".into();
    short.seal(0, &update);
    assert_eq!(refusal(&short), (ErrorKind::Scid, Some(1)));

    // A document whose id names another SCID, in the first entry or later.
    let mut first = Log::create(
        json!({"updateKeys": [update.multikey()]}),
        document(&format!("did:webvh:{other}:example.com"), &devices),
        &time(0),
        &update,
    );
    assert_eq!(refusal(&first), (ErrorKind::DocumentId, Some(1)));
    first = Log::simple(json!({"portable": true}), &devices, &update);
    let moved = format!("did:webvh:{other}:example.org");
    let mut state = document(&moved, &devices);
    state["alsoKnownAs"] = json!([first.did()]);
    first.append(json!({}), state, &time(1), &update);
    assert_eq!(refusal(&first), (ErrorKind::DocumentId, Some(2)));

    // A document id that is not a did:webvh DID.
    let mut not_webvh = log.clone();
    not_webvh.entries[0]["state"]["id"] = format!("did:web:{}:example.com", log.scid()).into();
    not_webvh.seal(0, &update);
    assert_eq!(refusal(&not_webvh).0, ErrorKind::DocumentId);
}

/// An entry carries exactly one eddsa-jcs-2022 DataIntegrityProof for
/// assertionMethod by a did:key method whose body and fragment match
/// (§Authorized Keys, draft §did:webvh Profile, Proofs), and its
/// signature covers the entry.
#[test]
fn proofs() {
    let mut rng = TestRng::new(7);
    let [update, device] = <[Key; 2]>::try_from(keys(&mut rng, 2)).expect("two keys");
    let devices = [device.public()];
    let mut base = Log::simple(json!({}), &devices, &update);
    base.update(json!({}), &devices, &update);
    let method = update.multikey();
    let resigned = |edit: &dyn Fn(&mut Value)| {
        let mut log = base.clone();
        let entry = log.entries[1].clone();
        let proof = &mut log.entries[1]["proof"][0];
        edit(proof);
        let mut unsigned = entry;
        unsigned
            .as_object_mut()
            .expect("an entry is an object")
            .remove("proof");
        update.sign_proof(proof, &unsigned);
        refusal(&log)
    };
    let proof_error = (ErrorKind::Proof, Some(2));
    assert_eq!(
        resigned(&|p| p["cryptosuite"] = "ecdsa-jcs-2019".into()),
        proof_error
    );
    assert_eq!(
        resigned(&|p| p["type"] = "Ed25519Signature2020".into()),
        proof_error
    );
    assert_eq!(
        resigned(&|p| p["proofPurpose"] = "authentication".into()),
        proof_error
    );
    assert_eq!(
        resigned(&|p| p["created"] = "yesterday".into()),
        proof_error
    );
    assert_eq!(
        resigned(&|p| p["@context"] = json!(["https://w3id.org/security/data-integrity/v2"])),
        proof_error
    );
    let other = Key::generate(&mut rng).multikey();
    assert_eq!(
        resigned(&|p| p["verificationMethod"] = format!("did:key:{method}#{other}").into()),
        proof_error
    );
    assert_eq!(
        resigned(&|p| p["verificationMethod"] = format!("did:key:{method}").into()),
        proof_error
    );
    // Extra proof options are signed and accepted.
    assert_eq!(
        verify(&{
            let mut log = base.clone();
            log.entries[1]["proof"][0]["challenge"] = "x".into();
            let mut unsigned = log.entries[1].clone();
            unsigned.as_object_mut().expect("an object").remove("proof");
            update.sign_proof(&mut log.entries[1]["proof"][0], &unsigned);
            log.credential()
        })
        .map(|v| v.version_ids.len()),
        Ok(2)
    );

    // A signature that does not verify: another entry's, or altered options.
    let mut swapped = base.clone();
    swapped.entries[1]["proof"] = swapped.entries[0]["proof"].clone();
    assert_eq!(refusal(&swapped), proof_error);
    let mut unsigned_option = base.clone();
    unsigned_option.entries[1]["proof"][0]["created"] = "2027-01-01T00:00:00Z".into();
    assert_eq!(refusal(&unsigned_option), proof_error);

    // Not exactly one proof.
    for proofs in [json!([]), {
        let p = base.entries[1]["proof"][0].clone();
        json!([p, p])
    }] {
        let mut log = base.clone();
        log.entries[1]["proof"] = proofs;
        assert_eq!(refusal(&log), proof_error);
    }
    let mut not_array = base.clone();
    not_array.entries[1]["proof"] = base.entries[1]["proof"][0].clone();
    assert_eq!(refusal(&not_array), (ErrorKind::EntryShape, Some(2)));
}

/// Parameters are those v1.0 defines, of their types and values, never
/// null; the first entry sets method, scid and updateKeys, and method is
/// did:webvh:1.0 throughout (§did:webvh DID Method Parameters, draft §Log
/// Verification change 2 and §did:webvh Profile, Parameters).
#[test]
fn parameters() {
    let mut rng = TestRng::new(8);
    let [update, device] = <[Key; 2]>::try_from(keys(&mut rng, 2)).expect("two keys");
    let devices = [device.public()];

    // Every parameter set to a valid value is accepted.
    let mut log = Log::simple(
        json!({"portable": false, "deactivated": false, "ttl": 0, "watchers": ["https://w.example"], "witness": {}, "nextKeyHashes": []}),
        &devices,
        &update,
    );
    log.update(
        json!({"method": "did:webvh:1.0", "ttl": 2_147_483_648_u64, "portable": false, "watchers": []}),
        &devices,
        &update,
    );
    assert_eq!(accepted(&log), 2);
    // Numbers are doubles: a ttl of 60.0 is the ttl 60.
    let mut log = Log::simple(json!({}), &devices, &update);
    log.update(json!({"ttl": 60.0}), &devices, &update);
    assert_eq!(accepted(&log), 2);

    let later = |parameters: Value| {
        let mut log = Log::simple(json!({}), &devices, &update);
        log.update(parameters, &devices, &update);
        refusal(&log)
    };
    let invalid = (ErrorKind::Parameter, Some(2));
    for parameters in [
        json!({"unknown": 1}),
        json!({"ttl": null}),
        json!({"method": "did:webvh:0.5"}),
        json!({"method": "did:webvh:1.0-rc1"}),
        json!({"scid": "QmZTne7vT227kcwn27tt1rSPvPKy1iQs6SgJA8dhwJBnbS"}),
        json!({"portable": true}),
        json!({"portable": "false"}),
        json!({"deactivated": 0}),
        json!({"ttl": -1}),
        json!({"ttl": 1.5}),
        json!({"ttl": 60.5}),
        json!({"ttl": 2_147_483_649_u64}),
        json!({"watchers": [1]}),
        json!({"updateKeys": ["not a multikey"]}),
        json!({"updateKeys": update.multikey()}),
        json!({"nextKeyHashes": [1]}),
    ] {
        assert_eq!(later(parameters.clone()), invalid, "{parameters}");
    }

    let first = |parameters: Value| {
        refusal(&Log::create_exactly(
            parameters,
            document(PLACEHOLDER_DID, &devices),
            &time(0),
            &update,
        ))
    };
    let keys = json!([update.multikey()]);
    assert_eq!(
        first(json!({"scid": "{SCID}", "updateKeys": keys})),
        (ErrorKind::Parameter, Some(1)),
        "no method"
    );
    assert_eq!(
        first(json!({"method": "did:webvh:1.0", "updateKeys": keys})),
        (ErrorKind::Parameter, Some(1)),
        "no scid"
    );
    assert_eq!(
        first(json!({"method": "did:webvh:1.0", "scid": "{SCID}"})),
        (ErrorKind::Parameter, Some(1)),
        "no updateKeys"
    );
}

/// An entry that sets deactivated to true refuses the log, at the head or
/// before it (draft §Log Verification change 5).
#[test]
fn deactivation() {
    let mut rng = TestRng::new(9);
    let [update, device] = <[Key; 2]>::try_from(keys(&mut rng, 2)).expect("two keys");
    let devices = [device.public()];
    let mut log = Log::simple(json!({}), &devices, &update);
    log.update(
        json!({"deactivated": true, "updateKeys": []}),
        &devices,
        &update,
    );
    assert_eq!(refusal(&log), (ErrorKind::Deactivated, Some(2)));
    assert_eq!(
        refusal(&Log::simple(
            json!({"deactivated": true}),
            &devices,
            &update
        )),
        (ErrorKind::Deactivated, Some(1))
    );
}

/// versionTime is YYYY-MM-DDTHH:MM:SSZ and strictly increases, with no
/// clock involved (§Read (Resolve) step 4, draft §Log Verification change
/// 3 and §did:webvh Profile, Encoding).
#[test]
fn version_times() {
    let mut rng = TestRng::new(10);
    let [update, device] = <[Key; 2]>::try_from(keys(&mut rng, 2)).expect("two keys");
    let devices = [device.public()];
    let with_times = |first: &str, second: &str| {
        let mut log = Log::create(
            json!({"updateKeys": [update.multikey()]}),
            document(PLACEHOLDER_DID, &devices),
            first,
            &update,
        );
        let did = log.did();
        log.append(json!({}), document(&did, &devices), second, &update);
        log
    };
    assert_eq!(
        accepted(&with_times("2026-01-01T00:00:00Z", "9999-12-31T23:59:59Z")),
        2
    );
    assert_eq!(
        refusal(&with_times("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")),
        (ErrorKind::VersionTime, Some(2))
    );
    assert_eq!(
        refusal(&with_times("2026-01-01T00:00:01Z", "2026-01-01T00:00:00Z")),
        (ErrorKind::VersionTime, Some(2))
    );
    for bad in [
        "2026-01-01T00:00:00.000Z",
        "2026-01-01T00:00:00+00:00",
        "2026-02-30T00:00:00Z",
    ] {
        assert_eq!(
            refusal(&with_times(bad, "2027-01-01T00:00:00Z")),
            (ErrorKind::VersionTime, Some(1)),
            "{bad}"
        );
    }
}

/// A DID moves only while portable, set true in the first entry alone,
/// and the moved document lists the previous DID in alsoKnownAs (§DID
/// Portability).
#[test]
fn portability() {
    let mut rng = TestRng::new(11);
    let [update, device] = <[Key; 2]>::try_from(keys(&mut rng, 2)).expect("two keys");
    let devices = [device.public()];
    let moved = |portable: Value, list_previous: bool, parameters: Value| {
        let mut log = Log::simple(json!({"portable": portable}), &devices, &update);
        let new_did = log.did().replace("example.com", "example.org:alice");
        let mut state = document(&new_did, &devices);
        if list_previous {
            state["alsoKnownAs"] = json!(["https://example.com/other", log.did()]);
        }
        log.append(parameters, state, &time(1), &update);
        log
    };
    let log = moved(json!(true), true, json!({}));
    assert_eq!(accepted(&log), 2);
    assert!(log.did().ends_with(":example.org:alice"));

    let refused_move = (ErrorKind::Move, Some(2));
    assert_eq!(refusal(&moved(json!(false), true, json!({}))), refused_move);
    assert_eq!(refusal(&moved(json!(true), false, json!({}))), refused_move);
    assert_eq!(
        refusal(&moved(json!(true), true, json!({"portable": false}))),
        refused_move
    );
}

/// did_log is UTF-8 JSON Lines, each line ending in a single LF, with no
/// blank line and nothing after the last LF (draft §did:webvh Profile,
/// Encoding); JSON whitespace inside a line does not matter.
#[test]
fn line_format() {
    let mut rng = TestRng::new(12);
    let [update, device] = <[Key; 2]>::try_from(keys(&mut rng, 2)).expect("two keys");
    let devices = [device.public()];
    let mut log = Log::simple(json!({}), &devices, &update);
    log.update(json!({}), &devices, &update);
    let bytes = log.bytes();
    let text = String::from_utf8(bytes.clone()).expect("UTF-8");
    let with = |did_log: Vec<u8>| DidWebvhCredential {
        did_log,
        witness_file: Vec::new(),
    };
    let spaced = text.replace("\",\"", "\" , \"").replace('{', "{ ");
    assert!(verify(&with(spaced.into_bytes())).is_ok());

    let line_format = |did_log: Vec<u8>| refusal_of(&with(did_log)).0;
    assert_eq!(
        line_format(bytes[..bytes.len() - 1].to_vec()),
        ErrorKind::LineFormat
    );
    assert_eq!(
        line_format(text.replace('\n', "\r\n").into_bytes()),
        ErrorKind::LineFormat
    );
    assert_eq!(
        line_format(text.replacen('\n', "\n\n", 1).into_bytes()),
        ErrorKind::LineFormat
    );
    assert_eq!(
        line_format([b"\n".as_slice(), &bytes].concat()),
        ErrorKind::LineFormat
    );
    assert_eq!(
        line_format([bytes.as_slice(), b"\n"].concat()),
        ErrorKind::LineFormat
    );
    assert_eq!(
        line_format([bytes.as_slice(), b"{}"].concat()),
        ErrorKind::LineFormat
    );
    let mut latin1 = bytes.clone();
    latin1.insert(latin1.len() - 3, 0xe9);
    assert_eq!(line_format(latin1), ErrorKind::LineFormat);
    assert_eq!(refusal_of(&with(Vec::new())), (ErrorKind::Empty, None));
}

/// Each entry is I-JSON and an object of exactly the five members (§The
/// DID Log File, draft §did:webvh Profile, Encoding).
#[test]
fn entry_encoding() {
    let mut rng = TestRng::new(13);
    let [update, device] = <[Key; 2]>::try_from(keys(&mut rng, 2)).expect("two keys");
    let devices = [device.public()];
    let log = Log::simple(json!({}), &devices, &update);
    let line = log.entries[0].to_string();
    let as_log = |line: String| DidWebvhCredential {
        did_log: format!("{line}\n").into_bytes(),
        witness_file: Vec::new(),
    };
    let json_error = (ErrorKind::Json, Some(1));
    for (label, broken) in [
        (
            "duplicate member",
            line.replacen("{\"parameters\"", "{\"state\":{},\"parameters\"", 1),
        ),
        (
            "noncharacter",
            line.replacen("\"state\":{", "\"state\":{\"x\":\"\\uFFFF\",", 1),
        ),
        (
            "lone surrogate",
            line.replacen("\"state\":{", "\"state\":{\"x\":\"\\uD800\",", 1),
        ),
        ("truncated", line[..line.len() - 1].to_owned()),
    ] {
        assert_eq!(refusal_of(&as_log(broken)), json_error, "{label}");
    }
    let shape = (ErrorKind::EntryShape, Some(1));
    assert_eq!(refusal_of(&as_log("[]".to_owned())), shape);
    let mut extra = log.clone();
    object(&mut extra, 0).insert("note".to_owned(), "x".into());
    assert_eq!(refusal(&extra), shape);
    let mut missing = log.clone();
    object(&mut missing, 0).remove("versionTime");
    assert_eq!(refusal(&missing), shape);
    let mut typed = log;
    typed.entries[0]["state"] = json!([]);
    assert_eq!(refusal(&typed), shape);
}

/// A log or witness file longer than 1,048,576 bytes is refused before
/// anything else (draft §The did:webvh Credential).
#[test]
fn size_limit() {
    let over = vec![b' '; MAX_LOG_LENGTH + 1];
    for credential in [
        DidWebvhCredential {
            did_log: over.clone(),
            witness_file: Vec::new(),
        },
        DidWebvhCredential {
            did_log: b"{}\n".to_vec(),
            witness_file: over,
        },
    ] {
        assert_eq!(refusal_of(&credential), (ErrorKind::TooLong, None));
    }
}

/// The log verifies as written, and changing any one byte of it refuses
/// it: entry hashes and proofs leave no byte unprotected.
#[test]
fn every_byte_is_protected() {
    let mut rng = TestRng::new(14);
    let [update, u2, device] = <[Key; 3]>::try_from(keys(&mut rng, 3)).expect("three keys");
    let devices = [device.public()];
    let mut log = Log::simple(json!({"nextKeyHashes": [u2.key_hash()]}), &devices, &update);
    log.update(
        json!({"updateKeys": [u2.multikey()], "nextKeyHashes": []}),
        &devices,
        &u2,
    );
    let bytes = log.bytes();
    verify(&DidWebvhCredential {
        did_log: bytes.clone(),
        witness_file: Vec::new(),
    })
    .expect("the unaltered log verifies");
    for i in 0..bytes.len() {
        let mut altered = bytes.clone();
        altered[i] ^= 0x01;
        let credential = DidWebvhCredential {
            did_log: altered,
            witness_file: Vec::new(),
        };
        assert!(verify(&credential).is_err(), "byte {i} altered");
    }
}

/// The authorized keys are the Ed25519 Multikeys controlled by the
/// document's id in its authentication relationship, embedded or
/// referenced; other methods authorize nothing and do not invalidate the
/// document (draft §Conventions and Definitions, "Authorized key"). A
/// reference to an id two methods share, written relative or absolute,
/// authorizes nothing.
#[test]
fn authorized_keys() {
    let mut rng = TestRng::new(15);
    let [update, embedded, absolute, relative, relative_id, unused] =
        <[Key; 6]>::try_from(keys(&mut rng, 6)).expect("six keys");
    let did = PLACEHOLDER_DID;
    let method = |id: &str, key: &Key| json!({"id": id, "type": "Multikey", "controller": did, "publicKeyMultibase": key.multikey()});
    let mut other_controller = method(&format!("{did}#c"), &unused);
    other_controller["controller"] = "did:webvh:{SCID}:example.org".into();
    let mut other_type = method(&format!("{did}#t"), &unused);
    other_type["type"] = "Ed25519VerificationKey2020".into();
    let mut p256 = method(&format!("{did}#p"), &unused);
    p256["publicKeyMultibase"] = "zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169".into();
    let state = json!({
        "id": did,
        "verificationMethod": [
            method(&format!("{did}#a"), &absolute),
            method(&format!("{did}#r"), &relative),
            method("#rid", &relative_id),
            method(&format!("{did}#u"), &unused),
            method(&format!("{did}#dup"), &unused),
            method(&format!("{did}#dup"), &unused),
            method("#mix", &unused),
            method(&format!("{did}#mix"), &unused),
            other_controller, other_type, p256,
        ],
        "authentication": [
            method(&format!("{did}#e"), &embedded),
            format!("{did}#a"),
            "#r",
            "#rid",
            "#dup",
            "#mix",
            "#missing",
            "r",
            "#c", "#t", "#p",
            7,
        ],
    });
    let log = Log::create(
        json!({"updateKeys": [update.multikey()]}),
        state,
        &time(0),
        &update,
    );
    let verified = verify(&log.credential()).expect("invalid methods do not invalidate");
    assert_eq!(
        verified.authorized_keys,
        BTreeSet::from([
            embedded.public(),
            absolute.public(),
            relative.public(),
            relative_id.public()
        ])
    );

    let no_authentication = Log::create(
        json!({"updateKeys": [update.multikey()]}),
        json!({"id": did}),
        &time(0),
        &update,
    );
    assert_eq!(
        verify(&no_authentication.credential()).map(|v| v.authorized_keys),
        Ok(BTreeSet::new())
    );
}

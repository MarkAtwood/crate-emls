//! Witnessed logs built in the test (see `support`) through [`verify`]:
//! did:webvh v1.0 §DID Witnesses with the draft's §Log Verification
//! change 4 and §did:webvh Profile, Witnesses.

mod support;

use emls_didwebvh_verify::{ErrorKind, verify};
use emls_test_vectors::TestRng;
use serde_json::{Value, json};
use support::{Key, Log, keys};

/// The keys of a witnessed log: an update key, a device and witnesses.
struct Keys {
    /// The update key.
    update: Key,
    /// The device.
    device: [u8; 32],
    /// The witnesses.
    witnesses: Vec<Key>,
}

/// Returns an update key, a device and `count` witnesses from `seed`.
fn setup(seed: u64, count: usize) -> Keys {
    let mut rng = TestRng::new(seed);
    let mut all = keys(&mut rng, count + 2);
    let update = all.remove(0);
    let device = all.remove(0).public();
    Keys {
        update,
        device,
        witnesses: all,
    }
}

/// Returns a `witness` parameter of `threshold` of `witnesses`.
fn witness(threshold: u64, witnesses: &[&Key]) -> Value {
    let ids: Vec<Value> = witnesses
        .iter()
        .map(|w| json!({"id": w.did_key()}))
        .collect();
    json!({"threshold": threshold, "witnesses": ids})
}

/// Returns the rule `log` breaks and the line where.
#[track_caller]
fn refusal(log: &Log) -> (ErrorKind, Option<usize>) {
    let error = verify(&log.credential()).expect_err("the log should be refused");
    (error.kind(), error.line())
}

/// Returns whether `log` verifies.
fn verifies(log: &Log) -> bool {
    verify(&log.credential()).is_ok()
}

/// A threshold of distinct witnesses approves each entry; a proof for an
/// entry approves every earlier one too (§Verifying Witness Proofs During
/// Resolution step 5).
#[test]
fn threshold() {
    let k = setup(21, 3);
    let [w1, w2, w3] = [&k.witnesses[0], &k.witnesses[1], &k.witnesses[2]];
    let mut log = Log::simple(
        json!({"witness": witness(2, &[w1, w2, w3])}),
        &[k.device],
        &k.update,
    );
    log.update(json!({}), &[k.device], &k.update);
    let [v1, v2] = [log.version_ids()[0].clone(), log.version_ids()[1].clone()];

    log.witness(&[(&v2, &[w1, w3])]);
    assert!(verifies(&log), "proofs on the head approve the first entry");
    log.witness(&[(&v1, &[w1, w2]), (&v2, &[w2, w3])]);
    assert!(verifies(&log));

    log.witness(&[(&v1, &[w1, w2]), (&v2, &[w3])]);
    assert_eq!(
        refusal(&log),
        (ErrorKind::Witnesses, Some(2)),
        "one approval for entry 2"
    );
    log.witness(&[(&v2, &[w1, w1])]);
    assert_eq!(
        refusal(&log),
        (ErrorKind::Witnesses, Some(1)),
        "one witness twice"
    );
    let stranger = Key::generate(&mut TestRng::new(99));
    log.witness(&[(&v2, &[w1, &stranger])]);
    assert_eq!(
        refusal(&log),
        (ErrorKind::Witnesses, Some(1)),
        "a non-witness"
    );
    log.witness_file = Vec::new();
    assert_eq!(
        refusal(&log),
        (ErrorKind::Witnesses, Some(1)),
        "no witness file"
    );
}

/// Proofs that fail, by an invalid signature or form, are ignored, as are
/// records for versionIds the log lacks (draft §Log Verification change 4
/// and §did:webvh Profile, Witnesses).
#[test]
fn ignored_proofs() {
    let k = setup(22, 3);
    let [w1, w2, w3] = [&k.witnesses[0], &k.witnesses[1], &k.witnesses[2]];
    let mut log = Log::simple(
        json!({"witness": witness(2, &[w1, w2, w3])}),
        &[k.device],
        &k.update,
    );
    let v1 = log.version_ids()[0].clone();
    let unpublished = "2-QmZTne7vT227kcwn27tt1rSPvPKy1iQs6SgJA8dhwJBnbS";
    log.witness(&[(&v1, &[w1, w2, w3]), (unpublished, &[w1])]);
    let mut file: Value = serde_json::from_slice(&log.witness_file).expect("JSON");
    // w2's signature broken, w3's proof malformed: only w1 remains.
    file[0]["proof"][1]["proofValue"] = file[0]["proof"][0]["proofValue"].clone();
    file[0]["proof"][2] = json!("not a proof");
    log.witness_file = file.to_string().into_bytes();
    assert_eq!(refusal(&log), (ErrorKind::Witnesses, Some(1)));
    // A valid w3 proof restores the threshold despite the failed ones.
    let extra = w3.proof(&json!({"versionId": v1}));
    file[0]["proof"]
        .as_array_mut()
        .expect("an array")
        .push(extra);
    log.witness_file = file.to_string().into_bytes();
    assert!(verifies(&log));

    // A proof of another document by a witness key does not count.
    let mut other_document = log.clone();
    let wrong = w2.proof(&json!({"versionId": unpublished}));
    other_document.witness(&[(&v1, &[w1])]);
    let mut file: Value = serde_json::from_slice(&other_document.witness_file).expect("JSON");
    file[0]["proof"]
        .as_array_mut()
        .expect("an array")
        .push(wrong);
    other_document.witness_file = file.to_string().into_bytes();
    assert_eq!(refusal(&other_document), (ErrorKind::Witnesses, Some(1)));
}

/// A witness list replacing an active one applies after its entry, which
/// the old list approves; a list set while none is active applies at
/// once; `{}` ends witnessing after its entry (§Witness Lists, §The
/// `witness` Parameter).
#[test]
fn list_changes() {
    let k = setup(23, 2);
    let [w1, w2] = [&k.witnesses[0], &k.witnesses[1]];
    let mut log = Log::simple(
        json!({"witness": witness(1, &[w1])}),
        &[k.device],
        &k.update,
    );
    log.update(
        json!({"witness": witness(1, &[w2])}),
        &[k.device],
        &k.update,
    );
    log.update(json!({"witness": {}}), &[k.device], &k.update);
    log.update(json!({}), &[k.device], &k.update);
    let v = log.version_ids();
    // Entry 2 needs w1, entry 3 needs w2, entry 4 none.
    log.witness(&[(&v[1], &[w1]), (&v[2], &[w2])]);
    assert!(verifies(&log));
    log.witness(&[(&v[0], &[w1]), (&v[2], &[w2])]);
    assert_eq!(refusal(&log), (ErrorKind::Witnesses, Some(2)));
    log.witness(&[(&v[3], &[w1])]);
    assert_eq!(refusal(&log), (ErrorKind::Witnesses, Some(3)));

    // Witnesses set in a later entry, from none, approve that entry.
    let mut late = Log::simple(json!({}), &[k.device], &k.update);
    late.update(
        json!({"witness": witness(1, &[w1])}),
        &[k.device],
        &k.update,
    );
    let v2 = late.version_ids()[1].clone();
    late.witness(&[(&v2, &[w2])]);
    assert_eq!(refusal(&late), (ErrorKind::Witnesses, Some(2)));
    late.witness(&[(&v2, &[w1])]);
    assert!(verifies(&late));
}

/// The witness file is empty when no entry has active witnesses (draft
/// §The did:webvh Credential), and otherwise an I-JSON array of records
/// each with a versionId and, if any, a proof array (§The Witness Proofs
/// File). A record with only a versionId holds no proofs: alone it
/// approves nothing, and beside a record that does it is harmless.
#[test]
fn witness_file_form() {
    let k = setup(24, 1);
    let w1 = &k.witnesses[0];
    let mut plain = Log::simple(json!({}), &[k.device], &k.update);
    let v1 = plain.version_ids()[0].clone();
    plain.witness(&[(&v1, &[w1])]);
    assert_eq!(refusal(&plain), (ErrorKind::WitnessFile, None));
    plain.witness_file = b"[]".to_vec();
    assert_eq!(refusal(&plain), (ErrorKind::WitnessFile, None));

    let mut log = Log::simple(
        json!({"witness": witness(1, &[w1])}),
        &[k.device],
        &k.update,
    );
    let v1 = log.version_ids()[0].clone();
    log.witness(&[(&v1, &[w1])]);
    assert!(verifies(&log));
    let good: Value = serde_json::from_slice(&log.witness_file).expect("JSON");
    let record = good[0].clone();
    for (file, kind) in [
        (json!({"versionId": v1}), ErrorKind::WitnessFile),
        (json!([{"proof": []}]), ErrorKind::WitnessFile),
        (
            json!([{"versionId": v1, "proof": {}}]),
            ErrorKind::WitnessFile,
        ),
        (json!([1]), ErrorKind::WitnessFile),
    ] {
        log.witness_file = file.to_string().into_bytes();
        assert_eq!(refusal(&log), (kind, None), "{file}");
    }
    log.witness_file = json!([{"versionId": v1}]).to_string().into_bytes();
    assert_eq!(
        refusal(&log),
        (ErrorKind::Witnesses, Some(1)),
        "a record without proofs approves nothing"
    );
    log.witness_file = json!([record.clone(), {"versionId": v1}])
        .to_string()
        .into_bytes();
    assert!(verifies(&log), "a leftover record without proofs");
    // Other record members are ignored: the section names none and no
    // proof covers them.
    let mut extra = record.clone();
    extra["note"] = "x".into();
    log.witness_file = json!([extra]).to_string().into_bytes();
    assert!(verifies(&log));
    log.witness_file = b"[{\"versionId\":1,\"versionId\":2}]".to_vec();
    assert_eq!(refusal(&log), (ErrorKind::Json, None));
    log.witness_file = vec![0xff];
    assert_eq!(refusal(&log), (ErrorKind::Json, None));
}

/// A witness parameter is `{}` or exactly a threshold from 1 to the
/// number of witnesses and a non-empty list of distinct did:key ids of
/// Ed25519 keys (§The `witness` Parameter).
#[test]
fn witness_parameter() {
    let k = setup(25, 2);
    let [w1, w2] = [&k.witnesses[0], &k.witnesses[1]];
    let ids = json!([{"id": w1.did_key()}, {"id": w2.did_key()}]);
    for parameter in [
        json!([]),
        json!({"threshold": 0, "witnesses": ids}),
        json!({"threshold": 3, "witnesses": ids}),
        json!({"threshold": 1.5, "witnesses": ids}),
        json!({"threshold": "1", "witnesses": ids}),
        json!({"witnesses": ids}),
        json!({"threshold": 1, "witnesses": []}),
        json!({"threshold": 1, "witnesses": ids, "selfWeight": 1}),
        json!({"threshold": 1, "witnesses": [{"id": w1.did_key()}, {"id": w1.did_key()}]}),
        json!({"threshold": 1, "witnesses": [{"id": w1.did_key(), "weight": 1}]}),
        json!({"threshold": 1, "witnesses": [{"id": w1.multikey()}]}),
        json!({"threshold": 1, "witnesses": [{"id": format!("{}#{}", w1.did_key(), w1.multikey())}]}),
        json!({"threshold": 1, "witnesses": [w1.did_key()]}),
    ] {
        let log = Log::simple(json!({"witness": parameter}), &[k.device], &k.update);
        assert_eq!(
            refusal(&log),
            (ErrorKind::Parameter, Some(1)),
            "{parameter}"
        );
    }
}

/// A log near the size limit, whose first entry sets a list of 1000
/// witnesses and whose 849 further entries change nothing, verifies on
/// one approval of its last entry by the last witness, which approves
/// every earlier entry too.
#[test]
fn long_witness_list_over_many_entries() {
    const WITNESSES: usize = 1000;
    const ENTRIES: usize = 850;
    let k = setup(26, WITNESSES);
    let all: Vec<&Key> = k.witnesses.iter().collect();
    let mut log = Log::simple(json!({"witness": witness(1, &all)}), &[k.device], &k.update);
    for _ in 1..ENTRIES {
        log.update(json!({}), &[k.device], &k.update);
    }
    let last = log.version_ids().pop().expect("the log has entries");
    log.witness(&[(&last, &[all[WITNESSES - 1]])]);
    assert!(verifies(&log));
}

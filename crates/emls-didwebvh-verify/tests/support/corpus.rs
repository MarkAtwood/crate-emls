//! Named logs, valid or breaking one rule, with the outcome this crate's
//! reading of did:webvh v1.0 and the draft gives each: the corpus the
//! interop test with an independent implementation runs both verifiers
//! over. Cases marked "edge" probe a choice listed under the crate's
//! Interpretations.

use emls_didwebvh::DidWebvhCredential;
use emls_didwebvh_verify::ErrorKind;
use emls_test_vectors::TestRng;
use serde_json::{Value, json};

use super::{Key, Log, PLACEHOLDER_DID, document, jcs, keys, multihash, multikey, replace, time};

/// A log and the outcome expected for it.
#[derive(Debug, Clone)]
pub struct Case {
    /// The case's name.
    pub name: &'static str,
    /// The credential.
    pub credential: DidWebvhCredential,
    /// `None` if it verifies, or the rule it breaks.
    pub refusal: Option<ErrorKind>,
}

/// The keys the corpus uses.
struct Keys {
    /// Update keys.
    u: Vec<Key>,
    /// Device public keys.
    d: Vec<[u8; 32]>,
    /// Witnesses.
    w: Vec<Key>,
}

/// Returns the credential of `log` with its lines altered by `edit`.
fn edited(log: &Log, edit: impl Fn(String) -> String) -> DidWebvhCredential {
    let text = String::from_utf8(log.bytes()).expect("a built log is UTF-8");
    DidWebvhCredential {
        did_log: edit(text).into_bytes(),
        witness_file: log.witness_file.clone(),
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

/// Returns entry `index` of `log` with its proof replaced by
/// `edit`ed proof options signed again by `signer`.
fn reproof(log: &Log, index: usize, signer: &Key, edit: impl Fn(&mut Value)) -> Log {
    let mut log = log.clone();
    let mut unsigned = log.entries[index].clone();
    unsigned
        .as_object_mut()
        .expect("an entry is an object")
        .remove("proof");
    let proof = &mut log.entries[index]["proof"][0];
    edit(proof);
    signer.sign_proof(proof, &unsigned);
    log
}

/// Adds a case for `log`.
fn push(cases: &mut Vec<Case>, name: &'static str, log: &Log, refusal: Option<ErrorKind>) {
    cases.push(Case {
        name,
        credential: log.credential(),
        refusal,
    });
}

/// Returns the corpus.
pub fn corpus() -> Vec<Case> {
    let mut rng = TestRng::new(0xc0ffee);
    let k = Keys {
        u: keys(&mut rng, 5),
        d: keys(&mut rng, 3).iter().map(Key::public).collect(),
        w: keys(&mut rng, 3),
    };
    let mut cases = Vec::new();
    let devices = &k.d[..2];
    let [u1, u2, u3, u4, stranger] = [&k.u[0], &k.u[1], &k.u[2], &k.u[3], &k.u[4]];
    let [w1, w2, w3] = [&k.w[0], &k.w[1], &k.w[2]];

    // Valid logs.
    let one = Log::simple(json!({}), devices, u1);
    push(&mut cases, "one-entry", &one, None);
    let mut two = one.clone();
    two.update(json!({}), devices, u1);
    let mut rotation = one.clone();
    rotation.update(json!({"updateKeys": [u2.multikey()]}), devices, u1);
    rotation.update(json!({}), &k.d[1..], u2);
    push(&mut cases, "rotation", &rotation, None);
    let pre = Log::simple(
        json!({"nextKeyHashes": [u2.key_hash(), "not a hash"]}),
        devices,
        u1,
    );
    let mut pre_rotation = pre.clone();
    pre_rotation.update(
        json!({"updateKeys": [u2.multikey()], "nextKeyHashes": [u3.key_hash()]}),
        devices,
        u2,
    );
    pre_rotation.update(
        json!({"updateKeys": [u3.multikey()], "nextKeyHashes": []}),
        devices,
        u3,
    );
    pre_rotation.update(json!({"updateKeys": [u4.multikey()]}), devices, u3);
    pre_rotation.update(json!({}), devices, u4);
    push(&mut cases, "pre-rotation", &pre_rotation, None);
    let portable = Log::simple(json!({"portable": true}), devices, u1);
    let mover = |parameters: Value, list: bool| {
        let mut log = portable.clone();
        let did = log.did().replace("example.com", "example.org:alice");
        let mut state = document(&did, devices);
        if list {
            state["alsoKnownAs"] = json!([log.did()]);
        }
        log.append(parameters, state, &time(1), u1);
        log
    };
    push(&mut cases, "portable-move", &mover(json!({}), true), None);
    let mut all = Log::simple(
        json!({"portable": false, "deactivated": false, "ttl": 0, "watchers": ["https://w.example"], "witness": {}, "nextKeyHashes": []}),
        devices,
        u1,
    );
    all.update(
        json!({"method": "did:webvh:1.0", "ttl": 2_147_483_648_u64, "watchers": []}),
        devices,
        u1,
    );
    push(&mut cases, "all-parameters", &all, None);
    push(
        &mut cases,
        "proof-extra-option",
        &reproof(&two, 1, u1, |p| p["challenge"] = "abc".into()),
        None,
    );
    push(
        &mut cases,
        "proof-without-created",
        &reproof(&two, 1, u1, |p| {
            p.as_object_mut().expect("an object").remove("created");
        }),
        None,
    );
    cases.push(Case {
        name: "whitespace-in-lines",
        credential: edited(&two, |t| t.replace("\",\"", "\", \"").replace(":{", ": {")),
        refusal: None,
    });
    let mut witnessed = Log::simple(json!({"witness": witness(2, &[w1, w2, w3])}), devices, u1);
    witnessed.update(json!({}), devices, u1);
    let wv = witnessed.version_ids();
    let mut head_proofs = witnessed.clone();
    head_proofs.witness(&[(&wv[1], &[w1, w3])]);
    push(&mut cases, "witness-head-proofs", &head_proofs, None);
    let mut list_change = Log::simple(json!({"witness": witness(1, &[w1])}), devices, u1);
    list_change.update(json!({"witness": witness(1, &[w2])}), devices, u1);
    list_change.update(json!({"witness": {}}), devices, u1);
    list_change.update(json!({}), devices, u1);
    let lv = list_change.version_ids();
    let mut list_ok = list_change.clone();
    list_ok.witness(&[(&lv[1], &[w1]), (&lv[2], &[w2])]);
    push(&mut cases, "witness-list-change", &list_ok, None);
    let mut bad_ignored = witnessed.clone();
    bad_ignored.witness(&[
        (&wv[1], &[w1, w2, w3]),
        ("2-QmZTne7vT227kcwn27tt1rSPvPKy1iQs6SgJA8dhwJBnbS", &[w1]),
    ]);
    let mut file: Value = serde_json::from_slice(&bad_ignored.witness_file).expect("JSON");
    file[0]["proof"][1]["proofValue"] = file[0]["proof"][0]["proofValue"].clone();
    bad_ignored.witness_file = file.to_string().into_bytes();
    push(&mut cases, "witness-bad-proof-ignored", &bad_ignored, None);

    // Edge: choices among the crate's Interpretations.
    let edge_state = |extra: Value| {
        let mut state = document(PLACEHOLDER_DID, devices);
        for (name, value) in extra.as_object().expect("an object") {
            state[name] = value.clone();
        }
        Log::create(json!({"updateKeys": [u1.multikey()]}), state, &time(0), u1)
    };
    let did = PLACEHOLDER_DID;
    let method = |id: &str, key: &[u8; 32]| json!({"id": id, "type": "Multikey", "controller": did, "publicKeyMultibase": multikey(key)});
    push(
        &mut cases,
        "edge-authorized-keys",
        &Log::create(
            json!({"updateKeys": [u1.multikey()]}),
            json!({
                "id": did,
                "verificationMethod": [
                    method(&format!("{did}#a"), &k.d[0]),
                    method("#rid", &k.d[1]),
                    method(&format!("{did}#dup"), &k.d[2]),
                    method(&format!("{did}#dup"), &k.d[2]),
                ],
                "assertionMethod": [method(&format!("{did}#am"), &k.d[2])],
                "authentication": [
                    method(&format!("{did}#e"), &u2.public()),
                    "#a", "#rid", "#dup", "#am", "#missing", "a",
                ],
            }),
            &time(0),
            u1,
        ),
        None,
    );
    push(
        &mut cases,
        "edge-float-and-nesting",
        &edge_state(
            json!({"x": [1.5, 1e15, 9007199254740993.0, 0.1, -0.0], "deep": serde_json::from_str::<Value>(&("[".repeat(120) + &"]".repeat(120))).expect("JSON")}),
        ),
        None,
    );
    push(
        &mut cases,
        "edge-large-float",
        &edge_state(json!({"x": [1e300]})),
        None,
    );
    push(
        &mut cases,
        "edge-unicode-names",
        &edge_state(json!({"\u{20ac}": 1, "\u{1f600}": 2, "\u{fb33}": 3, "\r": 4})),
        None,
    );
    push(
        &mut cases,
        "edge-scid-in-member-name",
        &edge_state(json!({"service-map": {"{SCID}": "a", "Z": "b", "0": "c"}})),
        None,
    );
    let leap = {
        let mut log = Log::create(
            json!({"updateKeys": [u1.multikey()]}),
            document(PLACEHOLDER_DID, devices),
            "2016-12-31T23:59:60Z",
            u1,
        );
        let did = log.did();
        log.append(
            json!({}),
            document(&did, devices),
            "2017-01-01T00:00:00Z",
            u1,
        );
        log
    };
    push(
        &mut cases,
        "edge-leap-second",
        &leap,
        Some(ErrorKind::VersionTime),
    );
    push(
        &mut cases,
        "edge-domain-forms",
        &Log::create(
            json!({"updateKeys": [u1.multikey()]}),
            document("did:webvh:{SCID}:Sub.Example-1.COM:a_b:%41-.x", devices),
            &time(0),
            u1,
        ),
        None,
    );
    push(
        &mut cases,
        "edge-watchers-not-urls",
        &Log::simple(json!({"watchers": ["not a url"]}), devices, u1),
        None,
    );
    push(
        &mut cases,
        "edge-ttl-float",
        &Log::simple(json!({"ttl": 60.0}), devices, u1),
        None,
    );
    // An integer beyond 2^53 - 1 is a double like any number: 2^53, whose
    // JCS form is the same literal, in a signed entry.
    let mut big = Log::simple(json!({}), devices, u1);
    let mut state = document(&big.did(), devices);
    state["x"] = json!(9_007_199_254_740_992_u64);
    big.append(json!({}), state, &time(1), u1);
    push(&mut cases, "edge-unsafe-integer", &big, None);
    push(
        &mut cases,
        "edge-ttl-fraction",
        &Log::simple(json!({"ttl": 60.5}), devices, u1),
        Some(ErrorKind::Parameter),
    );
    push(
        &mut cases,
        "edge-p256-update-key",
        &Log::simple(
            json!({"updateKeys": [u1.multikey(), "zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169"]}),
            devices,
            u1,
        ),
        None,
    );
    push(
        &mut cases,
        "edge-witness-weight",
        &Log::simple(
            json!({"witness": {"threshold": 1, "witnesses": [{"id": w1.did_key(), "weight": 1}]}}),
            devices,
            u1,
        ),
        Some(ErrorKind::Parameter),
    );
    // Numbers are doubles: a threshold of 1.0 is the threshold 1, and a
    // fraction is refused.
    let mut threshold_float = Log::simple(
        json!({"witness": {"threshold": 1.0, "witnesses": [{"id": w1.did_key()}]}}),
        devices,
        u1,
    );
    let tv = threshold_float.version_ids();
    threshold_float.witness(&[(&tv[0], &[w1])]);
    push(
        &mut cases,
        "edge-witness-threshold-float",
        &threshold_float,
        None,
    );
    push(
        &mut cases,
        "edge-witness-threshold-fraction",
        &Log::simple(
            json!({"witness": {"threshold": 1.5, "witnesses": [{"id": w1.did_key()}]}}),
            devices,
            u1,
        ),
        Some(ErrorKind::Parameter),
    );
    let mut extra_member = one.clone();
    extra_member.entries[0]["note"] = "x".into();
    extra_member.sign(0, u1);
    push(
        &mut cases,
        "edge-extra-entry-member",
        &extra_member,
        Some(ErrorKind::EntryShape),
    );
    push(
        &mut cases,
        "edge-proof-context",
        &reproof(&two, 1, u1, |p| {
            p["@context"] = json!(["https://w3id.org/security/data-integrity/v2"])
        }),
        Some(ErrorKind::Proof),
    );
    push(
        &mut cases,
        "edge-created-not-datetime",
        &reproof(&two, 1, u1, |p| p["created"] = "yesterday".into()),
        Some(ErrorKind::Proof),
    );
    push(
        &mut cases,
        "edge-literal-placeholder",
        &{
            // A first entry that keeps a literal {SCID}: SCID verification
            // still succeeds (see the crate's Limits).
            let preliminary = json!({
                "versionId": "{SCID}",
                "versionTime": time(0),
                "parameters": {"method": "did:webvh:1.0", "scid": "{SCID}", "updateKeys": [u1.multikey()]},
                "state": {"id": "did:webvh:{SCID}:example.com", "note": "{SCID}"},
            });
            let scid = multihash(jcs(&preliminary).as_bytes());
            let mut entry = preliminary.clone();
            entry["parameters"]["scid"] = scid.clone().into();
            entry["state"]["id"] = format!("did:webvh:{scid}:example.com").into();
            let mut log = Log {
                entries: vec![entry],
                witness_file: Vec::new(),
            };
            log.seal(0, u1);
            log
        },
        None,
    );
    // A weak (small-order) update key: the identity point, whose
    // "signature" R = identity, S = 0 verifies every message under the
    // cofactorless equation without the strict checks.
    let weak = {
        let mut identity = [0; 32];
        identity[0] = 1;
        let weak_key = multikey(&identity);
        let mut log = Log::simple(json!({"updateKeys": [weak_key.clone()]}), devices, u1);
        let mut signature = [0_u8; 64];
        signature[0] = 1;
        let proof_value = format!("z{}", bs58::encode(signature).into_string());
        let entry = &mut log.entries[0];
        entry["proof"][0]["verificationMethod"] = format!("did:key:{weak_key}#{weak_key}").into();
        entry["proof"][0]["proofValue"] = proof_value.into();
        log
    };
    push(
        &mut cases,
        "edge-weak-update-key",
        &weak,
        Some(ErrorKind::Proof),
    );

    // Unauthorized signers.
    let mut own_keys = one.clone();
    own_keys.update(json!({"updateKeys": [u2.multikey()]}), devices, u2);
    push(
        &mut cases,
        "rotation-own-keys",
        &own_keys,
        Some(ErrorKind::Unauthorized),
    );
    let mut old_keys = rotation.clone();
    old_keys.update(json!({}), devices, u1);
    push(
        &mut cases,
        "rotation-old-keys",
        &old_keys,
        Some(ErrorKind::Unauthorized),
    );
    let mut by_stranger = one.clone();
    by_stranger.update(json!({}), devices, stranger);
    push(
        &mut cases,
        "stranger",
        &by_stranger,
        Some(ErrorKind::Unauthorized),
    );

    // Pre-rotation.
    for (name, parameters, signer) in [
        ("pre-rotation-inherited", json!({"nextKeyHashes": []}), u1),
        (
            "pre-rotation-no-next",
            json!({"updateKeys": [u2.multikey()]}),
            u2,
        ),
        (
            "pre-rotation-uncommitted",
            json!({"updateKeys": [u2.multikey(), u3.multikey()], "nextKeyHashes": []}),
            u2,
        ),
    ] {
        let mut log = pre.clone();
        log.update(parameters, devices, signer);
        push(&mut cases, name, &log, Some(ErrorKind::PreRotation));
    }

    // The hash chain and versionIds.
    let mut altered = two.clone();
    altered.entries[1]["state"]["alsoKnownAs"] = json!(["https://example.com/a"]);
    altered.sign(1, u1);
    push(
        &mut cases,
        "altered-entry",
        &altered,
        Some(ErrorKind::EntryHash),
    );
    let mut branch = one.clone();
    branch.update(json!({"ttl": 60}), devices, u1);
    branch.update(json!({}), devices, u1);
    let mut spliced = two.clone();
    spliced.entries.push(branch.entries[2].clone());
    push(&mut cases, "spliced", &spliced, Some(ErrorKind::EntryHash));
    let mut gap = branch.clone();
    gap.entries.remove(1);
    push(&mut cases, "gap", &gap, Some(ErrorKind::VersionId));
    for (name, version_id, kind) in [
        (
            "version-number-3",
            format!("3-{}", multihash(b"x")),
            ErrorKind::VersionId,
        ),
        (
            "version-leading-zero",
            format!("02-{}", multihash(b"x")),
            ErrorKind::VersionId,
        ),
        (
            "version-two-dashes",
            format!("2-{}-x", multihash(b"x")),
            ErrorKind::VersionId,
        ),
        (
            "version-hash-not-multihash",
            "2-QmNotAHash".to_owned(),
            ErrorKind::EntryHash,
        ),
    ] {
        let mut log = two.clone();
        log.entries[1]["versionId"] = version_id.into();
        log.sign(1, u1);
        push(&mut cases, name, &log, Some(kind));
    }

    // The SCID and document ids.
    let other = multihash(b"another inception");
    let mut forged = Log {
        entries: vec![replace(&one.entries[0], &one.scid(), &other)],
        witness_file: Vec::new(),
    };
    forged.seal(0, u1);
    push(&mut cases, "forged-scid", &forged, Some(ErrorKind::Scid));
    let mut short = one.clone();
    short.entries[0]["parameters"]["scid"] = "QmShort".into();
    short.seal(0, u1);
    push(&mut cases, "short-scid", &short, Some(ErrorKind::Scid));
    for (name, id) in [
        (
            "document-other-scid",
            format!("did:webvh:{other}:example.com"),
        ),
        ("document-did-web", "did:web:{SCID}:example.com".to_owned()),
        (
            "document-port",
            "did:webvh:{SCID}:example.com%3A3000".to_owned(),
        ),
        ("document-ipv4", "did:webvh:{SCID}:192.168.0.1".to_owned()),
        (
            "document-traversal",
            "did:webvh:{SCID}:example.com:%2E%2E".to_owned(),
        ),
        (
            "document-fragment",
            "did:webvh:{SCID}:example.com#key".to_owned(),
        ),
    ] {
        let log = Log::create(
            json!({"updateKeys": [u1.multikey()]}),
            document(&id, devices),
            &time(0),
            u1,
        );
        push(&mut cases, name, &log, Some(ErrorKind::DocumentId));
    }

    // Proofs.
    for (name, edit) in [
        (
            "proof-cryptosuite",
            json!({"cryptosuite": "ecdsa-jcs-2019"}),
        ),
        ("proof-type", json!({"type": "Ed25519Signature2020"})),
        ("proof-purpose", json!({"proofPurpose": "authentication"})),
        (
            "proof-method-mismatch",
            json!({"verificationMethod": format!("did:key:{}#{}", u1.multikey(), u2.multikey())}),
        ),
        (
            "proof-method-no-fragment",
            json!({"verificationMethod": format!("did:key:{}", u1.multikey())}),
        ),
    ] {
        let log = reproof(&two, 1, u1, |p| {
            for (field, value) in edit.as_object().expect("an object") {
                p[field.as_str()] = value.clone();
            }
        });
        push(&mut cases, name, &log, Some(ErrorKind::Proof));
    }
    let mut swapped = two.clone();
    swapped.entries[1]["proof"] = swapped.entries[0]["proof"].clone();
    push(
        &mut cases,
        "proof-swapped",
        &swapped,
        Some(ErrorKind::Proof),
    );
    let mut unsigned_option = two.clone();
    unsigned_option.entries[1]["proof"][0]["created"] = "2027-01-01T00:00:00Z".into();
    push(
        &mut cases,
        "proof-option-altered",
        &unsigned_option,
        Some(ErrorKind::Proof),
    );
    let mut twice = two.clone();
    let p = twice.entries[1]["proof"][0].clone();
    twice.entries[1]["proof"] = json!([p.clone(), p.clone()]);
    push(&mut cases, "proof-twice", &twice, Some(ErrorKind::Proof));
    let mut none = two.clone();
    none.entries[1]["proof"] = json!([]);
    push(&mut cases, "proof-none", &none, Some(ErrorKind::Proof));
    let mut bare = two.clone();
    bare.entries[1]["proof"] = p;
    push(
        &mut cases,
        "proof-not-array",
        &bare,
        Some(ErrorKind::EntryShape),
    );

    // Parameters.
    for (name, parameters) in [
        ("param-unknown", json!({"unknown": 1})),
        ("param-null", json!({"ttl": null})),
        ("param-method-0.5", json!({"method": "did:webvh:0.5"})),
        ("param-scid-later", json!({"scid": one.scid()})),
        ("param-portable-later", json!({"portable": true})),
        ("param-ttl-fraction", json!({"ttl": 1.5})),
        ("param-ttl-negative", json!({"ttl": -1})),
        ("param-ttl-too-big", json!({"ttl": 2_147_483_649_u64})),
        ("param-watchers-number", json!({"watchers": [1]})),
        (
            "param-update-key-garbage",
            json!({"updateKeys": ["not a multikey"]}),
        ),
        // A SHA-256 multihash, the value draft -01's own vector puts in
        // updateKeys: it decodes, and its 0x12 header has a multikey's
        // shape, but the codec names a hash.
        (
            "param-update-key-multihash",
            json!({"updateKeys": ["zQmeMeEWHojhqeqmXZsZYv9iTXMGjDmjyeP25gBuwVzwNEi"]}),
        ),
        // ed25519-pub (0xed 0x01) over 31 bytes: a code point that names
        // a length, with a key that length refutes.
        (
            "param-update-key-truncated",
            json!({"updateKeys": ["z2DQUyGhSM97QbmQM2buW84WmU3UoXeBuBMLrnGmrpuAYvm"]}),
        ),
        (
            "param-update-keys-string",
            json!({"updateKeys": u1.multikey()}),
        ),
    ] {
        let mut log = one.clone();
        log.update(parameters, devices, u1);
        push(&mut cases, name, &log, Some(ErrorKind::Parameter));
    }
    let keys = json!([u1.multikey()]);
    for (name, parameters) in [
        (
            "first-no-method",
            json!({"scid": "{SCID}", "updateKeys": keys}),
        ),
        (
            "first-no-scid",
            json!({"method": "did:webvh:1.0", "updateKeys": keys}),
        ),
        (
            "first-no-update-keys",
            json!({"method": "did:webvh:1.0", "scid": "{SCID}"}),
        ),
    ] {
        let log = Log::create_exactly(parameters, document(PLACEHOLDER_DID, devices), &time(0), u1);
        push(&mut cases, name, &log, Some(ErrorKind::Parameter));
    }
    let mut deactivated = one.clone();
    deactivated.update(json!({"deactivated": true, "updateKeys": []}), devices, u1);
    push(
        &mut cases,
        "deactivated",
        &deactivated,
        Some(ErrorKind::Deactivated),
    );

    // versionTime.
    for (name, first, second) in [
        ("time-equal", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        (
            "time-earlier",
            "2026-01-01T00:00:01Z",
            "2026-01-01T00:00:00Z",
        ),
        (
            "time-fraction",
            "2026-01-01T00:00:00.5Z",
            "2027-01-01T00:00:00Z",
        ),
        (
            "time-offset",
            "2026-01-01T00:00:00+00:00",
            "2027-01-01T00:00:00Z",
        ),
        (
            "time-february-30",
            "2026-02-30T00:00:00Z",
            "2027-01-01T00:00:00Z",
        ),
    ] {
        let mut log = Log::create(
            json!({"updateKeys": [u1.multikey()]}),
            document(PLACEHOLDER_DID, devices),
            first,
            u1,
        );
        let did = log.did();
        log.append(json!({}), document(&did, devices), second, u1);
        push(&mut cases, name, &log, Some(ErrorKind::VersionTime));
    }
    push(
        &mut cases,
        "time-far-future",
        &{
            let mut log = one.clone();
            let did = log.did();
            log.append(
                json!({}),
                document(&did, devices),
                "9999-12-31T23:59:59Z",
                u1,
            );
            log
        },
        None,
    );

    // Portability.
    let mut not_portable = one.clone();
    let did = not_portable.did().replace("example.com", "example.org");
    let mut state = document(&did, devices);
    state["alsoKnownAs"] = json!([one.did()]);
    not_portable.append(json!({}), state, &time(1), u1);
    push(
        &mut cases,
        "move-not-portable",
        &not_portable,
        Some(ErrorKind::Move),
    );
    push(
        &mut cases,
        "move-no-also-known-as",
        &mover(json!({}), false),
        Some(ErrorKind::Move),
    );
    push(
        &mut cases,
        "move-portable-off",
        &mover(json!({"portable": false}), true),
        Some(ErrorKind::Move),
    );

    // Encoding.
    let line_format = Some(ErrorKind::LineFormat);
    for (name, edit, refusal) in [
        (
            "no-final-lf",
            (|t: String| t.trim_end_matches('\n').to_owned()) as fn(String) -> String,
            line_format,
        ),
        ("crlf", |t| t.replace('\n', "\r\n"), line_format),
        ("blank-line", |t| t.replacen('\n', "\n\n", 1), line_format),
        ("leading-blank-line", |t| format!("\n{t}"), line_format),
        ("trailing-text", |t| format!("{t}{{}}"), line_format),
        ("empty", |_| String::new(), Some(ErrorKind::Empty)),
        (
            "duplicate-member",
            |t| t.replacen("{\"parameters\"", "{\"state\":{},\"parameters\"", 1),
            Some(ErrorKind::Json),
        ),
        (
            "noncharacter",
            |t| t.replacen("\"state\":{", "\"state\":{\"x\":\"\\uFFFF\",", 1),
            Some(ErrorKind::Json),
        ),
        (
            "lone-surrogate",
            |t| t.replacen("\"state\":{", "\"state\":{\"x\":\"\\uD800\",", 1),
            Some(ErrorKind::Json),
        ),
        (
            "not-json",
            |t| t.replacen('}', "", 1),
            Some(ErrorKind::Json),
        ),
    ] {
        cases.push(Case {
            name,
            credential: edited(&two, edit),
            refusal,
        });
    }
    let mut missing = one.clone();
    missing.entries[0]
        .as_object_mut()
        .expect("an object")
        .remove("versionTime");
    push(
        &mut cases,
        "missing-member",
        &missing,
        Some(ErrorKind::EntryShape),
    );
    cases.push(Case {
        name: "not-utf8",
        credential: {
            let mut c = two.credential();
            let at = c.did_log.len() - 3;
            c.did_log.insert(at, 0xe9);
            c
        },
        refusal: line_format,
    });
    cases.push(Case {
        name: "too-long",
        credential: DidWebvhCredential {
            did_log: vec![b' '; emls_didwebvh::MAX_LOG_LENGTH + 1],
            witness_file: Vec::new(),
        },
        refusal: Some(ErrorKind::TooLong),
    });

    // Witnesses.
    let witnesses = Some(ErrorKind::Witnesses);
    for (name, records) in [
        ("witness-one-approval", vec![(&wv[1], vec![w1])]),
        ("witness-same-twice", vec![(&wv[1], vec![w1, w1])]),
        ("witness-early-only", vec![(&wv[0], vec![w1, w2])]),
    ] {
        let mut log = witnessed.clone();
        let records: Vec<(&str, Vec<&Key>)> = records
            .iter()
            .map(|(v, w)| (v.as_str(), w.clone()))
            .collect();
        let borrowed: Vec<(&str, &[&Key])> =
            records.iter().map(|(v, w)| (*v, w.as_slice())).collect();
        log.witness(&borrowed);
        push(&mut cases, name, &log, witnesses);
    }
    let mut no_file = witnessed.clone();
    no_file.witness_file = Vec::new();
    push(&mut cases, "witness-file-missing", &no_file, witnesses);
    let mut old_list = list_change.clone();
    old_list.witness(&[(&lv[0], &[w1]), (&lv[2], &[w2])]);
    push(&mut cases, "witness-old-list-needed", &old_list, witnesses);
    let mut stranger_witness = witnessed.clone();
    stranger_witness.witness(&[(&wv[1], &[w1, stranger])]);
    push(&mut cases, "witness-stranger", &stranger_witness, witnesses);
    let mut unexpected = one.clone();
    unexpected.witness(&[(&one.version_ids()[0], &[w1])]);
    push(
        &mut cases,
        "witness-file-unexpected",
        &unexpected,
        Some(ErrorKind::WitnessFile),
    );
    let mut record_extra = head_proofs.clone();
    let mut file: Value = serde_json::from_slice(&record_extra.witness_file).expect("JSON");
    file[0]["note"] = "x".into();
    record_extra.witness_file = file.to_string().into_bytes();
    push(&mut cases, "witness-record-extra", &record_extra, None);
    let mut file_object = head_proofs.clone();
    file_object.witness_file = file[0].to_string().into_bytes();
    push(
        &mut cases,
        "witness-file-object",
        &file_object,
        Some(ErrorKind::WitnessFile),
    );
    for (name, parameter) in [
        (
            "witness-threshold-0",
            json!({"threshold": 0, "witnesses": [{"id": w1.did_key()}]}),
        ),
        (
            "witness-threshold-over",
            json!({"threshold": 2, "witnesses": [{"id": w1.did_key()}]}),
        ),
        (
            "witness-duplicate",
            json!({"threshold": 1, "witnesses": [{"id": w1.did_key()}, {"id": w1.did_key()}]}),
        ),
        (
            "witness-not-did-key",
            json!({"threshold": 1, "witnesses": [{"id": w1.multikey()}]}),
        ),
        (
            "witness-empty-list",
            json!({"threshold": 1, "witnesses": []}),
        ),
    ] {
        let log = Log::simple(json!({"witness": parameter}), devices, u1);
        push(&mut cases, name, &log, Some(ErrorKind::Parameter));
    }
    cases
}

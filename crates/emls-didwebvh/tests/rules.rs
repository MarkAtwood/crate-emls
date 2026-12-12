//! The draft's group rules on real groups, with a stand-in log verifier:
//! a test "log" is one line per entry, `scid version_id key,key...`, and
//! verifies if its SCID never changes and its version numbers count up
//! from 1. The rules see only what a real verifier reports, so this
//! exercises them without did:webvh's JSON and proofs.

extern crate alloc;

use alloc::collections::BTreeSet;

use emls::error::Check;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, LeafChange, NoPsks};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extension, ExtensionType, Extensions, ExternalSender,
    Lifetime, MlsMessage, MlsMessageBody, Proposal,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls::{Env, Error};
use emls_codec::Encode;
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_didwebvh::{
    CodePoints, DidWebvhCredential, DidWebvhHead, DidWebvhHeads, LogVerifier, VerifiedLog,
};
use emls_extensions::{
    APP_COMPONENTS, APP_DATA_UPDATE, AppDataDictionary, AppDataOperation, AppDataUpdate,
    ComponentsList, leaf_support,
};
use emls_test_vectors::TestRng;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The code points used.
const CP: CodePoints = CodePoints::DRAFT;

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// The stand-in verifier for the test log format.
#[derive(Debug)]
struct LineVerifier;

impl LogVerifier for LineVerifier {
    fn verify(
        &self,
        credential: &DidWebvhCredential,
    ) -> core::result::Result<VerifiedLog, emls::error::Refusal> {
        let text = core::str::from_utf8(&credential.did_log).map_err(|_| "not UTF-8")?;
        let mut log: Option<VerifiedLog> = None;
        for (i, line) in text.lines().enumerate() {
            let mut parts = line.split(' ');
            let (Some(scid), Some(version_id), Some(keys)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return Err("a malformed line".into());
            };
            if !version_id.starts_with(&format!("{}-", i + 1)) {
                return Err("version numbers do not count up".into());
            }
            let authorized_keys: BTreeSet<[u8; 32]> = keys
                .split(',')
                .map(|k| hex(k).try_into().map_err(|_| "a key is not 32 bytes"))
                .collect::<Result<_, _>>()?;
            let log = log.get_or_insert_with(|| VerifiedLog {
                scid: scid.to_owned(),
                version_ids: Vec::new(),
                did: format!("did:test:{scid}"),
                authorized_keys: BTreeSet::new(),
            });
            if log.scid != scid {
                return Err("the SCID changed".into());
            }
            log.version_ids.push(version_id.to_owned());
            log.authorized_keys = authorized_keys;
        }
        log.ok_or_else(|| "an empty log".into())
    }
}

/// The verifier.
static VERIFIER: LineVerifier = LineVerifier;

/// Decodes hex.
fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("test hex"))
        .collect()
}

/// Encodes hex.
fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A test log for `scid` whose entries authorize the key sets in
/// `versions`, in order; `tag` distinguishes forks.
fn log(scid: &str, tag: &str, versions: &[&[&[u8]]]) -> DidWebvhCredential {
    let mut did_log = String::new();
    for (i, keys) in versions.iter().enumerate() {
        let keys: Vec<String> = keys.iter().map(|k| to_hex(k)).collect();
        did_log.push_str(&format!("{scid} {}-{tag}{i} {}\n", i + 1, keys.join(",")));
    }
    DidWebvhCredential {
        did_log: did_log.into_bytes(),
        witness_file: Vec::new(),
    }
}

/// The registry with the credential registered.
fn registry() -> Registry {
    let mut registry = Registry::new();
    emls_didwebvh::register(&mut registry, CP, alloc::sync::Arc::new(LineVerifier), []);
    registry
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// Capabilities supporting the credential.
fn capabilities() -> Capabilities {
    Capabilities {
        credentials: vec![CP.credential_type],
        proposals: vec![APP_DATA_UPDATE],
        extensions: vec![emls_extensions::APP_DATA_DICTIONARY],
        ..Capabilities::default()
    }
}

/// The leaf extensions listing the heads component.
fn leaf_extensions() -> Extensions {
    Extensions(vec![
        leaf_support(&[CP.heads_component], &[]).expect("encodes"),
    ])
}

/// A group context dictionary naming the component and holding `record`.
fn context(record: &DidWebvhHeads) -> Extensions {
    let mut d = AppDataDictionary::default();
    d.0.insert(
        APP_COMPONENTS,
        ComponentsList(vec![CP.heads_component])
            .to_bytes()
            .expect("encodes"),
    );
    d.0.insert(CP.heads_component, record.to_bytes().expect("encodes"));
    Extensions(vec![d.to_extension().expect("encodes")])
}

/// An AppDataUpdate setting `heads`.
fn set_heads(heads: &[&DidWebvhCredential]) -> Proposal {
    let mut record = DidWebvhHeads::default();
    for c in heads {
        record.insert(VERIFIER.verify(c).expect("a test log").head());
    }
    Proposal::Other {
        proposal_type: APP_DATA_UPDATE,
        body: AppDataUpdate {
            component_id: CP.heads_component,
            op: AppDataOperation::Update(record.to_bytes().expect("encodes")),
        }
        .to_bytes()
        .expect("encodes"),
    }
}

/// A device: its signature key pair.
struct Device {
    /// The private key.
    sig: SignaturePrivateKey,
    /// The public key.
    public: Vec<u8>,
}

/// A new device key.
fn device(rng: &mut TestRng) -> Device {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    Device { sig, public }
}

/// A member.
struct Member {
    /// The group.
    group: Group,
    /// Its signature key.
    sig: SignaturePrivateKey,
}

impl Member {
    /// Commits `proposals` and merges, returning the commit and Welcome.
    fn commit(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        proposals: Vec<Proposal>,
    ) -> emls::Result<(MlsMessage, Option<MlsMessage>)> {
        let options = CommitOptions {
            proposals,
            force_path: false,
            ..CommitOptions::default()
        };
        let step = self.group.commit(env, rng, options, &NoPsks)?;
        let out = drive(
            step,
            env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &self.sig,
            },
        )?;
        let _ = self.group.merge(out.staged).expect("merges");
        Ok((out.message, out.welcome))
    }
}

/// A KeyPackage for `device` with `credential`.
fn key_package(
    env: &Env<'_>,
    rng: &mut TestRng,
    device: &Device,
    credential: Credential,
) -> NewKeyPackage {
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential,
            signature_key: device.public.clone(),
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: leaf_extensions(),
            extensions: Extensions::default(),
        },
    )
    .expect("starts");
    drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &device.sig,
        },
    )
    .expect("creates")
}

/// Creates a group for `device` with `credential` and context `extensions`.
fn create(
    env: &Env<'_>,
    rng: &mut TestRng,
    suite: CipherSuite,
    device: Device,
    credential: Credential,
    extensions: Extensions,
) -> emls::Result<Member> {
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"webvh".to_vec(),
            cipher_suite: suite,
            credential,
            signature_key: device.public.clone(),
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: leaf_extensions(),
            extensions,
            policy: Policy::default(),
        },
    )?;
    let group = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &device.sig,
        },
    )?
    .group;
    Ok(Member {
        group,
        sig: device.sig,
    })
}

/// Joins from a Welcome message.
fn join(
    env: &Env<'_>,
    welcome: MlsMessage,
    kp: &NewKeyPackage,
    sig: SignaturePrivateKey,
) -> emls::Result<Member> {
    let MlsMessageBody::Welcome(welcome) = welcome.body else {
        panic!("a Welcome message")
    };
    let group = Group::join(
        env,
        &welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )?
    .group;
    Ok(Member { group, sig })
}

/// The test setting: Alice's two devices under SCID "alice", and Bob.
struct World {
    /// Alice's first device.
    a1: Device,
    /// Alice's second device.
    a2: Device,
    /// Bob's device.
    b: Device,
}

/// Asserts that `result` failed with an add-on rule.
#[track_caller]
fn refused<T>(result: emls::Result<T>) -> emls::error::Refusal {
    match result {
        Err(Error::Check(Check::AddOnRule(reason))) => reason,
        Err(e) => panic!("refused with {e:?}, not an add-on rule"),
        Ok(_) => panic!("accepted"),
    }
}

/// Alice's first device creates the group, recording Alice's log.
fn alice_group(env: &Env<'_>, rng: &mut TestRng, w: &World, alice: &DidWebvhCredential) -> Member {
    let record = DidWebvhHeads {
        heads: vec![VERIFIER.verify(alice).expect("a test log").head()],
    };
    create(
        env,
        rng,
        SUITE,
        Device {
            sig: w.a1.sig.clone(),
            public: w.a1.public.clone(),
        },
        alice.to_credential(CP).expect("encodes"),
        context(&record),
    )
    .expect("creates")
}

/// The test world.
fn world(rng: &mut TestRng) -> World {
    World {
        a1: device(rng),
        a2: device(rng),
        b: device(rng),
    }
}

/// Adding Bob with his head recorded is accepted by the committer and by
/// Bob joining; adding him without it is refused, since the record must
/// hold exactly the expected heads.
#[test]
fn a_new_user_needs_a_recorded_head() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(1);
    let w = world(rng);
    let alice = log("alice", "a", &[&[&w.a1.public]]);
    let bob = log("bob", "b", &[&[&w.b.public]]);
    let mut a1 = alice_group(&env, rng, &w, &alice);
    let kp = key_package(&env, rng, &w.b, bob.to_credential(CP).expect("encodes"));
    let add = Proposal::Add(Box::new(kp.key_package.clone()));

    assert_eq!(
        refused(a1.commit(&env, rng, vec![add.clone()])),
        "did_webvh_heads does not hold the expected heads"
    );
    let (_, welcome) = a1
        .commit(&env, rng, vec![add, set_heads(&[&bob])])
        .expect("commits with Bob's head");
    let b = join(&env, welcome.expect("a Welcome"), &kp, w.b.sig.clone()).expect("Bob joins");
    let record = DidWebvhHeads::from_extensions(&b.group.state().context().extensions, CP)
        .expect("decodes")
        .expect("present");
    assert_eq!(record.heads.len(), 2);
}

/// Alice publishes version 2 dropping her second device. Recording it
/// without removing that device is refused (authorization); recording it
/// and removing the device together is accepted, and afterwards the old
/// log cannot bring the device back.
#[test]
fn a_revocation_removes_the_device_and_sticks() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(2);
    let w = world(rng);
    let v1 = log("alice", "a", &[&[&w.a1.public, &w.a2.public]]);
    let v2 = log(
        "alice",
        "a",
        &[&[&w.a1.public, &w.a2.public], &[&w.a1.public]],
    );
    let mut a1 = alice_group(&env, rng, &w, &v1);
    let kp = key_package(&env, rng, &w.a2, v1.to_credential(CP).expect("encodes"));
    a1.commit(
        &env,
        rng,
        vec![Proposal::Add(Box::new(kp.key_package.clone()))],
    )
    .expect("Alice's second device needs no new head");

    // The record cannot move to v2 without a leaf carrying v2: the
    // expected head stays v1.
    assert_eq!(
        refused(a1.commit(&env, rng, vec![set_heads(&[&v2])])),
        "did_webvh_heads does not hold the expected heads"
    );
    // A third device brings v2, which authorizes it and the first device
    // but no longer the second.
    let a3 = device(rng);
    let v2b = log(
        "alice",
        "a",
        &[&[&w.a1.public, &w.a2.public], &[&w.a1.public, &a3.public]],
    );
    let kp3 = key_package(&env, rng, &a3, v2b.to_credential(CP).expect("encodes"));
    let add3 = Proposal::Add(Box::new(kp3.key_package.clone()));
    assert_eq!(
        refused(a1.commit(&env, rng, vec![add3.clone(), set_heads(&[&v2b])])),
        "a did_webvh leaf whose key the recorded head does not authorize"
    );
    a1.commit(
        &env,
        rng,
        vec![add3, set_heads(&[&v2b]), Proposal::Remove(LeafIndex(1))],
    )
    .expect("raising the head and removing the revoked device together");

    let again = key_package(&env, rng, &w.a2, v1.to_credential(CP).expect("encodes"));
    assert_eq!(
        refused(a1.commit(&env, rng, vec![Proposal::Add(Box::new(again.key_package))])),
        "a did_webvh leaf whose key the recorded head does not authorize"
    );
}

/// Returns `base` with one more entry, `line`.
fn extend(base: &DidWebvhCredential, line: &str) -> DidWebvhCredential {
    DidWebvhCredential {
        did_log: [base.did_log.as_slice(), line.as_bytes(), b"\n"].concat(),
        witness_file: Vec::new(),
    }
}

/// Two logs of one SCID that fork at version 2 cannot both be in the
/// group: once one fork is recorded, a device carrying the other is
/// refused.
#[test]
fn forked_logs_are_refused() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(3);
    let w = world(rng);
    let a3 = device(rng);
    let v1 = log("alice", "a", &[&[&w.a1.public, &w.a2.public, &a3.public]]);
    let keys = format!(
        "{},{},{}",
        to_hex(&w.a1.public),
        to_hex(&w.a2.public),
        to_hex(&a3.public)
    );
    let fork_y = extend(&v1, &format!("alice 2-y {keys}"));
    let fork_x = extend(&v1, &format!("alice 2-x {keys}"));
    let mut a1 = alice_group(&env, rng, &w, &v1);
    let kp = key_package(&env, rng, &w.a2, fork_y.to_credential(CP).expect("encodes"));
    a1.commit(
        &env,
        rng,
        vec![
            Proposal::Add(Box::new(kp.key_package)),
            set_heads(&[&fork_y]),
        ],
    )
    .expect("a newer log that contains the recorded head");
    let kp3 = key_package(&env, rng, &a3, fork_x.to_credential(CP).expect("encodes"));
    assert_eq!(
        refused(a1.commit(&env, rng, vec![Proposal::Add(Box::new(kp3.key_package))])),
        "a did_webvh log that does not contain the recorded head"
    );
}

/// A credential whose log does not authorize the leaf's key is refused
/// when the KeyPackage carrying it is made.
#[test]
fn an_unauthorized_key_is_refused() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(4);
    let w = world(rng);
    // Bob's device presents a log that authorizes another key; creating
    // the KeyPackage already checks the leaf.
    let other = device(rng);
    let bob = log("bob", "b", &[&[&other.public]]);
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: bob.to_credential(CP).expect("encodes"),
            signature_key: w.b.public.clone(),
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: leaf_extensions(),
            extensions: Extensions::default(),
        },
    );
    let result = step.and_then(|s| {
        drive(
            s,
            &env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &w.b.sig,
            },
        )
    });
    assert!(
        matches!(
            result,
            Err(Error::Tree(emls::tree::TreeError::Rejected { ref reason, .. }))
                if *reason == "a did_webvh leaf's signature key is not authorized by its log"
        ),
        "{:?}",
        result.err()
    );
}

/// A group in a suite without Ed25519 cannot hold the credential: its
/// leaf's key is not an Ed25519 key, so the binding refuses it even
/// before the suite rule.
#[test]
fn a_non_ed25519_suite_is_refused() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(5);
    let p256 = RustCryptoProvider
        .suite(CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256)
        .expect("suite 2 is implemented");
    // The log "authorizes" the P-256 key's first 32 bytes; the suite rule
    // or the binding refuses it either way.
    let (sig, public) = p256.signature_key_pair(rng).expect("key generation");
    let alice = log("alice", "a", &[&[&public[..32]]]);
    let record = DidWebvhHeads {
        heads: vec![VERIFIER.verify(&alice).expect("a test log").head()],
    };
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"p256".to_vec(),
            cipher_suite: CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
            credential: alice.to_credential(CP).expect("encodes"),
            signature_key: public,
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: leaf_extensions(),
            extensions: context(&record),
            policy: Policy::default(),
        },
    );
    let result = step.and_then(|s| {
        drive(
            s,
            &env,
            rng,
            &KeySigner {
                ops: p256,
                key: &sig,
            },
        )
    });
    assert!(
        matches!(
            result,
            Err(Error::Check(Check::AddOnRule(_))
                | Error::Tree(emls::tree::TreeError::Rejected { .. }))
        ),
        "{result:?}"
    );
}

/// The record is never removed, and a group with `did_webvh` leaves must
/// carry it.
#[test]
fn the_record_cannot_be_removed_or_missing() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(6);
    let w = world(rng);
    let alice = log("alice", "a", &[&[&w.a1.public]]);
    let mut a1 = alice_group(&env, rng, &w, &alice);
    let remove = Proposal::Other {
        proposal_type: APP_DATA_UPDATE,
        body: AppDataUpdate {
            component_id: CP.heads_component,
            op: AppDataOperation::Remove,
        }
        .to_bytes()
        .expect("encodes"),
    };
    assert!(matches!(
        a1.commit(&env, rng, vec![remove]),
        Err(Error::Check(_))
    ));

    let carol = device(rng);
    let carol_log = log("carol", "c", &[&[&carol.public]]);
    let missing = create(
        &env,
        rng,
        SUITE,
        carol,
        carol_log.to_credential(CP).expect("encodes"),
        Extensions::default(),
    );
    assert!(
        matches!(missing, Err(Error::Check(Check::AddOnRule(_)))),
        "{:?}",
        missing.err()
    );
}

/// A `did_webvh` credential cannot be an external sender.
#[test]
fn an_external_sender_cannot_be_did_webvh() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(7);
    let w = world(rng);
    let alice = log("alice", "a", &[&[&w.a1.public]]);
    let record = DidWebvhHeads {
        heads: vec![VERIFIER.verify(&alice).expect("a test log").head()],
    };
    let mut extensions = context(&record);
    let senders = vec![ExternalSender {
        signature_key: w.b.public.clone(),
        credential: log("hub", "h", &[&[&w.b.public]])
            .to_credential(CP)
            .expect("encodes"),
    }];
    extensions.0.push(Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    });
    let result = create(
        &env,
        rng,
        SUITE,
        Device {
            sig: w.a1.sig.clone(),
            public: w.a1.public.clone(),
        },
        alice.to_credential(CP).expect("encodes"),
        extensions,
    );
    assert_eq!(
        refused(result),
        "a did_webvh credential in external_senders"
    );
}

/// The heads record and the credential round-trip, and the record's
/// decoder refuses unsorted entries.
#[test]
fn encodings_round_trip() {
    let c = DidWebvhCredential {
        did_log: b"line\n".to_vec(),
        witness_file: Vec::new(),
    };
    let credential = c.to_credential(CP).expect("encodes");
    assert_eq!(
        DidWebvhCredential::from_credential(&credential, CP).expect("decodes"),
        Some(c)
    );
    let head = |scid: &[u8]| DidWebvhHead {
        scid: scid.to_vec(),
        version_id: b"1-x".to_vec(),
        authorized_keys: vec![vec![1; 32]],
    };
    let sorted = DidWebvhHeads {
        heads: vec![head(b"a"), head(b"b")],
    };
    let bytes = sorted.to_bytes().expect("encodes");
    assert_eq!(
        DidWebvhHeads::decode_checked(&bytes).expect("decodes"),
        sorted
    );
    let unsorted = DidWebvhHeads {
        heads: vec![head(b"b"), head(b"a")],
    };
    assert!(DidWebvhHeads::decode_checked(&unsorted.to_bytes().expect("encodes")).is_err());
}

/// A device may replace its credential with one whose log extends its
/// own, and the other device follows; a credential with a forked log, a
/// different SCID is not a valid successor (§Successor Credentials), so
/// the committer refuses to send it.
#[test]
fn a_successor_credential_extends_the_log() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(9);
    let w = world(rng);
    let v1 = log("alice", "a", &[&[&w.a1.public, &w.a2.public]]);
    let keys = format!("{},{}", to_hex(&w.a1.public), to_hex(&w.a2.public));
    let v2 = extend(&v1, &format!("alice 2-a {keys}"));
    let mut a1 = alice_group(&env, rng, &w, &v1);
    let kp = key_package(&env, rng, &w.a2, v1.to_credential(CP).expect("encodes"));
    let (_, welcome) = a1
        .commit(
            &env,
            rng,
            vec![Proposal::Add(Box::new(kp.key_package.clone()))],
        )
        .expect("adds Alice's second device");
    let mut a2 = join(&env, welcome.expect("a Welcome"), &kp, w.a2.sig.clone()).expect("joins");

    let replace = |a1: &mut Member, rng: &mut TestRng, credential: Credential, heads| {
        let step = a1.group.commit(
            &env,
            rng,
            CommitOptions {
                proposals: heads,
                leaf: Some(LeafChange {
                    credential: Some(credential),
                    ..LeafChange::default()
                }),
                ..CommitOptions::default()
            },
            &NoPsks,
        )?;
        let out = drive(
            step,
            &env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &a1.sig,
            },
        )?;
        let _ = a1.group.merge(out.staged).expect("merges");
        Ok(out.message)
    };

    let message = replace(
        &mut a1,
        rng,
        v2.to_credential(CP).expect("encodes"),
        vec![set_heads(&[&v2])],
    )
    .expect("a successor that extends the log");
    let _ = a2
        .group
        .process(&env, &message, &NoPsks)
        .expect("the other device follows");
    assert_eq!(
        a2.group
            .state()
            .tree()
            .leaf(LeafIndex(0))
            .map(|l| &l.credential),
        Some(&v2.to_credential(CP).expect("encodes"))
    );

    let fork = extend(&v1, &format!("alice 2-x {keys}"));
    // Forks from v2 at version 2.
    assert_eq!(
        refused(replace(
            &mut a1,
            rng,
            fork.to_credential(CP).expect("encodes"),
            vec![set_heads(&[&fork])],
        )),
        "a did_webvh credential replaced by one whose log does not extend it"
    );
    let other = log("mallory", "m", &[&[&w.a1.public]]);
    assert_eq!(
        refused(replace(
            &mut a1,
            rng,
            other.to_credential(CP).expect("encodes"),
            vec![set_heads(&[&v2, &other])],
        )),
        "a did_webvh credential replaced by one with another SCID"
    );
    // No member here supports basic credentials, so the core refuses a
    // basic credential before the successor rule would.
    assert!(
        replace(
            &mut a1,
            rng,
            Credential::Basic {
                identity: b"alice".to_vec(),
            },
            Vec::new(),
        )
        .is_err()
    );
}

/// The time from which [`TimedVerifier`] refuses a log at version 1.
const EXPIRY: u64 = 100;

/// A verifier with a time rule: the test log format of [`LineVerifier`],
/// except that a log whose head is still version 1 is refused from
/// [`EXPIRY`] on. Without the caller's time, it has no rule.
#[derive(Debug)]
struct TimedVerifier;

impl LogVerifier for TimedVerifier {
    fn verify(
        &self,
        credential: &DidWebvhCredential,
    ) -> core::result::Result<VerifiedLog, emls::error::Refusal> {
        LineVerifier.verify(credential)
    }

    fn verify_at(
        &self,
        credential: &DidWebvhCredential,
        now: emls::Timestamp,
    ) -> core::result::Result<VerifiedLog, emls::error::Refusal> {
        let log = LineVerifier.verify(credential)?;
        if now >= EXPIRY && log.version_ids.len() == 1 {
            return Err("a version 1 log has expired".into());
        }
        Ok(log)
    }
}

/// The timed verifier.
static TIMED: TimedVerifier = TimedVerifier;

/// The verifier gets the caller's time wherever the rules verify a log:
/// checking a leaf, checking an epoch, and checking a successor. Each
/// time rule below refuses only at [`EXPIRY`], where that one check, and
/// no other, verifies a version 1 log.
#[test]
fn the_verifier_gets_the_callers_time() {
    let mut registry = Registry::new();
    emls_didwebvh::register(&mut registry, CP, alloc::sync::Arc::new(TimedVerifier), []);
    let at = |now| Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now,
    };
    let rng = &mut TestRng::new(10);
    let w = world(rng);
    let keys = format!("{},{}", to_hex(&w.a1.public), to_hex(&w.a2.public));
    let v1 = log("alice", "a", &[&[&w.a1.public, &w.a2.public]]);
    let v2 = extend(&v1, &format!("alice 2-a {keys}"));

    // A leaf: a KeyPackage carrying a version 1 log.
    let bob = log("bob", "b", &[&[&w.b.public]]);
    let step = create_key_package(
        &at(EXPIRY),
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: bob.to_credential(CP).expect("encodes"),
            signature_key: w.b.public.clone(),
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: leaf_extensions(),
            extensions: Extensions::default(),
        },
    )
    .expect("starts");
    let refusal = drive(
        step,
        &at(EXPIRY),
        rng,
        &KeySigner {
            ops: ops(),
            key: &w.b.sig,
        },
    )
    .expect_err("an expired leaf");
    assert!(
        format!("{refusal:?}").contains("a version 1 log has expired"),
        "{refusal:?}"
    );
    let _ = key_package(
        &at(EXPIRY - 1),
        rng,
        &w.b,
        bob.to_credential(CP).expect("encodes"),
    );

    // An epoch: a commit that adds no leaf and changes none still checks
    // the tree's version 1 log.
    let mut a1 = create(
        &at(1),
        rng,
        SUITE,
        Device {
            sig: w.a1.sig.clone(),
            public: w.a1.public.clone(),
        },
        v1.to_credential(CP).expect("encodes"),
        context(&DidWebvhHeads {
            heads: vec![TIMED.verify(&v1).expect("a test log").head()],
        }),
    )
    .expect("creates");
    assert_eq!(
        refused(a1.commit(&at(EXPIRY), rng, vec![set_heads(&[&v1])])),
        "a version 1 log has expired"
    );
    a1.commit(&at(EXPIRY - 1), rng, vec![set_heads(&[&v1])])
        .expect("an epoch before the expiry");

    // A successor: Alice's leaf moves from v1 to v2 by her commit's path,
    // so the new tree and the new leaf hold only v2, and only the
    // successor check verifies v1.
    let replace = |a1: &mut Member, rng: &mut TestRng, now| {
        let env = at(now);
        let step = a1.group.commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![set_heads(&[&v2])],
                leaf: Some(LeafChange {
                    credential: Some(v2.to_credential(CP).expect("encodes")),
                    ..LeafChange::default()
                }),
                ..CommitOptions::default()
            },
            &NoPsks,
        )?;
        drive(
            step,
            &env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &a1.sig,
            },
        )
    };
    assert_eq!(
        refused(replace(&mut a1, rng, EXPIRY)),
        "a version 1 log has expired"
    );
    let _ = replace(&mut a1, rng, EXPIRY - 1).expect("a successor before the expiry");
}

/// A binding validator that accepts every credential, `did_webvh` ones
/// included.
#[derive(Debug)]
struct AcceptBindings;

impl emls_extensions::multi::BindingValidator for AcceptBindings {
    fn supports(&self, _: emls::messages::CredentialType) -> bool {
        true
    }

    fn validate(
        &self,
        _: &Credential,
        _: &[u8],
        _: &emls::registry::LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        Ok(())
    }
}

/// A `did_webvh` credential bound in a multi-credential would escape the
/// group consistency rules, which see only a leaf's own credential, so
/// it is refused, even by an application whose binding validator would
/// accept it: in a leaf, when the KeyPackage is made, and in
/// `external_senders`, when the group is created.
#[test]
fn a_did_webvh_credential_cannot_be_bound_in_a_multi_credential() {
    use emls_extensions::multi::{CredentialBinding, MultiCredential, MultiKind};

    let mut registry = registry();
    emls_extensions::multi::register(
        &mut registry,
        alloc::sync::Arc::new(RustCryptoProvider),
        alloc::sync::Arc::new(AcceptBindings),
    );
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(8);
    let w = world(rng);
    let bob = log("bob", "b", &[&[&w.b.public]]);
    let multi = |kind| {
        let mut binding = CredentialBinding {
            cipher_suite: SUITE,
            credential: bob.to_credential(CP).expect("encodes"),
            credential_key: w.b.public.clone(),
            signature: Vec::new(),
        };
        let content = binding.sign_content(&w.b.public).expect("encodes");
        binding.signature = ops().sign(&w.b.sig, &content).expect("signs");
        MultiCredential {
            bindings: vec![binding],
        }
        .to_credential(kind)
        .expect("encodes")
    };
    for kind in [MultiKind::Multi, MultiKind::WeakMulti] {
        let credential = multi(kind);
        let mut capabilities = capabilities();
        capabilities.credentials.push(credential.credential_type());
        let result = create_key_package(
            &env,
            rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential,
                signature_key: w.b.public.clone(),
                capabilities,
                lifetime: MAX_LIFETIME,
                leaf_extensions: leaf_extensions(),
                extensions: Extensions::default(),
            },
        )
        .and_then(|s| {
            drive(
                s,
                &env,
                rng,
                &KeySigner {
                    ops: ops(),
                    key: &w.b.sig,
                },
            )
        });
        assert!(
            matches!(
                result,
                Err(Error::Tree(emls::tree::TreeError::Rejected { ref reason, .. }))
                    if *reason == "a did_webvh credential bound in a multi-credential"
            ),
            "{:?}",
            result.err()
        );
    }

    let alice = log("alice", "a", &[&[&w.a1.public]]);
    let record = DidWebvhHeads {
        heads: vec![VERIFIER.verify(&alice).expect("a test log").head()],
    };
    let mut extensions = context(&record);
    let senders = vec![ExternalSender {
        signature_key: w.b.public.clone(),
        credential: multi(MultiKind::Multi),
    }];
    extensions.0.push(Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    });
    let result = create(
        &env,
        rng,
        SUITE,
        Device {
            sig: w.a1.sig.clone(),
            public: w.a1.public.clone(),
        },
        alice.to_credential(CP).expect("encodes"),
        extensions,
    );
    assert_eq!(
        refused(result),
        "a did_webvh credential in external_senders"
    );
}

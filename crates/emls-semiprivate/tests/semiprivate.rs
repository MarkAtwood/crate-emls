//! Members and a hub exchanging SemiPrivateMessages: members send and
//! process proposals and commits in the wire format, a hub holding the
//! external receiver key reads and follows them, and tampering or a
//! missing key is refused.

use emls::error::Check;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks, Received};
use emls::hub::{HubGroup, Verdict};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, Signer, drive};
use emls::{Env, Error};
use emls_codec::{Encode, decode_exact};
use emls_crypto::{CryptoProvider, HpkePrivateKey, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_extensions::{
    APP_COMPONENTS, APP_DATA_UPDATE, AppDataDictionary, AppDataOperation, AppDataUpdate,
    ComponentsList, REQUIRED_WIRE_FORMATS, SUPPORTED_WIRE_FORMATS, WireFormats, leaf_support,
};
use emls_semiprivate::{
    APP_DATA_DICTIONARY, EXTERNAL_RECEIVERS_COMPONENT, ExternalReceiver, SemiPrivateMessage,
    WIRE_FORMAT, app_data_dictionary,
};
use emls_test_vectors::TestRng;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// A registry with the wire format and emls-extensions registered, with
/// the external_receivers component, as the crate recommends.
fn registry() -> Registry {
    let mut registry = Registry::new();
    emls_semiprivate::register(&mut registry);
    emls_extensions::register(
        &mut registry,
        [emls_semiprivate::component(Registry::new())],
    );
    registry
}

/// A commit by Bob, in the wire format, of an AppDataUpdate setting the
/// external receivers to `list`, an encoded list or not.
fn commit_receivers(
    env: &Env<'_>,
    rng: &mut TestRng,
    s: &Setup,
    list: Vec<u8>,
) -> Result<emls::group::CommitOutput, Error> {
    let update = AppDataUpdate {
        component_id: EXTERNAL_RECEIVERS_COMPONENT,
        op: AppDataOperation::Update(list),
    };
    let options = CommitOptions {
        proposals: vec![Proposal::Other {
            proposal_type: APP_DATA_UPDATE,
            body: update.to_bytes().expect("encodes"),
        }],
        wire_format: WIRE_FORMAT,
        ..CommitOptions::default()
    };
    let signer = KeySigner {
        ops: ops(),
        key: &s.bob_sig,
    };
    drive(s.bob.commit(env, rng, options, &NoPsks)?, env, rng, &signer)
}

/// Leaf extensions supporting what the group needs of a member: the
/// external_receivers component and the wire format.
fn leaf_extensions() -> Extensions {
    Extensions(vec![
        leaf_support(&[EXTERNAL_RECEIVERS_COMPONENT], &[]).expect("encodes"),
        WireFormats(vec![WIRE_FORMAT])
            .to_extension(SUPPORTED_WIRE_FORMATS)
            .expect("encodes"),
    ])
}

/// Leaf capabilities that admit `app_data_dictionary` and
/// `required_wire_formats` in the context, and AppDataUpdate proposals.
fn capabilities() -> Capabilities {
    Capabilities {
        extensions: vec![
            APP_DATA_DICTIONARY,
            REQUIRED_WIRE_FORMATS,
            SUPPORTED_WIRE_FORMATS,
        ],
        proposals: vec![APP_DATA_UPDATE],
        ..Capabilities::default()
    }
}

/// A basic credential for `name`.
fn credential(name: &str) -> Credential {
    Credential::Basic {
        identity: name.as_bytes().to_vec(),
    }
}

/// Alice and Bob in a group whose context lists `receivers`.
struct Setup {
    /// Alice, leaf 0.
    alice: Group,
    /// Bob, leaf 1.
    bob: Group,
    /// Bob's signature key.
    bob_sig: SignaturePrivateKey,
    /// A hub following the group.
    hub: HubGroup,
}

/// Builds the group: Alice creates it and adds Bob. Its context lists
/// `receivers`, if any, and requires the wire format if `require`.
fn setup(env: &Env<'_>, rng: &mut TestRng, receivers: &[ExternalReceiver], require: bool) -> Setup {
    let (alice_sig, alice_pub) = ops().signature_key_pair(rng).expect("key generation");
    let alice_signer = KeySigner {
        ops: ops(),
        key: &alice_sig,
    };
    let mut extensions = Extensions::default();
    if !receivers.is_empty() {
        extensions
            .0
            .push(app_data_dictionary(receivers).expect("encodes"));
    }
    if require {
        extensions.0.push(
            WireFormats(vec![WIRE_FORMAT])
                .to_extension(REQUIRED_WIRE_FORMATS)
                .expect("encodes"),
        );
    }
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"semi".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: alice_pub,
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: leaf_extensions(),
            extensions,
            policy: Policy::default(),
        },
    )
    .expect("starts");
    let mut alice = drive(step, env, rng, &alice_signer).expect("creates").group;

    let (bob_sig, bob_pub) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential("bob"),
            signature_key: bob_pub,
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: leaf_extensions(),
            extensions: Extensions::default(),
        },
    )
    .expect("starts");
    let kp = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &bob_sig,
        },
    )
    .expect("creates");
    let options = CommitOptions {
        proposals: vec![Proposal::Add(Box::new(kp.key_package.clone()))],
        ..CommitOptions::default()
    };
    let out = drive(
        alice.commit(env, rng, options, &NoPsks).expect("starts"),
        env,
        rng,
        &alice_signer,
    )
    .expect("commits");
    let _ = alice.merge(out.staged).expect("merges");
    let welcome = out.welcome.expect("an add produces a Welcome");
    let MlsMessageBody::Welcome(welcome) = &welcome.body else {
        panic!("a Welcome message")
    };
    let bob = Group::join(
        env,
        welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("joins")
    .group;

    let gi = drive(
        alice
            .frame_group_info(env, emls::group::RatchetTreeExtension::Included)
            .expect("frames"),
        env,
        rng,
        &alice_signer,
    )
    .expect("signs");
    let (hub, _) = HubGroup::from_group_info(env, &gi, None, Policy::default()).expect("follows");
    Setup {
        alice,
        bob,
        bob_sig,
        hub,
    }
}

/// An external receiver and its private key.
fn receiver(rng: &mut TestRng, name: &str) -> (ExternalReceiver, HpkePrivateKey) {
    let mut ikm = [0u8; 32];
    emls_crypto::RandomSource::fill(rng, &mut ikm).expect("random");
    let (private, public_key) = ops().kem_derive_key_pair(&ikm).expect("derives");
    (
        ExternalReceiver {
            public_key,
            credential: credential(name),
        },
        private,
    )
}

/// Bob's proposal in the wire format: a GroupContextExtensions that keeps
/// the context's extensions, which is valid for any group.
fn bob_proposal(env: &Env<'_>, rng: &mut TestRng, s: &mut Setup) -> MlsMessage {
    let proposal = Proposal::GroupContextExtensions(s.bob.state().context().extensions.clone());
    let unsigned = s
        .bob
        .frame_proposal(env, proposal, WIRE_FORMAT, b"aad".to_vec())
        .expect("frames");
    let signature = KeySigner {
        ops: ops(),
        key: &s.bob_sig,
    }
    .sign(&unsigned.request().content)
    .expect("signs");
    s.bob
        .send(env, rng, unsigned, signature, 4)
        .expect("sends")
        .message
}

/// A proposal in the wire format reaches Alice, who caches it, and a hub
/// with the receiver key, which reads it; without the key, or with another
/// key, the hub cannot read it.
#[test]
fn proposals_reach_members_and_receivers() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(1);
    let (r, key) = receiver(rng, "hub");
    let (_, other_key) = receiver(rng, "other");
    let mut s = setup(&env, rng, &[r], true);
    let message = bob_proposal(&env, rng, &mut s);
    assert!(
        matches!(message.body, MlsMessageBody::Other { wire_format, .. } if wire_format == WIRE_FORMAT)
    );
    let message: MlsMessage = registry
        .decode(&message.to_bytes().expect("encodes"))
        .expect("decodes");

    let (received, _) = s
        .alice
        .process(&env, &message, &NoPsks)
        .expect("Alice accepts");
    let Received::Proposal {
        reference, sender, ..
    } = received
    else {
        panic!("a proposal")
    };
    let staged = s
        .hub
        .validate_as(&env, &message, None, Some(key.as_bytes()))
        .expect("the hub reads it");
    assert!(matches!(
        staged.verdict,
        Verdict::Proposal { reference: ref r, sender: ref s, .. } if *r == reference && *s == sender
    ));
    assert_eq!(
        s.hub.validate(&env, &message, None).expect_err("no key"),
        Error::Check(Check::UnsupportedWireFormat)
    );
    assert!(matches!(
        s.hub
            .validate_as(&env, &message, None, Some(other_key.as_bytes()))
            .expect_err("wrong key"),
        Error::Check(Check::AddOnRule(_))
    ));
}

/// A commit in the wire format moves Alice and the hub to Bob's new epoch.
#[test]
fn commits_are_followed_by_members_and_receivers() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(2);
    let (r, key) = receiver(rng, "hub");
    let mut s = setup(&env, rng, &[r], true);
    let options = CommitOptions {
        wire_format: WIRE_FORMAT,
        ..CommitOptions::default()
    };
    let signer = KeySigner {
        ops: ops(),
        key: &s.bob_sig,
    };
    let out = drive(
        s.bob.commit(&env, rng, options, &NoPsks).expect("starts"),
        &env,
        rng,
        &signer,
    )
    .expect("commits");
    let staged = s
        .hub
        .validate_as(&env, &out.message, None, Some(key.as_bytes()))
        .expect("the hub reads it");
    assert!(matches!(staged.verdict, Verdict::Commit { epoch: 2, .. }));
    let _ = s.hub.apply(staged).expect("applies");
    let _ = s
        .alice
        .process(&env, &out.message, &NoPsks)
        .expect("Alice follows");
    let _ = s.bob.merge(out.staged).expect("merges");
    assert_eq!(s.alice.epoch_authenticator(), s.bob.epoch_authenticator());
    assert_eq!(s.hub.state().context(), s.alice.state().context());
}

/// A group with no external receivers cannot use the wire format: its
/// members neither send nor accept a SemiPrivateMessage.
#[test]
fn receiverless_groups_are_refused() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(3);
    let s = setup(&env, rng, &[], true);
    let options = CommitOptions {
        wire_format: WIRE_FORMAT,
        ..CommitOptions::default()
    };
    let signer = KeySigner {
        ops: ops(),
        key: &s.bob_sig,
    };
    let err = drive(
        s.bob.commit(&env, rng, options, &NoPsks).expect("starts"),
        &env,
        rng,
        &signer,
    )
    .expect_err("no receivers");
    assert!(matches!(err, Error::Check(Check::AddOnRule(_))), "{err:?}");

    // A member of the receiverless group refuses such a message too, made
    // here in a group of the same ID and epoch that has a receiver.
    let (r, _) = receiver(rng, "ds");
    let with = setup(&env, rng, &[r], true);
    let options = CommitOptions {
        wire_format: WIRE_FORMAT,
        ..CommitOptions::default()
    };
    let signer = KeySigner {
        ops: ops(),
        key: &with.bob_sig,
    };
    let out = drive(
        with.bob
            .commit(&env, rng, options, &NoPsks)
            .expect("starts"),
        &env,
        rng,
        &signer,
    )
    .expect("commits");
    let mut alice = s.alice;
    let err = alice
        .process(&env, &out.message, &NoPsks)
        .expect_err("no receivers");
    assert_eq!(
        err,
        Error::Check(Check::AddOnRule(
            "the group has no external receivers".into()
        ))
    );
}

/// A group whose context's external receivers list does not decode is
/// not created: it could never use the wire format.
#[test]
fn a_malformed_receivers_list_is_refused_when_the_group_is_made() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(11);
    let mut dictionary = AppDataDictionary::default();
    dictionary.0.insert(
        APP_COMPONENTS,
        ComponentsList(vec![EXTERNAL_RECEIVERS_COMPONENT])
            .to_bytes()
            .expect("encodes"),
    );
    dictionary
        .0
        .insert(EXTERNAL_RECEIVERS_COMPONENT, vec![0xff]);
    let (key, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"semi".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: public,
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: leaf_extensions(),
            extensions: Extensions(vec![dictionary.to_extension().expect("encodes")]),
            policy: Policy::default(),
        },
    )
    .expect("starts");
    let signer = KeySigner {
        ops: ops(),
        key: &key,
    };
    let err = drive(step, &env, rng, &signer).expect_err("the list is malformed");
    assert_eq!(
        err,
        Error::Check(Check::AddOnRule(
            "a malformed external_receivers list".into()
        ))
    );
}

/// Members replace the external receivers by an AppDataUpdate, revoking
/// one receiver and adding another: after the commit, which the old
/// receiver reads, the old key no longer reads the group's messages and
/// the new one does. A list that does not decode is refused.
#[test]
fn members_replace_the_receivers() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(12);
    let (old, old_key) = receiver(rng, "old hub");
    let (new, new_key) = receiver(rng, "new hub");
    let mut s = setup(&env, rng, &[old], true);

    assert_eq!(
        commit_receivers(&env, rng, &s, vec![0xff]).expect_err("malformed"),
        Error::Check(Check::AddOnRule(
            "a malformed external_receivers list".into()
        ))
    );

    let list = vec![new.clone()].to_bytes().expect("encodes");
    let out = commit_receivers(&env, rng, &s, list).expect("commits");
    let staged = s
        .hub
        .validate_as(&env, &out.message, None, Some(old_key.as_bytes()))
        .expect("the old receiver reads the commit that revokes it");
    let _ = s.hub.apply(staged).expect("applies");
    let _ = s
        .alice
        .process(&env, &out.message, &NoPsks)
        .expect("Alice follows");
    let _ = s.bob.merge(out.staged).expect("merges");
    assert_eq!(
        emls_semiprivate::external_receivers(s.alice.state().context(), &registry),
        Ok(vec![new])
    );

    let message = bob_proposal(&env, rng, &mut s);
    assert!(
        s.hub
            .validate_as(&env, &message, None, Some(old_key.as_bytes()))
            .is_err(),
        "the revoked key reads nothing"
    );
    s.hub
        .validate_as(&env, &message, None, Some(new_key.as_bytes()))
        .expect("the new receiver reads it");
}

/// A group with external receivers that does not require the wire format
/// cannot send in it.
#[test]
fn groups_must_require_the_wire_format() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(5);
    let (r, _) = receiver(rng, "ds");
    let s = setup(&env, rng, &[r], false);
    let options = CommitOptions {
        wire_format: WIRE_FORMAT,
        ..CommitOptions::default()
    };
    let signer = KeySigner {
        ops: ops(),
        key: &s.bob_sig,
    };
    let err = drive(
        s.bob.commit(&env, rng, options, &NoPsks).expect("starts"),
        &env,
        rng,
        &signer,
    )
    .expect_err("the group does not require the wire format");
    assert_eq!(
        err,
        Error::Check(Check::AddOnRule(
            "the group does not require mls_semiprivate_message".into()
        ))
    );
}

/// A message whose content hash, key list, ciphertext or content type was
/// changed is refused by members and by the hub; application data in
/// particular is never accepted in the wire format.
#[test]
fn tampering_is_refused() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(4);
    let (r, key) = receiver(rng, "hub");
    let mut s = setup(&env, rng, &[r], true);
    let message = bob_proposal(&env, rng, &mut s);
    let MlsMessageBody::Other { body, .. } = &message.body else {
        panic!("an add-on body")
    };
    let original: SemiPrivateMessage = decode_exact(body).expect("decodes");
    let tampers: [fn(&mut SemiPrivateMessage); 5] = [
        |m| m.content_type = emls::messages::ContentType::Application,
        |m| m.framed_content_tbs_hash[0] ^= 1,
        |m| m.partial_context_hash[0] ^= 1,
        |m| m.ciphertext[0] ^= 1,
        |m| m.keys_for_external_receivers[0].external_receiver_ref[0] ^= 1,
    ];
    for tamper in tampers {
        let mut m = original.clone();
        tamper(&mut m);
        let changed = MlsMessage {
            version: message.version,
            body: MlsMessageBody::Other {
                wire_format: WIRE_FORMAT,
                body: m.to_bytes().expect("encodes"),
            },
        };
        let before = s.alice.state().clone();
        assert!(s.alice.process(&env, &changed, &NoPsks).is_err());
        assert_eq!(s.alice.state(), &before);
        assert!(
            s.hub
                .validate_as(&env, &changed, None, Some(key.as_bytes()))
                .is_err()
        );
    }
}

/// A member that staged a commit in the wire format follows its echo
/// after a restart: staging consumed the commit's handshake key, and the
/// member reads the echo with the key it recorded.
#[test]
fn a_staged_commit_is_followed_from_its_echo() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(4);
    let (r, _) = receiver(rng, "hub");
    let mut s = setup(&env, rng, &[r], true);
    let options = CommitOptions {
        wire_format: WIRE_FORMAT,
        ..CommitOptions::default()
    };
    let signer = KeySigner {
        ops: ops(),
        key: &s.bob_sig,
    };
    let out = drive(
        s.bob.commit(&env, rng, options, &NoPsks).expect("starts"),
        &env,
        rng,
        &signer,
    )
    .expect("commits");
    let changes = s.bob.stage(&out.staged).expect("same epoch");
    assert!(!changes.is_empty());
    let parts = s.bob.state().to_parts().expect("encodes");
    let mut bob = Group::from_parts(parts.put.iter().map(|(k, v)| (k, v.as_slice())), &registry)
        .expect("rebuilds");
    let (received, _) = bob
        .process(&env, &out.message, &NoPsks)
        .expect("Bob follows his commit");
    assert!(matches!(received, Received::Commit { epoch: 2, .. }));
    let _ = s
        .alice
        .process(&env, &out.message, &NoPsks)
        .expect("Alice follows");
    assert_eq!(s.alice.epoch_authenticator(), bob.epoch_authenticator());
}

/// The handler protects a SemiPrivateMessage its own way, so a commit or
/// a proposal in the wire format refuses a caller-computed reuse guard,
/// which only a PrivateMessage carries; the same commit without one is
/// made.
#[test]
fn a_computed_reuse_guard_is_refused() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(9);
    let (r, _) = receiver(rng, "hub");
    let s = setup(&env, rng, &[r], true);
    let guard = emls::protect::ReuseGuard::new(|_, _| [0; 4]);
    let options = |reuse_guard| CommitOptions {
        wire_format: WIRE_FORMAT,
        reuse_guard,
        ..CommitOptions::default()
    };
    assert_eq!(
        s.bob
            .commit(&env, rng, options(Some(guard.clone())), &NoPsks)
            .map(|_| ()),
        Err(Error::Check(Check::UnsupportedWireFormat))
    );
    assert!(s.bob.commit(&env, rng, options(None), &NoPsks).is_ok());
    let unsigned = s
        .bob
        .frame_proposal(
            &env,
            Proposal::GroupContextExtensions(s.bob.state().context().extensions.clone()),
            WIRE_FORMAT,
            Vec::new(),
        )
        .expect("frames");
    assert_eq!(
        unsigned.with_reuse_guard(guard).map(|_| ()),
        Err(Error::Check(Check::UnsupportedWireFormat))
    );
}

/// A commit in the wire format that overtakes the proposal it names is
/// read by `missing_proposals`, which names that proposal, as for a
/// PrivateMessage; once the proposal arrives, the commit is processed.
#[test]
fn missing_proposals_reads_a_commit_in_the_wire_format() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(12);
    let (r, _) = receiver(rng, "hub");
    let mut s = setup(&env, rng, &[r], true);
    let proposal = bob_proposal(&env, rng, &mut s);
    let options = CommitOptions {
        wire_format: WIRE_FORMAT,
        ..CommitOptions::default()
    };
    let out = drive(
        s.bob.commit(&env, rng, options, &NoPsks).expect("starts"),
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &s.bob_sig,
        },
    )
    .expect("commits");
    assert_eq!(
        s.alice
            .missing_proposals(&env, &out.message)
            .expect("reads the commit")
            .len(),
        1
    );
    let _ = s
        .alice
        .process(&env, &proposal, &NoPsks)
        .expect("Alice caches the proposal");
    assert_eq!(
        s.alice
            .missing_proposals(&env, &out.message)
            .expect("reads"),
        []
    );
    let _ = s
        .alice
        .process(&env, &out.message, &NoPsks)
        .expect("Alice follows");
}

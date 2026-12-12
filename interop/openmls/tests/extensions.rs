//! draft-ietf-mls-extensions-11 between emls and OpenMLS (with its
//! `extensions-draft` feature): SelfRemove (§6.3), each side's committed
//! by the other by reference, and the exporter tree (§4.4), from which
//! both derive the same component secrets, and SafeEncryptWithLabel
//! (§4.2), each side opening the other's ciphertext.
//!
//! OpenMLS sends SelfRemoves only as PublicMessages, so its groups here
//! send handshakes in plaintext. emls skips KeyPackage lifetime checks,
//! since OpenMLS stamps lifetimes from its own clock.

use emls::Env;
use emls::group::{CommitOptions, Group, JoinInput, NoPsks, Received};
use emls::key_package::{KeyPackageParams, LifetimePolicy, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Content, Credential, Extensions, Lifetime, MlsMessage,
    MlsMessageBody, ProposalOrRef, WireFormat,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls_codec::Encode;
use emls_crypto::{CryptoProvider as _, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_extensions::{SELF_REMOVE, self_remove};
use emls_test_vectors::TestRng;
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage,
    MIXED_PLAINTEXT_WIRE_FORMAT_POLICY, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, OpenMlsProvider, ProcessedMessageContent,
    ProposalType, StagedWelcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tls_codec::{Deserialize as _, Serialize as _};

/// The cipher suite both sides use (RFC 9420 §17.1 suite 1).
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The same suite in OpenMLS's terms.
const OPENMLS_SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// A lifetime that never expires.
const FOREVER: Lifetime = Lifetime {
    not_before: 0,
    not_after: u64::MAX,
};

/// The emls registry, with mls-extensions.
fn registry() -> Registry {
    let mut registry = Registry::new();
    emls_extensions::register(&mut registry, []);
    registry
}

/// The emls suite operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// Converts an OpenMLS message to emls by its encoding.
fn to_emls(registry: &Registry, m: &MlsMessageOut) -> MlsMessage {
    registry
        .decode(&m.tls_serialize_detached().expect("OpenMLS encodes"))
        .expect("emls decodes OpenMLS's encoding")
}

/// Converts an emls message to OpenMLS by its encoding.
fn to_openmls(m: &MlsMessage) -> MlsMessageIn {
    MlsMessageIn::tls_deserialize_exact(m.to_bytes().expect("emls encodes"))
        .expect("OpenMLS decodes emls's encoding")
}

/// OpenMLS capabilities listing SelfRemove, the test's suite and basic
/// credentials.
///
/// The suite and credential type are named: OpenMLS 0.9 fills a list left
/// out with defaults, but 0.10 leaves it empty and then refuses the leaf.
fn openmls_capabilities() -> openmls::prelude::Capabilities {
    openmls::prelude::Capabilities::new(
        None,
        Some(&[OPENMLS_SUITE]),
        None,
        Some(&[ProposalType::SelfRemove]),
        Some(&[openmls::prelude::CredentialType::Basic]),
    )
}

/// An OpenMLS client.
struct Openmls {
    /// Crypto, randomness and storage.
    provider: OpenMlsRustCrypto,
    /// The signature key pair.
    signer: SignatureKeyPair,
    /// The credential and signature public key.
    credential: CredentialWithKey,
}

impl Openmls {
    /// A new OpenMLS client named `name`.
    fn new(name: &str) -> Self {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(OPENMLS_SUITE.signature_algorithm()).expect("keys");
        signer.store(provider.storage()).expect("stores");
        let credential = CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Self {
            provider,
            signer,
            credential,
        }
    }

    /// A KeyPackage whose leaf supports SelfRemove.
    fn key_package(&self) -> KeyPackage {
        KeyPackage::builder()
            .leaf_node_capabilities(openmls_capabilities())
            .build(
                OPENMLS_SUITE,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .expect("OpenMLS creates a KeyPackage")
            .key_package()
            .clone()
    }

    /// Processes a message: stores a proposal, merges a commit, and
    /// returns whether the group is still active.
    fn process(&self, group: &mut MlsGroup, m: &MlsMessage) -> bool {
        let protocol = to_openmls(m)
            .try_into_protocol_message()
            .expect("a protocol message");
        let processed = group
            .process_message(&self.provider, protocol)
            .expect("OpenMLS processes");
        match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(c) => group
                .merge_staged_commit(&self.provider, *c)
                .expect("OpenMLS merges"),
            ProcessedMessageContent::ProposalMessage(p) => group
                .store_pending_proposal(self.provider.storage(), *p)
                .expect("OpenMLS stores the proposal"),
            _ => panic!("expected a proposal or a commit"),
        }
        group.is_active()
    }
}

/// The emls member's group and signature key.
struct Emls {
    /// The group.
    group: Group,
    /// The signature key.
    sig: SignaturePrivateKey,
}

/// Asserts that the emls member and an OpenMLS member agree on the epoch.
#[track_caller]
fn agree(env: &Env<'_>, emls: &Emls, client: &Openmls, group: &MlsGroup) {
    assert_eq!(emls.group.state().epoch(), group.epoch().as_u64(), "epoch");
    assert_eq!(
        emls.group.epoch_authenticator(),
        group.epoch_authenticator().as_slice(),
        "epoch authenticator"
    );
    assert_eq!(
        emls.group
            .export(env, b"interop", b"ctx", 32)
            .expect("emls exports")
            .as_bytes(),
        group
            .export_secret(client.provider.crypto(), "interop", b"ctx", 32)
            .expect("OpenMLS exports")
            .as_slice(),
        "exporter"
    );
}

/// OpenMLS Alice creates a SelfRemove-capable group of herself, emls Bob
/// and OpenMLS Carol and Dave. Carol leaves by SelfRemove, which Bob
/// commits by reference; then Bob leaves by SelfRemove, which Alice
/// commits by reference. Each commit removes exactly the leaving member,
/// and the members that remain agree.
#[test]
fn self_removes_are_committed_both_ways() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(1);
    let alice = Openmls::new("alice");
    let carol = Openmls::new("carol");
    let dave = Openmls::new("dave");
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(OPENMLS_SUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .capabilities(openmls_capabilities())
        .build();
    let mut alice_group = MlsGroup::new(
        &alice.provider,
        &alice.signer,
        &config,
        alice.credential.clone(),
    )
    .expect("OpenMLS creates");

    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: Credential::Basic {
                identity: b"bob".to_vec(),
            },
            signature_key: public,
            capabilities: Capabilities {
                proposals: vec![SELF_REMOVE],
                ..Capabilities::default()
            },
            lifetime: FOREVER,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("starts");
    let bob_kp = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("creates a KeyPackage");
    let MlsMessageBodyIn::KeyPackage(bob_openmls_kp) = to_openmls(&MlsMessage {
        version: emls::messages::ProtocolVersion::MLS10,
        body: MlsMessageBody::KeyPackage(bob_kp.key_package.clone()),
    })
    .extract() else {
        panic!("a KeyPackage")
    };
    let bob_openmls_kp = bob_openmls_kp
        .validate(
            alice.provider.crypto(),
            openmls::prelude::ProtocolVersion::Mls10,
        )
        .expect("OpenMLS accepts Bob's KeyPackage");
    let (_, welcome, _) = alice_group
        .add_members(
            &alice.provider,
            &alice.signer,
            &[bob_openmls_kp, carol.key_package(), dave.key_package()],
        )
        .expect("OpenMLS adds");
    alice_group
        .merge_pending_commit(&alice.provider)
        .expect("merges");
    let welcome = to_emls(&registry, &welcome);
    let MlsMessageBody::Welcome(w) = &welcome.body else {
        panic!("a Welcome")
    };
    let policy = Policy {
        lifetime: LifetimePolicy::Skip,
        ..Policy::default()
    };
    let group = Group::join(
        &env,
        w,
        JoinInput {
            key_package: &bob_kp.key_package,
            private: &bob_kp.private,
            ratchet_tree: None,
            policy,
        },
        &NoPsks,
    )
    .expect("emls joins")
    .group;
    let mut bob = Emls { group, sig };
    let join_config = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let openmls_welcome = |client: &Openmls| {
        let MlsMessageBodyIn::Welcome(welcome) = to_openmls(&welcome).extract() else {
            panic!("a Welcome")
        };
        StagedWelcome::new_from_welcome(&client.provider, &join_config, welcome, None)
            .expect("OpenMLS stages the Welcome")
            .into_group(&client.provider)
            .expect("OpenMLS joins")
    };
    let mut carol_group = openmls_welcome(&carol);
    let mut dave_group = openmls_welcome(&dave);
    agree(&env, &bob, &alice, &alice_group);

    // Carol leaves; emls Bob commits her SelfRemove by reference.
    let carol_leaf = LeafIndex(carol_group.own_leaf_index().u32());
    let leave = to_emls(
        &registry,
        &carol_group
            .leave_group_via_self_remove(&carol.provider, &carol.signer)
            .expect("Carol proposes a SelfRemove"),
    );
    assert!(matches!(
        bob.group
            .process(&env, &leave, &NoPsks)
            .expect("emls accepts")
            .0,
        Received::Proposal { .. }
    ));
    assert!(alice.process(&mut alice_group, &leave));
    assert!(dave.process(&mut dave_group, &leave));
    let step = bob
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                include_cached: true,
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .expect("commit starts");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &bob.sig,
        },
    )
    .expect("commit completes");
    let _ = bob.group.merge(out.staged).expect("merges");
    assert!(alice.process(&mut alice_group, &out.message));
    assert!(dave.process(&mut dave_group, &out.message));
    assert!(
        !carol.process(&mut carol_group, &out.message),
        "Carol is out"
    );
    assert!(bob.group.state().tree().leaf(carol_leaf).is_none());
    agree(&env, &bob, &alice, &alice_group);
    agree(&env, &bob, &dave, &dave_group);

    // Bob leaves; OpenMLS Alice commits his SelfRemove by reference.
    let unsigned = bob
        .group
        .frame_proposal(&env, self_remove(), WireFormat::PUBLIC_MESSAGE, vec![])
        .expect("frames");
    let signature = ops()
        .sign(&bob.sig, &unsigned.request().content)
        .expect("signs");
    let leave = bob
        .group
        .send(&env, rng, unsigned, signature, 0)
        .expect("sends")
        .message;
    assert!(alice.process(&mut alice_group, &leave));
    assert!(dave.process(&mut dave_group, &leave));
    let (commit, _, _) = alice_group
        .commit_to_pending_proposals(&alice.provider, &alice.signer)
        .expect("OpenMLS commits");
    alice_group
        .merge_pending_commit(&alice.provider)
        .expect("merges");
    let commit = to_emls(&registry, &commit);
    let MlsMessageBody::PublicMessage(pm) = &commit.body else {
        panic!("a PublicMessage commit")
    };
    let Content::Commit(c) = &pm.content.content else {
        panic!("a commit")
    };
    assert!(matches!(c.proposals[..], [ProposalOrRef::Reference(_)]));
    assert!(c.path.is_some());
    assert!(dave.process(&mut dave_group, &commit));
    assert!(matches!(
        bob.group
            .process(&env, &commit, &NoPsks)
            .expect("emls accepts")
            .0,
        Received::Removed { .. }
    ));
    assert_eq!(
        alice_group.epoch_authenticator().as_slice(),
        dave_group.epoch_authenticator().as_slice()
    );
    assert_eq!(alice_group.members().count(), 2);
}

/// The exporter tree (§4.4): an emls member and OpenMLS members derive the
/// same secret for a component in each epoch they share.
#[test]
fn safe_exports_agree() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(2);
    let alice = Openmls::new("alice");
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(OPENMLS_SUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut alice_group = MlsGroup::new(
        &alice.provider,
        &alice.signer,
        &config,
        alice.credential.clone(),
    )
    .expect("OpenMLS creates");
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: Credential::Basic {
                identity: b"bob".to_vec(),
            },
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: FOREVER,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("starts");
    let bob_kp = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("creates a KeyPackage");
    let MlsMessageBodyIn::KeyPackage(kp) = to_openmls(&MlsMessage {
        version: emls::messages::ProtocolVersion::MLS10,
        body: MlsMessageBody::KeyPackage(bob_kp.key_package.clone()),
    })
    .extract() else {
        panic!("a KeyPackage")
    };
    let kp = kp
        .validate(
            alice.provider.crypto(),
            openmls::prelude::ProtocolVersion::Mls10,
        )
        .expect("OpenMLS accepts Bob's KeyPackage");
    let (_, welcome, _) = alice_group
        .add_members(&alice.provider, &alice.signer, &[kp])
        .expect("OpenMLS adds");
    alice_group
        .merge_pending_commit(&alice.provider)
        .expect("merges");
    let MlsMessageBody::Welcome(w) = to_emls(&registry, &welcome).body else {
        panic!("a Welcome")
    };
    let mut bob = Group::join(
        &env,
        &w,
        JoinInput {
            key_package: &bob_kp.key_package,
            private: &bob_kp.private,
            ratchet_tree: None,
            policy: Policy {
                lifetime: LifetimePolicy::Skip,
                ..Policy::default()
            },
        },
        &NoPsks,
    )
    .expect("emls joins")
    .group;
    for component in [0x0000, 0x8001, 0xffff] {
        let (ours, _) = bob
            .safe_export(&env, emls::messages::ComponentId(component))
            .expect("emls exports");
        let theirs = alice_group
            .safe_export_secret(alice.provider.crypto(), alice.provider.storage(), component)
            .expect("OpenMLS exports");
        assert_eq!(ours.as_bytes(), theirs.as_slice(), "{component:#06x}");
    }
}

/// SafeEncryptWithLabel and SafeDecryptWithLabel (§4.2): each side opens
/// a ciphertext the other sealed to its key for a component, and refuses
/// it for another component.
#[test]
#[cfg_attr(
    not(feature = "openmls-0-10"),
    ignore = "OpenMLS 0.9.2 builds ComponentOperationLabel with base_label \"Application\", \
              not draft-ietf-mls-extensions-11's \"MLS Component\" (OpenMLS #2291, fixed in 0.10)"
)]
fn safe_encryption_agrees() {
    const COMPONENT: u16 = 0x8000;
    const LABEL: &str = "interop";
    const CONTEXT: &[u8] = b"context";
    let rng = &mut TestRng::new(3);
    let crypto = OpenMlsRustCrypto::default();
    let (private, public) = ops()
        .kem_derive_key_pair(&[7; 32])
        .expect("emls derives a key pair");
    let context = |component_id| openmls::ciphersuite::SafeEncryptionContext {
        component_id,
        label: LABEL,
        context: CONTEXT,
    };

    let ours = emls_extensions::safe::safe_encrypt_with_label(
        ops(),
        &public,
        emls_extensions::ComponentId(COMPONENT),
        LABEL.as_bytes(),
        CONTEXT,
        b"from emls",
        rng,
    )
    .expect("emls seals");
    let ours = tls_codec::Deserialize::tls_deserialize_exact(ours.to_bytes().expect("encodes"))
        .expect("OpenMLS decodes emls's HpkeCiphertext");
    let open = |component_id| {
        openmls::ciphersuite::safe_decrypt_with_label(
            private.as_bytes(),
            &ours,
            OPENMLS_SUITE,
            context(component_id),
            crypto.crypto(),
        )
    };
    assert_eq!(
        open(COMPONENT).expect("OpenMLS opens emls's ciphertext"),
        b"from emls"
    );
    assert!(open(COMPONENT + 1).is_err(), "opens for another component");

    let theirs = openmls::ciphersuite::safe_encrypt_with_label(
        &public,
        b"from OpenMLS",
        OPENMLS_SUITE,
        context(COMPONENT),
        crypto.crypto(),
    )
    .expect("OpenMLS seals");
    let theirs = emls_codec::decode_exact(&theirs.tls_serialize_detached().expect("encodes"))
        .expect("emls decodes OpenMLS's HpkeCiphertext");
    let open = |component_id| {
        emls_extensions::safe::safe_decrypt_with_label(
            ops(),
            &private,
            emls_extensions::ComponentId(component_id),
            LABEL.as_bytes(),
            CONTEXT,
            &theirs,
        )
    };
    assert_eq!(
        open(COMPONENT).expect("emls opens OpenMLS's ciphertext"),
        b"from OpenMLS"
    );
    assert!(open(COMPONENT + 1).is_err(), "opens for another component");
}

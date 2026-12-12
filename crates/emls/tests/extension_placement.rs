//! RFC 9420 §17.3: a group context carries only extensions whose type may
//! appear in a GroupContext. emls refuses a known type where it does not
//! belong, RFC 9420's own (`application_id`, `ratchet_tree`,
//! `external_pub`) and add-on types whose handler declares where they may
//! appear, whether a member creates the group, frames or commits a
//! GroupContextExtensions proposal, or receives one, a commit or a group
//! context from a Welcome or GroupInfo. Types nobody declares stay
//! governed by capabilities alone.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;

use alloc::sync::Arc;
use common::{MAX_LIFETIME, Member, SUITE, create, credential, group_info, ops};
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks};
use emls::hub::HubGroup;
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, Extension, ExtensionMessages, ExtensionType, Extensions, MlsMessage,
    MlsMessageBody, Proposal, WireFormat,
};
use emls::registry::{ExtensionHandler, Registry};
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::{Check, Env, Error};
use emls_crypto::SignaturePrivateKey;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// An add-on extension type that the handler below declares for leaf
/// nodes only.
const LEAF_ONLY: ExtensionType = ExtensionType(0xff10);

/// Declares [`LEAF_ONLY`] a LeafNode extension.
#[derive(Debug)]
struct LeafOnly;

impl ExtensionHandler for LeafOnly {
    fn messages(&self) -> Option<ExtensionMessages> {
        Some(ExtensionMessages::LEAF_NODE)
    }
}

/// Declares [`LEAF_ONLY`] an extension of leaf nodes and group contexts.
#[derive(Debug)]
struct LeafOrGroup;

impl ExtensionHandler for LeafOrGroup {
    fn messages(&self) -> Option<ExtensionMessages> {
        Some(ExtensionMessages::LEAF_NODE.union(ExtensionMessages::GROUP_CONTEXT))
    }
}

/// A registry with `handler` registered for [`LEAF_ONLY`].
fn registry_with(handler: Arc<dyn ExtensionHandler>) -> Registry {
    let mut registry = Registry::new();
    registry.register_extension_handler(LEAF_ONLY, handler);
    registry
}

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// One extension of type `ty` with a one-byte body.
fn extensions(ty: ExtensionType) -> Extensions {
    Extensions(vec![Extension {
        extension_type: ty,
        extension_data: vec![0],
    }])
}

/// Capabilities that list [`LEAF_ONLY`], so that every member supports it.
fn capabilities() -> Capabilities {
    Capabilities {
        extensions: vec![LEAF_ONLY],
        ..Capabilities::default()
    }
}

/// Starts creating a group whose context carries `group_extensions`.
fn create_params(public: Vec<u8>, group_extensions: Extensions) -> CreateParams {
    CreateParams {
        group_id: b"placement".to_vec(),
        cipher_suite: SUITE,
        credential: credential("alice"),
        signature_key: public,
        capabilities: capabilities(),
        lifetime: MAX_LIFETIME,
        leaf_extensions: Extensions::default(),
        extensions: group_extensions,
        policy: Policy::default(),
    }
}

/// Creates Alice's group in `env`, its context carrying `group_extensions`
/// and her leaf listing [`LEAF_ONLY`].
fn create_alice(env: &Env<'_>, rng: &mut TestRng, group_extensions: Extensions) -> Member {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step =
        Group::create(env, rng, create_params(public, group_extensions)).expect("creation starts");
    let created = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("creation completes");
    let mut member = Member {
        group: created.group,
        sig,
        store: BTreeMap::new(),
    };
    member.persist(&created.changes, env.registry);
    member
}

/// A KeyPackage for Bob whose leaf lists [`LEAF_ONLY`].
fn bob_key_package(env: &Env<'_>, rng: &mut TestRng) -> (NewKeyPackage, SignaturePrivateKey) {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential("bob"),
            signature_key: public,
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("KeyPackage starts");
    let kp = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("KeyPackage completes");
    (kp, sig)
}

/// Has Alice, in `alice_env`, add Bob, and returns the Welcome and Bob's
/// KeyPackage.
fn add_bob(
    alice_env: &Env<'_>,
    rng: &mut TestRng,
    alice: &mut Member,
) -> (emls::messages::Welcome, NewKeyPackage) {
    let (bob, _) = bob_key_package(alice_env, rng);
    let (_, welcome) = common::commit(
        alice_env,
        rng,
        alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("an Add produces a Welcome").body else {
        panic!("expected a Welcome")
    };
    (welcome, bob)
}

/// Bob joins from `welcome` in `env`.
fn join(
    env: &Env<'_>,
    welcome: &emls::messages::Welcome,
    bob: &NewKeyPackage,
) -> emls::Result<Group> {
    Group::join(
        env,
        welcome,
        JoinInput {
            key_package: &bob.key_package,
            private: &bob.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .map(|joined| joined.group)
}

/// The placement error.
const MISPLACED: Error = Error::Check(Check::ExtensionPlacement);

/// OpenMLS #1830: a GroupContextExtensions proposal committed by value
/// cannot put RFC 9420's LeafNode and GroupInfo extensions into the group
/// context.
#[test]
fn group_context_refuses_leaf_and_group_info_extensions() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(9002);
    let alice = create(&env, rng, b"gce", "alice", Extensions::default());
    for ty in [
        ExtensionType::APPLICATION_ID,
        ExtensionType::RATCHET_TREE,
        ExtensionType::EXTERNAL_PUB,
    ] {
        let options = CommitOptions {
            proposals: vec![Proposal::GroupContextExtensions(extensions(ty))],
            ..CommitOptions::default()
        };
        let result = alice.group.commit(&env, rng, options, &NoPsks).map(|_| ());
        assert_eq!(
            result,
            Err(MISPLACED),
            "{ty:?} was accepted into the context"
        );
    }
}

/// A group cannot be created with such an extension, nor a
/// GroupContextExtensions proposal carrying one framed; a group context
/// extension stays allowed.
#[test]
fn senders_refuse_misplaced_extensions() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let alice = create(&env, rng, b"sender", "alice", Extensions::default());
    for ty in [
        ExtensionType::APPLICATION_ID,
        ExtensionType::RATCHET_TREE,
        ExtensionType::EXTERNAL_PUB,
    ] {
        let (_, public) = ops().signature_key_pair(rng).expect("key generation");
        let created = Group::create(&env, rng, create_params(public, extensions(ty))).map(|_| ());
        assert_eq!(created, Err(MISPLACED), "a group was created with {ty:?}");
        let framed = alice
            .group
            .frame_proposal(
                &env,
                Proposal::GroupContextExtensions(extensions(ty)),
                WireFormat::PUBLIC_MESSAGE,
                Vec::new(),
            )
            .map(|_| ());
        assert_eq!(framed, Err(MISPLACED), "a proposal with {ty:?} was framed");
    }
    let (_, hub_pub) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![emls::messages::ExternalSender {
        signature_key: hub_pub,
        credential: credential("hub"),
    }];
    let hubbed = create(
        &env,
        rng,
        b"hubbed",
        "alice",
        Extensions(vec![Extension {
            extension_type: ExtensionType::EXTERNAL_SENDERS,
            extension_data: emls_codec::Encode::to_bytes(&senders).expect("encodes"),
        }]),
    );
    let gi = group_info(&env, &hubbed, true);
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    let framed = hub
        .frame_proposal(
            &env,
            0,
            Proposal::GroupContextExtensions(extensions(ExtensionType::RATCHET_TREE)),
            Vec::new(),
        )
        .map(|_| ());
    assert_eq!(
        framed,
        Err(MISPLACED),
        "the hub framed a misplaced extension"
    );
    let required = Extensions(vec![Extension {
        extension_type: ExtensionType::REQUIRED_CAPABILITIES,
        extension_data: emls_codec::Encode::to_bytes(
            &emls::messages::RequiredCapabilities::default(),
        )
        .expect("encodes"),
    }]);
    alice
        .group
        .frame_proposal(
            &env,
            Proposal::GroupContextExtensions(required),
            WireFormat::PUBLIC_MESSAGE,
            Vec::new(),
        )
        .expect("required_capabilities belongs in a group context");
}

/// A handler's declaration decides for its type: declared for leaf nodes
/// only it is refused in a group context, declared for group contexts too
/// it is accepted, and without a handler it is unknown and accepted.
#[test]
fn handlers_declare_where_their_type_belongs() {
    let leaf_only = registry_with(Arc::new(LeafOnly));
    let leaf_or_group = registry_with(Arc::new(LeafOrGroup));
    let unknown = Registry::new();
    let rng = &mut TestRng::new(2);
    for (registry, accepted) in [
        (&leaf_only, false),
        (&leaf_or_group, true),
        (&unknown, true),
    ] {
        let env = env(registry);
        let (_, public) = ops().signature_key_pair(rng).expect("key generation");
        let created = Group::create(&env, rng, create_params(public, extensions(LEAF_ONLY)));
        assert_eq!(created.is_ok(), accepted, "{registry:?}");
        if !accepted {
            assert_eq!(created.map(|_| ()), Err(MISPLACED));
        }
    }
}

/// Alice, who has no handler for [`LEAF_ONLY`], adds Bob, who has one
/// declaring it a leaf extension; then she sends a GroupContextExtensions
/// proposal carrying it and commits one. Bob refuses both, and the group
/// context of a Welcome or GroupInfo that carries it.
#[test]
fn receivers_refuse_misplaced_extensions() {
    let alice_registry = Registry::new();
    let bob_registry = registry_with(Arc::new(LeafOnly));
    let alice_env = env(&alice_registry);
    let bob_env = env(&bob_registry);
    let rng = &mut TestRng::new(3);

    let mut alice = create_alice(&alice_env, rng, Extensions::default());
    let (welcome, bob_kp) = add_bob(&alice_env, rng, &mut alice);
    let mut bob = join(&bob_env, &welcome, &bob_kp).expect("Bob joins");
    let gi = group_info(&alice_env, &alice, true);
    let (hub, _) = HubGroup::from_group_info(&bob_env, &gi, None, Policy::default())
        .expect("a hub with the handler follows the group");

    let proposal = common::propose(
        &alice_env,
        rng,
        &mut alice,
        Proposal::GroupContextExtensions(extensions(LEAF_ONLY)),
    );
    let before = bob.state().clone();
    assert_eq!(
        bob.process(&bob_env, &proposal, &NoPsks).map(|_| ()),
        Err(MISPLACED)
    );
    assert_eq!(bob.state(), &before);
    assert_eq!(
        hub.validate(&bob_env, &proposal, None).map(|_| ()),
        Err(MISPLACED)
    );

    let (commit, _): (MlsMessage, _) = common::commit(
        &alice_env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::GroupContextExtensions(extensions(LEAF_ONLY))],
            include_cached: false,
            ..CommitOptions::default()
        },
    );
    assert_eq!(
        bob.process(&bob_env, &commit, &NoPsks).map(|_| ()),
        Err(MISPLACED)
    );
    assert_eq!(bob.state(), &before);
    assert_eq!(
        hub.validate(&bob_env, &commit, None).map(|_| ()),
        Err(MISPLACED)
    );

    let mut carol = create_alice(&alice_env, rng, extensions(LEAF_ONLY));
    let (welcome, bob_kp) = add_bob(&alice_env, rng, &mut carol);
    assert_eq!(
        join(&bob_env, &welcome, &bob_kp).map(|_| ()),
        Err(MISPLACED)
    );
    let gi = group_info(&alice_env, &carol, true);
    HubGroup::from_group_info(&alice_env, &gi, None, Policy::default())
        .map(|_| ())
        .expect("a hub without the handler follows the group");
    assert_eq!(
        HubGroup::from_group_info(&bob_env, &gi, None, Policy::default()).map(|_| ()),
        Err(MISPLACED)
    );
}

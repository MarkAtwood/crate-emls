//! Proposals across emls and mls-rs (RFC 9420 §12.1): every RFC proposal
//! type a member may send by reference, proposed by one side and committed
//! by the other; external proposals from each side's server role (§12.1.8),
//! with that role validating the other side's commits; GroupContextExtensions
//! carrying an extension of a type both register (§12.1.7, §13.4); a
//! custom proposal type both register (§13.2), with and without a path; and
//! leaf changes in Updates and commits. Every member agrees on the epoch
//! authenticator and an exported secret after every step.

mod common;

use common::*;
use emls::Env;
use emls::group::{CommitOptions, LeafChange, Received};
use emls::hub::{HubGroup, Verdict};
use emls::messages::{
    Credential, Extension, ExtensionType, Extensions, ExternalSender, MlsMessageBody, Proposal,
    ProposalType, RequiredCapabilities, WireFormat,
};
use emls::registry::{ProposalHandler, Registry};
use emls::state::Policy;
use emls::tree::{LeafIndex, PublicTree};
use emls_codec::Encode;
use emls_crypto::CryptoProvider as _;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use mls_rs::MlsMessage as MlsRsMessage;
use mls_rs::client_builder::MlsConfig;
use mls_rs::external_client::{ExternalClient, ExternalReceivedMessage};
use mls_rs::group::proposal::CustomProposal;
use mls_rs::identity::basic::BasicIdentityProvider;
use mls_rs::time::MlsTime;

/// A custom extension type both sides list in their capabilities, from the
/// private-use range (§17.3).
const CUSTOM_EXTENSION: u16 = 0xF0B1;
/// A custom leaf extension type both sides list in their capabilities.
const LEAF_EXTENSION: u16 = 0xF0C1;
/// A custom proposal type whose commits need no path.
const NOTE: u16 = 0xF0A1;
/// A custom proposal type whose commits need a path.
const PATH_NOTE: u16 = 0xF0A2;

/// An extension of `ty` with `data`.
fn extension(ty: u16, data: &[u8]) -> Extension {
    Extension {
        extension_type: ExtensionType(ty),
        extension_data: data.to_vec(),
    }
}

/// A `required_capabilities` extension requiring `extension_types`.
fn required(extension_types: &[u16]) -> Extension {
    Extension {
        extension_type: ExtensionType::REQUIRED_CAPABILITIES,
        extension_data: RequiredCapabilities {
            extension_types: extension_types.iter().map(|&t| ExtensionType(t)).collect(),
            proposal_types: vec![],
            credential_types: vec![],
        }
        .to_bytes()
        .expect("encodes"),
    }
}

/// An `external_senders` extension listing `senders`.
fn external_senders(senders: Vec<ExternalSender>) -> Extension {
    Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    }
}

/// The member's processing of a proposal, which must be cached.
#[track_caller]
fn cached(received: Received) {
    assert!(
        matches!(received, Received::Proposal { .. }),
        "expected a proposal, got {received:?}"
    );
}

/// The group context extensions of an mls-rs member, as emls reads them.
fn mls_rs_extensions<C: MlsConfig>(group: &mls_rs::Group<C>) -> Extensions {
    emls_codec::decode_exact(
        &mls_rs::mls_rs_codec::MlsEncode::mls_encode_to_vec(&group.context().extensions)
            .expect("mls-rs encodes"),
    )
    .expect("emls decodes")
}

/// Add, Remove, PreSharedKey and GroupContextExtensions travel by
/// reference both ways: mls-rs proposes an Add, a Remove and a
/// GroupContextExtensions that emls commits in one commit, and emls
/// proposes the same kinds that mls-rs commits. (`psk.rs` covers
/// PreSharedKey proposals by reference; `interop.rs` and
/// [`updates_and_leaf_changes_cross_sides`] cover Update.)
#[test]
fn proposals_by_reference_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(201);
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"by reference");
    let bob = mls_rs_client("bob");
    let carol = mls_rs_client("carol");
    let (_, welcome) =
        alice.commit_proposals(&env, rng, vec![mls_rs_add(&bob), mls_rs_add(&carol)]);
    let welcome = to_mls_rs(&welcome.expect("a Welcome"));
    let (mut bob_group, _) = bob.join_group(None, &welcome, mls_rs_now()).expect("joins");
    let (mut carol_group, _) = carol
        .join_group(None, &welcome, mls_rs_now())
        .expect("joins");
    agree(&[&alice, &bob_group, &carol_group]);

    // mls-rs proposes; emls commits by reference.
    let dave = mls_rs_client("dave");
    let dave_kp = dave
        .generate_key_package_message(Default::default(), Default::default(), mls_rs_now())
        .expect("KeyPackage");
    let gce = Extensions(vec![required(&[])]);
    let proposals = [
        bob_group
            .propose_add(dave_kp, vec![])
            .expect("proposes an Add"),
        bob_group
            .propose_remove(carol_group.current_member_index(), vec![])
            .expect("proposes a Remove"),
        bob_group
            .propose_group_context_extensions(to_mls_rs_extensions(&gce), vec![])
            .expect("proposes extensions"),
    ];
    for p in &proposals {
        cached(alice.process(&env, &to_emls(p)));
        carol_group
            .process_incoming_message(p.clone())
            .expect("caches");
    }
    let (commit, welcome) = alice.commit(&env, rng, CommitOptions::default());
    mls_rs_receive(&mut bob_group, &commit);
    assert!(removed(mls_rs_receive(&mut carol_group, &commit)));
    let (mut dave_group, _) = dave
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("joins");
    assert_eq!(alice.state().state().context().extensions, gce);
    agree(&[&alice, &bob_group, &dave_group]);

    // emls proposes; mls-rs commits by reference.
    let mut erin = Emls::new(rng, "erin");
    let erin_kp = erin.key_package(&env, rng);
    let proposals = [
        Proposal::Add(Box::new(erin_kp.key_package.clone())),
        Proposal::Remove(LeafIndex(dave_group.current_member_index())),
        Proposal::GroupContextExtensions(Extensions::default()),
    ];
    for p in proposals {
        let m = alice.propose(&env, rng, p, WireFormat::PUBLIC_MESSAGE);
        mls_rs_receive(&mut bob_group, &m);
        mls_rs_receive(&mut dave_group, &m);
    }
    let (commit, welcomes) = mls_rs_commit(&mut bob_group);
    alice.process(&env, &commit);
    assert!(removed(mls_rs_receive(&mut dave_group, &commit)));
    erin.join(&env, &welcomes[0], &erin_kp);
    assert_eq!(
        alice.state().state().context().extensions,
        Extensions::default()
    );
    agree(&[&alice, &erin, &bob_group]);
}

/// mls-rs's server role, `ExternalGroup`, sends proposals to emls members
/// as an external sender the group lists (§12.1.8), and follows the
/// group: it validates emls's commits and mls-rs's. emls commits its Add
/// by reference; mls-rs commits its Remove by reference.
#[test]
fn external_proposals_from_mls_rs_server() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(202);
    let (server_key, server_identity) = mls_rs_identity(&rustcrypto(), SUITE_1, "server");
    let sender = ExternalSender {
        signature_key: server_identity.signature_key.as_bytes().to_vec(),
        credential: Credential::Basic {
            identity: b"server".to_vec(),
        },
    };
    let mut alice = Emls::new(rng, "alice");
    alice.create_with(
        &env,
        rng,
        b"mls-rs server",
        Extensions(vec![external_senders(vec![sender])]),
    );
    let server = ExternalClient::builder()
        .crypto_provider(rustcrypto())
        .identity_provider(BasicIdentityProvider)
        .signer(server_key, server_identity)
        .build();
    let mut observed = server
        .observe_group(alice.group_info(&env, rng), None, mls_rs_now())
        .expect("mls-rs observes emls's group");

    let bob = mls_rs_client("bob");
    let (commit, welcome) = alice.commit_proposals(&env, rng, vec![mls_rs_add(&bob)]);
    let (mut bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("joins");
    assert!(matches!(
        observed.process_incoming_message(to_mls_rs(&commit)),
        Ok(ExternalReceivedMessage::Commit(_))
    ));
    agree(&[&alice, &bob_group]);

    // The server proposes an Add; emls commits it.
    let carol = mls_rs_client("carol");
    let carol_kp = carol
        .generate_key_package_message(Default::default(), Default::default(), mls_rs_now())
        .expect("KeyPackage");
    let proposal = observed.propose_add(carol_kp, vec![]).expect("proposes");
    cached(alice.process(&env, &to_emls(&proposal)));
    bob_group
        .process_incoming_message(proposal.clone())
        .expect("caches");
    let (commit, welcome) = alice.commit(&env, rng, CommitOptions::default());
    mls_rs_receive(&mut bob_group, &commit);
    assert!(matches!(
        observed.process_incoming_message(to_mls_rs(&commit)),
        Ok(ExternalReceivedMessage::Commit(_))
    ));
    let (mut carol_group, _) = carol
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("joins");
    agree(&[&alice, &bob_group, &carol_group]);

    // The server proposes a Remove; mls-rs commits it.
    let proposal = observed
        .propose_remove(alice.leaf(), vec![])
        .expect("proposes");
    cached(alice.process(&env, &to_emls(&proposal)));
    carol_group
        .process_incoming_message(proposal.clone())
        .expect("caches");
    bob_group
        .process_incoming_message(proposal)
        .expect("caches");
    let (commit, _) = mls_rs_commit(&mut bob_group);
    assert!(matches!(
        alice.process(&env, &commit),
        Received::Removed { .. }
    ));
    mls_rs_receive(&mut carol_group, &commit);
    assert!(matches!(
        observed.process_incoming_message(to_mls_rs(&commit)),
        Ok(ExternalReceivedMessage::Commit(_))
    ));
    agree(&[&bob_group, &carol_group]);
}

/// emls's server role, `HubGroup`, sends proposals to mls-rs members as an
/// external sender the group lists (§12.1.8), and follows the group: it
/// validates mls-rs's commits and emls's. mls-rs commits its Add by
/// reference; emls commits its Remove by reference.
#[test]
fn external_proposals_from_emls_hub() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(203);
    let ops = RustCryptoProvider.suite(SUITE_1).expect("suite 1");
    let (hub_key, hub_public) = ops.signature_key_pair(rng).expect("key generation");
    let sender = ExternalSender {
        signature_key: hub_public,
        credential: Credential::Basic {
            identity: b"hub".to_vec(),
        },
    };
    let alice = mls_rs_client("alice");
    let mut alice_group = alice
        .create_group(
            to_mls_rs_extensions(&Extensions(vec![external_senders(vec![sender])])),
            Default::default(),
            mls_rs_now(),
        )
        .expect("mls-rs creates");
    let mut bob = Emls::new(rng, "bob");
    let (bob_kp, bob_private) = bob.mls_rs_key_package(&env, rng);
    let out = alice_group
        .commit_builder()
        .add_member(bob_kp)
        .expect("adds emls")
        .commit_time(MlsTime::from(NOW))
        .build()
        .expect("commits");
    alice_group.apply_pending_commit().expect("merges");
    bob.join(&env, &to_emls(&out.welcome_messages[0]), &bob_private);
    agree(&[&bob, &alice_group]);

    let info = alice_group.group_info_message(true).expect("GroupInfo");
    let MlsMessageBody::GroupInfo(gi) = to_emls(&info).body else {
        panic!("expected a GroupInfo")
    };
    let (mut hub, _) =
        HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("the hub follows");
    let hub_propose = |hub: &HubGroup, env: &Env<'_>, proposal: Proposal| {
        let (framed, request) = hub
            .frame_proposal(env, 0, proposal, vec![])
            .expect("frames");
        let signature = ops.sign(&hub_key, &request.content).expect("signs");
        let m = hub
            .finish_proposal(env, framed, signature)
            .expect("finishes");
        let staged = hub.validate(env, &m, None).expect("valid");
        (m, staged)
    };

    // The hub proposes an Add; mls-rs commits it, and the hub follows.
    let carol = mls_rs_client("carol");
    let MlsMessageBody::KeyPackage(carol_kp) = mls_rs_key_package(&carol).body else {
        panic!("expected a KeyPackage")
    };
    let (proposal, staged) = hub_propose(&hub, &env, Proposal::Add(Box::new(carol_kp)));
    let _ = hub.apply(staged).expect("caches");
    cached(bob.process(&env, &proposal));
    mls_rs_receive(&mut alice_group, &proposal);
    let (commit, welcomes) = mls_rs_commit(&mut alice_group);
    let staged = hub
        .validate(&env, &commit, None)
        .expect("the hub accepts mls-rs's commit");
    assert!(matches!(staged.verdict, Verdict::Commit { .. }));
    let _ = hub.apply(staged).expect("applies");
    bob.process(&env, &commit);
    let (mut carol_group, _) = carol
        .join_group(None, &to_mls_rs(&welcomes[0]), mls_rs_now())
        .expect("joins");
    agree(&[&bob, &alice_group, &carol_group]);

    // The hub proposes a Remove; emls commits it, and the hub follows.
    let (proposal, staged) = hub_propose(
        &hub,
        &env,
        Proposal::Remove(LeafIndex(alice_group.current_member_index())),
    );
    let _ = hub.apply(staged).expect("caches");
    cached(bob.process(&env, &proposal));
    mls_rs_receive(&mut alice_group, &proposal);
    mls_rs_receive(&mut carol_group, &proposal);
    let (commit, _) = bob.commit(&env, rng, CommitOptions::default());
    let staged = hub
        .validate(&env, &commit, None)
        .expect("the hub accepts emls's commit");
    let _ = hub.apply(staged).expect("applies");
    assert!(removed(mls_rs_receive(&mut alice_group, &commit)));
    mls_rs_receive(&mut carol_group, &commit);
    assert_eq!(hub.state().epoch(), bob.state().state().epoch());
    agree(&[&bob, &carol_group]);
}

/// GroupContextExtensions carry an extension of a private-use type both
/// sides list in their capabilities, and `required_capabilities` requiring
/// it (§12.1.7, §11.1): emls sets it, mls-rs proposes a new value that
/// emls commits by reference, and mls-rs commits another by value. While
/// it is required, both sides refuse to add a client that does not list
/// it (§12.2).
#[test]
fn group_context_extensions_with_a_custom_extension() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(204);
    let options = MlsRsOptions {
        extension_types: vec![CUSTOM_EXTENSION],
        ..MlsRsOptions::default()
    };
    let mut alice = Emls::new(rng, "alice");
    alice.capabilities.extensions = vec![ExtensionType(CUSTOM_EXTENSION)];
    alice.create(&env, rng, b"custom extension");
    let bob = mls_rs_client_with(rustcrypto(), "bob", &options);
    let (_, welcome) = alice.commit_proposals(&env, rng, vec![mls_rs_add(&bob)]);
    let (mut bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("joins");

    // emls sets the extension and requires it.
    let v1 = Extensions(vec![
        extension(CUSTOM_EXTENSION, b"v1"),
        required(&[CUSTOM_EXTENSION]),
    ]);
    let (commit, _) = alice.commit_proposals(
        &env,
        rng,
        vec![Proposal::GroupContextExtensions(v1.clone())],
    );
    mls_rs_receive(&mut bob_group, &commit);
    assert_eq!(mls_rs_extensions(&bob_group), v1);
    agree(&[&alice, &bob_group]);

    // Neither side adds a client lacking the required extension.
    let plain = mls_rs_client("plain");
    let refused = alice
        .group()
        .commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![mls_rs_add(&plain)],
                ..CommitOptions::default()
            },
            &emls::group::NoPsks,
        )
        .is_err();
    assert!(refused, "emls refuses the Add");
    let plain_kp = plain
        .generate_key_package_message(Default::default(), Default::default(), mls_rs_now())
        .expect("KeyPackage");
    let attempt = bob_group
        .commit_builder()
        .add_member(plain_kp)
        .and_then(|b| b.build());
    assert!(attempt.is_err(), "mls-rs refuses the Add");

    // mls-rs proposes a new value; emls commits it by reference.
    let v2 = Extensions(vec![
        extension(CUSTOM_EXTENSION, b"v2"),
        required(&[CUSTOM_EXTENSION]),
    ]);
    let proposal = bob_group
        .propose_group_context_extensions(to_mls_rs_extensions(&v2), vec![])
        .expect("proposes");
    cached(alice.process(&env, &to_emls(&proposal)));
    let (commit, _) = alice.commit(&env, rng, CommitOptions::default());
    mls_rs_receive(&mut bob_group, &commit);
    assert_eq!(mls_rs_extensions(&bob_group), v2);
    agree(&[&alice, &bob_group]);

    // mls-rs commits another by value, no longer requiring it.
    let v3 = Extensions(vec![extension(CUSTOM_EXTENSION, b"v3")]);
    let out = bob_group
        .commit_builder()
        .set_group_context_ext(to_mls_rs_extensions(&v3))
        .expect("sets extensions")
        .build()
        .expect("commits");
    bob_group.apply_pending_commit().expect("merges");
    alice.process(&env, &to_emls(&out.commit_message));
    assert_eq!(alice.state().state().context().extensions, v3);
    agree(&[&alice, &bob_group]);
}

/// The emls handler of the custom proposal types: any body, applied as a
/// no-op, with or without a path.
#[derive(Debug)]
struct Note {
    /// Whether a commit carrying it needs a path.
    path: bool,
}

impl ProposalHandler for Note {
    fn requires_path(&self) -> bool {
        self.path
    }

    fn validate(
        &self,
        _: emls::messages::Sender,
        _: &[u8],
        _: &emls::messages::GroupContext,
        _: &PublicTree,
    ) -> emls::Result<()> {
        Ok(())
    }

    fn apply(
        &self,
        _: emls::messages::Sender,
        _: &[u8],
        _: &mut PublicTree,
        _: &mut Extensions,
    ) -> emls::Result<()> {
        Ok(())
    }
}

/// A registry knowing both custom proposal types. mls-rs encodes a custom
/// proposal's body as `opaque data<V>`.
fn custom_registry() -> Registry {
    let mut registry = Registry::new();
    for (ty, path) in [(NOTE, false), (PATH_NOTE, true)] {
        registry.register_proposal(ProposalType(ty), |r| {
            <Vec<u8> as emls_codec::Decode>::decode(r).map(|_| ())
        });
        registry.register_proposal_handler(ProposalType(ty), std::sync::Arc::new(Note { path }));
    }
    registry
}

/// The emls form of a custom proposal carrying `data`.
fn note(ty: u16, data: &[u8]) -> Proposal {
    Proposal::Other {
        proposal_type: ProposalType(ty),
        body: data.to_vec().to_bytes().expect("encodes"),
    }
}

/// A custom proposal type both sides register (§13.2), one whose commits
/// need no path and one whose commits need one, travels both ways: by
/// reference, mls-rs's proposal committed by emls without a path and
/// emls's committed by mls-rs with one; and by value, emls committing one
/// without a path and mls-rs one with a path.
#[test]
fn custom_proposals_both_ways() {
    let registry = custom_registry();
    let env = env(&registry);
    let rng = &mut TestRng::new(205);
    let options = MlsRsOptions {
        custom_proposals: vec![NOTE, PATH_NOTE],
        custom_proposals_requiring_path: vec![PATH_NOTE],
        ..MlsRsOptions::default()
    };
    let mut alice = Emls::new(rng, "alice");
    alice.capabilities.proposals = vec![ProposalType(NOTE), ProposalType(PATH_NOTE)];
    alice.create(&env, rng, b"custom proposals");
    let bob = mls_rs_client_with(rustcrypto(), "bob", &options);
    let (_, welcome) = alice.commit_proposals(&env, rng, vec![mls_rs_add(&bob)]);
    let (mut bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("joins");
    agree(&[&alice, &bob_group]);
    let pathless = || CommitOptions {
        force_path: false,
        ..CommitOptions::default()
    };

    // mls-rs proposes; emls commits by reference without a path.
    let proposal = bob_group
        .propose_custom(
            CustomProposal::new(NOTE.into(), b"from mls-rs".to_vec()),
            vec![],
        )
        .expect("proposes");
    cached(alice.process(&env, &to_emls_with(&registry, &proposal)));
    let (commit, _) = alice.commit(&env, rng, pathless());
    assert!(!has_path(&commit));
    mls_rs_receive(&mut bob_group, &commit);
    agree(&[&alice, &bob_group]);

    // emls proposes; mls-rs commits by reference, with a path.
    let m = alice.propose(
        &env,
        rng,
        note(PATH_NOTE, b"from emls"),
        WireFormat::PUBLIC_MESSAGE,
    );
    mls_rs_receive(&mut bob_group, &m);
    let (commit, _) = mls_rs_commit(&mut bob_group);
    assert!(has_path(&commit));
    alice.process(&env, &commit);
    agree(&[&alice, &bob_group]);

    // emls commits one by value without a path.
    let (commit, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![note(NOTE, b"by value")],
            ..pathless()
        },
    );
    assert!(!has_path(&commit));
    mls_rs_receive(&mut bob_group, &commit);
    agree(&[&alice, &bob_group]);

    // mls-rs commits one by value with a path.
    let out = bob_group
        .commit_builder()
        .custom_proposal(CustomProposal::new(PATH_NOTE.into(), b"by value".to_vec()))
        .build()
        .expect("commits");
    bob_group.apply_pending_commit().expect("merges");
    let commit = to_emls_with(&registry, &out.commit_message);
    assert!(has_path(&commit));
    alice.process(&env, &commit);
    agree(&[&alice, &bob_group]);
}

/// Leaf changes cross sides: emls's Updates, as a PublicMessage and as a
/// PrivateMessage, one adding a leaf extension, are committed by mls-rs;
/// mls-rs's Update is committed by emls; mls-rs changes its leaf's
/// extensions in its own commit (`set_leaf_node_extensions`) and emls
/// changes its leaf's in its own; the trees agree throughout.
#[test]
fn updates_and_leaf_changes_cross_sides() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(206);
    let options = MlsRsOptions {
        extension_types: vec![LEAF_EXTENSION],
        ..MlsRsOptions::default()
    };
    let mut alice = Emls::new(rng, "alice");
    alice.capabilities.extensions = vec![ExtensionType(LEAF_EXTENSION)];
    alice.create(&env, rng, b"leaf changes");
    let bob = mls_rs_client_with(rustcrypto(), "bob", &options);
    let (_, welcome) = alice.commit_proposals(&env, rng, vec![mls_rs_add(&bob)]);
    let (mut bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("joins");
    agree(&[&alice, &bob_group]);

    // emls Updates, committed by mls-rs.
    for (wire_format, change) in [
        (WireFormat::PUBLIC_MESSAGE, LeafChange::default()),
        (
            WireFormat::PRIVATE_MESSAGE,
            LeafChange {
                extensions: Some(Extensions(vec![extension(LEAF_EXTENSION, b"emls")])),
                ..LeafChange::default()
            },
        ),
    ] {
        let update = alice.propose_update(&env, rng, change, wire_format);
        mls_rs_receive(&mut bob_group, &update);
        let (commit, _) = mls_rs_commit(&mut bob_group);
        alice.process(&env, &commit);
        agree(&[&alice, &bob_group]);
    }
    let leaf = alice
        .state()
        .state()
        .tree()
        .leaf(alice.state().own_leaf())
        .expect("own leaf");
    assert_eq!(
        leaf.extensions.get(ExtensionType(LEAF_EXTENSION)),
        Some(&b"emls"[..])
    );

    // An mls-rs Update, committed by emls.
    let update: MlsRsMessage = bob_group.propose_update(vec![]).expect("proposes");
    cached(alice.process(&env, &to_emls(&update)));
    let (commit, _) = alice.commit(&env, rng, CommitOptions::default());
    mls_rs_receive(&mut bob_group, &commit);
    agree(&[&alice, &bob_group]);

    // mls-rs changes its leaf's extensions in its commit.
    let out = bob_group
        .commit_builder()
        .set_leaf_node_extensions(to_mls_rs_extensions(&Extensions(vec![extension(
            LEAF_EXTENSION,
            b"mls-rs",
        )])))
        .build()
        .expect("commits");
    bob_group.apply_pending_commit().expect("merges");
    alice.process(&env, &to_emls(&out.commit_message));
    let leaf = alice
        .state()
        .state()
        .tree()
        .leaf(LeafIndex(bob_group.current_member_index()))
        .expect("mls-rs's leaf");
    assert_eq!(
        leaf.extensions.get(ExtensionType(LEAF_EXTENSION)),
        Some(&b"mls-rs"[..])
    );
    agree(&[&alice, &bob_group]);

    // emls changes its leaf's extensions in its commit.
    let (commit, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            leaf: Some(LeafChange {
                extensions: Some(Extensions::default()),
                ..LeafChange::default()
            }),
            ..CommitOptions::default()
        },
    );
    mls_rs_receive(&mut bob_group, &commit);
    agree(&[&alice, &bob_group]);
}

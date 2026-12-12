//! A hub follows a group without its keys: it validates every handshake
//! the members exchange with the same rules they apply, sends proposals as
//! an external sender, refuses what the members would refuse, persists
//! nothing for a rejected message, and rebuilds from its parts alone.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{Member, commit, create, credential, deliver, group_info, key_package, ops};
use emls::group::CommittedProposal;
use emls::group::{CommitOptions, JoinInput, LeafChange, NoPsks, Received};
use emls::hub::{HubGroup, Verdict};
use emls::messages::{
    Content, Extension, ExtensionType, Extensions, ExternalSender, FramedContent,
    FramedContentAuthData, GroupInfo, MlsMessage, MlsMessageBody, Proposal, ProtocolVersion,
    PublicMessage, ReInit, Sender, WireFormat,
};
use emls::protect::signature_content;
use emls::registry::Registry;
use emls::state::{PartKey, Policy};
use emls::step::{KeySigner, drive};
use emls::tree::{LeafIndex, TreeError};
use emls::{Check, Env, Error};
use emls_codec::Encode;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// A hub and its store of persisted parts.
struct Hub {
    /// The followed group.
    group: HubGroup,
    /// What the hub has persisted.
    store: BTreeMap<PartKey, Vec<u8>>,
}

impl Hub {
    /// Validates and applies `message`, persists the changes, and checks
    /// that the store rebuilds the hub's state.
    fn accept(&mut self, env: &Env<'_>, message: &MlsMessage, info: Option<&GroupInfo>) -> Verdict {
        let staged = self
            .group
            .validate(env, message, info)
            .expect("the hub accepts the message");
        let verdict = staged.verdict.clone();
        let changes = self.group.apply(staged).expect("the state has not moved");
        changes.apply_to(&mut self.store);
        let rebuilt = HubGroup::from_parts(
            self.store.iter().map(|(k, v)| (k, v.as_slice())),
            env.registry,
        )
        .expect("the store rebuilds");
        assert_eq!(rebuilt, self.group);
        verdict
    }
}

/// The scenario described in the module documentation.
#[test]
fn hub_follows_a_group() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(5);
    let (hub_sig, hub_pub) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![ExternalSender {
        signature_key: hub_pub,
        credential: credential("hub"),
    }];
    let extensions = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    }]);
    let mut alice = create(&env, rng, b"hubbed", "alice", extensions);

    let gi = group_info(&env, &alice, true);
    let (group, changes) =
        HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    let mut hub = Hub {
        group,
        store: BTreeMap::new(),
    };
    changes.apply_to(&mut hub.store);

    // Alice adds Bob and Carol; the hub sees the commit and the new GroupInfo.
    let (bob_kp, bob_sig) = key_package(&env, rng, "bob");
    let (carol_kp, carol_sig) = key_package(&env, rng, "carol");
    let (m, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![
                Proposal::Add(Box::new(bob_kp.key_package.clone())),
                Proposal::Add(Box::new(carol_kp.key_package.clone())),
            ],
            ..CommitOptions::default()
        },
    );
    let gi = group_info(&env, &alice, false);
    let verdict = hub.accept(&env, &m, Some(&gi));
    let Verdict::Commit {
        epoch: got_epoch,
        committer: got_committer,
        external: got_external,
        authenticated_data: got_authenticated_data,
        added: got_added,
        removed: got_removed,
        proposals: got_proposals,
        ..
    } = verdict
    else {
        panic!("not Verdict::Commit")
    };
    assert_eq!(
        (
            got_epoch,
            got_committer,
            got_external,
            got_authenticated_data,
            got_added,
            got_removed,
            got_proposals,
        ),
        (
            1,
            LeafIndex(0),
            false,
            vec![],
            vec![LeafIndex(1), LeafIndex(2)],
            vec![],
            [&bob_kp, &carol_kp]
                .map(|kp| CommittedProposal {
                    sender: Sender::Member(LeafIndex(0)),
                    proposal: Proposal::Add(Box::new(kp.key_package.clone())),
                    reference: None,
                })
                .to_vec(),
        )
    );
    assert_eq!(hub.group.state().group_info(), Some(&gi));
    let MlsMessageBody::Welcome(welcome) = welcome.expect("a Welcome").body else {
        panic!("expected a Welcome")
    };
    let tree = hub.group.state().tree().to_message();
    let join = |kp: &emls::key_package::NewKeyPackage, sig| {
        let joined = emls::group::Group::join(
            &env,
            &welcome,
            JoinInput {
                key_package: &kp.key_package,
                private: &kp.private,
                ratchet_tree: Some(&tree),
                policy: Policy::default(),
            },
            &NoPsks,
        )
        .expect("joins with the tree the hub tracks");
        let mut m = Member {
            group: joined.group,
            sig,
            store: BTreeMap::new(),
        };
        m.persist(&joined.changes, &registry);
        m
    };
    let mut bob = join(&bob_kp, bob_sig);
    let mut carol = join(&carol_kp, carol_sig);

    // A tampered commit is refused and changes nothing.
    let (good, _) = {
        let mut probe = Member {
            group: common::copy(&env, &bob.group),
            sig: bob.sig.clone(),
            store: bob.store.clone(),
        };
        commit(&env, rng, &mut probe, CommitOptions::default())
    };
    let mut bad = good.clone();
    let MlsMessageBody::PublicMessage(pm) = &mut bad.body else {
        panic!("commits are public by default")
    };
    pm.auth.signature[0] ^= 1;
    let before = hub.group.clone();
    assert_eq!(
        hub.group
            .validate(&env, &bad, None)
            .expect_err("bad signature"),
        Error::Check(Check::Signature)
    );
    assert_eq!(hub.group, before);

    // The hub proposes removing Carol; two concurrently validated proposals
    // both apply.
    let (framed, request) = hub
        .group
        .frame_proposal(&env, 0, Proposal::Remove(LeafIndex(2)), Vec::new())
        .expect("the hub is external sender 0");
    let signature = ops().sign(&hub_sig, &request.content).expect("signs");
    let remove = hub
        .group
        .finish_proposal(&env, framed, signature)
        .expect("wraps");
    let unsigned = bob
        .group
        .frame_proposal(
            &env,
            Proposal::Remove(LeafIndex(0)),
            emls::messages::WireFormat::PUBLIC_MESSAGE,
            vec![],
        )
        .expect("frames");
    let signature = ops()
        .sign(&bob.sig, &unsigned.request().content)
        .expect("signs");
    let sent = bob
        .group
        .send(&env, rng, unsigned, signature, 0)
        .expect("sends");
    bob.persist(&sent.changes, &registry);
    let first = hub.group.validate(&env, &remove, None).expect("valid");
    let second = hub
        .group
        .validate(&env, &sent.message, None)
        .expect("valid");
    for staged in [first, second] {
        let changes = hub.group.apply(staged).expect("same epoch");
        changes.apply_to(&mut hub.store);
    }
    assert_eq!(hub.group.state().proposals().len(), 2);
    for m in [&mut alice, &mut bob, &mut carol] {
        assert!(matches!(
            deliver(&env, m, &remove),
            Received::Proposal { .. }
        ));
    }
    for m in [&mut alice, &mut carol] {
        assert!(matches!(
            deliver(&env, m, &sent.message),
            Received::Proposal { .. }
        ));
    }

    // Bob commits both cached proposals by reference.
    let (m, _) = commit(&env, rng, &mut bob, CommitOptions::default());
    let verdict = hub.accept(&env, &m, None);
    assert!(matches!(verdict, Verdict::Commit { ref removed, .. } if removed.len() == 2));
    assert_eq!(hub.group.state().group_info(), None);
    assert!(matches!(
        deliver(&env, &mut alice, &m),
        Received::Removed { .. }
    ));
    assert!(matches!(
        deliver(&env, &mut carol, &m),
        Received::Removed { .. }
    ));
    assert_eq!(
        hub.group.state().tree().to_message(),
        bob.group.state().tree().to_message()
    );
    assert_eq!(hub.group.state().context(), bob.group.state().context());
    let before = hub.group.clone();
    assert_eq!(
        hub.group.validate(&env, &m, None).expect_err("seen"),
        Error::Check(Check::DuplicateCommit)
    );
    assert_eq!(hub.group, before);

    // The earlier commit was for an epoch that has passed.
    assert_eq!(
        hub.group.validate(&env, &good, None).expect_err("stale"),
        Error::Check(Check::PastEpoch)
    );
}

/// A GroupInfo for a commit's new epoch that a member other than the
/// committer signed is refused, and the committer's own is accepted; the
/// verdict names the committer.
#[test]
fn group_info_must_be_signed_by_the_committer() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(9);
    let [mut alice, mut bob, _] = common::three(&env, rng);
    let (hub, _) = HubGroup::from_group_info(
        &env,
        &group_info(&env, &alice, true),
        None,
        Policy::default(),
    )
    .expect("follows");
    let (m, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    let _ = deliver(&env, &mut bob, &m);
    let bob_gi = group_info(&env, &bob, false);
    assert_eq!(
        hub.validate(&env, &m, Some(&bob_gi))
            .expect_err("not the committer's"),
        Error::Check(Check::GroupInfoMismatch)
    );
    let staged = hub
        .validate(&env, &m, Some(&group_info(&env, &alice, false)))
        .expect("the committer's GroupInfo");
    assert!(matches!(
        staged.verdict,
        Verdict::Commit {
            committer: LeafIndex(0),
            ..
        }
    ));
}

/// With room for one proposal, two proposals validated against the same
/// state are not both cached: the second is refused when applied, and the
/// hub's state is unchanged by the refusal.
#[test]
fn the_hub_bounds_its_proposal_cache() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(81);
    let mut alice = create(&env, rng, b"bounded", "alice", Extensions::default());
    let policy = Policy {
        max_cached_proposals: 1,
        ..Policy::default()
    };
    let gi = group_info(&env, &alice, true);
    let (group, _) = HubGroup::from_group_info(&env, &gi, None, policy).expect("follows");
    let mut hub = Hub {
        group,
        store: BTreeMap::new(),
    };
    let (dave, _) = key_package(&env, rng, "dave");
    let (erin, _) = key_package(&env, rng, "erin");
    let first = common::propose(
        &env,
        rng,
        &mut alice,
        Proposal::Add(Box::new(dave.key_package)),
    );
    let second = common::propose(
        &env,
        rng,
        &mut alice,
        Proposal::Add(Box::new(erin.key_package)),
    );
    let first = hub.group.validate(&env, &first, None).expect("valid");
    let second = hub.group.validate(&env, &second, None).expect("valid");
    let _ = hub.group.apply(first).expect("room for one");
    let before = hub.group.clone();
    assert_eq!(
        hub.group.apply(second).expect_err("the cache is full"),
        Error::Check(Check::ProposalCacheFull)
    );
    assert_eq!(hub.group, before);
}

/// RFC 9420 §12.1, OpenMLS #812: a hub checks each proposal's own rules
/// when it frames one as an external sender and when it receives one, as
/// members do. Its Remove of a blank leaf is refused when framed, and an
/// Update whose leaf signature is bad, re-signed by its sender so that
/// only the leaf is wrong, when it arrives, leaving the hub unchanged.
#[test]
fn the_hub_checks_each_proposal_on_its_own() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(82);
    let (_, hub_pub) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![ExternalSender {
        signature_key: hub_pub,
        credential: credential("hub"),
    }];
    let extensions = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    }]);
    let mut alice = create(&env, rng, b"checked", "alice", extensions);
    let gi = group_info(&env, &alice, true);
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");

    assert_eq!(
        hub.frame_proposal(&env, 0, Proposal::Remove(LeafIndex(3)), Vec::new())
            .map(|_| ())
            .expect_err("leaf 3 is blank"),
        Error::Check(Check::RemoveBlank)
    );

    let signer = KeySigner {
        ops: ops(),
        key: &alice.sig,
    };
    let step = alice
        .group
        .frame_update(
            &env,
            rng,
            LeafChange::default(),
            WireFormat::PUBLIC_MESSAGE,
            Vec::new(),
        )
        .expect("frames");
    let unsigned = drive(step, &env, rng, &signer).expect("signs the leaf");
    let signature = ops()
        .sign(&alice.sig, &unsigned.request().content)
        .expect("signs");
    let mut update = alice
        .group
        .send(&env, rng, unsigned, signature, 0)
        .expect("sends")
        .message;
    let MlsMessageBody::PublicMessage(pm) = &mut update.body else {
        panic!("sent as a PublicMessage")
    };
    let Content::Proposal(Proposal::Update(leaf)) = &mut pm.content.content else {
        panic!("an Update")
    };
    leaf.signature[0] ^= 1;
    let tbs = signature_content(
        WireFormat::PUBLIC_MESSAGE,
        &pm.content,
        hub.state().context(),
    )
    .expect("encodes");
    pm.auth.signature = ops().sign(&alice.sig, &tbs).expect("signs");
    let before = hub.clone();
    assert_eq!(
        hub.validate(&env, &update, None)
            .map(|_| ())
            .expect_err("the leaf signature is bad"),
        Error::Tree(TreeError::LeafSignature(emls::tree::LeafIndex(0)))
    );
    assert_eq!(hub, before);
}

/// A one-member group of Alice whose context names one external sender,
/// the hub, and the hub's signature key.
fn with_hub_sender(
    env: &Env<'_>,
    rng: &mut TestRng,
    group_id: &[u8],
) -> (Member, emls_crypto::SignaturePrivateKey) {
    let (hub_sig, hub_pub) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![ExternalSender {
        signature_key: hub_pub,
        credential: credential("hub"),
    }];
    let extensions = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    }]);
    (create(env, rng, group_id, "alice", extensions), hub_sig)
}

/// RFC 9420 §12.1.8: "Messages from external senders containing proposal
/// types other than [add, remove, psk, reinit and
/// group_context_extensions] MUST be rejected as malformed." A hub, as an
/// external sender, is refused an ExternalInit with
/// [`Check::ProposalSender`] when it frames one, and refuses one it
/// receives from an external sender, correctly signed, with the same
/// check, leaving itself unchanged.
#[test]
fn the_hub_sends_and_accepts_only_external_proposal_types() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(83);
    let (alice, hub_sig) = with_hub_sender(&env, rng, b"external-types");
    let gi = group_info(&env, &alice, true);
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    let external_init = Proposal::ExternalInit(vec![0; 32]);

    assert_eq!(
        hub.frame_proposal(&env, 0, external_init.clone(), Vec::new())
            .map(|_| ())
            .expect_err("an external sender sends no ExternalInit"),
        Error::Check(Check::ProposalSender)
    );

    let context = hub.state().context();
    let content = FramedContent {
        group_id: context.group_id.clone(),
        epoch: context.epoch,
        sender: Sender::External(0),
        authenticated_data: Vec::new(),
        content: Content::Proposal(external_init),
    };
    let tbs = signature_content(WireFormat::PUBLIC_MESSAGE, &content, context).expect("encodes");
    let message = MlsMessage {
        version: ProtocolVersion::MLS10,
        body: MlsMessageBody::PublicMessage(PublicMessage {
            content,
            auth: FramedContentAuthData {
                signature: ops().sign(&hub_sig, &tbs).expect("signs"),
                confirmation_tag: None,
            },
            membership_tag: None,
        }),
    };
    let before = hub.clone();
    assert_eq!(
        hub.validate(&env, &message, None)
            .map(|_| ())
            .expect_err("an external sender sends no ExternalInit"),
        Error::Check(Check::ProposalSender)
    );
    assert_eq!(hub, before);
}

/// RFC 9420 §12.1: a proposal's epoch must equal the current one. A hub
/// cannot open a PrivateMessage, but refuses one whose outer epoch is
/// before its own with [`Check::PastEpoch`] and one after it with
/// [`Check::FutureEpoch`].
#[test]
fn the_hub_refuses_private_messages_of_other_epochs() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(84);
    let mut alice = create(&env, rng, b"private-epochs", "alice", Extensions::default());
    let gi_0 = group_info(&env, &alice, true);
    let at_0 = common::send_app(&env, rng, &mut alice, b"zero");
    let _ = commit(&env, rng, &mut alice, CommitOptions::default());
    let gi_1 = group_info(&env, &alice, true);
    let at_1 = common::send_app(&env, rng, &mut alice, b"one");

    let (hub_0, _) =
        HubGroup::from_group_info(&env, &gi_0, None, Policy::default()).expect("follows");
    let (hub_1, _) =
        HubGroup::from_group_info(&env, &gi_1, None, Policy::default()).expect("follows");
    assert_eq!(
        hub_1.validate(&env, &at_0, None).map(|_| ()).err(),
        Some(Error::Check(Check::PastEpoch))
    );
    assert_eq!(
        hub_0.validate(&env, &at_1, None).map(|_| ()).err(),
        Some(Error::Check(Check::FutureEpoch))
    );
    hub_1
        .validate(&env, &at_1, None)
        .expect("the current epoch passes");
}

/// RFC 9420 §11.2: once a ReInit is committed, the group takes no more
/// proposals or commits. A hub that followed the ReInit commit refuses to
/// frame a proposal with [`Check::Reinitialized`], and refuses with the
/// same check a correctly signed proposal from its external sender,
/// leaving itself unchanged, as every member would.
#[test]
fn the_hub_refuses_handshakes_after_a_reinit() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(86);
    let (mut alice, hub_sig) = with_hub_sender(&env, rng, b"hub-reinit");
    let gi = group_info(&env, &alice, true);
    let (group, changes) =
        HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    let mut hub = Hub {
        group,
        store: BTreeMap::new(),
    };
    changes.apply_to(&mut hub.store);

    let context = hub.group.state().context().clone();
    let reinit = ReInit {
        group_id: b"hub-reinit-2".to_vec(),
        version: ProtocolVersion::MLS10,
        cipher_suite: context.cipher_suite,
        extensions: Extensions::default(),
    };
    let (m, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::ReInit(reinit)],
            ..CommitOptions::default()
        },
    );
    hub.accept(&env, &m, None);

    let remove = Proposal::Remove(LeafIndex(0));
    assert_eq!(
        hub.group
            .frame_proposal(&env, 0, remove.clone(), Vec::new())
            .map(|_| ())
            .expect_err("a reinitialized group takes no proposals"),
        Error::Check(Check::Reinitialized)
    );

    let context = hub.group.state().context();
    let content = FramedContent {
        group_id: context.group_id.clone(),
        epoch: context.epoch,
        sender: Sender::External(0),
        authenticated_data: Vec::new(),
        content: Content::Proposal(remove),
    };
    let tbs = signature_content(WireFormat::PUBLIC_MESSAGE, &content, context).expect("encodes");
    let message = MlsMessage {
        version: ProtocolVersion::MLS10,
        body: MlsMessageBody::PublicMessage(PublicMessage {
            content,
            auth: FramedContentAuthData {
                signature: ops().sign(&hub_sig, &tbs).expect("signs"),
                confirmation_tag: None,
            },
            membership_tag: None,
        }),
    };
    let before = hub.group.clone();
    assert_eq!(
        hub.group
            .validate(&env, &message, None)
            .map(|_| ())
            .expect_err("a reinitialized group takes no proposals"),
        Error::Check(Check::Reinitialized)
    );
    assert_eq!(hub.group, before);
}

/// A commit's GroupInfo, which the hub keeps for external joiners, is
/// refused if its ratchet_tree extension is not the commit's new tree:
/// here the tree before the commit, correctly signed by the committer.
/// Joiners prefer the embedded tree, so keeping it would fail every
/// external join until the next commit. The GroupInfo with the right
/// tree is accepted.
#[test]
fn a_group_info_with_another_tree_is_refused() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(19);
    let [mut alice, mut bob, _] = common::three(&env, rng);
    let (hub, _) = HubGroup::from_group_info(
        &env,
        &group_info(&env, &alice, true),
        None,
        Policy::default(),
    )
    .expect("follows");
    let old_tree = alice
        .group
        .state()
        .tree()
        .to_message()
        .to_bytes()
        .expect("encodes");
    let (m, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(2))],
            ..CommitOptions::default()
        },
    );
    let _ = deliver(&env, &mut bob, &m);
    let good = group_info(&env, &alice, true);
    let mut stale = good.clone();
    for e in &mut stale.extensions.0 {
        if e.extension_type == ExtensionType::RATCHET_TREE {
            e.extension_data = old_tree.clone();
        }
    }
    stale.signature = ops()
        .sign(
            &alice.sig,
            &emls::welcome::group_info_signature_content(&stale).expect("encodes"),
        )
        .expect("signs");
    assert_eq!(
        hub.validate(&env, &m, Some(&stale))
            .expect_err("another tree"),
        Error::Check(Check::GroupInfoMismatch)
    );
    hub.validate(&env, &m, Some(&good))
        .expect("the commit's tree");
}

//! An application's `CommitPolicy` refuses proposals and commits by who
//! sent them: here only Alice, the group's administrator, may remove
//! members, nobody may join by external commit, and a commit whose
//! authenticated data is `veto` is refused. Members and hubs apply it to
//! what they frame, commit and receive; a refusal is
//! `Check::CommitPolicy` and changes nothing, and a policy never filters a
//! commit's proposals: a commit carrying one it refuses fails whole.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use common::{
    Member, agree, commit, create, credential, deliver, group_info, key_package, ops, propose,
};
use emls::group::{
    CommitOptions, CommitOutput, ExternalJoinParams, Group, JoinInput, NoPsks, Received,
};
use emls::hub::HubGroup;
use emls::messages::{
    Capabilities, Credential, Extension, ExtensionType, Extensions, ExternalSender, MlsMessage,
    MlsMessageBody, Proposal, Sender, WireFormat,
};
use emls::registry::Committer;
use emls::registry::{CommitCheck, CommitPolicies, CommitPolicy, ProposalCheck, Registry};
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::{LeafIndex, PublicTree};
use emls::{Check, Env, Error};
use emls_codec::Encode as _;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The policy of the module documentation.
#[derive(Debug)]
struct AdminRemoves;

/// Why [`AdminRemoves`] refuses a Remove.
const NOT_ADMIN: &str = "only the administrator removes members";

/// Why [`AdminRemoves`] refuses an external commit.
const NO_EXTERNAL: &str = "no external joins";

/// Why [`AdminRemoves`] refuses a commit with the authenticated data
/// `veto`.
const VETOED: &str = "vetoed";

/// Whether `sender` is Alice, by the basic credential of its leaf in
/// `tree`.
fn is_admin(tree: &PublicTree, sender: Sender) -> bool {
    let Sender::Member(at) = sender else {
        return false;
    };
    tree.leaf(at)
        .is_some_and(|l| l.credential == credential("alice"))
}

impl CommitPolicy for AdminRemoves {
    fn check_proposal(
        &self,
        p: &ProposalCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        if matches!(p.proposal, Proposal::Remove(_)) && !is_admin(p.tree, p.sender) {
            return Err(NOT_ADMIN.into());
        }
        Ok(())
    }

    fn check_commit(&self, c: &CommitCheck<'_>) -> core::result::Result<(), emls::error::Refusal> {
        if c.committer == Committer::External {
            return Err(NO_EXTERNAL.into());
        }
        if c.authenticated_data == b"veto" {
            return Err(VETOED.into());
        }
        if c.proposals
            .iter()
            .any(|p| matches!(p.proposal, Proposal::Remove(_)) && !is_admin(c.tree, p.sender))
        {
            return Err(NOT_ADMIN.into());
        }
        Ok(())
    }
}

/// A registry with the policy set.
fn guarded() -> Registry {
    let mut registry = Registry::new();
    registry.set_commit_policy(Arc::new(AdminRemoves));
    registry
}

/// An environment with `registry`.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// The error a refusal for `reason` is.
fn refused(reason: &'static str) -> Error {
    Error::Check(Check::CommitPolicy(reason.into()))
}

/// Alice (leaf 0), Bob (leaf 1) and Carol (leaf 2), in a group whose
/// context lists one external sender with `server_key`.
fn group(env: &Env<'_>, rng: &mut TestRng, server_key: &[u8]) -> [Member; 3] {
    let senders = vec![ExternalSender {
        signature_key: server_key.to_vec(),
        credential: credential("server"),
    }];
    let extensions = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    }]);
    let mut alice = create(env, rng, b"guarded", "alice", extensions);
    let kps = [key_package(env, rng, "bob"), key_package(env, rng, "carol")];
    let (_, welcome) = commit(
        env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: kps
                .iter()
                .map(|(kp, _)| Proposal::Add(Box::new(kp.key_package.clone())))
                .collect(),
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("a Welcome").body else {
        panic!("expected a Welcome")
    };
    let [bob, carol] = kps.map(|(kp, sig)| {
        let joined = Group::join(
            env,
            &welcome,
            JoinInput {
                key_package: &kp.key_package,
                private: &kp.private,
                ratchet_tree: None,
                policy: Policy::default(),
            },
            &NoPsks,
        )
        .expect("joins");
        let mut m = Member {
            group: joined.group,
            sig,
            store: BTreeMap::new(),
        };
        m.persist(&joined.changes, env.registry);
        m
    });
    [alice, bob, carol]
}

/// Makes a commit from `member` without merging it.
fn make_commit(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &Member,
    options: CommitOptions,
) -> Result<CommitOutput, Error> {
    let step = member.group.commit(env, rng, options, &NoPsks)?;
    drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &member.sig,
        },
    )
}

/// Processes `message` as `member` under `env`, expecting the policy to
/// refuse it for `reason` and the group to stay as it was.
#[track_caller]
fn refuses(env: &Env<'_>, member: &mut Member, message: &MlsMessage, reason: &'static str) {
    let before = common::copy(env, &member.group);
    assert_eq!(
        member
            .group
            .process(env, message, &NoPsks)
            .expect_err("refused"),
        refused(reason)
    );
    assert_eq!(member.group, before);
}

/// Bob cannot frame a Remove under the policy; framed without it, his
/// Remove is refused by Alice and by a hub that hold the policy. Alice's
/// own Remove is framed and accepted.
#[test]
fn a_proposal_is_refused_by_its_sender() {
    let (open, guarded) = (Registry::new(), guarded());
    let (open, guarded) = (env(&open), env(&guarded));
    let rng = &mut TestRng::new(1);
    let [mut alice, mut bob, mut carol] = group(&open, rng, b"unused");
    let remove = Proposal::Remove(LeafIndex(2));

    assert_eq!(
        bob.group
            .frame_proposal(&guarded, remove.clone(), WireFormat::PUBLIC_MESSAGE, vec![])
            .expect_err("refused"),
        refused(NOT_ADMIN)
    );
    let from_bob = propose(&open, rng, &mut bob, remove.clone());
    refuses(&guarded, &mut alice, &from_bob, NOT_ADMIN);
    let gi = group_info(&open, &alice, true);
    let (hub, _) =
        HubGroup::from_group_info(&guarded, &gi, None, Policy::default()).expect("the hub follows");
    assert_eq!(
        hub.validate(&guarded, &from_bob, None)
            .expect_err("refused"),
        refused(NOT_ADMIN)
    );

    let from_alice = propose(&guarded, rng, &mut alice, remove);
    assert!(matches!(
        deliver(&guarded, &mut carol, &from_alice),
        Received::Proposal { .. }
    ));
    hub.validate(&guarded, &from_alice, None)
        .expect("the hub accepts Alice's Remove");
}

/// Bob cannot make a commit that removes Carol under the policy. Made
/// without it, his commit is refused by Alice and a hub that hold the
/// policy, while Carol, without it, follows the commit: Alice is left in
/// the old epoch, as the policy's documentation warns.
#[test]
fn a_commit_is_refused_by_its_proposals_senders() {
    let (open, guarded) = (Registry::new(), guarded());
    let (open, guarded) = (env(&open), env(&guarded));
    let rng = &mut TestRng::new(2);
    let [mut alice, bob, mut carol] = group(&open, rng, b"unused");
    let gi = group_info(&open, &alice, true);
    let (hub, _) =
        HubGroup::from_group_info(&guarded, &gi, None, Policy::default()).expect("the hub follows");
    let options = || CommitOptions {
        proposals: vec![Proposal::Remove(LeafIndex(2))],
        ..CommitOptions::default()
    };

    assert_eq!(
        make_commit(&guarded, rng, &bob, options()).expect_err("refused"),
        refused(NOT_ADMIN)
    );
    let out = make_commit(&open, rng, &bob, options()).expect("commits without the policy");
    refuses(&guarded, &mut alice, &out.message, NOT_ADMIN);
    assert_eq!(
        hub.validate(&guarded, &out.message, None)
            .expect_err("refused"),
        refused(NOT_ADMIN)
    );
    assert!(matches!(
        deliver(&open, &mut carol, &out.message),
        Received::Removed { .. }
    ));
    assert_eq!(alice.group.state().epoch(), 1);
}

/// A Remove Bob sent, cached by everyone, is judged by its sender when
/// Alice commits it by reference: the policy refuses Alice's commit as a
/// whole rather than leaving the proposal out, and Bob refuses Alice's
/// commit made without the policy. Alice's own Remove, by value, passes.
#[test]
fn a_proposal_by_reference_is_judged_by_its_sender_and_never_filtered() {
    let (open, guarded) = (Registry::new(), guarded());
    let (open, guarded) = (env(&open), env(&guarded));
    let rng = &mut TestRng::new(3);
    let [mut alice, mut bob, mut carol] = group(&open, rng, b"unused");
    let from_bob = propose(&open, rng, &mut bob, Proposal::Remove(LeafIndex(2)));
    for m in [&mut alice, &mut carol] {
        assert!(matches!(
            deliver(&open, m, &from_bob),
            Received::Proposal { .. }
        ));
    }

    assert_eq!(
        make_commit(&guarded, rng, &alice, CommitOptions::default()).expect_err("refused"),
        refused(NOT_ADMIN)
    );
    let out = make_commit(&open, rng, &alice, CommitOptions::default()).expect("commits");
    assert!(out.skipped.is_empty());
    refuses(&guarded, &mut bob, &out.message, NOT_ADMIN);

    let by_value = make_commit(
        &guarded,
        rng,
        &alice,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(2))],
            include_cached: false,
            ..CommitOptions::default()
        },
    )
    .expect("Alice may remove");
    let (_, changes) = alice.group.merge(by_value.staged).expect("merges");
    alice.persist(&changes, open.registry);
    assert!(matches!(
        deliver(&guarded, &mut bob, &by_value.message),
        Received::Commit { .. }
    ));
    agree(&open, &[&alice, &bob]);
}

/// The policy sees the committer and the commit's authenticated data: an
/// external join is refused to the joiner and to the members, and a
/// commit whose authenticated data is `veto` is refused.
#[test]
fn a_commit_is_refused_by_its_committer_or_authenticated_data() {
    let (open, guarded) = (Registry::new(), guarded());
    let (open, guarded) = (env(&open), env(&guarded));
    let rng = &mut TestRng::new(4);
    let [mut alice, bob, _carol] = group(&open, rng, b"unused");
    let gi = group_info(&open, &alice, true);
    let (dave_sig, dave_pub) = ops().signature_key_pair(rng).expect("key generation");
    let join = |env: &Env<'_>, rng: &mut TestRng| {
        let step = Group::join_external(
            env,
            rng,
            &gi,
            None,
            ExternalJoinParams {
                credential: Credential::Basic {
                    identity: b"dave".to_vec(),
                },
                signature_key: dave_pub.clone(),
                capabilities: Capabilities::default(),
                leaf_extensions: Extensions::default(),
                resync: None,
                authenticated_data: vec![],
                policy: Policy::default(),
                pending: Vec::new(),
                psks: Vec::new(),
                encryption_key_seed: None,
                first_path_secret: None,
                external_init: None,
                proposals: Vec::new(),
            },
            &NoPsks,
        )?;
        drive(
            step,
            env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &dave_sig,
            },
        )
    };
    assert_eq!(
        join(&guarded, rng).expect_err("refused"),
        refused(NO_EXTERNAL)
    );
    let joined = join(&open, rng).expect("joins without the policy");
    refuses(&guarded, &mut alice, &joined.message, NO_EXTERNAL);

    let veto = || CommitOptions {
        authenticated_data: b"veto".to_vec(),
        ..CommitOptions::default()
    };
    assert_eq!(
        make_commit(&guarded, rng, &bob, veto()).expect_err("refused"),
        refused(VETOED)
    );
    let out = make_commit(&open, rng, &bob, veto()).expect("commits without the policy");
    refuses(&guarded, &mut alice, &out.message, VETOED);
}

/// A hub holding the policy cannot frame a Remove as an external sender;
/// framed without the policy, the hub's Remove is refused by Alice.
#[test]
fn a_hubs_own_proposal_is_refused() {
    let (open, guarded) = (Registry::new(), guarded());
    let (open, guarded) = (env(&open), env(&guarded));
    let rng = &mut TestRng::new(5);
    let (server_sig, server_pub) = ops().signature_key_pair(rng).expect("key generation");
    let [mut alice, _bob, _carol] = group(&open, rng, &server_pub);
    let gi = group_info(&open, &alice, true);
    let (hub, _) =
        HubGroup::from_group_info(&open, &gi, None, Policy::default()).expect("the hub follows");
    let remove = Proposal::Remove(LeafIndex(1));
    assert_eq!(
        hub.frame_proposal(&guarded, 0, remove.clone(), vec![])
            .expect_err("refused"),
        refused(NOT_ADMIN)
    );
    let (framed, request) = hub
        .frame_proposal(&open, 0, remove, vec![])
        .expect("frames without the policy");
    let signature = ops().sign(&server_sig, &request.content).expect("signs");
    let message = hub
        .finish_proposal(&open, framed, signature)
        .expect("wraps");
    refuses(&guarded, &mut alice, &message, NOT_ADMIN);
}

/// A second policy, to compose with [`AdminRemoves`]: nobody adds or
/// removes members.
#[derive(Debug)]
struct Frozen;

/// Why [`Frozen`] refuses an Add or a Remove.
const FROZEN: &str = "membership is frozen";

/// Whether `proposal` changes who is a member.
const fn changes_members(proposal: &Proposal) -> bool {
    matches!(proposal, Proposal::Add(_) | Proposal::Remove(_))
}

impl CommitPolicy for Frozen {
    fn check_proposal(
        &self,
        p: &ProposalCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        if changes_members(p.proposal) {
            return Err(FROZEN.into());
        }
        Ok(())
    }

    fn check_commit(&self, c: &CommitCheck<'_>) -> core::result::Result<(), emls::error::Refusal> {
        if c.proposals.iter().any(|p| changes_members(&p.proposal)) {
            return Err(FROZEN.into());
        }
        Ok(())
    }
}

/// Composed policies must all accept, and the first that refuses gives
/// the reason, in proposals framed and in commits made: Bob's Remove,
/// which both refuse, is refused for the reason of the policy listed
/// first; Alice's Remove, which only [`Frozen`] refuses, is refused for
/// its reason; a commit neither refuses is made. An empty list accepts
/// everything.
#[test]
fn composed_policies_all_accept_and_the_first_refusal_wins() {
    let open = Registry::new();
    let open = env(&open);
    let rng = &mut TestRng::new(6);
    let [alice, bob, _carol] = group(&open, rng, b"unused");
    let registry = |policies: Vec<Arc<dyn CommitPolicy>>| {
        let mut registry = Registry::new();
        registry.set_commit_policy(Arc::new(CommitPolicies(policies)));
        registry
    };
    let (both, reversed, none) = (
        registry(vec![Arc::new(AdminRemoves), Arc::new(Frozen)]),
        registry(vec![Arc::new(Frozen), Arc::new(AdminRemoves)]),
        registry(Vec::new()),
    );
    let (both, reversed, none) = (env(&both), env(&reversed), env(&none));
    let remove = Proposal::Remove(LeafIndex(2));
    let frame = |env: &Env<'_>, member: &Member| {
        member
            .group
            .frame_proposal(env, remove.clone(), WireFormat::PUBLIC_MESSAGE, vec![])
            .map(|_| ())
    };
    assert_eq!(frame(&both, &bob), Err(refused(NOT_ADMIN)));
    assert_eq!(frame(&reversed, &bob), Err(refused(FROZEN)));
    assert_eq!(frame(&both, &alice), Err(refused(FROZEN)));
    assert_eq!(frame(&none, &bob), Ok(()));

    let removing = || CommitOptions {
        proposals: vec![remove.clone()],
        ..CommitOptions::default()
    };
    for (env, member, options, outcome) in [
        (&both, &bob, removing(), Err(refused(NOT_ADMIN))),
        (&reversed, &bob, removing(), Err(refused(FROZEN))),
        (&both, &alice, removing(), Err(refused(FROZEN))),
        (&both, &bob, CommitOptions::default(), Ok(())),
        (&none, &bob, removing(), Ok(())),
    ] {
        assert_eq!(make_commit(env, rng, member, options).map(|_| ()), outcome);
    }
}

/// A policy that hashes with the group's own suite: it accepts a commit
/// only if its authenticated data is the hash of [`APPROVAL`], and checks
/// that it was given the operations of the group's cipher suite.
#[derive(Debug)]
struct Digests;

/// What an approved commit's authenticated data is the hash of.
const APPROVAL: &[u8] = b"approved";

/// Why [`Digests`] refuses a commit.
const UNAPPROVED: &str = "not approved";

impl CommitPolicy for Digests {
    fn check_commit(&self, c: &CommitCheck<'_>) -> core::result::Result<(), emls::error::Refusal> {
        assert_eq!(c.ops.cipher_suite(), c.context.cipher_suite);
        if c.authenticated_data == c.ops.hash(APPROVAL).as_slice() {
            Ok(())
        } else {
            Err(UNAPPROVED.into())
        }
    }
}

/// A commit policy is handed the group's suite operations: a commit
/// whose authenticated data is the suite's hash of the approval is made
/// and accepted under the policy, and one with other data is refused by
/// its committer and, made without the policy, by its receiver.
#[test]
fn a_policy_hashes_with_the_groups_suite() {
    let mut digests = Registry::new();
    digests.set_commit_policy(Arc::new(Digests));
    let (open, digests) = (Registry::new(), digests);
    let (open, digests) = (env(&open), env(&digests));
    let rng = &mut TestRng::new(6);
    let [mut alice, bob, _carol] = group(&open, rng, b"unused");
    let with = |authenticated_data: Vec<u8>| CommitOptions {
        authenticated_data,
        ..CommitOptions::default()
    };

    assert_eq!(
        make_commit(&digests, rng, &bob, with(b"approved".to_vec())).expect_err("refused"),
        refused(UNAPPROVED)
    );
    let out = make_commit(&open, rng, &bob, with(b"approved".to_vec()))
        .expect("commits without the policy");
    refuses(&digests, &mut alice, &out.message, UNAPPROVED);

    let out = make_commit(&digests, rng, &bob, with(ops().hash(APPROVAL)))
        .expect("an approved commit is made");
    assert!(matches!(
        alice
            .group
            .process(&digests, &out.message, &NoPsks)
            .expect("an approved commit is accepted")
            .0,
        Received::Commit { .. }
    ));
}

/// A policy's own refusal: who the member a Remove would remove is.
#[derive(Debug, PartialEq, Eq)]
struct Protected {
    /// The leaf the refused Remove names.
    leaf: LeafIndex,
}

impl core::fmt::Display for Protected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "leaf {} is protected", self.leaf.0)
    }
}

impl core::error::Error for Protected {}

/// A policy that refuses any Remove with a [`Protected`] error.
#[derive(Debug)]
struct Guard;

impl CommitPolicy for Guard {
    fn check_proposal(
        &self,
        p: &ProposalCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        match p.proposal {
            Proposal::Remove(leaf) => Err(emls::error::Refusal::new(Protected { leaf: *leaf })),
            _ => Ok(()),
        }
    }
}

/// A policy's refusal reaches the application as the policy's own error
/// type, with its data, and renders as that error's message.
#[test]
fn a_refusal_carries_the_policys_own_error() {
    let mut guarded = Registry::new();
    guarded.set_commit_policy(Arc::new(Guard));
    let guarded = env(&guarded);
    let rng = &mut TestRng::new(9);
    let [alice, _bob, _carol] = group(&guarded, rng, b"unused");
    let err = alice
        .group
        .frame_proposal(
            &guarded,
            Proposal::Remove(LeafIndex(2)),
            WireFormat::PUBLIC_MESSAGE,
            vec![],
        )
        .map(|_| ())
        .expect_err("the policy refuses every Remove");
    let Error::Check(Check::CommitPolicy(refusal)) = &err else {
        panic!("refused for another reason: {err:?}");
    };
    assert_eq!(
        refusal.downcast_ref::<Protected>(),
        Some(&Protected { leaf: LeafIndex(2) })
    );
    assert_eq!(*refusal, "leaf 2 is protected");
}

/// A policy that refuses every Update.
#[derive(Debug)]
struct NoUpdates;

/// Why [`NoUpdates`] refuses an Update.
const NO_UPDATES: &str = "no Updates";

impl CommitPolicy for NoUpdates {
    fn check_proposal(
        &self,
        p: &ProposalCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        if matches!(p.proposal, Proposal::Update(_)) {
            return Err(NO_UPDATES.into());
        }
        Ok(())
    }
}

/// An Update the policy refuses is refused by its sender before it is
/// signed, as by any other proposal, so the sender never caches a
/// proposal every receiver refuses.
#[test]
fn an_update_is_refused_by_its_sender() {
    let open = Registry::new();
    let mut strict = Registry::new();
    strict.set_commit_policy(Arc::new(NoUpdates));
    let (open, strict) = (env(&open), env(&strict));
    let rng = &mut TestRng::new(9);
    let [_alice, bob, _carol] = group(&open, rng, b"unused");
    let framed = |env: &Env<'_>, rng: &mut TestRng| {
        bob.group
            .frame_update(
                env,
                rng,
                emls::group::LeafChange::default(),
                WireFormat::PUBLIC_MESSAGE,
                vec![],
            )
            .map(|_| ())
    };
    assert_eq!(framed(&strict, rng).unwrap_err(), refused(NO_UPDATES));
    framed(&open, rng).expect("without the policy the Update is framed");
}

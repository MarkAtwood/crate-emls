//! `Policy::max_members` caps a group's members, here at 2 as for a direct
//! conversation. Every way a third member could arrive is refused with
//! `Check::MemberCap`, leaving the group unchanged: an Add framed,
//! committed or received, by value or by reference, from a member, an
//! external sender or a would-be member; a Welcome into a larger group; an
//! external join; and a hub's validation. A commit that removes a member
//! and adds one stays within the cap and is accepted, as is a resync.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{Member, commit, create, credential, deliver, group_info, key_package, ops, propose};
use emls::group::{
    CachedProposalMode, CommitOptions, ExternalJoinParams, Group, JoinInput, NoPsks, Received,
    StagedCommit,
};
use emls::hub::HubGroup;
use emls::messages::{
    Capabilities, Content, Extension, ExtensionType, Extensions, ExternalSender, FramedContent,
    FramedContentAuthData, MlsMessage, MlsMessageBody, Proposal, ProtocolVersion, PublicMessage,
    Sender, Welcome, WireFormat,
};
use emls::protect::signature_content;
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, Signer as _, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_codec::Encode as _;
use emls_crypto::SignaturePrivateKey;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// The default policy with a cap of two members.
fn capped() -> Policy {
    Policy {
        max_members: Some(2),
        ..Policy::default()
    }
}

/// The refusal every test expects.
const REFUSED: Error = Error::Check(Check::MemberCap);

/// Extensions naming one external sender with `key`.
fn external_senders(key: &[u8]) -> Extensions {
    let senders = vec![ExternalSender {
        signature_key: key.to_vec(),
        credential: credential("server"),
    }];
    Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders.to_bytes().expect("encodes"),
    }])
}

/// Returns the Welcome a commit produced.
fn welcome_of(message: Option<MlsMessage>) -> Welcome {
    let MlsMessageBody::Welcome(w) = message.expect("adds produce a Welcome").body else {
        panic!("expected a Welcome")
    };
    w
}

/// Joins `welcome` with `name`'s KeyPackage under `policy`.
fn join(
    env: &Env<'_>,
    welcome: &Welcome,
    kp: &emls::key_package::NewKeyPackage,
    sig: SignaturePrivateKey,
    policy: Policy,
) -> Result<Member, Error> {
    let joined = Group::join(
        env,
        welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy,
        },
        &NoPsks,
    )?;
    let mut m = Member {
        group: joined.group,
        sig,
        store: BTreeMap::new(),
    };
    m.persist(&joined.changes, env.registry);
    Ok(m)
}

/// A direct conversation: Alice, capped at two, with `extensions`, adds
/// Bob, who joins under `bob_policy`.
fn dm(env: &Env<'_>, rng: &mut TestRng, extensions: Extensions, bob_policy: Policy) -> [Member; 2] {
    let mut alice = create(env, rng, b"dm", "alice", extensions);
    let changes = alice.group.set_policy(capped()).expect("encodes");
    alice.persist(&changes, env.registry);
    let (bob_kp, bob_sig) = key_package(env, rng, "bob");
    let (_, welcome) = commit(
        env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    let bob = join(env, &welcome_of(welcome), &bob_kp, bob_sig, bob_policy)
        .expect("two members are within the cap");
    [alice, bob]
}

/// A would-be member's own Add proposal (`new_member_proposal` sender)
/// for `member`'s current epoch, signed with `key`, the key of the
/// KeyPackage it adds.
fn new_member_add(member: &Member, add: Proposal, key: &SignaturePrivateKey) -> MlsMessage {
    let context = member.group.state().context();
    let content = FramedContent {
        group_id: context.group_id.clone(),
        epoch: context.epoch,
        sender: Sender::NewMemberProposal,
        authenticated_data: Vec::new(),
        content: Content::Proposal(add),
    };
    let tbs = signature_content(WireFormat::PUBLIC_MESSAGE, &content, context).expect("encodes");
    let signature = KeySigner { ops: ops(), key }.sign(&tbs).expect("signs");
    MlsMessage {
        version: ProtocolVersion::MLS10,
        body: MlsMessageBody::PublicMessage(PublicMessage {
            content,
            auth: FramedContentAuthData {
                signature,
                confirmation_tag: None,
            },
            membership_tag: None,
        }),
    }
}

/// Starts a commit from `member` and drives it to its output, without
/// merging.
fn make_commit(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &Member,
    options: CommitOptions,
) -> Result<emls::group::CommitOutput, Error> {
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

/// Merges `staged` into `member`'s group and persists it.
fn merge(env: &Env<'_>, member: &mut Member, staged: StagedCommit) {
    let (_, changes) = member.group.merge(staged).expect("merges");
    member.persist(&changes, env.registry);
}

/// Processes `message` as `member`, expecting the cap to refuse it and
/// the group to stay as it was.
#[track_caller]
fn refuses(env: &Env<'_>, member: &mut Member, message: &MlsMessage) {
    let before = common::copy(env, &member.group);
    assert_eq!(
        member
            .group
            .process(env, message, &NoPsks)
            .expect_err("refused"),
        REFUSED
    );
    assert_eq!(member.group, before);
}

/// A member at the cap can neither frame an Add proposal nor commit an
/// Add; a member without the cap can, and the capped member refuses both
/// the proposal and the commit.
#[test]
fn a_third_member_by_value_is_refused_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let [mut alice, mut bob] = dm(&env, rng, Extensions::default(), Policy::default());
    let (carol_kp, _) = key_package(&env, rng, "carol");
    let add = Proposal::Add(Box::new(carol_kp.key_package));

    assert_eq!(
        alice
            .group
            .frame_proposal(&env, add.clone(), WireFormat::PUBLIC_MESSAGE, vec![])
            .expect_err("refused"),
        REFUSED
    );
    let options = || CommitOptions {
        proposals: vec![add.clone()],
        ..CommitOptions::default()
    };
    assert_eq!(
        make_commit(&env, rng, &alice, options()).expect_err("refused"),
        REFUSED
    );

    let options = CommitOptions {
        include_cached: false,
        ..options()
    };
    let proposal = propose(&env, rng, &mut bob, add);
    refuses(&env, &mut alice, &proposal);
    let out = make_commit(&env, rng, &bob, options).expect("Bob sets no cap");
    refuses(&env, &mut alice, &out.message);
}

/// An Add cached before the cap was set: a commit naming it by reference
/// is refused, the capped member's own default commit leaves it out as
/// skipped, and its all-or-fail commit refuses the whole list.
#[test]
fn a_cached_add_is_refused_by_reference_and_skipped_when_committing() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let [mut alice, mut bob] = dm(&env, rng, Extensions::default(), Policy::default());
    let changes = alice.group.set_policy(Policy::default()).expect("encodes");
    alice.persist(&changes, &registry);
    let (carol_kp, _) = key_package(&env, rng, "carol");
    let proposal = propose(
        &env,
        rng,
        &mut bob,
        Proposal::Add(Box::new(carol_kp.key_package)),
    );
    let Received::Proposal { reference, .. } = deliver(&env, &mut alice, &proposal) else {
        panic!("expected a proposal")
    };
    let changes = alice.group.set_policy(capped()).expect("encodes");
    alice.persist(&changes, &registry);

    let out = make_commit(&env, rng, &bob, CommitOptions::default()).expect("Bob sets no cap");
    refuses(&env, &mut alice, &out.message);

    let all_or_error = make_commit(
        &env,
        rng,
        &alice,
        CommitOptions {
            cached_proposal_mode: CachedProposalMode::AllOrError,
            ..CommitOptions::default()
        },
    )
    .expect_err("one invalid cached Add fails the whole Commit");
    assert_eq!(all_or_error, REFUSED);

    let own = make_commit(&env, rng, &alice, CommitOptions::default()).expect("commits");
    assert_eq!(own.skipped, [reference]);
    merge(&env, &mut alice, own.staged);
    assert_eq!(alice.group.state().tree().leaves().count(), 2);
}

/// An Add from an external sender is refused by a capped member and by a
/// capped hub, framing it or validating it; so is one a would-be member
/// sends about itself, and a commit the hub validates.
#[test]
fn external_proposals_and_a_capped_hub_are_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);
    let (server_sig, server_pub) = ops().signature_key_pair(rng).expect("key generation");
    let [mut alice, bob] = dm(&env, rng, external_senders(&server_pub), Policy::default());
    let gi = group_info(&env, &alice, true);
    let (open_hub, _) =
        HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    let (capped_hub, _) = HubGroup::from_group_info(&env, &gi, None, capped()).expect("follows");
    let (carol_kp, carol_sig) = key_package(&env, rng, "carol");
    let add = Proposal::Add(Box::new(carol_kp.key_package.clone()));

    assert_eq!(
        capped_hub
            .frame_proposal(&env, 0, add.clone(), vec![])
            .expect_err("refused"),
        REFUSED
    );
    let (framed, request) = open_hub
        .frame_proposal(&env, 0, add.clone(), vec![])
        .expect("the open hub frames it");
    let signature = ops().sign(&server_sig, &request.content).expect("signs");
    let external = open_hub
        .finish_proposal(&env, framed, signature)
        .expect("wraps");
    refuses(&env, &mut alice, &external);
    assert_eq!(
        capped_hub
            .validate(&env, &external, None)
            .expect_err("refused"),
        REFUSED
    );

    // A would-be member's own Add, where the policy admits them.
    let changes = alice
        .group
        .set_policy(Policy {
            new_member_proposals: true,
            ..capped()
        })
        .expect("encodes");
    alice.persist(&changes, &registry);
    let own_add = new_member_add(&alice, add.clone(), &carol_sig);
    refuses(&env, &mut alice, &own_add);

    let out = make_commit(
        &env,
        rng,
        &bob,
        CommitOptions {
            proposals: vec![add],
            ..CommitOptions::default()
        },
    )
    .expect("Bob sets no cap");
    assert_eq!(
        capped_hub
            .validate(&env, &out.message, None)
            .expect_err("refused"),
        REFUSED
    );
    open_hub
        .validate(&env, &out.message, None)
        .expect("the open hub accepts it");
}

/// A Welcome into a group of three is refused under a cap of two, and so
/// is a hub starting to follow it.
#[test]
fn a_welcome_into_a_larger_group_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(4);
    let mut alice = create(&env, rng, b"group", "alice", Extensions::default());
    let (bob_kp, _) = key_package(&env, rng, "bob");
    let (carol_kp, carol_sig) = key_package(&env, rng, "carol");
    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![
                Proposal::Add(Box::new(bob_kp.key_package)),
                Proposal::Add(Box::new(carol_kp.key_package.clone())),
            ],
            ..CommitOptions::default()
        },
    );
    let welcome = welcome_of(welcome);
    let gi = group_info(&env, &alice, true);
    assert_eq!(
        HubGroup::from_group_info(&env, &gi, None, capped()).expect_err("refused"),
        REFUSED
    );
    assert_eq!(
        join(&env, &welcome, &carol_kp, carol_sig.clone(), capped())
            .err()
            .expect("refused"),
        REFUSED
    );
    let policy = Policy {
        max_members: Some(3),
        ..Policy::default()
    };
    join(&env, &welcome, &carol_kp, carol_sig, policy).expect("three are within a cap of 3");
}

/// Who joins by external commit: a name and a signature key pair.
type Joiner<'a> = (&'a str, &'a SignaturePrivateKey, Vec<u8>);

/// Joins the group of `alice`'s GroupInfo by external commit as `joiner`
/// under `policy`, resyncing `resync` if given.
fn join_external(
    env: &Env<'_>,
    rng: &mut TestRng,
    alice: &Member,
    (name, sig, public): Joiner<'_>,
    resync: Option<LeafIndex>,
    policy: Policy,
) -> Result<emls::group::ExternalJoined, Error> {
    let gi = group_info(env, alice, true);
    let step = Group::join_external(
        env,
        rng,
        &gi,
        None,
        ExternalJoinParams {
            credential: credential(name),
            signature_key: public,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync,
            authenticated_data: vec![],
            policy,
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
            key: sig,
        },
    )
}

/// An external join into a full group is refused by the joiner's own cap
/// and, made without one, by the capped members; a resync, which
/// replaces the joiner's old leaf, is not.
#[test]
fn an_external_join_into_a_full_group_is_refused_but_a_resync_is_not() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(5);
    let [mut alice, bob] = dm(&env, rng, Extensions::default(), capped());
    let (carol_sig, carol_pub) = ops().signature_key_pair(rng).expect("key generation");

    assert_eq!(
        join_external(
            &env,
            rng,
            &alice,
            ("carol", &carol_sig, carol_pub.clone()),
            None,
            capped()
        )
        .expect_err("refused"),
        REFUSED
    );
    let joined = join_external(
        &env,
        rng,
        &alice,
        ("carol", &carol_sig, carol_pub),
        None,
        Policy::default(),
    )
    .expect("Carol sets no cap");
    refuses(&env, &mut alice, &joined.message);

    let bob_pub = bob
        .group
        .state()
        .tree()
        .leaf(bob.group.own_leaf())
        .expect("Bob's leaf")
        .signature_key
        .clone();
    let resynced = join_external(
        &env,
        rng,
        &alice,
        ("bob", &bob.sig, bob_pub),
        Some(bob.group.own_leaf()),
        capped(),
    )
    .expect("a resync keeps two members");
    assert!(matches!(
        deliver(&env, &mut alice, &resynced.message),
        Received::Commit { .. }
    ));
}

/// A commit that removes Bob and adds Carol keeps two members: Carol
/// joins under the cap, and a capped hub accepts it.
#[test]
fn a_remove_and_an_add_in_one_commit_stay_within_the_cap() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(6);
    let [mut alice, mut bob] = dm(&env, rng, Extensions::default(), capped());
    let gi = group_info(&env, &alice, true);
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, capped()).expect("follows");
    let (carol_kp, carol_sig) = key_package(&env, rng, "carol");
    let out = make_commit(
        &env,
        rng,
        &alice,
        CommitOptions {
            proposals: vec![
                Proposal::Remove(bob.group.own_leaf()),
                Proposal::Add(Box::new(carol_kp.key_package.clone())),
            ],
            ..CommitOptions::default()
        },
    )
    .expect("two members after the commit");
    hub.validate(&env, &out.message, None)
        .expect("the capped hub accepts it");
    assert!(matches!(
        bob.group
            .process(&env, &out.message, &NoPsks)
            .expect("processes")
            .0,
        Received::Removed { .. }
    ));
    merge(&env, &mut alice, out.staged);
    join(
        &env,
        &welcome_of(out.welcome),
        &carol_kp,
        carol_sig,
        capped(),
    )
    .expect("two members are within the cap");
}

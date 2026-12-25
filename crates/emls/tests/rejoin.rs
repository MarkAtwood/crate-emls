//! A member that rejoins its group by external commit keeps the secrets
//! of the epochs it held before (OpenMLS #2180): the new `Group` adopts
//! the old one's past epochs, so that application messages sent in them
//! still open. Adoption is refused for another group, for epochs not
//! before the new group's, and while the old leaf is still in the group.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{Member, commit, create, credential, deliver, group_info, ops, send_app, three};
use emls::group::{CommitOptions, ExternalJoinParams, Group, JoinInput, NoPsks, Received};
use emls::messages::{
    Capabilities, Extensions, GroupInfo, MlsMessageBody, Proposal, ResumptionPskUsage,
};
use emls::registry::Registry;
use emls::state::{PartKey, Policy};
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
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

/// Joins the group of `gi` by external commit as Carol, with `old`'s
/// signature key, removing `resync`; returns the new member and the
/// commit.
fn rejoin(
    env: &Env<'_>,
    rng: &mut TestRng,
    gi: &GroupInfo,
    old: &Member,
    resync: Option<LeafIndex>,
) -> (Member, emls::messages::MlsMessage) {
    try_rejoin(env, rng, gi, old, resync).expect("the join completes")
}

/// As [`rejoin`], returning the join's error.
fn try_rejoin(
    env: &Env<'_>,
    rng: &mut TestRng,
    gi: &GroupInfo,
    old: &Member,
    resync: Option<LeafIndex>,
) -> emls::Result<(Member, emls::messages::MlsMessage)> {
    let public = old
        .group
        .state()
        .tree()
        .leaf(old.group.own_leaf())
        .expect("the old member's leaf")
        .signature_key
        .clone();
    let step = Group::join_external(
        env,
        rng,
        gi,
        None,
        ExternalJoinParams {
            credential: credential("carol"),
            signature_key: public,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync,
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
    )
    .expect("the join starts");
    let joined = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &old.sig,
        },
    )?;
    let mut member = Member {
        group: joined.group,
        sig: old.sig.clone(),
        store: BTreeMap::new(),
    };
    member.persist(&joined.changes, env.registry);
    Ok((member, joined.message))
}

/// Carol misses Bob's commit, so she cannot read what Alice sent before
/// it; she rejoins from the GroupInfo of Bob's epoch, removing her old
/// leaf. Without her old group's epochs, Alice's message is from an epoch
/// she does not hold; once her new group adopts them, persisted with the
/// join, it opens, and its replay does not. Of her old epochs, she adopts
/// those her policy keeps, two before the current one: not the epoch
/// before Alice's message.
#[test]
fn a_rejoined_member_reads_messages_from_before_the_rejoin() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(130);
    let [mut alice, mut bob, mut carol_before] = three(&env, rng);
    let too_old = alice.group.state().epoch();
    let (m, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &m);
    deliver(&env, &mut carol_before, &m);
    let sent_in = alice.group.state().epoch();
    let late = send_app(&env, rng, &mut alice, b"before the rejoin");
    let (m, _) = commit(&env, rng, &mut bob, CommitOptions::default());
    deliver(&env, &mut alice, &m);
    let gi = group_info(&env, &bob, true);

    let (mut carol, joining) = rejoin(&env, rng, &gi, &carol_before, Some(LeafIndex(2)));
    deliver(&env, &mut alice, &joining);
    deliver(&env, &mut bob, &joining);
    let before = common::copy(&env, &carol.group);
    assert_eq!(
        carol.group.process(&env, &late, &NoPsks).unwrap_err(),
        Error::Check(Check::PastEpoch)
    );
    assert_eq!(carol.group, before);

    let changes = carol
        .group
        .adopt_past_epochs(&env, common::copy(&env, &carol_before.group))
        .expect("adopts");
    assert!(
        changes
            .put
            .iter()
            .any(|(k, _)| *k == PartKey::Epoch(sent_in))
    );
    assert!(carol_before.store.contains_key(&PartKey::Epoch(too_old)));
    assert!(
        !changes
            .put
            .iter()
            .any(|(k, _)| *k == PartKey::Epoch(too_old))
    );
    carol.persist(&changes, &registry);
    // An Epoch part is the format byte, the secret tree size (4 bytes),
    // then the optional init secret: absent, for a past epoch.
    assert_eq!(carol_before.store[&PartKey::Epoch(sent_in)][5], 1);
    assert_eq!(carol.store[&PartKey::Epoch(sent_in)][5], 0);
    assert!(matches!(
        deliver(&env, &mut carol, &late),
        Received::Application { epoch, sender: LeafIndex(0), ref data, .. }
            if epoch == sent_in && data == b"before the rejoin"
    ));
    assert!(matches!(
        carol.group.process(&env, &late, &NoPsks),
        Err(emls::Error::SecretTree(
            emls::secret_tree::SecretTreeError::GenerationConsumed(0)
        ))
    ));

    let hello = send_app(&env, rng, &mut alice, b"after");
    assert!(matches!(
        deliver(&env, &mut carol, &hello),
        Received::Application { .. }
    ));
}

/// A member rejoining with its old signature key without removing its old
/// leaf is refused before the commit is returned, for the duplicate key
/// every member would refuse it for (RFC 9420 §7.3), so the joiner never
/// holds a group no member shares.
#[test]
fn a_rejoin_that_keeps_the_old_leaf_is_refused_by_the_joiner() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(137);
    let [alice, _bob, carol_before] = three(&env, rng);
    let gi = group_info(&env, &alice, true);
    assert!(matches!(
        try_rejoin(&env, rng, &gi, &carol_before, None),
        Err(Error::Tree(emls::tree::TreeError::DuplicateSignatureKey(_)))
    ));
}

/// Adoption changes nothing and is refused for a group of another group
/// ID (`GroupId`), for epochs not before the new group's own
/// (`PreviousEpochs`), and for a group whose member's leaf the rejoin did
/// not remove (`PreviousLeafRemains`): Bob's, who is still in the group.
#[test]
fn adoption_is_refused_unless_the_epochs_are_the_rejoined_members() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(131);
    let [mut alice, bob, carol_before] = three(&env, rng);
    commit(&env, rng, &mut alice, CommitOptions::default());
    let gi = group_info(&env, &alice, true);
    let other = create(&env, rng, b"another group", "carol", Extensions::default());

    let (mut carol, _) = rejoin(&env, rng, &gi, &carol_before, Some(LeafIndex(2)));
    let before = common::copy(&env, &carol.group);
    for (previous, check) in [
        (common::copy(&env, &other.group), Check::GroupId),
        (common::copy(&env, &carol.group), Check::PreviousEpochs),
        (common::copy(&env, &bob.group), Check::PreviousLeafRemains),
    ] {
        assert_eq!(
            carol.group.adopt_past_epochs(&env, previous).unwrap_err(),
            Error::Check(check)
        );
        assert_eq!(carol.group, before);
    }
}

/// Adopted epochs are kept by age too: with five past epochs kept but
/// none for more than 10 seconds, Carol, adopting at time 100, keeps her
/// old current epoch, which ends then, and not the one before it, which
/// ended at time 1. At 111 the adopted epoch has expired in turn.
#[test]
fn adopted_epochs_are_kept_by_age() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(132);
    let [mut alice, mut bob, mut carol_before] = three(&env, rng);
    let aged = alice.group.state().epoch();
    let (m, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &m);
    deliver(&env, &mut carol_before, &m);
    let ending = carol_before.group.state().epoch();
    commit(&env, rng, &mut bob, CommitOptions::default());
    let gi = group_info(&env, &bob, true);
    let (mut carol, _) = rejoin(&env, rng, &gi, &carol_before, Some(LeafIndex(2)));
    let changes = carol
        .group
        .set_policy(Policy {
            past_epochs: 5,
            past_epoch_max_age: Some(10),
            ..Policy::default()
        })
        .expect("encodes");
    carol.persist(&changes, &registry);

    let later = Env { now: 100, ..env };
    let changes = carol
        .group
        .adopt_past_epochs(&later, common::copy(&env, &carol_before.group))
        .expect("adopts");
    let adopted: Vec<_> = changes
        .put
        .iter()
        .filter_map(|(k, _)| match k {
            PartKey::Epoch(e) => Some(*e),
            _ => None,
        })
        .collect();
    assert_eq!(adopted, [ending]);
    assert!(carol_before.store.contains_key(&PartKey::Epoch(aged)));
    carol.persist(&changes, &registry);

    let expired = carol
        .group
        .expire_past_epochs(&Env { now: 111, ..env })
        .expect("expires");
    assert!(expired.erase.contains(&PartKey::Epoch(ending)));
}

/// An adopted epoch knows its members, though the epoch after it is not
/// kept: Carol rejoins, adopts her old group's epochs, and joins a group
/// Alice branches from one of them (RFC 9420 §11.3), which she checks
/// against the members of that epoch.
#[test]
fn a_rejoined_member_joins_a_branch_from_an_adopted_epoch() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(131);
    let [alice, mut bob, carol_before] = three(&env, rng);
    let branched_from = alice.group.state().epoch();
    let psk = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    let (m, _) = commit(&env, rng, &mut bob, CommitOptions::default());
    let mut alice = alice;
    deliver(&env, &mut alice, &m);
    let gi = group_info(&env, &bob, true);
    let (mut carol, joining) = rejoin(&env, rng, &gi, &carol_before, Some(LeafIndex(2)));
    deliver(&env, &mut alice, &joining);
    let changes = carol
        .group
        .adopt_past_epochs(&env, common::copy(&env, &carol_before.group))
        .expect("adopts");
    carol.persist(&changes, &registry);
    // Her new group starts two epochs on, so the one after the adopted
    // epoch is not kept.
    assert_eq!(carol.group.state().epoch(), branched_from + 2);

    let sub = create(&env, rng, b"branch", "alice", Extensions::default());
    let (carol_kp, _) = common::key_package(&env, rng, "carol");
    let step = sub
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![
                    Proposal::Psk(psk),
                    Proposal::Add(Box::new(carol_kp.key_package.clone())),
                ],
                ..CommitOptions::default()
            },
            &alice.group,
        )
        .expect("the branch commit starts");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sub.sig,
        },
    )
    .expect("the branch commit completes");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("expected a Welcome")
    };
    let joined = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &carol_kp.key_package,
            private: &carol_kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &carol.group,
    )
    .expect("Carol joins the branch");
    assert_eq!(joined.group.state().epoch(), 1);
}

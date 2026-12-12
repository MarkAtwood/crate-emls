//! Membership across emls and mls-rs: a large mixed group with mass
//! removes then adds (blanks, unmerged leaves, truncation; RFC 9420 §7.7,
//! §7.8, §12.1); commits arriving while the receiver has its own commit
//! pending (§14); resynchronization by external commit (§12.4.3.2);
//! Welcome variants (§12.4.3.1); and GREASE (§13.5). Every member agrees
//! on the epoch authenticator and an exported secret after every step.

mod common;

use common::*;
use emls::group::{CommitOptions, Received};
use emls::messages::{MlsMessage, MlsMessageBody, Proposal};
use emls::registry::Registry;
use emls::tree::LeafIndex;
use emls_test_vectors::TestRng;
use mls_rs::client_builder::MlsConfig;
use mls_rs::group::ReceivedMessage;
use mls_rs::time::MlsTime;

/// The name of the large group's emls member number `i`.
fn emls_name(i: usize) -> &'static str {
    Box::leak(format!("e{i:02}").into_boxed_str())
}

/// The members of a mixed group, by side.
struct Crowd<C: MlsConfig> {
    /// The emls members.
    emls: Vec<Emls>,
    /// The mls-rs members.
    mls_rs: Vec<mls_rs::Group<C>>,
}

impl<C: MlsConfig> Crowd<C> {
    /// Every member delivers `commit`, except the emls member `from_emls`
    /// or the mls-rs member `from_mls_rs` that sent it; members it removes
    /// leave the crowd.
    fn deliver(
        &mut self,
        env: &emls::Env<'_>,
        commit: &MlsMessage,
        from_emls: Option<usize>,
        from_mls_rs: Option<usize>,
    ) {
        let mut i = 0;
        self.emls.retain_mut(|m| {
            let me = i;
            i += 1;
            from_emls == Some(me) || !matches!(m.process(env, commit), Received::Removed { .. })
        });
        let mut i = 0;
        self.mls_rs.retain_mut(|g| {
            let me = i;
            i += 1;
            from_mls_rs == Some(me) || !removed(mls_rs_receive(g, commit))
        });
    }

    /// Asserts that every member agrees.
    #[track_caller]
    fn agree(&self) {
        let mut all: Vec<&dyn Member> = Vec::new();
        all.extend(self.emls.iter().map(|m| m as &dyn Member));
        all.extend(self.mls_rs.iter().map(|g| g as &dyn Member));
        agree(&all);
    }

    /// The number of leaves in the tree, as the first emls member sees it,
    /// checked against the first mls-rs member's.
    fn leaf_count(&self) -> u32 {
        let emls = self.emls[0].state().state().tree().size().leaves();
        let mls_rs = self.mls_rs[0].export_tree().total_leaf_count();
        assert_eq!(emls, mls_rs, "leaf count");
        mls_rs
    }
}

/// A group of 51, 26 emls and 25 mls-rs members, added in one emls commit,
/// survives mass removes then adds: an mls-rs member removes 24 members
/// of both sides, leaving blanks; an emls member adds 14 into the blanks,
/// leaving unmerged leaves; an mls-rs member commits a path through them;
/// an emls member removes every member in the right half, truncating the
/// tree from 64 leaves to 32; a member added last commits. Every member agrees after every commit.
#[test]
fn large_group_with_mass_removes_then_adds() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(401);
    let mut first = Emls::new(rng, emls_name(0));
    first.create(&env, rng, b"a crowd");

    let mut joiners = Vec::new();
    let mut proposals = Vec::new();
    let mut clients = Vec::new();
    for i in 1..26 {
        let emls = Emls::new(rng, emls_name(i));
        let kp = emls.key_package(&env, rng);
        proposals.push(Proposal::Add(Box::new(kp.key_package.clone())));
        joiners.push((emls, kp));
        let client = mls_rs_client(&format!("m{i:02}"));
        proposals.push(mls_rs_add(&client));
        clients.push(client);
    }
    let (_, welcome) = first.commit_proposals(&env, rng, proposals);
    let welcome = welcome.expect("a Welcome");
    let mut crowd = Crowd {
        emls: vec![first],
        mls_rs: Vec::new(),
    };
    for (mut emls, kp) in joiners {
        emls.join(&env, &welcome, &kp);
        crowd.emls.push(emls);
    }
    for client in &clients {
        let (group, _) = client
            .join_group(None, &to_mls_rs(&welcome), mls_rs_now())
            .expect("mls-rs joins");
        crowd.mls_rs.push(group);
    }
    assert_eq!(crowd.emls.len() + crowd.mls_rs.len(), 51);
    crowd.agree();

    // An mls-rs member removes 24, 12 of each side: leaves 3, 4, 7, 8, ...,
    // 47, 48 (emls members hold the odd leaves, mls-rs the even ones).
    assert_eq!(crowd.mls_rs[0].current_member_index(), 2);
    let mut builder = crowd.mls_rs[0].commit_builder();
    for leaf in (3..=48).filter(|l| l % 4 == 3 || l % 4 == 0) {
        builder = builder.remove_member(leaf).expect("removes");
    }
    let out = builder.build().expect("commits");
    crowd.mls_rs[0].apply_pending_commit().expect("merges");
    crowd.deliver(&env, &to_emls(&out.commit_message), None, Some(0));
    assert_eq!(crowd.emls.len() + crowd.mls_rs.len(), 27);
    crowd.agree();

    // An emls member adds 14 of both sides into the blanks.
    let mut joiners = Vec::new();
    let mut proposals = Vec::new();
    let mut clients = Vec::new();
    for i in 26..33 {
        let emls = Emls::new(rng, emls_name(i));
        let kp = emls.key_package(&env, rng);
        proposals.push(Proposal::Add(Box::new(kp.key_package.clone())));
        joiners.push((emls, kp));
        let client = mls_rs_client(&format!("m{i:02}"));
        proposals.push(mls_rs_add(&client));
        clients.push(client);
    }
    let (commit, welcome) = crowd.emls[0].commit_proposals(&env, rng, proposals);
    crowd.deliver(&env, &commit, Some(0), None);
    let welcome = welcome.expect("a Welcome");
    for (mut emls, kp) in joiners {
        emls.join(&env, &welcome, &kp);
        crowd.emls.push(emls);
    }
    for client in &clients {
        let (group, _) = client
            .join_group(None, &to_mls_rs(&welcome), mls_rs_now())
            .expect("mls-rs joins");
        crowd.mls_rs.push(group);
    }
    assert_eq!(crowd.emls.len() + crowd.mls_rs.len(), 41);
    assert_eq!(crowd.leaf_count(), 64);
    crowd.agree();

    // An mls-rs member commits a path through the unmerged leaves.
    let (commit, _) = mls_rs_commit(&mut crowd.mls_rs[1]);
    crowd.deliver(&env, &commit, None, Some(1));
    crowd.agree();

    // An emls member removes every member in the right half of the tree,
    // which truncates it to 32 leaves (§7.8).
    let rightmost: Vec<Proposal> = crowd
        .emls
        .iter()
        .map(|m| m.leaf())
        .chain(crowd.mls_rs.iter().map(|g| g.current_member_index()))
        .filter(|&l| l >= 32)
        .map(|l| Proposal::Remove(LeafIndex(l)))
        .collect();
    assert!(!rightmost.is_empty());
    let (commit, _) = crowd.emls[0].commit_proposals(&env, rng, rightmost);
    crowd.deliver(&env, &commit, Some(0), None);
    assert_eq!(crowd.leaf_count(), 32, "the tree is truncated");
    crowd.agree();

    // The emls member added last commits.
    let last = crowd.emls.len() - 1;
    let (commit, _) = crowd.emls[last].commit(&env, rng, CommitOptions::default());
    crowd.deliver(&env, &commit, Some(last), None);
    crowd.agree();
}

/// Commits arrive while the receiver has its own commit pending (§14:
/// only one commit of an epoch takes effect). emls follows mls-rs's
/// commit and then its removal while its own commit is staged; mls-rs
/// follows an emls external commit and then emls's removal of it while
/// its own commit is pending. Each receiver drops its own commit.
#[test]
fn commits_arrive_while_one_is_pending() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(402);
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"pending");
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

    // emls stages a commit; mls-rs's arrives first and wins.
    let _ = alice.commit_pending(&env, rng, CommitOptions::default(), None);
    let (commit, _) = mls_rs_commit(&mut bob_group);
    alice.process(&env, &commit);
    mls_rs_receive(&mut carol_group, &commit);
    agree(&[&alice, &bob_group, &carol_group]);

    // mls-rs has a commit pending; an emls external commit arrives first.
    let _ = bob_group.commit(vec![]).expect("mls-rs commits");
    assert!(bob_group.has_pending_commit());
    let info = carol_group
        .group_info_message_allowing_ext_commit(true)
        .expect("GroupInfo");
    let mut dave = Emls::new(rng, "dave");
    let commit = dave.join_external(&env, rng, &to_emls(&info), None);
    mls_rs_receive(&mut bob_group, &commit);
    assert!(!bob_group.has_pending_commit());
    alice.process(&env, &commit);
    mls_rs_receive(&mut carol_group, &commit);
    agree(&[&alice, &dave, &bob_group, &carol_group]);

    // mls-rs has a commit pending; emls removes it.
    let _ = bob_group.commit(vec![]).expect("mls-rs commits");
    let bob_leaf = bob_group.current_member_index();
    let (commit, _) =
        alice.commit_proposals(&env, rng, vec![Proposal::Remove(LeafIndex(bob_leaf))]);
    assert!(removed(mls_rs_receive(&mut bob_group, &commit)));
    dave.process(&env, &commit);
    mls_rs_receive(&mut carol_group, &commit);
    agree(&[&alice, &dave, &carol_group]);

    // emls stages a commit; mls-rs's removal of it arrives first.
    let _ = alice.commit_pending(&env, rng, CommitOptions::default(), None);
    let out = carol_group
        .commit_builder()
        .remove_member(alice.leaf())
        .expect("removes")
        .build()
        .expect("commits");
    carol_group.apply_pending_commit().expect("merges");
    let commit = to_emls(&out.commit_message);
    assert!(matches!(
        alice.process(&env, &commit),
        Received::Removed { .. }
    ));
    dave.process(&env, &commit);
    agree(&[&dave, &carol_group]);
}

/// Resync by external commit (§12.4.3.2) both ways: an emls member that
/// lost its state rejoins an mls-rs group with fresh keys and the same
/// identity, removing its old leaf; an mls-rs member does the same in an
/// emls group. The new leaf takes the old one's place, the old client
/// sees its removal, and data flows afterwards.
#[test]
fn resync_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(403);

    // emls resyncs among mls-rs members.
    let alice = mls_rs_client("alice");
    let mut alice_group = alice
        .create_group(Default::default(), Default::default(), mls_rs_now())
        .expect("mls-rs creates");
    let mut bob = Emls::new(rng, "bob");
    let (bob_kp, bob_private) = bob.mls_rs_key_package(&env, rng);
    let out = alice_group
        .commit_builder()
        .add_member(bob_kp)
        .expect("adds")
        .commit_time(MlsTime::from(NOW))
        .build()
        .expect("commits");
    alice_group.apply_pending_commit().expect("merges");
    bob.join(&env, &to_emls(&out.welcome_messages[0]), &bob_private);
    let (commit, _) = mls_rs_commit(&mut alice_group);
    bob.process(&env, &commit);
    agree(&[&bob, &alice_group]);

    let info = alice_group
        .group_info_message_allowing_ext_commit(true)
        .expect("GroupInfo");
    let mut bob2 = Emls::new(rng, "bob");
    let old_leaf = bob.leaf();
    let commit = bob2.join_external(&env, rng, &to_emls(&info), Some(old_leaf));
    mls_rs_receive(&mut alice_group, &commit);
    assert!(matches!(
        bob.process(&env, &commit),
        Received::Removed { .. }
    ));
    assert_eq!(bob2.leaf(), old_leaf);
    agree(&[&bob2, &alice_group]);
    let m = bob2.send(&env, rng, b"back");
    assert_eq!(mls_rs_read(&mut alice_group, &m), b"back");

    // mls-rs resyncs among emls members.
    let mut carol = Emls::new(rng, "carol");
    carol.create(&env, rng, b"resync in emls");
    let dave = mls_rs_client("dave");
    let (_, welcome) = carol.commit_proposals(&env, rng, vec![mls_rs_add(&dave)]);
    let (mut dave_group, _) = dave
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("joins");
    agree(&[&carol, &dave_group]);

    let old_leaf = dave_group.current_member_index();
    let dave2 = mls_rs_client("dave");
    let (mut dave2_group, commit) = dave2
        .external_commit_builder()
        .expect("builder")
        .with_removal(old_leaf)
        .build(carol.group_info(&env, rng))
        .expect("mls-rs resyncs");
    let commit = to_emls(&commit);
    carol.process(&env, &commit);
    assert!(removed(mls_rs_receive(&mut dave_group, &commit)));
    assert_eq!(dave2_group.current_member_index(), old_leaf);
    agree(&[&carol, &dave2_group]);
    let m = mls_rs_send(&mut dave2_group, b"back");
    assert_eq!(carol.read(&env, &m), b"back");
}

/// Welcome variants (§12.4.3.1): mls-rs sends one Welcome per joiner,
/// without the tree, which emls joins given the tree out of band; emls
/// sends a Welcome without the tree, which mls-rs joins given it, and
/// one Welcome per joiner, from which each mls-rs joiner joins.
#[test]
fn welcomes_per_joiner_and_trees_out_of_band() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(404);
    let options = MlsRsOptions {
        commit: mls_rs::mls_rules::CommitOptions::new()
            .with_single_welcome_message(false)
            .with_ratchet_tree_extension(false),
        ..MlsRsOptions::default()
    };
    let alice = mls_rs_client_with(rustcrypto(), "alice", &options);
    let mut alice_group = alice
        .create_group(Default::default(), Default::default(), mls_rs_now())
        .expect("mls-rs creates");
    let mut bob = Emls::new(rng, "bob");
    let mut carol = Emls::new(rng, "carol");
    let (bob_kp, bob_private) = bob.mls_rs_key_package(&env, rng);
    let (carol_kp, carol_private) = carol.mls_rs_key_package(&env, rng);
    let out = alice_group
        .commit_builder()
        .add_member(bob_kp)
        .expect("adds")
        .add_member(carol_kp)
        .expect("adds")
        .commit_time(MlsTime::from(NOW))
        .build()
        .expect("commits");
    alice_group.apply_pending_commit().expect("merges");
    assert_eq!(out.welcome_messages.len(), 2, "one Welcome per joiner");
    let tree = tree_to_emls(out.ratchet_tree().expect("the tree out of band"));
    let welcomes: Vec<MlsMessage> = out.welcome_messages.iter().map(to_emls).collect();
    // Each joiner finds its own Welcome by trying them.
    for (member, private) in [(&mut bob, &bob_private), (&mut carol, &carol_private)] {
        let mine = welcomes
            .iter()
            .find(|w| {
                let MlsMessageBody::Welcome(w) = &w.body else {
                    return false;
                };
                emls::group::Group::join(
                    &env,
                    w,
                    emls::group::JoinInput {
                        key_package: &private.key_package,
                        private: &private.private,
                        ratchet_tree: Some(&tree),
                        policy: member.policy,
                    },
                    &emls::group::NoPsks,
                )
                .is_ok()
            })
            .expect("a Welcome for the joiner");
        member.join_with(&env, mine, private, Some(&tree), None);
    }
    agree(&[&bob, &carol, &alice_group]);

    // emls sends a Welcome without the tree.
    let dave = mls_rs_client("dave");
    let (commit, welcome) = bob.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![mls_rs_add(&dave)],
            ratchet_tree_in_welcome: false,
            ..CommitOptions::default()
        },
    );
    mls_rs_receive(&mut alice_group, &commit);
    carol.process(&env, &commit);
    let (mut dave_group, _) = dave
        .join_group(
            Some(tree_to_mls_rs(bob.state())),
            &to_mls_rs(&welcome.expect("a Welcome")),
            mls_rs_now(),
        )
        .expect("mls-rs joins with the tree out of band");
    agree(&[&bob, &carol, &alice_group, &dave_group]);

    // emls sends one Welcome per joiner.
    let (erin, frank) = (mls_rs_client("erin"), mls_rs_client("frank"));
    let out = carol.commit_pending(
        &env,
        rng,
        CommitOptions {
            proposals: vec![mls_rs_add(&erin), mls_rs_add(&frank)],
            welcome_per_joiner: true,
            ..CommitOptions::default()
        },
        None,
    );
    let _ = carol.group().merge(out.staged).expect("merges");
    assert!(out.welcome.is_none());
    assert_eq!(out.joiner_welcomes.len(), 2, "one Welcome per joiner");
    bob.process(&env, &out.message);
    mls_rs_receive(&mut alice_group, &out.message);
    mls_rs_receive(&mut dave_group, &out.message);
    let mut joined = Vec::new();
    for (client, entry) in [&erin, &frank].into_iter().zip(&out.joiner_welcomes) {
        let MlsMessageBody::Welcome(welcome) = &entry.welcome.body else {
            panic!("expected a Welcome")
        };
        assert_eq!(welcome.secrets.len(), 1, "only the joiner's own secrets");
        let (group, _) = client
            .join_group(None, &to_mls_rs(&entry.welcome), mls_rs_now())
            .expect("mls-rs joins from its own Welcome");
        joined.push(group);
    }
    agree(&[
        &bob,
        &carol,
        &alice_group,
        &dave_group,
        &joined[0],
        &joined[1],
    ]);
}

/// Whether any of a leaf's capabilities lists hold a GREASE value.
fn greased(capabilities: &emls::messages::Capabilities) -> bool {
    use emls::grease::is_grease;
    capabilities.cipher_suites.iter().any(|v| is_grease(v.0))
        || capabilities.extensions.iter().any(|v| is_grease(v.0))
        || capabilities.proposals.iter().any(|v| is_grease(v.0))
        || capabilities.credentials.iter().any(|v| is_grease(v.0))
}

/// GREASE both ways (§13.5): emls members put GREASE values in their
/// capabilities, leaf extensions and KeyPackage extensions, and mls-rs,
/// built with its `grease` feature (on by default here), in its own; each
/// side joins the other's group, both commit with paths whose leaves carry
/// them, and every member agrees.
#[test]
fn grease_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(405);
    let grease = |rng: &mut TestRng, member: &mut Emls| {
        emls::grease::capabilities(rng, &mut member.capabilities).expect("greases");
        emls::grease::leaf_extension(rng, &mut member.capabilities, &mut member.leaf_extensions)
            .expect("greases");
    };

    // An emls member with GREASE joins an mls-rs group.
    let alice = mls_rs_client("alice");
    let mut alice_group = alice
        .create_group(Default::default(), Default::default(), mls_rs_now())
        .expect("mls-rs creates");
    let mut bob = Emls::new(rng, "bob");
    grease(rng, &mut bob);
    let mut kp_extensions = emls::messages::Extensions::default();
    emls::grease::key_package_extension(rng, &mut bob.capabilities, &mut kp_extensions)
        .expect("greases");
    let bob_kp = bob.key_package_with(&env, rng, kp_extensions);
    assert!(greased(&bob_kp.key_package.leaf_node.capabilities));
    let out = alice_group
        .commit_builder()
        .add_member(to_mls_rs(&message(MlsMessageBody::KeyPackage(
            bob_kp.key_package.clone(),
        ))))
        .expect("mls-rs accepts a greased KeyPackage")
        .commit_time(MlsTime::from(NOW))
        .build()
        .expect("commits");
    alice_group.apply_pending_commit().expect("merges");
    bob.join(&env, &to_emls(&out.welcome_messages[0]), &bob_kp);
    agree(&[&bob, &alice_group]);

    // An mls-rs member with GREASE joins an emls group.
    let mut carol = Emls::new(rng, "carol");
    grease(rng, &mut carol);
    carol.create(&env, rng, b"greased");
    let dave = mls_rs_client("dave");
    let MlsMessageBody::KeyPackage(dave_kp) = mls_rs_key_package(&dave).body else {
        panic!("expected a KeyPackage")
    };
    if cfg!(feature = "grease") {
        assert!(greased(&dave_kp.leaf_node.capabilities), "mls-rs greases");
    }
    let (_, welcome) = carol.commit_proposals(&env, rng, vec![Proposal::Add(Box::new(dave_kp))]);
    let (mut dave_group, _) = dave
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("mls-rs joins a greased group");
    agree(&[&carol, &dave_group]);

    // Commits with paths both ways in each group.
    for (emls, group) in [(&mut bob, &mut alice_group), (&mut carol, &mut dave_group)] {
        let (commit, _) = emls.commit(&env, rng, CommitOptions::default());
        assert!(matches!(
            mls_rs_receive(group, &commit),
            ReceivedMessage::Commit(_)
        ));
        let (commit, _) = mls_rs_commit(group);
        emls.process(&env, &commit);
        agree(&[&*emls, &*group]);
    }
}

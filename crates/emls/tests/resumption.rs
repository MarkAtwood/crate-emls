//! Reinitialization and subgroup branching (RFC 9420 §11.2, §11.3): a
//! ReInit commit closes the old group; a new group created with a reinit
//! or branch resumption PSK is joined by members who hold the old group,
//! and both its creator and its joiners check it against the old group.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{Member, agree, commit, create, credential, deliver, key_package, ops, rewrap, three};
use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, NoPsks, PskStore, Received,
};
use emls::key_package::NewKeyPackage;
use emls::messages::{
    Capabilities, CipherSuite, Extension, ExtensionType, Extensions, MlsMessage, MlsMessageBody,
    Proposal, ProtocolVersion, Psk, ReInit, ResumptionPskUsage,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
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

/// The new group's context extensions: a `required_capabilities` that
/// requires nothing.
fn new_extensions() -> Extensions {
    Extensions(vec![Extension {
        extension_type: ExtensionType::REQUIRED_CAPABILITIES,
        extension_data: vec![0, 0, 0],
    }])
}

/// Starts a commit from `member` with `proposals`, looking PSKs up in
/// `psks`, and completes it.
fn try_commit(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &Member,
    proposals: Vec<Proposal>,
    psks: &dyn PskStore,
) -> Result<emls::group::CommitOutput, Error> {
    let options = CommitOptions {
        proposals,
        ..CommitOptions::default()
    };
    let step = member.group.commit(env, rng, options, psks)?;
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

/// Joins `welcome` with `kp`, looking PSKs up in `psks`.
fn join(
    env: &Env<'_>,
    welcome: &MlsMessage,
    kp: &NewKeyPackage,
    psks: &dyn PskStore,
) -> Result<Group, Error> {
    let MlsMessageBody::Welcome(w) = &welcome.body else {
        panic!("expected a Welcome")
    };
    Group::join(
        env,
        w,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        psks,
    )
    .map(|j| j.group)
}

/// A member of a new group, from a joined group and a fresh key.
fn member(group: Group, sig: emls_crypto::SignaturePrivateKey) -> Member {
    Member {
        group,
        sig,
        store: BTreeMap::new(),
    }
}

/// The whole reinitialization: the ReInit commit closes the old group to
/// handshakes and sending, and its parameters stay readable from the
/// group, reloaded from its store too; the new group, created with the
/// ReInit's parameters and a reinit PSK, is joined by every old member.
#[test]
fn reinitialization() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(41);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let reinit = ReInit {
        group_id: b"reinit-2".to_vec(),
        version: ProtocolVersion::MLS10,
        cipher_suite: common::SUITE,
        extensions: new_extensions(),
    };
    assert_eq!(alice.group.state().reinit(), None);
    let (m, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::ReInit(reinit.clone())],
            ..CommitOptions::default()
        },
    );
    for member in [&mut bob, &mut carol] {
        let got = deliver(&env, member, &m);
        assert!(matches!(got, Received::Commit { reinit: Some(ref r), .. } if *r == reinit));
    }
    agree(&env, &[&alice, &bob, &carol]);
    for member in [&alice, &bob, &carol] {
        assert_eq!(member.group.state().reinit(), Some(&reinit));
    }
    let reloaded = Group::from_parts(bob.store.iter().map(|(k, v)| (k, v.as_slice())), &registry)
        .expect("Bob's store rebuilds his group");
    assert_eq!(reloaded.state().reinit(), Some(&reinit));

    // The old group is closed to this member's handshakes and data.
    assert_eq!(
        alice
            .group
            .commit(&env, rng, CommitOptions::default(), &NoPsks)
            .err(),
        Some(Error::Check(Check::Reinitialized))
    );
    assert_eq!(
        alice
            .group
            .frame_application(&env, b"x".to_vec(), vec![])
            .err(),
        Some(Error::Check(Check::Reinitialized))
    );

    // Bob creates the new group and adds Alice and Carol with a reinit PSK.
    let new_bob = create(
        &env,
        rng,
        &reinit.group_id,
        "bob",
        reinit.extensions.clone(),
    );
    let psk = bob
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Reinit)
        .expect("a PSK ID");
    let (alice_kp, alice_sig) = key_package(&env, rng, "alice");
    let (carol_kp, carol_sig) = key_package(&env, rng, "carol");

    // Leaving an old member out is refused before anything is sent.
    assert_eq!(
        try_commit(
            &env,
            rng,
            &new_bob,
            vec![
                Proposal::Psk(psk.clone()),
                Proposal::Add(Box::new(alice_kp.key_package.clone())),
            ],
            &bob.group,
        )
        .err(),
        Some(Error::Check(Check::ResumptionMembers))
    );

    let out = try_commit(
        &env,
        rng,
        &new_bob,
        vec![
            Proposal::Psk(psk),
            Proposal::Add(Box::new(alice_kp.key_package.clone())),
            Proposal::Add(Box::new(carol_kp.key_package.clone())),
        ],
        &bob.group,
    )
    .expect("the reinit commit");
    let mut new_bob = new_bob;
    let _ = new_bob.group.merge(out.staged).expect("merges");
    let welcome = out.welcome.expect("a Welcome");

    // A joiner without the old group cannot join.
    assert_eq!(
        join(&env, &welcome, &carol_kp, &NoPsks).err(),
        Some(Error::Check(Check::PskUnknown))
    );
    let new_alice = member(
        join(&env, &welcome, &alice_kp, &alice.group).expect("joins"),
        alice_sig,
    );
    let new_carol = member(
        join(&env, &welcome, &carol_kp, &carol.group).expect("joins"),
        carol_sig,
    );
    agree(&env, &[&new_bob, &new_alice, &new_carol]);
    assert_eq!(
        new_alice.group.state().context().extensions,
        reinit.extensions
    );
}

/// A new group whose parameters differ from the ReInit is refused.
#[test]
fn reinit_with_other_parameters_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(42);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let reinit = ReInit {
        group_id: b"reinit-2".to_vec(),
        version: ProtocolVersion::MLS10,
        cipher_suite: common::SUITE,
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
    deliver(&env, &mut bob, &m);
    deliver(&env, &mut carol, &m);
    let wrong = create(&env, rng, b"another-id", "bob", Extensions::default());
    let psk = bob
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Reinit)
        .expect("a PSK ID");
    let (alice_kp, _) = key_package(&env, rng, "alice");
    let (carol_kp, _) = key_package(&env, rng, "carol");
    assert_eq!(
        try_commit(
            &env,
            rng,
            &wrong,
            vec![
                Proposal::Psk(psk),
                Proposal::Add(Box::new(alice_kp.key_package)),
                Proposal::Add(Box::new(carol_kp.key_package)),
            ],
            &bob.group,
        )
        .err(),
        Some(Error::Check(Check::ResumptionMismatch))
    );
}

/// A subgroup branched from a group with some of its members is joined by
/// them; adding someone the old group lacks is refused.
#[test]
fn subgroup_branching() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(43);
    let [alice, bob, _carol] = three(&env, rng);
    let sub = create(&env, rng, b"branch", "alice", Extensions::default());
    let psk = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    let (bob_kp, bob_sig) = key_package(&env, rng, "bob");
    let (dave_kp, _) = key_package(&env, rng, "dave");

    assert_eq!(
        try_commit(
            &env,
            rng,
            &sub,
            vec![
                Proposal::Psk(psk.clone()),
                Proposal::Add(Box::new(dave_kp.key_package)),
            ],
            &alice.group,
        )
        .err(),
        Some(Error::Check(Check::ResumptionMembers))
    );

    let out = try_commit(
        &env,
        rng,
        &sub,
        vec![
            Proposal::Psk(psk),
            Proposal::Add(Box::new(bob_kp.key_package.clone())),
        ],
        &alice.group,
    )
    .expect("the branch commit");
    let mut sub = sub;
    let _ = sub.group.merge(out.staged).expect("merges");
    let new_bob = member(
        join(&env, &out.welcome.expect("a Welcome"), &bob_kp, &bob.group).expect("joins"),
        bob_sig,
    );
    agree(&env, &[&sub, &new_bob]);
}

/// Reinit and branch PSKs are refused outside a new group's first commit,
/// and a commit may carry only one of them.
#[test]
fn linking_psks_are_confined_to_the_first_commit() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(44);
    let [alice, _, _] = three(&env, rng);
    let branch = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    assert_eq!(
        try_commit(
            &env,
            rng,
            &alice,
            vec![Proposal::Psk(branch.clone())],
            &alice.group
        )
        .err(),
        Some(Error::Check(Check::PskUsage))
    );
    let sub = create(&env, rng, b"branch", "alice", Extensions::default());
    let another = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    assert_eq!(
        try_commit(
            &env,
            rng,
            &sub,
            vec![Proposal::Psk(branch), Proposal::Psk(another)],
            &alice.group
        )
        .err(),
        Some(Error::Check(Check::PskUsage))
    );
}

/// A reinit PSK's nonce has the hash length of the suite the ReInit moves
/// to, the group the PSK is injected into (§8.4: KDF.Nh "for the cipher
/// suite of the group into which the PSK is being injected"), here 48
/// bytes for a ReInit from suite 1 (SHA-256) to suite 7 (SHA-384); other
/// usages keep the group's own 32.
#[test]
fn a_reinit_psk_nonce_has_the_new_suites_length() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(9);
    let mut alice = create(&env, rng, b"old", "alice", Extensions::default());
    let reinit = ReInit {
        group_id: b"new".to_vec(),
        version: ProtocolVersion::MLS10,
        cipher_suite: emls::messages::CipherSuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
        extensions: Extensions::default(),
    };
    let _ = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::ReInit(reinit)],
            ..CommitOptions::default()
        },
    );
    let nonce_len = |usage| {
        alice
            .group
            .resumption_psk_id(&env, &mut TestRng::new(1), usage)
            .expect("a PSK ID")
            .psk_nonce
            .len()
    };
    assert_eq!(nonce_len(ResumptionPskUsage::Reinit), 48);
    assert_eq!(nonce_len(ResumptionPskUsage::Branch), 32);
}

/// Returns the Welcome in `message`.
///
/// # Panics
///
/// Panics if `message` is not a Welcome.
fn welcome_of(message: &MlsMessage) -> &emls::messages::Welcome {
    let MlsMessageBody::Welcome(w) = &message.body else {
        panic!("expected a Welcome")
    };
    w
}

/// Joins `welcome` with `kp`, looking PSKs up in `psks`.
fn join_welcome(
    env: &Env<'_>,
    welcome: &emls::messages::Welcome,
    kp: &NewKeyPackage,
    psks: &dyn PskStore,
) -> Result<Group, Error> {
    join(
        env,
        &MlsMessage {
            version: ProtocolVersion::MLS10,
            body: MlsMessageBody::Welcome(welcome.clone()),
        },
        kp,
        psks,
    )
}

/// A PSK store holding an old group, which answers every resumption
/// PSK of that group with the PSK of its current epoch, whatever epoch
/// is named; so a Welcome naming the wrong epoch still derives its keys
/// and reaches the check of the epoch against the old group.
struct AnyEpoch<'a>(&'a Group);

impl PskStore for AnyEpoch<'_> {
    fn external(&self, _: &[u8]) -> Option<&[u8]> {
        None
    }

    fn resumption(&self, group_id: &[u8], _: u64) -> Option<&[u8]> {
        self.0.resumption(group_id, self.0.state().epoch())
    }

    fn group(&self, group_id: &[u8]) -> Option<&emls::state::GroupState> {
        self.0.group(group_id)
    }
}

/// RFC 9420 §11.2: a reinit Welcome whose PSK names an epoch of the old
/// group other than the one its ReInit was committed in is refused with
/// [`Check::ResumptionMismatch`].
#[test]
fn a_reinit_psk_for_another_epoch_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(45);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let reinit = ReInit {
        group_id: b"reinit-3".to_vec(),
        version: ProtocolVersion::MLS10,
        cipher_suite: common::SUITE,
        extensions: Extensions::default(),
    };
    let (m, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::ReInit(reinit.clone())],
            ..CommitOptions::default()
        },
    );
    deliver(&env, &mut bob, &m);
    deliver(&env, &mut carol, &m);
    let new_bob = create(&env, rng, &reinit.group_id, "bob", Extensions::default());
    let psk = bob
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Reinit)
        .expect("a PSK ID");
    let (alice_kp, _) = key_package(&env, rng, "alice");
    let (carol_kp, _) = key_package(&env, rng, "carol");
    let out = try_commit(
        &env,
        rng,
        &new_bob,
        vec![
            Proposal::Psk(psk),
            Proposal::Add(Box::new(alice_kp.key_package.clone())),
            Proposal::Add(Box::new(carol_kp.key_package)),
        ],
        &bob.group,
    )
    .expect("the reinit commit");
    let welcome = welcome_of(out.welcome.as_ref().expect("a Welcome"));
    let store = AnyEpoch(&alice.group);
    join_welcome(&env, welcome, &alice_kp, &store).expect("the unchanged Welcome joins");

    let earlier = rewrap(
        welcome,
        &alice_kp,
        &alice_kp.key_package,
        &store,
        None,
        |secrets, _| {
            let Psk::Resumption { psk_epoch, .. } = &mut secrets.psks[0].psk else {
                panic!("expected the reinit PSK")
            };
            *psk_epoch -= 1;
        },
    );
    assert_eq!(
        join_welcome(&env, &earlier, &alice_kp, &store).err(),
        Some(Error::Check(Check::ResumptionMismatch))
    );
}

/// RFC 9420 §11.3: a branch into a group of another cipher suite than
/// the old group's is refused with [`Check::ResumptionMismatch`] when it
/// is committed.
#[test]
fn a_branch_into_another_suite_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(46);
    let [alice, _, _] = three(&env, rng);
    // Suite 3 differs from suite 1 only in its AEAD, so Alice's Ed25519
    // key and a 32-byte PSK nonce serve in both.
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"branch-3".to_vec(),
            cipher_suite: CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_ED25519,
            credential: credential("alice"),
            signature_key: alice
                .group
                .state()
                .tree()
                .leaf(emls::tree::LeafIndex(0))
                .expect("Alice's leaf")
                .signature_key
                .clone(),
            capabilities: Capabilities::default(),
            lifetime: common::MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )
    .expect("creation starts");
    let created = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("creation completes");
    let sub = member(created.group, alice.sig.clone());
    let psk = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    assert_eq!(
        try_commit(&env, rng, &sub, vec![Proposal::Psk(psk)], &alice.group).err(),
        Some(Error::Check(Check::ResumptionMismatch))
    );
}

/// RFC 9420 §12.4.3.1: a branch Welcome whose GroupInfo is for an epoch
/// other than 1 is refused with [`Check::PskUsage`], even when correctly
/// signed.
#[test]
fn a_branch_welcome_past_epoch_one_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(47);
    let [alice, bob, _] = three(&env, rng);
    let sub = create(&env, rng, b"branch-2", "alice", Extensions::default());
    let psk = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    let (bob_kp, _) = key_package(&env, rng, "bob");
    let out = try_commit(
        &env,
        rng,
        &sub,
        vec![
            Proposal::Psk(psk),
            Proposal::Add(Box::new(bob_kp.key_package.clone())),
        ],
        &alice.group,
    )
    .expect("the branch commit");
    let welcome = welcome_of(out.welcome.as_ref().expect("a Welcome"));
    let epoch_two = rewrap(
        welcome,
        &bob_kp,
        &bob_kp.key_package,
        &alice.group,
        Some(&sub.sig),
        |_, info| info.group_context.epoch = 2,
    );
    assert_eq!(
        join_welcome(&env, &epoch_two, &bob_kp, &bob.group).err(),
        Some(Error::Check(Check::PskUsage))
    );
}

/// RFC 9420 §11.3: "Each LeafNode in a new subgroup MUST match some
/// LeafNode in the original group", the group as of the epoch the branch
/// PSK comes from (§3: the PSK links to "the epoch from which the
/// resumption key was extracted"). A member removed after that epoch was
/// in it, so a branch that includes them is accepted by its creator and
/// by a joiner whose group has moved on since.
#[test]
fn a_branch_may_include_a_member_removed_after_the_psk_epoch() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(48);
    let [mut alice, mut bob, carol] = three(&env, rng);
    let psk = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    let (m, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Remove(emls::tree::LeafIndex(2))],
            ..CommitOptions::default()
        },
    );
    deliver(&env, &mut bob, &m);

    let sub = create(&env, rng, b"branch-4", "alice", Extensions::default());
    let (bob_kp, bob_sig) = key_package(&env, rng, "bob");
    let (carol_kp, carol_sig) = key_package(&env, rng, "carol");
    let out = try_commit(
        &env,
        rng,
        &sub,
        vec![
            Proposal::Psk(psk),
            Proposal::Add(Box::new(bob_kp.key_package.clone())),
            Proposal::Add(Box::new(carol_kp.key_package.clone())),
        ],
        &alice.group,
    )
    .expect("the branch commit");
    let mut sub = sub;
    let _ = sub.group.merge(out.staged).expect("merges");
    let welcome = out.welcome.expect("a Welcome");
    let new_bob = member(
        join(&env, &welcome, &bob_kp, &bob.group).expect("Bob joins"),
        bob_sig,
    );
    let new_carol = member(
        join(&env, &welcome, &carol_kp, &carol.group).expect("Carol joins"),
        carol_sig,
    );
    agree(&env, &[&sub, &new_bob, &new_carol]);
}

/// RFC 9420 §11.3, as above: a member added after the branch PSK's epoch
/// was not in the group at that epoch, so a branch that includes them is
/// refused with [`Check::ResumptionMembers`], although they are in the
/// group now.
#[test]
fn a_branch_may_not_include_a_member_added_after_the_psk_epoch() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(49);
    let [mut alice, _, _] = three(&env, rng);
    let psk = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    let (dave_in_old, _) = key_package(&env, rng, "dave");
    let _ = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(dave_in_old.key_package))],
            ..CommitOptions::default()
        },
    );

    let sub = create(&env, rng, b"branch-5", "alice", Extensions::default());
    let (dave_kp, _) = key_package(&env, rng, "dave");
    assert_eq!(
        try_commit(
            &env,
            rng,
            &sub,
            vec![
                Proposal::Psk(psk),
                Proposal::Add(Box::new(dave_kp.key_package)),
            ],
            &alice.group,
        )
        .err(),
        Some(Error::Check(Check::ResumptionMembers))
    );
}

/// A PSK store that serves the resumption PSKs of one state of a group
/// and the group state of another, later one.
struct Split<'a> {
    /// Serves the resumption PSKs.
    psks: &'a Group,
    /// Serves the group state.
    state: &'a Group,
}

impl PskStore for Split<'_> {
    fn external(&self, _: &[u8]) -> Option<&[u8]> {
        None
    }

    fn resumption(&self, group_id: &[u8], epoch: u64) -> Option<&[u8]> {
        self.psks.resumption(group_id, epoch)
    }

    fn group(&self, group_id: &[u8]) -> Option<&emls::state::GroupState> {
        self.state.group(group_id)
    }
}

/// A branch whose PSK comes from an epoch the old group's state no longer
/// keeps cannot be checked against that epoch's members, so it is refused
/// with [`Check::PskUnknown`], even when the PSK itself is known.
#[test]
fn a_branch_from_an_epoch_no_longer_kept_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(50);
    let [mut alice, _, _] = three(&env, rng);
    let then = common::copy(&env, &alice.group);
    let psk = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    for _ in 0..=Policy::default().past_epochs {
        let _ = commit(&env, rng, &mut alice, CommitOptions::default());
    }
    let sub = create(&env, rng, b"branch-6", "alice", Extensions::default());
    let (bob_kp, _) = key_package(&env, rng, "bob");
    let store = Split {
        psks: &then,
        state: &alice.group,
    };
    assert_eq!(
        try_commit(
            &env,
            rng,
            &sub,
            vec![
                Proposal::Psk(psk),
                Proposal::Add(Box::new(bob_kp.key_package)),
            ],
            &store,
        )
        .err(),
        Some(Error::Check(Check::PskUnknown))
    );
}

/// Commits `reinit` in a fresh group of Alice, Bob and Carol, which Bob
/// and Carol follow; returns the three members.
fn reinitialized(env: &Env<'_>, rng: &mut TestRng, reinit: &ReInit) -> [Member; 3] {
    let [mut alice, mut bob, mut carol] = three(env, rng);
    let (m, _) = commit(
        env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::ReInit(reinit.clone())],
            ..CommitOptions::default()
        },
    );
    deliver(env, &mut bob, &m);
    deliver(env, &mut carol, &m);
    [alice, bob, carol]
}

/// RFC 9420 §11.2: "The version, cipher_suite, group_id, and extensions
/// fields of the GroupContext object in the Welcome message MUST be the
/// same as the corresponding fields in the ReInit proposal." A new group
/// of version 1.0, suite 1 and no extensions, created for a ReInit that
/// names another version, another suite or other extensions, is refused
/// with [`Check::ResumptionMismatch`] when it is committed.
#[test]
fn a_reinit_into_another_version_suite_or_extensions_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(51);
    let base = ReInit {
        group_id: b"reinit-4".to_vec(),
        version: ProtocolVersion::MLS10,
        cipher_suite: common::SUITE,
        extensions: Extensions::default(),
    };
    let cases = [
        ReInit {
            version: ProtocolVersion(2),
            ..base.clone()
        },
        ReInit {
            cipher_suite: CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_ED25519,
            ..base.clone()
        },
        ReInit {
            extensions: new_extensions(),
            ..base.clone()
        },
    ];
    for reinit in cases {
        let [_, bob, _] = reinitialized(&env, rng, &reinit);
        let new_bob = create(&env, rng, &reinit.group_id, "bob", Extensions::default());
        let psk = bob
            .group
            .resumption_psk_id(&env, rng, ResumptionPskUsage::Reinit)
            .expect("a PSK ID");
        let (alice_kp, _) = key_package(&env, rng, "alice");
        let (carol_kp, _) = key_package(&env, rng, "carol");
        assert_eq!(
            try_commit(
                &env,
                rng,
                &new_bob,
                vec![
                    Proposal::Psk(psk),
                    Proposal::Add(Box::new(alice_kp.key_package)),
                    Proposal::Add(Box::new(carol_kp.key_package)),
                ],
                &bob.group,
            )
            .err(),
            Some(Error::Check(Check::ResumptionMismatch)),
            "{reinit:?}"
        );
    }
}

/// RFC 9420 §12.4.3.1: "For usage reinit, verify that the last Commit to
/// the referenced group contains a ReInit proposal". A reinit PSK of a
/// group whose last commit covered no ReInit is refused with
/// [`Check::PskUsage`], even though its members are those of the new
/// group.
#[test]
fn a_reinit_psk_of_a_group_not_reinitialized_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(52);
    let [_, bob, _] = three(&env, rng);
    let new_bob = create(&env, rng, b"reinit-5", "bob", Extensions::default());
    let psk = bob
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Reinit)
        .expect("a PSK ID");
    let (alice_kp, _) = key_package(&env, rng, "alice");
    let (carol_kp, _) = key_package(&env, rng, "carol");
    assert_eq!(
        try_commit(
            &env,
            rng,
            &new_bob,
            vec![
                Proposal::Psk(psk),
                Proposal::Add(Box::new(alice_kp.key_package)),
                Proposal::Add(Box::new(carol_kp.key_package)),
            ],
            &bob.group,
        )
        .err(),
        Some(Error::Check(Check::PskUsage))
    );
}

/// RFC 9420 §11.2, checked by the joiner (§12.4.3.1): a reinit Welcome
/// whose GroupInfo, correctly signed by the new group's creator, carries
/// other group context extensions than the ReInit is refused with
/// [`Check::ResumptionMismatch`] by the joiner, before the confirmation
/// tag is checked.
#[test]
fn a_reinit_welcome_with_other_extensions_is_refused_by_its_joiner() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(53);
    let reinit = ReInit {
        group_id: b"reinit-6".to_vec(),
        version: ProtocolVersion::MLS10,
        cipher_suite: common::SUITE,
        extensions: new_extensions(),
    };
    let [alice, bob, _] = reinitialized(&env, rng, &reinit);
    let new_bob = create(
        &env,
        rng,
        &reinit.group_id,
        "bob",
        reinit.extensions.clone(),
    );
    let psk = bob
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Reinit)
        .expect("a PSK ID");
    let (alice_kp, _) = key_package(&env, rng, "alice");
    let (carol_kp, _) = key_package(&env, rng, "carol");
    let out = try_commit(
        &env,
        rng,
        &new_bob,
        vec![
            Proposal::Psk(psk),
            Proposal::Add(Box::new(alice_kp.key_package.clone())),
            Proposal::Add(Box::new(carol_kp.key_package)),
        ],
        &bob.group,
    )
    .expect("the reinit commit");
    let welcome = welcome_of(out.welcome.as_ref().expect("a Welcome"));
    let other = rewrap(
        welcome,
        &alice_kp,
        &alice_kp.key_package,
        &alice.group,
        Some(&new_bob.sig),
        |_, info| info.group_context.extensions = Extensions::default(),
    );
    assert_eq!(
        join_welcome(&env, &other, &alice_kp, &alice.group).err(),
        Some(Error::Check(Check::ResumptionMismatch))
    );
}

/// RFC 9420 §12.4.3.1: "if a PreSharedKeyID has type resumption with
/// usage reinit or branch, verify that it is the only such PSK." A branch
/// Welcome whose group secrets carry a second branch PSK of the same
/// group is refused with [`Check::PskUsage`] by the joiner. (Commits
/// with two are refused by the proposal-list rules.)
#[test]
fn a_welcome_with_two_linking_psks_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(54);
    let [alice, bob, _] = three(&env, rng);
    let sub = create(&env, rng, b"branch-7", "alice", Extensions::default());
    let psk = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    let another = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    let (bob_kp, _) = key_package(&env, rng, "bob");
    let out = try_commit(
        &env,
        rng,
        &sub,
        vec![
            Proposal::Psk(psk),
            Proposal::Add(Box::new(bob_kp.key_package.clone())),
        ],
        &alice.group,
    )
    .expect("the branch commit");
    let welcome = welcome_of(out.welcome.as_ref().expect("a Welcome"));
    let two = rewrap(
        welcome,
        &bob_kp,
        &bob_kp.key_package,
        &bob.group,
        None,
        |secrets, _| secrets.psks.push(another),
    );
    assert_eq!(
        join_welcome(&env, &two, &bob_kp, &bob.group).err(),
        Some(Error::Check(Check::PskUsage))
    );
}

/// A PSK store that serves the resumption PSKs of one group and, for any
/// group ID, the state of another: the view of a committer that lies
/// about the old group's members.
struct Lying<'a> {
    /// Serves the resumption PSKs.
    psks: &'a Group,
    /// Serves the group state, whatever ID is asked for.
    state: &'a Group,
}

impl PskStore for Lying<'_> {
    fn external(&self, _: &[u8]) -> Option<&[u8]> {
        None
    }

    fn resumption(&self, group_id: &[u8], epoch: u64) -> Option<&[u8]> {
        self.psks.resumption(group_id, epoch)
    }

    fn group(&self, _: &[u8]) -> Option<&emls::state::GroupState> {
        Some(self.state.state())
    }
}

/// RFC 9420 §11.3, checked by the joiner (§12.4.3.1): "the members of the
/// new group compose a subset of the members of the old group". Alice
/// branches her group of Alice, Bob and Carol into one with Bob and
/// Dave, a stranger, getting past her own check with a store that shows
/// Dave in the old group; Bob, checking against his own copy of the old
/// group, refuses the Welcome with [`Check::ResumptionMembers`].
#[test]
fn a_branch_welcome_with_a_stranger_is_refused_by_its_joiner() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(55);
    let [alice, bob, _] = three(&env, rng);
    // A group of the same epoch whose members are Alice, Bob and Dave.
    let mut with_dave = create(&env, rng, b"with-dave", "alice", Extensions::default());
    let (bob_then, _) = key_package(&env, rng, "bob");
    let (dave_then, _) = key_package(&env, rng, "dave");
    let _ = commit(
        &env,
        rng,
        &mut with_dave,
        CommitOptions {
            proposals: vec![
                Proposal::Add(Box::new(bob_then.key_package)),
                Proposal::Add(Box::new(dave_then.key_package)),
            ],
            ..CommitOptions::default()
        },
    );
    assert_eq!(with_dave.group.state().epoch(), alice.group.state().epoch());

    let sub = create(&env, rng, b"branch-8", "alice", Extensions::default());
    let psk = alice
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    let (bob_kp, _) = key_package(&env, rng, "bob");
    let (dave_kp, _) = key_package(&env, rng, "dave");
    let out = try_commit(
        &env,
        rng,
        &sub,
        vec![
            Proposal::Psk(psk),
            Proposal::Add(Box::new(bob_kp.key_package.clone())),
            Proposal::Add(Box::new(dave_kp.key_package)),
        ],
        &Lying {
            psks: &alice.group,
            state: &with_dave.group,
        },
    )
    .expect("the lying store admits Dave");
    assert_eq!(
        join(&env, &out.welcome.expect("a Welcome"), &bob_kp, &bob.group).err(),
        Some(Error::Check(Check::ResumptionMembers))
    );
}

/// RFC 9420 §12.4.3.1, checked by the joiner: for a reinit, "verify that
/// all the members of the old group are also members of the new group".
/// Bob reinitializes the group of Alice, Bob and Carol without Carol,
/// getting past his own check with a store that shows a reinitialized
/// old group of Alice and Bob alone; Alice, checking against her own copy
/// of the old group, refuses the Welcome with
/// [`Check::ResumptionMembers`].
#[test]
fn a_reinit_welcome_leaving_a_member_out_is_refused_by_its_joiner() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(56);
    let reinit = ReInit {
        group_id: b"reinit-7".to_vec(),
        version: ProtocolVersion::MLS10,
        cipher_suite: common::SUITE,
        extensions: Extensions::default(),
    };
    let [alice, bob, _] = reinitialized(&env, rng, &reinit);
    // A group of Bob and Alice, reinitialized in the same epoch.
    let mut without_carol = create(&env, rng, b"without-carol", "bob", Extensions::default());
    let (alice_then, _) = key_package(&env, rng, "alice");
    for proposal in [
        Proposal::Add(Box::new(alice_then.key_package)),
        Proposal::ReInit(reinit.clone()),
    ] {
        let _ = commit(
            &env,
            rng,
            &mut without_carol,
            CommitOptions {
                proposals: vec![proposal],
                ..CommitOptions::default()
            },
        );
    }
    assert_eq!(
        without_carol.group.state().epoch(),
        bob.group.state().epoch()
    );

    let new_bob = create(&env, rng, &reinit.group_id, "bob", Extensions::default());
    let psk = bob
        .group
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Reinit)
        .expect("a PSK ID");
    let (alice_kp, _) = key_package(&env, rng, "alice");
    let out = try_commit(
        &env,
        rng,
        &new_bob,
        vec![
            Proposal::Psk(psk),
            Proposal::Add(Box::new(alice_kp.key_package.clone())),
        ],
        &Lying {
            psks: &bob.group,
            state: &without_carol.group,
        },
    )
    .expect("the lying store leaves Carol out");
    assert_eq!(
        join(
            &env,
            &out.welcome.expect("a Welcome"),
            &alice_kp,
            &alice.group
        )
        .err(),
        Some(Error::Check(Check::ResumptionMembers))
    );
}

/// RFC 9420 §11.2 and §11.3: reinit and branch PSKs "MUST NOT be used in
/// other contexts" than the first commit of the new group, made by a
/// member of the old group, whose Welcome the joiners check
/// (§12.4.3.1). An external commit into a new group's epoch 0 is not
/// that commit, and nobody would check its link to the old group: one
/// that injects a branch PSK is refused with [`Check::PskUsage`] when it
/// is made.
#[test]
fn an_external_commit_may_not_carry_a_linking_psk() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(57);
    let [_, bob, _] = three(&env, rng);
    let sub = create(&env, rng, b"branch-9", "alice", Extensions::default());
    let gi = common::group_info(&env, &sub, true);
    for usage in [ResumptionPskUsage::Branch, ResumptionPskUsage::Reinit] {
        let psk = bob
            .group
            .resumption_psk_id(&env, rng, usage)
            .expect("a PSK ID");
        let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
        let joined = Group::join_external(
            &env,
            rng,
            &gi,
            None,
            ExternalJoinParams {
                credential: credential("bob"),
                signature_key: public,
                capabilities: Capabilities::default(),
                leaf_extensions: Extensions::default(),
                resync: None,
                authenticated_data: Vec::new(),
                policy: Policy::default(),
                pending: Vec::new(),
                psks: vec![psk],
                encryption_key_seed: None,
                first_path_secret: None,
                external_init: None,
                proposals: Vec::new(),
            },
            &bob.group,
        )
        .and_then(|step| {
            drive(
                step,
                &env,
                rng,
                &KeySigner {
                    ops: ops(),
                    key: &sig,
                },
            )
        });
        assert_eq!(
            joined.err(),
            Some(Error::Check(Check::PskUsage)),
            "{usage:?}"
        );
    }
}

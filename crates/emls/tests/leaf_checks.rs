//! Every leaf check an `ExtensionHandler` sees carries the caller's time
//! and why the leaf is checked (`LeafCheck`): a KeyPackage on its own, an
//! Add, an Update, a member's commit, an external commit, a tree taken as
//! it is, or a new group's first leaf. Successor checks carry the check
//! of the new leaf, and every epoch check carries the caller's time too.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use common::{Member, commit, create, credential, deliver, group_info, key_package, ops, propose};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use emls::Env;
use emls::group::{CommitOptions, ExternalJoinParams, Group, JoinInput, LeafChange, NoPsks};
use emls::hub::HubGroup;
use emls::messages::{Capabilities, Extensions, LeafNode, MlsMessageBody, Proposal, WireFormat};
use emls::registry::Committer;
use emls::registry::{EpochCheck, EpochSource, ExtensionHandler, LeafCheck, LeafOrigin, Registry};
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use std::sync::LazyLock;

/// The time every operation here runs at.
const NOW: u64 = 1_000;

/// Every origin, in the order of their bits in [`Recorder`].
const ORIGINS: [LeafOrigin; 7] = [
    LeafOrigin::KeyPackage,
    LeafOrigin::Add,
    LeafOrigin::Update,
    LeafOrigin::Commit,
    LeafOrigin::ExternalCommit,
    LeafOrigin::Tree,
    LeafOrigin::NewGroup,
];

/// Records the origins of the leaf and successor checks it sees, one bit
/// per origin, and whether any check had a time other than [`NOW`].
#[derive(Debug)]
struct Recorder {
    /// The origins of `validate_leaf` checks since the last [`Self::take`].
    leaves: AtomicU32,
    /// The origins of `validate_successor` checks since then.
    successors: AtomicU32,
    /// Whether a check had another time.
    wrong_time: AtomicBool,
}

/// The handler, registered for the default identity rule's sake as an
/// extension handler of a type no leaf uses.
static RECORDER: LazyLock<Arc<Recorder>> = LazyLock::new(|| {
    Arc::new(Recorder {
        leaves: AtomicU32::new(0),
        successors: AtomicU32::new(0),
        wrong_time: AtomicBool::new(false),
    })
});

/// Returns the bit of `origin`.
fn bit(origin: LeafOrigin) -> u32 {
    let i = ORIGINS
        .iter()
        .position(|o| *o == origin)
        .expect("a known origin");
    1 << i
}

/// Returns the bits of `origins`.
fn bits(origins: &[LeafOrigin]) -> u32 {
    origins.iter().map(|o| bit(*o)).fold(0, |a, b| a | b)
}

impl Recorder {
    /// Records `check` in `set`.
    fn record(&self, set: &AtomicU32, check: &LeafCheck<'_>) {
        set.fetch_or(bit(check.origin), Ordering::Relaxed);
        if check.now != NOW {
            self.wrong_time.store(true, Ordering::Relaxed);
        }
    }

    /// Returns and clears the origins seen by the leaf and successor
    /// checks.
    fn take(&self) -> (u32, u32) {
        (
            self.leaves.swap(0, Ordering::Relaxed),
            self.successors.swap(0, Ordering::Relaxed),
        )
    }
}

impl ExtensionHandler for Recorder {
    fn validate_leaf(
        &self,
        _leaf: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        self.record(&self.leaves, check);
        Ok(())
    }

    fn validate_successor(
        &self,
        _old: &LeafNode,
        _new: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        self.record(&self.successors, check);
        Ok(())
    }
}

/// Asserts that the leaf checks since the last call saw `leaves` and the
/// successor checks `successors`, and nothing else.
#[track_caller]
fn assert_checked(leaves: &[LeafOrigin], successors: &[LeafOrigin]) {
    assert_eq!(RECORDER.take(), (bits(leaves), bits(successors)));
}

/// Each operation checks leaves with its own origin, at the caller's
/// time. The member that frames an Update or makes a commit checks its
/// own new leaf as its receivers do.
#[test]
fn each_leaf_check_names_its_origin_and_time() {
    let mut registry = Registry::new();
    registry.register_extension_handler(emls::messages::ExtensionType(0xff01), RECORDER.clone());
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: NOW,
    };
    let rng = &mut TestRng::new(1100);

    let mut alice = create(&env, rng, b"origins", "alice", Extensions::default());
    assert_checked(&[LeafOrigin::NewGroup], &[]);
    let (bob_kp, bob_sig) = key_package(&env, rng, "bob");
    assert_checked(&[LeafOrigin::KeyPackage], &[]);

    // Alice adds Bob with a path; Bob joins and checks the tree.
    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    assert_checked(
        &[LeafOrigin::Add, LeafOrigin::Commit],
        &[LeafOrigin::Commit],
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("a Welcome").body else {
        panic!("expected a Welcome")
    };
    let joined = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &bob_kp.key_package,
            private: &bob_kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("Bob joins");
    let mut bob = Member {
        group: joined.group,
        sig: bob_sig,
        store: BTreeMap::new(),
    };
    bob.persist(&joined.changes, env.registry);
    assert_checked(&[LeafOrigin::Tree], &[]);

    // Bob proposes an Update; he and Alice check it as one.
    let bob_sig = bob.sig.clone();
    let signer = KeySigner {
        ops: ops(),
        key: &bob_sig,
    };
    let step = bob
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
    let signature = emls::step::Signer::sign(&signer, &unsigned.request().content).expect("signs");
    let sent = bob
        .group
        .send(&env, rng, unsigned, signature, 0)
        .expect("sends");
    bob.persist(&sent.changes, env.registry);
    assert_checked(&[LeafOrigin::Update], &[LeafOrigin::Update]);
    deliver(&env, &mut alice, &sent.message);
    assert_checked(&[LeafOrigin::Update], &[LeafOrigin::Update]);

    // Alice commits it with a path; Bob follows.
    let (m, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    let both = [LeafOrigin::Update, LeafOrigin::Commit];
    assert_checked(&both, &both);
    deliver(&env, &mut bob, &m);
    assert_checked(&both, &both);

    // Alice proposes adding Carol, which Bob checks, then commits it.
    let (carol_kp, _) = key_package(&env, rng, "carol");
    let _ = RECORDER.take();
    let m = propose(
        &env,
        rng,
        &mut alice,
        Proposal::Add(Box::new(carol_kp.key_package)),
    );
    assert_checked(&[LeafOrigin::Add], &[]);
    deliver(&env, &mut bob, &m);
    assert_checked(&[LeafOrigin::Add], &[]);
    let (m, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    assert_checked(
        &[LeafOrigin::Add, LeafOrigin::Commit],
        &[LeafOrigin::Commit],
    );
    deliver(&env, &mut bob, &m);
    assert_checked(
        &[LeafOrigin::Add, LeafOrigin::Commit],
        &[LeafOrigin::Commit],
    );

    // A hub observes the group; Bob resyncs by external commit, which
    // Alice and the hub accept.
    let gi = group_info(&env, &alice, true);
    let (mut hub, _) =
        HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("the hub follows");
    assert_checked(&[LeafOrigin::Tree], &[]);
    let step = Group::join_external(
        &env,
        rng,
        &gi,
        None,
        ExternalJoinParams {
            credential: credential("bob"),
            signature_key: bob
                .group
                .state()
                .tree()
                .leaf(LeafIndex(1))
                .expect("Bob's leaf")
                .signature_key
                .clone(),
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync: Some(LeafIndex(1)),
            authenticated_data: Vec::new(),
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
    let joined = drive(step, &env, rng, &signer).expect("the join completes");
    let external = [LeafOrigin::ExternalCommit];
    assert_checked(&[LeafOrigin::Tree, LeafOrigin::ExternalCommit], &external);
    let staged = hub
        .validate(&env, &joined.message, None)
        .expect("the hub accepts the resync");
    assert_checked(&external, &external);
    let _ = hub.apply(staged).expect("applies");
    deliver(&env, &mut alice, &joined.message);
    assert_checked(&external, &external);

    assert!(
        !RECORDER.wrong_time.load(Ordering::Relaxed),
        "every check carries the caller's time"
    );
}

/// What `validate_epoch` saw of the commit behind the last epoch it
/// checked: its committer and how many proposals it applied.
type SeenCommit = Option<(Committer, usize)>;

/// Records what `validate_epoch` sees: how many epochs it checked and how
/// many of them were received as they are, and the time and commit of the
/// last.
#[derive(Debug)]
struct EpochClock {
    /// The epochs checked since the last [`Self::take`].
    epochs: AtomicU32,
    /// The epochs checked since the last [`Self::take`] whose source is
    /// [`EpochSource::Received`].
    received: AtomicU32,
    /// The `now` of the last epoch checked.
    last: AtomicU64,
    /// The committer of the last epoch checked: 0 for none, 1 for an
    /// external committer, and 2 plus the leaf index for a member.
    committer: AtomicU64,
    /// The number of proposals the last epoch's commit applied.
    proposals: AtomicU64,
}

/// The epoch handler, registered as an extension handler of a type no
/// group uses.
static EPOCH_CLOCK: LazyLock<Arc<EpochClock>> = LazyLock::new(|| {
    Arc::new(EpochClock {
        epochs: AtomicU32::new(0),
        received: AtomicU32::new(0),
        last: AtomicU64::new(0),
        committer: AtomicU64::new(0),
        proposals: AtomicU64::new(0),
    })
});

impl EpochClock {
    /// Returns and clears the number of epochs checked and of those
    /// received, with the time and commit of the last.
    fn take(&self) -> (u32, u32, u64, SeenCommit) {
        (
            self.epochs.swap(0, Ordering::Relaxed),
            self.received.swap(0, Ordering::Relaxed),
            self.last.swap(0, Ordering::Relaxed),
            match self.committer.swap(0, Ordering::Relaxed) {
                0 => None,
                c => Some((
                    match c {
                        1 => Committer::External,
                        l => Committer::Member(LeafIndex(
                            u32::try_from(l - 2).expect("recorded from a u32 leaf index"),
                        )),
                    },
                    usize::try_from(self.proposals.swap(0, Ordering::Relaxed))
                        .expect("recorded from a usize"),
                )),
            },
        )
    }
}

impl ExtensionHandler for EpochClock {
    fn validate_epoch(&self, epoch: &EpochCheck<'_>) -> emls::Result<()> {
        self.epochs.fetch_add(1, Ordering::Relaxed);
        self.received.fetch_add(
            u32::from(matches!(epoch.source, EpochSource::Received)),
            Ordering::Relaxed,
        );
        self.last.store(epoch.now, Ordering::Relaxed);
        let (committer, proposals) = match epoch.source {
            EpochSource::Commit(c) => (
                match c.committer {
                    Committer::External => 1,
                    Committer::Member(l) => 2 + u64::from(l.0),
                },
                u64::try_from(c.proposals.len()).expect("a commit applies few proposals"),
            ),
            _ => (0, 0),
        };
        self.committer.store(committer, Ordering::Relaxed);
        self.proposals.store(proposals, Ordering::Relaxed);
        Ok(())
    }
}

/// Every epoch check carries the time of the operation that makes it:
/// creating a group, a commit with and without a path made and received,
/// a join by Welcome, a hub observing a group, and an external commit
/// made and accepted. Each operation runs at its own time, and checks its
/// epochs once each (twice for an external joiner, which checks the epoch
/// it observes and the one its commit makes). An epoch a commit produces
/// carries that commit's committer and proposals, for the committer and
/// for every receiver; a created, joined or observed epoch carries none.
/// Only an epoch joined or observed is received as it is: not a created
/// one, nor one a commit makes, including an external joiner's.
#[test]
fn each_epoch_check_has_the_callers_time() {
    let mut registry = Registry::new();
    registry.register_extension_handler(emls::messages::ExtensionType(0xff02), EPOCH_CLOCK.clone());
    let alice_at = Committer::Member(LeafIndex(0));
    let at = |now| Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now,
    };
    let rng = &mut TestRng::new(1101);

    let mut alice = create(
        &at(2_001),
        rng,
        b"epoch times",
        "alice",
        Extensions::default(),
    );
    assert_eq!(EPOCH_CLOCK.take(), (1, 0, 2_001, None), "creating");

    // Alice adds Bob with a path; Bob joins.
    let (bob_kp, bob_sig) = key_package(&at(2_002), rng, "bob");
    let (_, welcome) = commit(
        &at(2_003),
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    assert_eq!(
        EPOCH_CLOCK.take(),
        (1, 0, 2_003, Some((alice_at, 1))),
        "a commit with a path"
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("a Welcome").body else {
        panic!("expected a Welcome")
    };
    let joined = Group::join(
        &at(2_004),
        &welcome,
        JoinInput {
            key_package: &bob_kp.key_package,
            private: &bob_kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("Bob joins");
    assert_eq!(EPOCH_CLOCK.take(), (1, 1, 2_004, None), "a join by Welcome");
    let mut bob = Member {
        group: joined.group,
        sig: bob_sig,
        store: BTreeMap::new(),
    };
    bob.persist(&joined.changes, &registry);

    // Alice adds Carol without a path; Bob follows.
    let (carol_kp, _) = key_package(&at(2_005), rng, "carol");
    let (m, _) = commit(
        &at(2_006),
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(carol_kp.key_package))],
            force_path: false,
            ..CommitOptions::default()
        },
    );
    assert_eq!(
        EPOCH_CLOCK.take(),
        (1, 0, 2_006, Some((alice_at, 1))),
        "a commit without a path"
    );
    deliver(&at(2_007), &mut bob, &m);
    assert_eq!(
        EPOCH_CLOCK.take(),
        (1, 0, 2_007, Some((alice_at, 1))),
        "a commit received"
    );

    // A hub observes the group; Dave joins by external commit, which the
    // hub and Alice accept.
    let gi = group_info(&at(2_008), &alice, true);
    let (mut hub, _) = HubGroup::from_group_info(&at(2_009), &gi, None, Policy::default())
        .expect("the hub follows");
    assert_eq!(EPOCH_CLOCK.take(), (1, 1, 2_009, None), "a hub observing");
    let (dave_sig, dave_pub) = ops().signature_key_pair(rng).expect("a key pair");
    let step = Group::join_external(
        &at(2_010),
        rng,
        &gi,
        None,
        ExternalJoinParams {
            credential: credential("dave"),
            signature_key: dave_pub,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync: None,
            authenticated_data: Vec::new(),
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
    let signer = KeySigner {
        ops: ops(),
        key: &dave_sig,
    };
    let joined = drive(step, &at(2_010), rng, &signer).expect("the join completes");
    assert_eq!(
        EPOCH_CLOCK.take(),
        (2, 1, 2_010, Some((Committer::External, 1))),
        "an external commit made"
    );
    let staged = hub
        .validate(&at(2_011), &joined.message, None)
        .expect("the hub accepts the join");
    assert_eq!(
        EPOCH_CLOCK.take(),
        (1, 0, 2_011, Some((Committer::External, 1))),
        "an external commit accepted"
    );
    let _ = hub.apply(staged).expect("applies");
    deliver(&at(2_012), &mut alice, &joined.message);
    assert_eq!(
        EPOCH_CLOCK.take(),
        (1, 0, 2_012, Some((Committer::External, 1))),
        "an external commit received"
    );
}

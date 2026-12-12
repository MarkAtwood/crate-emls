//! The guard for design tenet 5, "write only when needed": each operation
//! returns only the parts it actually changed. These tests fail if a change
//! makes an operation persist more than its effect requires.
//!
//! - Decrypting application data writes only the sender's ratchet. The
//!   first time a sender is heard from, the secret-tree nodes it consumes
//!   and the sender's other ratchet, split from the same leaf secret, are
//!   written too.
//! - Sending application data writes only the sender's own ratchet.
//! - A received proposal writes only its cache entry.
//! - A commit rewrites only the tree nodes on the committer's path.
//! - A refused message writes nothing and leaves the group unchanged.
//! - A commit's path replaces the receiver's private keys for the nodes it
//!   updates and erases those for nodes it blanks; the old keys are left
//!   nowhere in the stored state.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{Member, commit, ops, three};
use emls::Env;
use emls::group::{CommitOptions, NoPsks};
use emls::messages::{MlsMessage, MlsMessageBody, Proposal, WireFormat};
use emls::registry::Registry;
use emls::secret_tree::RatchetKind;
use emls::state::{Changes, PartKey};
use emls::tree::{LeafIndex, NodeIndex};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// Sends application data from `member`, returning the message and what the
/// send wrote.
fn send(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    data: &[u8],
) -> (MlsMessage, Changes) {
    let unsigned = member
        .group
        .frame_application(env, data.to_vec(), vec![])
        .expect("frames");
    let signature = ops()
        .sign(&member.sig, &unsigned.request().content)
        .expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 0)
        .expect("sends");
    member.persist(&sent.changes, env.registry);
    (sent.message, sent.changes)
}

/// Processes `message` at `member`, returning what it wrote.
fn receive(env: &Env<'_>, member: &mut Member, message: &MlsMessage) -> Changes {
    let (_, changes) = member
        .group
        .process(env, message, &NoPsks)
        .expect("processes");
    member.persist(&changes, env.registry);
    changes
}

/// Every key `changes` puts or erases, less the version part, which
/// every write that changes anything also puts.
fn keys(changes: &Changes) -> Vec<&PartKey> {
    changes
        .put
        .iter()
        .map(|(k, _)| k)
        .chain(&changes.erase)
        .filter(|k| **k != PartKey::Version)
        .collect()
}

/// The application ratchet of `sender` in `epoch`.
fn app_ratchet(epoch: u64, sender: u32) -> PartKey {
    PartKey::Ratchet(epoch, LeafIndex(sender), RatchetKind::Application)
}

/// Whether `key` may be written when `sender` is first used in `epoch`:
/// a secret-tree node of the epoch, or one of the sender's ratchets.
fn first_use(key: &PartKey, epoch: u64, sender: u32) -> bool {
    match key {
        PartKey::SecretTreeNode(e, _) => *e == epoch,
        PartKey::Ratchet(e, LeafIndex(l), _) => *e == epoch && *l == sender,
        _ => false,
    }
}

/// Application data costs one ratchet write per message on each side,
/// beyond the secret-tree nodes and the sender's two fresh ratchets the
/// first time a sender is heard.
#[test]
fn application_data_writes_one_ratchet() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(11);
    let [mut alice, mut bob, _] = three(&env, rng);
    let epoch = alice.group.state().epoch();

    let (first, sent) = send(&env, rng, &mut alice, b"one");
    for k in keys(&sent) {
        assert!(first_use(k, epoch, 0), "sending wrote {k:?}");
    }
    let got = receive(&env, &mut bob, &first);
    for k in keys(&got) {
        assert!(first_use(k, epoch, 0), "receiving wrote {k:?}");
    }

    // Once the sender's ratchet exists, each message costs exactly it.
    let (second, sent) = send(&env, rng, &mut alice, b"two");
    assert_eq!(keys(&sent), vec![&app_ratchet(epoch, 0)]);
    let got = receive(&env, &mut bob, &second);
    assert_eq!(keys(&got), vec![&app_ratchet(epoch, 0)]);
}

/// A refused message writes nothing: the core returns an error and no
/// changes, and the group is as it was.
#[test]
fn refused_message_writes_nothing() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(12);
    let [mut alice, mut bob, _] = three(&env, rng);
    let (mut message, _) = send(&env, rng, &mut alice, b"one");
    let MlsMessageBody::PrivateMessage(pm) = &mut message.body else {
        panic!("application data is private")
    };
    let last = pm.ciphertext.len() - 1;
    pm.ciphertext[last] ^= 1;
    let before = common::copy(&env, &bob.group);
    bob.group
        .process(&env, &message, &NoPsks)
        .expect_err("a corrupted ciphertext is refused");
    assert_eq!(bob.group, before);
}

/// A received proposal writes only its cache entry.
#[test]
fn proposal_writes_its_cache_entry() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(13);
    let [mut alice, mut bob, _] = three(&env, rng);
    let unsigned = alice
        .group
        .frame_proposal(
            &env,
            Proposal::Remove(LeafIndex(2)),
            WireFormat::PUBLIC_MESSAGE,
            vec![],
        )
        .expect("frames");
    let signature = ops()
        .sign(&alice.sig, &unsigned.request().content)
        .expect("signs");
    let sent = alice
        .group
        .send(&env, rng, unsigned, signature, 0)
        .expect("sends");
    let reference = sent
        .proposal_ref
        .clone()
        .expect("a proposal has a reference");
    assert_eq!(
        keys(&sent.changes),
        vec![&PartKey::Proposal(reference.clone())]
    );
    let got = receive(&env, &mut bob, &sent.message);
    assert_eq!(keys(&got), vec![&PartKey::Proposal(reference)]);
}

/// A commit rewrites only the tree nodes on the committer's direct path:
/// Bob (leaf 1, node 2) commits; the parents above him (nodes 1 and 3) and
/// his leaf change, while Alice's and Carol's leaves (nodes 0 and 4) are
/// not rewritten.
#[test]
fn commit_writes_only_the_committers_path() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(14);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let (message, _) = commit(&env, rng, &mut bob, CommitOptions::default());
    for member in [&mut alice, &mut carol] {
        let (_, changes) = member
            .group
            .process(&env, &message, &NoPsks)
            .expect("processes");
        member.persist(&changes, &registry);
        let nodes: Vec<u32> = keys(&changes)
            .into_iter()
            .filter_map(|k| match k {
                PartKey::TreeNode(NodeIndex(n)) => Some(*n),
                _ => None,
            })
            .collect();
        assert!(!nodes.is_empty());
        for n in nodes {
            assert!([1, 2, 3].contains(&n), "rewrote tree node {n}");
        }
    }
}

/// The nodes `member` stores a private key for, with the keys' encodings.
fn private_keys(member: &Member) -> BTreeMap<u32, Vec<u8>> {
    member
        .store
        .iter()
        .filter_map(|(k, v)| match k {
            PartKey::PrivatePath(NodeIndex(n)) => Some((*n, v.clone())),
            _ => None,
        })
        .collect()
}

/// Whether some stored part of `member` contains `bytes`.
fn stores(member: &Member, bytes: &[u8]) -> bool {
    member
        .store
        .values()
        .any(|v| v.windows(bytes.len()).any(|w| w == bytes))
}

/// RFC 9420 §7.5: a recipient deletes "outdated node key pairs that are
/// replaced by the updated values". In a tree of Alice (leaf node 0), Bob
/// (2) and Carol (4) under root 3, Bob's key for the root is rewritten by
/// Carol's path, and his key for node 1 is erased once Carol's Remove of
/// Alice blanks it; no stored part keeps an old key.
#[test]
fn a_commit_path_replaces_or_erases_outdated_private_keys() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(15);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let (message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    let _ = receive(&env, &mut bob, &message);
    let _ = receive(&env, &mut carol, &message);
    let before = private_keys(&bob);
    assert_eq!(before.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);

    // Carol's filtered direct path is the root alone: node 5's other child
    // is blank.
    let (message, _) = commit(&env, rng, &mut carol, CommitOptions::default());
    let _ = receive(&env, &mut alice, &message);
    let changes = receive(&env, &mut bob, &message);
    let after = private_keys(&bob);
    assert!(keys(&changes).contains(&&PartKey::PrivatePath(NodeIndex(3))));
    assert_eq!(after.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
    assert_eq!(after[&1], before[&1]);
    assert_ne!(after[&3], before[&3]);
    assert!(!stores(&bob, &before[&3]), "the replaced root key is kept");

    let (message, _) = commit(
        &env,
        rng,
        &mut carol,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(0))],
            ..CommitOptions::default()
        },
    );
    let changes = receive(&env, &mut bob, &message);
    assert!(changes.erase.contains(&PartKey::PrivatePath(NodeIndex(1))));
    let last = private_keys(&bob);
    assert_eq!(last.keys().copied().collect::<Vec<_>>(), [2, 3]);
    assert!(!stores(&bob, &after[&1]), "the blanked node's key is kept");
    assert!(!stores(&bob, &after[&3]), "the replaced root key is kept");
}

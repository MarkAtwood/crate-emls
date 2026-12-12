//! The MLS WG `secret-tree.json` vectors, and the secret tree's update
//! discipline.

use emls::messages::CipherSuite;
use emls::secret_tree::{
    RatchetConfig, RatchetKind, SecretTree, SecretTreeError, SecretTreePart, sender_data_key_nonce,
};
use emls::tree::{LeafIndex, NodeIndex, TreeSize};
use emls_crypto::{CryptoProvider, Secret, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::{SecretTreeCase, load};

/// A configuration that accepts every generation in the vectors.
const WIDE: RatchetConfig = RatchetConfig {
    out_of_order_tolerance: 1000,
    maximum_forward_distance: 100_000,
};

/// The MTI suite's operations.
fn mti() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519)
        .expect("the backend implements the mandatory-to-implement suite")
}

/// Every key and nonce in the vectors is reproduced, in the order given.
#[test]
fn secret_tree_json() {
    let cases: Vec<SecretTreeCase> = load("secret-tree.json");
    let mut tested = 0;
    for case in &cases {
        let ops = RustCryptoProvider
            .suite(CipherSuite(case.cipher_suite))
            .expect("the backend implements every suite in the vectors");
        let sd = &case.sender_data;
        let (key, nonce) =
            sender_data_key_nonce(ops, &sd.sender_data_secret, &sd.ciphertext).unwrap();
        assert_eq!(key.as_bytes(), &*sd.key);
        assert_eq!(nonce.as_bytes(), &*sd.nonce);

        let n = u32::try_from(case.leaves.len()).unwrap();
        let mut tree = SecretTree::new(
            TreeSize::for_leaves(n).unwrap(),
            Secret::new(case.encryption_secret.to_vec()),
        );
        for (leaf, gens) in (0u32..).zip(&case.leaves) {
            for g in gens {
                for (kind, want_key, want_nonce) in [
                    (RatchetKind::Handshake, &g.handshake_key, &g.handshake_nonce),
                    (
                        RatchetKind::Application,
                        &g.application_key,
                        &g.application_nonce,
                    ),
                ] {
                    let (kn, update) = tree
                        .decryption_key(ops, LeafIndex(leaf), kind, g.generation, WIDE)
                        .unwrap();
                    assert_eq!(
                        kn.key.as_bytes(),
                        &want_key[..],
                        "leaf {leaf} gen {}",
                        g.generation
                    );
                    assert_eq!(kn.nonce.as_bytes(), &want_nonce[..]);
                    tree.apply(update);
                }
            }
        }
        tested += 1;
    }
    assert_eq!(tested, 21);
}

/// Looking up a key changes nothing until the update is applied, and a
/// consumed key cannot be looked up again.
#[test]
fn lookup_is_transactional_and_keys_are_single_use() {
    let ops = mti();
    let mut tree = SecretTree::new(TreeSize::new(4).unwrap(), Secret::new(vec![7; 32]));
    let before = tree.clone();
    let (k0, update) = tree
        .decryption_key(
            ops,
            LeafIndex(1),
            RatchetKind::Application,
            0,
            RatchetConfig::default(),
        )
        .unwrap();
    assert_eq!(tree, before, "lookup must not mutate");
    tree.apply(update);
    let again = tree.decryption_key(
        ops,
        LeafIndex(1),
        RatchetKind::Application,
        0,
        RatchetConfig::default(),
    );
    assert_eq!(again.unwrap_err(), SecretTreeError::GenerationConsumed(0));
    let (k1, _) = tree
        .decryption_key(
            ops,
            LeafIndex(1),
            RatchetKind::Application,
            1,
            RatchetConfig::default(),
        )
        .unwrap();
    assert_ne!(k0.key, k1.key);
}

/// `next_generation` names the generation `encryption_key` returns next,
/// per leaf and ratchet, without changing the tree; it is `None` for a
/// leaf outside the tree.
#[test]
fn next_generation_is_the_next_encryption_key() {
    let ops = mti();
    let mut tree = SecretTree::new(TreeSize::new(4).unwrap(), Secret::new(vec![7; 32]));
    let leaf = LeafIndex(2);
    for expected in 0..3 {
        let before = tree.clone();
        let next = tree.next_generation(leaf, RatchetKind::Application);
        assert_eq!(tree, before, "reading must not mutate");
        let (kn, update) = tree
            .encryption_key(ops, leaf, RatchetKind::Application)
            .unwrap();
        assert_eq!(next, Some(expected));
        assert_eq!(kn.generation, expected);
        tree.apply(update);
    }
    assert_eq!(tree.next_generation(leaf, RatchetKind::Handshake), Some(0));
    assert_eq!(
        tree.next_generation(LeafIndex(1), RatchetKind::Application),
        Some(0)
    );
    assert_eq!(
        tree.next_generation(LeafIndex(4), RatchetKind::Application),
        None
    );
}

/// The first use of a leaf erases the root and writes the copath siblings
/// and both of the leaf's ratchets; a later use writes only one ratchet.
#[test]
fn updates_touch_only_what_changes() {
    let ops = mti();
    let mut tree = SecretTree::new(TreeSize::new(4).unwrap(), Secret::new(vec![7; 32]));
    let (_, first) = tree
        .decryption_key(
            ops,
            LeafIndex(3),
            RatchetKind::Application,
            0,
            RatchetConfig::default(),
        )
        .unwrap();
    let (mut put, erase) = first.parts();
    put.sort();
    assert_eq!(erase, [SecretTreePart::Node(NodeIndex(3))]);
    assert_eq!(
        put,
        [
            SecretTreePart::Node(NodeIndex(1)),
            SecretTreePart::Node(NodeIndex(4)),
            SecretTreePart::Ratchet(LeafIndex(3), RatchetKind::Handshake),
            SecretTreePart::Ratchet(LeafIndex(3), RatchetKind::Application),
        ]
    );
    tree.apply(first);
    let (_, second) = tree
        .decryption_key(
            ops,
            LeafIndex(3),
            RatchetKind::Application,
            1,
            RatchetConfig::default(),
        )
        .unwrap();
    let (put, erase) = second.parts();
    assert!(erase.is_empty());
    assert_eq!(
        put,
        [SecretTreePart::Ratchet(
            LeafIndex(3),
            RatchetKind::Application
        )]
    );
}

/// Late keys within the tolerance are kept and usable once: a second use
/// is refused as consumed. Older ones are refused as too old, and ones
/// beyond the forward distance as too far.
#[test]
fn out_of_order_window() {
    let ops = mti();
    let config = RatchetConfig {
        out_of_order_tolerance: 2,
        maximum_forward_distance: 10,
    };
    let mut tree = SecretTree::new(TreeSize::new(2).unwrap(), Secret::new(vec![1; 32]));
    let kind = RatchetKind::Handshake;
    let (_, u) = tree
        .decryption_key(ops, LeafIndex(0), kind, 5, config)
        .unwrap();
    tree.apply(u);
    for g in [3, 4] {
        let (_, u) = tree
            .decryption_key(ops, LeafIndex(0), kind, g, config)
            .unwrap();
        tree.apply(u);
    }
    assert_eq!(
        tree.decryption_key(ops, LeafIndex(0), kind, 2, config)
            .unwrap_err(),
        SecretTreeError::GenerationTooOld(2)
    );
    for g in [3, 4, 5] {
        assert_eq!(
            tree.decryption_key(ops, LeafIndex(0), kind, g, config)
                .unwrap_err(),
            SecretTreeError::GenerationConsumed(g)
        );
    }
    assert_eq!(
        tree.decryption_key(ops, LeafIndex(0), kind, 17, config)
            .unwrap_err(),
        SecretTreeError::GenerationTooFar(17)
    );
    assert_eq!(
        tree.decryption_key(ops, LeafIndex(2), kind, 0, config)
            .unwrap_err(),
        SecretTreeError::LeafOutOfRange(LeafIndex(2))
    );
}

/// A sender's keys match what a receiver derives for the same generations.
#[test]
fn sender_and_receiver_agree() {
    let ops = mti();
    let root = Secret::new(vec![9; 32]);
    let mut sender = SecretTree::new(TreeSize::new(8).unwrap(), root.clone());
    let mut receiver = SecretTree::new(TreeSize::new(8).unwrap(), root);
    for g in 0..4 {
        let (sk, su) = sender
            .encryption_key(ops, LeafIndex(5), RatchetKind::Application)
            .unwrap();
        sender.apply(su);
        assert_eq!(sk.generation, g);
        let (rk, ru) = receiver
            .decryption_key(
                ops,
                LeafIndex(5),
                RatchetKind::Application,
                g,
                RatchetConfig::default(),
            )
            .unwrap();
        receiver.apply(ru);
        assert_eq!(sk, rk);
    }
}

/// RFC 9420 §9.2: once a receiver ratchets past generation `j`, the
/// secrets of earlier generations are deleted. A key kept for a late
/// message is dropped, and refused as too old, once a later generation
/// moves the out-of-order window past it, even though it was never used.
#[test]
fn kept_keys_are_deleted_when_the_window_moves_past_them() {
    let ops = mti();
    let config = RatchetConfig {
        out_of_order_tolerance: 2,
        maximum_forward_distance: 10,
    };
    let kind = RatchetKind::Application;
    let mut tree = SecretTree::new(TreeSize::new(2).unwrap(), Secret::new(vec![3; 32]));
    let (_, u) = tree
        .decryption_key(ops, LeafIndex(1), kind, 4, config)
        .unwrap();
    tree.apply(u);
    // Generations 2 and 3 are kept; generation 8 keeps 6 and 7 only.
    let window = tree.clone();
    window
        .decryption_key(ops, LeafIndex(1), kind, 2, config)
        .unwrap();
    let (_, u) = tree
        .decryption_key(ops, LeafIndex(1), kind, 8, config)
        .unwrap();
    tree.apply(u);
    for g in [2, 3, 5] {
        assert_eq!(
            tree.decryption_key(ops, LeafIndex(1), kind, g, config)
                .unwrap_err(),
            SecretTreeError::GenerationTooOld(g)
        );
    }
    for g in [6, 7] {
        tree.decryption_key(ops, LeafIndex(1), kind, g, config)
            .unwrap();
    }
}

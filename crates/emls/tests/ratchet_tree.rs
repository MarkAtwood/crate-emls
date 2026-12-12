//! The MLS WG `tree-validation.json` and `tree-operations.json` vectors.

use emls::messages::{CipherSuite, Proposal, RatchetTree};
use emls::tree::{LeafIndex, LeafPolicy, NodeIndex, PublicTree};
use emls_codec::{Encode, decode_exact};
use emls_crypto::CryptoProvider;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::{TreeOperations, TreeValidation, load};

/// Every tree decodes, re-encodes unchanged, and has the stated
/// resolutions, has the stated tree hashes, and passes parent-hash, unmerged-leaf, key-uniqueness and leaf
/// validation with the vector's group ID.
#[test]
fn tree_validation_json() {
    let cases: Vec<TreeValidation> = load("tree-validation.json");
    let provider = RustCryptoProvider;
    let mut hashed = 0;
    for (i, case) in cases.iter().enumerate() {
        let msg: RatchetTree = decode_exact(&case.tree).unwrap();
        let tree = PublicTree::from_message(&msg).unwrap();
        assert_eq!(
            tree.to_message().to_bytes().unwrap(),
            *case.tree,
            "case {i}"
        );
        assert_eq!(case.resolutions.len(), case.tree_hashes.len());
        for (n, expected) in case.resolutions.iter().enumerate() {
            let got: Vec<u32> = tree
                .resolution(NodeIndex(u32::try_from(n).unwrap()))
                .into_iter()
                .map(|x| x.0)
                .collect();
            assert_eq!(&got, expected, "case {i} resolution of node {n}");
        }

        let suite = CipherSuite(case.cipher_suite);
        let ops = provider
            .suite(suite)
            .expect("the backend implements every suite in the vectors");
        let hashes = tree.tree_hashes(ops).unwrap();
        // The vector lists hashes for the nodes of the tree as encoded; any
        // nodes past that are blank padding of our complete tree.
        for (n, expected) in case.tree_hashes.iter().enumerate() {
            assert_eq!(hashes[n], **expected, "case {i} tree hash of node {n}");
        }
        assert_eq!(
            tree.tree_hash(ops).unwrap(),
            hashes[tree.size().root().0 as usize]
        );
        let policy = LeafPolicy {
            group_id: &case.group_id,
            cipher_suite: suite,
            required: None,
            lifetime_at: None,
            max_lifetime: None,
            registry: &emls::registry::Registry::new(),
            check: emls::registry::LeafCheck {
                origin: emls::registry::LeafOrigin::Tree,
                now: 1,
                extensions: None,
            },
        };
        tree.validate(ops, &policy)
            .unwrap_or_else(|e| panic!("case {i} suite {suite:?}: {e}"));
        hashed += 1;
    }
    assert_eq!(hashed, cases.len());
}

/// Applying each vector's proposal yields exactly the stated tree, and the
/// tree hashes before and after match.
#[test]
fn tree_operations_json() {
    let cases: Vec<TreeOperations> = load("tree-operations.json");
    let provider = RustCryptoProvider;
    assert_eq!(cases.len(), 5);
    for (i, case) in cases.iter().enumerate() {
        let ops = provider.suite(CipherSuite(case.cipher_suite)).unwrap();
        let mut tree = PublicTree::from_message(&decode_exact(&case.tree_before).unwrap()).unwrap();
        assert_eq!(
            tree.tree_hash(ops).unwrap(),
            *case.tree_hash_before,
            "case {i} before"
        );
        let sender = LeafIndex(case.proposal_sender);
        match decode_exact::<Proposal>(&case.proposal).unwrap() {
            Proposal::Add(kp) => {
                tree.add_leaf(kp.leaf_node).unwrap();
            }
            Proposal::Update(leaf) => tree.update_leaf(sender, *leaf).unwrap(),
            Proposal::Remove(removed) => tree.remove_leaf(removed).unwrap(),
            other => panic!("case {i}: unexpected proposal {other:?}"),
        }
        assert_eq!(
            tree.to_message().to_bytes().unwrap(),
            *case.tree_after,
            "case {i} tree after"
        );
        assert_eq!(
            tree.tree_hash(ops).unwrap(),
            *case.tree_hash_after,
            "case {i} after"
        );
    }
}

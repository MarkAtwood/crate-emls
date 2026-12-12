//! Each tree validity check rejects a tree tampered to violate it, and the
//! structural operations follow RFC 9420.

use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, LeafNode, LeafNodeSourceData, Node,
    ParentNode, RatchetTree,
};
use emls::registry::{LeafCheck, LeafOrigin};
use emls::tree::{LeafIndex, LeafPolicy, NodeIndex, PublicTree, TreeError};
use emls_codec::decode_exact;
use emls_crypto::{CryptoProvider, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::{TreeValidation, load};

/// Loads vector case `i` of `tree-validation.json` (a suite-1 case) with
/// its operations and group ID.
///
/// # Panics
///
/// Panics if case `i` is missing, not suite 1, or not a valid tree.
fn vector_tree(i: usize) -> (PublicTree, &'static dyn SuiteOps, Vec<u8>) {
    static PROVIDER: RustCryptoProvider = RustCryptoProvider;
    let cases: Vec<TreeValidation> = load("tree-validation.json");
    let case = &cases[i];
    assert_eq!(case.cipher_suite, 1);
    let msg = decode_exact(&case.tree).expect("vector trees decode");
    let tree = PublicTree::from_message(&msg).expect("vector trees are well formed");
    let ops = PROVIDER
        .suite(CipherSuite(1))
        .expect("the backend implements suite 1");
    (tree, ops, case.group_id.to_vec())
}

/// A registry with no add-ons.
static RFC9420: emls::registry::Registry = emls::registry::Registry::new();

/// The validation policy for a suite-1 vector tree.
fn policy(group_id: &[u8]) -> LeafPolicy<'_> {
    LeafPolicy {
        group_id,
        cipher_suite: CipherSuite(1),
        required: None,
        lifetime_at: None,
        max_lifetime: None,
        registry: &RFC9420,
        check: LeafCheck {
            origin: LeafOrigin::Tree,
            now: 1,
            extensions: None,
        },
    }
}

/// Returns a copy of the parent node at `node`.
///
/// # Panics
///
/// Panics if `node` is not a non-blank parent.
fn parent_at(tree: &PublicTree, node: u32) -> ParentNode {
    tree.parent(NodeIndex(node))
        .expect("the test names a non-blank parent")
        .clone()
}

/// Changing a parent's `parent_hash` field breaks its parent-hash chain.
#[test]
fn tampered_parent_hash_is_rejected() {
    let (mut tree, ops, gid) = vector_tree(2);
    tree.validate(ops, &policy(&gid)).unwrap();
    let mut p = parent_at(&tree, 1);
    p.parent_hash[0] ^= 1;
    tree.set_node(NodeIndex(1), Some(Node::Parent(Box::new(p))))
        .unwrap();
    assert!(matches!(
        tree.verify_parent_hashes(ops),
        Err(TreeError::ParentHash(_))
    ));
}

/// Changing a parent's key breaks the chain from the node below it.
#[test]
fn tampered_parent_key_is_rejected() {
    let (mut tree, ops, _) = vector_tree(2);
    let mut p = parent_at(&tree, 3);
    p.encryption_key[0] ^= 1;
    tree.set_node(NodeIndex(3), Some(Node::Parent(Box::new(p))))
        .unwrap();
    assert!(matches!(
        tree.verify_parent_hashes(ops),
        Err(TreeError::ParentHash(_))
    ));
}

/// A leaf whose signed content changed fails signature verification.
#[test]
fn tampered_leaf_signature_is_rejected() {
    let (mut tree, ops, gid) = vector_tree(2);
    let mut leaf = tree.leaf(LeafIndex(2)).unwrap().clone();
    leaf.signature[0] ^= 1;
    tree.set_node(NodeIndex(4), Some(Node::Leaf(Box::new(leaf))))
        .unwrap();
    assert_eq!(
        tree.verify_leaves(ops, &policy(&gid)),
        Err(TreeError::LeafSignature(emls::tree::LeafIndex(2)))
    );
}

/// Signing with the wrong group ID fails for commit-sourced leaves.
#[test]
fn wrong_group_id_is_rejected() {
    let (tree, ops, mut gid) = vector_tree(2);
    gid.push(0);
    assert!(matches!(
        tree.verify_leaves(ops, &policy(&gid)),
        Err(TreeError::LeafSignature(_))
    ));
}

/// A repeated encryption key is rejected wherever it appears.
#[test]
fn duplicate_encryption_key_is_rejected() {
    let (mut tree, _, _) = vector_tree(2);
    let key = tree.leaf(LeafIndex(0)).unwrap().encryption_key.clone();
    let mut p = parent_at(&tree, 5);
    p.encryption_key = key;
    tree.set_node(NodeIndex(5), Some(Node::Parent(Box::new(p))))
        .unwrap();
    assert_eq!(
        tree.verify_unique_keys(),
        Err(TreeError::DuplicateEncryptionKey(emls::tree::NodeIndex(5)))
    );
}

/// A repeated signature key is rejected.
#[test]
fn duplicate_signature_key_is_rejected() {
    let (mut tree, _, _) = vector_tree(2);
    let key = tree.leaf(LeafIndex(0)).unwrap().signature_key.clone();
    let mut leaf = tree.leaf(LeafIndex(3)).unwrap().clone();
    leaf.signature_key = key;
    tree.set_node(NodeIndex(6), Some(Node::Leaf(Box::new(leaf))))
        .unwrap();
    assert_eq!(
        tree.verify_unique_keys(),
        Err(TreeError::DuplicateSignatureKey(emls::tree::LeafIndex(3)))
    );
}

/// Unmerged leaves that are unsorted, outside the parent, or blank are
/// rejected; vector case 13 has a valid unmerged leaf to start from.
#[test]
fn bad_unmerged_leaves_are_rejected() {
    let (tree, ops, gid) = vector_tree(13);
    tree.validate(ops, &policy(&gid)).unwrap();
    let (node, parent) = tree
        .parents()
        .find(|(_, p)| !p.unmerged_leaves.is_empty())
        .map(|(n, p)| (n, p.clone()))
        .unwrap();

    let mut t = tree.clone();
    let mut p = parent.clone();
    p.unmerged_leaves.push(p.unmerged_leaves[0]);
    t.set_node(node, Some(Node::Parent(Box::new(p)))).unwrap();
    assert!(matches!(
        t.verify_unmerged_leaves(),
        Err(TreeError::UnmergedLeaf { .. })
    ));

    // A leaf outside the parent's subtree: node 1 covers leaves 0 and 1.
    let (mut t, _, _) = vector_tree(2);
    let mut p = parent_at(&t, 1);
    p.unmerged_leaves = vec![LeafIndex(2)];
    t.set_node(NodeIndex(1), Some(Node::Parent(Box::new(p))))
        .unwrap();
    assert_eq!(
        t.verify_unmerged_leaves(),
        Err(TreeError::UnmergedLeaf {
            node: NodeIndex(1),
            leaf: LeafIndex(2)
        })
    );

    // A leaf listed by the root but not by the non-blank parent between
    // them.
    let (mut t, _, _) = vector_tree(2);
    let mut p = parent_at(&t, 7);
    p.unmerged_leaves = vec![LeafIndex(0)];
    t.set_node(NodeIndex(7), Some(Node::Parent(Box::new(p))))
        .unwrap();
    assert_eq!(
        t.verify_unmerged_leaves(),
        Err(TreeError::UnmergedLeaf {
            node: NodeIndex(7),
            leaf: LeafIndex(0)
        })
    );
}

/// Malformed `ratchet_tree` encodings are rejected by shape: an empty
/// array, a trailing blank, an even length, and a node of the wrong type
/// for its position.
#[test]
fn malformed_tree_shapes_are_rejected() {
    let (tree, _, _) = vector_tree(2);
    let msg = tree.to_message();
    assert_eq!(
        PublicTree::from_message(&RatchetTree(vec![])),
        Err(TreeError::Empty)
    );
    let mut trailing = msg.clone();
    trailing.0.push(None);
    assert_eq!(
        PublicTree::from_message(&trailing),
        Err(TreeError::TrailingBlank)
    );
    // Two trailing blanks keep the length odd, so only the blank last node
    // makes the array malformed (§12.4.3.3).
    trailing.0.push(None);
    assert_eq!(trailing.0.len() % 2, 1);
    assert_eq!(
        PublicTree::from_message(&trailing),
        Err(TreeError::TrailingBlank)
    );
    // An even-length array whose last node is a non-blank parent: its
    // length alone makes it malformed (§12.4.3.3).
    let mut even = msg.clone();
    assert_eq!(even.0.len() % 2, 1);
    even.0.push(dummy_parent(9, &[]));
    assert_eq!(
        PublicTree::from_message(&even),
        Err(TreeError::TrailingBlank)
    );
    let mut swapped = msg.clone();
    swapped.0.swap(0, 1);
    assert_eq!(
        PublicTree::from_message(&swapped),
        Err(TreeError::WrongNodeType(emls::tree::NodeIndex(0)))
    );
}

/// A leaf whose only content is a distinct encryption key; enough for
/// structural tests that never verify signatures.
fn dummy_leaf(id: u8) -> LeafNode {
    LeafNode {
        encryption_key: vec![id],
        signature_key: vec![id],
        credential: Credential::Basic { identity: vec![id] },
        capabilities: Capabilities::default(),
        source: LeafNodeSourceData::Update,
        extensions: Extensions::default(),
        signature: vec![],
    }
}

/// A parent node with a distinct key and the given unmerged leaves.
fn dummy_parent(id: u8, unmerged: &[u32]) -> Option<Node> {
    Some(Node::Parent(Box::new(ParentNode {
        encryption_key: vec![0x80 | id],
        parent_hash: vec![],
        unmerged_leaves: unmerged.iter().copied().map(LeafIndex).collect(),
    })))
}

/// The filtered direct paths of RFC 9420 Figure 11 / Table 2.
#[test]
fn filtered_direct_paths_of_figure_11() {
    // A B _ _ E F G _ with parents T(1), X(9), Y(11), W(7) non-blank.
    let mut nodes = vec![None; 15];
    for (leaf, id) in [(0, 1), (1, 2), (4, 5), (5, 6), (6, 7)] {
        nodes[leaf * 2] = Some(Node::Leaf(Box::new(dummy_leaf(id))));
    }
    nodes[1] = dummy_parent(1, &[]);
    nodes[9] = dummy_parent(9, &[]);
    nodes[11] = dummy_parent(11, &[]);
    nodes[7] = dummy_parent(7, &[]);
    nodes.truncate(13);
    let tree = PublicTree::from_message(&RatchetTree(nodes)).unwrap();
    let fdp = |l: u32| -> Vec<u32> {
        tree.filtered_direct_path(LeafIndex(l))
            .into_iter()
            .map(|n| n.0)
            .collect()
    };
    assert_eq!(fdp(0), [1, 7]);
    assert_eq!(fdp(1), [1, 7]);
    assert_eq!(fdp(4), [9, 11, 7]);
    assert_eq!(fdp(5), [9, 11, 7]);
    assert_eq!(fdp(6), [11, 7]);
}

/// Adds fill the leftmost blank leaf, extend a full tree, and are recorded
/// as unmerged in the non-blank parents above them; removes blank the path
/// and truncate the empty right half.
#[test]
fn add_and_remove_follow_section_12_1() {
    let mut tree = PublicTree::with_first_leaf(dummy_leaf(0));
    assert_eq!(tree.add_leaf(dummy_leaf(1)).unwrap(), LeafIndex(1));
    assert_eq!(tree.size().leaves(), 2);
    tree.set_node(NodeIndex(1), dummy_parent(1, &[])).unwrap();

    assert_eq!(tree.add_leaf(dummy_leaf(2)).unwrap(), LeafIndex(2));
    assert_eq!(tree.size().leaves(), 4);
    // The root (3) is a new blank node; only node 1 is non-blank, and leaf
    // 2 is not below it.
    assert!(
        tree.parent(NodeIndex(1))
            .unwrap()
            .unmerged_leaves
            .is_empty()
    );
    tree.set_node(NodeIndex(3), dummy_parent(3, &[])).unwrap();
    assert_eq!(tree.add_leaf(dummy_leaf(3)).unwrap(), LeafIndex(3));
    assert_eq!(
        tree.parent(NodeIndex(3)).unwrap().unmerged_leaves,
        [LeafIndex(3)]
    );

    tree.remove_leaf(LeafIndex(1)).unwrap();
    assert!(tree.parent(NodeIndex(1)).is_none());
    assert!(tree.parent(NodeIndex(3)).is_none());
    assert_eq!(tree.leftmost_blank_leaf(), Some(LeafIndex(1)));
    assert_eq!(tree.add_leaf(dummy_leaf(4)).unwrap(), LeafIndex(1));

    tree.remove_leaf(LeafIndex(3)).unwrap();
    assert_eq!(tree.size().leaves(), 4);
    tree.remove_leaf(LeafIndex(2)).unwrap();
    assert_eq!(tree.size().leaves(), 2);
    assert_eq!(
        tree.remove_leaf(LeafIndex(5)),
        Err(TreeError::LeafOutOfRange(LeafIndex(5)))
    );
    tree.remove_leaf(LeafIndex(1)).unwrap();
    assert_eq!(tree.size().leaves(), 1);
    assert_eq!(
        tree.remove_leaf(LeafIndex(1)),
        Err(TreeError::LeafOutOfRange(LeafIndex(1)))
    );
}

/// A leaf index outside the tree finds no leaf, even 2^31 + i, whose
/// node index would wrap to leaf i's.
#[test]
fn a_leaf_index_past_the_tree_finds_nothing() {
    let mut tree = PublicTree::with_first_leaf(dummy_leaf(0));
    tree.add_leaf(dummy_leaf(1)).unwrap();
    assert!(tree.leaf(LeafIndex(1)).is_some());
    for outside in [LeafIndex(2), LeafIndex(1 << 31), LeafIndex((1 << 31) | 1)] {
        assert!(tree.leaf(outside).is_none(), "{outside:?}");
    }
}

/// An update replaces the leaf and blanks its direct path; updating a
/// blank leaf is refused.
#[test]
fn update_blanks_the_direct_path() {
    let (mut tree, _, _) = vector_tree(2);
    assert!(tree.parent(NodeIndex(1)).is_some());
    tree.update_leaf(LeafIndex(0), dummy_leaf(9)).unwrap();
    assert_eq!(tree.leaf(LeafIndex(0)), Some(&dummy_leaf(9)));
    assert!(tree.parent(NodeIndex(1)).is_none());
    assert!(tree.parent(NodeIndex(3)).is_none());
    assert!(tree.parent(NodeIndex(7)).is_none());

    let mut small = PublicTree::with_first_leaf(dummy_leaf(0));
    small.add_leaf(dummy_leaf(1)).unwrap();
    small.remove_leaf(LeafIndex(0)).unwrap();
    assert_eq!(
        small.update_leaf(LeafIndex(0), dummy_leaf(2)),
        Err(TreeError::BlankLeaf(emls::tree::LeafIndex(0)))
    );
}

/// A blank node, one byte on the wire, takes at most two machine words in
/// a decoded tree, so a blank-padded tree in a Welcome or GroupInfo costs
/// its receiver memory proportional to the message, not hundreds of times
/// it.
#[test]
fn blank_nodes_are_small() {
    assert!(core::mem::size_of::<Option<Node>>() <= 2 * core::mem::size_of::<usize>());
}

/// RFC 9420 §7.1: "The unmerged_leaves vector MUST be sorted in increasing
/// order." A parent whose unmerged leaves are listed in decreasing order
/// is refused, naming the parent and the out-of-order leaf; the same
/// leaves in increasing order are accepted.
#[test]
fn unsorted_unmerged_leaves_are_rejected() {
    let mut tree = PublicTree::with_first_leaf(dummy_leaf(0));
    tree.add_leaf(dummy_leaf(1))
        .expect("a one-leaf tree takes a second leaf");
    tree.set_node(NodeIndex(1), dummy_parent(1, &[1, 0]))
        .expect("node 1 is a parent position");
    assert_eq!(
        tree.verify_unmerged_leaves(),
        Err(TreeError::UnmergedLeaf {
            node: NodeIndex(1),
            leaf: LeafIndex(0)
        })
    );
    tree.set_node(NodeIndex(1), dummy_parent(1, &[0, 1]))
        .expect("node 1 is a parent position");
    assert_eq!(tree.verify_unmerged_leaves(), Ok(()));
}

/// RFC 9420 §7.1: an Add keeps each parent's unmerged leaves sorted in
/// increasing order. A leaf added at a blank index below one the root
/// already lists as unmerged goes before it, and the tree stays valid.
#[test]
fn an_add_keeps_unmerged_leaves_sorted() {
    let mut tree = PublicTree::with_first_leaf(dummy_leaf(0));
    for id in 1..4 {
        tree.add_leaf(dummy_leaf(id))
            .expect("a small tree takes another leaf");
    }
    tree.remove_leaf(LeafIndex(1)).expect("leaf 1 is a member");
    tree.set_node(NodeIndex(3), dummy_parent(3, &[3]))
        .expect("node 3 is the root's parent position");
    assert_eq!(
        tree.add_leaf(dummy_leaf(4)).expect("leaf 1 is blank"),
        LeafIndex(1)
    );
    assert_eq!(
        tree.parent(NodeIndex(3))
            .expect("the root stays non-blank")
            .unmerged_leaves,
        [LeafIndex(1), LeafIndex(3)]
    );
    assert_eq!(tree.verify_unmerged_leaves(), Ok(()));
}

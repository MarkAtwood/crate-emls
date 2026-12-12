//! `TreeHealth` and `LeafAges` over trees built with the core's tree
//! operations. The property tests check every measure against a direct
//! computation from the core's `PublicTree::resolution` on trees grown by
//! random Adds, Removes, Update proposals and commits with a path.
//!
//! This crate reaches emls-codec only through emls, as a third-party
//! add-on that wants emls's own codec version does, so it also checks the
//! codec derive through that path.

use emls::messages::{
    Capabilities, Credential, Extensions, LeafNode, LeafNodeSourceData, Node, ParentNode,
};
use emls::tree::{LeafIndex, NodeIndex, PublicTree};
use emls_tree_health::{LeafAges, TreeHealth};
use proptest::collection::vec;
use proptest::prelude::*;

/// Builds trees, numbering the HPKE keys it makes up so that each is
/// distinct.
struct Builder {
    /// The tree.
    tree: PublicTree,
    /// The number the next key gets.
    next_key: u32,
}

impl Builder {
    /// A one-member tree.
    fn new() -> Self {
        Self {
            tree: PublicTree::with_first_leaf(leaf_node(0)),
            next_key: 0,
        }
    }

    /// A leaf node with a fresh key.
    fn leaf(&mut self) -> LeafNode {
        self.next_key += 1;
        leaf_node(self.next_key)
    }

    /// Adds a member, as an Add proposal does.
    fn add(&mut self) -> LeafIndex {
        let leaf = self.leaf();
        self.tree.add_leaf(leaf).expect("small trees have room")
    }

    /// Replaces `member`'s leaf as a committed Update proposal does,
    /// blanking its direct path.
    fn update(&mut self, member: LeafIndex) {
        let leaf = self.leaf();
        self.tree
            .update_leaf(member, leaf)
            .expect("a member updates");
    }

    /// Applies a commit with a path from `committer` that adds no one
    /// (RFC 9420 §12.4.2): its direct path is blanked, each node of its
    /// filtered direct path gets a fresh key and no unmerged leaves, and
    /// its leaf a fresh key.
    fn commit(&mut self, committer: LeafIndex) {
        let filtered = self.tree.filtered_direct_path(committer);
        self.tree.blank_direct_path(committer);
        for node in filtered {
            self.next_key += 1;
            let parent = ParentNode {
                encryption_key: self.next_key.to_be_bytes().to_vec(),
                parent_hash: Vec::new(),
                unmerged_leaves: Vec::new(),
            };
            self.tree
                .set_node(node, Some(Node::Parent(Box::new(parent))))
                .expect("a parent position takes a parent node");
        }
        let leaf = self.leaf();
        self.tree
            .set_node(committer.node(), Some(Node::Leaf(Box::new(leaf))))
            .expect("a leaf position takes a leaf node");
    }

    /// The members' leaf indices.
    fn members(&self) -> Vec<LeafIndex> {
        self.tree.leaves().map(|(i, _)| i).collect()
    }
}

/// A leaf node whose encryption key encodes `key`; nothing here checks
/// its other fields.
fn leaf_node(key: u32) -> LeafNode {
    LeafNode {
        encryption_key: key.to_be_bytes().to_vec(),
        signature_key: Vec::new(),
        credential: Credential::Basic {
            identity: Vec::new(),
        },
        capabilities: Capabilities::default(),
        source: LeafNodeSourceData::Update,
        extensions: Extensions::default(),
        signature: Vec::new(),
    }
}

/// The number of ciphertexts in a commit with a path from `leaf`, from
/// the core's resolutions of its copath.
fn cost(tree: &PublicTree, leaf: LeafIndex) -> u64 {
    tree.size()
        .copath(leaf.node())
        .map(|c| tree.resolution(c).len() as u64)
        .sum()
}

/// One step of a tree's history; the numbers choose a member.
#[derive(Debug, Clone)]
enum Op {
    /// An Add.
    Add,
    /// A Remove of a member other than the last.
    Remove(usize),
    /// A committed Update proposal from a member.
    Update(usize),
    /// A commit with a path from a member.
    Commit(usize),
}

/// Histories of up to 40 steps, Adds weighted so that trees grow.
fn ops() -> impl Strategy<Value = Vec<Op>> {
    let op = prop_oneof![
        3 => Just(Op::Add),
        1 => any::<usize>().prop_map(Op::Remove),
        1 => any::<usize>().prop_map(Op::Update),
        1 => any::<usize>().prop_map(Op::Commit),
    ];
    vec(op, 0..40)
}

/// The tree after `ops`, from a one-member tree.
fn build(ops: &[Op]) -> Builder {
    let mut b = Builder::new();
    for op in ops {
        let members = b.members();
        let pick = |n: usize| members[n % members.len()];
        match *op {
            Op::Add => {
                b.add();
            }
            Op::Remove(n) if members.len() > 1 => {
                b.tree.remove_leaf(pick(n)).expect("a member is removed")
            }
            Op::Remove(_) => {}
            Op::Update(n) => b.update(pick(n)),
            Op::Commit(n) => b.commit(pick(n)),
        }
    }
    b
}

proptest! {
    /// The counts, resolution sizes and path costs match the core's tree:
    /// resolutions from `PublicTree::resolution`, members from its leaves,
    /// unmerged entries from its parents.
    #[test]
    fn measures_match_the_tree(ops in ops()) {
        let b = build(&ops);
        let tree = &b.tree;
        let health = TreeHealth::new(tree);

        for n in 0..tree.size().nodes() {
            let len = u32::try_from(tree.resolution(NodeIndex(n)).len()).unwrap();
            prop_assert_eq!(health.resolution_len(NodeIndex(n)), Some(len));
        }
        prop_assert_eq!(health.resolution_len(NodeIndex(tree.size().nodes())), None);
        prop_assert_eq!(
            health.root_resolution_len() as usize,
            tree.resolution(tree.size().root()).len()
        );

        let members = b.members();
        prop_assert_eq!(health.members() as usize, members.len());
        prop_assert_eq!(health.members() + health.blank_leaves(), tree.size().leaves());
        prop_assert_eq!(
            health.blank_parents() as usize,
            health.parents() as usize - tree.parents().count()
        );
        let unmerged: usize = tree.parents().map(|(_, p)| p.unmerged_leaves.len()).sum();
        prop_assert_eq!(health.unmerged_leaves() as usize, unmerged);

        for leaf in (0..tree.size().leaves()).map(LeafIndex) {
            let listed = tree
                .parents()
                .filter(|(_, p)| p.unmerged_leaves.contains(&leaf))
                .count();
            prop_assert_eq!(health.unmerged_count(leaf) as usize, listed);
            let expected = members
                .contains(&leaf)
                .then(|| u32::try_from(cost(tree, leaf)).unwrap());
            prop_assert_eq!(health.path_cost(leaf), expected);
        }
    }

    /// A member's update gain is what its commit with a path saves the
    /// other members: the sum of their costs before, less after, the
    /// commit applied to a copy of the tree.
    #[test]
    fn update_gain_is_the_saving_of_a_commit(ops in ops()) {
        let b = build(&ops);
        let health = TreeHealth::new(&b.tree);
        let members = b.members();
        for &committer in &members {
            let mut after = Builder { tree: b.tree.clone(), next_key: b.next_key };
            after.commit(committer);
            let saved: u64 = members
                .iter()
                .filter(|&&m| m != committer)
                .map(|&m| cost(&b.tree, m) - cost(&after.tree, m))
                .sum();
            prop_assert_eq!(health.update_gain(committer), Some(saved), "committer {:?}", committer);
        }
    }

    /// The candidates are exactly the members with a positive gain, in
    /// order of decreasing gain, then of leaf index.
    #[test]
    fn candidates_rank_the_positive_gains(ops in ops()) {
        let b = build(&ops);
        let health = TreeHealth::new(&b.tree);
        let candidates = health.update_candidates();
        let mut expected: Vec<(LeafIndex, u64)> = b
            .members()
            .into_iter()
            .map(|m| (m, health.update_gain(m).unwrap()))
            .filter(|&(_, gain)| gain > 0)
            .collect();
        expected.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        prop_assert_eq!(candidates, expected);
    }

    /// After every member commits a path in turn, nothing is left to heal:
    /// no candidates, no unmerged entries, a one-node root resolution.
    #[test]
    fn commits_by_every_member_heal_the_tree(ops in ops()) {
        let mut b = build(&ops);
        for member in b.members() {
            b.commit(member);
        }
        let health = TreeHealth::new(&b.tree);
        prop_assert_eq!(health.update_candidates(), Vec::new());
        prop_assert_eq!(health.unmerged_leaves(), 0);
        prop_assert_eq!(health.root_resolution_len(), 1);
    }
}

/// A healed eight-member tree with leaf 2 removed: the blanked node 3
/// makes the commits of leaves 4 to 7 one ciphertext dearer, so a commit
/// from any member left below node 3 saves those four members one each.
/// The blank root is on no copath and costs nothing. An index past the
/// tree names no member, even one that wraps to a member's node.
#[test]
fn a_removal_is_healed_from_its_side_of_the_tree() {
    let mut b = Builder::new();
    for _ in 0..7 {
        b.add();
    }
    for member in b.members() {
        b.commit(member);
    }
    assert_eq!(TreeHealth::new(&b.tree).update_candidates(), Vec::new());
    b.tree.remove_leaf(LeafIndex(2)).unwrap();

    let health = TreeHealth::new(&b.tree);
    assert_eq!(health.members(), 7);
    assert_eq!(health.blank_leaves(), 1);
    assert_eq!(health.blank_parents(), 3);
    assert_eq!(health.root_resolution_len(), 3);
    assert_eq!(health.path_cost(LeafIndex(4)), Some(4));
    assert_eq!(health.path_cost(LeafIndex(3)), Some(2));
    assert_eq!(health.path_cost(LeafIndex(2)), None);
    // Leaf 2^31 + 4 is no member, though its node index wraps to leaf 4's.
    assert_eq!(health.path_cost(LeafIndex((1 << 31) | 4)), None);
    assert_eq!(
        health.update_candidates(),
        vec![(LeafIndex(0), 4), (LeafIndex(1), 4), (LeafIndex(3), 4)]
    );
    assert_eq!(health.update_gain(LeafIndex(5)), Some(0));
    assert_eq!(health.update_gain(LeafIndex(2)), None);
}

/// A member added after the last commit is unmerged in the non-blank
/// parents above it. An unmerged entry costs only the commits whose
/// copath reaches its node: leaf 3 is unmerged at the root, which is on
/// no copath, so its gain comes only from the blank node 5 and equals
/// that of leaf 2.
#[test]
fn unmerged_leaves_are_counted_per_leaf() {
    let mut b = Builder::new();
    b.add();
    b.add();
    b.commit(LeafIndex(0));
    b.add();
    let health = TreeHealth::new(&b.tree);
    assert_eq!(health.unmerged_leaves(), 1);
    assert_eq!(health.unmerged_count(LeafIndex(3)), 1);
    assert_eq!(health.unmerged_count(LeafIndex(0)), 0);
    assert_eq!(health.unmerged_count(LeafIndex(9)), 0);
    assert_eq!(health.root_resolution_len(), 2);
    assert_eq!(health.path_cost(LeafIndex(0)), Some(3));
    assert_eq!(
        health.update_candidates(),
        vec![(LeafIndex(2), 2), (LeafIndex(3), 2)]
    );
}

/// A one-member tree has no parents, so its blank fraction is 0, not a
/// division by zero; a two-member tree before any commit has its one
/// parent blank.
#[test]
fn blank_parent_fraction_handles_no_parents() {
    let mut b = Builder::new();
    assert_eq!(TreeHealth::new(&b.tree).blank_parent_fraction(), 0.0);
    b.add();
    assert_eq!(TreeHealth::new(&b.tree).blank_parent_fraction(), 1.0);
    b.commit(LeafIndex(1));
    assert_eq!(TreeHealth::new(&b.tree).blank_parent_fraction(), 0.0);
}

/// The first observation stamps every leaf; later ones keep the stamp of
/// an unchanged key, restamp a changed key or a new member, and forget a
/// removed one.
#[test]
fn leaf_ages_follow_key_changes() {
    let mut b = Builder::new();
    b.add();
    b.add();
    let mut ages = LeafAges::new();
    ages.observe(&b.tree, 10);
    assert_eq!(ages.last_changed(LeafIndex(0)), Some(10));
    assert_eq!(ages.last_changed(LeafIndex(2)), Some(10));

    b.commit(LeafIndex(1));
    ages.observe(&b.tree, 11);
    assert_eq!(ages.last_changed(LeafIndex(0)), Some(10));
    assert_eq!(ages.last_changed(LeafIndex(1)), Some(11));

    b.tree.remove_leaf(LeafIndex(2)).unwrap();
    ages.observe(&b.tree, 12);
    assert_eq!(ages.last_changed(LeafIndex(2)), None);

    b.add();
    ages.observe(&b.tree, 13);
    assert_eq!(ages.last_changed(LeafIndex(2)), Some(13));
}

/// A leaf is stale only when its age exceeds the limit, and a stamp later
/// than `now` counts as age 0.
#[test]
fn stale_leaves_are_older_than_the_limit() {
    let mut b = Builder::new();
    b.add();
    let mut ages = LeafAges::new();
    ages.observe(&b.tree, 5);
    b.update(LeafIndex(1));
    ages.observe(&b.tree, 8);

    let stale: Vec<_> = ages.stale(10, 4).collect();
    assert_eq!(stale, vec![(LeafIndex(0), 5)]);
    assert_eq!(ages.stale(10, 5).count(), 0);
    assert_eq!(ages.stale(10, 1).count(), 2);
    assert_eq!(ages.stale(3, 0).count(), 0);
}

/// A tracker rebuilt from its entries equals the original and treats the
/// next observation the same way.
#[test]
fn leaf_ages_round_trip_through_their_entries() {
    let mut b = Builder::new();
    b.add();
    let mut ages = LeafAges::new();
    ages.observe(&b.tree, 1);
    b.commit(LeafIndex(0));
    ages.observe(&b.tree, 2);

    let mut restored: LeafAges = ages
        .iter()
        .map(|(leaf, key, since)| (leaf, key.to_vec(), since))
        .collect();
    assert_eq!(restored, ages);
    b.commit(LeafIndex(1));
    ages.observe(&b.tree, 3);
    restored.observe(&b.tree, 3);
    assert_eq!(restored, ages);
    assert_eq!(restored.last_changed(LeafIndex(0)), Some(2));
}

/// A struct deriving the codec through `emls::emls_codec`, which is the
/// only way this crate can name it.
#[derive(Debug, PartialEq, emls::emls_codec::Encode, emls::emls_codec::Decode)]
#[codec(crate = "emls::emls_codec")]
struct ThroughEmls<T> {
    /// A field of a generic type.
    value: T,
    /// A vector.
    bytes: Vec<u8>,
}

/// A derive that names the codec through emls's re-export encodes its
/// fields in order and decodes them back, generic fields included.
#[test]
fn the_codec_derives_through_emls() {
    use emls::emls_codec::{Encode, decode_exact};
    let value = ThroughEmls {
        value: 7u16,
        bytes: vec![1, 2],
    };
    let encoded = value.to_bytes().expect("encodes");
    assert_eq!(encoded, [0, 7, 2, 1, 2]);
    assert_eq!(decode_exact::<ThroughEmls<u16>>(&encoded), Ok(value));
}

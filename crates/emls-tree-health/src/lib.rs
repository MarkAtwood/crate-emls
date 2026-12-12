//! Health measures for an emls ratchet tree (RFC 9420 §4, §7).
//!
//! A commit with a path encrypts a path secret to every node in the
//! resolution of each node on the committer's copath (§7.6), so the number
//! of HPKE ciphertexts it carries is the sum of those resolutions' sizes.
//! In a healthy tree each resolution is one node. Removes and Update
//! proposals blank parent nodes, and Adds list the new leaves as unmerged
//! in the parents above them (§12.1); both grow resolutions, and every
//! later commit with them, until a member whose direct path covers those
//! nodes commits a path, which sets each node on it afresh.
//!
//! [`TreeHealth`] measures a [`PublicTree`], such as the one
//! `group.state().tree()` returns: how many parents are blank, how many
//! unmerged-leaf entries there are, the resolution size of any node, the
//! cost of a member's next commit, and how many ciphertexts a commit with
//! a path from a member would save the others' next commits.
//! [`TreeHealth::update_candidates`] ranks the members by that saving, to
//! say whom to ask for an update.
//!
//! [`LeafAges`] tracks when each leaf's encryption key last changed, in
//! epoch numbers or whatever time stamps the caller supplies, to find the
//! members that have gone longest without updating.
//!
//! Nothing here performs cryptography, reads a clock or does I/O.
#![no_std]

extern crate alloc;

// The crate whose types appear in this one's API, re-exported so a
// caller names them through this crate and gets the same version.
pub use emls;

use alloc::{collections::BTreeMap, vec::Vec};
use core::iter;
use emls::messages::Bytes;
use emls::tree::{LeafIndex, NodeIndex, PublicTree, TreeSize};

/// Measures of a ratchet tree's shape, computed once in time linear in the
/// tree's size.
///
/// The commit costs assume a commit that adds no members: a commit's own
/// Adds are excluded from its encryptions (§12.4.2), which only lowers
/// its cost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeHealth {
    /// The number of leaf positions.
    size: TreeSize,
    /// For each node in array order, the size of its resolution (§4.1.1).
    resolution_lens: Vec<u32>,
    /// For each node in array order, the number of members at or below it.
    members_below: Vec<u32>,
    /// For each leaf position, the number of parent nodes that list it as
    /// unmerged.
    unmerged_by_leaf: Vec<u32>,
    /// The number of unmerged-leaf entries across all parent nodes.
    unmerged_total: u32,
    /// The number of blank parent nodes.
    blank_parents: u32,
}

impl TreeHealth {
    /// Measures `tree`.
    #[must_use]
    pub fn new(tree: &PublicTree) -> Self {
        let size = tree.size();
        let nodes = size.nodes() as usize;
        let mut health = Self {
            size,
            resolution_lens: alloc::vec![0; nodes],
            members_below: alloc::vec![0; nodes],
            unmerged_by_leaf: alloc::vec![0; size.leaves() as usize],
            unmerged_total: 0,
            blank_parents: 0,
        };
        health.measure(tree, size.root());
        health
    }

    /// Fills in the entries of `node` and of every node below it, children
    /// before parents. The recursion is as deep as the tree, at most 21
    /// levels.
    fn measure(&mut self, tree: &PublicTree, node: NodeIndex) {
        let i = node.0 as usize;
        let (Some(left), Some(right)) = (node.left(), node.right()) else {
            let occupied = u32::from(tree.node(node).is_some());
            self.resolution_lens[i] = occupied;
            self.members_below[i] = occupied;
            return;
        };
        self.measure(tree, left);
        self.measure(tree, right);
        let (l, r) = (left.0 as usize, right.0 as usize);
        self.members_below[i] = self.members_below[l] + self.members_below[r];
        self.resolution_lens[i] = if let Some(parent) = tree.parent(node) {
            for leaf in &parent.unmerged_leaves {
                if let Some(count) = self.unmerged_by_leaf.get_mut(leaf.0 as usize) {
                    *count = count.saturating_add(1);
                }
            }
            let unmerged = u32::try_from(parent.unmerged_leaves.len()).unwrap_or(u32::MAX);
            self.unmerged_total = self.unmerged_total.saturating_add(unmerged);
            unmerged.saturating_add(1)
        } else {
            self.blank_parents += 1;
            self.resolution_lens[l].saturating_add(self.resolution_lens[r])
        };
    }

    /// Returns the number of leaf positions, a power of two.
    #[must_use]
    pub const fn size(&self) -> TreeSize {
        self.size
    }

    /// Returns the number of members: the non-blank leaves.
    #[must_use]
    pub fn members(&self) -> u32 {
        self.members_below[self.size.root().0 as usize]
    }

    /// Returns the number of blank leaves, those left by removed members
    /// and those that pad the tree to a power of two.
    #[must_use]
    pub fn blank_leaves(&self) -> u32 {
        self.size.leaves() - self.members()
    }

    /// Returns the number of parent nodes, one fewer than the leaves.
    #[must_use]
    pub const fn parents(&self) -> u32 {
        self.size.leaves() - 1
    }

    /// Returns the number of blank parent nodes.
    #[must_use]
    pub const fn blank_parents(&self) -> u32 {
        self.blank_parents
    }

    /// Returns the fraction of parent nodes that are blank, from 0 to 1;
    /// 0 for a one-leaf tree, which has no parents.
    ///
    /// Blank parents above only blank leaves cost nothing; those above
    /// two or more members split resolutions, which
    /// [`TreeHealth::root_resolution_len`] measures.
    #[must_use]
    pub fn blank_parent_fraction(&self) -> f64 {
        if self.parents() == 0 {
            return 0.0;
        }
        f64::from(self.blank_parents) / f64::from(self.parents())
    }

    /// Returns the number of unmerged-leaf entries across all parent
    /// nodes. Each costs one extra ciphertext in every commit whose
    /// copath reaches its node.
    #[must_use]
    pub const fn unmerged_leaves(&self) -> u32 {
        self.unmerged_total
    }

    /// Returns the number of parent nodes that list `leaf` as unmerged:
    /// those set before it joined and not set since. A commit with a path
    /// from `leaf` clears them all. Returns 0 for a leaf outside the tree.
    #[must_use]
    pub fn unmerged_count(&self, leaf: LeafIndex) -> u32 {
        self.unmerged_by_leaf
            .get(leaf.0 as usize)
            .copied()
            .unwrap_or(0)
    }

    /// Returns the size of the resolution of `node` (§4.1.1), or `None`
    /// for a node outside the tree.
    #[must_use]
    pub fn resolution_len(&self, node: NodeIndex) -> Option<u32> {
        self.resolution_lens.get(node.0 as usize).copied()
    }

    /// Returns the size of the root's resolution: the number of nodes
    /// that together cover every member, 1 in a tree with no blank or
    /// unmerged entries above members, and as large as the number of
    /// members in the worst case.
    #[must_use]
    pub fn root_resolution_len(&self) -> u32 {
        self.resolution_lens[self.size.root().0 as usize]
    }

    /// Returns the number of HPKE ciphertexts in a commit with a path from
    /// `leaf` that adds no members: the sum of the resolution sizes of the
    /// nodes on its copath. Returns `None` unless a member occupies
    /// `leaf`.
    #[must_use]
    pub fn path_cost(&self, leaf: LeafIndex) -> Option<u32> {
        self.require_member(leaf)?;
        Some(
            self.size
                .copath(leaf.node())
                .map(|c| self.resolution_lens[c.0 as usize])
                .fold(0, u32::saturating_add),
        )
    }

    /// Returns how many HPKE ciphertexts a commit with a path from `leaf`,
    /// adding no members, would save the next commits of all the other
    /// members together: the sum, over every other member, of its
    /// [`TreeHealth::path_cost`] now less its cost after that commit.
    /// Returns `None` unless a member occupies `leaf`.
    #[must_use]
    pub fn update_gain(&self, leaf: LeafIndex) -> Option<u64> {
        self.require_member(leaf)?;
        // A commit with a path from `leaf` leaves every node on its
        // direct path with a one-node resolution: the nodes of its
        // filtered direct path are set with no unmerged leaves, and the
        // others, whose child off the path resolves to nothing, stay blank
        // and resolve to their child on the path (§7.5, §12.4.2). It
        // changes no other node. Another member's copath meets that
        // direct path in exactly one node: the child, on `leaf`'s side, of
        // the two leaves' lowest common ancestor. So each node x on the
        // path, from `leaf` itself up to the root's child, saves
        // `resolution(x) - 1` ciphertexts for each member below x's
        // sibling.
        let node = leaf.node();
        let gain = iter::once(node)
            .chain(self.size.direct_path(node))
            .zip(self.size.copath(node))
            .map(|(x, sibling)| {
                let saved = self.resolution_lens[x.0 as usize].saturating_sub(1);
                u64::from(saved) * u64::from(self.members_below[sibling.0 as usize])
            })
            .sum();
        Some(gain)
    }

    /// Returns the members whose commit with a path would save the others
    /// any ciphertexts, with [`TreeHealth::update_gain`] for each, largest
    /// gain first and lower leaf index first among equal gains. Empty for
    /// a tree with nothing to heal.
    #[must_use]
    pub fn update_candidates(&self) -> Vec<(LeafIndex, u64)> {
        let mut candidates: Vec<(LeafIndex, u64)> = (0..self.size.leaves())
            .map(LeafIndex)
            .filter_map(|leaf| Some((leaf, self.update_gain(leaf)?)))
            .filter(|&(_, gain)| gain > 0)
            .collect();
        candidates.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        candidates
    }

    /// Returns `Some(())` if a member occupies `leaf`.
    fn require_member(&self, leaf: LeafIndex) -> Option<()> {
        // `LeafIndex::node` drops the top bit, so check the leaf first.
        if !self.size.contains_leaf(leaf) {
            return None;
        }
        let node = leaf.node().0 as usize;
        (self.members_below.get(node).copied().unwrap_or(0) == 1).then_some(())
    }
}

/// When each leaf's encryption key last changed, as seen in the trees the
/// caller observes.
///
/// The caller observes the group's tree with a stamp at each epoch it
/// sees: the epoch number, or a time stamp of its own; stamps are compared
/// only to each other and should not decrease. A key counts as changed
/// when the leaf's encryption key differs from the one last observed,
/// which happens when the member commits a path or its Update proposal is
/// committed, and when a new member takes the position. Ages therefore
/// count from the first observation, and from the last when epochs go
/// unobserved, so they are lower bounds.
///
/// The value is in memory only; [`LeafAges::iter`] and the
/// [`FromIterator`] implementation let a caller store and restore it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeafAges {
    /// For each non-blank leaf of the last tree observed, its key and when
    /// that key was first observed.
    leaves: BTreeMap<LeafIndex, KeySeen>,
}

/// A leaf's encryption key and the stamp of the first observation that
/// showed it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct KeySeen {
    /// The leaf's HPKE encryption key.
    encryption_key: Bytes,
    /// The stamp of the first observation with this key at this position.
    since: u64,
}

impl LeafAges {
    /// Returns a tracker that has observed nothing.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            leaves: BTreeMap::new(),
        }
    }

    /// Records `tree` as observed at `now`: every non-blank leaf whose
    /// encryption key differs from the last observation, or which is new,
    /// is stamped `now`, and blank leaves are forgotten.
    pub fn observe(&mut self, tree: &PublicTree, now: u64) {
        let mut previous = core::mem::take(&mut self.leaves);
        self.leaves = tree
            .leaves()
            .map(|(index, leaf)| {
                let seen = match previous.remove(&index) {
                    Some(seen) if seen.encryption_key == leaf.encryption_key => seen,
                    _ => KeySeen {
                        encryption_key: leaf.encryption_key.clone(),
                        since: now,
                    },
                };
                (index, seen)
            })
            .collect();
    }

    /// Returns the stamp at which `leaf`'s current key was first observed,
    /// or `None` if the last observed tree had no member there.
    #[must_use]
    pub fn last_changed(&self, leaf: LeafIndex) -> Option<u64> {
        self.leaves.get(&leaf).map(|seen| seen.since)
    }

    /// Returns the leaves whose key has gone unchanged for more than
    /// `max_age` as of `now`, each with its age, `now` less the stamp of
    /// its last change (0 if `now` is earlier), in leaf order.
    pub fn stale(&self, now: u64, max_age: u64) -> impl Iterator<Item = (LeafIndex, u64)> + '_ {
        self.leaves
            .iter()
            .map(move |(&leaf, seen)| (leaf, now.saturating_sub(seen.since)))
            .filter(move |&(_, age)| age > max_age)
    }

    /// Returns each tracked leaf with its encryption key and the stamp of
    /// its last change, in leaf order, for storing the tracker.
    pub fn iter(&self) -> impl Iterator<Item = (LeafIndex, &[u8], u64)> + '_ {
        self.leaves
            .iter()
            .map(|(&leaf, seen)| (leaf, seen.encryption_key.as_slice(), seen.since))
    }
}

impl FromIterator<(LeafIndex, Bytes, u64)> for LeafAges {
    /// Restores a tracker from the entries [`LeafAges::iter`] returned;
    /// for a repeated leaf, the last entry wins.
    fn from_iter<I: IntoIterator<Item = (LeafIndex, Bytes, u64)>>(entries: I) -> Self {
        Self {
            leaves: entries
                .into_iter()
                .map(|(leaf, encryption_key, since)| {
                    (
                        leaf,
                        KeySeen {
                            encryption_key,
                            since,
                        },
                    )
                })
                .collect(),
        }
    }
}

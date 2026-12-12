//! Index arithmetic for the array representation of a complete binary
//! tree (RFC 9420 §4 and Appendix C).
//!
//! Leaves sit at even node indices (leaf `i` at node `2i`) and parents at
//! odd ones. A node's level is the number of trailing one bits of its
//! index. An MLS tree always has a power-of-two number of leaves, which
//! [`TreeSize`] enforces.

use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};

/// The index of a leaf among the leaves (not its node index).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeafIndex(pub u32);

/// The index of a node in the array representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeIndex(pub u32);

impl LeafIndex {
    /// Returns the node index of this leaf, `2 * self`.
    ///
    /// Leaf indices in a valid tree are below 2^31, so this does not
    /// overflow for any leaf of a [`TreeSize`]. An index from the wire may
    /// be larger, and then names the node of leaf `self - 2^31`: check it
    /// with [`TreeSize::contains_leaf`] first.
    #[must_use]
    pub const fn node(self) -> NodeIndex {
        NodeIndex(self.0 << 1)
    }
}

impl NodeIndex {
    /// Returns `true` if this node is a leaf (an even index).
    #[must_use]
    pub const fn is_leaf(self) -> bool {
        self.0 & 1 == 0
    }

    /// Returns the leaf index of this node, or `None` for a parent node.
    #[must_use]
    pub const fn leaf(self) -> Option<LeafIndex> {
        if self.is_leaf() {
            Some(LeafIndex(self.0 >> 1))
        } else {
            None
        }
    }

    /// Returns the node's level: 0 for leaves, one more than its children's
    /// level for parents.
    #[must_use]
    pub const fn level(self) -> u32 {
        self.0.trailing_ones()
    }

    /// Returns the left child, or `None` for a leaf.
    #[must_use]
    pub const fn left(self) -> Option<Self> {
        match self.level() {
            0 => None,
            k => Some(Self(self.0 ^ (1 << (k - 1)))),
        }
    }

    /// Returns the right child, or `None` for a leaf.
    #[must_use]
    pub const fn right(self) -> Option<Self> {
        match self.level() {
            0 => None,
            k => Some(Self(self.0 ^ 3u32.wrapping_shl(k - 1))),
        }
    }

    /// Returns the parent in an unbounded tree. Callers that know the tree
    /// size use [`TreeSize::parent`], which stops at the root.
    const fn parent_unbounded(self) -> Self {
        let k = self.level();
        let b = (self.0 >> (k + 1)) & 1;
        Self((self.0 | (1 << k)) ^ (b << (k + 1)))
    }
}

/// The number of leaves in a ratchet tree: a power of two, at least 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TreeSize(u32);

impl TreeSize {
    /// The largest tree emls handles: 2^20 leaves, about a million members.
    ///
    /// This is an implementation limit, which RFC 9420 permits. Trees are
    /// stored densely, a slot per node, and the tree hash costs time in
    /// proportion to the size because blank leaves hash with their index.
    /// The limit bounds both, including for a tree whose size comes from
    /// corrupt storage, at a few hundred megabytes. Node indices of trees
    /// within it fit in a `u32` with room to spare.
    pub const MAX_LEAVES: u32 = 1 << 20;

    /// The one-leaf tree.
    pub const ONE: Self = Self(1);

    /// Returns the size for `leaves` leaves, or `None` unless `leaves` is a
    /// power of two no larger than [`TreeSize::MAX_LEAVES`].
    #[must_use]
    pub const fn new(leaves: u32) -> Option<Self> {
        if leaves.is_power_of_two() && leaves <= Self::MAX_LEAVES {
            Some(Self(leaves))
        } else {
            None
        }
    }

    /// Returns the smallest size that holds `leaves` leaves (at least 1),
    /// or `None` if more than [`TreeSize::MAX_LEAVES`] are needed.
    #[must_use]
    pub const fn for_leaves(leaves: u32) -> Option<Self> {
        match leaves.checked_next_power_of_two() {
            Some(n) => Self::new(n),
            None => None,
        }
    }

    /// Returns the number of leaves.
    #[must_use]
    pub const fn leaves(self) -> u32 {
        self.0
    }

    /// Returns the number of nodes, `2 * leaves - 1`.
    #[must_use]
    pub const fn nodes(self) -> u32 {
        2 * self.0 - 1
    }

    /// Returns the size after doubling, or `None` at the maximum.
    #[must_use]
    pub const fn doubled(self) -> Option<Self> {
        Self::new(self.0 << 1)
    }

    /// Returns the size after halving, or `None` for a one-leaf tree.
    #[must_use]
    pub const fn halved(self) -> Option<Self> {
        if self.0 == 1 {
            None
        } else {
            Some(Self(self.0 >> 1))
        }
    }

    /// Returns the root node index, `leaves - 1`.
    #[must_use]
    pub const fn root(self) -> NodeIndex {
        NodeIndex(self.0 - 1)
    }

    /// Returns `true` if `node` is a node of this tree.
    #[must_use]
    pub const fn contains(self, node: NodeIndex) -> bool {
        node.0 < self.nodes()
    }

    /// Returns `true` if `leaf` is a leaf of this tree.
    #[must_use]
    pub const fn contains_leaf(self, leaf: LeafIndex) -> bool {
        leaf.0 < self.0
    }

    /// Returns the parent of `node`, or `None` for the root or a node
    /// outside the tree.
    #[must_use]
    pub const fn parent(self, node: NodeIndex) -> Option<NodeIndex> {
        if node.0 == self.root().0 || !self.contains(node) {
            None
        } else {
            Some(node.parent_unbounded())
        }
    }

    /// Returns the other child of `node`'s parent, or `None` for the root or
    /// a node outside the tree.
    #[must_use]
    pub const fn sibling(self, node: NodeIndex) -> Option<NodeIndex> {
        match self.parent(node) {
            None => None,
            Some(p) if node.0 < p.0 => p.right(),
            Some(p) => p.left(),
        }
    }

    /// Returns the direct path of `node`: its ancestors from its parent up
    /// to and including the root. Empty for the root.
    pub fn direct_path(self, node: NodeIndex) -> impl Iterator<Item = NodeIndex> {
        core::iter::successors(self.parent(node), move |&n| self.parent(n))
    }

    /// Returns the copath of `node`: the sibling of `node` and of each node
    /// on its direct path below the root, from the bottom up.
    pub fn copath(self, node: NodeIndex) -> impl Iterator<Item = NodeIndex> {
        core::iter::successors(Some(node), move |&n| self.parent(n))
            .map_while(move |n| self.sibling(n))
    }

    /// Returns the lowest common ancestor of two nodes of this tree, which
    /// is one of them if it is an ancestor of the other.
    #[must_use]
    pub fn common_ancestor(self, a: NodeIndex, b: NodeIndex) -> NodeIndex {
        core::iter::successors(Some(a), |&n| self.parent(n))
            .find(|&n| n.covers(b))
            .unwrap_or(self.root())
    }
}

impl NodeIndex {
    /// Returns `true` if `other` is this node or one of its descendants.
    ///
    /// A node at level `k` spans the indices within `2^k - 1` of its own.
    #[must_use]
    pub const fn covers(self, other: Self) -> bool {
        let span = (1u64 << self.level()) - 1;
        self.0.abs_diff(other.0) as u64 <= span
    }
}

impl Encode for LeafIndex {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u32(self.0);
        Ok(())
    }
}

impl Decode for LeafIndex {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self(r.u32()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Only powers of two up to `MAX_LEAVES` are tree sizes: the bound
    /// itself is one, and the next size up is refused, as is any leaf
    /// count past the bound, which no tree can then hold or grow to.
    #[test]
    fn tree_size_validates() {
        assert!(TreeSize::new(0).is_none());
        assert!(TreeSize::new(3).is_none());
        assert!(TreeSize::new(1 << 31).is_none());
        assert_eq!(TreeSize::for_leaves(0).unwrap().leaves(), 1);
        assert_eq!(TreeSize::for_leaves(5).unwrap().leaves(), 8);
        let max = TreeSize::new(TreeSize::MAX_LEAVES).expect("the bound is a size");
        assert_eq!(max.leaves(), 1 << 20);
        assert!(TreeSize::new(TreeSize::MAX_LEAVES * 2).is_none());
        assert!(TreeSize::for_leaves(TreeSize::MAX_LEAVES + 1).is_none());
        assert!(max.doubled().is_none());
    }

    /// The eight-leaf example of RFC 9420 Appendix C.
    #[test]
    fn eight_leaves() {
        let t = TreeSize::new(8).unwrap();
        assert_eq!(t.root(), NodeIndex(7));
        let dp: Vec<_> = t.direct_path(NodeIndex(4)).map(|n| n.0).collect();
        assert_eq!(dp, [5, 3, 7]);
        let cp: Vec<_> = t.copath(NodeIndex(4)).map(|n| n.0).collect();
        assert_eq!(cp, [6, 1, 11]);
        assert_eq!(t.direct_path(t.root()).count(), 0);
        assert_eq!(t.copath(t.root()).count(), 0);
        assert_eq!(t.common_ancestor(NodeIndex(0), NodeIndex(6)), NodeIndex(3));
        assert_eq!(t.common_ancestor(NodeIndex(4), NodeIndex(3)), NodeIndex(3));
        assert_eq!(t.common_ancestor(NodeIndex(2), NodeIndex(12)), NodeIndex(7));
    }

    proptest::proptest! {
        /// The common ancestor of two leaves is the first node shared by
        /// their direct paths (the semantic definition of Appendix C).
        #[test]
        fn common_ancestor_matches_direct_paths(log in 0u32..10, a in 0u32..1024, b in 0u32..1024) {
            let t = TreeSize::new(1 << log).unwrap();
            let (a, b) = (NodeIndex(a % t.nodes()), NodeIndex(b % t.nodes()));
            let pa: Vec<_> = core::iter::once(a).chain(t.direct_path(a)).collect();
            let expected = core::iter::once(b)
                .chain(t.direct_path(b))
                .find(|n| pa.contains(n))
                .unwrap();
            proptest::prop_assert_eq!(t.common_ancestor(a, b), expected);
        }

        /// A copath has the same length as the direct path, and each copath
        /// node is the sibling of the path node below it.
        #[test]
        fn copath_pairs_with_direct_path(log in 0u32..12, x in 0u32..8192) {
            let t = TreeSize::new(1 << log).unwrap();
            let x = NodeIndex(x % t.nodes());
            let below: Vec<_> = core::iter::once(x).chain(t.direct_path(x)).collect();
            let cp: Vec<_> = t.copath(x).collect();
            proptest::prop_assert_eq!(cp.len(), t.direct_path(x).count());
            for (c, n) in cp.iter().zip(&below) {
                proptest::prop_assert_eq!(t.sibling(*n), Some(*c));
            }
        }
    }
}

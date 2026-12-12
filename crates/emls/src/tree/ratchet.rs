//! The public ratchet tree as a value (RFC 9420 §4.1, §7.7, §12.1).

use super::{LeafIndex, NodeIndex, TreeError, TreeSize, hash::HashCache};
use crate::messages::{LeafNode, Node, ParentNode, RatchetTree};
use alloc::{boxed::Box, vec::Vec};

/// The public state of a ratchet tree: every node of a complete tree with
/// a power-of-two number of leaves, blank nodes as `None`.
///
/// Invariants: `nodes.len() == size.nodes()`, even positions hold only leaf
/// nodes and odd positions only parent nodes, and every change to `nodes`
/// marks the cached hashes it alters stale in `hashes`. Every operation is
/// pure on the value; nothing here performs I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicTree {
    /// The number of leaves.
    size: TreeSize,
    /// The nodes in array order.
    nodes: Vec<Option<Node>>,
    /// The parent tree hashes computed so far, derived from `nodes`.
    pub(super) hashes: HashCache,
}

impl PublicTree {
    /// Returns a one-leaf tree holding `leaf`, as a group creator starts.
    #[must_use]
    pub fn with_first_leaf(leaf: LeafNode) -> Self {
        Self {
            size: TreeSize::ONE,
            nodes: alloc::vec![Some(Node::Leaf(Box::new(leaf)))],
            hashes: HashCache::default(),
        }
    }

    /// Returns the nodes in array order, blank ones as `None`.
    pub(crate) fn nodes(&self) -> &[Option<Node>] {
        &self.nodes
    }

    /// Rebuilds a tree from stored nodes. `nodes` must have
    /// `size.nodes()` entries, each suited to its position.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::WrongNodeType`] for a node at the wrong kind of
    /// position and [`TreeError::OutOfRange`] for the wrong node count.
    pub(crate) fn from_nodes(size: TreeSize, nodes: Vec<Option<Node>>) -> Result<Self, TreeError> {
        if nodes.len() != size.nodes() as usize {
            return Err(TreeError::OutOfRange(NodeIndex(index_u32(nodes.len()))));
        }
        let mut tree = Self {
            size,
            nodes: alloc::vec![None; nodes.len()],
            hashes: HashCache::default(),
        };
        for (i, node) in nodes.into_iter().enumerate() {
            tree.set_node(NodeIndex(index_u32(i)), node)?;
        }
        Ok(tree)
    }

    /// Builds the tree from its `ratchet_tree` extension form, extending it
    /// with blank nodes to a complete tree.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::Empty`] for no nodes,
    /// [`TreeError::TrailingBlank`] unless the last node is a non-blank
    /// leaf, [`TreeError::TooLarge`] for more than
    /// [`TreeSize::MAX_LEAVES`] leaves, and [`TreeError::WrongNodeType`]
    /// for a node of the wrong type for its position.
    pub fn from_message(tree: &RatchetTree) -> Result<Self, TreeError> {
        let size = Self::message_size(&tree.0)?;
        Ok(Self::with_nodes(size, tree.0.clone()))
    }

    /// Builds the tree from its `ratchet_tree` extension form as
    /// [`Self::from_message`] does, taking the nodes rather than copying
    /// them.
    ///
    /// # Errors
    ///
    /// As [`Self::from_message`].
    pub fn from_message_owned(tree: RatchetTree) -> Result<Self, TreeError> {
        let size = Self::message_size(&tree.0)?;
        Ok(Self::with_nodes(size, tree.0))
    }

    /// Checks the nodes of a `ratchet_tree` extension and returns the size
    /// of the complete tree they make.
    ///
    /// # Errors
    ///
    /// As [`Self::from_message`].
    fn message_size(nodes: &[Option<Node>]) -> Result<TreeSize, TreeError> {
        let n = nodes.len();
        if n == 0 {
            return Err(TreeError::Empty);
        }
        if n.is_multiple_of(2) || nodes[n - 1].is_none() {
            return Err(TreeError::TrailingBlank);
        }
        let leaves = u32::try_from(n.div_ceil(2)).map_err(|_| TreeError::TooLarge)?;
        let size = TreeSize::for_leaves(leaves).ok_or(TreeError::TooLarge)?;
        for (i, node) in nodes.iter().enumerate() {
            let fits = match node {
                None => true,
                Some(Node::Leaf(_)) => i % 2 == 0,
                Some(Node::Parent(_)) => i % 2 == 1,
            };
            if !fits {
                return Err(TreeError::WrongNodeType(NodeIndex(index_u32(i))));
            }
        }
        Ok(size)
    }

    /// Returns the tree of `size` with `nodes`, checked, extended with
    /// blank nodes to a complete tree.
    fn with_nodes(size: TreeSize, mut nodes: Vec<Option<Node>>) -> Self {
        nodes.resize(size.nodes() as usize, None);
        Self {
            size,
            nodes,
            hashes: HashCache::default(),
        }
    }

    /// Returns the `ratchet_tree` extension form: the nodes with trailing
    /// blanks omitted.
    #[must_use]
    pub fn to_message(&self) -> RatchetTree {
        RatchetTree(self.message_nodes().to_vec())
    }

    /// Returns the nodes of the `ratchet_tree` extension form, without
    /// copying them: the tree's nodes up to the last non-blank one.
    #[must_use]
    pub fn message_nodes(&self) -> &[Option<Node>] {
        let end = self
            .nodes
            .iter()
            .rposition(Option::is_some)
            .map_or(0, |i| i + 1);
        &self.nodes[..end]
    }

    /// Returns the encoded `ratchet_tree` extension form, as
    /// `self.to_message().to_bytes()` would, without copying the nodes.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`](emls_codec::EncodeError) if the tree is
    /// too large to encode.
    pub fn message_bytes(&self) -> Result<Vec<u8>, emls_codec::EncodeError> {
        let mut w = emls_codec::Writer::new();
        <Option<Node> as emls_codec::Encode>::encode_vector(self.message_nodes(), &mut w)?;
        Ok(w.into_bytes())
    }

    /// Returns the number of leaves.
    #[must_use]
    pub const fn size(&self) -> TreeSize {
        self.size
    }

    /// Returns the node at `node`, or `None` if it is blank or outside the
    /// tree.
    #[must_use]
    pub fn node(&self, node: NodeIndex) -> Option<&Node> {
        self.nodes.get(node.0 as usize).and_then(Option::as_ref)
    }

    /// Returns the leaf node at `leaf`, or `None` if it is blank or outside
    /// the tree.
    #[must_use]
    pub fn leaf(&self, leaf: LeafIndex) -> Option<&LeafNode> {
        // A peer names leaves with any u32, and `LeafIndex::node` drops the
        // top bit, so leaf 2^31 + i would otherwise find leaf i.
        if !self.size.contains_leaf(leaf) {
            return None;
        }
        match self.node(leaf.node()) {
            Some(Node::Leaf(l)) => Some(l),
            _ => None,
        }
    }

    /// Returns the parent node at `node`, or `None` if it is blank, a leaf
    /// position, or outside the tree.
    #[must_use]
    pub fn parent(&self, node: NodeIndex) -> Option<&ParentNode> {
        match self.node(node) {
            Some(Node::Parent(p)) => Some(p),
            _ => None,
        }
    }

    /// Returns the non-blank leaves with their indices, left to right.
    pub fn leaves(&self) -> impl Iterator<Item = (LeafIndex, &LeafNode)> {
        self.nodes
            .iter()
            .step_by(2)
            .enumerate()
            .filter_map(|(i, n)| match n {
                Some(Node::Leaf(l)) => Some((LeafIndex(index_u32(i)), &**l)),
                _ => None,
            })
    }

    /// Returns the non-blank parent nodes with their node indices.
    pub fn parents(&self) -> impl Iterator<Item = (NodeIndex, &ParentNode)> {
        self.nodes.iter().enumerate().filter_map(|(i, n)| match n {
            Some(Node::Parent(p)) => Some((NodeIndex(index_u32(i)), &**p)),
            _ => None,
        })
    }

    /// Returns the resolution of `node` (§4.1.1): the non-blank nodes that
    /// together cover its non-blank descendants, depth-first and left
    /// first, each non-blank parent followed by its unmerged leaves.
    #[must_use]
    pub fn resolution(&self, node: NodeIndex) -> Vec<NodeIndex> {
        let mut out = Vec::new();
        self.resolve_into(node, &mut out);
        out
    }

    /// Appends the resolution of `node` to `out`.
    fn resolve_into(&self, node: NodeIndex, out: &mut Vec<NodeIndex>) {
        match self.node(node) {
            Some(Node::Leaf(_)) => out.push(node),
            Some(Node::Parent(p)) => {
                out.push(node);
                out.extend(p.unmerged_leaves.iter().map(|l| l.node()));
            }
            None => {
                if let (Some(l), Some(r)) = (node.left(), node.right()) {
                    self.resolve_into(l, out);
                    self.resolve_into(r, out);
                }
            }
        }
    }

    /// Returns the filtered direct path of `leaf` (§4.1.2): its direct path
    /// without the nodes whose copath child has an empty resolution.
    #[must_use]
    pub fn filtered_direct_path(&self, leaf: LeafIndex) -> Vec<NodeIndex> {
        let node = leaf.node();
        self.size
            .direct_path(node)
            .zip(self.size.copath(node))
            .filter(|&(_, sibling)| !self.resolution(sibling).is_empty())
            .map(|(parent, _)| parent)
            .collect()
    }

    /// Returns the leftmost blank leaf, if any.
    // ponytail: a scan from leaf 0 on every call, so a commit of a Adds
    // costs a x n/2 checks of a node's presence (5e7 at 10k x 10k, a few
    // ms). If that ever shows, carry the position of the last Add through
    // one apply_proposals and scan on from there.
    #[must_use]
    pub fn leftmost_blank_leaf(&self) -> Option<LeafIndex> {
        self.nodes
            .iter()
            .step_by(2)
            .position(Option::is_none)
            .map(|i| LeafIndex(index_u32(i)))
    }

    /// Adds `leaf` as RFC 9420 §12.1.1 specifies: at the leftmost blank
    /// leaf, extending the tree if there is none, and recorded as unmerged
    /// in every non-blank parent on its direct path. Returns its index.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::Full`] if the tree has no blank leaf and cannot
    /// grow.
    pub fn add_leaf(&mut self, leaf: LeafNode) -> Result<LeafIndex, TreeError> {
        let index = if let Some(i) = self.leftmost_blank_leaf() {
            i
        } else {
            let index = LeafIndex(self.size.leaves());
            self.size = self.size.doubled().ok_or(TreeError::Full)?;
            self.nodes.resize(self.size.nodes() as usize, None);
            index
        };
        let node = index.node();
        self.hashes.invalidate(self.size, node);
        for p in self.size.direct_path(node) {
            if let Some(Some(Node::Parent(parent))) = self.nodes.get_mut(p.0 as usize) {
                let pos = parent.unmerged_leaves.partition_point(|l| *l < index);
                parent.unmerged_leaves.insert(pos, index);
            }
        }
        self.nodes[node.0 as usize] = Some(Node::Leaf(Box::new(leaf)));
        Ok(index)
    }

    /// Replaces the leaf at `index` and blanks its direct path, as an
    /// Update proposal does (§12.1.2).
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::LeafOutOfRange`] or [`TreeError::BlankLeaf`]
    /// if there is no member at `index`.
    pub fn update_leaf(&mut self, index: LeafIndex, leaf: LeafNode) -> Result<(), TreeError> {
        self.require_member(index)?;
        self.nodes[index.node().0 as usize] = Some(Node::Leaf(Box::new(leaf)));
        // Also marks the leaf's ancestors' cached hashes stale.
        self.blank_direct_path(index);
        Ok(())
    }

    /// Removes the member at `index` as a Remove proposal does (§12.1.3):
    /// blanks the leaf and its direct path, then truncates the tree.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::LeafOutOfRange`] or [`TreeError::BlankLeaf`]
    /// if there is no member at `index`.
    pub fn remove_leaf(&mut self, index: LeafIndex) -> Result<(), TreeError> {
        self.require_member(index)?;
        self.nodes[index.node().0 as usize] = None;
        // Also marks the leaf's ancestors' cached hashes stale.
        self.blank_direct_path(index);
        self.truncate();
        Ok(())
    }

    /// Blanks every parent on the direct path of `index` and marks the
    /// cached hashes of the leaf's ancestors stale. Does nothing for a
    /// leaf outside the tree.
    pub fn blank_direct_path(&mut self, index: LeafIndex) {
        for p in self.size.direct_path(index.node()) {
            self.nodes[p.0 as usize] = None;
        }
        self.hashes.invalidate(self.size, index.node());
    }

    /// Halves the tree while its right half has no non-blank leaf (§7.7).
    pub fn truncate(&mut self) {
        while let Some(half) = self.size.halved() {
            let right = &self.nodes[(half.leaves() as usize) * 2..];
            if right.iter().step_by(2).any(Option::is_some) {
                break;
            }
            self.size = half;
            self.nodes.truncate(half.nodes() as usize);
            self.hashes.resize(half);
        }
    }

    /// Replaces the node at `node`, which must suit its position.
    ///
    /// Commit processing uses this to install the nodes of an UpdatePath.
    ///
    /// # Errors
    ///
    /// Returns [`TreeError::WrongNodeType`] if `value` does not suit the
    /// position, and [`TreeError::OutOfRange`] if `node` is outside the
    /// tree.
    pub fn set_node(&mut self, node: NodeIndex, value: Option<Node>) -> Result<(), TreeError> {
        let fits = match &value {
            None => true,
            Some(Node::Leaf(_)) => node.is_leaf(),
            Some(Node::Parent(_)) => !node.is_leaf(),
        };
        if !fits {
            return Err(TreeError::WrongNodeType(node));
        }
        let slot = self
            .nodes
            .get_mut(node.0 as usize)
            .ok_or(TreeError::OutOfRange(node))?;
        *slot = value;
        self.hashes.invalidate(self.size, node);
        Ok(())
    }

    /// Fails unless a member occupies `index`.
    fn require_member(&self, index: LeafIndex) -> Result<(), TreeError> {
        if !self.size.contains_leaf(index) {
            return Err(TreeError::LeafOutOfRange(index));
        }
        if self.leaf(index).is_none() {
            return Err(TreeError::BlankLeaf(index));
        }
        Ok(())
    }
}

/// Converts an array position to a `u32` index.
///
/// Positions come from a tree of at most [`TreeSize::MAX_LEAVES`] leaves,
/// whose node indices fit in a `u32`.
pub(super) fn index_u32(i: usize) -> u32 {
    u32::try_from(i).expect("a tree has fewer than 2^31 nodes")
}

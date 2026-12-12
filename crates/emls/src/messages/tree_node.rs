//! Ratchet tree nodes as the `ratchet_tree` extension carries them, and
//! UpdatePaths (RFC 9420 §7.1, §7.6, §12.4.3.3).

use super::{Bytes, LeafNode};
use crate::tree::LeafIndex;
use alloc::{boxed::Box, vec::Vec};
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use emls_crypto::HpkeCiphertext;

/// A parent node (§7.1).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct ParentNode {
    /// The node's HPKE public key.
    pub encryption_key: Bytes,
    /// The parent hash of this node's parent.
    pub parent_hash: Bytes,
    /// Leaves added below this node since it was last set, in increasing
    /// order.
    pub unmerged_leaves: Vec<LeafIndex>,
}

/// A node of the ratchet tree.
///
/// Both kinds are boxed so a blank node, `None` in a tree's
/// `Vec<Option<Node>>`, takes two words: a blank costs one byte on the
/// wire, and an unboxed slot the size of a [`LeafNode`] would let a
/// blank-padded tree in a Welcome or GroupInfo make its receiver allocate
/// hundreds of times the message's size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// A leaf node.
    Leaf(Box<LeafNode>),
    /// A parent node.
    Parent(Box<ParentNode>),
}

impl Encode for Node {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::Leaf(leaf) => {
                w.u8(1);
                leaf.encode(w)
            }
            Self::Parent(parent) => {
                w.u8(2);
                parent.encode(w)
            }
        }
    }
}

impl Decode for Node {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let at = r.clone();
        match r.u8()? {
            1 => Ok(Self::Leaf(Box::new(Decode::decode(r)?))),
            2 => Ok(Self::Parent(Box::new(Decode::decode(r)?))),
            _ => Err(at.invalid("node type")),
        }
    }
}

/// The `ratchet_tree` extension body: every node of the tree, blank nodes
/// as `None`, with trailing blank nodes omitted (§12.4.3.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RatchetTree(pub Vec<Option<Node>>);

impl Encode for RatchetTree {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.0.encode(w)
    }
}

impl Decode for RatchetTree {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(r)?))
    }
}

/// One node of an UpdatePath (§7.6).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct UpdatePathNode {
    /// The new HPKE public key of the path node.
    pub encryption_key: Bytes,
    /// The path secret, encrypted to each node of the copath node's
    /// resolution.
    pub encrypted_path_secret: Vec<HpkeCiphertext>,
}

/// An UpdatePath (§7.6).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct UpdatePath {
    /// The committer's new leaf.
    pub leaf_node: LeafNode,
    /// One entry per node of the committer's filtered direct path.
    pub nodes: Vec<UpdatePathNode>,
}

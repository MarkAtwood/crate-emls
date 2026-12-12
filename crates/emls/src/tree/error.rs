//! Errors from building, changing and validating a ratchet tree.

use emls_codec::EncodeError;
use emls_crypto::CryptoError;

use super::{LeafIndex, NodeIndex};

/// A ratchet tree is malformed, an operation on it is impossible, or a
/// validity check of RFC 9420 §7 failed. A [`LeafIndex`] numbers the
/// leaves, the members' positions; a [`NodeIndex`] numbers every node in
/// the array representation (§4.1). A leaf checked before it has a place
/// in a tree, a KeyPackage's or a new group's creator's, is leaf 0.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TreeError {
    /// The tree has no nodes.
    #[error("ratchet tree is empty")]
    Empty,
    /// The encoded tree does not end with a non-blank leaf (§12.4.3.3).
    #[error("ratchet tree does not end with a non-blank leaf")]
    TrailingBlank,
    /// The tree has more leaves than a tree can hold.
    #[error("ratchet tree is too large")]
    TooLarge,
    /// A node holds a leaf at a parent position or a parent at a leaf
    /// position.
    #[error("node {} has the wrong type for its position", .0.0)]
    WrongNodeType(NodeIndex),
    /// An operation named a leaf that is blank.
    #[error("leaf {} is blank", .0.0)]
    BlankLeaf(LeafIndex),
    /// An operation named a node outside the tree; for a list of nodes of
    /// the wrong length, the node one past its end.
    #[error("node {} is outside the tree", .0.0)]
    OutOfRange(NodeIndex),
    /// An operation named a leaf outside the tree.
    #[error("leaf {} is outside the tree", .0.0)]
    LeafOutOfRange(LeafIndex),
    /// The tree is at its maximum size and has no blank leaf for an add.
    #[error("ratchet tree is full")]
    Full,
    /// A hash input could not be encoded.
    #[error("hash input could not be encoded")]
    Encode(#[source] EncodeError),
    /// A cryptographic operation failed.
    #[error("cryptographic operation failed")]
    Crypto(#[source] CryptoError),
    /// A non-blank parent node cannot be chained to a leaf by parent hashes
    /// (§7.9.2).
    #[error("parent node {} is not parent-hash valid", .0.0)]
    ParentHash(NodeIndex),
    /// A parent's unmerged leaves are not sorted, name a blank leaf or a
    /// non-descendant, or are missing from an intermediate node (§7.1,
    /// §12.4.3.1).
    #[error("unmerged leaf {} of node {} is invalid", .leaf.0, .node.0)]
    UnmergedLeaf {
        /// The parent node.
        node: NodeIndex,
        /// The offending leaf.
        leaf: LeafIndex,
    },
    /// An add-on's [`ExtensionHandler`](crate::registry::ExtensionHandler)
    /// rejected a leaf.
    #[error("leaf {} is invalid: {reason}", .leaf.0)]
    Rejected {
        /// The leaf.
        leaf: LeafIndex,
        /// The handler's reason.
        reason: crate::error::Refusal,
    },
    /// A leaf's signature does not verify (§7.3).
    #[error("signature of leaf {} is invalid", .0.0)]
    LeafSignature(LeafIndex),
    /// An encryption key appears in more than one node (§7.3, §12.4.3.1).
    #[error("encryption key at node {} also appears in another node", .0.0)]
    DuplicateEncryptionKey(NodeIndex),
    /// A signature key appears in more than one leaf (§7.3).
    #[error("signature key of leaf {} also appears in another leaf", .0.0)]
    DuplicateSignatureKey(LeafIndex),
    /// A leaf's encryption key is not a public key of the suite that can
    /// be encrypted to (RFC 9180 §7.1.4), as the backend judges it.
    #[error("encryption key of leaf {} cannot be encrypted to", .0.0)]
    UnusableEncryptionKey(LeafIndex),
    /// A leaf carries two extensions of the same type.
    #[error("leaf {} has duplicate extensions", .0.0)]
    DuplicateExtension(LeafIndex),
    /// A leaf carries a non-default extension its capabilities do not list
    /// (§7.2).
    #[error("leaf {} uses an extension its capabilities do not list", .0.0)]
    UnlistedExtension(LeafIndex),
    /// A leaf's capabilities lack a credential type in use in the tree, or
    /// its own (§7.2, §7.3).
    #[error("leaf {} does not support a credential type in use", .0.0)]
    CredentialType(LeafIndex),
    /// A leaf's capabilities lack the group's version or cipher suite, or
    /// something the group's `required_capabilities` demands (§7.3).
    #[error("leaf {} lacks a capability the group requires", .0.0)]
    Capability(LeafIndex),
    /// A KeyPackage leaf is outside its lifetime at the time the caller
    /// gave (§7.3).
    #[error("leaf {} is outside its lifetime", .0.0)]
    Lifetime(LeafIndex),
    /// A KeyPackage leaf's total lifetime, from `not_before` to
    /// `not_after`, is longer than the policy allows (§7.2).
    #[error("leaf {}'s lifetime is longer than the policy allows", .0.0)]
    LifetimeTooLong(LeafIndex),
}

impl From<EncodeError> for TreeError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<CryptoError> for TreeError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    /// A message names each index with its space: the leaf as a leaf, the
    /// node as a node, never one in place of the other.
    #[test]
    fn messages_name_the_index_space() {
        assert_eq!(
            TreeError::UnmergedLeaf {
                node: NodeIndex(3),
                leaf: LeafIndex(2),
            }
            .to_string(),
            "unmerged leaf 2 of node 3 is invalid"
        );
        assert_eq!(
            TreeError::LeafOutOfRange(LeafIndex(5)).to_string(),
            "leaf 5 is outside the tree"
        );
        assert_eq!(
            TreeError::OutOfRange(NodeIndex(9)).to_string(),
            "node 9 is outside the tree"
        );
    }
}

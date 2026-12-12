//! Leaf nodes and KeyPackages (RFC 9420 §7.2, §10).

use super::{
    Bytes, CipherSuite, Credential, CredentialType, ExtensionType, Extensions, LeafNodeSource,
    ProposalType, ProtocolVersion,
};
use crate::tree::LeafIndex;
use alloc::vec::Vec;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};

/// What a client supports (§7.2).
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct Capabilities {
    /// Supported protocol versions.
    pub versions: Vec<ProtocolVersion>,
    /// Supported cipher suites.
    pub cipher_suites: Vec<CipherSuite>,
    /// Supported extension types beyond the RFC 9420 defaults.
    pub extensions: Vec<ExtensionType>,
    /// Supported proposal types beyond the RFC 9420 defaults.
    pub proposals: Vec<ProposalType>,
    /// Supported credential types.
    pub credentials: Vec<CredentialType>,
}

/// The validity period of a KeyPackage leaf, in seconds since the Unix
/// epoch (§7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
pub struct Lifetime {
    /// The first second the leaf is valid.
    pub not_before: u64,
    /// The last second the leaf is valid.
    pub not_after: u64,
}

/// The source-dependent field of a leaf node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafNodeSourceData {
    /// A KeyPackage leaf, with its lifetime.
    KeyPackage(Lifetime),
    /// A leaf from an Update proposal.
    Update,
    /// A leaf from a Commit's UpdatePath, with its parent hash.
    Commit(Bytes),
}

impl LeafNodeSourceData {
    /// Returns the source code point.
    #[must_use]
    pub const fn source(&self) -> LeafNodeSource {
        match self {
            Self::KeyPackage(_) => LeafNodeSource::KeyPackage,
            Self::Update => LeafNodeSource::Update,
            Self::Commit(_) => LeafNodeSource::Commit,
        }
    }
}

impl Encode for LeafNodeSourceData {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.source().encode(w)?;
        match self {
            Self::KeyPackage(lifetime) => lifetime.encode(w),
            Self::Update => Ok(()),
            Self::Commit(parent_hash) => parent_hash.encode(w),
        }
    }
}

impl Decode for LeafNodeSourceData {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match LeafNodeSource::decode(r)? {
            LeafNodeSource::KeyPackage => Self::KeyPackage(Decode::decode(r)?),
            LeafNodeSource::Update => Self::Update,
            LeafNodeSource::Commit => Self::Commit(Decode::decode(r)?),
        })
    }
}

/// A member's leaf in the ratchet tree (§7.2).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct LeafNode {
    /// The HPKE public key for encrypting to this leaf.
    pub encryption_key: Bytes,
    /// The signature public key.
    pub signature_key: Bytes,
    /// The member's credential.
    pub credential: Credential,
    /// What the member supports.
    pub capabilities: Capabilities,
    /// Where the leaf came from, with its source-dependent field.
    pub source: LeafNodeSourceData,
    /// Leaf extensions.
    pub extensions: Extensions,
    /// The signature over the `LeafNodeTBS`.
    pub signature: Bytes,
}

impl LeafNode {
    /// Encodes the `LeafNodeTBS` this leaf's signature covers. Leaves from
    /// Update proposals and commits are bound to the group and leaf
    /// position given; both are ignored for KeyPackage leaves.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if a field is too long to encode.
    pub fn tbs(&self, group_id: &[u8], leaf: LeafIndex) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        self.encryption_key.encode(&mut w)?;
        self.signature_key.encode(&mut w)?;
        self.credential.encode(&mut w)?;
        self.capabilities.encode(&mut w)?;
        self.source.encode(&mut w)?;
        self.extensions.encode(&mut w)?;
        if !matches!(self.source, LeafNodeSourceData::KeyPackage(_)) {
            w.opaque(group_id)?;
            leaf.encode(&mut w)?;
        }
        Ok(w.into_bytes())
    }
}

/// A KeyPackage: a client's offer to be added to groups (§10).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct KeyPackage {
    /// The protocol version.
    pub version: ProtocolVersion,
    /// The cipher suite of the package's keys.
    pub cipher_suite: CipherSuite,
    /// The HPKE init key for the Welcome.
    pub init_key: Bytes,
    /// The leaf node the client will occupy.
    pub leaf_node: LeafNode,
    /// KeyPackage extensions.
    pub extensions: Extensions,
    /// The signature over the `KeyPackageTBS`, by the leaf's signature key.
    pub signature: Bytes,
}

impl KeyPackage {
    /// Encodes the `KeyPackageTBS` the signature covers.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if a field is too long to encode.
    pub fn tbs(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        self.version.encode(&mut w)?;
        self.cipher_suite.encode(&mut w)?;
        self.init_key.encode(&mut w)?;
        self.leaf_node.encode(&mut w)?;
        self.extensions.encode(&mut w)?;
        Ok(w.into_bytes())
    }
}

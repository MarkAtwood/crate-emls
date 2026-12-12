//! The group context, GroupInfo and Welcome (RFC 9420 §8.1, §12.4.3).

use super::KeyPackageRef;
use super::{Bytes, CipherSuite, Extensions, PreSharedKeyId, ProtocolVersion};
use crate::tree::LeafIndex;
use alloc::vec::Vec;
use emls_codec::{Decode, Encode, EncodeError, Writer};
use emls_crypto::HpkeCiphertext;

/// The group context: the state every member agrees on in an epoch (§8.1).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct GroupContext {
    /// The protocol version.
    pub version: ProtocolVersion,
    /// The cipher suite.
    pub cipher_suite: CipherSuite,
    /// The group ID.
    pub group_id: Bytes,
    /// The epoch.
    pub epoch: u64,
    /// The tree hash of the ratchet tree.
    pub tree_hash: Bytes,
    /// The confirmed transcript hash.
    pub confirmed_transcript_hash: Bytes,
    /// Group context extensions.
    pub extensions: Extensions,
}

/// A GroupInfo: what a new member needs to join (§12.4.3).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct GroupInfo {
    /// The group context of the epoch being joined.
    pub group_context: GroupContext,
    /// GroupInfo extensions, such as `ratchet_tree` and `external_pub`.
    pub extensions: Extensions,
    /// The epoch's confirmation tag.
    pub confirmation_tag: Bytes,
    /// The leaf of the member that signed.
    pub signer: LeafIndex,
    /// The signature over the `GroupInfoTBS`.
    pub signature: Bytes,
}

impl GroupInfo {
    /// Encodes the `GroupInfoTBS` the signature covers.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if a field is too long.
    pub fn tbs(&self) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        self.group_context.encode(&mut w)?;
        self.extensions.encode(&mut w)?;
        self.confirmation_tag.encode(&mut w)?;
        self.signer.encode(&mut w)?;
        Ok(w.into_bytes())
    }
}

/// A path secret for a new member (§12.4.3.1). `Debug` prints its
/// length, not its value.
#[derive(Clone, PartialEq, Eq, Encode, Decode)]
pub struct PathSecret {
    /// The path secret of the lowest common ancestor.
    pub path_secret: Bytes,
}

impl core::fmt::Debug for PathSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PathSecret({} bytes)", self.path_secret.len())
    }
}

/// The secrets a Welcome carries to each new member (§12.4.3.1). `Debug`
/// prints the secrets' lengths, not their values.
#[derive(Clone, PartialEq, Eq, Encode, Decode)]
pub struct GroupSecrets {
    /// The joiner secret of the new epoch.
    pub joiner_secret: Bytes,
    /// The path secret, if the commit had an UpdatePath.
    pub path_secret: Option<PathSecret>,
    /// The PSKs injected into the epoch.
    pub psks: Vec<PreSharedKeyId>,
}

impl core::fmt::Debug for GroupSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        /// A secret, shown by its length.
        struct Len(usize);
        impl core::fmt::Debug for Len {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{} bytes", self.0)
            }
        }
        f.debug_struct("GroupSecrets")
            .field("joiner_secret", &Len(self.joiner_secret.len()))
            .field("path_secret", &self.path_secret)
            .field("psks", &self.psks)
            .finish()
    }
}

/// `GroupSecrets` encrypted to one new member (§12.4.3.1).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct EncryptedGroupSecrets {
    /// The `KeyPackageRef` of the new member's KeyPackage.
    pub new_member: KeyPackageRef,
    /// The encrypted `GroupSecrets`.
    pub encrypted_group_secrets: HpkeCiphertext,
}

/// A Welcome (§12.4.3.1).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct Welcome {
    /// The group's cipher suite.
    pub cipher_suite: CipherSuite,
    /// One entry per new member.
    pub secrets: Vec<EncryptedGroupSecrets>,
    /// The GroupInfo, encrypted under keys from the welcome secret.
    pub encrypted_group_info: Bytes,
}

//! Extensions and the extension bodies RFC 9420 defines (§13.3, §12.1.8.1,
//! §12.4.3.2, §12.4.3.3, §11.1).

use super::{Bytes, CredentialType, ExtensionType, ProposalType};
use alloc::vec::Vec;
use emls_codec::{Decode, DecodeError, Encode};

/// An extension: a type code and opaque data. The data of every extension,
/// known or not, is kept as bytes; typed views decode it on demand.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct Extension {
    /// The extension type.
    pub extension_type: ExtensionType,
    /// The extension's encoded data.
    pub extension_data: Bytes,
}

/// A list of extensions, as carried in leaf nodes, KeyPackages, group
/// contexts and GroupInfos.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extensions(pub Vec<Extension>);

impl Encode for Extensions {
    fn encode(&self, w: &mut emls_codec::Writer) -> Result<(), emls_codec::EncodeError> {
        self.0.encode(w)
    }
}

impl Decode for Extensions {
    fn decode(r: &mut emls_codec::Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self(Decode::decode(r)?))
    }
}

impl Extensions {
    /// Returns the data of the first extension of type `ty`, if present.
    #[must_use]
    pub fn get(&self, ty: ExtensionType) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|e| e.extension_type == ty)
            .map(|e| e.extension_data.as_slice())
    }

    /// Decodes the data of the first extension of type `ty` as a `T`.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if the extension is present but its data
    /// does not decode as a `T`.
    pub fn decode_ext<T: Decode>(&self, ty: ExtensionType) -> Result<Option<T>, DecodeError> {
        self.get(ty).map(emls_codec::decode_exact).transpose()
    }

    /// Decodes the extension of type `ty`, if present, with `registry`
    /// available to decoders of add-on types inside it.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if the extension data is malformed.
    pub fn decode_ext_with<T: Decode>(
        &self,
        ty: ExtensionType,
        registry: &crate::registry::Registry,
    ) -> Result<Option<T>, DecodeError> {
        self.get(ty).map(|b| registry.decode(b)).transpose()
    }

    /// Returns `true` if two or more extensions share a type, which every
    /// RFC 9420 extension list forbids.
    #[must_use]
    pub fn has_duplicates(&self) -> bool {
        let mut seen: Vec<ExtensionType> = self.0.iter().map(|e| e.extension_type).collect();
        seen.sort_unstable();
        seen.windows(2).any(|w| w[0] == w[1])
    }

    /// Returns an iterator over the extension types present.
    pub fn types(&self) -> impl Iterator<Item = ExtensionType> + '_ {
        self.0.iter().map(|e| e.extension_type)
    }
}

/// The kinds of object an extension type may appear in: the "Message(s)"
/// column of the IANA "MLS Extension Types" registry (RFC 9420 §17.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionMessages(u8);

impl ExtensionMessages {
    /// `KP`: a KeyPackage's `extensions`.
    pub const KEY_PACKAGE: Self = Self(1);
    /// `LN`: a LeafNode's `extensions`.
    pub const LEAF_NODE: Self = Self(2);
    /// `GC`: a GroupContext's `extensions`.
    pub const GROUP_CONTEXT: Self = Self(4);
    /// `GI`: a GroupInfo's `extensions`.
    pub const GROUP_INFO: Self = Self(8);

    /// Returns the kinds in `self` or `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if every kind in `other` is in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl ExtensionType {
    /// Returns where an extension type RFC 9420 defines may appear
    /// (§17.3), or `None` for any other type.
    #[must_use]
    pub(crate) const fn rfc9420_messages(self) -> Option<ExtensionMessages> {
        match self {
            Self::APPLICATION_ID => Some(ExtensionMessages::LEAF_NODE),
            Self::RATCHET_TREE | Self::EXTERNAL_PUB => Some(ExtensionMessages::GROUP_INFO),
            Self::REQUIRED_CAPABILITIES | Self::EXTERNAL_SENDERS => {
                Some(ExtensionMessages::GROUP_CONTEXT)
            }
            _ => None,
        }
    }
}

/// The `required_capabilities` extension body (§11.1).
#[derive(Debug, Clone, PartialEq, Eq, Default, Encode, Decode)]
pub struct RequiredCapabilities {
    /// Extension types every member must support.
    pub extension_types: Vec<ExtensionType>,
    /// Proposal types every member must support.
    pub proposal_types: Vec<ProposalType>,
    /// Credential types every member must support.
    pub credential_types: Vec<CredentialType>,
}

/// The `external_pub` extension body (§12.4.3.2).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct ExternalPub {
    /// The HPKE public key for external commits.
    pub external_pub: Bytes,
}

/// One entry of the `external_senders` extension (§12.1.8.1).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct ExternalSender {
    /// The sender's signature public key.
    pub signature_key: Bytes,
    /// The sender's credential.
    pub credential: super::Credential,
}

//! The structures RFC 9420 puts on the wire, with their encodings.
//!
//! Decoding is lossless: re-encoding any value this module decodes yields
//! exactly the input bytes. Unknown extension types keep their opaque data,
//! add-on proposals, credentials and wire formats keep the bytes their
//! registered parser consumed, and the codec rejects the only non-canonical
//! encodings the format permits (over-long vector lengths). Signatures and
//! hashes over received structures can therefore be computed by
//! re-encoding.

// Message values are built or decoded once and then borrowed; the cost of
// moving a large variant is negligible next to boxing every field.
#![allow(clippy::large_enum_variant)]

mod code_points;
mod credential;
mod extension;
mod framing;
mod group_info;
mod key_package;
mod proposal;
mod tree_node;

pub use code_points::*;
pub use credential::*;
pub use extension::*;
pub use framing::*;
pub use group_info::*;
pub use key_package::*;
pub use proposal::*;
pub use tree_node::*;

/// Variable-length opaque bytes (`opaque<V>`).
pub type Bytes = alloc::vec::Vec<u8>;

/// Defines a `HashReference` newtype (RFC 9420 §5.2): opaque bytes on the
/// wire, a distinct type in the API so that one kind of reference cannot
/// be passed for another. It borrows as `[u8]`, so maps keyed by it are
/// looked up with a byte slice.
macro_rules! hash_reference {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        pub struct $name(pub Bytes);

        impl core::ops::Deref for $name {
            type Target = [u8];
            fn deref(&self) -> &[u8] {
                &self.0
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl core::borrow::Borrow<[u8]> for $name {
            fn borrow(&self) -> &[u8] {
                &self.0
            }
        }

        impl From<Bytes> for $name {
            fn from(bytes: Bytes) -> Self {
                Self(bytes)
            }
        }

        impl emls_codec::Encode for $name {
            fn encode(&self, w: &mut emls_codec::Writer) -> Result<(), emls_codec::EncodeError> {
                emls_codec::Encode::encode(&self.0, w)
            }
        }

        impl emls_codec::Decode for $name {
            fn decode(r: &mut emls_codec::Reader<'_>) -> Result<Self, emls_codec::DecodeError> {
                <Bytes as emls_codec::Decode>::decode(r).map(Self)
            }
        }
    };
}

hash_reference! {
    /// A KeyPackage's `KeyPackageRef` (RFC 9420 §5.2): the hash
    /// reference that names it in a Welcome and to the delivery service.
    KeyPackageRef
}

hash_reference! {
    /// A proposal's `ProposalRef` (RFC 9420 §5.2): the hash reference by
    /// which a commit covers a proposal sent earlier in the epoch.
    ///
    /// A KeyPackage's reference is not a proposal's:
    ///
    /// ```compile_fail
    /// # use emls::messages::{KeyPackageRef, ProposalRef};
    /// let reference: ProposalRef = KeyPackageRef(vec![0; 32]);
    /// ```
    ProposalRef
}

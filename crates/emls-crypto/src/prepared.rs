//! Signature public keys prepared once for repeated verification.

use alloc::{boxed::Box, vec::Vec};
use core::any::Any;

/// A signature public key in the form a backend verifies with, made by
/// [`SuiteOps::prepare_verifying_key`](crate::SuiteOps::prepare_verifying_key)
/// and used by
/// [`SuiteOps::verify_prepared`](crate::SuiteOps::verify_prepared).
///
/// Verifying a signature starts by decoding the public key: decompressing
/// an Ed25519 point, parsing and checking an ECDSA point, expanding an
/// ML-DSA key. A caller that verifies many signatures by one key prepares
/// it once and keeps the prepared key. The contents are opaque: a backend
/// that prepares keys keeps its own decoded type, and the default keeps
/// the encoded bytes.
///
/// A prepared key holds only public data. It is derived from the encoded
/// key and can always be made again, so it is not meant to be stored.
pub struct PreparedVerifyingKey(Repr);

/// What a [`PreparedVerifyingKey`] holds.
enum Repr {
    /// The encoded key, as the default preparation keeps it.
    Bytes(Vec<u8>),
    /// A backend's decoded key.
    Backend(Box<dyn Any + Send + Sync>),
}

impl PreparedVerifyingKey {
    /// Wraps the encoded key `public_key` unchanged, for backends that do
    /// not prepare keys.
    #[must_use]
    pub fn from_bytes(public_key: &[u8]) -> Self {
        Self(Repr::Bytes(public_key.to_vec()))
    }

    /// Wraps `key`, a backend's decoded form of a public key.
    #[must_use]
    pub fn from_backend<T: Any + Send + Sync>(key: T) -> Self {
        Self(Repr::Backend(Box::new(key)))
    }

    /// Returns the encoded key, if this key was made by
    /// [`Self::from_bytes`].
    #[must_use]
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match &self.0 {
            Repr::Bytes(bytes) => Some(bytes),
            Repr::Backend(_) => None,
        }
    }

    /// Returns the backend's decoded key, if this key was made by
    /// [`Self::from_backend`] with a value of type `T`.
    #[must_use]
    pub fn backend<T: Any>(&self) -> Option<&T> {
        match &self.0 {
            Repr::Bytes(_) => None,
            Repr::Backend(key) => key.downcast_ref(),
        }
    }
}

impl core::fmt::Debug for PreparedVerifyingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.0 {
            Repr::Bytes(bytes) => write!(f, "PreparedVerifyingKey({} bytes)", bytes.len()),
            Repr::Backend(_) => f.write_str("PreparedVerifyingKey(..)"),
        }
    }
}

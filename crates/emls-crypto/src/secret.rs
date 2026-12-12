//! Secret byte strings that are zeroized on drop and compared in constant
//! time.

use alloc::vec::Vec;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

macro_rules! secret_bytes {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        ///
        /// The bytes are zeroized when the value is dropped, equality is
        /// constant-time, and `Debug` does not print them.
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct $name(Vec<u8>);

        impl $name {
            /// Wraps `bytes` as a secret.
            #[must_use]
            pub const fn new(bytes: Vec<u8>) -> Self {
                Self(bytes)
            }

            /// Returns the secret bytes.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }

            /// Returns the length of the secret in bytes.
            #[must_use]
            pub fn len(&self) -> usize {
                self.0.len()
            }

            /// Returns `true` if the secret is empty.
            #[must_use]
            pub fn is_empty(&self) -> bool {
                self.0.is_empty()
            }
        }

        impl From<Vec<u8>> for $name {
            fn from(bytes: Vec<u8>) -> Self {
                Self(bytes)
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.0.ct_eq(&other.0).into()
            }
        }

        impl Eq for $name {}

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!(stringify!($name), "({} bytes)"), self.0.len())
            }
        }

        impl emls_codec::Encode for $name {
            fn encode(&self, w: &mut emls_codec::Writer) -> Result<(), emls_codec::EncodeError> {
                w.opaque(&self.0)
            }
        }

        impl emls_codec::Decode for $name {
            fn decode(r: &mut emls_codec::Reader<'_>) -> Result<Self, emls_codec::DecodeError> {
                Ok(Self(r.opaque()?.to_vec()))
            }
        }
    };
}

secret_bytes!(
    /// A secret produced by the key schedule, a KDF or a ratchet.
    Secret
);
secret_bytes!(
    /// An HPKE private key in the KEM's serialization.
    HpkePrivateKey
);
secret_bytes!(
    /// A signature private key in the backend's serialization.
    SignaturePrivateKey
);

//! Credentials (RFC 9420 §5.3).

use super::{Bytes, CredentialType};
use crate::registry::parse_body;
use alloc::vec::Vec;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};

/// One certificate of an X.509 chain, DER-encoded.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Encode, Decode)]
pub struct Certificate {
    /// The DER encoding of the certificate.
    pub cert_data: Bytes,
}

/// A member's credential. The order is arbitrary but total, for sets of
/// credentials.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Credential {
    /// A basic credential: an identity whose meaning the application
    /// defines.
    Basic {
        /// The identity.
        identity: Bytes,
    },
    /// An X.509 chain, leaf certificate first.
    X509 {
        /// The certificates.
        certificates: Vec<Certificate>,
    },
    /// A credential of a type an add-on defines; `body` holds the encoding
    /// its registered parser consumed.
    Other {
        /// The credential type.
        credential_type: CredentialType,
        /// The encoded body, after the type code.
        body: Bytes,
    },
}

impl Credential {
    /// Returns the credential's type code.
    #[must_use]
    pub const fn credential_type(&self) -> CredentialType {
        match self {
            Self::Basic { .. } => CredentialType::BASIC,
            Self::X509 { .. } => CredentialType::X509,
            Self::Other {
                credential_type, ..
            } => *credential_type,
        }
    }
}

impl Encode for Credential {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.credential_type().encode(w)?;
        match self {
            Self::Basic { identity } => identity.encode(w),
            Self::X509 { certificates } => certificates.encode(w),
            Self::Other { body, .. } => {
                w.bytes(body);
                Ok(())
            }
        }
    }
}

impl Decode for Credential {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let ty = CredentialType::decode(r)?;
        Ok(match ty {
            CredentialType::BASIC => Self::Basic {
                identity: Decode::decode(r)?,
            },
            CredentialType::X509 => Self::X509 {
                certificates: Decode::decode(r)?,
            },
            _ => Self::Other {
                credential_type: ty,
                body: parse_body(r, "credential type", ty.0, |reg| reg.credential_parser(ty))?,
            },
        })
    }
}

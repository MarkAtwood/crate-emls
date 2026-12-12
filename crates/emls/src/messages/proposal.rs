//! Proposals and commits (RFC 9420 §8.4, §12.1, §12.4).

use super::ProposalRef;
use super::{
    Bytes, CipherSuite, ComponentId, Extensions, KeyPackage, LeafNode, ProposalType,
    ProtocolVersion, UpdatePath, code_points::u8_enum,
};
use crate::{registry::parse_body, tree::LeafIndex};
use alloc::{boxed::Box, vec::Vec};
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};

u8_enum! {
    /// How a resumption PSK is used (§8.6).
    pub enum ResumptionPskUsage ("resumption PSK usage") {
        /// Injected into an ongoing group.
        Application = 1,
        /// Used to reinitialize a group.
        Reinit = 2,
        /// Used to branch a subgroup.
        Branch = 3,
    }
}

/// The identity of a PSK (§8.4). Ordered so that a commit's PSKs can be
/// checked for duplicates in a set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Psk {
    /// An externally provisioned PSK.
    External {
        /// The PSK's identifier.
        psk_id: Bytes,
    },
    /// A resumption secret of an earlier epoch.
    Resumption {
        /// How the PSK is used.
        usage: ResumptionPskUsage,
        /// The group the secret comes from.
        psk_group_id: Bytes,
        /// The epoch the secret comes from.
        psk_epoch: u64,
    },
    /// A PSK of an application component, `application(3)` of
    /// draft-ietf-mls-extensions §4.5, kept apart from external PSKs and
    /// from other components' PSKs.
    Application {
        /// The component the PSK belongs to.
        component_id: ComponentId,
        /// The PSK's identifier within the component.
        psk_id: Bytes,
    },
}

/// A `PreSharedKeyID`: a PSK's identity and a fresh nonce (§8.4).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PreSharedKeyId {
    /// Which PSK.
    pub psk: Psk,
    /// A fresh random nonce of length `Nh`.
    pub psk_nonce: Bytes,
}

impl Encode for PreSharedKeyId {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match &self.psk {
            Psk::External { psk_id } => {
                w.u8(1);
                psk_id.encode(w)?;
            }
            Psk::Resumption {
                usage,
                psk_group_id,
                psk_epoch,
            } => {
                w.u8(2);
                usage.encode(w)?;
                psk_group_id.encode(w)?;
                psk_epoch.encode(w)?;
            }
            Psk::Application {
                component_id,
                psk_id,
            } => {
                w.u8(3);
                component_id.encode(w)?;
                psk_id.encode(w)?;
            }
        }
        self.psk_nonce.encode(w)
    }
}

impl PreSharedKeyId {
    /// Returns an ID for `psk` with a fresh nonce for a group of
    /// `cipher_suite`: as many bytes from `rng` as the suite's hash has
    /// (RFC 9420 §8.4: "a fresh random value of length KDF.Nh"; §12.1.4:
    /// "psk_nonce MUST be randomly sampled"). Use it for external and
    /// application PSKs; [`Group::resumption_psk_id`] makes resumption
    /// ones.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::UnsupportedCipherSuite`] if `env`'s
    /// provider lacks `cipher_suite`, or [`crate::Error::Crypto`] if `rng`
    /// fails.
    ///
    /// [`Group::resumption_psk_id`]: crate::group::Group::resumption_psk_id
    pub fn with_fresh_nonce(
        env: &crate::env::Env<'_>,
        rng: &mut dyn emls_crypto::RandomSource,
        cipher_suite: CipherSuite,
        psk: Psk,
    ) -> crate::error::Result<Self> {
        let ops = env.suite(cipher_suite)?;
        let mut psk_nonce = alloc::vec![0u8; ops.hash_len()];
        rng.fill(&mut psk_nonce)
            .map_err(emls_crypto::CryptoError::from)?;
        Ok(Self { psk, psk_nonce })
    }
}

impl Decode for PreSharedKeyId {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let at = r.clone();
        let psk = match r.u8()? {
            1 => Psk::External {
                psk_id: Decode::decode(r)?,
            },
            2 => Psk::Resumption {
                usage: Decode::decode(r)?,
                psk_group_id: Decode::decode(r)?,
                psk_epoch: Decode::decode(r)?,
            },
            3 => Psk::Application {
                component_id: Decode::decode(r)?,
                psk_id: Decode::decode(r)?,
            },
            _ => return Err(at.invalid("PSK type")),
        };
        Ok(Self {
            psk,
            psk_nonce: Decode::decode(r)?,
        })
    }
}

/// The body of a ReInit proposal (§12.1.5).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct ReInit {
    /// The new group's ID.
    pub group_id: Bytes,
    /// The new group's protocol version.
    pub version: ProtocolVersion,
    /// The new group's cipher suite.
    pub cipher_suite: CipherSuite,
    /// The new group's context extensions.
    pub extensions: Extensions,
}

/// A proposal (§12.1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Proposal {
    /// Add the client of a KeyPackage.
    Add(Box<KeyPackage>),
    /// Replace the sender's leaf.
    Update(Box<LeafNode>),
    /// Remove the member at a leaf.
    Remove(LeafIndex),
    /// Inject a PSK into the next epoch.
    Psk(PreSharedKeyId),
    /// Reinitialize the group with new parameters.
    ReInit(ReInit),
    /// The KEM output of an external commit (`kem_output`).
    ExternalInit(Bytes),
    /// Replace the group context extensions.
    GroupContextExtensions(Extensions),
    /// A proposal of a type an add-on defines; `body` holds the encoding
    /// its registered parser consumed.
    Other {
        /// The proposal type.
        proposal_type: ProposalType,
        /// The encoded body, after the type code.
        body: Bytes,
    },
}

impl Proposal {
    /// Returns the proposal's type code.
    #[must_use]
    pub const fn proposal_type(&self) -> ProposalType {
        match self {
            Self::Add(_) => ProposalType::ADD,
            Self::Update(_) => ProposalType::UPDATE,
            Self::Remove(_) => ProposalType::REMOVE,
            Self::Psk(_) => ProposalType::PSK,
            Self::ReInit(_) => ProposalType::REINIT,
            Self::ExternalInit(_) => ProposalType::EXTERNAL_INIT,
            Self::GroupContextExtensions(_) => ProposalType::GROUP_CONTEXT_EXTENSIONS,
            Self::Other { proposal_type, .. } => *proposal_type,
        }
    }
}

impl Encode for Proposal {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.proposal_type().encode(w)?;
        match self {
            Self::Add(kp) => kp.encode(w),
            Self::Update(leaf) => leaf.encode(w),
            Self::Remove(leaf) => leaf.encode(w),
            Self::Psk(psk) => psk.encode(w),
            Self::ReInit(reinit) => reinit.encode(w),
            Self::ExternalInit(kem_output) => kem_output.encode(w),
            Self::GroupContextExtensions(ext) => ext.encode(w),
            Self::Other { body, .. } => {
                w.bytes(body);
                Ok(())
            }
        }
    }
}

impl Decode for Proposal {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let ty = ProposalType::decode(r)?;
        Ok(match ty {
            ProposalType::ADD => Self::Add(Decode::decode(r)?),
            ProposalType::UPDATE => Self::Update(Decode::decode(r)?),
            ProposalType::REMOVE => Self::Remove(Decode::decode(r)?),
            ProposalType::PSK => Self::Psk(Decode::decode(r)?),
            ProposalType::REINIT => Self::ReInit(Decode::decode(r)?),
            ProposalType::EXTERNAL_INIT => Self::ExternalInit(Decode::decode(r)?),
            ProposalType::GROUP_CONTEXT_EXTENSIONS => {
                Self::GroupContextExtensions(Decode::decode(r)?)
            }
            _ => Self::Other {
                proposal_type: ty,
                body: parse_body(r, "proposal type", ty.0, |reg| reg.proposal_parser(ty))?,
            },
        })
    }
}

/// A proposal inside a commit: inline, or by reference to one sent
/// earlier (§12.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProposalOrRef {
    /// The proposal itself.
    Proposal(Proposal),
    /// The `ProposalRef` of a proposal sent earlier in the epoch.
    Reference(ProposalRef),
}

impl Encode for ProposalOrRef {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::Proposal(p) => {
                w.u8(1);
                p.encode(w)
            }
            Self::Reference(r) => {
                w.u8(2);
                r.encode(w)
            }
        }
    }
}

impl Decode for ProposalOrRef {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let at = r.clone();
        match r.u8()? {
            1 => Ok(Self::Proposal(Decode::decode(r)?)),
            2 => Ok(Self::Reference(Decode::decode(r)?)),
            _ => Err(at.invalid("proposal-or-ref type")),
        }
    }
}

/// A commit (§12.4).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct Commit {
    /// The proposals the commit applies, in order.
    pub proposals: Vec<ProposalOrRef>,
    /// The committer's UpdatePath, if any.
    pub path: Option<UpdatePath>,
}

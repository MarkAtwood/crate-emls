//! Message framing (RFC 9420 §6).

use super::{
    Bytes, Commit, ContentType, GroupContext, GroupInfo, KeyPackage, Proposal, ProtocolVersion,
    Welcome, WireFormat,
};
use crate::{padding::Padding, registry::parse_body, tree::LeafIndex};
use alloc::vec::Vec;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};

/// Who sent a framed message (§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sender {
    /// A member, by leaf.
    Member(LeafIndex),
    /// An external sender, by index into the `external_senders` extension.
    External(u32),
    /// A client proposing its own addition.
    NewMemberProposal,
    /// A client joining by external commit.
    NewMemberCommit,
}

impl Encode for Sender {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::Member(leaf) => {
                w.u8(1);
                leaf.encode(w)
            }
            Self::External(index) => {
                w.u8(2);
                index.encode(w)
            }
            Self::NewMemberProposal => {
                w.u8(3);
                Ok(())
            }
            Self::NewMemberCommit => {
                w.u8(4);
                Ok(())
            }
        }
    }
}

impl Decode for Sender {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let at = r.clone();
        match r.u8()? {
            1 => Ok(Self::Member(Decode::decode(r)?)),
            2 => Ok(Self::External(Decode::decode(r)?)),
            3 => Ok(Self::NewMemberProposal),
            4 => Ok(Self::NewMemberCommit),
            _ => Err(at.invalid("sender type")),
        }
    }
}

/// The content of a framed message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// Application data.
    Application(Bytes),
    /// A proposal.
    Proposal(Proposal),
    /// A commit.
    Commit(Commit),
}

impl Content {
    /// Returns the content type.
    #[must_use]
    pub const fn content_type(&self) -> ContentType {
        match self {
            Self::Application(_) => ContentType::Application,
            Self::Proposal(_) => ContentType::Proposal,
            Self::Commit(_) => ContentType::Commit,
        }
    }

    /// Encodes the content's body, without its type.
    fn encode_body(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::Application(data) => data.encode(w),
            Self::Proposal(p) => p.encode(w),
            Self::Commit(c) => c.encode(w),
        }
    }

    /// Decodes a body of type `ty`.
    fn decode_body(r: &mut Reader<'_>, ty: ContentType) -> Result<Self, DecodeError> {
        Ok(match ty {
            ContentType::Application => Self::Application(Decode::decode(r)?),
            ContentType::Proposal => Self::Proposal(Decode::decode(r)?),
            ContentType::Commit => Self::Commit(Decode::decode(r)?),
        })
    }
}

/// `FramedContent` (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FramedContent {
    /// The group.
    pub group_id: Bytes,
    /// The epoch the message was sent in.
    pub epoch: u64,
    /// The sender.
    pub sender: Sender,
    /// Additional authenticated data from the application.
    pub authenticated_data: Bytes,
    /// The content.
    pub content: Content,
}

impl Encode for FramedContent {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.group_id.encode(w)?;
        self.epoch.encode(w)?;
        self.sender.encode(w)?;
        self.authenticated_data.encode(w)?;
        self.content.content_type().encode(w)?;
        self.content.encode_body(w)
    }
}

impl Decode for FramedContent {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let group_id = Decode::decode(r)?;
        let epoch = Decode::decode(r)?;
        let sender = Decode::decode(r)?;
        let authenticated_data = Decode::decode(r)?;
        let ty = ContentType::decode(r)?;
        Ok(Self {
            group_id,
            epoch,
            sender,
            authenticated_data,
            content: Content::decode_body(r, ty)?,
        })
    }
}

/// `FramedContentAuthData` (§6.1): the signature, and for commits the
/// confirmation tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FramedContentAuthData {
    /// The signature over the `FramedContentTBS`.
    pub signature: Bytes,
    /// The confirmation tag; present exactly when the content is a commit.
    pub confirmation_tag: Option<Bytes>,
}

impl FramedContentAuthData {
    /// Encodes the auth data. The confirmation tag is written if present;
    /// whether it should be is the content type's business.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if a field is too long.
    pub fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.signature.encode(w)?;
        if let Some(tag) = &self.confirmation_tag {
            tag.encode(w)?;
        }
        Ok(())
    }

    /// Decodes auth data for content of type `ty`.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if the input is malformed.
    pub fn decode(r: &mut Reader<'_>, ty: ContentType) -> Result<Self, DecodeError> {
        Ok(Self {
            signature: Decode::decode(r)?,
            confirmation_tag: match ty {
                ContentType::Commit => Some(Decode::decode(r)?),
                ContentType::Application | ContentType::Proposal => None,
            },
        })
    }
}

/// `FramedContentTBS` (§6.1): the bytes a framed message's signature covers.
///
/// The group context is included for member and new-member-commit senders
/// and omitted for the others, as the RFC specifies.
///
/// # Errors
///
/// Returns an [`EncodeError`] if a field is too long.
pub fn framed_content_tbs(
    wire_format: WireFormat,
    content: &FramedContent,
    context: &GroupContext,
) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new();
    ProtocolVersion::MLS10.encode(&mut w)?;
    wire_format.encode(&mut w)?;
    content.encode(&mut w)?;
    if matches!(content.sender, Sender::Member(_) | Sender::NewMemberCommit) {
        context.encode(&mut w)?;
    }
    Ok(w.into_bytes())
}

/// A `PublicMessage` (§6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicMessage {
    /// The framed content.
    pub content: FramedContent,
    /// The signature and, for commits, the confirmation tag.
    pub auth: FramedContentAuthData,
    /// The membership tag; present exactly when the sender is a member.
    pub membership_tag: Option<Bytes>,
}

impl Encode for PublicMessage {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.content.encode(w)?;
        self.auth.encode(w)?;
        if let Some(tag) = &self.membership_tag {
            tag.encode(w)?;
        }
        Ok(())
    }
}

impl Decode for PublicMessage {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let content = FramedContent::decode(r)?;
        let auth = FramedContentAuthData::decode(r, content.content.content_type())?;
        let membership_tag = match content.sender {
            Sender::Member(_) => Some(Decode::decode(r)?),
            _ => None,
        };
        Ok(Self {
            content,
            auth,
            membership_tag,
        })
    }
}

/// A `PrivateMessage` (§6.3).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct PrivateMessage {
    /// The group.
    pub group_id: Bytes,
    /// The epoch the message was sent in.
    pub epoch: u64,
    /// The type of the encrypted content.
    pub content_type: ContentType,
    /// Additional authenticated data from the application.
    pub authenticated_data: Bytes,
    /// The encrypted `SenderData`.
    pub encrypted_sender_data: Bytes,
    /// The encrypted `PrivateMessageContent`.
    pub ciphertext: Bytes,
}

/// `SenderData` (§6.3.2): the sender's position and key generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Encode, Decode)]
pub struct SenderData {
    /// The sender's leaf.
    pub leaf_index: LeafIndex,
    /// The generation of the sender's ratchet key used.
    pub generation: u32,
    /// Random bytes XORed into the nonce.
    pub reuse_guard: [u8; 4],
}

/// The decrypted body of a `PrivateMessage` (§6.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateMessageContent {
    /// The content.
    pub content: Content,
    /// The signature and, for commits, the confirmation tag.
    pub auth: FramedContentAuthData,
    /// The number of zero padding bytes.
    pub padding: usize,
}

impl PrivateMessageContent {
    /// Encodes the content, auth data and padding.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if a field is too long.
    pub fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.content.encode_body(w)?;
        self.auth.encode(w)?;
        w.bytes(&alloc::vec![0; self.padding]);
        Ok(())
    }

    /// Encodes `content` and `auth` as a `PrivateMessageContent`, followed
    /// by the zero padding `padding` chooses for the length of the two.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if a field is too long.
    pub fn encode_padded(
        content: &Content,
        auth: &FramedContentAuthData,
        padding: Padding,
    ) -> Result<Vec<u8>, EncodeError> {
        let mut w = Writer::new();
        content.encode_body(&mut w)?;
        auth.encode(&mut w)?;
        let n = padding.padding_len(w.as_bytes().len());
        w.bytes(&alloc::vec![0; n]);
        Ok(w.into_bytes())
    }

    /// Decodes from `r` until its end.
    fn decode_from(r: &mut Reader<'_>, ty: ContentType) -> Result<Self, DecodeError> {
        let content = Content::decode_body(r, ty)?;
        let auth = FramedContentAuthData::decode(r, ty)?;
        let padding = r.rest();
        if padding.iter().any(|&b| b != 0) {
            return Err(r.invalid("padding"));
        }
        let n = padding.len();
        r.bytes(n)?;
        Ok(Self {
            content,
            auth,
            padding: n,
        })
    }

    /// Decodes a plaintext of content type `ty`, with `registry` available
    /// to decoders of add-on proposals. The plaintext must end with zero
    /// padding and nothing else.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if the plaintext is malformed or the
    /// padding has a nonzero byte.
    pub fn decode(
        bytes: &[u8],
        ty: ContentType,
        registry: &crate::registry::Registry,
    ) -> Result<Self, DecodeError> {
        let mut r = Reader::with_context(bytes, registry);
        Self::decode_from(&mut r, ty)
    }
}

/// The body of an `MLSMessage`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MlsMessageBody {
    /// A public message.
    PublicMessage(PublicMessage),
    /// A private message.
    PrivateMessage(PrivateMessage),
    /// A Welcome.
    Welcome(Welcome),
    /// A GroupInfo.
    GroupInfo(GroupInfo),
    /// A KeyPackage.
    KeyPackage(KeyPackage),
    /// A wire format an add-on defines; `body` holds the encoding its
    /// registered parser consumed.
    Other {
        /// The wire format.
        wire_format: WireFormat,
        /// The encoded body, after the wire format.
        body: Bytes,
    },
}

/// An `MLSMessage` (§6).
///
/// Decoding refuses a version other than MLS 1.0, which §6 fixes as the
/// only value of the field, and a KeyPackage body whose own version
/// differs from the message's (§10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsMessage {
    /// The protocol version.
    pub version: ProtocolVersion,
    /// The message.
    pub body: MlsMessageBody,
}

impl MlsMessage {
    /// Returns the wire format of the body.
    #[must_use]
    pub const fn wire_format(&self) -> WireFormat {
        match &self.body {
            MlsMessageBody::PublicMessage(_) => WireFormat::PUBLIC_MESSAGE,
            MlsMessageBody::PrivateMessage(_) => WireFormat::PRIVATE_MESSAGE,
            MlsMessageBody::Welcome(_) => WireFormat::WELCOME,
            MlsMessageBody::GroupInfo(_) => WireFormat::GROUP_INFO,
            MlsMessageBody::KeyPackage(_) => WireFormat::KEY_PACKAGE,
            MlsMessageBody::Other { wire_format, .. } => *wire_format,
        }
    }
}

impl Encode for MlsMessage {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.version.encode(w)?;
        self.wire_format().encode(w)?;
        match &self.body {
            MlsMessageBody::PublicMessage(m) => m.encode(w),
            MlsMessageBody::PrivateMessage(m) => m.encode(w),
            MlsMessageBody::Welcome(m) => m.encode(w),
            MlsMessageBody::GroupInfo(m) => m.encode(w),
            MlsMessageBody::KeyPackage(m) => m.encode(w),
            MlsMessageBody::Other { body, .. } => {
                w.bytes(body);
                Ok(())
            }
        }
    }
}

impl Decode for MlsMessage {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        // §6 declares `ProtocolVersion version = mls10`: the body of
        // another version need not have this encoding.
        let version = ProtocolVersion::decode(r)?;
        if version != ProtocolVersion::MLS10 {
            return Err(r.invalid("MLSMessage version"));
        }
        let wire_format = WireFormat::decode(r)?;
        let body = match wire_format {
            WireFormat::PUBLIC_MESSAGE => MlsMessageBody::PublicMessage(Decode::decode(r)?),
            WireFormat::PRIVATE_MESSAGE => MlsMessageBody::PrivateMessage(Decode::decode(r)?),
            WireFormat::WELCOME => MlsMessageBody::Welcome(Decode::decode(r)?),
            WireFormat::GROUP_INFO => MlsMessageBody::GroupInfo(Decode::decode(r)?),
            WireFormat::KEY_PACKAGE => {
                let key_package = KeyPackage::decode(r)?;
                // RFC 9420 §10: "If a client receives a KeyPackage carried
                // within an MLSMessage object, then it MUST verify that the
                // version field of the KeyPackage has the same value as the
                // version field of the MLSMessage."
                if key_package.version != version {
                    return Err(r.invalid("KeyPackage version"));
                }
                MlsMessageBody::KeyPackage(key_package)
            }
            _ => MlsMessageBody::Other {
                wire_format,
                body: parse_body(r, "wire format", wire_format.0, |reg| {
                    reg.wire_format_parser(wire_format)
                })?,
            },
        };
        Ok(Self { version, body })
    }
}

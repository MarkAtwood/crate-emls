//! AppAck (§6.1) and content advertisement (§6.2): acknowledging
//! application messages through the transcript, and saying which media
//! types members accept and which one a message carries.
//!
//! The draft makes neither a check of the core. AppAck data is only
//! validated as well-formed: whether the acknowledged messages were sent
//! is the application's to judge. Committers SHOULD NOT (§6.2.3) add a
//! member lacking a required media type, with an exception for clients
//! known by other means to support it, so [`members_lacking`] reports
//! such members instead of rejecting the commit.

use alloc::vec::Vec;
use emls::Result;
use emls::messages::{Bytes, Extensions, Proposal, Sender};
use emls::tree::{LeafIndex, PublicTree};
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};

use crate::{
    APP_EPHEMERAL, AppDataDictionary, AppEphemeral, CONTENT_MEDIA_TYPES, Component, ComponentId,
};

/// The `app_ack` component, under which AppAcks travel in AppEphemeral
/// proposals.
pub const APP_ACK: ComponentId = ComponentId::APP_ACK;

/// A span of one sender's application messages, by the `generation` of
/// their PrivateMessages, from `first_generation` to `last_generation`
/// inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Encode, Decode)]
pub struct MessageRange {
    /// The sender's leaf.
    pub sender: LeafIndex,
    /// The first generation received.
    pub first_generation: u32,
    /// The last generation received.
    pub last_generation: u32,
}

/// An `AppAck` (§6.1): the application messages a member received in the
/// current epoch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Encode, Decode)]
pub struct AppAck {
    /// The received spans.
    pub received_ranges: Vec<MessageRange>,
}

impl AppAck {
    /// Returns an AppAck for messages received as `(sender, generation)`
    /// pairs, in any order and with repeats: one range per run of
    /// consecutive generations from a sender, sorted by sender and then
    /// generation.
    #[must_use]
    pub fn from_received(received: impl IntoIterator<Item = (LeafIndex, u32)>) -> Self {
        let mut messages: Vec<(LeafIndex, u32)> = received.into_iter().collect();
        messages.sort_unstable();
        messages.dedup();
        let mut received_ranges: Vec<MessageRange> = Vec::new();
        for (sender, generation) in messages {
            match received_ranges.last_mut() {
                Some(r)
                    if r.sender == sender
                        && r.last_generation.checked_add(1) == Some(generation) =>
                {
                    r.last_generation = generation;
                }
                _ => received_ranges.push(MessageRange {
                    sender,
                    first_generation: generation,
                    last_generation: generation,
                }),
            }
        }
        Self { received_ranges }
    }

    /// Whether the AppAck acknowledges `sender`'s message of
    /// `generation`.
    #[must_use]
    pub fn covers(&self, sender: LeafIndex, generation: u32) -> bool {
        self.received_ranges.iter().any(|r| {
            r.sender == sender && (r.first_generation..=r.last_generation).contains(&generation)
        })
    }

    /// Returns the AppEphemeral proposal carrying the AppAck.
    ///
    /// # Errors
    ///
    /// Returns an encode error if the AppAck is too long to encode.
    pub fn to_proposal(&self) -> Result<Proposal> {
        Ok(Proposal::Other {
            proposal_type: APP_EPHEMERAL,
            body: AppEphemeral {
                component_id: APP_ACK,
                data: self.to_bytes()?,
            }
            .to_bytes()?,
        })
    }
}

/// The `app_ack` component's logic: register it under [`APP_ACK`] with
/// [`crate::register`] to accept AppAcks. It accepts any well-formed
/// AppAck whose ranges run forwards, and keeps no group state.
#[derive(Debug)]
pub struct AppAckComponent;

impl Component for AppAckComponent {
    fn update(
        &self,
        _current: Option<&[u8]>,
        _updates: &[(Sender, &[u8])],
    ) -> core::result::Result<Bytes, emls::error::Refusal> {
        Err("app_ack keeps no group state".into())
    }

    fn ephemeral(
        &self,
        _sender: Sender,
        data: &[u8],
    ) -> core::result::Result<(), emls::error::Refusal> {
        let ack: AppAck = emls_codec::decode_exact(data).map_err(|_| "a malformed AppAck")?;
        if ack
            .received_ranges
            .iter()
            .any(|r| r.first_generation > r.last_generation)
        {
            return Err("an AppAck range that runs backwards".into());
        }
        Ok(())
    }
}

/// A media type parameter (§6.2.2), its value unquoted and unescaped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parameter {
    /// The parameter's name.
    pub name: Bytes,
    /// The parameter's value: visible US-ASCII, space and tab.
    pub value: Bytes,
}

impl Encode for Parameter {
    fn encode(&self, w: &mut Writer) -> core::result::Result<(), EncodeError> {
        w.opaque(&self.name)?;
        w.opaque(&self.value)
    }
}

impl Decode for Parameter {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let name = r.opaque()?.to_vec();
        let at = r.clone();
        let value = r.opaque()?.to_vec();
        if !value
            .iter()
            .all(|b| matches!(b, 0x21..=0x7e | b' ' | b'\t'))
        {
            return Err(at.invalid("a media type parameter value outside visible US-ASCII"));
        }
        Ok(Self { name, value })
    }
}

/// A `MediaType` (§6.2.2): an IANA media type and its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaType {
    /// The top-level type, `/` and the subtype, as in `text/plain`; empty
    /// in an [`ApplicationFraming`] for the group's first media type.
    pub media_type: Bytes,
    /// The parameters.
    pub parameters: Vec<Parameter>,
}

impl MediaType {
    /// Returns a media type without parameters.
    #[must_use]
    pub fn new(media_type: &str) -> Self {
        Self {
            media_type: media_type.as_bytes().to_vec(),
            parameters: Vec::new(),
        }
    }

    /// Whether the two name the same type and subtype, which media types
    /// compare without regard to ASCII case (RFC 6838 §4.2). Parameters
    /// are not compared.
    #[must_use]
    pub fn same_type(&self, other: &Self) -> bool {
        self.media_type.eq_ignore_ascii_case(&other.media_type)
    }
}

impl Encode for MediaType {
    fn encode(&self, w: &mut Writer) -> core::result::Result<(), EncodeError> {
        w.opaque(&self.media_type)?;
        w.vector(|w| self.parameters.iter().try_for_each(|p| p.encode(w)))
    }
}

impl Decode for MediaType {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let media_type = r.opaque()?.to_vec();
        let mut list = r.vector()?;
        let mut parameters = Vec::new();
        while !list.is_empty() {
            parameters.push(Parameter::decode(&mut list)?);
        }
        Ok(Self {
            media_type,
            parameters,
        })
    }
}

/// A `MediaTypeList` (§6.2.2): the `content_media_types` component's
/// value, never empty: [`new`](Self::new) and decoding refuse an empty
/// list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaTypeList(Vec<MediaType>);

impl Encode for MediaTypeList {
    fn encode(&self, w: &mut Writer) -> core::result::Result<(), EncodeError> {
        w.vector(|w| self.0.iter().try_for_each(|m| m.encode(w)))
    }
}

impl Decode for MediaTypeList {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let mut list = r.vector()?;
        if list.is_empty() {
            return Err(list.invalid("an empty MediaTypeList"));
        }
        let mut out = Vec::new();
        while !list.is_empty() {
            out.push(MediaType::decode(&mut list)?);
        }
        Ok(Self(out))
    }
}

impl MediaTypeList {
    /// Makes a list of `media_types`; `None` if there are none, since
    /// receivers refuse an empty list. The first is the type an
    /// application message with an empty media type has (see
    /// [`unframe`]).
    #[must_use]
    pub fn new(media_types: Vec<MediaType>) -> Option<Self> {
        (!media_types.is_empty()).then_some(Self(media_types))
    }

    /// Returns the media types in list order: at least one.
    #[must_use]
    pub fn media_types(&self) -> &[MediaType] {
        &self.0
    }

    /// Whether the list names `media_type`'s type and subtype.
    #[must_use]
    pub fn supports(&self, media_type: &MediaType) -> bool {
        self.0.iter().any(|m| m.same_type(media_type))
    }
}

/// Returns the `content_media_types` component of a leaf's or group's
/// extensions, if they have one.
///
/// # Errors
///
/// Returns a decode error if the app_data_dictionary or the component is
/// malformed.
pub fn content_media_types(extensions: &Extensions) -> Result<Option<MediaTypeList>> {
    let Some(dictionary) = AppDataDictionary::from_extensions(extensions)? else {
        return Ok(None);
    };
    dictionary
        .0
        .get(&CONTENT_MEDIA_TYPES)
        .map(|data| emls_codec::decode_exact(data).map_err(emls::Error::from))
        .transpose()
}

/// Returns the members of `tree` that do not advertise every media type
/// the group's `content_media_types` requires (§6.2.3), by type and
/// subtype; none if the group requires none. Run it on the epoch a
/// commit would produce before adding members: on its
/// [`StagedCommit`](emls::group::StagedCommit)'s
/// [`context`](emls::group::StagedCommit::context) extensions and
/// [`tree`](emls::group::StagedCommit::tree), and drop a commit that
/// would add a lacking member by not staging it. The core does not
/// refuse such a commit itself: the draft only says SHOULD NOT, and lets
/// a client know by other means that a member supports the types.
///
/// # Errors
///
/// Returns a decode error if the group's or a leaf's component is
/// malformed.
pub fn members_lacking(group: &Extensions, tree: &PublicTree) -> Result<Vec<LeafIndex>> {
    let Some(required) = content_media_types(group)? else {
        return Ok(Vec::new());
    };
    let mut lacking = Vec::new();
    for (index, leaf) in tree.leaves() {
        let supported = content_media_types(&leaf.extensions)?;
        let ok = supported.is_some_and(|s| required.0.iter().all(|m| s.supports(m)));
        if !ok {
            lacking.push(index);
        }
    }
    Ok(lacking)
}

/// An `ApplicationFraming` (§6.2.4): the `application_data` of a group
/// whose context has `content_media_types`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationFraming {
    /// The content's media type; an empty type stands for the group's
    /// first media type.
    pub media_type: MediaType,
    /// The content.
    pub content: Bytes,
}

impl Encode for ApplicationFraming {
    fn encode(&self, w: &mut Writer) -> core::result::Result<(), EncodeError> {
        self.media_type.encode(w)?;
        w.opaque(&self.content)
    }
}

impl Decode for ApplicationFraming {
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        Ok(Self {
            media_type: MediaType::decode(r)?,
            content: r.opaque()?.to_vec(),
        })
    }
}

/// Returns the `application_data` to send `content` of `media_type` in a
/// group with context extensions `group`: framed if the group has
/// `content_media_types`, the bare content if not. Pass `None` for the
/// group's first media type, which is framed with an empty type.
///
/// # Errors
///
/// Returns [`emls::error::Check::AddOnRule`] if the group does not frame
/// application data but a media type is given, and a decode or encode
/// error for a malformed component or an over-long content.
pub fn frame(group: &Extensions, media_type: Option<MediaType>, content: &[u8]) -> Result<Bytes> {
    if content_media_types(group)?.is_none() {
        return match media_type {
            None => Ok(content.to_vec()),
            Some(_) => Err(emls::Error::Check(emls::error::Check::AddOnRule(
                "the group does not frame application data".into(),
            ))),
        };
    }
    Ok(ApplicationFraming {
        media_type: media_type.unwrap_or_else(|| MediaType {
            media_type: Vec::new(),
            parameters: Vec::new(),
        }),
        content: content.to_vec(),
    }
    .to_bytes()?)
}

/// Reads received `application_data` in a group with context extensions
/// `group`: the media type and content of a framed message, with an empty
/// type resolved to the group's first media type, or `None` if the group
/// does not frame application data. The group's first media type
/// replaces an empty one whole, parameters included.
///
/// # Errors
///
/// Returns a decode error if the data is not an `ApplicationFraming` or
/// the group's component is malformed.
pub fn unframe(group: &Extensions, application_data: &[u8]) -> Result<Option<ApplicationFraming>> {
    let Some(types) = content_media_types(group)? else {
        return Ok(None);
    };
    let mut framing: ApplicationFraming = emls_codec::decode_exact(application_data)?;
    if framing.media_type.media_type.is_empty() {
        framing.media_type = types
            .0
            .first()
            .expect("a MediaTypeList is never empty")
            .clone();
    }
    Ok(Some(framing))
}

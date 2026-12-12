//! The SemiPrivateMessage wire format (draft-mahy-mls-semiprivatemessage-08)
//! as an emls add-on.
//!
//! A SemiPrivateMessage is a handshake PrivateMessage whose per-message key
//! and nonce are also encrypted to each of the group's external receivers,
//! so a hub that holds an external receiver key can read and validate the
//! proposals and commits that members otherwise hide from it. Members
//! agree on the receivers through the `external_receivers` component of the
//! GroupContext's `app_data_dictionary` extension (mls-extensions-11 §4.6).
//!
//! [`register`] adds the wire format to a [`Registry`]; members then frame
//! proposals and commits with [`WIRE_FORMAT`], and hubs read them with
//! [`HubGroup::validate_as`](emls::hub::HubGroup::validate_as), passing
//! their external receiver private key.
//!
//! # Interpretations of the draft
//!
//! The draft leaves some encodings open. These follow another
//! implementation, so the two interoperate:
//!
//! - `partial_context_hash` is the cipher suite's hash of the sender's leaf
//!   index as a `uint32` followed by the ratchet nonce, before the reuse
//!   guard is applied, as `opaque<V>`.
//! - `ExternalReceiverRef` is the cipher suite's hash of the encoded
//!   `ExternalReceiver`, with no `RefHash` label.
//! - `external_receivers` is component 0x0007 of `app_data_dictionary`
//!   (0x0006), not an extension type of its own: as an extension type,
//!   0x0007 would collide with mls-extensions-11's
//!   `supported_wire_formats`.
//! - The wire format inside `FramedContentTBS`, for both the signature and
//!   `framed_content_tbs_hash`, is [`WIRE_FORMAT`].
//!
//! A group uses the wire format only if its `required_wire_formats`
//! (mls-extensions §5) names `mls_semiprivate_message` and it has at least
//! one external receiver (§3); members and receivers refuse the wire
//! format otherwise. Registering emls-extensions as well makes every leaf
//! list the wire format in `supported_wire_formats`, and, as
//! [`app_data_dictionary`] requires the external_receivers component,
//! support that component with [`emls_extensions::leaf_support`]. Pass
//! [`component`] to [`emls_extensions::register`]: the group then refuses
//! a malformed receivers list when it is created, joined or observed, and
//! its members may replace the list by an AppDataUpdate, to add a
//! receiver or revoke one whose key leaked.
#![no_std]

extern crate alloc;

// The crates whose types appear in this one's API, re-exported so a
// caller names them through this crate and gets the same versions.
pub use emls;
pub use emls_extensions;

use alloc::vec::Vec;
use emls::Result;
use emls::error::Check;
use emls::messages::{
    Bytes, ComponentId, ContentType, Credential, Extension, ExtensionType, FramedContent,
    FramedContentAuthData, GroupContext, PrivateMessageContent, Sender, SenderData, WireFormat,
    framed_content_tbs,
};
use emls::padding::Padding;
use emls::protect::{AuthenticatedContent, guarded_nonce, open_sender_data, seal_sender_data};
use emls::registry::{FrameHandler, MemberFrameKeys, Registry};
use emls::secret_tree::{RatchetKind, SecretTreeUpdate};
use emls::tree::LeafIndex;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use emls_crypto::{HpkeCiphertext, HpkePrivateKey, RandomSource, SuiteOps, labeled};

/// The `mls_semiprivate_message` wire format (the draft's suggested value).
pub const WIRE_FORMAT: WireFormat = WireFormat(0x0011);

/// The `app_data_dictionary` extension type (mls-extensions-11's
/// suggested value).
pub const APP_DATA_DICTIONARY: ExtensionType = emls::key_package::APP_DATA_DICTIONARY;

/// The component of `app_data_dictionary` that lists the external
/// receivers (the draft's suggested value).
pub const EXTERNAL_RECEIVERS_COMPONENT: ComponentId = ComponentId::EXTERNAL_RECEIVERS;

/// The label of the HPKE encryption to an external receiver.
const RECEIVER_LABEL: &[u8] = b"SemiPrivateMessageReceiver";

/// An `ExternalReceiver`: a party outside the group that may read its
/// SemiPrivateMessages.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct ExternalReceiver {
    /// The receiver's HPKE public key (`external_receiver_public_key`).
    pub public_key: Bytes,
    /// The receiver's credential.
    pub credential: Credential,
}

impl ExternalReceiver {
    /// Returns the receiver's `ExternalReceiverRef`, the hash of its
    /// encoding, by which a message names the key encrypted to it.
    ///
    /// # Errors
    ///
    /// Returns an encode error if the receiver is too large to encode.
    pub fn reference(&self, ops: &dyn SuiteOps) -> Result<Bytes> {
        Ok(ops.hash(&self.to_bytes()?))
    }
}

/// A `KeyForExternalReceiver`: the message's key and nonce encrypted to
/// one external receiver.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct KeyForExternalReceiver {
    /// The receiver's [`ExternalReceiver::reference`].
    pub external_receiver_ref: Bytes,
    /// The encrypted `PerMessageKeyAndNonces`.
    pub encrypted_keys_and_nonces: HpkeCiphertext,
}

/// `PerMessageKeyAndNonces`: what an external receiver needs to decrypt
/// one message.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
struct PerMessageKeyAndNonces {
    /// The AEAD key.
    key: Bytes,
    /// The AEAD nonce, before the reuse guard is applied.
    nonce: Bytes,
    /// The reuse guard.
    reuse_guard: [u8; 4],
    /// The sender's leaf index.
    sender_leaf_index: u32,
}

/// A `SemiPrivateMessage`, the body of an `MLSMessage` in [`WIRE_FORMAT`].
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct SemiPrivateMessage {
    /// The group's ID.
    pub group_id: Bytes,
    /// The epoch the message was sent in.
    pub epoch: u64,
    /// Proposal or commit.
    pub content_type: ContentType,
    /// Additional authenticated data, in the clear.
    pub authenticated_data: Bytes,
    /// The hash binding the sender and nonce into the receivers'
    /// decryption context.
    pub partial_context_hash: Bytes,
    /// The key and nonce, encrypted to each external receiver.
    pub keys_for_external_receivers: Vec<KeyForExternalReceiver>,
    /// The hash of the content's `FramedContentTBS`, binding what members
    /// and receivers read to the same content.
    pub framed_content_tbs_hash: Bytes,
    /// The sender data, encrypted for members as in a PrivateMessage.
    pub encrypted_sender_data: Bytes,
    /// The encrypted `SemiPrivateMessageContent`.
    pub ciphertext: Bytes,
}

impl SemiPrivateMessage {
    /// Returns the encoded `SemiPrivateContentAAD`: every field but the
    /// two ciphertexts.
    fn content_aad(&self) -> Result<Bytes, EncodeError> {
        let mut w = Writer::new();
        self.group_id.encode(&mut w)?;
        w.u64(self.epoch);
        self.content_type.encode(&mut w)?;
        self.authenticated_data.encode(&mut w)?;
        self.partial_context_hash.encode(&mut w)?;
        self.keys_for_external_receivers.encode(&mut w)?;
        self.framed_content_tbs_hash.encode(&mut w)?;
        Ok(w.into_bytes())
    }

    /// Returns the encoded `SemiPrivateMessageContext`, the context of the
    /// HPKE encryption to each receiver.
    fn receiver_context(&self) -> Result<Bytes, EncodeError> {
        receiver_context(&self.group_id, self.epoch, &self.partial_context_hash)
    }
}

/// Encodes a `SemiPrivateMessageContext`.
fn receiver_context(group_id: &[u8], epoch: u64, pch: &[u8]) -> Result<Bytes, EncodeError> {
    let mut w = Writer::new();
    w.opaque(group_id)?;
    w.u64(epoch);
    w.opaque(pch)?;
    Ok(w.into_bytes())
}

/// Returns `partial_context_hash` for a sender and its ratchet nonce.
fn partial_context_hash(ops: &dyn SuiteOps, leaf: u32, nonce: &[u8]) -> Result<Bytes> {
    let mut w = Writer::new();
    w.u32(leaf);
    w.opaque(nonce)?;
    Ok(ops.hash(&w.into_bytes()))
}

/// Returns the external receivers listed in `context`, in order; none if
/// the group has no `app_data_dictionary` or no receivers component.
///
/// # Errors
///
/// Returns a decode error if the dictionary or the component is malformed
/// or its components are not in strictly increasing order.
pub fn external_receivers(
    context: &GroupContext,
    registry: &Registry,
) -> Result<Vec<ExternalReceiver>> {
    let Some(ext) = context
        .extensions
        .0
        .iter()
        .find(|e| e.extension_type == APP_DATA_DICTIONARY)
    else {
        return Ok(Vec::new());
    };
    let mut r = Reader::with_context(&ext.extension_data, registry);
    let mut components = r.vector()?;
    r.finish()?;
    let mut last = None;
    let mut found = Vec::new();
    while !components.is_empty() {
        let id = ComponentId(components.u16()?);
        if last.is_some_and(|l| id <= l) {
            return Err(components.invalid("app_data_dictionary order").into());
        }
        last = Some(id);
        let data = components.opaque()?;
        if id == EXTERNAL_RECEIVERS_COMPONENT {
            found = emls_codec::decode_exact_with(data, registry)?;
        }
    }
    Ok(found)
}

/// Returns an `app_data_dictionary` extension for a group's context that
/// lists `receivers` and requires the external_receivers component in
/// `app_components`, as mls-extensions §5 has every other entry be: the
/// group's members' leaves must then support the component (with
/// [`emls_extensions::leaf_support`]).
///
/// # Errors
///
/// Returns an encode error if the receivers are too large to encode.
pub fn app_data_dictionary(receivers: &[ExternalReceiver]) -> Result<Extension> {
    let mut d = emls_extensions::AppDataDictionary::default();
    d.0.insert(
        emls_extensions::APP_COMPONENTS,
        emls_extensions::ComponentsList(alloc::vec![EXTERNAL_RECEIVERS_COMPONENT]).to_bytes()?,
    );
    d.0.insert(EXTERNAL_RECEIVERS_COMPONENT, receivers.to_vec().to_bytes()?);
    d.to_extension()
}

/// Returns the external_receivers component's logic, under its
/// identifier, to pass to [`emls_extensions::register`]. An update
/// replaces the list with its own; with several in one commit the last
/// wins. A list in an epoch's context that does not decode refuses the
/// epoch: a group with a malformed list is not created, joined or
/// observed, and a commit that sets one is refused.
///
/// `credentials` parses the receivers' credentials: [`Registry::new`]
/// for basic and X.509 ones, or a registry that also has the parser of
/// any other credential type a receiver presents. The component cannot
/// use the group's registry, which holds it.
#[must_use]
pub fn component(
    credentials: Registry,
) -> (
    ComponentId,
    alloc::sync::Arc<dyn emls_extensions::Component>,
) {
    (
        EXTERNAL_RECEIVERS_COMPONENT,
        alloc::sync::Arc::new(ReceiversComponent(credentials)),
    )
}

/// The external_receivers component's logic, with the registry that
/// parses receivers' credentials.
#[derive(Debug)]
struct ReceiversComponent(Registry);

impl emls_extensions::Component for ReceiversComponent {
    /// Takes the last update's list; the new epoch's check decodes it.
    fn update(
        &self,
        _current: Option<&[u8]>,
        updates: &[(emls::messages::Sender, &[u8])],
    ) -> core::result::Result<Bytes, emls::error::Refusal> {
        Ok(updates.last().map(|(_, u)| u.to_vec()).unwrap_or_default())
    }

    fn validate_epoch(
        &self,
        state: Option<&[u8]>,
        _epoch: &emls::registry::EpochCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let Some(list) = state else { return Ok(()) };
        emls_codec::decode_exact_with::<Vec<ExternalReceiver>>(list, &self.0)
            .map(|_| ())
            .map_err(|_| "a malformed external_receivers list".into())
    }
}

/// Registers the wire format's body parser and protection with `registry`.
pub fn register(registry: &mut Registry) {
    registry.register_wire_format(WIRE_FORMAT, parse_body);
    registry.register_frame_handler(WIRE_FORMAT, alloc::sync::Arc::new(SemiPrivate));
}

/// Consumes one encoded SemiPrivateMessage.
fn parse_body(r: &mut Reader<'_>) -> Result<(), DecodeError> {
    SemiPrivateMessage::decode(r).map(|_| ())
}

/// Refuses application data, which the wire format does not carry.
fn check_content_type(ty: ContentType) -> Result<()> {
    if ty == ContentType::Application {
        return Err(Check::AddOnRule("a SemiPrivateMessage carries only handshakes".into()).into());
    }
    Ok(())
}

/// Decodes `body` and checks it is for the group and epoch of `context`,
/// a group that uses the wire format; returns it with the group's
/// external receivers.
fn decode_for(
    body: &[u8],
    context: &GroupContext,
    registry: &Registry,
) -> Result<(SemiPrivateMessage, Vec<ExternalReceiver>)> {
    let receivers = receivers_if_used(context, registry)?;
    let m: SemiPrivateMessage = emls_codec::decode_exact_with(body, registry)?;
    if m.group_id != context.group_id {
        return Err(Check::GroupId.into());
    }
    emls::protect::same_epoch(m.epoch, context.epoch)?;
    check_content_type(m.content_type)?;
    Ok((m, receivers))
}

/// Decrypts the content of `m` with the per-message key and nonce in
/// `kan`, and checks it against `framed_content_tbs_hash`.
fn open_content(
    ops: &dyn SuiteOps,
    m: &SemiPrivateMessage,
    kan: &PerMessageKeyAndNonces,
    context: &GroupContext,
    registry: &Registry,
) -> Result<AuthenticatedContent> {
    let plaintext = ops.aead_open(
        &kan.key,
        &guarded_nonce(&kan.nonce, kan.reuse_guard),
        &m.content_aad()?,
        &m.ciphertext,
    )?;
    let pmc = PrivateMessageContent::decode(&plaintext, m.content_type, registry)?;
    let content = FramedContent {
        group_id: m.group_id.clone(),
        epoch: m.epoch,
        sender: Sender::Member(LeafIndex(kan.sender_leaf_index)),
        authenticated_data: m.authenticated_data.clone(),
        content: pmc.content,
    };
    if ops.hash(&framed_content_tbs(WIRE_FORMAT, &content, context)?) != m.framed_content_tbs_hash {
        return Err(
            Check::AddOnRule("framed_content_tbs_hash does not match the content".into()).into(),
        );
    }
    Ok(AuthenticatedContent {
        wire_format: WIRE_FORMAT,
        content,
        auth: pmc.auth,
    })
}

/// Refuses the wire format in a group whose `required_wire_formats`
/// does not name it (§3).
///
/// # Errors
///
/// Returns a [`Check::AddOnRule`] if the group does not require the wire
/// format, and a decoding error for a malformed `required_wire_formats`.
fn check_required(context: &GroupContext) -> Result<()> {
    if emls_extensions::required_wire_formats(&context.extensions)?
        .0
        .contains(&WIRE_FORMAT)
    {
        Ok(())
    } else {
        Err(Check::AddOnRule("the group does not require mls_semiprivate_message".into()).into())
    }
}

/// Returns the external receivers of a group that uses the wire format:
/// one whose `required_wire_formats` names it and that has at least one
/// external receiver (draft-mahy-mls-semiprivatemessage §3).
///
/// # Errors
///
/// Returns a [`Check::AddOnRule`] if the group does not use the wire
/// format, and a decoding error for a malformed `required_wire_formats`
/// or `app_data_dictionary`.
fn receivers_if_used(context: &GroupContext, registry: &Registry) -> Result<Vec<ExternalReceiver>> {
    check_required(context)?;
    let receivers = external_receivers(context, registry)?;
    if receivers.is_empty() {
        return Err(Check::AddOnRule("the group has no external receivers".into()).into());
    }
    Ok(receivers)
}

/// The [`FrameHandler`] for [`WIRE_FORMAT`].
#[derive(Debug)]
struct SemiPrivate;

impl FrameHandler for SemiPrivate {
    fn protect(
        &self,
        ops: &dyn SuiteOps,
        keys: &MemberFrameKeys<'_>,
        content: &FramedContent,
        auth: &FramedContentAuthData,
        padding: Padding,
        registry: &Registry,
        rng: &mut dyn RandomSource,
    ) -> Result<(Bytes, SecretTreeUpdate)> {
        let Sender::Member(leaf) = content.sender else {
            return Err(Check::PrivateSender.into());
        };
        let ty = content.content.content_type();
        check_content_type(ty)?;
        let receivers = receivers_if_used(keys.context, registry)?;
        let (kn, update) = keys
            .secret_tree
            .encryption_key(ops, leaf, RatchetKind::Handshake)?;
        let mut reuse_guard = [0u8; 4];
        rng.fill(&mut reuse_guard)
            .map_err(emls_crypto::CryptoError::from)?;
        let pch = partial_context_hash(ops, leaf.0, kn.nonce.as_bytes())?;
        let key_and_nonces = PerMessageKeyAndNonces {
            key: kn.key.as_bytes().to_vec(),
            nonce: kn.nonce.as_bytes().to_vec(),
            reuse_guard,
            sender_leaf_index: leaf.0,
        }
        .to_bytes()?;
        let hpke_context = receiver_context(&content.group_id, content.epoch, &pch)?;
        let keys_for_external_receivers = receivers
            .iter()
            .map(|r| {
                Ok(KeyForExternalReceiver {
                    external_receiver_ref: r.reference(ops)?,
                    encrypted_keys_and_nonces: labeled::encrypt_with_label(
                        ops,
                        &r.public_key,
                        RECEIVER_LABEL,
                        &hpke_context,
                        &key_and_nonces,
                        rng,
                    )?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let mut m = SemiPrivateMessage {
            group_id: content.group_id.clone(),
            epoch: content.epoch,
            content_type: ty,
            authenticated_data: content.authenticated_data.clone(),
            partial_context_hash: pch,
            keys_for_external_receivers,
            framed_content_tbs_hash: ops.hash(&framed_content_tbs(
                WIRE_FORMAT,
                content,
                keys.context,
            )?),
            encrypted_sender_data: Vec::new(),
            ciphertext: Vec::new(),
        };
        let plaintext = PrivateMessageContent::encode_padded(&content.content, auth, padding)?;
        m.ciphertext = ops.aead_seal(
            kn.key.as_bytes(),
            &guarded_nonce(kn.nonce.as_bytes(), reuse_guard),
            &m.content_aad()?,
            &plaintext,
        )?;
        m.encrypted_sender_data = seal_sender_data(
            ops,
            keys.sender_data_secret,
            &m.ciphertext,
            &m.group_id,
            m.epoch,
            ty,
            &SenderData {
                leaf_index: leaf,
                generation: kn.generation,
                reuse_guard,
            },
        )?;
        Ok((m.to_bytes()?, update))
    }

    fn unprotect(
        &self,
        ops: &dyn SuiteOps,
        keys: &MemberFrameKeys<'_>,
        body: &[u8],
        registry: &Registry,
    ) -> Result<(AuthenticatedContent, SecretTreeUpdate)> {
        let (m, _) = decode_for(body, keys.context, registry)?;
        let sender_data = open_sender_data(
            ops,
            keys.sender_data_secret,
            &m.ciphertext,
            &m.group_id,
            m.epoch,
            m.content_type,
            &m.encrypted_sender_data,
        )?;
        let leaf = sender_data.leaf_index;
        let (kn, update) = keys.secret_tree.decryption_key(
            ops,
            leaf,
            RatchetKind::Handshake,
            sender_data.generation,
            keys.ratchet,
        )?;
        if partial_context_hash(ops, leaf.0, kn.nonce.as_bytes())? != m.partial_context_hash {
            return Err(
                Check::AddOnRule("partial_context_hash does not match the sender".into()).into(),
            );
        }
        let kan = PerMessageKeyAndNonces {
            key: kn.key.as_bytes().to_vec(),
            nonce: kn.nonce.as_bytes().to_vec(),
            reuse_guard: sender_data.reuse_guard,
            sender_leaf_index: leaf.0,
        };
        let content = open_content(ops, &m, &kan, keys.context, registry)?;
        Ok((content, update))
    }

    fn unprotect_external(
        &self,
        ops: &dyn SuiteOps,
        context: &GroupContext,
        body: &[u8],
        receiver_key: &[u8],
        registry: &Registry,
    ) -> Result<AuthenticatedContent> {
        let (m, receivers) = decode_for(body, context, registry)?;
        let refs = receivers
            .iter()
            .map(|r| r.reference(ops))
            .collect::<Result<Vec<_>>>()?;
        let private = HpkePrivateKey::from(receiver_key.to_vec());
        let hpke_context = m.receiver_context()?;
        let key_and_nonces = m
            .keys_for_external_receivers
            .iter()
            .filter(|k| refs.contains(&k.external_receiver_ref))
            .find_map(|k| {
                labeled::decrypt_with_label(
                    ops,
                    &private,
                    RECEIVER_LABEL,
                    &hpke_context,
                    &k.encrypted_keys_and_nonces,
                )
                .ok()
            })
            .ok_or_else(|| {
                Check::AddOnRule("no key in the message for this external receiver".into())
            })?;
        let kan: PerMessageKeyAndNonces = emls_codec::decode_exact(&key_and_nonces)?;
        if kan.key.len() != ops.aead_key_len() || kan.nonce.len() != ops.aead_nonce_len() {
            return Err(
                Check::AddOnRule("a per-message key or nonce of the wrong length".into()).into(),
            );
        }
        if partial_context_hash(ops, kan.sender_leaf_index, &kan.nonce)? != m.partial_context_hash {
            return Err(
                Check::AddOnRule("partial_context_hash does not match the sender".into()).into(),
            );
        }
        open_content(ops, &m, &kan, context, registry)
    }
}

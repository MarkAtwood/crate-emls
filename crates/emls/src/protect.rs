//! Message protection (RFC 9420 §6) and transcript hashes (§8.2).
//!
//! These functions are pure: they take the epoch's keys and return
//! messages, verified content and secret-tree updates. Signing is the
//! caller's: [`signature_content`] returns the bytes to sign, and the
//! protect functions take the finished signature.

use crate::{
    error::{Check, Error, Result},
    messages::{
        Bytes, Content, ContentType, FramedContent, FramedContentAuthData, GroupContext,
        PrivateMessage, PrivateMessageContent, PublicMessage, Sender, SenderData, WireFormat,
        framed_content_tbs,
    },
    padding::Padding,
    registry::Registry,
    secret_tree::{
        RatchetConfig, RatchetKind, SecretTree, SecretTreeUpdate, sender_data_key_nonce,
    },
    tree::LeafIndex,
};
use alloc::vec::Vec;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use emls_crypto::{PreparedVerifyingKey, RandomSource, Secret, SuiteOps, labeled};

/// The label of a framed content signature (§6.1).
const FRAMED_CONTENT_LABEL: &[u8] = b"FramedContentTBS";

/// `AuthenticatedContent` (§6.1): framed content with its authentication,
/// as both protections produce and the transcript hash consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedContent {
    /// How the content travelled.
    pub wire_format: WireFormat,
    /// The content.
    pub content: FramedContent,
    /// The signature and, for commits, the confirmation tag.
    pub auth: FramedContentAuthData,
}

impl Encode for AuthenticatedContent {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.wire_format.encode(w)?;
        self.content.encode(w)?;
        self.auth.encode(w)
    }
}

impl Decode for AuthenticatedContent {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let wire_format = WireFormat::decode(r)?;
        let content = FramedContent::decode(r)?;
        let auth = FramedContentAuthData::decode(r, content.content.content_type())?;
        Ok(Self {
            wire_format,
            content,
            auth,
        })
    }
}

/// Checks that a message for `epoch` is for the `current` epoch, and
/// says which way it is off otherwise; for add-on wire formats.
///
/// # Errors
///
/// Returns [`Check::FutureEpoch`] or [`Check::PastEpoch`].
pub fn same_epoch(epoch: u64, current: u64) -> Result<()> {
    match epoch.cmp(&current) {
        core::cmp::Ordering::Equal => Ok(()),
        core::cmp::Ordering::Greater => Err(Check::FutureEpoch.into()),
        core::cmp::Ordering::Less => Err(Check::PastEpoch.into()),
    }
}

/// Returns the bytes the sender signs for `content` sent as `wire_format`:
/// `SignContent` over `FramedContentTBS` (§6.1), ready for the caller's
/// signer.
///
/// # Errors
///
/// Returns [`Error::Encode`] or [`Error::Crypto`] if the content is too
/// large to encode.
pub fn signature_content(
    wire_format: WireFormat,
    content: &FramedContent,
    context: &GroupContext,
) -> Result<Vec<u8>> {
    let tbs = framed_content_tbs(wire_format, content, context)?;
    Ok(labeled::sign_content(FRAMED_CONTENT_LABEL, &tbs)?)
}

/// Verifies the signature of authenticated content with the sender's
/// signature key (§6.1).
///
/// # Errors
///
/// Returns [`Check::Signature`] if the signature does not verify.
pub fn verify_signature(
    ops: &dyn SuiteOps,
    content: &AuthenticatedContent,
    context: &GroupContext,
    signature_key: &[u8],
) -> Result<()> {
    let signed = signature_content(content.wire_format, &content.content, context)?;
    ops.verify(signature_key, &signed, &content.auth.signature)
        .map_err(|_| Error::Check(Check::Signature))
}

/// Verifies the signature of authenticated content with the sender's
/// signature key, prepared (§6.1): [`verify_signature`] for a member
/// whose key the group keeps prepared.
///
/// # Errors
///
/// Returns [`Check::Signature`] if the signature does not verify.
pub(crate) fn verify_signature_prepared(
    ops: &dyn SuiteOps,
    content: &AuthenticatedContent,
    context: &GroupContext,
    signature_key: &PreparedVerifyingKey,
) -> Result<()> {
    let signed = signature_content(content.wire_format, &content.content, context)?;
    verify_signature_over(ops, &signed, signature_key, &content.auth.signature)
}

/// Verifies `signature` over `signed`, the bytes [`signature_content`]
/// returns for some content, with the sender's prepared signature key
/// (§6.1). Receivers reach it through [`verify_signature_prepared`]; a
/// sender that kept the bytes it asked its signer to sign checks the
/// signature over them here without encoding them again.
///
/// # Errors
///
/// Returns [`Check::Signature`] if the signature does not verify.
pub(crate) fn verify_signature_over(
    ops: &dyn SuiteOps,
    signed: &[u8],
    signature_key: &PreparedVerifyingKey,
    signature: &[u8],
) -> Result<()> {
    ops.verify_prepared(signature_key, signed, signature)
        .map_err(|_| Error::Check(Check::Signature))
}

/// Evidence that a member sent application data: the content it signed
/// and its signature (§6.1), which anyone holding the sender's signature
/// key and the group context of the epoch it was sent in can verify with
/// [`verify_application_evidence`], without being in the group. A
/// receiver gets it from
/// [`Group::application_evidence`](crate::group::Group::application_evidence),
/// and hands it on encoded: its wire format, the `FramedContent`, and the
/// signature as a variable-length vector.
///
/// What the sender signed is `FramedContentTBS`, the content together with
/// the wire format and the group context; [`Self::signed_content`] returns
/// those exact bytes for a given context. The context binds the evidence
/// to the group, the epoch and, through its tree hash, the ratchet tree;
/// it is the verifier's to obtain and trust, as is the sender's signature
/// key, which it can check against that tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationEvidence {
    /// The wire format the content was sent in, which the signature
    /// covers.
    pub wire_format: WireFormat,
    /// The signed content: group, epoch, sender, authenticated data and
    /// the application data.
    pub content: FramedContent,
    /// The sender's signature over [`Self::signed_content`].
    pub signature: Bytes,
}

impl ApplicationEvidence {
    /// Returns the `FramedContentTBS` (§6.1) of the evidence in `context`:
    /// the bytes the sender signed, before the `SignWithLabel` label is
    /// applied.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if the content is too large to encode.
    pub fn signed_content(&self, context: &GroupContext) -> Result<Vec<u8>> {
        Ok(framed_content_tbs(
            self.wire_format,
            &self.content,
            context,
        )?)
    }
}

impl Encode for ApplicationEvidence {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.wire_format.encode(w)?;
        self.content.encode(w)?;
        self.signature.encode(w)
    }
}

impl Decode for ApplicationEvidence {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            wire_format: WireFormat::decode(r)?,
            content: FramedContent::decode(r)?,
            signature: Bytes::decode(r)?,
        })
    }
}

/// Verifies `evidence` of application data with the sender's signature
/// key `signature_key` and the group context `context` of the epoch it
/// was sent in (§6.1). Needs no group state: a third party outside the
/// group verifies with the key and the context it trusts.
///
/// It checks that the evidence is application data from a member, that
/// its group and epoch are the context's, and that the signature over
/// `FramedContentTBS` verifies. It does not check that `signature_key` is
/// the key of the sender's leaf in the tree whose hash `context` holds;
/// the verifier does that, or trusts the key otherwise.
///
/// # Errors
///
/// Returns [`Check::WrongMessageType`] for content that is not
/// application data from a member, [`Check::FrameMismatch`] if its group
/// or epoch is not the context's, and [`Check::Signature`] if the
/// signature does not verify.
pub fn verify_application_evidence(
    ops: &dyn SuiteOps,
    evidence: &ApplicationEvidence,
    signature_key: &[u8],
    context: &GroupContext,
) -> Result<()> {
    let content = &evidence.content;
    if !matches!(content.sender, Sender::Member(_))
        || !matches!(content.content, Content::Application(_))
    {
        return Err(Check::WrongMessageType.into());
    }
    if content.group_id != context.group_id || content.epoch != context.epoch {
        return Err(Check::FrameMismatch.into());
    }
    let signed = signature_content(evidence.wire_format, content, context)?;
    ops.verify(signature_key, &signed, &evidence.signature)
        .map_err(|_| Error::Check(Check::Signature))
}

/// Computes the membership tag: the MAC of `AuthenticatedContentTBM` under
/// the membership key (§6.2).
fn membership_tag(
    ops: &dyn SuiteOps,
    membership_key: &[u8],
    content: &FramedContent,
    auth: &FramedContentAuthData,
    context: &GroupContext,
) -> Result<Vec<u8>> {
    let mut tbm = Writer::new();
    tbm.bytes(&framed_content_tbs(
        WireFormat::PUBLIC_MESSAGE,
        content,
        context,
    )?);
    auth.encode(&mut tbm)?;
    Ok(ops.mac(membership_key, tbm.as_bytes()))
}

/// Builds a PublicMessage from signed content (§6.2). The membership tag is
/// added for member senders.
///
/// # Errors
///
/// Returns [`Check::ApplicationInPublic`] for application content, which
/// must not be sent in the clear.
pub fn protect_public(
    ops: &dyn SuiteOps,
    content: FramedContent,
    auth: FramedContentAuthData,
    context: &GroupContext,
    membership_key: &[u8],
) -> Result<PublicMessage> {
    if matches!(content.content, Content::Application(_)) {
        return Err(Check::ApplicationInPublic.into());
    }
    let membership_tag = match content.sender {
        Sender::Member(_) => Some(membership_tag(
            ops,
            membership_key,
            &content,
            &auth,
            context,
        )?),
        _ => None,
    };
    Ok(PublicMessage {
        content,
        auth,
        membership_tag,
    })
}

/// Checks a PublicMessage's group, epoch and membership tag and returns a
/// copy of its authenticated content (§6.2); a refused message is not
/// copied. The signature is checked separately with
/// [`verify_signature`], once the caller has found the sender's key.
///
/// A hub, which has no membership key, passes `None`: the tag's presence
/// rules are still enforced but its MAC is not checked.
///
/// # Errors
///
/// Returns a [`Check`] error naming the failed rule.
pub fn unprotect_public(
    ops: &dyn SuiteOps,
    message: &PublicMessage,
    context: &GroupContext,
    membership_key: Option<&[u8]>,
) -> Result<AuthenticatedContent> {
    if message.content.group_id != context.group_id {
        return Err(Check::GroupId.into());
    }
    same_epoch(message.content.epoch, context.epoch)?;
    if matches!(message.content.content, Content::Application(_)) {
        return Err(Check::ApplicationInPublic.into());
    }
    match (&message.content.sender, &message.membership_tag) {
        (Sender::Member(_), Some(tag)) => {
            if let Some(key) = membership_key {
                let want = membership_tag(ops, key, &message.content, &message.auth, context)?;
                if !bool::from(subtle::ConstantTimeEq::ct_eq(
                    want.as_slice(),
                    tag.as_slice(),
                )) {
                    return Err(Check::MembershipTag.into());
                }
            }
        }
        (Sender::Member(_), None) | (_, Some(_)) => {
            return Err(Check::MembershipTagPresence.into());
        }
        (_, None) => {}
    }
    Ok(AuthenticatedContent {
        wire_format: WireFormat::PUBLIC_MESSAGE,
        content: message.content.clone(),
        auth: message.auth.clone(),
    })
}

/// A caller-computed PrivateMessage reuse guard (RFC 9420 §6.3.1), in
/// place of the four random bytes a sender draws by default.
///
/// The function gets the key-schedule nonce of the message, before the
/// guard is applied, and the sender's leaf, and returns the guard. The
/// guard keeps two senders that share a ratchet key from also sharing a
/// nonce, which RFC 9420 makes random for that purpose. Clients that act
/// as one, as the emulators of a virtual client do, encrypt with the same
/// ratchet; draft-ietf-mls-virtual-clients §5.6.2 has each compute its
/// guard from the nonce with a pseudorandom permutation so the guards of
/// different emulators never collide, and a receiver that knows the
/// permutation tells from the guard which emulator sent the message
/// ([`Received::Application`](crate::group::Received::Application)
/// reports the guard and the nonce).
///
/// A function that returns the same guard for two messages under one key
/// and nonce makes them share an AEAD nonce, which breaks the cipher; it
/// must be injective in whatever distinguishes the senders that share the
/// key.
///
/// A deterministic guard also gives up what the random one buys after a
/// state rollback (see the threat model's storage rollback section): a
/// sender restored to an earlier ratchet state, or one that sent a
/// message whose transaction it then dropped, encrypts its next message
/// with a key and nonce it has used before. A random guard makes the
/// AEAD nonces differ except with probability about 2^-32; a function of
/// the nonce and leaf makes them equal, which for AES-GCM and
/// ChaCha20-Poly1305 reveals the XOR of the plaintexts and allows
/// forgery. Use one only where storage cannot roll back.
#[derive(Clone)]
pub struct ReuseGuard(alloc::sync::Arc<ReuseGuardFn>);

/// The function a [`ReuseGuard`] wraps: the key-schedule nonce and the
/// sender's leaf to the four-byte guard.
type ReuseGuardFn = dyn Fn(&[u8], LeafIndex) -> [u8; 4] + Send + Sync;

impl ReuseGuard {
    /// Wraps `f`, which maps a message's key-schedule nonce and its
    /// sender's leaf to the reuse guard.
    #[must_use]
    pub fn new(f: impl Fn(&[u8], LeafIndex) -> [u8; 4] + Send + Sync + 'static) -> Self {
        Self(alloc::sync::Arc::new(f))
    }

    /// Returns the guard for a message keyed with `nonce` from `sender`.
    #[must_use]
    pub fn compute(&self, nonce: &[u8], sender: LeafIndex) -> [u8; 4] {
        (self.0)(nonce, sender)
    }
}

impl core::fmt::Debug for ReuseGuard {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ReuseGuard(..)")
    }
}

/// What a receiver learns of a PrivateMessage's protection besides its
/// content: the reuse guard and the key-schedule nonce it was applied to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    /// The reuse guard from the sender data (§6.3.2).
    pub reuse_guard: [u8; 4],
    /// The nonce of the sender's ratchet key for the message, before the
    /// guard was applied (§6.3.1).
    pub nonce: Secret,
}

/// Applies the reuse guard to the first four bytes of a ratchet nonce
/// (§6.3.1). An add-on wire format that keys its content from the secret
/// tree, as a SemiPrivateMessage does, guards its nonce with this.
#[must_use]
pub fn guarded_nonce(nonce: &[u8], guard: [u8; 4]) -> Vec<u8> {
    let mut n = nonce.to_vec();
    for (b, g) in n.iter_mut().zip(guard) {
        *b ^= g;
    }
    n
}

/// Encrypts `sender_data` for a message whose content ciphertext is
/// `ciphertext` (§6.3.2): under the key and nonce `sender_data_secret`
/// derives from a sample of the ciphertext, with the `SenderDataAAD` of
/// `group_id`, `epoch` and `ty`. A PrivateMessage's sender data is
/// encrypted here, and an add-on wire format that reuses it, as a
/// SemiPrivateMessage does, calls this so the two cannot drift.
///
/// # Errors
///
/// Returns [`Error::Encode`] if the group ID is too long to encode, or
/// [`Error::Crypto`] if a derivation or the encryption fails.
pub fn seal_sender_data(
    ops: &dyn SuiteOps,
    sender_data_secret: &[u8],
    ciphertext: &[u8],
    group_id: &[u8],
    epoch: u64,
    ty: ContentType,
    sender_data: &SenderData,
) -> Result<Vec<u8>> {
    let (key, nonce) = sender_data_key_nonce(ops, sender_data_secret, ciphertext)?;
    Ok(ops.aead_seal(
        key.as_bytes(),
        nonce.as_bytes(),
        &sender_data_aad(group_id, epoch, ty)?,
        &sender_data.to_bytes()?,
    )?)
}

/// Decrypts the sender data `encrypted` of a message whose content
/// ciphertext is `ciphertext`, group ID `group_id`, epoch `epoch` and
/// content type `ty`; the inverse of [`seal_sender_data`].
///
/// # Errors
///
/// Returns [`Error::Crypto`] if a derivation fails or the sender data
/// does not decrypt, [`Error::Decode`] if it is malformed, or
/// [`Error::Encode`] if the group ID is too long to encode.
pub fn open_sender_data(
    ops: &dyn SuiteOps,
    sender_data_secret: &[u8],
    ciphertext: &[u8],
    group_id: &[u8],
    epoch: u64,
    ty: ContentType,
    encrypted: &[u8],
) -> Result<SenderData> {
    let (key, nonce) = sender_data_key_nonce(ops, sender_data_secret, ciphertext)?;
    let plaintext = ops.aead_open(
        key.as_bytes(),
        nonce.as_bytes(),
        &sender_data_aad(group_id, epoch, ty)?,
        encrypted,
    )?;
    Ok(emls_codec::decode_exact(&plaintext)?)
}

/// Encodes `SenderDataAAD` (§6.3.2).
fn sender_data_aad(group_id: &[u8], epoch: u64, ty: ContentType) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.opaque(group_id)?;
    w.u64(epoch);
    ty.encode(&mut w)?;
    Ok(w.into_bytes())
}

/// Encodes `PrivateContentAAD` (§6.3.1), which binds a PrivateMessage's
/// content to its header; the sender and the receiver both build it
/// here, so they cannot disagree.
fn private_content_aad(
    group_id: &[u8],
    epoch: u64,
    ty: ContentType,
    authenticated_data: &[u8],
) -> Result<Vec<u8>> {
    let mut w = Writer::new();
    w.opaque(group_id)?;
    w.u64(epoch);
    ty.encode(&mut w)?;
    w.opaque(authenticated_data)?;
    Ok(w.into_bytes())
}

/// Encrypts signed content as a PrivateMessage (§6.3), with the zero
/// padding `padding` chooses for the content's length. Returns the message and the secret-tree update to apply once it
/// is sent.
///
///
/// The reuse guard is drawn from `rng`, or computed by `reuse_guard` if
/// given (see [`ReuseGuard`]).
///
/// # Errors
///
/// Returns [`Check::PrivateSender`] unless the sender is a member,
/// [`Error::SecretTree`] if no key is available, and [`Error::Crypto`] if
/// `rng` fails.
#[allow(
    clippy::too_many_arguments,
    reason = "the epoch's keys, the content and the two sources of the reuse guard"
)]
pub fn protect_private(
    ops: &dyn SuiteOps,
    content: &FramedContent,
    auth: &FramedContentAuthData,
    padding: Padding,
    secret_tree: &SecretTree,
    sender_data_secret: &[u8],
    reuse_guard: Option<&ReuseGuard>,
    rng: &mut dyn RandomSource,
) -> Result<(PrivateMessage, SecretTreeUpdate)> {
    let Sender::Member(leaf) = content.sender else {
        return Err(Check::PrivateSender.into());
    };
    let ty = content.content.content_type();
    let kind = ratchet_kind(ty);
    let (kn, update) = secret_tree.encryption_key(ops, leaf, kind)?;
    let reuse_guard = match reuse_guard {
        Some(guard) => guard.compute(kn.nonce.as_bytes(), leaf),
        None => {
            let mut random = [0u8; 4];
            rng.fill(&mut random)
                .map_err(emls_crypto::CryptoError::from)?;
            random
        }
    };

    let plaintext = PrivateMessageContent::encode_padded(&content.content, auth, padding)?;
    let ciphertext = ops.aead_seal(
        kn.key.as_bytes(),
        &guarded_nonce(kn.nonce.as_bytes(), reuse_guard),
        &private_content_aad(
            &content.group_id,
            content.epoch,
            content.content.content_type(),
            &content.authenticated_data,
        )?,
        &plaintext,
    )?;

    let encrypted_sender_data = seal_sender_data(
        ops,
        sender_data_secret,
        &ciphertext,
        &content.group_id,
        content.epoch,
        ty,
        &SenderData {
            leaf_index: leaf,
            generation: kn.generation,
            reuse_guard,
        },
    )?;
    Ok((
        PrivateMessage {
            group_id: content.group_id.clone(),
            epoch: content.epoch,
            content_type: ty,
            authenticated_data: content.authenticated_data.clone(),
            encrypted_sender_data,
            ciphertext,
        },
        update,
    ))
}

/// The ratchet that protects content of type `ty`.
const fn ratchet_kind(ty: ContentType) -> RatchetKind {
    match ty {
        ContentType::Application => RatchetKind::Application,
        ContentType::Proposal | ContentType::Commit => RatchetKind::Handshake,
    }
}

/// Decrypts a PrivateMessage (§6.3) and returns its authenticated content
/// and the secret-tree update to apply now that it has decrypted. The
/// signature is checked separately with [`verify_signature`].
///
/// # Errors
///
/// Returns a [`Check`] error for a wrong group or epoch, [`Error::Crypto`]
/// if either decryption fails, [`Error::SecretTree`] if the key is gone or
/// out of range, and [`Error::Decode`] for a malformed plaintext.
pub fn unprotect_private(
    ops: &dyn SuiteOps,
    message: &PrivateMessage,
    context: &GroupContext,
    secret_tree: &SecretTree,
    sender_data_secret: &[u8],
    config: RatchetConfig,
    registry: &Registry,
) -> Result<(AuthenticatedContent, SecretTreeUpdate)> {
    unprotect_private_guarded(
        ops,
        message,
        context,
        secret_tree,
        sender_data_secret,
        config,
        registry,
    )
    .map(|(content, update, _)| (content, update))
}

/// [`unprotect_private`], also returning the message's reuse guard and
/// the nonce it was applied to.
///
/// # Errors
///
/// The errors of [`unprotect_private`].
pub fn unprotect_private_guarded(
    ops: &dyn SuiteOps,
    message: &PrivateMessage,
    context: &GroupContext,
    secret_tree: &SecretTree,
    sender_data_secret: &[u8],
    config: RatchetConfig,
    registry: &Registry,
) -> Result<(AuthenticatedContent, SecretTreeUpdate, Guard)> {
    if message.group_id != context.group_id {
        return Err(Check::GroupId.into());
    }
    same_epoch(message.epoch, context.epoch)?;
    let ty = message.content_type;
    let sender_data = open_sender_data(
        ops,
        sender_data_secret,
        &message.ciphertext,
        &message.group_id,
        message.epoch,
        ty,
        &message.encrypted_sender_data,
    )?;
    let leaf: LeafIndex = sender_data.leaf_index;
    let (kn, update) =
        secret_tree.decryption_key(ops, leaf, ratchet_kind(ty), sender_data.generation, config)?;

    let framed_aad = private_content_aad(
        &message.group_id,
        message.epoch,
        ty,
        &message.authenticated_data,
    )?;
    let plaintext = ops.aead_open(
        kn.key.as_bytes(),
        &guarded_nonce(kn.nonce.as_bytes(), sender_data.reuse_guard),
        &framed_aad,
        &message.ciphertext,
    )?;
    let pmc = PrivateMessageContent::decode(&plaintext, ty, registry)?;
    Ok((
        AuthenticatedContent {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            content: FramedContent {
                group_id: message.group_id.clone(),
                epoch: message.epoch,
                sender: Sender::Member(leaf),
                authenticated_data: message.authenticated_data.clone(),
                content: pmc.content,
            },
            auth: pmc.auth,
        },
        update,
        Guard {
            reuse_guard: sender_data.reuse_guard,
            nonce: kn.nonce.clone(),
        },
    ))
}

/// The transcript hashes after a commit (§8.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptHashes {
    /// The confirmed transcript hash of the new epoch.
    pub confirmed: Bytes,
    /// The interim transcript hash of the new epoch.
    pub interim: Bytes,
}

/// Computes the confirmed transcript hash of the epoch a commit creates:
/// `Hash(interim_before || ConfirmedTranscriptHashInput)` (§8.2).
///
/// # Errors
///
/// Returns [`Error::Encode`] if the commit is too large to encode.
pub fn confirmed_transcript_hash(
    ops: &dyn SuiteOps,
    interim_before: &[u8],
    commit: &AuthenticatedContent,
) -> Result<Bytes> {
    let mut w = Writer::new();
    w.bytes(interim_before);
    commit.wire_format.encode(&mut w)?;
    commit.content.encode(&mut w)?;
    commit.auth.signature.encode(&mut w)?;
    Ok(ops.hash(w.as_bytes()))
}

/// Computes the interim transcript hash from the confirmed hash and the
/// confirmation tag: `Hash(confirmed || InterimTranscriptHashInput)`.
///
/// # Errors
///
/// Returns [`Error::Encode`] if the tag is too long to encode.
pub fn interim_transcript_hash(
    ops: &dyn SuiteOps,
    confirmed: &[u8],
    confirmation_tag: &[u8],
) -> Result<Bytes> {
    let mut w = Writer::new();
    w.bytes(confirmed);
    w.opaque(confirmation_tag)?;
    Ok(ops.hash(w.as_bytes()))
}

/// Computes the confirmation tag: the MAC of the confirmed transcript hash
/// under the confirmation key (§8.2).
#[must_use]
pub fn confirmation_tag(ops: &dyn SuiteOps, confirmation_key: &[u8], confirmed: &[u8]) -> Bytes {
    ops.mac(confirmation_key, confirmed)
}

/// The epoch a commit creates, as its sender seals it (§8.2).
pub(crate) struct SealedCommit {
    /// The new epoch's context, with the commit's confirmed transcript
    /// hash.
    pub(crate) context: GroupContext,
    /// The new epoch's secrets.
    pub(crate) secrets: crate::schedule::EpochSecrets,
    /// The commit's confirmation tag, also set in the commit.
    pub(crate) tag: Bytes,
    /// The new epoch's interim transcript hash.
    pub(crate) interim: Bytes,
}

/// Seals a signed commit into the epoch it creates (§8.2): puts its
/// confirmed transcript hash, over `interim_before`, in `context`,
/// derives the epoch from `init`, `commit_secret` and `psk_secret`, and
/// sets the confirmation tag in `commit`. A member's commit and an
/// external one differ only in where `init` comes from.
///
/// # Errors
///
/// Returns [`Error::Encode`] if the commit or context cannot be encoded,
/// or [`Error::Crypto`] if a derivation fails.
pub(crate) fn seal_commit(
    ops: &dyn SuiteOps,
    interim_before: &[u8],
    commit: &mut AuthenticatedContent,
    mut context: GroupContext,
    init: &[u8],
    commit_secret: &[u8],
    psk_secret: &[u8],
) -> Result<SealedCommit> {
    context.confirmed_transcript_hash = confirmed_transcript_hash(ops, interim_before, commit)?;
    let secrets =
        crate::schedule::derive_epoch(ops, init, commit_secret, psk_secret, &context.to_bytes()?)?;
    let tag = confirmation_tag(
        ops,
        secrets.confirmation_key.as_bytes(),
        &context.confirmed_transcript_hash,
    );
    commit.auth.confirmation_tag = Some(tag.clone());
    let interim = interim_transcript_hash(ops, &context.confirmed_transcript_hash, &tag)?;
    Ok(SealedCommit {
        context,
        secrets,
        tag,
        interim,
    })
}

/// Derives the epoch a received commit creates, whose context is
/// `context`, from `init`, `commit_secret` and `psk_secret`, and checks
/// the commit's confirmation tag against it (§8.2). Returns the epoch's
/// secrets and the tag; the receiving side of [`seal_commit`].
///
/// # Errors
///
/// Returns [`Check::ConfirmationTag`] if the tag is missing or wrong,
/// [`Error::Encode`] if the context cannot be encoded, or
/// [`Error::Crypto`] if a derivation fails.
pub(crate) fn open_commit(
    ops: &dyn SuiteOps,
    commit: &AuthenticatedContent,
    context: &GroupContext,
    init: &[u8],
    commit_secret: &[u8],
    psk_secret: &[u8],
) -> Result<(crate::schedule::EpochSecrets, Bytes)> {
    let secrets =
        crate::schedule::derive_epoch(ops, init, commit_secret, psk_secret, &context.to_bytes()?)?;
    verify_confirmation_tag(
        ops,
        commit,
        secrets.confirmation_key.as_bytes(),
        &context.confirmed_transcript_hash,
    )?;
    let tag = commit
        .auth
        .confirmation_tag
        .clone()
        .expect("the tag was verified above");
    Ok((secrets, tag))
}

/// Checks a commit's confirmation tag against the new epoch's confirmation
/// key and confirmed transcript hash.
///
/// # Errors
///
/// Returns [`Check::ConfirmationTag`] if the tag is missing or wrong.
pub fn verify_confirmation_tag(
    ops: &dyn SuiteOps,
    commit: &AuthenticatedContent,
    confirmation_key: &[u8],
    confirmed: &[u8],
) -> Result<()> {
    let tag = commit
        .auth
        .confirmation_tag
        .as_ref()
        .ok_or(Check::ConfirmationTag)?;
    let want = confirmation_tag(ops, confirmation_key, confirmed);
    if bool::from(subtle::ConstantTimeEq::ct_eq(
        want.as_slice(),
        tag.as_slice(),
    )) {
        Ok(())
    } else {
        Err(Check::ConfirmationTag.into())
    }
}

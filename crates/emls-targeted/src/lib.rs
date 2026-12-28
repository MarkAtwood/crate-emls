//! Targeted messages (draft-ietf-mls-targeted-messages-02) as an emls
//! add-on: application data sent to one member of a group, encrypted to
//! its leaf with HPKE in PSK mode under a PSK exported from the epoch,
//! and signed by the sender's leaf.
//!
//! Sending is two-phase like the core's: [`seal`] (or [`seal_in_group`])
//! encrypts and returns an [`UnsignedTargeted`] whose
//! [`signature_content`](UnsignedTargeted::signature_content) the caller
//! signs with its leaf's signature key, and
//! [`finish`](UnsignedTargeted::finish) completes the message. Receiving
//! is [`open`] (or [`open_in_group`]), which runs §7's checks in order.
//!
//! The crypto provider must implement HPKE PSK mode
//! ([`SuiteOps::hpke_seal_psk`]).
//!
//! # Revisions
//!
//! Draft-02 changed the HPKE encryption: its info carries the recipient's
//! and sender's leaf indices and its AAD is the message's
//! `authenticated_data`, where draft-01's info had an empty context and
//! its AAD was the encoded `TargetedMessageTBM`. Everything else is the
//! same. This crate sends draft-02, checked against the draft's Appendix A
//! vectors and OpenMLS 0.10; [`open_revision`] also reads draft-01, which
//! OpenMLS 0.9 implements and its known-answer vectors use. Sending
//! draft-01 would need a two-step HPKE
//! API, since its AAD depends on the KEM output.
//!
//! # Past epochs
//!
//! [`open_in_group`] reads a message of the group's current epoch or of a
//! past epoch the group still keeps (draft-02 §7.1, which makes this
//! optional), as long as the group's `Policy` retains it: the exporter
//! secret and the sender's signature key of that epoch. The member's
//! current leaf key opens it, so a message sent before the member
//! replaced its leaf key does not open. [`open`] takes the keys and the
//! sender lookup directly.
//!
//! # Limits
//!
//! - Whether the recipient supports the wire format (its
//!   `supported_wire_formats`, from mls-extensions) is for the caller to
//!   check before sending.
//! - **Replay.** Opening keeps no state: the same message opens again
//!   every time, for as long as its epoch is kept, past epochs included.
//!   Unlike an application message, whose ratchet key is used once, a
//!   delivery service's duplicate or a deliberate replay reads as new.
//!   An application that needs to tell them apart puts a unique nonce in
//!   the `authenticated_data` and remembers the values it has seen
//!   (draft-02 §8.7).
#![no_std]

extern crate alloc;

// The crate whose types appear in this one's API, re-exported so a
// caller names them through this crate and gets the same version.
pub use emls;

use alloc::vec::Vec;
use emls::error::Check;
use emls::group::Group;
use emls::messages::{Bytes, MlsMessage, MlsMessageBody, ProtocolVersion, WireFormat};
use emls::registry::Registry;
use emls::tree::LeafIndex;
use emls::{Env, Result};
use emls_codec::{Decode, Encode, Reader, Writer};
use emls_crypto::{HpkeCiphertext, HpkePrivateKey, RandomSource, Secret, SuiteOps, labeled};

/// The reason a message to a leaf that is not a member is refused.
const NOT_A_MEMBER: &str = "the recipient is not a member";

/// The reason a targeted message for another member is refused.
const NOT_FOR_US: &str = "a targeted message for another member";

/// The `mls_targeted_message` wire format (suggested value).
pub const WIRE_FORMAT: WireFormat = WireFormat(0x0006);

/// The signature label of `TargetedMessageTBS`.
const TBS_LABEL: &[u8] = b"TargetedMessageTBS";
/// The exporter label of both exported secrets.
const EXPORTER_LABEL: &[u8] = b"targeted message";
/// The label inside `PSKId`.
const PSK_ID_LABEL: &[u8] = b"MLS 1.0 targeted message psk";
/// The label inside `TargetedMessageContext`.
const CONTEXT_LABEL: &[u8] = b"MLS 1.0 TargetedMessageData";

/// A `TargetedMessage`, the body of an `MLSMessage` in [`WIRE_FORMAT`].
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct TargetedMessage {
    /// The group's ID.
    pub group_id: Bytes,
    /// The epoch whose secrets protect the message.
    pub epoch: u64,
    /// The recipient's leaf.
    pub recipient_leaf_index: u32,
    /// Authenticated data, in the clear.
    pub authenticated_data: Bytes,
    /// The encrypted `TargetedMessageSenderAuthData`.
    pub encrypted_sender_auth_data: Bytes,
    /// The HPKE ciphertext of the `TargetedMessageContent`.
    pub ciphertext: Bytes,
}

/// `TargetedMessageSenderAuthData`.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
struct SenderAuthData {
    /// The sender's leaf.
    sender_leaf_index: u32,
    /// The signature over `TargetedMessageTBS`.
    signature: Bytes,
    /// The HPKE encapsulation.
    kem_output: Bytes,
}

/// The secrets an epoch gives targeted messages (§5, §6.3).
#[derive(Debug, Clone)]
pub struct TargetedKeys {
    /// The group's ID.
    pub group_id: Bytes,
    /// The epoch.
    pub epoch: u64,
    /// `targeted_message_psk`.
    psk: Secret,
    /// `sender_auth_data_secret`.
    sender_auth_data_secret: Secret,
}

impl TargetedKeys {
    /// Derives the keys of an epoch from its `exporter_secret`.
    ///
    /// # Errors
    ///
    /// Returns a crypto error if the derivation fails.
    pub fn from_exporter_secret(
        ops: &dyn SuiteOps,
        group_id: &[u8],
        epoch: u64,
        exporter_secret: &[u8],
    ) -> Result<Self> {
        // MLS-Exporter (RFC 9420 §8.5), from emls-crypto's public labeled
        // functions rather than emls's hidden schedule module, which may
        // change in any emls release.
        let derived = labeled::derive_secret(ops, exporter_secret, EXPORTER_LABEL)?;
        let export = |context: &[u8]| {
            labeled::expand_with_label(
                ops,
                derived.as_bytes(),
                b"exported",
                &ops.hash(context),
                ops.hash_len(),
            )
        };
        Ok(Self {
            group_id: group_id.to_vec(),
            epoch,
            psk: export(b"psk")?,
            sender_auth_data_secret: export(b"sender auth data secret")?,
        })
    }

    /// Derives the keys of a group's current epoch.
    ///
    /// # Errors
    ///
    /// Returns an error if the group's suite is unsupported or the
    /// derivation fails.
    pub fn for_group(env: &Env<'_>, group: &Group) -> Result<Self> {
        Self::for_group_epoch(env, group, group.state().epoch())
    }

    /// Derives the keys of `epoch` of a group: the current epoch or a past
    /// one the group still keeps.
    ///
    /// # Errors
    ///
    /// Returns [`Check::FutureEpoch`] or [`Check::PastEpoch`] for an epoch
    /// the group does not hold, and an error if the group's suite is
    /// unsupported or the derivation fails.
    pub fn for_group_epoch(env: &Env<'_>, group: &Group, epoch: u64) -> Result<Self> {
        let context = group.state().context();
        let ops = env.suite(context.cipher_suite)?;
        let export = |c: &[u8]| group.export_in(env, epoch, EXPORTER_LABEL, c, ops.hash_len());
        Ok(Self {
            group_id: context.group_id.clone(),
            epoch,
            psk: export(b"psk")?,
            sender_auth_data_secret: export(b"sender auth data secret")?,
        })
    }

    /// Returns the encoded `PSKId`.
    fn psk_id(&self) -> Result<Bytes> {
        let mut w = Writer::new();
        w.opaque(&self.group_id)?;
        w.u64(self.epoch);
        w.opaque(PSK_ID_LABEL)?;
        Ok(w.into_bytes())
    }

    /// Returns the sender-auth-data AEAD key and nonce for `ciphertext`.
    fn sender_auth_key_nonce(
        &self,
        ops: &dyn SuiteOps,
        ciphertext: &[u8],
    ) -> Result<(Secret, Secret)> {
        let sample = &ciphertext[..ciphertext.len().min(ops.hash_len())];
        let secret = self.sender_auth_data_secret.as_bytes();
        Ok((
            labeled::expand_with_label(ops, secret, b"key", sample, ops.aead_key_len())?,
            labeled::expand_with_label(ops, secret, b"nonce", sample, ops.aead_nonce_len())?,
        ))
    }

    /// Returns the encoded `SenderAuthDataAAD`.
    fn sender_auth_aad(&self, recipient: u32) -> Result<Bytes> {
        let mut w = Writer::new();
        w.opaque(&self.group_id)?;
        w.u64(self.epoch);
        w.u32(recipient);
        Ok(w.into_bytes())
    }
}

/// A revision of the draft, for reading messages (see the crate
/// documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Revision {
    /// draft-ietf-mls-targeted-messages-01, as OpenMLS implements it.
    Draft01,
    /// draft-ietf-mls-targeted-messages-02, which this crate sends.
    Draft02,
}

/// Returns the encoded `TargetedMessageContext`, the HPKE info.
fn hpke_info(revision: Revision, recipient: u32, sender: u32) -> Result<Bytes> {
    let mut w = Writer::new();
    w.opaque(CONTEXT_LABEL)?;
    match revision {
        Revision::Draft01 => w.opaque(&[])?,
        Revision::Draft02 => {
            w.u32(recipient);
            w.u32(sender);
        }
    }
    Ok(w.into_bytes())
}

/// Returns the HPKE AAD: draft-01's encoded `TargetedMessageTBM`, or
/// draft-02's `authenticated_data`.
fn hpke_aad(
    revision: Revision,
    message: &TargetedMessage,
    sender: u32,
    kem_output: &[u8],
) -> Result<Bytes> {
    match revision {
        Revision::Draft01 => {
            let mut w = Writer::new();
            w.opaque(&message.group_id)?;
            w.u64(message.epoch);
            w.u32(message.recipient_leaf_index);
            w.opaque(&message.authenticated_data)?;
            w.u32(sender);
            w.opaque(kem_output)?;
            Ok(w.into_bytes())
        }
        Revision::Draft02 => Ok(message.authenticated_data.clone()),
    }
}

/// Returns the encoded `TargetedMessageTBS`.
fn tbs(
    ops: &dyn SuiteOps,
    keys: &TargetedKeys,
    recipient: u32,
    authenticated_data: &[u8],
    sender: u32,
    kem_output: &[u8],
    ciphertext: &[u8],
) -> Result<Bytes> {
    let mut w = Writer::new();
    ProtocolVersion::MLS10.encode(&mut w)?;
    WIRE_FORMAT.encode(&mut w)?;
    w.opaque(&keys.group_id)?;
    w.u64(keys.epoch);
    w.u32(recipient);
    w.opaque(authenticated_data)?;
    w.u32(sender);
    w.opaque(kem_output)?;
    w.opaque(&ops.hash(ciphertext))?;
    Ok(w.into_bytes())
}

/// An encrypted targeted message awaiting the sender's signature.
#[derive(Debug, Clone)]
pub struct UnsignedTargeted {
    /// The keys it is protected with.
    keys: TargetedKeys,
    /// The message so far, without its sender auth data.
    message: TargetedMessage,
    /// The sender's leaf.
    sender: u32,
    /// The HPKE encapsulation.
    kem_output: Bytes,
    /// What the sender signs.
    content: Bytes,
}

impl UnsignedTargeted {
    /// Returns the bytes the sender signs with its leaf's signature key:
    /// `SignContent` over `TargetedMessageTBS`.
    #[must_use]
    pub fn signature_content(&self) -> &[u8] {
        &self.content
    }

    /// Completes the message with the sender's signature.
    ///
    /// # Errors
    ///
    /// Returns an error if the sender auth data cannot be encrypted.
    pub fn finish(self, ops: &dyn SuiteOps, signature: Bytes) -> Result<MlsMessage> {
        let Self {
            keys,
            mut message,
            sender,
            kem_output,
            ..
        } = self;
        let auth = SenderAuthData {
            sender_leaf_index: sender,
            signature,
            kem_output,
        }
        .to_bytes()?;
        let (key, nonce) = keys.sender_auth_key_nonce(ops, &message.ciphertext)?;
        message.encrypted_sender_auth_data = ops.aead_seal(
            key.as_bytes(),
            nonce.as_bytes(),
            &keys.sender_auth_aad(message.recipient_leaf_index)?,
            &auth,
        )?;
        Ok(MlsMessage {
            version: ProtocolVersion::MLS10,
            body: MlsMessageBody::Other {
                wire_format: WIRE_FORMAT,
                body: message.to_bytes()?,
            },
        })
    }
}

/// Encrypts `data` from leaf `sender` to leaf `recipient`, whose leaf
/// encryption key is `recipient_key`, in the epoch of `keys`, with
/// `padding` zero bytes.
///
/// # Errors
///
/// Returns an error if the provider lacks HPKE PSK mode, the key is
/// malformed, or `rng` fails.
#[allow(clippy::too_many_arguments, reason = "the draft's SealPSK inputs")]
pub fn seal(
    ops: &dyn SuiteOps,
    keys: &TargetedKeys,
    sender: LeafIndex,
    recipient: LeafIndex,
    recipient_key: &[u8],
    authenticated_data: Bytes,
    data: &[u8],
    padding: usize,
    rng: &mut dyn RandomSource,
) -> Result<UnsignedTargeted> {
    let mut plaintext = Writer::new();
    plaintext.opaque(data)?;
    plaintext.bytes(&alloc::vec![0; padding]);
    seal_plaintext(
        ops,
        keys,
        sender.0,
        recipient.0,
        recipient_key,
        authenticated_data,
        &plaintext.into_bytes(),
        rng,
    )
}

/// [`seal`] with an encoded `TargetedMessageContent`.
#[allow(clippy::too_many_arguments, reason = "the draft's SealPSK inputs")]
fn seal_plaintext(
    ops: &dyn SuiteOps,
    keys: &TargetedKeys,
    sender: u32,
    recipient: u32,
    recipient_key: &[u8],
    authenticated_data: Bytes,
    plaintext: &[u8],
    rng: &mut dyn RandomSource,
) -> Result<UnsignedTargeted> {
    let HpkeCiphertext {
        kem_output,
        ciphertext,
    } = ops.hpke_seal_psk(
        recipient_key,
        &hpke_info(Revision::Draft02, recipient, sender)?,
        &authenticated_data,
        plaintext,
        keys.psk.as_bytes(),
        &keys.psk_id()?,
        rng,
    )?;
    let tbs = tbs(
        ops,
        keys,
        recipient,
        &authenticated_data,
        sender,
        &kem_output,
        &ciphertext,
    )?;
    Ok(UnsignedTargeted {
        keys: keys.clone(),
        message: TargetedMessage {
            group_id: keys.group_id.clone(),
            epoch: keys.epoch,
            recipient_leaf_index: recipient,
            authenticated_data,
            encrypted_sender_auth_data: Vec::new(),
            ciphertext,
        },
        sender,
        kem_output,
        content: labeled::sign_content(TBS_LABEL, &tbs)?,
    })
}

/// Encrypts `data` from `group`'s member to the member at `recipient` in
/// the current epoch, as [`seal`] does. A recipient can open the message
/// more than once; see Replay under the [crate's limits](crate#limits).
///
/// # Errors
///
/// Returns [`Check::AddOnRule`] if `recipient` is not a member, and
/// otherwise [`seal`]'s errors.
pub fn seal_in_group(
    env: &Env<'_>,
    group: &Group,
    recipient: LeafIndex,
    authenticated_data: Bytes,
    data: &[u8],
    padding: usize,
    rng: &mut dyn RandomSource,
) -> Result<UnsignedTargeted> {
    let ops = env.suite(group.state().context().cipher_suite)?;
    let key = match group.state().tree().leaf(recipient) {
        Some(leaf) => leaf.encryption_key.clone(),
        None => return Err(Check::AddOnRule(NOT_A_MEMBER.into()).into()),
    };
    seal(
        ops,
        &TargetedKeys::for_group(env, group)?,
        group.own_leaf(),
        recipient,
        &key,
        authenticated_data,
        data,
        padding,
        rng,
    )
}

/// A targeted message as its recipient reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The sender's leaf.
    pub sender_leaf_index: LeafIndex,
    /// The application data.
    pub application_data: Bytes,
    /// The authenticated data.
    pub authenticated_data: Bytes,
    /// How many zero bytes of padding followed the data.
    pub padding: usize,
}

/// Opens a draft-02 `message` as the member at leaf `recipient`, holding
/// its leaf's `private_key`, with the keys of the message's epoch.
/// `sender_key` returns the signature key of a non-blank leaf in that
/// epoch's tree. The checks run in §7's order. The same message opens
/// again every time; see Replay under the [crate's limits](crate#limits).
///
/// # Errors
///
/// Returns [`Check::GroupId`] for a message for another group,
/// [`Check::FutureEpoch`] or [`Check::PastEpoch`] for another epoch,
/// [`Check::AddOnRule`] for a message to another recipient,
/// [`Check::SenderLeaf`] for a blank sender, [`Check::Signature`] if the signature does not verify,
/// a crypto error if a decryption fails, and a decode error for a
/// malformed plaintext or nonzero padding.
pub fn open(
    ops: &dyn SuiteOps,
    keys: &TargetedKeys,
    recipient: LeafIndex,
    private_key: &HpkePrivateKey,
    message: &TargetedMessage,
    sender_key: impl FnOnce(LeafIndex) -> Option<Bytes>,
) -> Result<Opened> {
    open_revision(
        Revision::Draft02,
        ops,
        keys,
        recipient,
        private_key,
        message,
        sender_key,
    )
}

/// Opens `message` as [`open`] does, as a message of `revision`.
///
/// # Errors
///
/// As for [`open`].
pub fn open_revision(
    revision: Revision,
    ops: &dyn SuiteOps,
    keys: &TargetedKeys,
    recipient: LeafIndex,
    private_key: &HpkePrivateKey,
    message: &TargetedMessage,
    sender_key: impl FnOnce(LeafIndex) -> Option<Bytes>,
) -> Result<Opened> {
    let recipient = recipient.0;
    if message.group_id != keys.group_id {
        return Err(Check::GroupId.into());
    }
    emls::protect::same_epoch(message.epoch, keys.epoch)?;
    if message.recipient_leaf_index != recipient {
        return Err(Check::AddOnRule(NOT_FOR_US.into()).into());
    }
    let (key, nonce) = keys.sender_auth_key_nonce(ops, &message.ciphertext)?;
    let auth = ops.aead_open(
        key.as_bytes(),
        nonce.as_bytes(),
        &keys.sender_auth_aad(recipient)?,
        &message.encrypted_sender_auth_data,
    )?;
    let auth: SenderAuthData = emls_codec::decode_exact(&auth)?;
    let signature_key = sender_key(LeafIndex(auth.sender_leaf_index)).ok_or(Check::SenderLeaf)?;
    let tbs = tbs(
        ops,
        keys,
        recipient,
        &message.authenticated_data,
        auth.sender_leaf_index,
        &auth.kem_output,
        &message.ciphertext,
    )?;
    labeled::verify_with_label(ops, &signature_key, TBS_LABEL, &tbs, &auth.signature)
        .map_err(|_| Check::Signature)?;
    let aad = hpke_aad(revision, message, auth.sender_leaf_index, &auth.kem_output)?;
    let plaintext = ops.hpke_open_psk(
        private_key,
        &HpkeCiphertext {
            kem_output: auth.kem_output,
            ciphertext: message.ciphertext.clone(),
        },
        &hpke_info(revision, recipient, auth.sender_leaf_index)?,
        &aad,
        keys.psk.as_bytes(),
        &keys.psk_id()?,
    )?;
    let mut r = Reader::new(&plaintext);
    let application_data = r.opaque()?.to_vec();
    let padding = r.rest();
    if padding.iter().any(|&b| b != 0) {
        return Err(r.invalid("targeted message padding").into());
    }
    Ok(Opened {
        sender_leaf_index: LeafIndex(auth.sender_leaf_index),
        application_data,
        authenticated_data: message.authenticated_data.clone(),
        padding: padding.len(),
    })
}

/// Opens a targeted message to `group`'s member, as [`open`] does, in the
/// message's epoch: the current one, or a past one the group still keeps
/// (`Policy::past_epochs`), with the sender's signature key as it was in
/// that epoch. The member's current leaf key opens it, so a message sent
/// to a leaf key the member has since replaced cannot be opened: the old
/// key is deleted for forward secrecy. Opening changes nothing, so the
/// same message opens again every time; see Replay under the [crate's
/// limits](crate#limits).
///
/// # Errors
///
/// Returns [`Check::WrongMessageType`] for a message in another wire
/// format, [`Check::FutureEpoch`] or [`Check::PastEpoch`] for an epoch the
/// group does not hold or that has outlived `Policy::past_epoch_max_age`
/// at `env.now` (as a late PrivateMessage would be),
/// [`Error::Forgotten`](emls::Error::Forgotten) for a member that has
/// erased its leaf key with
/// [`Group::forget_later_epochs`](emls::group::Group::forget_later_epochs),
/// and otherwise [`open`]'s errors.
pub fn open_in_group(env: &Env<'_>, group: &Group, message: &MlsMessage) -> Result<Opened> {
    let MlsMessageBody::Other { wire_format, body } = &message.body else {
        return Err(Check::WrongMessageType.into());
    };
    if *wire_format != WIRE_FORMAT {
        return Err(Check::WrongMessageType.into());
    }
    let message: TargetedMessage = emls_codec::decode_exact_with(body, env.registry)?;
    let ops = env.suite(group.state().context().cipher_suite)?;
    if message.group_id != group.state().context().group_id {
        return Err(Check::GroupId.into());
    }
    let epoch = message.epoch;
    open(
        ops,
        &TargetedKeys::for_group_epoch(env, group, epoch)?,
        group.own_leaf(),
        group
            .leaf_private_key()
            .ok_or(emls::error::Error::Forgotten)?,
        &message,
        |leaf| group.signature_key_in(epoch, leaf).map(<[u8]>::to_vec),
    )
}

/// Registers the wire format's body parser with `registry`, so targeted
/// messages decode as `MLSMessage`s.
pub fn register(registry: &mut Registry) {
    registry.register_wire_format(WIRE_FORMAT, |r| TargetedMessage::decode(r).map(|_| ()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use emls_crypto::CryptoProvider;
    use emls_crypto_rustcrypto::RustCryptoProvider;
    use emls_test_vectors::TestRng;

    /// Suite 1's operations.
    fn ops() -> &'static dyn SuiteOps {
        RustCryptoProvider
            .suite(emls::messages::CipherSuite(1))
            .expect("suite 1 is implemented")
    }

    /// A sealed and signed message from leaf 0 to leaf 1 with the given
    /// plaintext, the recipient's key, the sender's signature key and the
    /// epoch keys.
    fn sealed(plaintext: &[u8]) -> (TargetedMessage, HpkePrivateKey, Bytes, TargetedKeys) {
        let rng = &mut TestRng::new(1);
        let keys = TargetedKeys::from_exporter_secret(ops(), b"g", 3, &[7; 32]).expect("derives");
        let (private, public) = ops().kem_derive_key_pair(&[9; 32]).expect("derives");
        let (sig, sig_pub) = ops().signature_key_pair(rng).expect("generates");
        let unsigned =
            seal_plaintext(ops(), &keys, 0, 1, &public, Vec::new(), plaintext, rng).expect("seals");
        let signature = ops()
            .sign(&sig, unsigned.signature_content())
            .expect("signs");
        let message = unsigned.finish(ops(), signature).expect("finishes");
        let MlsMessageBody::Other { body, .. } = message.body else {
            unreachable!("finish builds an add-on body")
        };
        (
            emls_codec::decode_exact(&body).expect("decodes"),
            private,
            sig_pub,
            keys,
        )
    }

    /// The structs the HPKE encryption, the PSK and the sender auth data
    /// are bound to encode as draft-02 §5, §6.2 and §6.3 define them, each
    /// written out here field by field from the draft's text.
    #[test]
    fn bound_structs_encode_as_the_draft_defines() {
        let keys =
            TargetedKeys::from_exporter_secret(ops(), b"gid", 0x0102, &[7; 32]).expect("derives");
        let label = b"MLS 1.0 TargetedMessageData";
        // TargetedMessageContext: label<V>, then TargetedMessageContextData
        // { uint32 recipient_leaf_index; uint32 sender_leaf_index; }.
        let mut info = alloc::vec![27];
        info.extend_from_slice(label);
        info.extend_from_slice(&[0, 0, 0, 5, 0, 0, 0, 9]);
        assert_eq!(hpke_info(Revision::Draft02, 5, 9).expect("encodes"), info);
        // Draft-01's: label<V>, then an empty context<V>.
        let mut info = alloc::vec![27];
        info.extend_from_slice(label);
        info.push(0);
        assert_eq!(hpke_info(Revision::Draft01, 5, 9).expect("encodes"), info);
        // PSKId: group_id<V>, uint64 epoch, label<V>.
        let mut psk_id = alloc::vec![3, b'g', b'i', b'd', 0, 0, 0, 0, 0, 0, 1, 2, 28];
        psk_id.extend_from_slice(b"MLS 1.0 targeted message psk");
        assert_eq!(keys.psk_id().expect("encodes"), psk_id);
        // SenderAuthDataAAD: group_id<V>, uint64 epoch, uint32
        // recipient_leaf_index.
        assert_eq!(
            keys.sender_auth_aad(5).expect("encodes"),
            [3, b'g', b'i', b'd', 0, 0, 0, 0, 0, 0, 1, 2, 0, 0, 0, 5]
        );
        // TargetedMessageTBS: version mls10, wire_format 0x0006,
        // group_id<V>, uint64 epoch, uint32 recipient_leaf_index,
        // authenticated_data<V>, uint32 sender_leaf_index, kem_output<V>,
        // ciphertext_hash<V>.
        let mut expected = alloc::vec![0, 1, 0, 6, 3, b'g', b'i', b'd', 0, 0, 0, 0, 0, 0, 1, 2];
        expected.extend_from_slice(&[0, 0, 0, 5, 2, b'a', b'd', 0, 0, 0, 9, 1, 0xee, 32]);
        expected.extend_from_slice(&ops().hash(b"ct"));
        assert_eq!(
            tbs(ops(), &keys, 5, b"ad", 9, &[0xee], b"ct").expect("encodes"),
            expected
        );
        // TargetedMessageSenderAuthData: uint32 sender_leaf_index,
        // signature<V>, kem_output<V>.
        let auth = SenderAuthData {
            sender_leaf_index: 9,
            signature: alloc::vec![0xaa],
            kem_output: alloc::vec![0xbb, 0xcc],
        };
        assert_eq!(
            auth.to_bytes().expect("encodes"),
            [0, 0, 0, 9, 1, 0xaa, 2, 0xbb, 0xcc]
        );
    }

    /// Padding with a nonzero byte is refused as malformed, and zero
    /// padding is accepted and counted.
    #[test]
    fn nonzero_padding_is_refused() {
        let (m, private, sig_pub, keys) = sealed(&[2, b'h', b'i', 0, 0]);
        let opened = open(ops(), &keys, LeafIndex(1), &private, &m, |_| {
            Some(sig_pub.clone())
        })
        .expect("opens");
        assert_eq!(
            (opened.application_data.as_slice(), opened.padding),
            (&b"hi"[..], 2)
        );
        let (m, private, sig_pub, keys) = sealed(&[2, b'h', b'i', 0, 1]);
        assert!(matches!(
            open(ops(), &keys, LeafIndex(1), &private, &m, |_| Some(
                sig_pub.clone()
            )),
            Err(emls::Error::Decode(_))
        ));
    }

    /// Re-encrypting the sender auth data under another sender index makes
    /// the signature fail: it covers the sender's leaf.
    #[test]
    fn signature_binds_the_sender_leaf() {
        let (mut m, private, sig_pub, keys) = sealed(&[2, b'h', b'i']);
        let (key, nonce) = keys
            .sender_auth_key_nonce(ops(), &m.ciphertext)
            .expect("derives");
        let aad = keys.sender_auth_aad(1).expect("encodes");
        let auth = ops()
            .aead_open(
                key.as_bytes(),
                nonce.as_bytes(),
                &aad,
                &m.encrypted_sender_auth_data,
            )
            .expect("opens");
        let mut auth: SenderAuthData = emls_codec::decode_exact(&auth).expect("decodes");
        auth.sender_leaf_index = 2;
        m.encrypted_sender_auth_data = ops()
            .aead_seal(
                key.as_bytes(),
                nonce.as_bytes(),
                &aad,
                &auth.to_bytes().expect("encodes"),
            )
            .expect("seals");
        assert_eq!(
            open(ops(), &keys, LeafIndex(1), &private, &m, |_| Some(
                sig_pub.clone()
            ))
            .expect_err("refused"),
            emls::Error::Check(Check::Signature)
        );
    }
}

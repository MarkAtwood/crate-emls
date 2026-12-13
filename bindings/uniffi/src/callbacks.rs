//! The interfaces the caller implements (a signer, a change writer) and
//! the built-in signer.

use crate::{CallbackError, EmlsError, Env, suite};
use emls::step::{Resume, Step};
use emls_crypto::{SignaturePrivateKey, SuiteOps};
use std::sync::Arc;

/// Signs content with a member's signature key: the private key may live
/// anywhere, such as the Android Keystore or a remote service.
/// [`KeySigner`] is a built-in implementation holding the key in memory.
///
/// Implementations are called on the thread that called the emls
/// operation, while the group is locked: they must not call into the same
/// group.
///
/// Every signature is verified with the member's key before anything
/// is sent, except for application messages from a signer that reports
/// its public key ([`Self::public_key`]): for those the reported key is
/// compared with the member's key instead, which costs a comparison
/// rather than a verification.
#[uniffi::export(with_foreign)]
pub trait Signer: Send + Sync {
    /// Returns the signature over `content` with the group's signature
    /// scheme. `content` is the complete `SignContent` of RFC 9420 §5.1.2,
    /// label included: sign it as is.
    ///
    /// # Errors
    ///
    /// Returns [`CallbackError::Unavailable`] if the signer cannot sign
    /// now but may later, and the operation fails with
    /// [`EmlsError::SignerUnavailable`]; returns [`CallbackError::Failed`]
    /// if signing fails for good, and the operation fails with
    /// [`EmlsError::SignerFailed`].
    fn sign(&self, content: Vec<u8>) -> Result<Vec<u8>, CallbackError>;

    /// Returns the public key of the key [`Self::sign`] signs with, or
    /// `None` (`null` in Kotlin) if the signer does not report it.
    ///
    /// emls asks for it right after each signature of a message it
    /// sends, so a signer whose key can change, such as a Keystore alias
    /// that is rotated, returns the key of the last signature it made.
    /// UniFFI's foreign traits have no default methods, so every
    /// implementation defines this one; return `None` to have every
    /// signature verified in full.
    ///
    /// For an application message, a reported key is compared with the
    /// member's leaf key and the signature is not verified. A wrong key
    /// is caught at send time, as [`EmlsError::SignerFailed`] with the
    /// group unchanged. A signer that reports the right key and returns a
    /// bad signature is not: the message is sent, and every receiver
    /// refuses it. That loses the message but changes no group state.
    /// Every other signature (proposals, commits, KeyPackages,
    /// GroupInfos) is verified in full whatever the signer reports.
    ///
    /// # Errors
    ///
    /// Returns [`CallbackError::Failed`] if the key cannot be read; the
    /// operation then fails with [`EmlsError::SignerFailed`].
    fn public_key(&self) -> Result<Option<Vec<u8>>, CallbackError>;
}

/// Writes a group's changes to the caller's store, in one transaction.
///
/// emls calls `write` exactly once in every operation that changes a
/// group, after every check has passed and before the change takes effect
/// in memory. If `write` returns normally, the change takes effect and the
/// operation returns its result; if it throws, the group in memory stays
/// as it was, the operation fails with [`EmlsError::StoreFailed`], and any
/// message the operation made is discarded. So memory never runs ahead of
/// the store, and a message is sent only after the state it used (a
/// ratchet key, a staged commit) is durable.
///
/// The write must be atomic: after a crash the store holds all of a
/// change set or none of it. Implementations are called on the thread that
/// called the emls operation, while the group is locked: they must not
/// call into the same group.
#[uniffi::export(with_foreign)]
pub trait ChangeWriter: Send + Sync {
    /// Applies `changes` to the stored parts of `changes.group_id` (see
    /// [`ChangeSet`](crate::ChangeSet) for the order), and stores what
    /// `event` reports that the application needs to keep with it.
    ///
    /// # Errors
    ///
    /// Returns [`CallbackError::AlreadyExists`] if `changes` asks to
    /// [create](crate::ChangeSet::create) a group already stored, and
    /// [`CallbackError::Failed`] (or [`CallbackError::Unavailable`]) if the
    /// write failed; either way nothing was stored.
    fn write(
        &self,
        changes: crate::ChangeSet,
        event: crate::GroupEvent,
    ) -> Result<(), CallbackError>;
}

/// A [`Signer`] holding its private key in memory.
#[derive(uniffi::Object)]
pub struct KeySigner {
    /// The suite's operations, which sign.
    ops: &'static dyn SuiteOps,
    /// The private key.
    key: SignaturePrivateKey,
    /// The public key.
    public: Vec<u8>,
}

impl core::fmt::Debug for KeySigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeySigner")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
impl KeySigner {
    /// Generates a key pair for `cipher_suite`'s signature scheme.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::UnsupportedCipherSuite`] for a suite the
    /// backend lacks, and [`EmlsError::Crypto`] if randomness fails.
    #[uniffi::constructor]
    pub fn generate(cipher_suite: u16) -> Result<Arc<Self>, EmlsError> {
        let ops = suite(cipher_suite)?;
        let (key, public) = ops.signature_key_pair(&mut crate::OsRandom)?;
        Ok(Arc::new(Self { ops, key, public }))
    }

    /// Restores a signer from a key pair that [`Self::private_key`] and
    /// [`Self::signature_key`] returned.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::UnsupportedCipherSuite`] for a suite the
    /// backend lacks, and [`EmlsError::InvalidArgument`] if the keys are
    /// not a pair of the suite's scheme.
    #[uniffi::constructor]
    pub fn from_key_pair(
        cipher_suite: u16,
        private_key: Vec<u8>,
        public_key: Vec<u8>,
    ) -> Result<Arc<Self>, EmlsError> {
        let ops = suite(cipher_suite)?;
        let key = SignaturePrivateKey::from(private_key);
        let probe = b"emls-uniffi key pair check";
        let paired = ops
            .sign(&key, probe)
            .and_then(|sig| ops.verify(&public_key, probe, &sig));
        if paired.is_err() {
            return Err(EmlsError::invalid_argument(
                "the keys are not a signature key pair of the suite",
            ));
        }
        Ok(Arc::new(Self {
            ops,
            key,
            public: public_key,
        }))
    }

    /// Returns the public key, for [`LeafParams::signature_key`](crate::LeafParams::signature_key).
    ///
    /// [`Signer::public_key`] returns the same key, as an optional value
    /// since other signers may not report one.
    pub fn signature_key(&self) -> Vec<u8> {
        self.public.clone()
    }

    /// Returns the private key, for the caller to store securely.
    pub fn private_key(&self) -> Vec<u8> {
        self.key.as_bytes().to_vec()
    }
}

#[uniffi::export]
impl Signer for KeySigner {
    fn sign(&self, content: Vec<u8>) -> Result<Vec<u8>, CallbackError> {
        self.ops
            .sign(&self.key, &content)
            .map_err(|e| CallbackError::Failed {
                reason: e.to_string(),
            })
    }

    /// Returns the public key, so that application messages get the
    /// key comparison instead of a verification.
    fn public_key(&self) -> Result<Option<Vec<u8>>, CallbackError> {
        Ok(Some(self.public.clone()))
    }
}

/// Runs `step` to completion, asking `signer` for each signature.
///
/// # Errors
///
/// Returns [`EmlsError::SignerUnavailable`] or [`EmlsError::SignerFailed`]
/// if the signer fails, and the operation's errors.
pub(crate) fn drive<P: Resume>(
    step: Step<P, P::Output>,
    env: &Env<'_>,
    signer: &dyn Signer,
) -> Result<P::Output, EmlsError> {
    drive_rotating(step, env, signer, None)
}

/// Runs `step` to completion, asking `signer` for each signature, except
/// that a request for the key `rotation` names goes to the signer it
/// pairs with that key: the new key of a signature-key rotation, which
/// signs the new leaf (and a Welcome's GroupInfo) while `signer`, the
/// current key, signs the message that carries the leaf.
///
/// # Errors
///
/// Returns [`EmlsError::SignerUnavailable`] or [`EmlsError::SignerFailed`]
/// if a signer fails, and the operation's errors.
pub(crate) fn drive_rotating<P: Resume>(
    mut step: Step<P, P::Output>,
    env: &Env<'_>,
    signer: &dyn Signer,
    rotation: Option<(&[u8], &dyn Signer)>,
) -> Result<P::Output, EmlsError> {
    loop {
        match step {
            Step::Done(out) => return Ok(out),
            Step::NeedSignature(request, pending) => {
                let chosen = match rotation {
                    Some((key, new)) if key == request.public_key.as_slice() => new,
                    _ => signer,
                };
                let signature = chosen.sign(request.content).map_err(EmlsError::signer)?;
                step = pending.resume(env, &mut crate::OsRandom, signature)?;
            }
        }
    }
}

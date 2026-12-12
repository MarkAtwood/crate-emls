//! Signing as a resumable step.
//!
//! The core never holds or calls a signing key. An operation that needs a
//! signature by the caller's key returns [`Step::NeedSignature`] with the
//! exact bytes to sign and a pending value; the caller signs however it
//! likes (in memory, an HSM, a remote service, asynchronously) and resumes
//! the pending value with the signature. [`drive`] runs the loop for
//! callers with a synchronous [`Signer`].
//!
//! Every signature the caller returns is verified before anything it
//! signed takes effect, with the check receivers will make and the key
//! they will use; a signature that fails is [`Error::Signer`]. The one
//! exception is an application message whose signer reports the key it
//! signed with ([`SignResponse`]): the key is compared with the member's
//! instead, as [`Group::prepare_send`](crate::group::Group::prepare_send)
//! describes.

use crate::{
    env::Env,
    error::{Check, Error, Result},
    tree::TreeError,
};
use alloc::vec::Vec;
use emls_crypto::{CryptoError, RandomSource, SignaturePrivateKey, SuiteOps};

/// A request to sign `content` with the caller's signature key that
/// `public_key` names.
///
/// A member has one signature key at a time, except while it rotates it
/// ([`LeafChange::signature_key`](crate::group::LeafChange::signature_key)):
/// a new leaf is then signed by the new key, and the message that carries
/// it by the old one. `public_key` tells the two apart, so a signer
/// holding both picks the right one ([`Signer::sign_request`],
/// [`Keyring`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignRequest {
    /// The bytes to sign: an encoded `SignContent`, label included
    /// (RFC 9420 §5.1.2).
    pub content: Vec<u8>,
    /// The signature public key the signature must verify with, as
    /// receivers will verify it (RFC 9420 §6.1, §7.3): for a new
    /// LeafNode, KeyPackage or the GroupInfo of a commit's Welcome, the
    /// key of the leaf that signs; for a message a member frames, or a
    /// GroupInfo of the current epoch, its leaf's key in the current
    /// epoch; for an external sender's proposal, the key the group's
    /// `external_senders` lists.
    pub public_key: Vec<u8>,
}

/// A signer's answer to a [`SignRequest`] for content a member sends
/// ([`Group::prepare_send`](crate::group::Group::prepare_send)): the
/// signature and, if the signer reports it, the public key it signed
/// with.
///
/// A signature alone converts into a response that reports no key, which
/// is verified in full. A reported key lets the core check an
/// application message's signer by comparing keys rather than verifying
/// the signature; see `prepare_send` for what that does not catch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignResponse<'k> {
    /// The signature over the request's content.
    pub signature: Vec<u8>,
    /// The public key of the key that made `signature`, as the signer
    /// reports it, or `None` if it does not.
    pub public_key: Option<&'k [u8]>,
}

impl From<Vec<u8>> for SignResponse<'_> {
    fn from(signature: Vec<u8>) -> Self {
        Self {
            signature,
            public_key: None,
        }
    }
}

/// The progress of an operation that may need signatures.
///
/// A dropped `Step` drops its operation: a `NeedSignature` that is never
/// resumed changes nothing, and a `Done` is the operation's only result.
/// Discarding one is therefore warned about:
///
/// ```compile_fail
/// #![deny(unused_must_use)]
/// fn start() -> Result<emls::step::Step<(), ()>, emls::Error> {
///     Ok(emls::step::Step::Done(()))
/// }
/// fn caller() -> Result<(), emls::Error> {
///     start()?;
///     Ok(())
/// }
/// ```
#[derive(Debug)]
#[must_use = "a Step does nothing until it is driven to Done and its result used"]
pub enum Step<P, T> {
    /// Sign the request, then call [`Resume::resume`] on the pending value.
    NeedSignature(SignRequest, P),
    /// The operation is finished.
    Done(T),
}

/// A pending operation waiting for a signature.
pub trait Resume: Sized {
    /// What the operation produces.
    type Output;

    /// Continues the operation with the signature over the last request.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Signer`] if the signature does not verify with the
    /// key receivers will check it with, and otherwise an [`Error`] if the
    /// operation fails after the signature.
    fn resume(
        self,
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        signature: Vec<u8>,
    ) -> Result<Step<Self, Self::Output>>;
}

/// Verifies a signature the caller's signer returned: `check` is the
/// receivers' own check of the signed object, run with the key they will
/// use, and the signature failure it reports becomes [`Error::Signer`].
/// Every place a signature from the caller re-enters the core goes through
/// here, so that a signer holding the wrong key is caught before its
/// signature takes effect, rather than by every receiver.
///
/// # Errors
///
/// Returns [`Error::Signer`] for a signature `check` refuses, and any other
/// error of `check` unchanged.
pub(crate) fn verify_own<T>(check: Result<T>) -> Result<T> {
    check.map_err(|e| match e {
        Error::Check(Check::Signature | Check::GroupInfoSignature | Check::KeyPackageSignature)
        | Error::Tree(TreeError::LeafSignature(_)) => Error::Signer,
        e => e,
    })
}

/// Signs requests synchronously.
pub trait Signer {
    /// Signs `content`.
    ///
    /// # Errors
    ///
    /// Returns a [`CryptoError`] if signing fails:
    /// [`CryptoError::SignerUnavailable`] if it may succeed if retried
    /// later, as when a remote signer times out.
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// Answers `request`: signs its content with the key its
    /// [`public_key`](SignRequest::public_key) names. [`drive`] calls
    /// this. The default signs with [`Self::sign`], whatever key the
    /// request names, which suits a signer with one key; a signer with
    /// several, such as a [`Keyring`] during a key rotation, picks by the
    /// request's key.
    ///
    /// # Errors
    ///
    /// Returns a [`CryptoError`] if signing fails, or if the signer holds
    /// no key for the request.
    fn sign_request(&self, request: &SignRequest) -> Result<Vec<u8>, CryptoError> {
        self.sign(&request.content)
    }

    /// Returns the public key of the key [`Self::sign`] signs with, if
    /// the signer knows it, for a [`SignResponse`]. The default reports
    /// none, and every signature is then verified in full.
    ///
    /// A caller that passes the key on asks for it right after each
    /// signature, so a signer whose key can change, such as a handle to
    /// a key that a hardware module rotates, reports the key of the last
    /// signature it made.
    fn public_key(&self) -> Option<&[u8]> {
        None
    }
}

/// A [`Signer`] holding a private key in memory and using a suite's
/// signature scheme.
pub struct KeySigner<'a> {
    /// The suite whose signature scheme to use.
    pub ops: &'a dyn SuiteOps,
    /// The private key.
    pub key: &'a SignaturePrivateKey,
}

impl core::fmt::Debug for KeySigner<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeySigner(..)")
    }
}

impl Signer for KeySigner<'_> {
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.ops.sign(self.key, content)
    }
}

/// Signers for several signature keys, each named by its public key, as
/// a member rotating its key holds: the current key signs what the member
/// frames in the current epoch, and the new key the new leaf (RFC 9420
/// §7.3) and, after a commit that installs it, a Welcome's GroupInfo
/// (§12.4.3.1). [`Signer::sign_request`] answers each request with the
/// signer of the key it names.
#[derive(Clone, Copy)]
pub struct Keyring<'a> {
    /// Each public key with the signer of its private key. The first is
    /// the one [`Signer::sign`] uses, for content signed without a
    /// request.
    pub signers: &'a [(&'a [u8], &'a dyn Signer)],
}

impl core::fmt::Debug for Keyring<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Keyring({} keys)", self.signers.len())
    }
}

impl Signer for Keyring<'_> {
    /// Signs with the first signer.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] if the keyring is empty, and
    /// the signer's error.
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let (_, signer) = self.signers.first().ok_or(CryptoError::InvalidKey)?;
        signer.sign(content)
    }

    /// Signs with the signer of the request's key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] if no signer holds the key the
    /// request names, and the signer's error.
    fn sign_request(&self, request: &SignRequest) -> Result<Vec<u8>, CryptoError> {
        let (_, signer) = self
            .signers
            .iter()
            .find(|(key, _)| *key == request.public_key.as_slice())
            .ok_or(CryptoError::InvalidKey)?;
        signer.sign_request(request)
    }

    // `public_key` keeps its default, reporting none: the keyring does
    // not know which of its keys a caller's next request names, and a
    // key reported wrongly would refuse a good application message.
}

/// Runs `step` to completion, answering each signature request with
/// `signer`'s [`Signer::sign_request`].
///
/// # Errors
///
/// Returns the operation's error, including [`Error::Signer`] for a
/// signature that does not verify, or [`Error::Crypto`] if signing fails.
pub fn drive<P: Resume>(
    mut step: Step<P, P::Output>,
    env: &Env<'_>,
    rng: &mut dyn RandomSource,
    signer: &dyn Signer,
) -> Result<P::Output> {
    loop {
        match step {
            Step::Done(out) => return Ok(out),
            Step::NeedSignature(req, pending) => {
                let signature = signer.sign_request(&req).map_err(Error::Crypto)?;
                step = pending.resume(env, rng, signature)?;
            }
        }
    }
}

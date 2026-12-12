//! The labeled operations RFC 9420 builds from the suite primitives
//! (§5.1.2, §5.1.3, §5.2, §8, §9).
//!
//! Every label is prefixed with `"MLS 1.0 "` except in [`ref_hash`], whose
//! labels are used as given.

use crate::{CryptoError, HpkeCiphertext, HpkePrivateKey, RandomSource, Secret, SuiteOps};
use alloc::vec::Vec;
use emls_codec::{EncodeError, Writer};

/// The prefix RFC 9420 puts on every label.
pub const LABEL_PREFIX: &[u8] = b"MLS 1.0 ";

/// Encodes `struct { opaque label<V> = "MLS 1.0 " + label; opaque b<V>; }`,
/// the shape shared by `SignContent` and `EncryptContext`.
fn labeled_pair(label: &[u8], b: &[u8]) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new();
    w.vector(|w| {
        w.bytes(LABEL_PREFIX);
        w.bytes(label);
        Ok(())
    })?;
    w.opaque(b)?;
    Ok(w.into_bytes())
}

/// Maps an encoding failure of a labeled structure to a crypto error: the
/// only way to fail is an input longer than an MLS vector can hold.
fn too_long(_: EncodeError) -> CryptoError {
    CryptoError::InvalidLength
}

/// `ExpandWithLabel(Secret, Label, Context, Length)` (§8).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `len` does not fit in a
/// `uint16` or exceeds what the KDF can produce, or if `label` or `context`
/// is too long to encode.
pub fn expand_with_label(
    ops: &dyn SuiteOps,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Secret, CryptoError> {
    let len16 = u16::try_from(len).map_err(|_| CryptoError::InvalidLength)?;
    let mut w = Writer::new();
    w.u16(len16);
    w.bytes(&labeled_pair(label, context).map_err(too_long)?);
    ops.kdf_expand(secret, w.as_bytes(), len)
}

/// `DeriveSecret(Secret, Label)` (§8): `ExpandWithLabel` with an empty
/// context and length `Nh`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `secret` is not a valid PRK
/// for the suite's KDF.
pub fn derive_secret(
    ops: &dyn SuiteOps,
    secret: &[u8],
    label: &[u8],
) -> Result<Secret, CryptoError> {
    expand_with_label(ops, secret, label, &[], ops.hash_len())
}

/// `DeriveTreeSecret(Secret, Label, Generation, Length)` (§9).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] under the same conditions as
/// [`expand_with_label`].
pub fn derive_tree_secret(
    ops: &dyn SuiteOps,
    secret: &[u8],
    label: &[u8],
    generation: u32,
    len: usize,
) -> Result<Secret, CryptoError> {
    expand_with_label(ops, secret, label, &generation.to_be_bytes(), len)
}

/// `SignWithLabel(SignatureKey, Label, Content)` returns the bytes to sign:
/// the encoded `SignContent` (§5.1.2).
///
/// The core hands these bytes to the caller's signer rather than signing
/// them itself.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `content` is too long to
/// encode.
pub fn sign_content(label: &[u8], content: &[u8]) -> Result<Vec<u8>, CryptoError> {
    labeled_pair(label, content).map_err(too_long)
}

/// `VerifyWithLabel(VerificationKey, Label, Content, SignatureValue)`
/// (§5.1.2).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSignature`] if the signature does not
/// verify, and [`CryptoError::InvalidKey`] for a malformed key.
pub fn verify_with_label(
    ops: &dyn SuiteOps,
    public_key: &[u8],
    label: &[u8],
    content: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    ops.verify(public_key, &sign_content(label, content)?, signature)
}

/// `EncryptWithLabel(PublicKey, Label, Context, Plaintext)` (§5.1.3).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidKey`] for a malformed public key and
/// [`CryptoError::Randomness`] if `rng` fails.
pub fn encrypt_with_label(
    ops: &dyn SuiteOps,
    public_key: &[u8],
    label: &[u8],
    context: &[u8],
    plaintext: &[u8],
    rng: &mut dyn RandomSource,
) -> Result<HpkeCiphertext, CryptoError> {
    ops.hpke_seal(
        public_key,
        &encrypt_info(label, context)?,
        &[],
        plaintext,
        rng,
    )
}

/// Returns the HPKE `info` that [`encrypt_with_label`] seals under for
/// `label` and `context`, so that a caller encrypting to many recipients
/// with one context, as a Welcome does, builds it once and passes it to
/// [`SuiteOps::hpke_seal`] with an empty `aad`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `label` or `context` is too
/// long to encode.
pub fn encrypt_info(label: &[u8], context: &[u8]) -> Result<Vec<u8>, CryptoError> {
    labeled_pair(label, context).map_err(too_long)
}

/// `DecryptWithLabel(PrivateKey, Label, Context, KEMOutput, Ciphertext)`
/// (§5.1.3).
///
/// # Errors
///
/// Returns [`CryptoError::HpkeOpen`] if decryption fails.
pub fn decrypt_with_label(
    ops: &dyn SuiteOps,
    private_key: &HpkePrivateKey,
    label: &[u8],
    context: &[u8],
    ciphertext: &HpkeCiphertext,
) -> Result<Vec<u8>, CryptoError> {
    let info = labeled_pair(label, context).map_err(too_long)?;
    ops.hpke_open(private_key, ciphertext, &info, &[])
}

/// `DecryptWithLabel` as [`decrypt_with_label`], for a private key whose
/// public key the caller holds: the backend may use `public_key` rather
/// than derive it (see [`SuiteOps::hpke_open_with_public_key`]).
///
/// # Errors
///
/// Returns [`CryptoError::HpkeOpen`] if decryption fails, as it does when
/// `public_key` is not `private_key`'s.
pub fn decrypt_with_key_pair(
    ops: &dyn SuiteOps,
    private_key: &HpkePrivateKey,
    public_key: &[u8],
    label: &[u8],
    context: &[u8],
    ciphertext: &HpkeCiphertext,
) -> Result<Vec<u8>, CryptoError> {
    let info = labeled_pair(label, context).map_err(too_long)?;
    ops.hpke_open_with_public_key(private_key, public_key, ciphertext, &info, &[])
}

/// `RefHash(label, value)` (§5.2): the hash of
/// `struct { opaque label<V>; opaque value<V>; }`, with `label` used as
/// given (it already contains the `"MLS 1.0 "` prefix).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if `value` is too long to encode.
pub fn ref_hash(ops: &dyn SuiteOps, label: &[u8], value: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut w = Writer::new();
    w.opaque(label).map_err(too_long)?;
    w.opaque(value).map_err(too_long)?;
    Ok(ops.hash(w.as_bytes()))
}

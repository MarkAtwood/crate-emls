//! The Safe Application Interface's labeled operations (§4.1-§4.3):
//! HPKE encryption and signatures domain-separated by component, so a
//! component's ciphertexts and signatures are valid only for it.
//!
//! Each operation is RFC 9420's labeled operation (§5.1.2, §5.1.3) with
//! the encoded `ComponentOperationLabel` as its label, so the HPKE info and
//! the signed content carry `"MLS 1.0 "` followed by that encoding.
//! Signing returns the content to sign, as the core does: the caller's
//! signer signs it.

use alloc::vec::Vec;
use emls_codec::{EncodeError, Writer};
use emls_crypto::{CryptoError, HpkeCiphertext, HpkePrivateKey, RandomSource, SuiteOps, labeled};

use crate::ComponentId;

/// The `base_label` of every `ComponentOperationLabel` (§4.1).
pub const BASE_LABEL: &[u8] = b"MLS Component";

/// Encodes `ComponentOperationLabel` (§4.1) for `component_id` and
/// `label`.
///
/// # Errors
///
/// Returns an [`EncodeError`] if `label` is too long for an MLS vector.
pub fn component_operation_label(
    component_id: ComponentId,
    label: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new();
    w.opaque(BASE_LABEL)?;
    w.u16(component_id.0);
    w.opaque(label)?;
    Ok(w.into_bytes())
}

/// Maps a label too long to encode to a crypto error.
fn too_long(_: EncodeError) -> CryptoError {
    CryptoError::InvalidLength
}

/// `SafeEncryptWithLabel(PublicKey, ComponentID, Label, Context,
/// Plaintext)` (§4.2).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] for a label too long to encode,
/// [`CryptoError::InvalidKey`] for a malformed public key and
/// [`CryptoError::Randomness`] if `rng` fails.
pub fn safe_encrypt_with_label(
    ops: &dyn SuiteOps,
    public_key: &[u8],
    component_id: ComponentId,
    label: &[u8],
    context: &[u8],
    plaintext: &[u8],
    rng: &mut dyn RandomSource,
) -> Result<HpkeCiphertext, CryptoError> {
    let label = component_operation_label(component_id, label).map_err(too_long)?;
    labeled::encrypt_with_label(ops, public_key, &label, context, plaintext, rng)
}

/// `SafeDecryptWithLabel(PrivateKey, ComponentID, Label, Context,
/// KEMOutput, Ciphertext)` (§4.2). `component_id` must be the decrypting
/// component's own.
///
/// # Errors
///
/// Returns [`CryptoError::HpkeOpen`] if the ciphertext was not made for
/// this key, component, label and context, and
/// [`CryptoError::InvalidLength`] for a label too long to encode.
pub fn safe_decrypt_with_label(
    ops: &dyn SuiteOps,
    private_key: &HpkePrivateKey,
    component_id: ComponentId,
    label: &[u8],
    context: &[u8],
    ciphertext: &HpkeCiphertext,
) -> Result<Vec<u8>, CryptoError> {
    let label = component_operation_label(component_id, label).map_err(too_long)?;
    labeled::decrypt_with_label(ops, private_key, &label, context, ciphertext)
}

/// The content `SafeSignWithLabel(SignatureKey, ComponentID, Label,
/// Content)` signs (§4.3): the caller's signer signs it with the member's
/// signature key. `component_id` must be the signing component's own.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if the label or content is too
/// long to encode.
pub fn safe_sign_content(
    component_id: ComponentId,
    label: &[u8],
    content: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let label = component_operation_label(component_id, label).map_err(too_long)?;
    labeled::sign_content(&label, content)
}

/// `SafeVerifyWithLabel(VerificationKey, ComponentID, Label, Content,
/// SignatureValue)` (§4.3).
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSignature`] if the signature was not made
/// over this content for this component and label,
/// [`CryptoError::InvalidKey`] for a malformed key, and
/// [`CryptoError::InvalidLength`] for a label or content too long to
/// encode.
pub fn safe_verify_with_label(
    ops: &dyn SuiteOps,
    public_key: &[u8],
    component_id: ComponentId,
    label: &[u8],
    content: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    ops.verify(
        public_key,
        &safe_sign_content(component_id, label, content)?,
        signature,
    )
}

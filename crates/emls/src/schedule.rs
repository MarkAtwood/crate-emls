//! The key schedule (RFC 9420 §8): from the previous epoch's init secret, a
//! commit secret, PSKs and the new group context to the new epoch's
//! secrets.
//!
//! Everything here is a pure function of its inputs. Which secrets are kept,
//! and for how long, is decided by the group state, not here.

use crate::messages::PreSharedKeyId;
use alloc::vec::Vec;
use emls_codec::{Encode, Writer};
use emls_crypto::{
    CryptoError, HpkePrivateKey, Secret, SuiteOps,
    labeled::{derive_secret, expand_with_label},
};

/// The secrets derived for one epoch.
///
/// `Debug` prints only the field names: every field is secret.
#[derive(Clone, PartialEq, Eq)]
pub struct EpochSecrets {
    /// The joiner secret, which a Welcome conveys to new members.
    pub joiner_secret: Secret,
    /// The welcome secret, from which the Welcome's GroupInfo key derives.
    pub welcome_secret: Secret,
    /// The init secret for the next epoch.
    pub init_secret: Secret,
    /// The key for encrypting `SenderData`.
    pub sender_data_secret: Secret,
    /// The root of the secret tree.
    pub encryption_secret: Secret,
    /// The root of `MLS-Exporter`.
    pub exporter_secret: Secret,
    /// The value members compare to authenticate the epoch.
    pub epoch_authenticator: Secret,
    /// The seed of the epoch's external-commit key pair.
    pub external_secret: Secret,
    /// The key for the confirmation tag.
    pub confirmation_key: Secret,
    /// The key for membership tags.
    pub membership_key: Secret,
    /// The resumption PSK of the epoch.
    pub resumption_psk: Secret,
    /// The root of the epoch's exporter tree (draft-ietf-mls-extensions
    /// §4.4).
    pub application_export_secret: Secret,
}

impl core::fmt::Debug for EpochSecrets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EpochSecrets(..)")
    }
}

/// Returns `Nh` zero bytes, the key schedule's stand-in for an absent
/// commit or PSK secret.
#[must_use]
pub fn zero_secret(ops: &dyn SuiteOps) -> Vec<u8> {
    alloc::vec![0; ops.hash_len()]
}

/// Computes the joiner secret from the previous init secret, the commit
/// secret and the encoded new group context (§8, the first two steps).
///
/// # Errors
///
/// Returns a [`CryptoError`] if a KDF step rejects its input.
pub fn joiner_secret(
    ops: &dyn SuiteOps,
    prev_init_secret: &[u8],
    commit_secret: &[u8],
    group_context: &[u8],
) -> Result<Secret, CryptoError> {
    let prk = ops.kdf_extract(prev_init_secret, commit_secret);
    expand_with_label(
        ops,
        prk.as_bytes(),
        b"joiner",
        group_context,
        ops.hash_len(),
    )
}

/// Derives an epoch's secrets from its joiner secret, PSK secret and encoded
/// group context (§8, from the joiner secret on). This is also the entry
/// point for a member joining by Welcome, which receives the joiner secret.
///
/// # Errors
///
/// Returns a [`CryptoError`] if a KDF step rejects its input.
pub fn from_joiner(
    ops: &dyn SuiteOps,
    joiner_secret: Secret,
    psk_secret: &[u8],
    group_context: &[u8],
) -> Result<EpochSecrets, CryptoError> {
    let member_prk = ops.kdf_extract(joiner_secret.as_bytes(), psk_secret);
    let welcome_secret = derive_secret(ops, member_prk.as_bytes(), b"welcome")?;
    let epoch_secret = expand_with_label(
        ops,
        member_prk.as_bytes(),
        b"epoch",
        group_context,
        ops.hash_len(),
    )?;
    from_epoch_secret(ops, joiner_secret, welcome_secret, &epoch_secret)
}

/// Derives the secrets of an epoch from its epoch secret (§8). A group
/// creator starts epoch 0 from a random epoch secret (§11), with no joiner
/// or welcome secret: those are passed as given.
///
/// # Errors
///
/// Returns a [`CryptoError`] if a KDF step rejects its input.
pub fn from_epoch_secret(
    ops: &dyn SuiteOps,
    joiner_secret: Secret,
    welcome_secret: Secret,
    epoch_secret: &Secret,
) -> Result<EpochSecrets, CryptoError> {
    let e = epoch_secret.as_bytes();
    Ok(EpochSecrets {
        joiner_secret,
        welcome_secret,
        init_secret: derive_secret(ops, e, b"init")?,
        sender_data_secret: derive_secret(ops, e, b"sender data")?,
        encryption_secret: derive_secret(ops, e, b"encryption")?,
        exporter_secret: derive_secret(ops, e, b"exporter")?,
        epoch_authenticator: derive_secret(ops, e, b"authentication")?,
        external_secret: derive_secret(ops, e, b"external")?,
        confirmation_key: derive_secret(ops, e, b"confirm")?,
        membership_key: derive_secret(ops, e, b"membership")?,
        resumption_psk: derive_secret(ops, e, b"resumption")?,
        application_export_secret: derive_secret(ops, e, b"application_export")?,
    })
}

/// Derives the welcome secret from the joiner and PSK secrets (§8). A new
/// member needs it to decrypt the GroupInfo before it knows the group
/// context, so it is available apart from [`from_joiner`].
///
/// # Errors
///
/// Returns a [`CryptoError`] if a KDF step rejects its input.
pub fn welcome_secret(
    ops: &dyn SuiteOps,
    joiner_secret: &[u8],
    psk_secret: &[u8],
) -> Result<Secret, CryptoError> {
    let member_prk = ops.kdf_extract(joiner_secret, psk_secret);
    derive_secret(ops, member_prk.as_bytes(), b"welcome")
}

/// Derives an epoch's secrets from the previous init secret (§8).
///
/// # Errors
///
/// Returns a [`CryptoError`] if a KDF step rejects its input.
pub fn derive_epoch(
    ops: &dyn SuiteOps,
    prev_init_secret: &[u8],
    commit_secret: &[u8],
    psk_secret: &[u8],
    group_context: &[u8],
) -> Result<EpochSecrets, CryptoError> {
    let joiner = joiner_secret(ops, prev_init_secret, commit_secret, group_context)?;
    from_joiner(ops, joiner, psk_secret, group_context)
}

/// The key and nonce that encrypt a Welcome's GroupInfo (§12.4.3.1).
///
/// # Errors
///
/// Returns a [`CryptoError`] if a KDF step rejects its input.
pub fn welcome_key_nonce(
    ops: &dyn SuiteOps,
    welcome_secret: &[u8],
) -> Result<(Secret, Secret), CryptoError> {
    Ok((
        expand_with_label(ops, welcome_secret, b"key", &[], ops.aead_key_len())?,
        expand_with_label(ops, welcome_secret, b"nonce", &[], ops.aead_nonce_len())?,
    ))
}

/// `MLS-Exporter(Label, Context, Length)` (§8.5).
///
/// # Errors
///
/// Returns a [`CryptoError`] if `len` is too large for the KDF.
pub fn export(
    ops: &dyn SuiteOps,
    exporter_secret: &[u8],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Secret, CryptoError> {
    let derived = derive_secret(ops, exporter_secret, label)?;
    expand_with_label(
        ops,
        derived.as_bytes(),
        b"exported",
        &ops.hash(context),
        len,
    )
}

/// The epoch's external-commit key pair: `KEM.DeriveKeyPair(external_secret)`
/// (§8.3). Returns the private key and the encoded public key.
///
/// # Errors
///
/// Returns a [`CryptoError`] if the KEM cannot derive a key pair.
pub fn external_key_pair(
    ops: &dyn SuiteOps,
    external_secret: &[u8],
) -> Result<(HpkePrivateKey, Vec<u8>), CryptoError> {
    ops.kem_derive_key_pair(external_secret)
}

/// Combines the PSKs injected into an epoch into the `psk_secret` (§8.4).
/// With no PSKs, the result is `Nh` zero bytes.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if there are more than 65535
/// PSKs or a PSK identity is too long to encode, or another
/// [`CryptoError`] if a KDF step rejects its input.
pub fn psk_secret(
    ops: &dyn SuiteOps,
    psks: &[(PreSharedKeyId, &[u8])],
) -> Result<Secret, CryptoError> {
    let zero = zero_secret(ops);
    let count = u16::try_from(psks.len()).map_err(|_| CryptoError::InvalidLength)?;
    let mut secret = Secret::new(zero.clone());
    for (index, (id, psk)) in (0u16..).zip(psks) {
        let mut label = Writer::new();
        id.encode(&mut label)
            .map_err(|_| CryptoError::InvalidLength)?;
        label.u16(index);
        label.u16(count);
        let extracted = ops.kdf_extract(&zero, psk);
        let input = expand_with_label(
            ops,
            extracted.as_bytes(),
            b"derived psk",
            label.as_bytes(),
            ops.hash_len(),
        )?;
        secret = ops.kdf_extract(input.as_bytes(), secret.as_bytes());
    }
    Ok(secret)
}

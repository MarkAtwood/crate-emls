//! GroupInfo signing and Welcome construction and opening
//! (RFC 9420 §12.4.3).
//!
//! Opening a Welcome is split where the caller's input is needed:
//! [`decrypt_group_secrets`] reveals the PSKs the joiner must supply, and
//! [`decrypt_group_info`] then needs the PSK secret. Nothing here consumes
//! the KeyPackage or stores anything; the join operation does that once the
//! whole Welcome, tree included, has validated.

use crate::messages::KeyPackageRef;
use crate::{
    error::{Check, Error, Result},
    messages::{Bytes, CipherSuite, EncryptedGroupSecrets, GroupInfo, GroupSecrets, Welcome},
    schedule::{self, EpochSecrets},
};
use alloc::vec::Vec;
use emls_codec::{Encode, decode_exact};
use emls_crypto::{HpkePrivateKey, RandomSource, Secret, SuiteOps, labeled};

/// The label of a GroupInfo signature (§12.4.3).
pub const GROUP_INFO_LABEL: &[u8] = b"GroupInfoTBS";
/// The label of `EncryptWithLabel` for group secrets (§12.4.3.1).
const WELCOME_LABEL: &[u8] = b"Welcome";

/// Returns the bytes the signer signs for `group_info`.
///
/// # Errors
///
/// Returns [`Error::Encode`] or [`Error::Crypto`] if the GroupInfo is too
/// large to encode.
pub fn group_info_signature_content(group_info: &GroupInfo) -> Result<Vec<u8>> {
    Ok(labeled::sign_content(GROUP_INFO_LABEL, &group_info.tbs()?)?)
}

/// Verifies a GroupInfo's signature with its signer's signature key.
///
/// # Errors
///
/// Returns [`Check::GroupInfoSignature`] if the signature does not verify.
pub fn verify_group_info_signature(
    ops: &dyn SuiteOps,
    group_info: &GroupInfo,
    signature_key: &[u8],
) -> Result<()> {
    labeled::verify_with_label(
        ops,
        signature_key,
        GROUP_INFO_LABEL,
        &group_info.tbs()?,
        &group_info.signature,
    )
    .map_err(|_| Check::GroupInfoSignature.into())
}

/// One new member a Welcome is for.
#[derive(Debug, Clone, Copy)]
pub struct Recipient<'a> {
    /// The reference of the KeyPackage that added it.
    pub key_package_ref: &'a [u8],
    /// The KeyPackage's init key.
    pub init_key: &'a [u8],
    /// The secrets for it, including its path secret if any.
    pub secrets: &'a GroupSecrets,
}

/// Builds a Welcome: encrypts the signed GroupInfo under the welcome secret
/// and each recipient's group secrets under its init key.
///
/// # Errors
///
/// Returns [`Error::Crypto`] if an init key is malformed or `rng` fails.
pub fn build_welcome(
    ops: &dyn SuiteOps,
    welcome_secret: &[u8],
    group_info: &GroupInfo,
    recipients: &[Recipient<'_>],
    rng: &mut dyn RandomSource,
) -> Result<Welcome> {
    let encrypted_group_info = encrypt_group_info(ops, welcome_secret, group_info)?;
    let info = labeled::encrypt_info(WELCOME_LABEL, &encrypted_group_info)?;
    let secrets = recipients
        .iter()
        .map(|r| encrypt_group_secrets(ops, r, &info, rng))
        .collect::<Result<_>>()?;
    Ok(Welcome {
        cipher_suite: group_info.group_context.cipher_suite,
        secrets,
        encrypted_group_info,
    })
}

/// Builds one Welcome per recipient, in the order of `recipients`, each
/// holding only that recipient's group secrets, so that no joiner learns
/// who else joins or receives the others' secrets. The GroupInfo is
/// encrypted once, and every Welcome carries the same encryption of it.
/// RFC 9420 §12.4.3.1 leaves the choice to the committer: "one Welcome
/// that is encrypted for all new members, a different Welcome for each
/// new member, or Welcome messages for batches of new members".
///
/// # Errors
///
/// Returns [`Error::Crypto`] if an init key is malformed or `rng` fails.
pub fn build_welcomes(
    ops: &dyn SuiteOps,
    welcome_secret: &[u8],
    group_info: &GroupInfo,
    recipients: &[Recipient<'_>],
    rng: &mut dyn RandomSource,
) -> Result<Vec<Welcome>> {
    let encrypted_group_info = encrypt_group_info(ops, welcome_secret, group_info)?;
    let info = labeled::encrypt_info(WELCOME_LABEL, &encrypted_group_info)?;
    recipients
        .iter()
        .map(|r| {
            Ok(Welcome {
                cipher_suite: group_info.group_context.cipher_suite,
                secrets: alloc::vec![encrypt_group_secrets(ops, r, &info, rng)?],
                encrypted_group_info: encrypted_group_info.clone(),
            })
        })
        .collect()
}

/// Encrypts the signed GroupInfo under the welcome secret (§12.4.3.1).
///
/// # Errors
///
/// Returns [`Error::Crypto`] if the AEAD fails, or [`Error::Encode`] if
/// the GroupInfo is too large to encode.
fn encrypt_group_info(
    ops: &dyn SuiteOps,
    welcome_secret: &[u8],
    group_info: &GroupInfo,
) -> Result<Bytes> {
    let (key, nonce) = schedule::welcome_key_nonce(ops, welcome_secret)?;
    Ok(ops.aead_seal(
        key.as_bytes(),
        nonce.as_bytes(),
        &[],
        &group_info.to_bytes()?,
    )?)
}

/// Encrypts `recipient`'s group secrets to its init key, bound to the
/// Welcome's `encrypted_group_info` (§12.4.3.1): `info` is
/// `EncryptWithLabel`'s HPKE info for the Welcome label and that context,
/// built once for all recipients.
///
/// # Errors
///
/// Returns [`Error::Crypto`] if the init key is malformed or `rng` fails.
fn encrypt_group_secrets(
    ops: &dyn SuiteOps,
    recipient: &Recipient<'_>,
    info: &[u8],
    rng: &mut dyn RandomSource,
) -> Result<EncryptedGroupSecrets> {
    Ok(EncryptedGroupSecrets {
        new_member: KeyPackageRef(recipient.key_package_ref.to_vec()),
        encrypted_group_secrets: ops.hpke_seal(
            recipient.init_key,
            info,
            &[],
            &recipient.secrets.to_bytes()?,
            rng,
        )?,
    })
}

/// Finds the entry for `key_package_ref` in a Welcome and decrypts it with
/// the KeyPackage's init private key.
///
/// # Errors
///
/// Returns [`Check::WelcomeSuite`] if the Welcome's suite is not
/// `suite`, [`Check::WelcomeNotForUs`] if no entry names the KeyPackage,
/// [`Error::Crypto`] if decryption fails and [`Error::Decode`] if the
/// secrets are malformed.
pub fn decrypt_group_secrets(
    ops: &dyn SuiteOps,
    welcome: &Welcome,
    suite: CipherSuite,
    key_package_ref: &[u8],
    init_private: &HpkePrivateKey,
) -> Result<GroupSecrets> {
    if welcome.cipher_suite != suite {
        return Err(Check::WelcomeSuite.into());
    }
    let entry = welcome
        .secrets
        .iter()
        .find(|s| *s.new_member == *key_package_ref)
        .ok_or(Check::WelcomeNotForUs)?;
    let plaintext = labeled::decrypt_with_label(
        ops,
        init_private,
        WELCOME_LABEL,
        &welcome.encrypted_group_info,
        &entry.encrypted_group_secrets,
    )?;
    Ok(decode_exact(&plaintext)?)
}

/// Decrypts a Welcome's GroupInfo with the welcome secret derived from the
/// joiner secret and the PSK secret.
///
/// # Errors
///
/// Returns [`Error::Crypto`] if decryption fails and [`Error::Decode`] if
/// the GroupInfo is malformed.
pub fn decrypt_group_info(
    ops: &dyn SuiteOps,
    welcome: &Welcome,
    joiner_secret: &[u8],
    psk_secret: &[u8],
) -> Result<GroupInfo> {
    let welcome_secret = schedule::welcome_secret(ops, joiner_secret, psk_secret)?;
    let (key, nonce) = schedule::welcome_key_nonce(ops, welcome_secret.as_bytes())?;
    let plaintext = ops.aead_open(
        key.as_bytes(),
        nonce.as_bytes(),
        &[],
        &welcome.encrypted_group_info,
    )?;
    Ok(decode_exact(&plaintext)?)
}

/// Derives the epoch's secrets from the joiner and PSK secrets and the
/// GroupInfo's group context, and checks the GroupInfo's confirmation tag
/// against them.
///
/// # Errors
///
/// Returns [`Check::ConfirmationTag`] if the tag does not match.
pub fn confirm_group_info(
    ops: &dyn SuiteOps,
    group_info: &GroupInfo,
    joiner_secret: &[u8],
    psk_secret: &[u8],
) -> Result<EpochSecrets> {
    let context = group_info.group_context.to_bytes()?;
    let secrets = schedule::from_joiner(
        ops,
        Secret::new(joiner_secret.to_vec()),
        psk_secret,
        &context,
    )?;
    let want = ops.mac(
        secrets.confirmation_key.as_bytes(),
        &group_info.group_context.confirmed_transcript_hash,
    );
    if bool::from(subtle::ConstantTimeEq::ct_eq(
        want.as_slice(),
        group_info.confirmation_tag.as_slice(),
    )) {
        Ok(secrets)
    } else {
        Err(Error::Check(Check::ConfirmationTag))
    }
}

/// The GroupInfo-related result of opening a Welcome, before the ratchet
/// tree is checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedWelcome {
    /// The decrypted group secrets.
    pub group_secrets: GroupSecrets,
    /// The decrypted GroupInfo; its signature is not yet verified, because
    /// the signer's key is in the ratchet tree.
    pub group_info: GroupInfo,
    /// The new epoch's secrets; the confirmation tag has been checked.
    pub epoch_secrets: EpochSecrets,
}

/// Decrypts a Welcome and checks its confirmation tag, given the PSK
/// secret for the PSKs the group secrets name (all-zero when there are
/// none; see [`crate::schedule::psk_secret`]). `psk_secret` is called with
/// the decrypted group secrets.
///
/// # Errors
///
/// Returns the errors of [`decrypt_group_secrets`],
/// [`decrypt_group_info`] and [`confirm_group_info`], and those of
/// `psk_secret`.
pub fn open_welcome(
    ops: &dyn SuiteOps,
    welcome: &Welcome,
    suite: CipherSuite,
    key_package_ref: &[u8],
    init_private: &HpkePrivateKey,
    psk_secret: impl FnOnce(&GroupSecrets) -> Result<Bytes>,
) -> Result<OpenedWelcome> {
    let group_secrets = decrypt_group_secrets(ops, welcome, suite, key_package_ref, init_private)?;
    let psk = psk_secret(&group_secrets)?;
    let group_info = decrypt_group_info(ops, welcome, &group_secrets.joiner_secret, &psk)?;
    if group_info.group_context.cipher_suite != suite {
        return Err(Check::WelcomeSuite.into());
    }
    let epoch_secrets = confirm_group_info(ops, &group_info, &group_secrets.joiner_secret, &psk)?;
    Ok(OpenedWelcome {
        group_secrets,
        group_info,
        epoch_secrets,
    })
}

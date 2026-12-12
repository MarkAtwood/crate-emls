//! GREASE values (RFC 9420 §13.5): reserved code points a sender puts in
//! the fields receivers must ignore unknown values in, so that a receiver
//! that wrongly refuses them fails early and visibly.
//!
//! Nothing in emls adds them on its own, so outputs stay reproducible for
//! tests and vectors. A caller that wants them applies these helpers to
//! the capabilities and extensions it passes in: [`capabilities`] and
//! [`leaf_extension`] for a KeyPackage's leaf or a [`LeafChange`],
//! [`key_package_extension`] for a KeyPackage's own extensions, and
//! [`extension`] for a GroupInfo's, passed in
//! [`CommitOptions::group_info_extensions`] or to
//! [`Group::frame_group_info_with`]. [`value`] draws one for an add-on's
//! fields.
//!
//! GREASE values are never sent where an unknown value makes a receiver
//! refuse the message: proposal types, credential types, and GroupContext
//! extensions (§13.5), nor anywhere else §13.5 does not list, such as
//! inside a `required_capabilities` or `external_senders` extension. emls
//! refuses, with [`Check::GreaseValue`](crate::Check::GreaseValue), to
//! sign a leaf, proposal or group that carries one there, and never counts a GREASE
//! value in a client's own capabilities as something it supports.
//!
//! [`LeafChange`]: crate::group::LeafChange
//! [`CommitOptions::group_info_extensions`]: crate::group::CommitOptions::group_info_extensions
//! [`Group::frame_group_info_with`]: crate::group::Group::frame_group_info_with

use crate::messages::{
    Capabilities, CipherSuite, Credential, CredentialType, Extension, ExtensionType, Extensions,
    ProposalType, RequiredCapabilities,
};
use crate::registry::Registry;
use alloc::vec::Vec;
use emls_codec::{Decode, DecodeError, Reader};
use emls_crypto::{CryptoError, RandomSource};

/// The values reserved for GREASE in every MLS registry (§13.5, §17).
pub const VALUES: [u16; 15] = [
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA,
];

/// Returns whether `value` is reserved for GREASE.
#[must_use]
pub fn is_grease(value: u16) -> bool {
    VALUES.contains(&value)
}

/// Returns whether a group context's `extensions`, or a
/// GroupContextExtensions proposal's, carry a GREASE value where RFC 9420
/// §13.5 lets none appear: as an extension type ("GREASE values MUST NOT
/// be sent in ... GroupContext.extensions"), or inside the body of an
/// extension emls knows, since GREASE values "MUST only appear in the
/// fields listed": in one of `required_capabilities`' lists, or as the
/// type of an `external_senders` entry's credential (a
/// `Credential.credential_type`). `registry` parses the bodies of add-on
/// credential types before a GREASE one.
///
/// A body that does not decode holds no value this can find; whoever
/// checks that body refuses it.
pub(crate) fn in_context_extensions(extensions: &Extensions, registry: &Registry) -> bool {
    if extensions.types().any(|t| is_grease(t.0)) {
        return true;
    }
    let required = extensions
        .decode_ext::<RequiredCapabilities>(ExtensionType::REQUIRED_CAPABILITIES)
        .ok()
        .flatten()
        .is_some_and(|r| {
            r.extension_types.iter().any(|t| is_grease(t.0))
                || r.proposal_types.iter().any(|t| is_grease(t.0))
                || r.credential_types.iter().any(|t| is_grease(t.0))
        });
    let senders = extensions
        .get(ExtensionType::EXTERNAL_SENDERS)
        .is_some_and(|data| sender_credential_is_grease(data, registry).unwrap_or(false));
    required || senders
}

/// Returns whether an `external_senders` extension's `data` names a
/// credential of a GREASE type. No parser is registered for a GREASE
/// type, so a whole entry carrying one does not decode: the type is read
/// before the credential that holds it.
///
/// # Errors
///
/// Returns a [`DecodeError`] if an entry before the first GREASE type is
/// malformed or of a type `registry` cannot parse.
fn sender_credential_is_grease(data: &[u8], registry: &Registry) -> Result<bool, DecodeError> {
    let mut outer = Reader::with_context(data, registry);
    let mut entries = outer.vector()?;
    while entries.remaining() > 0 {
        entries.opaque()?;
        if is_grease(entries.clone().u16()?) {
            return Ok(true);
        }
        Credential::decode(&mut entries)?;
    }
    Ok(false)
}

/// Returns a GREASE value chosen with `rng` that `taken` does not hold,
/// for a field these helpers do not cover, such as an add-on's (the
/// extensions draft's component IDs, for one). A list holds at most a few
/// GREASE values, so one is always free; if all were taken the first
/// value is returned again.
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] if `rng` fails.
pub fn value(rng: &mut dyn RandomSource, taken: &[u16]) -> Result<u16, CryptoError> {
    let free: Vec<u16> = VALUES
        .iter()
        .copied()
        .filter(|v| !taken.contains(v))
        .collect();
    if free.is_empty() {
        return Ok(VALUES[0]);
    }
    let mut b = [0u8; 1];
    rng.fill(&mut b)?;
    Ok(free[usize::from(b[0]) % free.len()])
}

/// Adds one random GREASE value to each list of `capabilities` that may
/// carry one: cipher suites, extensions, proposals and credentials.
/// Advertising a GREASE proposal or credential type is allowed; sending
/// one is not.
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] if `rng` fails.
pub fn capabilities(
    rng: &mut dyn RandomSource,
    capabilities: &mut Capabilities,
) -> Result<(), CryptoError> {
    let taken: Vec<u16> = capabilities.cipher_suites.iter().map(|c| c.0).collect();
    capabilities
        .cipher_suites
        .push(CipherSuite(value(rng, &taken)?));
    let taken: Vec<u16> = capabilities.extensions.iter().map(|c| c.0).collect();
    capabilities
        .extensions
        .push(ExtensionType(value(rng, &taken)?));
    let taken: Vec<u16> = capabilities.proposals.iter().map(|c| c.0).collect();
    capabilities
        .proposals
        .push(ProposalType(value(rng, &taken)?));
    let taken: Vec<u16> = capabilities.credentials.iter().map(|c| c.0).collect();
    capabilities
        .credentials
        .push(CredentialType(value(rng, &taken)?));
    Ok(())
}

/// Adds a GREASE extension with up to 16 random bytes of data to
/// `extensions`, of a type no extension there has.
fn add(
    rng: &mut dyn RandomSource,
    extensions: &mut Extensions,
) -> Result<ExtensionType, CryptoError> {
    let taken: Vec<u16> = extensions.0.iter().map(|e| e.extension_type.0).collect();
    let extension_type = ExtensionType(value(rng, &taken)?);
    let mut len = [0u8; 1];
    rng.fill(&mut len)?;
    let mut extension_data = alloc::vec![0u8; usize::from(len[0] % 17)];
    rng.fill(&mut extension_data)?;
    extensions.0.push(Extension {
        extension_type,
        extension_data,
    });
    Ok(extension_type)
}

/// Adds a GREASE extension to a leaf's `extensions` and lists its type in
/// the leaf's `capabilities`, which must name every leaf extension
/// (§7.3).
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] if `rng` fails.
pub fn leaf_extension(
    rng: &mut dyn RandomSource,
    capabilities: &mut Capabilities,
    extensions: &mut Extensions,
) -> Result<(), CryptoError> {
    let extension_type = add(rng, extensions)?;
    if !capabilities.extensions.contains(&extension_type) {
        capabilities.extensions.push(extension_type);
    }
    Ok(())
}

/// Adds a GREASE extension to a KeyPackage's `extensions` and lists its
/// type in the leaf's `capabilities`, which must name every KeyPackage
/// extension too (§10).
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] if `rng` fails.
pub fn key_package_extension(
    rng: &mut dyn RandomSource,
    capabilities: &mut Capabilities,
    extensions: &mut Extensions,
) -> Result<(), CryptoError> {
    leaf_extension(rng, capabilities, extensions)
}

/// Adds a GREASE extension to a GroupInfo's `extensions`, which no
/// capabilities list. For a KeyPackage use [`key_package_extension`].
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] if `rng` fails.
pub fn extension(
    rng: &mut dyn RandomSource,
    extensions: &mut Extensions,
) -> Result<(), CryptoError> {
    add(rng, extensions).map(|_| ())
}

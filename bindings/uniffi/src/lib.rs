//! UniFFI bindings for the emls MLS (RFC 9420) client role, with Kotlin as
//! the first target.
//!
//! The bindings wrap the sans-IO core for a caller in another language:
//!
//! - **Time** is a parameter (`now`, seconds since the Unix epoch) of
//!   every operation that checks a lifetime. Nothing here reads a clock,
//!   sleeps or spins.
//! - **Randomness** comes from the operating system through `getrandom`.
//! - **Crypto** is the RustCrypto backend (`emls-crypto-rustcrypto`).
//! - **Signing** goes through a [`Signer`]: a foreign implementation (a
//!   Keystore, a remote signer) or the built-in [`KeySigner`].
//! - **Persistence** goes through a [`ChangeWriter`]: every operation that
//!   changes a group hands it the changes, and takes effect only once the
//!   write succeeded. [`load_group`] rebuilds a group from the stored
//!   parts.
//! - **Credentials** are checked by the [`CredentialRules`] a group is
//!   created, joined or loaded with: a foreign [`CredentialVerifier`], the
//!   built-in X.509 chain verifier over the caller's trust anchors, or
//!   none.
//!
//! The registry includes the `emls-extensions` add-on with no
//! application components, for SelfRemove.

uniffi::setup_scaffolding!();

mod callbacks;
mod credentials;
mod error;
mod group;
mod types;
mod x509;

pub use callbacks::{ChangeWriter, KeySigner, Signer};
pub use credentials::{CredentialRules, CredentialVerifier, LeafCheck, LeafOrigin};
pub use error::{CallbackError, EmlsError};
pub use group::{
    CommitOptions, CommitResult, ExternalJoin, Group, SentApplication, SentProposal, StagedCommit,
};
pub use types::{
    AppliedProposal, Capabilities, ChangeSet, Credential, GroupEvent, GroupPolicy, JoinerWelcome,
    KeyPackagePrivate, LeafParams, Lifetime, Member, NewKeyPackage, Padding, Part, PartChange,
    Received, Sender, UncommittedProposal, WireFormat,
};

use callbacks::drive;
use emls::{
    Env,
    group::{
        CreateParams, ExternalJoinParams as CoreExternalJoinParams, Group as CoreGroup, JoinInput,
        NoPsks,
    },
    key_package::{KeyPackageParams, create_key_package as core_create_key_package},
    messages::{CipherSuite, Extensions, MlsMessageBody},
    registry::Registry,
    state::Policy,
};
use emls_crypto::{CryptoProvider, HpkePrivateKey, RandomError, RandomSource, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use std::sync::{Arc, LazyLock};
use types::{decode_key_package, decode_message, decode_parts, decode_tree, encode_message};

/// The mandatory-to-implement cipher suite,
/// `MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519` (0x0001).
pub const DEFAULT_CIPHER_SUITE: u16 = 0x0001;

/// The SelfRemove proposal type of draft-ietf-mls-extensions (0x000a), to
/// list in [`Capabilities::proposals`].
pub const SELF_REMOVE_PROPOSAL: u16 = emls_extensions::SELF_REMOVE.0;

/// The crypto backend.
static CRYPTO: RustCryptoProvider = RustCryptoProvider;

/// The registry: RFC 9420 and `emls-extensions` (for SelfRemove), with no
/// application components and no credential rules. It decodes messages;
/// each [`CredentialRules`] adds its handlers to a copy of it.
static REGISTRY: LazyLock<Registry> = LazyLock::new(|| {
    let mut registry = Registry::new();
    emls_extensions::register(&mut registry, []);
    registry
});

/// Returns the bindings' registry, without credential rules.
pub(crate) fn registry() -> &'static Registry {
    &REGISTRY
}

/// Returns the environment of an operation at time `now` that runs with
/// `registry`, that of the group's [`CredentialRules`].
pub(crate) fn env(registry: &Registry, now: u64) -> Env<'_> {
    Env {
        crypto: &CRYPTO,
        registry,
        now,
    }
}

/// Returns the backend's operations for `cipher_suite`.
pub(crate) fn suite(cipher_suite: u16) -> Result<&'static dyn SuiteOps, EmlsError> {
    CRYPTO
        .suite(CipherSuite(cipher_suite))
        .ok_or(EmlsError::UnsupportedCipherSuite { cipher_suite })
}

/// Randomness from the operating system.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), RandomError> {
        getrandom::fill(buf).map_err(|_| RandomError)
    }
}

/// Returns the cipher suites the backend implements, in preference order.
#[uniffi::export]
pub fn supported_cipher_suites() -> Vec<u16> {
    CRYPTO.supported_suites().into_iter().map(|s| s.0).collect()
}

/// Returns the default group policy: lifetimes enforced, two past epochs
/// kept, new members' own Add proposals refused, at most 256 cached
/// proposals, emls's default ratchet limits, and no member cap.
#[uniffi::export]
pub fn default_policy() -> GroupPolicy {
    Policy::default().into()
}

/// Creates a KeyPackage at time `now`, signed by `signer`, and returns it
/// with its private keys, which the caller stores until a Welcome for it
/// arrives (look it up by reference with [`welcome_key_package_refs`]).
/// Its credential is checked with `rules`, as the groups it joins will
/// check it.
///
/// # Errors
///
/// Returns [`EmlsError::UnsupportedCipherSuite`],
/// [`EmlsError::SignerUnavailable`] if the signer cannot sign now (the
/// operation may be retried), [`EmlsError::SignerFailed`] if it fails
/// otherwise or its signatures do not verify with `params.signature_key`,
/// and [`EmlsError::Check`]
/// (`AddOnRule`) if `rules` refuse the credential.
#[uniffi::export]
pub fn create_key_package(
    now: u64,
    params: LeafParams,
    rules: Arc<CredentialRules>,
    signer: Arc<dyn Signer>,
) -> Result<NewKeyPackage, EmlsError> {
    let env = env(rules.registry(), now);
    suite(params.cipher_suite)?;
    let step = core_create_key_package(
        &env,
        &mut OsRandom,
        KeyPackageParams {
            cipher_suite: CipherSuite(params.cipher_suite),
            credential: params.credential.into_core()?,
            signature_key: params.signature_key,
            capabilities: params.capabilities.into(),
            lifetime: params.lifetime.into(),
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )?;
    let new = drive(step, &env, &*signer)?;
    Ok(NewKeyPackage {
        key_package: encode_message(MlsMessageBody::KeyPackage(new.key_package))?,
        reference: new.reference.0,
        private: KeyPackagePrivate {
            init_key: new.private.init_key.as_bytes().to_vec(),
            encryption_key: new.private.encryption_key.as_bytes().to_vec(),
        },
    })
}

/// Creates a one-member group with ID `group_id` (RFC 9420 recommends
/// random bytes as long as the suite's hash) at time `now`, writes it, and
/// returns it. The group checks credentials with `rules`.
///
/// # Errors
///
/// Returns [`EmlsError::UnsupportedCipherSuite`],
/// [`EmlsError::AlreadyExists`] if a group is already stored under
/// `group_id`, the other callbacks' errors (see [`EmlsError`]), and
/// [`EmlsError::Check`] (`AddOnRule`) if `rules` refuse the creator's
/// credential.
#[uniffi::export]
pub fn create_group(
    now: u64,
    group_id: Vec<u8>,
    params: LeafParams,
    policy: GroupPolicy,
    rules: Arc<CredentialRules>,
    signer: Arc<dyn Signer>,
    writer: Arc<dyn ChangeWriter>,
) -> Result<Arc<Group>, EmlsError> {
    let env = env(rules.registry(), now);
    suite(params.cipher_suite)?;
    let step = CoreGroup::create(
        &env,
        &mut OsRandom,
        CreateParams {
            group_id,
            cipher_suite: CipherSuite(params.cipher_suite),
            credential: params.credential.into_core()?,
            signature_key: params.signature_key,
            capabilities: params.capabilities.into(),
            lifetime: params.lifetime.into(),
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: policy.into(),
        },
    )?;
    let created = drive(step, &env, &*signer)?;
    let group_id = created.group.state().context().group_id.clone();
    writer
        .write(
            ChangeSet::new(group_id, &created.changes),
            GroupEvent::GroupCreated,
        )
        .map_err(EmlsError::store)?;
    Ok(Group::wrap(created.group, rules.registry().clone()))
}

/// Returns the references of the KeyPackages a Welcome (`MLSMessage`) is
/// for, to find the one this client holds.
///
/// # Errors
///
/// Returns [`EmlsError::Decode`] or [`EmlsError::InvalidArgument`] if
/// `welcome` is not a Welcome.
#[uniffi::export]
pub fn welcome_key_package_refs(welcome: Vec<u8>) -> Result<Vec<Vec<u8>>, EmlsError> {
    match decode_message(&welcome)?.body {
        MlsMessageBody::Welcome(w) => Ok(w.secrets.into_iter().map(|s| s.new_member.0).collect()),
        _ => Err(EmlsError::invalid_argument(
            "expected an MLSMessage carrying a Welcome",
        )),
    }
}

/// A group joined from a Welcome.
#[derive(Debug, uniffi::Record)]
pub struct Joined {
    /// The group.
    pub group: Arc<Group>,
    /// The reference of the KeyPackage used, which the caller now deletes
    /// with its private keys; `None` for a last-resort KeyPackage.
    pub consumed_key_package: Option<Vec<u8>>,
}

/// Joins a group from a Welcome (`MLSMessage`) at time `now`, using the
/// KeyPackage (`MLSMessage`) it is for and that KeyPackage's private keys;
/// `ratchet_tree` is needed when the Welcome does not carry the tree.
/// Writes the group (with `create` set) and returns it. Every member's
/// credential in the tree is checked with `rules` (as
/// [`LeafOrigin::Tree`]), and so are later ones.
///
/// # Errors
///
/// Returns [`EmlsError::Check`] for a Welcome that fails a check
/// (`WelcomeNotForUs` if it is for another KeyPackage, `AddOnRule` if
/// `rules` refuse a member's credential), [`EmlsError::Decode`] for
/// malformed input, [`EmlsError::AlreadyExists`] if the group is already
/// stored (a Welcome replayed, or reusing the ID of a group the member is
/// in), and [`EmlsError::StoreFailed`].
#[uniffi::export]
#[expect(
    clippy::too_many_arguments,
    reason = "a flat foreign function; Kotlin callers name the arguments"
)]
pub fn join_group(
    now: u64,
    welcome: Vec<u8>,
    key_package: Vec<u8>,
    private: KeyPackagePrivate,
    ratchet_tree: Option<Vec<u8>>,
    policy: GroupPolicy,
    rules: Arc<CredentialRules>,
    writer: Arc<dyn ChangeWriter>,
) -> Result<Joined, EmlsError> {
    let env = env(rules.registry(), now);
    let MlsMessageBody::Welcome(welcome) = decode_message(&welcome)?.body else {
        return Err(EmlsError::invalid_argument(
            "expected an MLSMessage carrying a Welcome",
        ));
    };
    let key_package = decode_key_package(&key_package)?;
    let private = emls::key_package::KeyPackagePrivate {
        init_key: HpkePrivateKey::from(private.init_key),
        encryption_key: HpkePrivateKey::from(private.encryption_key),
    };
    let tree = decode_tree(ratchet_tree.as_deref())?;
    let joined = CoreGroup::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &key_package,
            private: &private,
            ratchet_tree: tree.as_ref(),
            policy: policy.into(),
        },
        &NoPsks,
    )?;
    let group_id = joined.group.state().context().group_id.clone();
    writer
        .write(
            ChangeSet::new(group_id, &joined.changes),
            GroupEvent::GroupJoined {
                consumed_key_package: joined.consumed.clone().map(|r| r.0),
            },
        )
        .map_err(EmlsError::store)?;
    Ok(Joined {
        group: Group::wrap(joined.group, rules.registry().clone()),
        consumed_key_package: joined.consumed.map(|r| r.0),
    })
}

/// What joining by external commit needs besides the GroupInfo.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ExternalJoinParams {
    /// The joiner's credential.
    pub credential: Credential,
    /// The joiner's signature public key.
    pub signature_key: Vec<u8>,
    /// What the joiner supports.
    #[uniffi(default)]
    pub capabilities: Capabilities,
    /// The joiner's old leaf, to remove when rejoining a group it is
    /// still a member of.
    #[uniffi(default = None)]
    pub resync_leaf: Option<u32>,
    /// Authenticated data for the commit.
    #[uniffi(default)]
    pub authenticated_data: Vec<u8>,
    /// The policy of the joined group.
    pub policy: GroupPolicy,
}

/// Starts joining a group by external commit from its GroupInfo
/// (`MLSMessage`, see [`Group::group_info`]) at time `now`;
/// `ratchet_tree` is needed when the GroupInfo does not carry the tree.
/// Send [`ExternalJoin::commit`], and call [`ExternalJoin::accept`] once
/// the delivery service accepted it. The joined group checks credentials
/// with `rules`, starting with those in its tree and the joiner's own.
///
/// # Errors
///
/// Returns [`EmlsError::Check`] for a GroupInfo that fails a check
/// (`NoExternalPub` if it does not allow external joins, `AddOnRule` if
/// `rules` refuse a credential), [`EmlsError::Decode`] for malformed
/// input, and the callbacks' errors (see [`EmlsError`]).
#[uniffi::export]
pub fn join_group_external(
    now: u64,
    group_info: Vec<u8>,
    ratchet_tree: Option<Vec<u8>>,
    params: ExternalJoinParams,
    rules: Arc<CredentialRules>,
    signer: Arc<dyn Signer>,
) -> Result<Arc<ExternalJoin>, EmlsError> {
    let env = env(rules.registry(), now);
    let MlsMessageBody::GroupInfo(group_info) = decode_message(&group_info)?.body else {
        return Err(EmlsError::invalid_argument(
            "expected an MLSMessage carrying a GroupInfo",
        ));
    };
    let tree = decode_tree(ratchet_tree.as_deref())?;
    let resync = params.resync_leaf.is_some();
    let step = CoreGroup::join_external(
        &env,
        &mut OsRandom,
        &group_info,
        tree.as_ref(),
        CoreExternalJoinParams {
            credential: params.credential.into_core()?,
            signature_key: params.signature_key,
            capabilities: params.capabilities.into(),
            leaf_extensions: Extensions::default(),
            resync: params.resync_leaf.map(emls::tree::LeafIndex),
            authenticated_data: params.authenticated_data,
            policy: params.policy.into(),
            pending: Vec::new(),
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        &NoPsks,
    )?;
    ExternalJoin::wrap(
        drive(step, &env, &*signer)?,
        resync,
        rules.registry().clone(),
    )
}

/// Rebuilds a group from the parts the caller stored, as the change sets
/// written so far left them. The group checks credentials with `rules`,
/// which are not stored: pass the rules the group was created or joined
/// with.
///
/// # Errors
///
/// Returns [`EmlsError::Decode`] for a malformed key or part and
/// [`EmlsError::InvalidState`] if the parts do not form a member's group.
#[uniffi::export]
pub fn load_group(parts: Vec<Part>, rules: Arc<CredentialRules>) -> Result<Arc<Group>, EmlsError> {
    let decoded = decode_parts(&parts)?;
    let group = CoreGroup::from_parts(decoded.iter().map(|(k, v)| (k, *v)), rules.registry())?;
    Ok(Group::wrap(group, rules.registry().clone()))
}

//! KeyPackage creation, validation and references (RFC 9420 §10, §5.2),
//! and the checks on a leaf node that need no group state (§7.3).
//!
//! Creating a KeyPackage returns its private keys as a value for the caller
//! to store; nothing here persists anything. A KeyPackage is consumed (and
//! its private keys deleted) only when a Welcome that uses it has been
//! fully validated, which the join operation reports.

use crate::messages::KeyPackageRef;
use crate::registry::{LeafCheck, LeafOrigin};
use crate::{
    env::Env,
    error::{Check, Error, Result},
    grease::is_grease,
    messages::{
        Bytes, Capabilities, CipherSuite, ComponentId, Credential, ExtensionType, Extensions,
        KeyPackage, LeafNode, LeafNodeSourceData, Lifetime, ProtocolVersion,
    },
    seed::KeyPackageSeeds,
    state::Policy,
    step::{self, Resume, SignRequest, Step},
    tree::{LeafIndex, LeafPolicy, TreeError, is_default_proposal, verify_leaf_node},
};
use alloc::vec::Vec;
use emls_codec::Encode;
use emls_crypto::{HpkePrivateKey, RandomSource, SuiteOps, labeled};

/// The label of a leaf node signature (§7.2).
pub const LEAF_NODE_LABEL: &[u8] = b"LeafNodeTBS";
/// The label of a KeyPackage signature (§10).
pub const KEY_PACKAGE_LABEL: &[u8] = b"KeyPackageTBS";
/// The `RefHash` label of a KeyPackage reference (§5.2).
pub const KEY_PACKAGE_REF_LABEL: &[u8] = b"MLS 1.0 KeyPackage Reference";

/// The `app_data_dictionary` extension type (draft-ietf-mls-extensions-11
/// §4.6, §7.1.1; suggested value), which carries the last-resort mark.
pub const APP_DATA_DICTIONARY: ExtensionType = ExtensionType(0x0006);
/// The `last_resort_key_package` component (draft-ietf-mls-extensions-11
/// §6.4): in a KeyPackage's `app_data_dictionary`, with empty data, it
/// marks the KeyPackage as one of last resort.
pub const LAST_RESORT_KEY_PACKAGE: ComponentId = ComponentId::LAST_RESORT_KEY_PACKAGE;

/// Returns `true` if `key_package` is marked as a last-resort KeyPackage,
/// which may be used for several joins and is not consumed by one.
///
/// The mark is the one draft-ietf-mls-extensions-11 §6.4 defines: a
/// `last_resort_key_package` component in the KeyPackage's
/// `app_data_dictionary` extension. §6.4.2 defines its data as empty, so a
/// component with data marks nothing, and neither does a malformed
/// dictionary: a KeyPackage wrongly taken as last-resort keeps its init key
/// past its use, so anything but the exact mark counts as a one-time
/// KeyPackage. Extension type 0x000a, the `last_resort_key_package`
/// extension of drafts -04 and -05 that OpenMLS 0.9 still writes, is not a
/// mark: -06 replaced it with the component, and
/// draft-ietf-mls-ratchet-tree-options-02 reuses 0x000a for
/// `ratchet_tree_source_domains`.
#[must_use]
pub fn is_last_resort(key_package: &KeyPackage) -> bool {
    key_package
        .extensions
        .get(APP_DATA_DICTIONARY)
        .is_some_and(|data| matches!(last_resort_component(data), Ok(true)))
}

/// Parses an `app_data_dictionary` body (draft-ietf-mls-extensions-11
/// §4.6: `ComponentData component_data<V>`, sorted by `component_id`, at
/// most one entry for each) and returns whether it holds the
/// `last_resort_key_package` component with empty data.
fn last_resort_component(data: &[u8]) -> Result<bool, emls_codec::DecodeError> {
    let mut r = emls_codec::Reader::new(data);
    let mut entries = r.vector()?;
    r.finish()?;
    let mut previous = None;
    let mut marked = false;
    while !entries.is_empty() {
        let id = ComponentId(entries.u16()?);
        if previous.is_some_and(|p| id <= p) {
            return Err(entries.invalid("app_data_dictionary order"));
        }
        previous = Some(id);
        let component = entries.opaque()?;
        if id == LAST_RESORT_KEY_PACKAGE {
            marked = component.is_empty();
        }
    }
    Ok(marked)
}

/// Whether to check leaf lifetimes, chosen by the caller.
///
/// RFC 9420 §7.3 makes the check mandatory for leaves a client sends and
/// recommended for leaves it receives, since a leaf may expire in transit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum LifetimePolicy {
    /// Reject leaves whose lifetime does not include the current time.
    #[default]
    Enforce,
    /// Do not check lifetimes, neither of the leaves received nor of the
    /// KeyPackages the client adds. A caller that supplies no real time
    /// (as [`Env::now`](crate::Env::now)) checks the lifetimes of the
    /// KeyPackages it adds itself, as RFC 9420 §7.3 requires of a sender.
    Skip,
}

/// Returns `true` for the extension types RFC 9420 defines, which every
/// client supports without listing them in its capabilities (§7.2).
#[must_use]
pub const fn is_default_extension(ty: ExtensionType) -> bool {
    matches!(ty.0, 1..=5)
}

/// Computes a KeyPackage's reference: `RefHash` over its encoding.
///
/// # Errors
///
/// Returns [`Error::Encode`] if the KeyPackage is too large to encode.
pub fn key_package_ref(ops: &dyn SuiteOps, key_package: &KeyPackage) -> Result<KeyPackageRef> {
    Ok(KeyPackageRef(labeled::ref_hash(
        ops,
        KEY_PACKAGE_REF_LABEL,
        &key_package.to_bytes()?,
    )?))
}

/// Verifies a leaf node's signature. Leaves from Update proposals and
/// commits are bound to `group_id` and `leaf`, which are ignored for
/// KeyPackage leaves.
///
/// # Errors
///
/// Returns [`TreeError::LeafSignature`] if the signature does not verify.
pub fn verify_leaf_signature(
    ops: &dyn SuiteOps,
    leaf_node: &LeafNode,
    group_id: &[u8],
    leaf: LeafIndex,
) -> Result<()> {
    let tbs = leaf_node.tbs(group_id, leaf)?;
    labeled::verify_with_label(
        ops,
        &leaf_node.signature_key,
        LEAF_NODE_LABEL,
        &tbs,
        &leaf_node.signature,
    )
    .map_err(|_| TreeError::LeafSignature(leaf).into())
}

/// Validates a KeyPackage on its own (§10.1): version and suite (against
/// the group's, when given), the leaf's source, the leaf checks of
/// [`verify_leaf_node`] that need no other leaves, the KeyPackage
/// signature, that the init key differs from the leaf's encryption key,
/// and that the KeyPackage's extensions of types `env.registry` knows are
/// listed in the leaf's capabilities (§10). Returns the KeyPackage's
/// reference.
///
/// The leaf's lifetime is checked as `policy` says: against `env.now`, and
/// its total length against [`Policy::max_leaf_lifetime`] (§7.2), unless
/// `policy.lifetime` is [`LifetimePolicy::Skip`]. Pass the policy of the
/// group the KeyPackage is for, or [`Policy::default`].
///
/// Checks that need the group (required capabilities, credential types in
/// use, key uniqueness) are made when the KeyPackage is added.
///
/// # Errors
///
/// Returns a [`Check`] error naming the failed rule, an [`Error::Tree`]
/// error for a failed leaf check, such as [`TreeError::Lifetime`] for a
/// KeyPackage outside its lifetime and [`TreeError::LifetimeTooLong`] for
/// one whose lifetime is longer than the policy allows, or
/// [`Error::UnsupportedCipherSuite`].
pub fn validate_key_package(
    env: &Env<'_>,
    key_package: &KeyPackage,
    group: Option<(ProtocolVersion, CipherSuite)>,
    policy: &Policy,
) -> Result<KeyPackageRef> {
    if let Some((version, suite)) = group
        && (key_package.version != version || key_package.cipher_suite != suite)
    {
        return Err(Check::KeyPackageSuite.into());
    }
    let ops = env.suite(key_package.cipher_suite)?;
    let leaf_policy = LeafPolicy::new(
        &[],
        key_package.cipher_suite,
        env.registry,
        None,
        LeafCheck {
            origin: LeafOrigin::KeyPackage,
            now: env.now,
            extensions: None,
        },
        Some(policy),
    );
    check_key_package(ops, key_package, &leaf_policy)
}

/// Checks a KeyPackage against a leaf policy, which may carry a group's
/// required capabilities, and returns its reference. The caller has
/// checked the version and suite against the group.
pub(crate) fn check_key_package(
    ops: &dyn SuiteOps,
    key_package: &KeyPackage,
    policy: &LeafPolicy<'_>,
) -> Result<KeyPackageRef> {
    let leaf = &key_package.leaf_node;
    if !matches!(leaf.source, LeafNodeSourceData::KeyPackage(_)) {
        return Err(Check::LeafSource.into());
    }
    if key_package.version != ProtocolVersion::MLS10 {
        return Err(Check::KeyPackageSuite.into());
    }
    verify_leaf_node(ops, policy, LeafIndex(0), leaf)?;
    labeled::verify_with_label(
        ops,
        &leaf.signature_key,
        KEY_PACKAGE_LABEL,
        &key_package.tbs()?,
        &key_package.signature,
    )
    .map_err(|_| Error::Check(Check::KeyPackageSignature))?;
    if key_package.init_key == leaf.encryption_key {
        return Err(Check::InitKeyReused.into());
    }
    ops.kem_check_public_key(&key_package.init_key)
        .map_err(|_| Error::Check(Check::UnusableKey))?;
    if key_package.extensions.has_duplicates() {
        return Err(Check::DuplicateExtension.into());
    }
    // RFC 9420 §10: "Extensions included in the extensions or
    // leaf_node.extensions fields MUST be included in the
    // leaf_node.capabilities field. As discussed in Section 13, unknown
    // extensions in KeyPackage.extensions MUST be ignored". The leaf's own
    // were checked with the leaf; of the KeyPackage's, a receiver can hold
    // only the types it knows to the rule.
    if key_package.extensions.types().any(|t| {
        policy.registry.extension_handler(t).is_some() && !is_listed(&leaf.capabilities, t)
    }) {
        return Err(Check::UnlistedKeyPackageExtension.into());
    }
    key_package_ref(ops, key_package)
}

/// Checks a leaf this client is about to sign, before it asks for the
/// signature, for what RFC 9420 forbids a sender to put in one:
///
/// - §7.2: the default proposal and extension types are 'considered
///   "default" and MUST NOT be listed' in capabilities, which receivers
///   do not check;
/// - §13.5: "GREASE values MUST NOT be sent in the following fields ...
///   Credential.credential_type". Receivers refuse an unknown credential
///   type anyway; refusing it here names the cause.
///
/// GREASE values in the capabilities themselves are allowed (§13.5).
///
/// # Errors
///
/// Returns [`Check::DefaultCapability`] or [`Check::GreaseValue`].
pub(crate) fn check_own_leaf(leaf: &LeafNode) -> Result<()> {
    let caps = &leaf.capabilities;
    if caps.proposals.iter().any(|t| is_default_proposal(*t))
        || caps.extensions.iter().any(|t| is_default_extension(*t))
    {
        return Err(Check::DefaultCapability.into());
    }
    if is_grease(leaf.credential.credential_type().0) {
        return Err(Check::GreaseValue.into());
    }
    Ok(())
}

/// Returns `true` if extension type `ty` is one of RFC 9420's own, which
/// need not be listed (§7.2), or is listed in `capabilities`.
fn is_listed(capabilities: &Capabilities, ty: ExtensionType) -> bool {
    is_default_extension(ty) || capabilities.extensions.contains(&ty)
}

/// What a new KeyPackage should contain. The signature public key is the
/// caller's; its private key never enters the core.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct KeyPackageParams {
    /// The cipher suite.
    pub cipher_suite: CipherSuite,
    /// The client's credential.
    pub credential: Credential,
    /// The client's signature public key.
    pub signature_key: Bytes,
    /// What the client supports. The suite, version and credential type
    /// are added if missing.
    pub capabilities: Capabilities,
    /// The leaf's validity period.
    pub lifetime: Lifetime,
    /// Leaf node extensions.
    pub leaf_extensions: Extensions,
    /// KeyPackage extensions.
    pub extensions: Extensions,
}

impl KeyPackageParams {
    /// A KeyPackage with the fields that have no sensible default, and
    /// the defaults for the rest: no capabilities beyond those the
    /// suite, version and credential type add, and no leaf or
    /// KeyPackage extensions.
    ///
    /// Set the rest with the `with_` methods, which leaves this call to
    /// supply every field a later version adds:
    ///
    /// ```
    /// # use emls::{key_package::KeyPackageParams, messages::{CipherSuite, Credential, Extensions, Lifetime}};
    /// # fn f(credential: Credential, signature_key: Vec<u8>) {
    /// let params = KeyPackageParams::new(
    ///     CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519,
    ///     credential,
    ///     signature_key,
    ///     Lifetime { not_before: 0, not_after: u64::MAX },
    /// )
    /// .with_extensions(Extensions::default());
    /// # let _ = params;
    /// # }
    /// ```
    ///
    /// `lifetime` is an argument rather than a defaulted field: it is
    /// absolute seconds since the Unix epoch, so no default can be
    /// right without the caller's clock, and a KeyPackage that outlives
    /// its private keys is what RFC 9420 §7.2's bound exists to
    /// prevent.
    #[must_use]
    pub fn new(
        cipher_suite: CipherSuite,
        credential: Credential,
        signature_key: Bytes,
        lifetime: Lifetime,
    ) -> Self {
        Self {
            cipher_suite,
            credential,
            signature_key,
            lifetime,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        }
    }

    /// Sets [`Self::capabilities`], what the client supports.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Capabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Sets [`Self::leaf_extensions`], leaf node extensions.
    #[must_use]
    pub fn with_leaf_extensions(mut self, leaf_extensions: Extensions) -> Self {
        self.leaf_extensions = leaf_extensions;
        self
    }

    /// Sets [`Self::extensions`], KeyPackage extensions.
    #[must_use]
    pub fn with_extensions(mut self, extensions: Extensions) -> Self {
        self.extensions = extensions;
        self
    }

    /// Sets [`Self::cipher_suite`], the cipher suite.
    #[must_use]
    pub fn with_cipher_suite(mut self, cipher_suite: CipherSuite) -> Self {
        self.cipher_suite = cipher_suite;
        self
    }

    /// Sets [`Self::credential`], the client's credential.
    #[must_use]
    pub fn with_credential(mut self, credential: Credential) -> Self {
        self.credential = credential;
        self
    }

    /// Sets [`Self::signature_key`], the client's signature public key.
    #[must_use]
    pub fn with_signature_key(mut self, signature_key: Bytes) -> Self {
        self.signature_key = signature_key;
        self
    }

    /// Sets [`Self::lifetime`], the leaf's validity period.
    #[must_use]
    pub fn with_lifetime(mut self, lifetime: Lifetime) -> Self {
        self.lifetime = lifetime;
        self
    }
}

/// The private keys of a KeyPackage, for the caller to store until the
/// KeyPackage is used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPackagePrivate {
    /// The private key of the init key, which decrypts the Welcome.
    pub init_key: HpkePrivateKey,
    /// The private key of the leaf's encryption key.
    pub encryption_key: HpkePrivateKey,
}

/// A finished KeyPackage with its reference and private keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewKeyPackage {
    /// The KeyPackage to publish.
    pub key_package: KeyPackage,
    /// Its reference, under which Welcomes will name it.
    pub reference: KeyPackageRef,
    /// Its private keys, to store until it is used.
    pub private: KeyPackagePrivate,
}

/// A KeyPackage waiting for its leaf signature or its package signature.
#[derive(Debug)]
pub struct PendingKeyPackage {
    /// The KeyPackage built so far; its signatures are filled in as they
    /// arrive.
    key_package: KeyPackage,
    /// Its private keys.
    private: KeyPackagePrivate,
    /// `true` once the leaf signature is in.
    leaf_signed: bool,
}

/// Starts creating a KeyPackage: generates its init and encryption keys and
/// asks for the leaf node signature, then the KeyPackage signature, both by
/// the key `params.signature_key` names. The finished KeyPackage is
/// validated as receivers will validate it, but for its lifetime: it may
/// begin after `env.now`, and its length is not checked, since receivers
/// choose their own bound. Receivers with the default policy refuse one
/// longer than
/// [`DEFAULT_MAX_LEAF_LIFETIME`](crate::state::DEFAULT_MAX_LEAF_LIFETIME)
/// (366 days), such as `0..u64::MAX`.
///
/// # Errors
///
/// Returns [`TreeError::Lifetime`] if
/// the lifetime ends before `env.now` or before it begins, which every
/// receiver that checks lifetimes refuses,
/// [`Check::UnlistedKeyPackageExtension`] if a type in
/// `params.extensions` other than RFC 9420's own is missing from
/// `params.capabilities`, [`Check::DefaultCapability`] if
/// `params.capabilities` lists one of RFC 9420's default proposal or
/// extension types (§7.2), [`Check::GreaseValue`] if the credential's
/// type is a GREASE value (§13.5), [`Error::UnsupportedCipherSuite`], or
/// [`Error::Crypto`] if key generation or `rng` fails. Resuming returns [`Error::Signer`] if a
/// signature does not verify with `params.signature_key`, and the
/// validation's other errors.
pub fn create_key_package(
    env: &Env<'_>,
    rng: &mut dyn RandomSource,
    params: KeyPackageParams,
) -> Result<Step<PendingKeyPackage, NewKeyPackage>> {
    let ops = env.suite(params.cipher_suite)?;
    let init = generate_hpke_key(ops, rng)?;
    let encryption = generate_hpke_key(ops, rng)?;
    start_key_package(env.now, params, init, encryption)
}

/// [`create_key_package`] with the init and encryption keys derived from
/// `seeds` instead of drawn at random, so that a client holding the same
/// seeds makes the same keys: an emulator of a virtual client
/// (draft-ietf-mls-virtual-clients §5.2), or a test that needs the same
/// KeyPackage each run. The KeyPackage is otherwise made, signed and
/// checked as [`create_key_package`] makes it; it draws no randomness.
///
/// Seeds used for a second KeyPackage give it the first one's private
/// keys, so that either one's Welcome opens with the other's keys; see
/// [`crate::seed`].
///
/// # Errors
///
/// Returns [`Error::KeyMaterial`] with
/// [`KeyMaterialError::KeySeedLength`](crate::error::KeyMaterialError::KeySeedLength)
/// if a seed is shorter than the suite's KEM secret length,
/// [`Check::InitKeyReused`] if the two seeds give the same key, and the
/// errors of [`create_key_package`].
pub fn create_key_package_with_seeds(
    env: &Env<'_>,
    params: KeyPackageParams,
    seeds: KeyPackageSeeds,
) -> Result<Step<PendingKeyPackage, NewKeyPackage>> {
    let ops = env.suite(params.cipher_suite)?;
    let init = ops.kem_derive_key_pair(seeds.init_key.bytes_for(ops)?)?;
    let encryption = ops.kem_derive_key_pair(seeds.encryption_key.bytes_for(ops)?)?;
    if init.1 == encryption.1 {
        return Err(Check::InitKeyReused.into());
    }
    start_key_package(env.now, params, init, encryption)
}

/// Builds the KeyPackage `params` describe around the init and encryption
/// key pairs, and asks for its leaf signature.
fn start_key_package(
    now: u64,
    params: KeyPackageParams,
    (init_key, init_pub): (HpkePrivateKey, Bytes),
    (encryption_key, encryption_pub): (HpkePrivateKey, Bytes),
) -> Result<Step<PendingKeyPackage, NewKeyPackage>> {
    check_own_lifetime(params.lifetime, now)?;
    let mut capabilities = params.capabilities;
    add_missing(&mut capabilities.versions, ProtocolVersion::MLS10);
    add_missing(&mut capabilities.cipher_suites, params.cipher_suite);
    add_missing(
        &mut capabilities.credentials,
        params.credential.credential_type(),
    );
    // RFC 9420 §10: "Extensions included in the extensions or
    // leaf_node.extensions fields MUST be included in the
    // leaf_node.capabilities field." The creator knows every type it puts
    // in, GREASE included, so it holds them all to the rule.
    if params
        .extensions
        .types()
        .any(|t| !is_listed(&capabilities, t))
    {
        return Err(Check::UnlistedKeyPackageExtension.into());
    }
    let leaf_node = LeafNode {
        encryption_key: encryption_pub,
        signature_key: params.signature_key,
        credential: params.credential,
        capabilities,
        source: LeafNodeSourceData::KeyPackage(params.lifetime),
        extensions: params.leaf_extensions,
        signature: Vec::new(),
    };
    check_own_leaf(&leaf_node)?;
    let request = SignRequest {
        content: labeled::sign_content(LEAF_NODE_LABEL, &leaf_node.tbs(&[], LeafIndex(0))?)?,
        public_key: leaf_node.signature_key.clone(),
    };
    Ok(Step::NeedSignature(
        request,
        PendingKeyPackage {
            key_package: KeyPackage {
                version: ProtocolVersion::MLS10,
                cipher_suite: params.cipher_suite,
                init_key: init_pub,
                leaf_node,
                extensions: params.extensions,
                signature: Vec::new(),
            },
            private: KeyPackagePrivate {
                init_key,
                encryption_key,
            },
            leaf_signed: false,
        },
    ))
}

impl Resume for PendingKeyPackage {
    type Output = NewKeyPackage;

    fn resume(
        mut self,
        env: &Env<'_>,
        _rng: &mut dyn RandomSource,
        signature: Vec<u8>,
    ) -> Result<Step<Self, NewKeyPackage>> {
        if !self.leaf_signed {
            self.key_package.leaf_node.signature = signature;
            self.leaf_signed = true;
            let request = SignRequest {
                content: labeled::sign_content(KEY_PACKAGE_LABEL, &self.key_package.tbs()?)?,
                public_key: self.key_package.leaf_node.signature_key.clone(),
            };
            return Ok(Step::NeedSignature(request, self));
        }
        self.key_package.signature = signature;
        // Validate what we built as receivers will, which verifies both
        // signatures with the leaf's signature key.
        let reference = step::verify_own(validate_key_package(
            env,
            &self.key_package,
            None,
            &Policy {
                lifetime: LifetimePolicy::Skip,
                ..Policy::default()
            },
        ))?;
        Ok(Step::Done(NewKeyPackage {
            key_package: self.key_package,
            reference,
            private: self.private,
        }))
    }
}

/// Checks that a new KeyPackage's lifetime can include some time from
/// `now` on, as every receiver that checks lifetimes requires. It may
/// begin later: a KeyPackage can be made ahead of the time it is valid
/// from, which is why the receivers' own check of the finished
/// KeyPackage skips lifetimes. Its length is the receivers' policy,
/// which the creator does not know, so it is not checked here.
///
/// # Errors
///
/// Returns [`TreeError::Lifetime`] if
/// the lifetime ends before `now` or before it begins.
fn check_own_lifetime(lifetime: Lifetime, now: u64) -> Result<()> {
    if lifetime.not_after < now.max(lifetime.not_before) {
        return Err(crate::tree::TreeError::Lifetime(crate::tree::LeafIndex(0)).into());
    }
    Ok(())
}

/// Generates an HPKE key pair from `Nsk` random bytes.
pub(crate) fn generate_hpke_key(
    ops: &dyn SuiteOps,
    rng: &mut dyn RandomSource,
) -> Result<(HpkePrivateKey, Bytes)> {
    let mut ikm = alloc::vec![0u8; ops.kem_secret_len()];
    rng.fill(&mut ikm).map_err(emls_crypto::CryptoError::from)?;
    Ok(ops.kem_derive_key_pair(&ikm)?)
}

/// Appends `item` to `list` unless it is already there.
pub(crate) fn add_missing<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

//! Post-quantum suites between emls and OpenMLS (feature
//! `draft-ietf-mls-pq-ciphersuites`), whose HPKE is hpke-rs rather than
//! the `hpke` crate emls's backend uses.
//!
//! In each suite of [`PAIRS`], each side creates a group the other joins
//! by Welcome, both commit with paths and send application data, and they
//! agree on the epoch authenticator and exported secrets after every step.
//!
//! OpenMLS 0.10 (`interop/openmls010`, feature `openmls-0-10`) numbers
//! the suites as draft-ietf-mls-pq-ciphersuites-08 does and derives KEM
//! key pairs as draft-ietf-hpke-pq does, so the emls side is emls's
//! provider unchanged.
//!
//! OpenMLS 0.9.2 (`interop/openmls`) numbers them with provisional
//! code points, so an emls provider answers to OpenMLS's code point with
//! the operations of emls's suite of the same KEM, AEAD, hash and
//! signature. The two also disagree on how a KEM key pair is derived from
//! a secret, which every path secret and Welcome depends on, so the emls
//! side derives keys as OpenMLS 0.9.2 does; see `Legacy`. Everything else
//! in the suites, the KEMs' encapsulation, the signatures, the AEADs and
//! the key schedule, is emls's own.

use emls::Env;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks, Received};
use emls::key_package::{KeyPackageParams, LifetimePolicy, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody, Proposal,
    ProtocolVersion,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls_codec::{Encode, decode_exact};
use emls_crypto::{CipherSuite, CryptoProvider, SignaturePrivateKey, SuiteOps};
#[cfg(not(feature = "openmls-0-10"))]
use emls_crypto::{
    CryptoError, HpkeCiphertext, HpkePrivateKey, RandomSource, Secret, SignatureScheme,
};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage,
    MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, OpenMlsProvider, ProcessedMessageContent,
    StagedWelcome,
};
use openmls::treesync::LeafNodeParameters;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
#[cfg(not(feature = "openmls-0-10"))]
use shake::{ExtendableOutput as _, Shake256, Update as _, XofReader as _};
use tls_codec::{Deserialize as _, Serialize as _};

/// OpenMLS's PQ suites with the -08 suite of the same algorithms; the
/// same code points in OpenMLS 0.10.
const PAIRS: &[(Ciphersuite, CipherSuite)] = &[
    (
        Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519,
        CipherSuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_ED25519,
    ),
    (
        Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519,
        CipherSuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_ED25519,
    ),
    (
        Ciphersuite::MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519,
        CipherSuite::MLS_128_MLKEM768_AES256GCM_SHA384_ED25519,
    ),
    (
        Ciphersuite::MLS_128_MLKEM768_AES256GCM_SHA384_P256,
        CipherSuite::MLS_128_MLKEM768_AES256GCM_SHA384_P256,
    ),
    (
        Ciphersuite::MLS_192_MLKEM1024_AES256GCM_SHA384_P384,
        CipherSuite::MLS_192_MLKEM1024_AES256GCM_SHA384_P384,
    ),
    (
        Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        CipherSuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
    ),
    (
        Ciphersuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
        CipherSuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
    ),
    // The one pair whose names differ: draft -09 renamed 0x0022 to
    // MLS_192_..., answering a ballot comment on the 256-bit claim for
    // ML-KEM-1024 with ML-DSA-87. OpenMLS still carries -08's name. Same
    // code point, same primitives.
    (
        Ciphersuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
        CipherSuite::MLS_192_MLKEM1024_AES256GCM_SHA384_MLDSA87,
    ),
];

/// emls's operations for one suite, but with OpenMLS 0.9.2's
/// `DeriveKeyPair`.
///
/// OpenMLS 0.9.2 takes HPKE from hpke-rs 0.7, which derives an ML-KEM or
/// X-Wing key pair from the seed `SHAKE256(ikm)`, where
/// draft-ietf-hpke-pq, which draft-ietf-mls-pq-ciphersuites-08 cites,
/// derives it as `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", Nsk)`,
/// as emls and hpke-rs 0.8 do. With the drafts' derivation the two cannot
/// share a group, so this replaces it with hpke-rs 0.7's to cross-check
/// everything else; emls's own derivation is checked against the
/// draft's vectors in emls-crypto-rustcrypto. Both store an ML-KEM or
/// X-Wing private key as its seed, so the seed is the private key.
#[cfg(not(feature = "openmls-0-10"))]
#[derive(Debug)]
struct Legacy(CipherSuite);

#[cfg(not(feature = "openmls-0-10"))]
impl Legacy {
    /// emls's operations for the suite.
    fn inner(&self) -> &'static dyn SuiteOps {
        RustCryptoProvider
            .suite(self.0)
            .expect("emls implements the suite")
    }
}

#[cfg(not(feature = "openmls-0-10"))]
impl SuiteOps for Legacy {
    fn cipher_suite(&self) -> CipherSuite {
        self.inner().cipher_suite()
    }

    fn signature_scheme(&self) -> SignatureScheme {
        self.inner().signature_scheme()
    }

    fn hash_len(&self) -> usize {
        self.inner().hash_len()
    }

    fn aead_key_len(&self) -> usize {
        self.inner().aead_key_len()
    }

    fn aead_nonce_len(&self) -> usize {
        self.inner().aead_nonce_len()
    }

    fn kem_secret_len(&self) -> usize {
        self.inner().kem_secret_len()
    }

    fn hash(&self, data: &[u8]) -> Vec<u8> {
        self.inner().hash(data)
    }

    fn mac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        self.inner().mac(key, data)
    }

    fn kdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Secret {
        self.inner().kdf_extract(salt, ikm)
    }

    fn kdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Result<Secret, CryptoError> {
        self.inner().kdf_expand(prk, info, len)
    }

    fn aead_seal(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner().aead_seal(key, nonce, aad, plaintext)
    }

    fn aead_open(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner().aead_open(key, nonce, aad, ciphertext)
    }

    fn hpke_seal(
        &self,
        public_key: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn RandomSource,
    ) -> Result<HpkeCiphertext, CryptoError> {
        self.inner()
            .hpke_seal(public_key, info, aad, plaintext, rng)
    }

    fn hpke_open(
        &self,
        private_key: &HpkePrivateKey,
        ciphertext: &HpkeCiphertext,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner().hpke_open(private_key, ciphertext, info, aad)
    }

    fn hpke_export_send(
        &self,
        public_key: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
        rng: &mut dyn RandomSource,
    ) -> Result<(Vec<u8>, Secret), CryptoError> {
        self.inner()
            .hpke_export_send(public_key, info, exporter_context, len, rng)
    }

    fn hpke_export_receive(
        &self,
        private_key: &HpkePrivateKey,
        kem_output: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
    ) -> Result<Secret, CryptoError> {
        self.inner()
            .hpke_export_receive(private_key, kem_output, info, exporter_context, len)
    }

    fn kem_derive_key_pair(&self, ikm: &[u8]) -> Result<(HpkePrivateKey, Vec<u8>), CryptoError> {
        let mut seed = vec![0; self.inner().kem_secret_len()];
        let mut shake = Shake256::default();
        shake.update(ikm);
        shake.finalize_xof().read(&mut seed);
        let private = HpkePrivateKey::from(seed);
        let public = self.inner().kem_public_key(&private)?;
        Ok((private, public))
    }

    fn kem_public_key(&self, private_key: &HpkePrivateKey) -> Result<Vec<u8>, CryptoError> {
        self.inner().kem_public_key(private_key)
    }

    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.inner().verify(public_key, message, signature)
    }

    fn sign(
        &self,
        private_key: &SignaturePrivateKey,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.inner().sign(private_key, message)
    }

    fn signature_key_pair(
        &self,
        rng: &mut dyn RandomSource,
    ) -> Result<(SignaturePrivateKey, Vec<u8>), CryptoError> {
        self.inner().signature_key_pair(rng)
    }
}

/// [`Legacy`] operations for each suite of [`PAIRS`], in order.
#[cfg(not(feature = "openmls-0-10"))]
static LEGACY: [Legacy; 8] = [
    Legacy(CipherSuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_ED25519),
    Legacy(CipherSuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_ED25519),
    Legacy(CipherSuite::MLS_128_MLKEM768_AES256GCM_SHA384_ED25519),
    Legacy(CipherSuite::MLS_128_MLKEM768_AES256GCM_SHA384_P256),
    Legacy(CipherSuite::MLS_192_MLKEM1024_AES256GCM_SHA384_P384),
    Legacy(CipherSuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44),
    Legacy(CipherSuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65),
    Legacy(CipherSuite::MLS_192_MLKEM1024_AES256GCM_SHA384_MLDSA87),
];

/// Answers to each OpenMLS code point in [`PAIRS`] with the [`Legacy`]
/// operations of emls's suite of the same algorithms.
#[cfg(not(feature = "openmls-0-10"))]
#[derive(Debug)]
struct Aliased;

#[cfg(not(feature = "openmls-0-10"))]
impl CryptoProvider for Aliased {
    fn suite(&self, suite: CipherSuite) -> Option<&dyn SuiteOps> {
        let i = PAIRS
            .iter()
            .position(|(theirs, _)| *theirs as u16 == suite.0)?;
        Some(&LEGACY[i])
    }

    fn supported_suites(&self) -> Vec<CipherSuite> {
        PAIRS
            .iter()
            .map(|(theirs, _)| CipherSuite(*theirs as u16))
            .collect()
    }
}

/// The emls provider: OpenMLS 0.9.2's code points and key derivation.
#[cfg(not(feature = "openmls-0-10"))]
static PROVIDER: Aliased = Aliased;

/// The emls provider: OpenMLS 0.10's suites are emls's.
#[cfg(feature = "openmls-0-10")]
static PROVIDER: RustCryptoProvider = RustCryptoProvider;

/// A lifetime that never expires, so OpenMLS's clock always falls inside it.
const FOREVER: Lifetime = Lifetime {
    not_before: 0,
    not_after: u64::MAX,
};

/// Converts an OpenMLS message to emls by its encoding.
fn to_emls(m: &MlsMessageOut) -> MlsMessage {
    decode_exact(&m.tls_serialize_detached().expect("OpenMLS encodes"))
        .expect("emls decodes OpenMLS's encoding")
}

/// Converts an emls message to OpenMLS by its encoding.
fn to_openmls(m: &MlsMessage) -> MlsMessageIn {
    MlsMessageIn::tls_deserialize_exact(m.to_bytes().expect("emls encodes"))
        .expect("OpenMLS decodes emls's encoding")
}

/// The OpenMLS group configuration: ratchet trees in Welcomes, and
/// handshakes in either wire format.
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

/// An OpenMLS client in one suite.
struct Openmls {
    /// The suite.
    suite: Ciphersuite,
    /// Crypto, randomness and storage.
    provider: OpenMlsRustCrypto,
    /// The signature key pair.
    signer: SignatureKeyPair,
    /// The credential and signature public key.
    credential: CredentialWithKey,
}

impl Openmls {
    /// A new OpenMLS client of `suite`.
    fn new(suite: Ciphersuite) -> Self {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(suite.signature_algorithm()).expect("keys");
        signer.store(provider.storage()).expect("stores");
        let credential = CredentialWithKey {
            credential: BasicCredential::new(b"openmls".to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Self {
            suite,
            provider,
            signer,
            credential,
        }
    }

    /// Processes an emls message, merging a commit, and returns any
    /// application data.
    fn process(&self, group: &mut MlsGroup, m: &MlsMessage) -> Option<Vec<u8>> {
        let protocol = to_openmls(m)
            .try_into_protocol_message()
            .expect("a protocol message");
        let processed = group
            .process_message(&self.provider, protocol)
            .expect("OpenMLS processes");
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(a) => Some(a.into_bytes()),
            ProcessedMessageContent::StagedCommitMessage(c) => {
                group
                    .merge_staged_commit(&self.provider, *c)
                    .expect("OpenMLS merges");
                None
            }
            _ => panic!("unexpected content"),
        }
    }
}

/// An emls member.
struct Emls {
    /// The suite, by OpenMLS's code point.
    suite: CipherSuite,
    /// The group, once created or joined.
    group: Option<Group>,
    /// The signature key.
    sig: SignaturePrivateKey,
    /// The signature public key.
    public: Vec<u8>,
}

impl Emls {
    /// The suite's operations.
    fn ops(&self) -> &'static dyn SuiteOps {
        PROVIDER.suite(self.suite).expect("a provided suite")
    }

    /// A new emls client of `suite`.
    fn new(rng: &mut TestRng, suite: CipherSuite) -> Self {
        let (sig, public) = PROVIDER
            .suite(suite)
            .expect("a provided suite")
            .signature_key_pair(rng)
            .expect("key generation");
        Self {
            suite,
            group: None,
            sig,
            public,
        }
    }

    /// The member's group.
    fn group(&mut self) -> &mut Group {
        self.group.as_mut().expect("the member is in a group")
    }

    /// Commits with `options`, merges at once, and returns the commit and
    /// Welcome.
    fn commit(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        options: CommitOptions,
    ) -> (MlsMessage, Option<MlsMessage>) {
        let ops = self.ops();
        let signer = KeySigner {
            ops,
            key: &self.sig,
        };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .commit(env, rng, options, &NoPsks)
            .expect("commit starts");
        let out = drive(step, env, rng, &signer).expect("commit completes");
        let _ = group.merge(out.staged).expect("merges");
        (out.message, out.welcome)
    }

    /// Encrypts application data.
    fn send(&mut self, env: &Env<'_>, rng: &mut TestRng, data: &[u8]) -> MlsMessage {
        let (ops, sig) = (self.ops(), self.sig.clone());
        let group = self.group();
        let unsigned = group
            .frame_application(env, data.to_vec(), vec![])
            .expect("frames");
        let signature = ops.sign(&sig, &unsigned.request().content).expect("signs");
        group
            .send(env, rng, unsigned, signature, 0)
            .expect("sends")
            .message
    }

    /// Processes a message, applying a commit, and returns any
    /// application data.
    fn process(&mut self, env: &Env<'_>, m: &MlsMessage) -> Option<Vec<u8>> {
        match self
            .group()
            .process(env, m, &NoPsks)
            .expect("emls processes")
            .0
        {
            Received::Application { data, .. } => Some(data),
            Received::Commit { .. } => None,
            other => panic!("unexpected {other:?}"),
        }
    }
}

/// Asserts that the two members agree on the epoch.
#[track_caller]
fn agree(env: &Env<'_>, emls: &mut Emls, client: &Openmls, other: &MlsGroup) {
    let group = emls.group();
    assert_eq!(group.state().epoch(), other.epoch().as_u64(), "epoch");
    assert_eq!(
        group.epoch_authenticator(),
        other.epoch_authenticator().as_slice(),
        "epoch authenticator"
    );
    assert_eq!(
        group
            .export(env, b"interop", b"ctx", 32)
            .expect("emls exports")
            .as_bytes(),
        other
            .export_secret(client.provider.crypto(), "interop", b"ctx", 32)
            .expect("OpenMLS exports")
            .as_slice(),
        "exporter"
    );
}

/// The emls environment; lifetimes are not checked, so the time is moot.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &PROVIDER,
        registry,
        now: 0,
    }
}

/// The emls policy: OpenMLS's lifetimes follow its clock.
fn policy() -> Policy {
    Policy {
        lifetime: LifetimePolicy::Skip,
        ..Policy::default()
    }
}

/// Runs a group of one emls and one OpenMLS member in `theirs`, created
/// by emls if `emls_creates`, through a Welcome, commits with paths from
/// both sides and application data both ways.
fn run(theirs: Ciphersuite, emls_creates: bool) {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(u64::from(theirs as u16));
    let suite = CipherSuite(theirs as u16);
    let openmls = Openmls::new(theirs);
    let mut emls = Emls::new(rng, suite);
    let credential = Credential::Basic {
        identity: b"emls".to_vec(),
    };

    let mut group = if emls_creates {
        let step = Group::create(
            &env,
            rng,
            CreateParams {
                group_id: b"pq".to_vec(),
                cipher_suite: suite,
                credential,
                signature_key: emls.public.clone(),
                capabilities: Capabilities::default(),
                lifetime: FOREVER,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
                policy: policy(),
            },
        )
        .expect("starts");
        let signer = KeySigner {
            ops: emls.ops(),
            key: &emls.sig,
        };
        emls.group = Some(drive(step, &env, rng, &signer).expect("creates").group);
        let bundle = KeyPackage::builder()
            .build(
                openmls.suite,
                &openmls.provider,
                &openmls.signer,
                openmls.credential.clone(),
            )
            .expect("OpenMLS creates a KeyPackage");
        let MlsMessageBody::KeyPackage(kp) =
            to_emls(&MlsMessageOut::from(bundle.key_package().clone())).body
        else {
            panic!("a KeyPackage")
        };
        let (_, welcome) = emls.commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![Proposal::Add(Box::new(kp))],
                ..CommitOptions::default()
            },
        );
        let MlsMessageBodyIn::Welcome(welcome) = to_openmls(&welcome.expect("a Welcome")).extract()
        else {
            panic!("a Welcome")
        };
        StagedWelcome::new_from_welcome(&openmls.provider, &join_config(), welcome, None)
            .expect("OpenMLS stages the Welcome")
            .into_group(&openmls.provider)
            .expect("OpenMLS joins")
    } else {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(theirs)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .build();
        let mut group = MlsGroup::new(
            &openmls.provider,
            &openmls.signer,
            &config,
            openmls.credential.clone(),
        )
        .expect("OpenMLS creates");
        let step = create_key_package(
            &env,
            rng,
            KeyPackageParams {
                cipher_suite: suite,
                credential,
                signature_key: emls.public.clone(),
                capabilities: Capabilities::default(),
                lifetime: FOREVER,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("starts");
        let signer = KeySigner {
            ops: emls.ops(),
            key: &emls.sig,
        };
        let kp: NewKeyPackage = drive(step, &env, rng, &signer).expect("creates a KeyPackage");
        let MlsMessageBodyIn::KeyPackage(theirs_kp) = to_openmls(&MlsMessage {
            version: ProtocolVersion::MLS10,
            body: MlsMessageBody::KeyPackage(kp.key_package.clone()),
        })
        .extract() else {
            panic!("a KeyPackage")
        };
        let theirs_kp = theirs_kp
            .validate(
                openmls.provider.crypto(),
                openmls::prelude::ProtocolVersion::Mls10,
            )
            .expect("OpenMLS accepts emls's KeyPackage");
        let (_, welcome, _) = group
            .add_members(&openmls.provider, &openmls.signer, &[theirs_kp])
            .expect("OpenMLS adds");
        group
            .merge_pending_commit(&openmls.provider)
            .expect("merges");
        let MlsMessageBody::Welcome(w) = to_emls(&welcome).body else {
            panic!("a Welcome")
        };
        emls.group = Some(
            Group::join(
                &env,
                &w,
                JoinInput {
                    key_package: &kp.key_package,
                    private: &kp.private,
                    ratchet_tree: None,
                    policy: policy(),
                },
                &NoPsks,
            )
            .expect("emls joins")
            .group,
        );
        group
    };
    agree(&env, &mut emls, &openmls, &group);

    let (commit, _) = emls.commit(
        &env,
        rng,
        CommitOptions {
            force_path: true,
            ..CommitOptions::default()
        },
    );
    assert_eq!(openmls.process(&mut group, &commit), None);
    agree(&env, &mut emls, &openmls, &group);

    let (commit, _, _) = group
        .self_update(
            &openmls.provider,
            &openmls.signer,
            LeafNodeParameters::default(),
        )
        .expect("OpenMLS commits")
        .into_messages();
    group
        .merge_pending_commit(&openmls.provider)
        .expect("merges");
    assert_eq!(emls.process(&env, &to_emls(&commit)), None);
    agree(&env, &mut emls, &openmls, &group);

    let message = emls.send(&env, rng, b"from emls");
    assert_eq!(
        openmls.process(&mut group, &message).as_deref(),
        Some(&b"from emls"[..])
    );
    let message = group
        .create_message(&openmls.provider, &openmls.signer, b"from OpenMLS")
        .expect("OpenMLS encrypts");
    assert_eq!(
        emls.process(&env, &to_emls(&message)).as_deref(),
        Some(&b"from OpenMLS"[..])
    );
}

/// In every suite both implement, an emls-created group takes an OpenMLS
/// member by Welcome, and the two then agree through commits with paths
/// from both and application data both ways.
#[test]
fn emls_creates_in_pq_suites() {
    for (theirs, _) in PAIRS {
        run(*theirs, true);
    }
}

/// In every suite both implement, an OpenMLS-created group takes an emls
/// member by Welcome, and the two then agree through commits with paths
/// from both and application data both ways.
#[test]
fn openmls_creates_in_pq_suites() {
    for (theirs, _) in PAIRS {
        run(*theirs, false);
    }
}

/// OpenMLS 0.10 numbers the PQ suites with the code points of
/// draft-ietf-mls-pq-ciphersuites-08, as emls does.
#[cfg(feature = "openmls-0-10")]
#[test]
fn pq_code_points_agree() {
    for (theirs, ours) in PAIRS {
        assert_eq!(*theirs as u16, ours.0, "{theirs:?}");
    }
}

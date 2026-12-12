//! emls through the core [`Group`] API, with no persistence: the
//! [`Changes`](emls::state::Changes) each operation returns are dropped.
//!
//! Every operation is used as a persisting caller would use it, minus the
//! write: a commit is staged ([`Group::stage`]) before it is merged.

use emls::Env;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal, ProtocolVersion, WireFormat,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{SignResponse, Signer, drive};
use emls::tree::LeafIndex;
use emls_codec::{Encode as _, decode_exact};
use emls_crypto::{CryptoError, CryptoProvider as _, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;

use crate::{ChaRng, PAYLOAD, Side, StoreView, Who};

/// RFC 9420 suite 1, MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519.
pub const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The group ID of every benchmark group.
pub const GROUP_ID: &[u8] = b"bench-group";

/// A fixed "now" inside [`LIFETIME`]: lifetimes are checked, and the
/// project reads no clock outside the timing harness.
const NOW: u64 = 1_765_000_000;

/// The lifetime of every leaf and KeyPackage: the longest the default
/// policy admits, starting a day before [`NOW`].
pub const LIFETIME: Lifetime = Lifetime {
    not_before: NOW - 86_400,
    not_after: NOW - 86_400 + emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// The suite operations.
///
/// # Panics
///
/// Panics if the RustCrypto backend lacks suite 1.
#[must_use]
pub fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// The group policy: the emls defaults, spelled out. Lifetimes are
/// enforced; 5 generations are kept for out-of-order messages, messages
/// up to 1000 generations ahead are accepted, and 2 past epochs are kept.
#[must_use]
pub fn policy() -> Policy {
    let p = Policy::default();
    assert_eq!(p.ratchet.out_of_order_tolerance, 5);
    assert_eq!(p.ratchet.maximum_forward_distance, 1000);
    assert_eq!(p.past_epochs, 2);
    p
}

/// The environment. The registry is leaked once per fixture so the
/// environment can be `'static`.
#[must_use]
pub fn env() -> Env<'static> {
    Env {
        crypto: &RustCryptoProvider,
        registry: Box::leak(Box::new(Registry::new())),
        now: NOW,
    }
}

/// Commit options for the benchmarks: no proposals other than `proposals`,
/// an UpdatePath, a PrivateMessage, the ratchet tree in the Welcome.
#[must_use]
pub fn commit_options(proposals: Vec<Proposal>) -> CommitOptions {
    CommitOptions {
        proposals,
        include_cached: false,
        force_path: true,
        wire_format: WireFormat::PRIVATE_MESSAGE,
        ratchet_tree_in_welcome: true,
        ..CommitOptions::default()
    }
}

/// Wraps a message body as an MLSMessage.
#[must_use]
pub fn message(body: MlsMessageBody) -> MlsMessage {
    MlsMessage {
        version: ProtocolVersion::MLS10,
        body,
    }
}

/// Encodes a message.
///
/// # Panics
///
/// Panics if the message does not encode.
#[must_use]
pub fn encode(m: &MlsMessage) -> Vec<u8> {
    m.to_bytes().expect("emls encodes")
}

/// Decodes a message.
///
/// # Panics
///
/// Panics if the bytes are not one message.
#[must_use]
pub fn decode(bytes: &[u8]) -> MlsMessage {
    decode_exact(bytes).expect("emls decodes")
}

/// A client's signature key and identity.
pub struct Identity {
    /// The signature private key.
    pub sig: SignaturePrivateKey,
    /// The signature public key.
    pub public: Vec<u8>,
    /// The basic credential's identity.
    pub name: Vec<u8>,
}

impl Identity {
    /// A fresh identity named `name`.
    ///
    /// # Panics
    ///
    /// Panics if key generation fails.
    pub fn new(rng: &mut ChaRng, name: String) -> Self {
        let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
        Self {
            sig,
            public,
            name: name.into_bytes(),
        }
    }

    /// Signs with this identity's key, reporting its public key.
    #[must_use]
    pub fn signer(&self) -> IdentitySigner<'_> {
        IdentitySigner(self)
    }

    /// The basic credential.
    #[must_use]
    pub fn credential(&self) -> Credential {
        Credential::Basic {
            identity: self.name.clone(),
        }
    }

    /// The parameters to create a group as this identity.
    #[must_use]
    pub fn create_params(&self) -> CreateParams {
        CreateParams {
            group_id: GROUP_ID.to_vec(),
            cipher_suite: SUITE,
            credential: self.credential(),
            signature_key: self.public.clone(),
            capabilities: Capabilities::default(),
            lifetime: LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: policy(),
        }
    }

    /// A KeyPackage for this identity.
    ///
    /// # Panics
    ///
    /// Panics if creation fails.
    pub fn key_package(&self, env: &Env<'_>, rng: &mut ChaRng) -> NewKeyPackage {
        let step = create_key_package(
            env,
            rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: Capabilities::default(),
                lifetime: LIFETIME,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("starts");
        drive(step, env, rng, &self.signer()).expect("creates a KeyPackage")
    }
}

/// Signs with an [`Identity`]'s key and reports its public key, as a
/// signer that knows its key does.
pub struct IdentitySigner<'a>(&'a Identity);

impl Signer for IdentitySigner<'_> {
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, CryptoError> {
        ops().sign(&self.0.sig, content)
    }

    fn public_key(&self) -> Option<&[u8]> {
        Some(&self.0.public)
    }
}

/// Encodes a KeyPackage as an MLSMessage.
#[must_use]
pub fn encode_key_package(kp: &NewKeyPackage) -> Vec<u8> {
    encode(&message(MlsMessageBody::KeyPackage(kp.key_package.clone())))
}

/// Decodes an MLSMessage holding a KeyPackage into an Add proposal.
///
/// # Panics
///
/// Panics if the message holds something else.
#[must_use]
pub fn add_proposal(bytes: &[u8]) -> Proposal {
    let MlsMessageBody::KeyPackage(kp) = decode(bytes).body else {
        panic!("expected a KeyPackage")
    };
    Proposal::Add(Box::new(kp))
}

/// The initial members' KeyPackages: B's, kept with its private keys, and
/// `n - 2` fillers' as Add proposals.
pub fn initial_key_packages(
    env: &Env<'_>,
    rng: &mut ChaRng,
    b: &Identity,
    n: usize,
) -> (NewKeyPackage, Vec<Proposal>) {
    let b_kp = b.key_package(env, rng);
    let mut adds = vec![add_proposal(&encode_key_package(&b_kp))];
    for i in 2..n {
        let filler = Identity::new(rng, format!("filler-{i}"));
        adds.push(add_proposal(&encode_key_package(
            &filler.key_package(env, rng),
        )));
    }
    (b_kp, adds)
}

/// The join input for `kp`.
#[must_use]
pub fn join_input(kp: &NewKeyPackage) -> JoinInput<'_> {
    JoinInput {
        key_package: &kp.key_package,
        private: &kp.private,
        ratchet_tree: None,
        policy: policy(),
    }
}

/// Extracts a Welcome.
///
/// # Panics
///
/// Panics if the message holds something else.
#[must_use]
pub fn welcome(m: MlsMessage) -> emls::messages::Welcome {
    let MlsMessageBody::Welcome(w) = m.body else {
        panic!("expected a Welcome")
    };
    w
}

/// The emls core fixture.
pub struct EmlsCore {
    /// The environment.
    env: Env<'static>,
    /// The randomness source of every emls member.
    rng: ChaRng,
    /// A's identity.
    a: Identity,
    /// A's group.
    ga: Group,
    /// B's group.
    gb: Group,
    /// The number of members.
    n: usize,
    /// The joiners created so far, for unique names.
    joiners: usize,
}

impl EmlsCore {
    /// A commits with `options`, stages and merges; returns the commit and
    /// the Welcome, if any.
    fn commit_with(&mut self, options: CommitOptions) -> (MlsMessage, Option<MlsMessage>) {
        let signer = self.a.signer();
        let step = self
            .ga
            .commit(&self.env, &mut self.rng, options, &NoPsks)
            .expect("commit starts");
        let out = drive(step, &self.env, &mut self.rng, &signer).expect("commit completes");
        let _changes = self.ga.stage(&out.staged).expect("stages");
        let _ = self.ga.merge(out.staged).expect("merges");
        (out.message, out.welcome)
    }
}

impl Side for EmlsCore {
    type Joiner = NewKeyPackage;
    type Joined = Group;

    const NAME: &'static str = "emls-core";

    fn build(n: usize) -> Self {
        let env = env();
        let mut rng = ChaRng::new(1);
        let a = Identity::new(&mut rng, "a".into());
        let b = Identity::new(&mut rng, "b".into());
        let step = Group::create(&env, &mut rng, a.create_params()).expect("starts");
        let ga = drive(step, &env, &mut rng, &a.signer())
            .expect("creates")
            .group;
        let (b_kp, adds) = initial_key_packages(&env, &mut rng, &b, n);
        // B's group is replaced once B joins below.
        let gb = crate::copy(&env, &ga);
        let mut s = Self {
            env,
            rng,
            a,
            ga,
            gb,
            n,
            joiners: 0,
        };
        let (_, w) = s.commit_with(commit_options(adds));
        let w = welcome(w.expect("a Welcome"));
        s.gb = Group::join(&env, &w, join_input(&b_kp), &NoPsks)
            .expect("B joins")
            .group;
        s
    }

    fn encrypt(&mut self) -> Vec<u8> {
        let unsigned = self
            .ga
            .frame_application(&self.env, PAYLOAD.to_vec(), vec![])
            .expect("frames");
        let signature = ops()
            .sign(&self.a.sig, &unsigned.request().content)
            .expect("signs");
        let response = SignResponse {
            signature,
            public_key: Some(&self.a.public),
        };
        let sent = self
            .ga
            .send(&self.env, &mut self.rng, unsigned, response, 0)
            .expect("sends");
        encode(&sent.message)
    }

    fn decrypt(&mut self, message: &[u8]) {
        let m = decode(message);
        let (received, _changes) = self.gb.process(&self.env, &m, &NoPsks).expect("decrypts");
        assert!(matches!(
            received,
            emls::group::Received::Application { .. }
        ));
    }

    fn commit(&mut self) -> Vec<u8> {
        let (c, _) = self.commit_with(commit_options(vec![]));
        encode(&c)
    }

    fn process(&mut self, commit: &[u8]) {
        let m = decode(commit);
        let (received, _changes) = self.gb.process(&self.env, &m, &NoPsks).expect("processes");
        assert!(matches!(received, emls::group::Received::Commit { .. }));
    }

    fn new_joiner(&mut self) -> (Vec<u8>, NewKeyPackage) {
        self.joiners += 1;
        let id = Identity::new(&mut self.rng, format!("joiner-{}", self.joiners));
        let kp = id.key_package(&self.env, &mut self.rng);
        (encode_key_package(&kp), kp)
    }

    fn add(&mut self, key_package: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (c, w) = self.commit_with(commit_options(vec![add_proposal(key_package)]));
        (encode(&c), encode(&w.expect("a Welcome")))
    }

    fn join(&mut self, joiner: NewKeyPackage, welcome_bytes: &[u8]) -> Group {
        let w = welcome(decode(welcome_bytes));
        Group::join(&self.env, &w, join_input(&joiner), &NoPsks)
            .expect("joins")
            .group
    }

    fn remove_last(&mut self) -> Vec<u8> {
        let leaf = LeafIndex(u32::try_from(self.n).expect("small"));
        let (c, _) = self.commit_with(commit_options(vec![Proposal::Remove(leaf)]));
        encode(&c)
    }

    fn view(&self, _who: Who) -> Option<StoreView> {
        None
    }

    fn joiner_view(_joiner: &NewKeyPackage) -> Option<StoreView> {
        None
    }

    fn joined_view(_joined: &Group) -> Option<StoreView> {
        None
    }

    fn load_b(&mut self) -> Box<dyn std::any::Any> {
        Box::new(self.gb.state().clone())
    }
}

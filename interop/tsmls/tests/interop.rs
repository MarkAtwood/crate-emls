//! emls and ts-mls (TypeScript) share groups: each side creates groups the
//! other joins by Welcome and by external commit, both send commits with
//! paths (as PublicMessage and PrivateMessage), removals, Update and
//! Remove proposals the other side commits by reference, and application
//! data, and every member agrees on the epoch, the epoch authenticator and
//! an exported secret after every step.
//!
//! ts-mls runs as a child process (`driver.mjs`, under Node) that takes
//! one command per line and answers one line, binary values in hex. Its
//! packages are installed once per test run by `npm ci` from the
//! committed `package-lock.json`, whose integrity hashes pin them. ts-mls
//! is not treated as a reference: a disagreement is adjudicated against
//! RFC 9420.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::OnceLock;

use emls::Env;
use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, LeafChange, NoPsks, Received,
};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal, ProtocolVersion, WireFormat,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls_codec::{Encode, decode_exact};
use emls_crypto::{
    CryptoError, CryptoProvider, HpkeCiphertext, HpkePrivateKey, RandomSource, Secret,
    SignaturePrivateKey, SignatureScheme, SuiteOps,
};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use shake::{ExtendableOutput as _, Shake256, Update as _, XofReader as _};

/// The suite most scenarios use: MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// ts-mls 2.0.0's `MLS_256_XWING_AES128GCM_SHA256_Ed25519`, a provisional
/// code point: X-Wing, AES-128-GCM, HKDF-SHA256 and SHA-256, Ed25519.
const TS_XWING: CipherSuite = CipherSuite(0xf013);

/// The draft-ietf-mls-pq-ciphersuites-08 suite of the same algorithms as
/// [`TS_XWING`].
const EMLS_XWING: CipherSuite = CipherSuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_ED25519;

/// emls's operations for one suite, but with the `DeriveKeyPair` of
/// `@hpke/hybridkem-x-wing` 0.7.1, ts-mls's X-Wing.
///
/// It derives an X-Wing key pair from the seed `SHAKE256(ikm)` (32
/// octets), as hpke-rs 0.7 does for OpenMLS, where draft-ietf-hpke-pq,
/// which draft-ietf-mls-pq-ciphersuites-08 cites, derives it as
/// `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", Nsk)`, as emls does.
/// With the draft's derivation the two cannot share a group (ts-mls
/// refuses the Welcome: "Derived public key does not match the ratchet
/// tree"), so this uses the package's derivation to cross-check
/// everything else; emls's own is checked against the draft's vectors in
/// emls-crypto-rustcrypto. Both store an X-Wing private key as its seed.
#[derive(Debug)]
struct Legacy(CipherSuite);

impl Legacy {
    /// emls's operations for the suite.
    fn inner(&self) -> &'static dyn SuiteOps {
        RustCryptoProvider
            .suite(self.0)
            .expect("emls implements the suite")
    }
}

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

/// The operations ts-mls's X-Wing suite is answered with.
static LEGACY: Legacy = Legacy(EMLS_XWING);

/// emls's backend, which also answers to ts-mls's code point
/// [`TS_XWING`] with the [`Legacy`] operations of [`EMLS_XWING`], so that
/// the two can share a group in it.
#[derive(Debug)]
struct Aliased;

impl CryptoProvider for Aliased {
    fn suite(&self, suite: CipherSuite) -> Option<&dyn SuiteOps> {
        if suite == TS_XWING {
            Some(&LEGACY)
        } else {
            RustCryptoProvider.suite(suite)
        }
    }

    fn supported_suites(&self) -> Vec<CipherSuite> {
        let mut suites = RustCryptoProvider.supported_suites();
        suites.push(TS_XWING);
        suites
    }
}

/// A lifetime that never expires, as the driver gives ts-mls's leaves.
const FOREVER: Lifetime = Lifetime {
    not_before: 0,
    not_after: u64::MAX,
};

/// The policy of every emls member here: the default, except that the
/// total leaf lifetime is not bounded (RFC 9420 §7.2), since the peer's
/// leaves, like [`FOREVER`], never expire.
fn policy() -> Policy {
    Policy {
        max_leaf_lifetime: u64::MAX,
        ..Policy::default()
    }
}

/// The emls operations of `suite`.
fn ops(suite: CipherSuite) -> &'static dyn SuiteOps {
    Aliased
        .suite(suite)
        .expect("the backend implements the suite")
}

/// The directory holding the driver, `package.json` and `package-lock.json`.
fn driver_dir() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// Installs the pinned ts-mls packages into `node_modules` once per run,
/// with `npm ci`, which checks every package against the lockfile's
/// integrity hash and runs no install scripts.
///
/// # Panics
///
/// Panics if npm is missing or the install fails: the tests must not pass
/// without the oracle.
fn install() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let output = Command::new("npm")
            .args(["ci", "--ignore-scripts", "--no-audit", "--no-fund"])
            .current_dir(driver_dir())
            .output()
            .unwrap_or_else(|e| {
                panic!("cannot run npm ({e}): the ts-mls interop tests need Node.js 20+ and npm")
            });
        assert!(
            output.status.success(),
            "npm ci failed ({}):\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    });
}

/// A running ts-mls driver.
struct Ts {
    /// The process.
    child: Child,
    /// Its requests.
    stdin: ChildStdin,
    /// Its replies.
    stdout: BufReader<ChildStdout>,
}

impl Ts {
    /// Starts a driver, installing ts-mls first if this run has not.
    ///
    /// # Panics
    ///
    /// Panics if Node cannot be started.
    fn start() -> Self {
        install();
        let mut child = Command::new("node")
            .arg(driver_dir().join("driver.mjs"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| {
                panic!("cannot run node ({e}): the ts-mls interop tests need Node.js 20+")
            });
        let stdin = child.stdin.take().expect("stdin is piped");
        let stdout = BufReader::new(child.stdout.take().expect("stdout is piped"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    /// Sends a request and returns the reply's words after "ok", or the
    /// error text.
    fn try_ask(&mut self, request: &str) -> Result<Vec<String>, String> {
        writeln!(self.stdin, "{request}").expect("the driver reads its requests");
        self.stdin.flush().expect("the driver reads its requests");
        let mut line = String::new();
        let read = self
            .stdout
            .read_line(&mut line)
            .expect("the driver's replies are UTF-8 lines");
        if read == 0 {
            return Err("the driver exited (its stderr is above)".into());
        }
        let mut words = line.split_whitespace().map(str::to_owned);
        match words.next().as_deref() {
            Some("ok") => Ok(words.collect()),
            _ => Err(line.trim().to_owned()),
        }
    }

    /// Sends a request that must succeed.
    #[track_caller]
    fn ask(&mut self, request: &str) -> Vec<String> {
        let command = request.split(' ').next().unwrap_or_default();
        self.try_ask(request)
            .unwrap_or_else(|e| panic!("ts-mls {command}: {e}"))
    }

    /// Sends a request carrying `message`.
    #[track_caller]
    fn ask_with(&mut self, command: &str, name: &str, message: &MlsMessage) -> Vec<String> {
        self.ask(&format!(
            "{command} {name} {}",
            hex(&message.to_bytes().expect("emls encodes its message"))
        ))
    }
}

impl Drop for Ts {
    fn drop(&mut self) {
        // The driver may already have exited; either way it must not
        // outlive the test.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Encodes hex, `-` for nothing.
fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        return "-".into();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Decodes hex, `-` for nothing.
fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("the driver sends hex"))
        .collect()
}

/// Decodes an MLSMessage from hex.
#[track_caller]
fn message(s: &str) -> MlsMessage {
    decode_exact(&unhex(s)).expect("emls decodes ts-mls's message")
}

/// Decodes a KeyPackage MLSMessage from hex.
#[track_caller]
fn key_package(s: &str) -> Proposal {
    let MlsMessageBody::KeyPackage(kp) = message(s).body else {
        panic!("expected a KeyPackage")
    };
    Proposal::Add(Box::new(kp))
}

/// An emls member.
struct Emls {
    /// The group, once created or joined.
    group: Option<Group>,
    /// The signature key.
    sig: SignaturePrivateKey,
    /// The signature public key.
    public: Vec<u8>,
    /// The name, the basic credential's identity.
    name: &'static str,
    /// The cipher suite.
    suite: CipherSuite,
}

impl Emls {
    /// A new member named `name`, in suite 1.
    fn new(rng: &mut TestRng, name: &'static str) -> Self {
        Self::in_suite(rng, name, SUITE)
    }

    /// A new member named `name`, in `suite`.
    fn in_suite(rng: &mut TestRng, name: &'static str, suite: CipherSuite) -> Self {
        let (sig, public) = ops(suite)
            .signature_key_pair(rng)
            .expect("the test RNG does not fail");
        Self {
            group: None,
            sig,
            public,
            name,
            suite,
        }
    }

    /// The member's group.
    fn group(&mut self) -> &mut Group {
        self.group.as_mut().expect("the member is in a group")
    }

    /// The member's signer.
    fn signer(&self) -> KeySigner<'_> {
        KeySigner {
            ops: ops(self.suite),
            key: &self.sig,
        }
    }

    /// The member's credential.
    fn credential(&self) -> Credential {
        Credential::Basic {
            identity: self.name.as_bytes().to_vec(),
        }
    }

    /// Creates a group.
    fn create(&mut self, env: &Env<'_>, rng: &mut TestRng, group_id: &[u8]) {
        let step = Group::create(
            env,
            rng,
            CreateParams {
                group_id: group_id.to_vec(),
                cipher_suite: self.suite,
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: Capabilities::default(),
                lifetime: FOREVER,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
                policy: policy(),
            },
        )
        .expect("group creation starts");
        self.group = Some(
            drive(step, env, rng, &self.signer())
                .expect("emls creates the group")
                .group,
        );
    }

    /// A KeyPackage, as an MLSMessage.
    fn key_package(&self, env: &Env<'_>, rng: &mut TestRng) -> (NewKeyPackage, MlsMessage) {
        let step = create_key_package(
            env,
            rng,
            KeyPackageParams {
                cipher_suite: self.suite,
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: Capabilities::default(),
                lifetime: FOREVER,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("KeyPackage creation starts");
        let kp = drive(step, env, rng, &self.signer()).expect("emls creates a KeyPackage");
        let message = MlsMessage {
            version: ProtocolVersion::MLS10,
            body: MlsMessageBody::KeyPackage(kp.key_package.clone()),
        };
        (kp, message)
    }

    /// Joins from `welcome`, given in hex, with `kp`, taking the ratchet
    /// tree from the Welcome's extension.
    #[track_caller]
    fn join(&mut self, env: &Env<'_>, welcome: &str, kp: &NewKeyPackage) {
        let MlsMessageBody::Welcome(w) = &message(welcome).body else {
            panic!("expected a Welcome")
        };
        let joined = Group::join(
            env,
            w,
            JoinInput {
                key_package: &kp.key_package,
                private: &kp.private,
                ratchet_tree: None,
                policy: policy(),
            },
            &NoPsks,
        )
        .expect("emls joins from ts-mls's Welcome");
        self.group = Some(joined.group);
    }

    /// Commits with `options` and merges at once; returns the commit and
    /// Welcome.
    fn commit(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        options: CommitOptions,
    ) -> (MlsMessage, Option<MlsMessage>) {
        let signer = KeySigner {
            ops: ops(self.suite),
            key: &self.sig,
        };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .commit(env, rng, options, &NoPsks)
            .expect("the commit starts");
        let out = drive(step, env, rng, &signer).expect("emls commits");
        let _ = group.stage(&out.staged).expect("emls stages its commit");
        let _ = group.merge(out.staged).expect("emls merges its commit");
        (out.message, out.welcome)
    }

    /// Encrypts application data.
    fn send(&mut self, env: &Env<'_>, rng: &mut TestRng, data: &[u8]) -> MlsMessage {
        let sig = self.sig.clone();
        let ops = ops(self.suite);
        let group = self.group();
        let unsigned = group
            .frame_application(env, data.to_vec(), vec![])
            .expect("emls frames application data");
        let signature = ops
            .sign(&sig, &unsigned.request().content)
            .expect("Ed25519 signing does not fail");
        group
            .send(env, rng, unsigned, signature, 0)
            .expect("emls sends application data")
            .message
    }

    /// Sends `proposal` as `wire_format`; emls caches it as its own.
    fn propose(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        proposal: Proposal,
        wire_format: WireFormat,
    ) -> MlsMessage {
        let sig = self.sig.clone();
        let ops = ops(self.suite);
        let group = self.group();
        let unsigned = group
            .frame_proposal(env, proposal, wire_format, vec![])
            .expect("emls frames the proposal");
        let signature = ops
            .sign(&sig, &unsigned.request().content)
            .expect("Ed25519 signing does not fail");
        group
            .send(env, rng, unsigned, signature, 0)
            .expect("emls sends the proposal")
            .message
    }

    /// Sends an Update proposal with a fresh leaf key as `wire_format`;
    /// emls keeps the new key until a commit settles it.
    fn propose_update(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        wire_format: WireFormat,
    ) -> MlsMessage {
        let signer = KeySigner {
            ops: ops(self.suite),
            key: &self.sig,
        };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .frame_update(env, rng, LeafChange::default(), wire_format, vec![])
            .expect("the Update starts");
        let unsigned = drive(step, env, rng, &signer).expect("emls signs the new leaf");
        let signature = ops(self.suite)
            .sign(&self.sig, &unsigned.request().content)
            .expect("Ed25519 signing does not fail");
        group
            .send(env, rng, unsigned, signature, 0)
            .expect("emls sends the Update")
            .message
    }

    /// Processes a message from ts-mls, given in hex.
    #[track_caller]
    fn process(&mut self, env: &Env<'_>, m: &str) -> Received {
        self.group()
            .process(env, &message(m), &NoPsks)
            .expect("emls processes ts-mls's message")
            .0
    }
}

/// The emls environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &Aliased,
        registry,
        now: 1,
    }
}

/// Asserts that an emls member and the ts-mls clients `names` agree on the
/// epoch, its authenticator and an exported secret.
#[track_caller]
fn agree(emls: &mut Emls, ts: &mut Ts, names: &[&str]) {
    let registry = Registry::new();
    let env = env(&registry);
    let group = emls.group();
    let ours = [
        group.state().epoch().to_string(),
        hex(group.epoch_authenticator()),
        hex(group
            .export(&env, b"interop", b"ctx", 32)
            .expect("emls exports")
            .as_bytes()),
    ];
    for name in names {
        assert_eq!(ts.ask(&format!("state {name}")), ours, "{name} agrees");
    }
}

/// emls creates the group and adds two ts-mls members by Welcome, from
/// KeyPackages full of GREASE values; everyone exchanges data; ts-mls
/// commits with a path as a PublicMessage and as a PrivateMessage; emls
/// commits privately; emls removes one ts-mls member, who sees that it was
/// removed.
#[test]
fn emls_creates_tsmls_joins() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let mut ts = Ts::start();
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"emls-tsmls");
    for name in ["bob", "carol"] {
        ts.ask(&format!("client {name} 1"));
        let kp = ts.ask(&format!("keypackage {name}"));
        let (commit, welcome) = alice.commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![key_package(&kp[0])],
                ..CommitOptions::default()
            },
        );
        if name == "carol" {
            assert_eq!(ts.ask_with("handle", "bob", &commit), ["commit", "2"]);
        }
        ts.ask_with("join", name, &welcome.expect("an Add yields a Welcome"));
    }
    agree(&mut alice, &mut ts, &["bob", "carol"]);

    let m = alice.send(&env, rng, b"hello from emls");
    for name in ["bob", "carol"] {
        assert_eq!(
            ts.ask_with("handle", name, &m),
            ["application", hex(b"hello from emls").as_str()]
        );
    }
    let m = ts.ask(&format!("send bob {}", hex(b"hello from ts-mls")));
    assert!(matches!(
        alice.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"hello from ts-mls"
    ));
    assert_eq!(
        ts.ask(&format!("handle carol {}", m[0])),
        ["application", hex(b"hello from ts-mls").as_str()]
    );

    for wire in ["public", "private"] {
        let c = ts.ask(&format!("commit bob {wire}"));
        assert!(matches!(
            alice.process(&env, &c[0]),
            Received::Commit { .. }
        ));
        ts.ask(&format!("handle carol {}", c[0]));
        ts.ask("merge bob");
        agree(&mut alice, &mut ts, &["bob", "carol"]);
    }

    let (c, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            ..CommitOptions::default()
        },
    );
    ts.ask_with("handle", "bob", &c);
    ts.ask_with("handle", "carol", &c);
    agree(&mut alice, &mut ts, &["bob", "carol"]);

    let (c, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(2))],
            ..CommitOptions::default()
        },
    );
    ts.ask_with("handle", "bob", &c);
    assert_eq!(ts.ask_with("handle", "carol", &c), ["removed"]);
    agree(&mut alice, &mut ts, &["bob"]);
}

/// ts-mls creates the group and adds an emls member without a path; emls
/// adds a second ts-mls member with a path; each side commits the other's
/// Update proposal and Remove proposal by reference; ts-mls adds a member
/// the emls member follows; data flows both ways; finally ts-mls removes
/// the emls member, who sees that it was removed.
#[test]
fn tsmls_creates_emls_joins() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let mut ts = Ts::start();
    ts.ask("client alice 1");
    ts.ask(&format!("create alice {}", hex(b"tsmls-emls")));
    let mut bob = Emls::new(rng, "bob");
    let (kp, kp_message) = bob.key_package(&env, rng);
    let added = ts.ask_with("add", "alice", &kp_message);
    ts.ask("merge alice");
    bob.join(&env, &added[1], &kp);
    agree(&mut bob, &mut ts, &["alice"]);

    ts.ask("client carol 1");
    let carol_kp = ts.ask("keypackage carol");
    let (c, w) = bob.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![key_package(&carol_kp[0])],
            ..CommitOptions::default()
        },
    );
    ts.ask_with("handle", "alice", &c);
    ts.ask_with("join", "carol", &w.expect("an Add yields a Welcome"));
    agree(&mut bob, &mut ts, &["alice", "carol"]);

    // An Update from ts-mls, committed by emls by reference: Alice's path
    // secret is encrypted to her new leaf key.
    let update = ts.ask("update alice public");
    assert!(matches!(
        bob.process(&env, &update[0]),
        Received::Proposal { .. }
    ));
    assert_eq!(ts.ask(&format!("handle carol {}", update[0])), ["proposal"]);
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    ts.ask_with("handle", "alice", &c);
    ts.ask_with("handle", "carol", &c);
    agree(&mut bob, &mut ts, &["alice", "carol"]);

    // An Update from emls, sent privately and committed by ts-mls by
    // reference.
    let update = bob.propose_update(&env, rng, WireFormat::PRIVATE_MESSAGE);
    assert_eq!(ts.ask_with("handle", "alice", &update), ["proposal"]);
    assert_eq!(ts.ask_with("handle", "carol", &update), ["proposal"]);
    let c = ts.ask("commit carol private");
    assert!(matches!(bob.process(&env, &c[0]), Received::Commit { .. }));
    ts.ask(&format!("handle alice {}", c[0]));
    ts.ask("merge carol");
    agree(&mut bob, &mut ts, &["alice", "carol"]);

    // A Remove proposal from ts-mls, committed by emls by reference: Carol
    // proposes removing Alice, who also sees the proposal.
    let remove = ts.ask("propose-remove carol 0 private");
    assert!(matches!(
        bob.process(&env, &remove[0]),
        Received::Proposal { .. }
    ));
    assert_eq!(ts.ask(&format!("handle alice {}", remove[0])), ["proposal"]);
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    ts.ask_with("handle", "carol", &c);
    assert_eq!(ts.ask_with("handle", "alice", &c), ["removed"]);
    agree(&mut bob, &mut ts, &["carol"]);

    // ts-mls adds Dave without a path, in the blank leaf Alice left.
    ts.ask("client dave 1");
    let dave_kp = ts.ask("keypackage dave");
    let added = ts.ask(&format!("add carol {} private", dave_kp[0]));
    let Received::Commit { added: leaves, .. } = bob.process(&env, &added[0]) else {
        panic!("expected a Commit")
    };
    assert_eq!(leaves, [LeafIndex(0)], "Dave takes the leftmost blank leaf");
    ts.ask("merge carol");
    ts.ask(&format!("join dave {}", added[1]));
    agree(&mut bob, &mut ts, &["carol", "dave"]);

    // A Remove proposal from emls, committed by ts-mls by reference.
    let remove = bob.propose(
        &env,
        rng,
        Proposal::Remove(LeafIndex(0)),
        WireFormat::PUBLIC_MESSAGE,
    );
    assert_eq!(ts.ask_with("handle", "carol", &remove), ["proposal"]);
    assert_eq!(ts.ask_with("handle", "dave", &remove), ["proposal"]);
    let c = ts.ask("commit carol public");
    assert!(matches!(bob.process(&env, &c[0]), Received::Commit { .. }));
    assert_eq!(ts.ask(&format!("handle dave {}", c[0])), ["removed"]);
    ts.ask("merge carol");
    agree(&mut bob, &mut ts, &["carol"]);

    let m = ts.ask(&format!("send carol {}", hex(b"still here")));
    assert!(matches!(
        bob.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"still here"
    ));
    let m = bob.send(&env, rng, b"so am I");
    assert_eq!(
        ts.ask_with("handle", "carol", &m),
        ["application", hex(b"so am I").as_str()]
    );

    // ts-mls removes the emls member (Bob is at leaf 1).
    let c = ts.ask("remove carol 1 private");
    assert!(matches!(bob.process(&env, &c[0]), Received::Removed { .. }));
}

/// Each side joins the other's group by external commit, and application
/// data flows both ways afterwards.
#[test]
fn external_joins_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);
    let mut ts = Ts::start();

    // emls joins a ts-mls group.
    ts.ask("client alice 1");
    ts.ask(&format!("create alice {}", hex(b"tsmls-external")));
    let gi = ts.ask("group-info alice");
    let MlsMessageBody::GroupInfo(gi) = message(&gi[0]).body else {
        panic!("expected a GroupInfo")
    };
    let mut bob = Emls::new(rng, "bob");
    let step = Group::join_external(
        &env,
        rng,
        &gi,
        None,
        ExternalJoinParams {
            credential: bob.credential(),
            signature_key: bob.public.clone(),
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync: None,
            authenticated_data: vec![],
            policy: policy(),
            pending: Vec::new(),
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        &NoPsks,
    )
    .expect("the external join starts");
    let joined = drive(step, &env, rng, &bob.signer()).expect("emls joins externally");
    bob.group = Some(joined.group);
    assert_eq!(
        ts.ask_with("handle", "alice", &joined.message),
        ["commit", "1"]
    );
    agree(&mut bob, &mut ts, &["alice"]);
    let m = bob.send(&env, rng, b"joined");
    assert_eq!(
        ts.ask_with("handle", "alice", &m),
        ["application", hex(b"joined").as_str()]
    );
    let m = ts.ask(&format!("send alice {}", hex(b"welcome")));
    assert!(matches!(
        bob.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"welcome"
    ));

    // ts-mls joins an emls group.
    let mut dave = Emls::new(rng, "dave");
    dave.create(&env, rng, b"emls-external");
    let gi = drive(
        dave.group()
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .expect("emls frames its GroupInfo"),
        &env,
        rng,
        &dave.signer(),
    )
    .expect("Ed25519 signing does not fail");
    let gi = MlsMessage {
        version: ProtocolVersion::MLS10,
        body: MlsMessageBody::GroupInfo(gi),
    };
    ts.ask("client erin 1");
    let commit = ts.ask_with("external-join", "erin", &gi);
    assert!(matches!(
        dave.process(&env, &commit[0]),
        Received::Commit { .. }
    ));
    agree(&mut dave, &mut ts, &["erin"]);
    let m = ts.ask(&format!("send erin {}", hex(b"joined")));
    assert!(matches!(
        dave.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"joined"
    ));
    let m = dave.send(&env, rng, b"welcome");
    assert_eq!(
        ts.ask_with("handle", "erin", &m),
        ["application", hex(b"welcome").as_str()]
    );
}

/// In ts-mls's X-Wing suite, numbered 0xf013 by ts-mls and 0x0010 by
/// draft-ietf-mls-pq-ciphersuites-08, each side creates a group the other
/// joins by Welcome; both commit with paths, as PublicMessage and
/// PrivateMessage, so that each encapsulates to the other's X-Wing keys,
/// and both send data. Every member agrees after every step. ts-mls's
/// X-Wing, ML-KEM and HPKE are its own (noble), independent of the
/// RustCrypto crates emls uses.
#[test]
fn xwing_suite_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(4);
    let mut ts = Ts::start();
    let suite = TS_XWING.0;

    let mut alice = Emls::in_suite(rng, "alice", TS_XWING);
    alice.create(&env, rng, b"emls-xwing");
    ts.ask(&format!("client bob {suite}"));
    let kp = ts.ask("keypackage bob");
    let (_, welcome) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![key_package(&kp[0])],
            ..CommitOptions::default()
        },
    );
    ts.ask_with("join", "bob", &welcome.expect("an Add yields a Welcome"));
    agree(&mut alice, &mut ts, &["bob"]);
    for wire in ["public", "private"] {
        let c = ts.ask(&format!("commit bob {wire}"));
        assert!(matches!(
            alice.process(&env, &c[0]),
            Received::Commit { .. }
        ));
        ts.ask("merge bob");
        agree(&mut alice, &mut ts, &["bob"]);
    }
    let (c, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            ..CommitOptions::default()
        },
    );
    ts.ask_with("handle", "bob", &c);
    agree(&mut alice, &mut ts, &["bob"]);
    let m = alice.send(&env, rng, b"post-quantum");
    assert_eq!(
        ts.ask_with("handle", "bob", &m),
        ["application", hex(b"post-quantum").as_str()]
    );

    ts.ask(&format!("client carol {suite}"));
    ts.ask(&format!("create carol {}", hex(b"tsmls-xwing")));
    let mut dave = Emls::in_suite(rng, "dave", TS_XWING);
    let (kp, kp_message) = dave.key_package(&env, rng);
    let added = ts.ask_with("add", "carol", &kp_message);
    ts.ask("merge carol");
    dave.join(&env, &added[1], &kp);
    agree(&mut dave, &mut ts, &["carol"]);
    let c = ts.ask("commit carol private");
    assert!(matches!(dave.process(&env, &c[0]), Received::Commit { .. }));
    ts.ask("merge carol");
    agree(&mut dave, &mut ts, &["carol"]);
    let (c, _) = dave.commit(&env, rng, CommitOptions::default());
    ts.ask_with("handle", "carol", &c);
    agree(&mut dave, &mut ts, &["carol"]);
    let m = ts.ask(&format!("send carol {}", hex(b"from ts-mls")));
    assert!(matches!(
        dave.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"from ts-mls"
    ));
}

/// The signed bytes' content: the `LeafNodeTBS` the label covers.
const COFACTOR_CONTENT: &str = "61206c656166206e6f64652074686174206576657279206d656d6265722068617320746f206a75646765207468652073616d6520776179";
/// An honest Ed25519 key plus a point of order 8.
const COFACTOR_KEY: &str = "5e3c61e750df5f4b2c2d91c167ef3f6c5636c71b5cdc5e117920f6b9c33d9780";
/// A signature the cofactored equation accepts and the cofactorless one refuses.
const COFACTOR_SIG: &str = "3d4144cb3bf171aff24675965046e551e7e9a75158b190f999ef0ec30ad5db698be087e9b8ec07746b750375184ed095ee4ea88a9fcd12763200ccab7d956504";

/// An ordinary key and signature over the same content, as a control.
const HONEST_KEY: &str = "4471ea141f5bf5fbff2979eef4542b3ef8256f036256e2528497de6e19bc319f";
/// The control's signature, which every implementation accepts.
const HONEST_SIG: &str = "aa3410a20115b22168bcd55263c36b57a5bceb9a8caf62562f8ff870cbea635331d7288a11bab6f7364a087805c28bcbd556a3528b74cded16b1d4e09725c204";

/// Which Ed25519 verification equation ts-mls uses.
///
/// RFC 8032 §5.1.7 permits the cofactored equation `[8][S]B = [8]R +
/// [8][k]A` or the cofactorless one `[S]B = R + [k]A`. They differ only
/// when the difference is a small-order point other than the identity,
/// which no honest signer produces: the key is an honest key plus a
/// point `T` of order 8, and `S` is computed for it, so the difference
/// is `-[k]T`. RFC 9420 names no rule, so members that disagree split,
/// which is the MLS list thread "Signature verification can split an
/// MLS group" (Ronald Peters, 2026-11-24).
///
/// emls refuses this signature and Bouncy Castle accepts it. This
/// records where ts-mls falls, so that which behaviour is the common
/// one is settled by measurement rather than by reading.
#[test]
fn ts_mls_refuses_the_torsion_signature() {
    let mut ts = Ts::start();
    // A control first: an ordinary signature over the same content,
    // which every implementation accepts. Without it a "false" below
    // could mean a mis-built request rather than a judgement.
    assert_eq!(
        ts.ask(&format!(
            "verify-label {} {HONEST_KEY} LeafNodeTBS {COFACTOR_CONTENT} {HONEST_SIG}",
            SUITE.0
        ))
        .first()
        .map(String::as_str),
        Some("true"),
        "the control signature must verify, or the request is malformed"
    );

    let reply = ts.ask(&format!(
        "verify-label {} {COFACTOR_KEY} LeafNodeTBS {COFACTOR_CONTENT} {COFACTOR_SIG}",
        SUITE.0
    ));
    let accepted = reply.first().map(String::as_str) == Some("true");
    println!("ts-mls accepts the torsion signature: {accepted}");
    assert!(
        !accepted,
        "ts-mls accepted it, so it verifies cofactored and lands opposite emls"
    );
}

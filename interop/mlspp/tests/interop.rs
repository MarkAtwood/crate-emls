//! emls and Cisco's MLSpp (C++) share groups: each side creates groups the
//! other joins by Welcome and by external commit, both send commits with
//! paths (as PublicMessage and PrivateMessage), removals, Update and
//! Remove proposals the other side commits by reference, and application
//! data, and every member agrees on the epoch, the epoch authenticator and
//! an exported secret after every step. A further test sends MLSpp a
//! commit naming a proposal it never received, and others have MLSpp join
//! a subgroup branch and a reinitialized group whose members do not match
//! the old group's.
//!
//! MLSpp runs as a child process (`driver/driver.cpp`) that takes one
//! command per line and answers one line, binary values in hex, as the
//! bcmls and ts-mls drivers do. The test builds MLSpp and the driver once
//! per run with CMake into `CARGO_TARGET_TMPDIR`, from the source
//! `scripts/fetch-test-vectors.sh` pins in `testdata/`. MLSpp is not
//! treated as a reference: a disagreement is adjudicated against RFC 9420.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::OnceLock;

use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, LeafChange, NoPsks,
    PskStore, Received,
};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal, ProtocolVersion, ReInit, ResumptionPskUsage, WireFormat,
};
use emls::registry::Registry;
use emls::state::{GroupState, Policy};
use emls::step::{KeySigner, Keyring, Signer, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_codec::{Encode, decode_exact};
use emls_crypto::{CryptoProvider as _, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The suite both sides use: MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// A lifetime that never expires, as the driver gives MLSpp's leaves
/// (MLSpp's `Lifetime::create_default`).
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
fn suite_ops(suite: CipherSuite) -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(suite)
        .expect("the backend implements the suite")
}

/// The repository's root.
fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Runs `program --version` to check that a build tool is installed.
///
/// # Panics
///
/// Panics, naming `what`, if the program cannot be run.
fn require_tool(program: &str, what: &str) {
    let ok = Command::new(program)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        ok,
        "cannot run {program}: the MLSpp interop tests need {what} to build MLSpp"
    );
}

/// Runs a build command and panics with its output if it fails.
///
/// # Panics
///
/// Panics if the command cannot be started or exits unsuccessfully.
fn run_build(command: &mut Command, step: &str) {
    let output = command
        .output()
        .unwrap_or_else(|e| panic!("cannot run the MLSpp {step} ({e})"));
    assert!(
        output.status.success(),
        "the MLSpp {step} failed ({}); the tests need CMake 3.13+, a C++17 \
         compiler and OpenSSL's development headers:\n{}{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Builds MLSpp's libraries and the driver once per run, with CMake (and
/// Ninja when installed) into `CARGO_TARGET_TMPDIR`, and returns the
/// driver's path. Only the driver's target and the MLSpp libraries it
/// links are built, MLSpp's tests off. The package registry export MLSpp's
/// CMake file asks for is turned off, so the build writes nothing outside
/// its directory.
///
/// # Panics
///
/// Panics if the pinned source is missing, CMake or a compiler is missing,
/// or the build fails: the tests must not pass without the oracle.
fn driver() -> &'static Path {
    static DRIVER: OnceLock<PathBuf> = OnceLock::new();
    DRIVER.get_or_init(|| {
        let root = repo_root();
        for input in [
            "testdata/mlspp/CMakeLists.txt",
            "testdata/nlohmann_json/nlohmann/json.hpp",
        ] {
            assert!(
                root.join(input).exists(),
                "{input} is missing: run scripts/fetch-test-vectors.sh"
            );
        }
        require_tool("cmake", "CMake 3.13+");
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("driver");
        let build = Path::new(env!("CARGO_TARGET_TMPDIR")).join("mlspp-driver");
        let mut configure = Command::new("cmake");
        configure
            .arg("-S")
            .arg(&source)
            .arg("-B")
            .arg(&build)
            .arg("-DCMAKE_BUILD_TYPE=Release")
            .arg("-DCMAKE_EXPORT_NO_PACKAGE_REGISTRY=ON");
        let ninja = Command::new("ninja")
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success());
        if ninja && !build.join("CMakeCache.txt").exists() {
            configure.args(["-G", "Ninja"]);
        }
        run_build(&mut configure, "configuration");
        run_build(
            Command::new("cmake").arg("--build").arg(&build).args([
                "--target",
                "mlspp_driver",
                "--parallel",
            ]),
            "build",
        );
        build.join("mlspp_driver")
    })
}

/// A running MLSpp driver.
struct Mlspp {
    /// The process.
    child: Child,
    /// Its requests.
    stdin: ChildStdin,
    /// Its replies.
    stdout: BufReader<ChildStdout>,
}

impl Mlspp {
    /// Starts a driver, building it first if this run has not.
    ///
    /// # Panics
    ///
    /// Panics if the driver cannot be built or started.
    fn start() -> Self {
        let mut child = Command::new(driver())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot run the MLSpp driver ({e})"));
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
            .unwrap_or_else(|e| panic!("MLSpp {command}: {e}"))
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

impl Drop for Mlspp {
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
    decode_exact(&unhex(s)).expect("emls decodes MLSpp's message")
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
    /// The cipher suite of the member's keys and groups.
    suite: CipherSuite,
}

impl Emls {
    /// A new member named `name`, in [`SUITE`].
    fn new(rng: &mut TestRng, name: &'static str) -> Self {
        Self::in_suite(rng, name, SUITE)
    }

    /// A new member named `name`, in `suite`.
    fn in_suite(rng: &mut TestRng, name: &'static str, suite: CipherSuite) -> Self {
        let (sig, public) = suite_ops(suite)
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

    /// The member's suite operations.
    fn ops(&self) -> &'static dyn SuiteOps {
        suite_ops(self.suite)
    }

    /// The member's group.
    fn group(&mut self) -> &mut Group {
        self.group.as_mut().expect("the member is in a group")
    }

    /// The member's signer.
    fn signer(&self) -> KeySigner<'_> {
        KeySigner {
            ops: self.ops(),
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
        .expect("emls joins from MLSpp's Welcome");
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
        let ops = self.ops();
        let signer = KeySigner {
            ops,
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
        let ops = self.ops();
        let sig = self.sig.clone();
        let group = self.group();
        let unsigned = group
            .frame_application(env, data.to_vec(), vec![])
            .expect("emls frames application data");
        let signature = ops
            .sign(&sig, &unsigned.request().content)
            .expect("signing does not fail");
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
        let ops = self.ops();
        let sig = self.sig.clone();
        let group = self.group();
        let unsigned = group
            .frame_proposal(env, proposal, wire_format, vec![])
            .expect("emls frames the proposal");
        let signature = ops
            .sign(&sig, &unsigned.request().content)
            .expect("signing does not fail");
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
        let ops = self.ops();
        let signer = KeySigner {
            ops,
            key: &self.sig,
        };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .frame_update(env, rng, LeafChange::default(), wire_format, vec![])
            .expect("the Update starts");
        let unsigned = drive(step, env, rng, &signer).expect("emls signs the new leaf");
        let signature = ops
            .sign(&self.sig, &unsigned.request().content)
            .expect("signing does not fail");
        group
            .send(env, rng, unsigned, signature, 0)
            .expect("emls sends the Update")
            .message
    }

    /// Sends an Update proposal rotating the member's signature key to a
    /// new key pair, which it returns: the new leaf is signed by the new
    /// key, the proposal by the current one. The member keeps signing
    /// with the current key until a commit includes the Update.
    fn rotate_in_update(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
    ) -> (MlsMessage, (SignaturePrivateKey, Vec<u8>)) {
        let ops = self.ops();
        let (new_sig, new_public) = ops
            .signature_key_pair(rng)
            .expect("the test RNG does not fail");
        let old = KeySigner {
            ops,
            key: &self.sig,
        };
        let new = KeySigner { ops, key: &new_sig };
        let signers: [(&[u8], &dyn Signer); 2] = [(&self.public, &old), (&new_public, &new)];
        let keyring = Keyring { signers: &signers };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .frame_update(
                env,
                rng,
                LeafChange {
                    signature_key: Some(new_public.clone()),
                    ..LeafChange::default()
                },
                WireFormat::PRIVATE_MESSAGE,
                vec![],
            )
            .expect("the Update starts");
        let unsigned = drive(step, env, rng, &keyring).expect("emls signs the new leaf");
        let signature = keyring
            .sign_request(unsigned.request())
            .expect("signing does not fail");
        let message = group
            .send(env, rng, unsigned, signature, 0)
            .expect("emls sends the Update")
            .message;
        (message, (new_sig, new_public))
    }

    /// Commits with `options`, rotating the member's signature key in the
    /// commit's path, and merges at once; returns the commit and Welcome.
    fn commit_rotating(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        mut options: CommitOptions,
    ) -> (MlsMessage, Option<MlsMessage>) {
        let ops = self.ops();
        let (new_sig, new_public) = ops
            .signature_key_pair(rng)
            .expect("the test RNG does not fail");
        options.leaf = Some(LeafChange {
            signature_key: Some(new_public.clone()),
            ..LeafChange::default()
        });
        let old = KeySigner {
            ops,
            key: &self.sig,
        };
        let new = KeySigner { ops, key: &new_sig };
        let signers: [(&[u8], &dyn Signer); 2] = [(&self.public, &old), (&new_public, &new)];
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .commit(env, rng, options, &NoPsks)
            .expect("the commit starts");
        let out = drive(step, env, rng, &Keyring { signers: &signers }).expect("emls commits");
        let _ = group.stage(&out.staged).expect("emls stages its commit");
        let _ = group.merge(out.staged).expect("emls merges its commit");
        self.sig = new_sig;
        self.public = new_public;
        (out.message, out.welcome)
    }

    /// Processes a message from MLSpp, given in hex.
    #[track_caller]
    fn process(&mut self, env: &Env<'_>, m: &str) -> Received {
        self.group()
            .process(env, &message(m), &NoPsks)
            .expect("emls processes MLSpp's message")
            .0
    }
}

/// The emls environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// Asserts that an emls member and the MLSpp clients `names` agree on the
/// epoch, its authenticator and an exported secret.
#[track_caller]
fn agree(emls: &mut Emls, mlspp: &mut Mlspp, names: &[&str]) {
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
        assert_eq!(mlspp.ask(&format!("state {name}")), ours, "{name} agrees");
    }
}

/// Asserts that the MLSpp client `name` refuses `proposal`, given in hex,
/// a Remove proposal naming the client itself, as MLSpp's `State::valid`
/// does ("Invalid proposal"), though RFC 9420 Section 12.1.3 makes it
/// valid; see interop/README.md, Findings. The driver still keeps the
/// proposal, so the client recognizes the commit that removes it.
#[track_caller]
fn assert_refuses_own_removal(mlspp: &mut Mlspp, name: &str, proposal: &str) {
    let refused = mlspp
        .try_ask(&format!("handle {name} {proposal}"))
        .expect_err("MLSpp refuses a Remove proposal naming the receiver");
    assert!(
        refused.contains("Invalid proposal"),
        "MLSpp's refusal: {refused}"
    );
}

/// emls creates the group and adds two MLSpp members by Welcome, from
/// KeyPackages carrying MLSpp's GREASE values; everyone exchanges data;
/// MLSpp commits with a path as a PublicMessage and as a PrivateMessage;
/// emls commits privately; emls removes one MLSpp member, who sees that it
/// was removed.
fn emls_creates_mlspp_joins_in(suite: CipherSuite) {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let mut mlspp = Mlspp::start();
    let mut alice = Emls::in_suite(rng, "alice", suite);
    alice.create(&env, rng, b"emls-mlspp");
    for name in ["bob", "carol"] {
        mlspp.ask(&format!("client {name} {}", suite.0));
        let kp = mlspp.ask(&format!("keypackage {name}"));
        let (commit, welcome) = alice.commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![key_package(&kp[0])],
                ..CommitOptions::default()
            },
        );
        if name == "carol" {
            assert_eq!(mlspp.ask_with("handle", "bob", &commit), ["commit", "2"]);
        }
        mlspp.ask_with("join", name, &welcome.expect("an Add yields a Welcome"));
    }
    agree(&mut alice, &mut mlspp, &["bob", "carol"]);

    let m = alice.send(&env, rng, b"hello from emls");
    for name in ["bob", "carol"] {
        assert_eq!(
            mlspp.ask_with("handle", name, &m),
            ["application", hex(b"hello from emls").as_str()]
        );
    }
    let m = mlspp.ask(&format!("send bob {}", hex(b"hello from MLSpp")));
    assert!(matches!(
        alice.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"hello from MLSpp"
    ));
    assert_eq!(
        mlspp.ask(&format!("handle carol {}", m[0])),
        ["application", hex(b"hello from MLSpp").as_str()]
    );

    for wire in ["public", "private"] {
        let c = mlspp.ask(&format!("commit bob {wire}"));
        assert!(matches!(
            alice.process(&env, &c[0]),
            Received::Commit { .. }
        ));
        mlspp.ask(&format!("handle carol {}", c[0]));
        mlspp.ask("merge bob");
        agree(&mut alice, &mut mlspp, &["bob", "carol"]);
    }

    let (c, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            ..CommitOptions::default()
        },
    );
    mlspp.ask_with("handle", "bob", &c);
    mlspp.ask_with("handle", "carol", &c);
    agree(&mut alice, &mut mlspp, &["bob", "carol"]);

    let (c, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(2))],
            ..CommitOptions::default()
        },
    );
    mlspp.ask_with("handle", "bob", &c);
    assert_eq!(mlspp.ask_with("handle", "carol", &c), ["removed"]);
    agree(&mut alice, &mut mlspp, &["bob"]);
}

/// [`emls_creates_mlspp_joins_in`] in [`SUITE`].
#[test]
fn emls_creates_mlspp_joins() {
    emls_creates_mlspp_joins_in(SUITE);
}

/// MLSpp creates the group and adds an emls member without a path; emls
/// adds a second MLSpp member with a path; each side commits the other's
/// Update proposal and Remove proposal by reference; MLSpp adds a member
/// the emls member follows; data flows both ways; finally MLSpp removes
/// the emls member, who sees that it was removed.
fn mlspp_creates_emls_joins_in(suite: CipherSuite) {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let mut mlspp = Mlspp::start();
    mlspp.ask(&format!("client alice {}", suite.0));
    mlspp.ask(&format!("create alice {}", hex(b"mlspp-emls")));
    let mut bob = Emls::in_suite(rng, "bob", suite);
    let (kp, kp_message) = bob.key_package(&env, rng);
    let added = mlspp.ask_with("add", "alice", &kp_message);
    mlspp.ask("merge alice");
    bob.join(&env, &added[1], &kp);
    agree(&mut bob, &mut mlspp, &["alice"]);

    mlspp.ask(&format!("client carol {}", suite.0));
    let carol_kp = mlspp.ask("keypackage carol");
    let (c, w) = bob.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![key_package(&carol_kp[0])],
            ..CommitOptions::default()
        },
    );
    mlspp.ask_with("handle", "alice", &c);
    mlspp.ask_with("join", "carol", &w.expect("an Add yields a Welcome"));
    agree(&mut bob, &mut mlspp, &["alice", "carol"]);

    // An Update from MLSpp, committed by emls by reference: Alice's path
    // secret is encrypted to her new leaf key. The driver has already
    // handled the delivery service's echo for Alice.
    let update = mlspp.ask("update alice public");
    assert!(matches!(
        bob.process(&env, &update[0]),
        Received::Proposal { .. }
    ));
    assert_eq!(
        mlspp.ask(&format!("handle carol {}", update[0])),
        ["proposal"]
    );
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    mlspp.ask_with("handle", "alice", &c);
    mlspp.ask_with("handle", "carol", &c);
    agree(&mut bob, &mut mlspp, &["alice", "carol"]);

    // An Update from emls, sent privately and committed by MLSpp by
    // reference.
    let update = bob.propose_update(&env, rng, WireFormat::PRIVATE_MESSAGE);
    assert_eq!(mlspp.ask_with("handle", "alice", &update), ["proposal"]);
    assert_eq!(mlspp.ask_with("handle", "carol", &update), ["proposal"]);
    let c = mlspp.ask("commit carol private");
    assert!(matches!(bob.process(&env, &c[0]), Received::Commit { .. }));
    mlspp.ask(&format!("handle alice {}", c[0]));
    mlspp.ask("merge carol");
    agree(&mut bob, &mut mlspp, &["alice", "carol"]);

    // A Remove proposal from MLSpp, committed by emls by reference: Carol
    // proposes removing Alice, who also sees the proposal.
    let remove = mlspp.ask("propose-remove carol 0 private");
    assert!(matches!(
        bob.process(&env, &remove[0]),
        Received::Proposal { .. }
    ));
    assert_refuses_own_removal(&mut mlspp, "alice", &remove[0]);
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    mlspp.ask_with("handle", "carol", &c);
    assert_eq!(mlspp.ask_with("handle", "alice", &c), ["removed"]);
    agree(&mut bob, &mut mlspp, &["carol"]);

    // MLSpp adds Dave without a path, in the blank leaf Alice left.
    mlspp.ask(&format!("client dave {}", suite.0));
    let dave_kp = mlspp.ask("keypackage dave");
    let added = mlspp.ask(&format!("add carol {} private", dave_kp[0]));
    let Received::Commit { added: leaves, .. } = bob.process(&env, &added[0]) else {
        panic!("expected a Commit")
    };
    assert_eq!(leaves, [LeafIndex(0)], "Dave takes the leftmost blank leaf");
    mlspp.ask("merge carol");
    mlspp.ask(&format!("join dave {}", added[1]));
    agree(&mut bob, &mut mlspp, &["carol", "dave"]);

    // A Remove proposal from emls, committed by MLSpp by reference.
    let remove = bob.propose(
        &env,
        rng,
        Proposal::Remove(LeafIndex(0)),
        WireFormat::PUBLIC_MESSAGE,
    );
    assert_eq!(mlspp.ask_with("handle", "carol", &remove), ["proposal"]);
    assert_refuses_own_removal(
        &mut mlspp,
        "dave",
        &hex(&remove.to_bytes().expect("emls encodes its proposal")),
    );
    let c = mlspp.ask("commit carol public");
    assert!(matches!(bob.process(&env, &c[0]), Received::Commit { .. }));
    assert_eq!(mlspp.ask(&format!("handle dave {}", c[0])), ["removed"]);
    mlspp.ask("merge carol");
    agree(&mut bob, &mut mlspp, &["carol"]);

    let m = mlspp.ask(&format!("send carol {}", hex(b"still here")));
    assert!(matches!(
        bob.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"still here"
    ));
    let m = bob.send(&env, rng, b"so am I");
    assert_eq!(
        mlspp.ask_with("handle", "carol", &m),
        ["application", hex(b"so am I").as_str()]
    );

    // MLSpp removes the emls member (Bob is at leaf 1).
    let c = mlspp.ask("remove carol 1 private");
    assert!(matches!(bob.process(&env, &c[0]), Received::Removed { .. }));
}

/// [`mlspp_creates_emls_joins_in`] in [`SUITE`].
#[test]
fn mlspp_creates_emls_joins() {
    mlspp_creates_emls_joins_in(SUITE);
}

/// Both scenarios in the X448 and Ed448 suites, 0x0004 and 0x0006.
#[test]
fn x448_suites_interoperate() {
    for suite in [
        CipherSuite::MLS_256_DHKEMX448_AES256GCM_SHA512_ED448,
        CipherSuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_ED448,
    ] {
        emls_creates_mlspp_joins_in(suite);
        mlspp_creates_emls_joins_in(suite);
    }
}

/// Each side joins the other's group by external commit, and application
/// data flows both ways afterwards.
#[test]
fn external_joins_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);
    let mut mlspp = Mlspp::start();

    // emls joins an MLSpp group.
    mlspp.ask("client alice 1");
    mlspp.ask(&format!("create alice {}", hex(b"mlspp-external")));
    let gi = mlspp.ask("group-info alice");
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
        mlspp.ask_with("handle", "alice", &joined.message),
        ["commit", "1"]
    );
    agree(&mut bob, &mut mlspp, &["alice"]);
    let m = bob.send(&env, rng, b"joined");
    assert_eq!(
        mlspp.ask_with("handle", "alice", &m),
        ["application", hex(b"joined").as_str()]
    );
    let m = mlspp.ask(&format!("send alice {}", hex(b"welcome")));
    assert!(matches!(
        bob.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"welcome"
    ));

    // MLSpp joins an emls group.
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
    mlspp.ask("client erin 1");
    let commit = mlspp.ask_with("external-join", "erin", &gi);
    assert!(matches!(
        dave.process(&env, &commit[0]),
        Received::Commit { .. }
    ));
    agree(&mut dave, &mut mlspp, &["erin"]);
    let m = mlspp.ask(&format!("send erin {}", hex(b"joined")));
    assert!(matches!(
        dave.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"joined"
    ));
    let m = dave.send(&env, rng, b"welcome");
    assert_eq!(
        mlspp.ask_with("handle", "erin", &m),
        ["application", hex(b"welcome").as_str()]
    );
}

/// The proposal an MLSpp member misses in [`missed_proposal_refused`].
enum Missed {
    /// Alice's Update of her own leaf.
    Update,
    /// Alice's proposal to remove Dave.
    Remove,
}

/// MLSpp creates a group of Alice, the emls member Bob, Carol and (for a
/// missed Remove) Dave; Alice sends a proposal that reaches Bob but not
/// Carol, and Bob commits it by reference. Asserts that Alice follows the
/// commit, and that Carol refuses it, naming the reference she cannot
/// resolve (MLSpp's `State::must_resolve` throws "bad_optional_access")
/// and staying in her epoch, rather than skipping the reference as bcmls
/// 1.87 does (bcgit/bc-java#2596). RFC 9420 Section 12.4.2 applies the
/// commit's proposal list, which a member that lacks one cannot do.
fn missed_proposal_refused(missed: Missed, seed: u64) {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(seed);
    let mut mlspp = Mlspp::start();
    mlspp.ask("client alice 1");
    mlspp.ask(&format!("create alice {}", hex(b"mlspp-missed")));
    let mut bob = Emls::new(rng, "bob");
    let (kp, kp_message) = bob.key_package(&env, rng);
    let added = mlspp.ask_with("add", "alice", &kp_message);
    mlspp.ask("merge alice");
    bob.join(&env, &added[1], &kp);
    let mut others = vec!["carol"];
    if matches!(missed, Missed::Remove) {
        others.push("dave");
    }
    for name in &others {
        mlspp.ask(&format!("client {name} 1"));
        let kp = mlspp.ask(&format!("keypackage {name}"));
        let added = mlspp.ask(&format!("add alice {}", kp[0]));
        mlspp.ask("merge alice");
        assert!(matches!(
            bob.process(&env, &added[0]),
            Received::Commit { .. }
        ));
        if *name == "dave" {
            mlspp.ask(&format!("handle carol {}", added[0]));
        }
        mlspp.ask(&format!("join {name} {}", added[1]));
    }
    let mut members = vec!["alice"];
    members.extend(&others);
    agree(&mut bob, &mut mlspp, &members);
    let before = mlspp.ask("state carol");

    // Alice's proposal reaches Bob (and Alice, as the echo) but not Carol.
    let proposal = match missed {
        Missed::Update => mlspp.ask("update alice public"),
        Missed::Remove => mlspp.ask("propose-remove alice 3 public"),
    };
    assert!(matches!(
        bob.process(&env, &proposal[0]),
        Received::Proposal { .. }
    ));
    if matches!(missed, Missed::Remove) {
        assert_refuses_own_removal(&mut mlspp, "dave", &proposal[0]);
    }
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    mlspp.ask_with("handle", "alice", &c);
    agree(&mut bob, &mut mlspp, &["alice"]);
    if matches!(missed, Missed::Remove) {
        assert_eq!(mlspp.ask_with("handle", "dave", &c), ["removed"]);
    }

    let bytes = hex(&c.to_bytes().expect("emls encodes its commit"));
    let refused = mlspp
        .try_ask(&format!("handle carol {bytes}"))
        .expect_err("MLSpp refuses a commit naming a proposal it never received");
    assert!(
        refused.contains("bad_optional_access"),
        "MLSpp refuses the unresolved reference: {refused}"
    );
    assert_eq!(mlspp.ask("state carol"), before, "Carol stays in her epoch");
}

/// A commit naming an Update proposal the MLSpp member never received is
/// refused; see [`missed_proposal_refused`].
#[test]
fn mlspp_refuses_commit_naming_unreceived_update() {
    missed_proposal_refused(Missed::Update, 4);
}

/// A commit naming a Remove proposal the MLSpp member never received is
/// refused; see [`missed_proposal_refused`].
#[test]
fn mlspp_refuses_commit_naming_unreceived_remove() {
    missed_proposal_refused(Missed::Remove, 5);
}

/// emls rotates its signature key (RFC 9420 §7.3, §12.1.2) in an Update
/// that MLSpp commits, then in its own commit that adds another MLSpp
/// member, whose Welcome GroupInfo the new key signs; MLSpp follows both
/// and reads emls's data signed by the newest key. The MLSpp driver
/// cannot rotate MLSpp's own key, so only emls rotates.
#[test]
fn emls_rotates_its_signature_key() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(8);
    let mut mlspp = Mlspp::start();
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"emls-rotation");
    mlspp.ask(&format!("client bob {}", SUITE.0));
    let kp = mlspp.ask("keypackage bob");
    let (_, welcome) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![key_package(&kp[0])],
            ..CommitOptions::default()
        },
    );
    mlspp.ask_with("join", "bob", &welcome.expect("an Add yields a Welcome"));

    let (update, (new_sig, new_public)) = alice.rotate_in_update(&env, rng);
    assert_eq!(mlspp.ask_with("handle", "bob", &update), ["proposal"]);
    let c = mlspp.ask("commit bob private");
    assert!(matches!(
        alice.process(&env, &c[0]),
        Received::Commit { .. }
    ));
    mlspp.ask("merge bob");
    alice.sig = new_sig;
    alice.public = new_public;
    agree(&mut alice, &mut mlspp, &["bob"]);
    let m = alice.send(&env, rng, b"new key");
    assert_eq!(
        mlspp.ask_with("handle", "bob", &m),
        ["application", hex(b"new key").as_str()]
    );

    mlspp.ask(&format!("client carol {}", SUITE.0));
    let kp = mlspp.ask("keypackage carol");
    let (commit, welcome) = alice.commit_rotating(
        &env,
        rng,
        CommitOptions {
            proposals: vec![key_package(&kp[0])],
            ..CommitOptions::default()
        },
    );
    mlspp.ask_with("handle", "bob", &commit);
    mlspp.ask_with("join", "carol", &welcome.expect("an Add yields a Welcome"));
    agree(&mut alice, &mut mlspp, &["bob", "carol"]);
    let m = alice.send(&env, rng, b"newer key");
    for name in ["bob", "carol"] {
        assert_eq!(
            mlspp.ask_with("handle", name, &m),
            ["application", hex(b"newer key").as_str()]
        );
    }
}

/// A PSK store for building a branch or reinitialized group that emls
/// would refuse to commit: it serves the resumption PSKs of the real old
/// group `psks`, but answers for that group's state with the state of
/// `members`, another group, so that emls's own check of the new members
/// against the old group (RFC 9420 §12.4.3.1) passes when it should not.
/// Nothing else differs from an honest commit: the PreSharedKey proposal
/// names the real old group and epoch, and the joiners derive the PSK
/// from their own copy of the old group.
struct Vouching<'a> {
    /// The old group, whose resumption PSKs are served.
    psks: &'a Group,
    /// The group whose members are presented as the old group's.
    members: &'a Group,
}

impl PskStore for Vouching<'_> {
    fn external(&self, _: &[u8]) -> Option<&[u8]> {
        None
    }

    fn resumption(&self, group_id: &[u8], epoch: u64) -> Option<&[u8]> {
        self.psks.resumption(group_id, epoch)
    }

    fn group(&self, group_id: &[u8]) -> Option<&GroupState> {
        (self.psks.state().context().group_id == group_id).then(|| self.members.state())
    }
}

impl Emls {
    /// Commits `proposals` in a new group linked to an old one, looking
    /// PSKs and the old group up in `store`, merges, and returns the
    /// Welcome.
    fn commit_linked(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        proposals: Vec<Proposal>,
        store: &dyn PskStore,
    ) -> Result<MlsMessage, Error> {
        let ops = self.ops();
        let signer = KeySigner {
            ops,
            key: &self.sig,
        };
        let group = self.group.as_mut().expect("the member is in a group");
        let options = CommitOptions {
            proposals,
            ..CommitOptions::default()
        };
        let step = group.commit(env, rng, options, store)?;
        let out = drive(step, env, rng, &signer)?;
        let _ = group.stage(&out.staged).expect("emls stages its commit");
        let _ = group.merge(out.staged).expect("emls merges its commit");
        Ok(out.welcome.expect("an Add yields a Welcome"))
    }
}

/// Joins `welcome` with `kp`, looking PSKs and the old group up in
/// `store`.
fn join_linked(
    env: &Env<'_>,
    welcome: &MlsMessage,
    kp: &NewKeyPackage,
    store: &dyn PskStore,
) -> Result<Group, Error> {
    let MlsMessageBody::Welcome(w) = &welcome.body else {
        panic!("expected a Welcome")
    };
    Group::join(
        env,
        w,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy: policy(),
        },
        store,
    )
    .map(|joined| joined.group)
}

/// An emls group named `group_id` of fresh emls members named `names`,
/// the first creating it and adding the others in one commit: a stand-in
/// whose members only share their names (their credentials) with the
/// members of a real group.
fn roster(env: &Env<'_>, rng: &mut TestRng, group_id: &[u8], names: &[&'static str]) -> Emls {
    let mut creator = Emls::new(rng, names[0]);
    creator.create(env, rng, group_id);
    let proposals = names[1..]
        .iter()
        .map(|name| {
            let (kp, _) = Emls::new(rng, name).key_package(env, rng);
            Proposal::Add(Box::new(kp.key_package))
        })
        .collect();
    let _ = creator.commit(
        env,
        rng,
        CommitOptions {
            proposals,
            ..CommitOptions::default()
        },
    );
    creator
}

/// The members of an old group in the branch and ReInit tests.
struct Parent {
    /// The driver holding the MLSpp member Bob.
    mlspp: Mlspp,
    /// The emls member Alice, who created the group.
    alice: Emls,
    /// The other emls members, in the order they were named.
    others: Vec<Emls>,
}

/// emls's Alice creates the group `group_id` at epoch 1 with the MLSpp
/// member Bob and the emls members `others`, all added in one commit and
/// joined by Welcome.
fn parent(env: &Env<'_>, rng: &mut TestRng, group_id: &[u8], others: &[&'static str]) -> Parent {
    let mut mlspp = Mlspp::start();
    let mut alice = Emls::new(rng, "alice");
    alice.create(env, rng, group_id);
    mlspp.ask(&format!("client bob {}", SUITE.0));
    let bob_kp = mlspp.ask("keypackage bob");
    let mut proposals = vec![key_package(&bob_kp[0])];
    let mut members = Vec::new();
    for name in others {
        let member = Emls::new(rng, name);
        let (kp, _) = member.key_package(env, rng);
        proposals.push(Proposal::Add(Box::new(kp.key_package.clone())));
        members.push((member, kp));
    }
    let (_, welcome) = alice.commit(
        env,
        rng,
        CommitOptions {
            proposals,
            ..CommitOptions::default()
        },
    );
    let welcome = hex(&welcome
        .expect("an Add yields a Welcome")
        .to_bytes()
        .expect("emls encodes its Welcome"));
    mlspp.ask(&format!("join bob {welcome}"));
    let others = members
        .into_iter()
        .map(|(mut member, kp)| {
            member.join(env, &welcome, &kp);
            member
        })
        .collect();
    agree(&mut alice, &mut mlspp, &["bob"]);
    Parent {
        mlspp,
        alice,
        others,
    }
}

/// What became of a Welcome to a group linked to an old one.
struct Linked {
    /// The driver holding the MLSpp member Bob.
    mlspp: Mlspp,
    /// Alice, in the new group she created.
    alice: Emls,
    /// MLSpp's answer to Bob's join.
    mlspp_join: Result<Vec<String>, String>,
    /// emls's Carol's join.
    emls_join: Result<Group, Error>,
}

impl Linked {
    /// Asserts that MLSpp's Bob joined at epoch 1 and agrees with Alice.
    #[track_caller]
    fn assert_mlspp_joined(&mut self) {
        assert_eq!(self.mlspp_join, Ok(vec!["1".to_owned()]), "MLSpp joins");
        agree(&mut self.alice, &mut self.mlspp, &["bob"]);
    }
}

/// emls's Alice branches a group of Alice, MLSpp's Bob and emls's Carol
/// into a subgroup (RFC 9420 §11.3) of all three and, if `outsider`,
/// emls's Mallory, who was never in the group; Bob and Carol join it
/// from the Welcome, each with their copy of the old group.
///
/// emls refuses to commit the branch with Mallory
/// ([`Check::ResumptionMembers`]), so Alice commits it with a
/// [`Vouching`] store whose stand-in group has a member named Mallory.
fn branch(seed: u64, outsider: bool) -> Linked {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(seed);
    let Parent {
        mut mlspp,
        mut alice,
        mut others,
    } = parent(&env, rng, b"parent", &["carol"]);
    let carol = others.pop().expect("Carol is a member");
    let old = alice.group.take().expect("Alice is in the old group");
    let psk = old
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a branch PSK ID");
    alice.create(&env, rng, b"branch");
    let bob_kp = mlspp.ask("keypackage bob");
    let (carol_kp, _) = carol.key_package(&env, rng);
    let mut proposals = vec![
        Proposal::Psk(psk),
        key_package(&bob_kp[0]),
        Proposal::Add(Box::new(carol_kp.key_package.clone())),
    ];
    let welcome = if outsider {
        let (mallory_kp, _) = Emls::new(rng, "mallory").key_package(&env, rng);
        proposals.push(Proposal::Add(Box::new(mallory_kp.key_package)));
        assert_eq!(
            alice
                .commit_linked(&env, rng, proposals.clone(), &old)
                .err(),
            Some(Error::Check(Check::ResumptionMembers)),
            "emls refuses to branch with a non-member"
        );
        let stand_in = roster(
            &env,
            rng,
            b"stand-in",
            &["alice", "bob", "carol", "mallory"],
        );
        let store = Vouching {
            psks: &old,
            members: stand_in.group.as_ref().expect("the stand-in group"),
        };
        alice.commit_linked(&env, rng, proposals, &store)
    } else {
        alice.commit_linked(&env, rng, proposals, &old)
    }
    .expect("Alice commits the branch");
    let wire = hex(&welcome.to_bytes().expect("emls encodes its Welcome"));
    Linked {
        mlspp_join: mlspp.try_ask(&format!("join-branch bob {wire}")),
        emls_join: join_linked(
            &env,
            &welcome,
            &carol_kp,
            carol.group.as_ref().expect("Carol is in the old group"),
        ),
        mlspp,
        alice,
    }
}

/// Control for [`mlspp_accepts_branch_with_a_non_member`]: MLSpp and emls
/// both join a subgroup branched with members of the old group only.
#[test]
fn mlspp_joins_branch_of_old_members() {
    let mut linked = branch(9, false);
    linked.assert_mlspp_joined();
    let carol = linked.emls_join.expect("emls joins the branch");
    assert_eq!(
        carol.epoch_authenticator(),
        linked.alice.group().epoch_authenticator(),
        "Carol agrees"
    );
}

/// Finding: MLSpp joins a subgroup branch whose Welcome adds a member the
/// old group never had. RFC 9420 §11.3 requires that "Each LeafNode in a
/// new subgroup MUST match some LeafNode in the original group", and
/// §12.4.3.1 that "the members of the new group compose a subset of the
/// members of the old group"; `State::handle_branch` checks only the
/// suite and epoch 1. emls refuses the same Welcome
/// ([`Check::ResumptionMembers`]). See interop/README.md, Findings.
#[test]
fn mlspp_accepts_branch_with_a_non_member() {
    let mut linked = branch(10, true);
    linked.assert_mlspp_joined();
    assert_eq!(
        linked.emls_join.err(),
        Some(Error::Check(Check::ResumptionMembers)),
        "emls refuses the branch"
    );
}

/// emls's Alice reinitializes a group of Alice, MLSpp's Bob and emls's
/// Carol and Dave (RFC 9420 §11.2): her ReInit commit, which Bob and Carol
/// follow, then a new group of Alice, Bob, Carol and, unless `drop_dave`,
/// Dave, which Bob and Carol join from the Welcome.
///
/// emls refuses to commit the new group without Dave
/// ([`Check::ResumptionMembers`]), so Alice commits it with a
/// [`Vouching`] store whose stand-in group, without Dave, committed the
/// same ReInit at the same epoch.
fn reinit(seed: u64, drop_dave: bool) -> Linked {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(seed);
    let Parent {
        mut mlspp,
        mut alice,
        mut others,
    } = parent(&env, rng, b"parent", &["carol", "dave"]);
    let dave = others.pop().expect("Dave is a member");
    let mut carol = others.pop().expect("Carol is a member");
    let reinit = ReInit {
        group_id: b"reinit".to_vec(),
        version: ProtocolVersion::MLS10,
        cipher_suite: SUITE,
        extensions: Extensions::default(),
    };
    let reinit_commit = || CommitOptions {
        proposals: vec![Proposal::ReInit(reinit.clone())],
        ..CommitOptions::default()
    };
    let (c, _) = alice.commit(&env, rng, reinit_commit());
    mlspp.ask_with("handle-reinit", "bob", &c);
    assert!(matches!(
        carol.process(&env, &hex(&c.to_bytes().expect("emls encodes its commit"))),
        Received::Commit {
            reinit: Some(_),
            ..
        }
    ));
    let old = alice.group.take().expect("Alice is in the old group");
    let psk = old
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Reinit)
        .expect("a reinit PSK ID");
    alice.create(&env, rng, &reinit.group_id);
    let bob_kp = mlspp.ask("keypackage bob");
    let (carol_kp, _) = carol.key_package(&env, rng);
    let mut proposals = vec![
        Proposal::Psk(psk),
        key_package(&bob_kp[0]),
        Proposal::Add(Box::new(carol_kp.key_package.clone())),
    ];
    let welcome = if drop_dave {
        assert_eq!(
            alice
                .commit_linked(&env, rng, proposals.clone(), &old)
                .err(),
            Some(Error::Check(Check::ResumptionMembers)),
            "emls refuses to leave an old member out"
        );
        let mut stand_in = roster(&env, rng, b"stand-in", &["alice", "bob", "carol"]);
        let _ = stand_in.commit(&env, rng, reinit_commit());
        let store = Vouching {
            psks: &old,
            members: stand_in.group.as_ref().expect("the stand-in group"),
        };
        alice.commit_linked(&env, rng, proposals, &store)
    } else {
        let (dave_kp, _) = dave.key_package(&env, rng);
        proposals.push(Proposal::Add(Box::new(dave_kp.key_package)));
        alice.commit_linked(&env, rng, proposals, &old)
    }
    .expect("Alice commits the new group");
    let wire = hex(&welcome.to_bytes().expect("emls encodes its Welcome"));
    Linked {
        mlspp_join: mlspp.try_ask(&format!("join-reinit bob {wire}")),
        emls_join: join_linked(
            &env,
            &welcome,
            &carol_kp,
            carol.group.as_ref().expect("Carol is in the old group"),
        ),
        mlspp,
        alice,
    }
}

/// Control for [`mlspp_accepts_reinit_without_an_old_member`]: MLSpp and
/// emls both join a reinitialized group of every old member.
#[test]
fn mlspp_joins_reinit_of_every_old_member() {
    let mut linked = reinit(11, false);
    linked.assert_mlspp_joined();
    let carol = linked.emls_join.expect("emls joins the new group");
    assert_eq!(
        carol.epoch_authenticator(),
        linked.alice.group().epoch_authenticator(),
        "Carol agrees"
    );
}

/// Finding: MLSpp joins a reinitialized group that leaves out a member of
/// the old group. RFC 9420 §12.4.3.1 requires, for a reinit PSK, to
/// "verify that all the members of the old group are also members of the
/// new group"; `State::Tombstone::handle_welcome` checks only the suite
/// and epoch 1. emls refuses the same Welcome
/// ([`Check::ResumptionMembers`]). See interop/README.md, Findings.
#[test]
fn mlspp_accepts_reinit_without_an_old_member() {
    let mut linked = reinit(12, true);
    linked.assert_mlspp_joined();
    assert_eq!(
        linked.emls_join.err(),
        Some(Error::Check(Check::ResumptionMembers)),
        "emls refuses the new group"
    );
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

/// Which Ed25519 verification equation MLSpp uses.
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
/// records where MLSpp falls, so that which behaviour is the common
/// one is settled by measurement rather than by reading.
#[test]
fn mlspp_refuses_the_torsion_signature() {
    let mut mlspp = Mlspp::start();
    // A control first: an ordinary signature over the same content,
    // which every implementation accepts. Without it a "false" below
    // could mean a mis-built request rather than a judgement.
    assert_eq!(
        mlspp
            .ask(&format!(
                "verify-label {} {HONEST_KEY} LeafNodeTBS {COFACTOR_CONTENT} {HONEST_SIG}",
                SUITE.0
            ))
            .first()
            .map(String::as_str),
        Some("true"),
        "the control signature must verify, or the request is malformed"
    );

    let reply = mlspp.ask(&format!(
        "verify-label {} {COFACTOR_KEY} LeafNodeTBS {COFACTOR_CONTENT} {COFACTOR_SIG}",
        SUITE.0
    ));
    let accepted = reply.first().map(String::as_str) == Some("true");
    println!("mlspp accepts the torsion signature: {accepted}");
    assert!(
        !accepted,
        "MLSpp accepted it, so it verifies cofactored and lands opposite emls"
    );
}

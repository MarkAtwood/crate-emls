//! emls and tmc/mls (Go) share groups: each side creates groups the other
//! joins by Welcome and by external commit, both send commits with paths
//! (as PublicMessage and PrivateMessage), removals, Update and Remove
//! proposals the other side commits by reference, and application data,
//! and every member agrees on the epoch, the epoch authenticator and an
//! exported secret after every step. Both sides inject a shared external
//! PSK, and each side's member resyncs among the other's. Further tests
//! send a tmc/mls member a commit naming a proposal it never received, a
//! Remove proposal and commit that remove it, a commit injecting a PSK it
//! lacks, a resync removing another identity, and altered copies of
//! application messages.
//!
//! The tests marked `#[ignore]` assert what RFC 9420 requires (or, where
//! their reason says hardening, what a robust implementation does) and
//! fail against the pinned tmc/mls; interop/README.md adjudicates each.
//! Run them with `cargo test -- --include-ignored`.
//!
//! tmc/mls runs as a child process (`driver/main.go`) that takes one
//! command per line and answers one line, binary values in hex, as the
//! bcmls, ts-mls and MLSpp drivers do. The test builds the driver once per
//! run with `go build` into `CARGO_TARGET_TMPDIR`, from the source
//! `scripts/fetch-test-vectors.sh` pins in `testdata/`, with every Go cache
//! inside that directory. tmc/mls is not treated as a reference: a
//! disagreement is adjudicated against RFC 9420.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::OnceLock;

use emls::Env;
use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, LeafChange, NoPsks,
    PskStore, Received,
};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extension, ExtensionType, Extensions, GroupInfo,
    Lifetime, MlsMessage, MlsMessageBody, PreSharedKeyId, Proposal, ProtocolVersion, Psk, ReInit,
    WireFormat,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls_codec::{Encode, decode_exact};
use emls_crypto::{CryptoProvider as _, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The suite both sides use: MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// A lifetime that never expires, as the driver gives tmc/mls's leaves.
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

/// Points a `go` command at caches and settings inside `dir`, so that it
/// writes nothing outside it: GOPATH, the build and module caches, the
/// build's scratch directory (GOTMPDIR), and the configuration directory,
/// where the go command keeps its settings file and telemetry counters.
/// The flags make the module cache writable (`-modcacherw`) so that
/// `cargo clean` can delete it, refuse any change to the module files
/// (`-mod=readonly`), so every dependency must be the one tmc/mls's go.sum
/// names, and skip stamping the binary with version-control information
/// (`-buildvcs=false`), which would run `git status` in this repository
/// and take its index lock. `GOTOOLCHAIN=local` keeps the go command from
/// downloading another toolchain, and `CGO_ENABLED=0` keeps it from
/// running a C compiler, which tmc/mls (pure Go) does not need and which
/// would write to TMPDIR; TMPDIR is pointed at the scratch directory too.
///
/// # Panics
///
/// Panics if the scratch directory cannot be created: the go command
/// refuses a GOTMPDIR that does not exist.
fn isolate_go<'a>(command: &'a mut Command, dir: &Path) -> &'a mut Command {
    let scratch = dir.join("gotmp");
    std::fs::create_dir_all(&scratch)
        .unwrap_or_else(|e| panic!("cannot create {} ({e})", scratch.display()));
    command
        .env("GOPATH", dir.join("gopath"))
        .env("GOCACHE", dir.join("gocache"))
        .env("GOMODCACHE", dir.join("gomodcache"))
        .env("GOTMPDIR", &scratch)
        .env("TMPDIR", &scratch)
        .env("CGO_ENABLED", "0")
        .env("XDG_CONFIG_HOME", dir.join("config"))
        .env("GOENV", "off")
        .env("GOTOOLCHAIN", "local")
        .env("GOFLAGS", "-mod=readonly -modcacherw -buildvcs=false")
}

/// Builds the driver once per run with `go build` into
/// `CARGO_TARGET_TMPDIR`, in workspace mode (`driver/go.work`) against the
/// pinned tmc/mls checkout, and returns the driver's path. The build
/// downloads tmc/mls's dependencies into its own module cache the first
/// time, checked against tmc/mls's go.sum.
///
/// # Panics
///
/// Panics if the pinned source is missing, `go` is missing, or the build
/// fails: the tests must not pass without the oracle.
fn driver() -> &'static Path {
    static DRIVER: OnceLock<PathBuf> = OnceLock::new();
    DRIVER.get_or_init(|| {
        let root = repo_root();
        assert!(
            root.join("testdata/tmc-mls/go.mod").exists(),
            "testdata/tmc-mls is missing: run scripts/fetch-test-vectors.sh"
        );
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("driver");
        let build = Path::new(env!("CARGO_TARGET_TMPDIR")).join("tmcmls-driver");
        let version = isolate_go(Command::new("go").arg("version"), &build)
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(
            version,
            "cannot run go: the tmc/mls interop tests need Go 1.27+ to build tmc/mls"
        );
        let binary = build.join("tmcmls-driver");
        let output = isolate_go(
            Command::new("go")
                .args(["build", "-trimpath", "-o"])
                .arg(&binary)
                .arg(".")
                .current_dir(&source)
                .env("GOWORK", source.join("go.work")),
            &build,
        )
        .output()
        .unwrap_or_else(|e| panic!("cannot run go build ({e})"));
        assert!(
            output.status.success(),
            "building the tmc/mls driver failed ({}); the tests need Go 1.27+ \
             and, the first time, network access to fetch tmc/mls's \
             dependencies:\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        binary
    })
}

/// A running tmc/mls driver.
struct Tmc {
    /// The process.
    child: Child,
    /// Its requests.
    stdin: ChildStdin,
    /// Its replies.
    stdout: BufReader<ChildStdout>,
}

impl Tmc {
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
            .unwrap_or_else(|e| panic!("cannot run the tmc/mls driver ({e})"));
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
            .unwrap_or_else(|e| panic!("tmc/mls {command}: {e}"))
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

impl Drop for Tmc {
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
    decode_exact(&unhex(s)).expect("emls decodes tmc/mls's message")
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
        .expect("emls joins from tmc/mls's Welcome");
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
        self.commit_with_psks(env, rng, options, &NoPsks)
    }

    /// Commits with `options`, drawing the PSKs its proposals name from
    /// `psks`, and merges at once; returns the commit and Welcome.
    fn commit_with_psks(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        options: CommitOptions,
        psks: &dyn PskStore,
    ) -> (MlsMessage, Option<MlsMessage>) {
        let ops = self.ops();
        let signer = KeySigner {
            ops,
            key: &self.sig,
        };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .commit(env, rng, options, psks)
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

    /// Processes a message from tmc/mls, given in hex.
    #[track_caller]
    fn process(&mut self, env: &Env<'_>, m: &str) -> Received {
        self.process_with_psks(env, m, &NoPsks)
    }

    /// Processes a message from tmc/mls, given in hex, drawing the PSKs a
    /// commit names from `psks`.
    #[track_caller]
    fn process_with_psks(&mut self, env: &Env<'_>, m: &str, psks: &dyn PskStore) -> Received {
        self.group()
            .process(env, &message(m), psks)
            .expect("emls processes tmc/mls's message")
            .0
    }

    /// Joins the group of `group_info` by external commit, removing the
    /// leaf `resync` in the same commit if given (a resync, RFC 9420
    /// Section 12.4.3.2); returns the commit, or emls's refusal to build
    /// it.
    fn rejoin(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        group_info: &GroupInfo,
        resync: Option<LeafIndex>,
    ) -> emls::Result<MlsMessage> {
        let step = Group::join_external(
            env,
            rng,
            group_info,
            None,
            ExternalJoinParams {
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: Capabilities::default(),
                leaf_extensions: Extensions::default(),
                resync,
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
        )?;
        let joined = drive(step, env, rng, &self.signer())?;
        self.group = Some(joined.group);
        Ok(joined.message)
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

/// Asserts that an emls member and the tmc/mls clients `names` agree on
/// the epoch, its authenticator and an exported secret.
#[track_caller]
fn agree(emls: &mut Emls, tmc: &mut Tmc, names: &[&str]) {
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
        assert_eq!(tmc.ask(&format!("state {name}")), ours, "{name} agrees");
    }
}

/// emls creates the group and adds two tmc/mls members by Welcome;
/// everyone exchanges data; tmc/mls commits with a path as a PublicMessage
/// and as a PrivateMessage; emls commits privately; emls removes one
/// tmc/mls member, who sees that it was removed.
fn emls_creates_tmcmls_joins_in(suite: CipherSuite) {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let mut tmc = Tmc::start();
    let mut alice = Emls::in_suite(rng, "alice", suite);
    alice.create(&env, rng, b"emls-tmcmls");
    for name in ["bob", "carol"] {
        tmc.ask(&format!("client {name} {}", suite.0));
        let kp = tmc.ask(&format!("keypackage {name}"));
        let (commit, welcome) = alice.commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![key_package(&kp[0])],
                ..CommitOptions::default()
            },
        );
        if name == "carol" {
            assert_eq!(tmc.ask_with("handle", "bob", &commit), ["commit", "2"]);
        }
        tmc.ask_with("join", name, &welcome.expect("an Add yields a Welcome"));
    }
    agree(&mut alice, &mut tmc, &["bob", "carol"]);

    let m = alice.send(&env, rng, b"hello from emls");
    for name in ["bob", "carol"] {
        assert_eq!(
            tmc.ask_with("handle", name, &m),
            ["application", hex(b"hello from emls").as_str()]
        );
    }
    let m = tmc.ask(&format!("send bob {}", hex(b"hello from tmc/mls")));
    assert!(matches!(
        alice.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"hello from tmc/mls"
    ));
    assert_eq!(
        tmc.ask(&format!("handle carol {}", m[0])),
        ["application", hex(b"hello from tmc/mls").as_str()]
    );

    for wire in ["public", "private"] {
        let c = tmc.ask(&format!("commit bob {wire}"));
        assert!(matches!(
            alice.process(&env, &c[0]),
            Received::Commit { .. }
        ));
        tmc.ask(&format!("handle carol {}", c[0]));
        tmc.ask("merge bob");
        agree(&mut alice, &mut tmc, &["bob", "carol"]);
    }

    let (c, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            ..CommitOptions::default()
        },
    );
    tmc.ask_with("handle", "bob", &c);
    tmc.ask_with("handle", "carol", &c);
    agree(&mut alice, &mut tmc, &["bob", "carol"]);

    let (c, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(2))],
            ..CommitOptions::default()
        },
    );
    tmc.ask_with("handle", "bob", &c);
    assert_eq!(tmc.ask_with("handle", "carol", &c), ["removed"]);
    agree(&mut alice, &mut tmc, &["bob"]);
}

/// [`emls_creates_tmcmls_joins_in`] in [`SUITE`].
#[test]
fn emls_creates_tmcmls_joins() {
    emls_creates_tmcmls_joins_in(SUITE);
}

/// tmc/mls creates the group and adds an emls member; emls adds a second
/// tmc/mls member; each side commits the other's Update proposal and
/// Remove proposal by reference, and a tmc/mls member accepts a Remove
/// proposal naming itself and follows the commit that removes it; tmc/mls
/// adds a member the emls member follows; data flows both ways; finally
/// tmc/mls removes the emls member, who sees that it was removed.
fn tmcmls_creates_emls_joins_in(suite: CipherSuite) {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let mut tmc = Tmc::start();
    tmc.ask(&format!("client alice {}", suite.0));
    tmc.ask(&format!("create alice {}", hex(b"tmcmls-emls")));
    let mut bob = Emls::in_suite(rng, "bob", suite);
    let (kp, kp_message) = bob.key_package(&env, rng);
    let added = tmc.ask_with("add", "alice", &kp_message);
    tmc.ask("merge alice");
    bob.join(&env, &added[1], &kp);
    agree(&mut bob, &mut tmc, &["alice"]);

    tmc.ask(&format!("client carol {}", suite.0));
    let carol_kp = tmc.ask("keypackage carol");
    let (c, w) = bob.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![key_package(&carol_kp[0])],
            ..CommitOptions::default()
        },
    );
    tmc.ask_with("handle", "alice", &c);
    tmc.ask_with("join", "carol", &w.expect("an Add yields a Welcome"));
    agree(&mut bob, &mut tmc, &["alice", "carol"]);

    // An Update from tmc/mls, committed by emls by reference: Alice's path
    // secret is encrypted to her new leaf key. tmc/mls keeps its own
    // proposal when it sends it, so Alice needs no echo.
    let update = tmc.ask("update alice public");
    assert!(matches!(
        bob.process(&env, &update[0]),
        Received::Proposal { .. }
    ));
    assert_eq!(
        tmc.ask(&format!("handle carol {}", update[0])),
        ["proposal"]
    );
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    tmc.ask_with("handle", "alice", &c);
    tmc.ask_with("handle", "carol", &c);
    agree(&mut bob, &mut tmc, &["alice", "carol"]);

    // An Update from emls, sent privately and committed by tmc/mls by
    // reference.
    let update = bob.propose_update(&env, rng, WireFormat::PRIVATE_MESSAGE);
    assert_eq!(tmc.ask_with("handle", "alice", &update), ["proposal"]);
    assert_eq!(tmc.ask_with("handle", "carol", &update), ["proposal"]);
    let c = tmc.ask("commit carol private");
    assert!(matches!(bob.process(&env, &c[0]), Received::Commit { .. }));
    tmc.ask(&format!("handle alice {}", c[0]));
    tmc.ask("merge carol");
    agree(&mut bob, &mut tmc, &["alice", "carol"]);

    // A Remove proposal from tmc/mls, committed by emls by reference:
    // Carol proposes removing Alice, who accepts the proposal (RFC 9420
    // Section 12.1.3; MLSpp and bcmls refuse it, see interop/README.md)
    // and follows the commit that removes her.
    let remove = tmc.ask("propose-remove carol 0 private");
    assert!(matches!(
        bob.process(&env, &remove[0]),
        Received::Proposal { .. }
    ));
    assert_eq!(
        tmc.ask(&format!("handle alice {}", remove[0])),
        ["proposal"]
    );
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    tmc.ask_with("handle", "carol", &c);
    assert_eq!(tmc.ask_with("handle", "alice", &c), ["removed"]);
    agree(&mut bob, &mut tmc, &["carol"]);

    // tmc/mls adds Dave in the blank leaf Alice left.
    tmc.ask(&format!("client dave {}", suite.0));
    let dave_kp = tmc.ask("keypackage dave");
    let added = tmc.ask(&format!("add carol {} private", dave_kp[0]));
    let Received::Commit { added: leaves, .. } = bob.process(&env, &added[0]) else {
        panic!("expected a Commit")
    };
    assert_eq!(leaves, [LeafIndex(0)], "Dave takes the leftmost blank leaf");
    tmc.ask("merge carol");
    tmc.ask(&format!("join dave {}", added[1]));
    agree(&mut bob, &mut tmc, &["carol", "dave"]);

    // A Remove proposal from emls, committed by tmc/mls by reference; Dave
    // accepts the proposal naming him and follows the commit.
    let remove = bob.propose(
        &env,
        rng,
        Proposal::Remove(LeafIndex(0)),
        WireFormat::PUBLIC_MESSAGE,
    );
    assert_eq!(tmc.ask_with("handle", "carol", &remove), ["proposal"]);
    assert_eq!(tmc.ask_with("handle", "dave", &remove), ["proposal"]);
    let c = tmc.ask("commit carol public");
    assert!(matches!(bob.process(&env, &c[0]), Received::Commit { .. }));
    assert_eq!(tmc.ask(&format!("handle dave {}", c[0])), ["removed"]);
    tmc.ask("merge carol");
    agree(&mut bob, &mut tmc, &["carol"]);

    let m = tmc.ask(&format!("send carol {}", hex(b"still here")));
    assert!(matches!(
        bob.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"still here"
    ));
    let m = bob.send(&env, rng, b"so am I");
    assert_eq!(
        tmc.ask_with("handle", "carol", &m),
        ["application", hex(b"so am I").as_str()]
    );

    // tmc/mls removes the emls member (Bob is at leaf 1).
    let c = tmc.ask("remove carol 1 private");
    assert!(matches!(bob.process(&env, &c[0]), Received::Removed { .. }));
}

/// [`tmcmls_creates_emls_joins_in`] in [`SUITE`].
#[test]
fn tmcmls_creates_emls_joins() {
    tmcmls_creates_emls_joins_in(SUITE);
}

/// Both scenarios in the X448 and Ed448 suites, 0x0004 and 0x0006.
#[test]
fn x448_suites_interoperate() {
    for suite in [
        CipherSuite::MLS_256_DHKEMX448_AES256GCM_SHA512_ED448,
        CipherSuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_ED448,
    ] {
        emls_creates_tmcmls_joins_in(suite);
        tmcmls_creates_emls_joins_in(suite);
    }
}

/// Each side joins the other's group by external commit, and application
/// data flows both ways afterwards.
#[test]
fn external_joins_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);
    let mut tmc = Tmc::start();

    // emls joins a tmc/mls group.
    tmc.ask("client alice 1");
    tmc.ask(&format!("create alice {}", hex(b"tmcmls-external")));
    let gi = tmc.ask("group-info alice");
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
        tmc.ask_with("handle", "alice", &joined.message),
        ["commit", "1"]
    );
    agree(&mut bob, &mut tmc, &["alice"]);
    let m = bob.send(&env, rng, b"joined");
    assert_eq!(
        tmc.ask_with("handle", "alice", &m),
        ["application", hex(b"joined").as_str()]
    );
    let m = tmc.ask(&format!("send alice {}", hex(b"welcome")));
    assert!(matches!(
        bob.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"welcome"
    ));

    // tmc/mls joins an emls group.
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
    tmc.ask("client erin 1");
    let commit = tmc.ask_with("external-join", "erin", &gi);
    assert!(matches!(
        dave.process(&env, &commit[0]),
        Received::Commit { .. }
    ));
    agree(&mut dave, &mut tmc, &["erin"]);
    let m = tmc.ask(&format!("send erin {}", hex(b"joined")));
    assert!(matches!(
        dave.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"joined"
    ));
    let m = dave.send(&env, rng, b"welcome");
    assert_eq!(
        tmc.ask_with("handle", "erin", &m),
        ["application", hex(b"welcome").as_str()]
    );
}

/// The proposal a tmc/mls member misses in [`missed_proposal_refused`].
enum Missed {
    /// Alice's Update of her own leaf.
    Update,
    /// Alice's proposal to remove Dave.
    Remove,
}

/// tmc/mls creates a group of Alice, the emls member Bob, Carol and (for a
/// missed Remove) Dave; Alice sends a proposal that reaches Bob but not
/// Carol, and Bob commits it by reference. Alice follows the commit; Dave,
/// when the proposal removes him, accepts it and follows the commit as a
/// removal; Carol refuses the commit with tmc/mls's `ErrUnknownProposal`
/// and stays in her epoch, rather than skipping the reference as bcmls
/// 1.87 does (bcgit/bc-java#2596). RFC 9420 Section 12.4.2 applies the
/// commit's proposal list, which a member that lacks one cannot do.
fn missed_proposal_refused(missed: Missed, seed: u64) {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(seed);
    let mut tmc = Tmc::start();
    tmc.ask("client alice 1");
    tmc.ask(&format!("create alice {}", hex(b"tmcmls-missed")));
    let mut bob = Emls::new(rng, "bob");
    let (kp, kp_message) = bob.key_package(&env, rng);
    let added = tmc.ask_with("add", "alice", &kp_message);
    tmc.ask("merge alice");
    bob.join(&env, &added[1], &kp);
    let mut others = vec!["carol"];
    if matches!(missed, Missed::Remove) {
        others.push("dave");
    }
    for name in &others {
        tmc.ask(&format!("client {name} 1"));
        let kp = tmc.ask(&format!("keypackage {name}"));
        let added = tmc.ask(&format!("add alice {}", kp[0]));
        tmc.ask("merge alice");
        assert!(matches!(
            bob.process(&env, &added[0]),
            Received::Commit { .. }
        ));
        if *name == "dave" {
            tmc.ask(&format!("handle carol {}", added[0]));
        }
        tmc.ask(&format!("join {name} {}", added[1]));
    }
    let mut members = vec!["alice"];
    members.extend(&others);
    agree(&mut bob, &mut tmc, &members);
    let before = tmc.ask("state carol");

    // Alice's proposal reaches Bob (and Dave) but not Carol.
    let proposal = match missed {
        Missed::Update => tmc.ask("update alice public"),
        Missed::Remove => tmc.ask("propose-remove alice 3 public"),
    };
    assert!(matches!(
        bob.process(&env, &proposal[0]),
        Received::Proposal { .. }
    ));
    if matches!(missed, Missed::Remove) {
        assert_eq!(
            tmc.ask(&format!("handle dave {}", proposal[0])),
            ["proposal"]
        );
    }
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    tmc.ask_with("handle", "alice", &c);
    agree(&mut bob, &mut tmc, &["alice"]);
    if matches!(missed, Missed::Remove) {
        assert_eq!(tmc.ask_with("handle", "dave", &c), ["removed"]);
    }

    let bytes = hex(&c.to_bytes().expect("emls encodes its commit"));
    let refused = tmc
        .try_ask(&format!("handle carol {bytes}"))
        .expect_err("tmc/mls refuses a commit naming a proposal it never received");
    assert!(
        refused.contains("unknown proposal"),
        "tmc/mls refuses the unresolved reference: {refused}"
    );
    assert_eq!(tmc.ask("state carol"), before, "Carol stays in her epoch");
}

/// A commit naming an Update proposal the tmc/mls member never received
/// is refused; see [`missed_proposal_refused`].
#[test]
fn tmcmls_refuses_commit_naming_unreceived_update() {
    missed_proposal_refused(Missed::Update, 4);
}

/// A commit naming a Remove proposal the tmc/mls member never received is
/// refused, and the member it removes accepts the proposal and follows the
/// commit; see [`missed_proposal_refused`].
#[test]
fn tmcmls_refuses_commit_naming_unreceived_remove() {
    missed_proposal_refused(Missed::Remove, 5);
}

/// tmc/mls's Alice (leaf 0) creates a group and adds emls's Bob (leaf 1)
/// by Welcome, at epoch 1; returns Bob.
fn tmcmls_group_with_emls(
    env: &Env<'_>,
    rng: &mut TestRng,
    tmc: &mut Tmc,
    group_id: &[u8],
) -> Emls {
    tmc.ask("client alice 1");
    tmc.ask(&format!("create alice {}", hex(group_id)));
    let mut bob = Emls::new(rng, "bob");
    let (kp, kp_message) = bob.key_package(env, rng);
    let added = tmc.ask_with("add", "alice", &kp_message);
    tmc.ask("merge alice");
    bob.join(env, &added[1], &kp);
    agree(&mut bob, tmc, &["alice"]);
    bob
}

/// An extension list holding one extension of type `ty` with `data`,
/// encoded in hex for the driver.
fn one_extension(ty: u16, data: &[u8]) -> String {
    hex(&Extensions(vec![Extension {
        extension_type: ExtensionType(ty),
        extension_data: data.to_vec(),
    }])
    .to_bytes()
    .expect("emls encodes the extension list"))
}

/// A non-default extension type no implementation here knows, and not a
/// GREASE value (RFC 9420 Section 13.5).
const CUSTOM_EXTENSION: u16 = 0xff00;

/// The ID of the external PSK the PSK tests share.
const PSK_ID: &[u8] = b"shared";

/// The secret of the external PSK [`PSK_ID`].
const PSK_SECRET: &[u8] = b"secret";

/// A PreSharedKey proposal injecting the external PSK `id`.
fn psk_proposal(id: &[u8]) -> Proposal {
    Proposal::Psk(PreSharedKeyId {
        psk: Psk::External {
            psk_id: id.to_vec(),
        },
        psk_nonce: vec![7; 32],
    })
}

/// Both sides inject an external PSK they share (RFC 9420 Section 8.4):
/// emls commits a PreSharedKey proposal tmc/mls follows, and tmc/mls
/// commits one emls follows, as a PublicMessage and as a PrivateMessage.
/// Every member agrees on the new epoch's secrets after each.
#[test]
fn psks_are_injected_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(6);
    let mut tmc = Tmc::start();
    let mut bob = tmcmls_group_with_emls(&env, rng, &mut tmc, b"tmcmls-psk");
    tmc.ask(&format!("psk alice {} {}", hex(PSK_ID), hex(PSK_SECRET)));
    let psks: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::from([(PSK_ID.to_vec(), PSK_SECRET.to_vec())]);

    let (c, _) = bob.commit_with_psks(
        &env,
        rng,
        CommitOptions {
            proposals: vec![psk_proposal(PSK_ID)],
            ..CommitOptions::default()
        },
        &psks,
    );
    assert_eq!(tmc.ask_with("handle", "alice", &c), ["commit", "2"]);
    agree(&mut bob, &mut tmc, &["alice"]);

    for wire in ["public", "private"] {
        let c = tmc.ask(&format!("commit-psk alice {} {wire}", hex(PSK_ID)));
        assert!(matches!(
            bob.process_with_psks(&env, &c[0], &psks),
            Received::Commit { .. }
        ));
        tmc.ask("merge alice");
        agree(&mut bob, &mut tmc, &["alice"]);
    }
}

/// The outcome [`psk_commit_removing_carol`] sets up: the commit, and the
/// state each tmc/mls member held before it.
struct PskRemoval {
    /// The tmc/mls members Bob (leaf 1) and Carol (leaf 2).
    tmc: Tmc,
    /// Alice's commit, removing Carol and injecting the PSK, in hex.
    commit: String,
    /// Bob's state before the commit.
    bob_before: Vec<String>,
    /// Carol's state before the commit.
    carol_before: Vec<String>,
}

/// emls creates a group, adds the tmc/mls members Bob and Carol, and
/// commits a Remove of Carol together with an external PSK only emls
/// holds. Neither tmc/mls member is given the PSK.
fn psk_commit_removing_carol(seed: u64) -> PskRemoval {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(seed);
    let mut tmc = Tmc::start();
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"emls-tmcmls-psk");
    for name in ["bob", "carol"] {
        tmc.ask(&format!("client {name} 1"));
        let kp = tmc.ask(&format!("keypackage {name}"));
        let (commit, welcome) = alice.commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![key_package(&kp[0])],
                ..CommitOptions::default()
            },
        );
        if name == "carol" {
            tmc.ask_with("handle", "bob", &commit);
        }
        tmc.ask_with("join", name, &welcome.expect("an Add yields a Welcome"));
    }
    agree(&mut alice, &mut tmc, &["bob", "carol"]);
    let bob_before = tmc.ask("state bob");
    let carol_before = tmc.ask("state carol");

    let psks: BTreeMap<Vec<u8>, Vec<u8>> =
        BTreeMap::from([(b"emls-only".to_vec(), b"secret".to_vec())]);
    let (commit, _) = alice.commit_with_psks(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(2)), psk_proposal(b"emls-only")],
            ..CommitOptions::default()
        },
        &psks,
    );
    PskRemoval {
        tmc,
        commit: hex(&commit.to_bytes().expect("emls encodes its commit")),
        bob_before,
        carol_before,
    }
}

/// A tmc/mls member that a commit leaves in the group refuses the commit
/// when it injects a PSK the member does not hold (RFC 9420 Section
/// 12.4.2: "Verify that all PreSharedKey proposals in the proposals vector
/// are available"), and stays in its epoch.
#[test]
fn tmcmls_remaining_member_refuses_commit_with_unknown_psk() {
    let mut r = psk_commit_removing_carol(7);
    let refused = r
        .tmc
        .try_ask(&format!("handle bob {}", r.commit))
        .expect_err("Bob refuses a commit whose PSK he lacks");
    assert!(
        refused.contains("unknown pre-shared key"),
        "tmc/mls refuses the unknown PSK: {refused}"
    );
    assert_eq!(
        r.tmc.ask("state bob"),
        r.bob_before,
        "Bob stays in his epoch"
    );
}

/// A tmc/mls member that a commit removes refuses it, as every remaining
/// member does, when the commit injects a PSK the member does not hold
/// (RFC 9420 Section 12.4.2: "Verify that all PreSharedKey proposals in the
/// proposals vector are available"), and stays in its epoch rather than
/// following its removal into an epoch no remaining member enters.
/// tmc/mls returns `ErrRemoved` as soon as the proposals leave its leaf
/// blank (`Group.ApplyCommit`), before it resolves the commit's PSKs.
#[test]
#[ignore = "tmc/mls bug: a removed member skips the commit's PSK check (group.go ApplyCommit)"]
fn tmcmls_removed_member_refuses_commit_with_unknown_psk() {
    let mut r = psk_commit_removing_carol(8);
    let refused = r
        .tmc
        .try_ask(&format!("handle carol {}", r.commit))
        .expect_err("Carol refuses a commit whose PSK she lacks");
    assert!(
        refused.contains("unknown pre-shared key"),
        "tmc/mls refuses the unknown PSK: {refused}"
    );
    assert_eq!(
        r.tmc.ask("state carol"),
        r.carol_before,
        "Carol stays in her epoch"
    );
}

/// tmc/mls's Alice creates a group with emls's Bob and sends three
/// application messages that Bob opens. Returns Bob and the messages, in
/// hex.
fn tmcmls_sends_three(env: &Env<'_>, rng: &mut TestRng, tmc: &mut Tmc) -> (Emls, Vec<String>) {
    let mut bob = tmcmls_group_with_emls(env, rng, tmc, b"tmcmls-keys");
    let sent: Vec<String> = (0u8..3)
        .map(|i| tmc.ask(&format!("send alice {}", hex(&[i]))).remove(0))
        .collect();
    for (i, m) in (0u8..).zip(&sent) {
        assert!(
            matches!(bob.process(env, m), Received::Application { data, .. } if data == [i]),
            "Bob opens Alice's message {i}"
        );
    }
    (bob, sent)
}

/// A copy of `original`, an application PrivateMessage, with the last
/// byte of its ciphertext, in the AEAD tag, flipped. The copy keeps the
/// first KDF.Nh bytes of the ciphertext, which key the sender data (RFC
/// 9420 Section 6.3.2), so it names the original's sender and generation;
/// forging it needs no secret.
fn tampered(original: &MlsMessage) -> MlsMessage {
    let mut copy = original.clone();
    let MlsMessageBody::PrivateMessage(pm) = &mut copy.body else {
        panic!("application data travels as a PrivateMessage")
    };
    assert!(
        pm.ciphertext.len() > 32,
        "the AEAD tag lies past the sender data's sample"
    );
    *pm.ciphertext
        .last_mut()
        .expect("the ciphertext is not empty") ^= 1;
    copy
}

/// A tmc/mls member deletes the key and nonce of each application message
/// as soon as it encrypts it (RFC 9420 Section 9.2: a value is consumed if
/// it "was used to encrypt or (successfully) decrypt a message", and "As
/// soon as a group member consumes a value, they MUST immediately delete
/// (all representations of) that value"). It refuses an altered copy of
/// each of its messages as naming a generation already consumed: it holds
/// no key to try. mls-kmp 1.6.0 keeps the keys and fails the copies on
/// their AEAD tag instead (interop/README.md).
#[test]
fn tmcmls_deletes_sent_application_keys() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(9);
    let mut tmc = Tmc::start();
    let (_bob, sent) = tmcmls_sends_three(&env, rng, &mut tmc);
    for (i, m) in sent.iter().enumerate() {
        let refused = tmc
            .try_ask(&format!(
                "handle alice {}",
                hex(&tampered(&message(m))
                    .to_bytes()
                    .expect("emls encodes the copy"))
            ))
            .expect_err("Alice refuses an altered copy of her own message");
        assert!(
            refused.contains("already been consumed"),
            "Alice refuses the copy of her message {i} as a consumed generation, \
             not by trying a key she kept: {refused}"
        );
    }
}

/// A tmc/mls member uses up a sender's ratchet generation only once a
/// PrivateMessage of that generation decrypts and its signature verifies
/// (RFC 9420 Section 9.2). It refuses an altered copy of an emls member's
/// application message, which names the genuine message's generation and
/// fails its AEAD check, and then still opens the genuine message
/// delivered after it, and the sender's next one. (Section 9.2 lets a
/// member delete unconsumed values, so the opposite would be a robustness
/// weakness, as in mls-kmp 1.6.0, not a violation.)
#[test]
fn tmcmls_tampered_copy_keeps_generation() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(10);
    let mut tmc = Tmc::start();
    let (mut bob, _) = tmcmls_sends_three(&env, rng, &mut tmc);

    let genuine = bob.send(&env, rng, b"genuine");
    let refused = tmc
        .try_ask(&format!(
            "handle alice {}",
            hex(&tampered(&genuine)
                .to_bytes()
                .expect("emls encodes the copy"))
        ))
        .expect_err("Alice refuses the altered copy");
    assert!(
        !refused.contains("consumed") && !refused.contains("generation"),
        "the copy fails its AEAD, not the ratchet: {refused}"
    );
    assert_eq!(
        tmc.ask_with("handle", "alice", &genuine),
        ["application", hex(b"genuine").as_str()],
        "Alice still opens the genuine message after the altered copy"
    );
    let next = bob.send(&env, rng, b"next");
    assert_eq!(
        tmc.ask_with("handle", "alice", &next),
        ["application", hex(b"next").as_str()]
    );
}

/// A tmc/mls member that holds a valid proposal of the current epoch does
/// not send application data before committing (RFC 9420 Section 12.4: "A
/// group member that has observed one or more valid proposals within an
/// epoch MUST send a Commit message before sending application data").
/// Alice receives emls's Bob's Update and is asked to send data at once.
#[test]
#[ignore = "tmc/mls bug: Group.Protect sends application data with proposals pending"]
fn tmcmls_refuses_to_send_with_pending_proposals() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(11);
    let mut tmc = Tmc::start();
    let mut bob = tmcmls_group_with_emls(&env, rng, &mut tmc, b"tmcmls-pending");
    let update = bob.propose_update(&env, rng, WireFormat::PUBLIC_MESSAGE);
    assert_eq!(tmc.ask_with("handle", "alice", &update), ["proposal"]);
    let sent = tmc.try_ask(&format!("send alice {}", hex(b"too early")));
    assert!(
        sent.is_err(),
        "Alice sends application data with Bob's Update pending"
    );
}

/// A tmc/mls member refuses to add a client whose capabilities do not
/// list a (non-default) extension the group context carries (RFC 9420
/// Section 13.4: "A client adding a new member to a group MUST verify that
/// the LeafNode for the new member is compatible with the group's
/// extensions. The capabilities field MUST indicate support for each
/// extension in the GroupContext."). Alice creates a group whose context
/// carries an extension of type 0xff00, which her own leaf lists, and is
/// asked to add emls's Bob, whose KeyPackage does not.
#[test]
#[ignore = "tmc/mls bug: an Add is not checked against the group context extensions"]
fn tmcmls_refuses_add_lacking_group_context_extension() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(12);
    let mut tmc = Tmc::start();
    tmc.ask("client alice 1");
    tmc.ask(&format!(
        "create alice {} {}",
        hex(b"tmcmls-gce-add"),
        one_extension(CUSTOM_EXTENSION, b"on")
    ));
    let bob = Emls::new(rng, "bob");
    let (_, kp_message) = bob.key_package(&env, rng);
    let added = tmc.try_ask(&format!(
        "add alice {}",
        hex(&kp_message.to_bytes().expect("emls encodes its KeyPackage"))
    ));
    assert!(
        added.is_err(),
        "Alice adds Bob, who does not support the group's extension"
    );
}

/// A tmc/mls client refuses to join a group whose context carries an
/// extension its own leaf does not support (RFC 9420 Section 13.4: "A
/// client joining a group MUST verify that it supports every extension in
/// the GroupContext for the group. Otherwise, it MUST treat the enclosing
/// GroupInfo message as invalid and not join the group."). The Welcome
/// comes from tmc/mls's Alice, as in
/// [`tmcmls_refuses_add_lacking_group_context_extension`]; emls refuses to
/// add such a member, so it cannot send one.
#[test]
#[ignore = "tmc/mls bug: a joiner does not check its support for the group context extensions"]
fn tmcmls_joiner_refuses_unsupported_group_context_extension() {
    let mut tmc = Tmc::start();
    tmc.ask("client alice 1");
    tmc.ask(&format!(
        "create alice {} {}",
        hex(b"tmcmls-gce-join"),
        one_extension(CUSTOM_EXTENSION, b"on")
    ));
    tmc.ask("client carol 1");
    let kp = tmc.ask("keypackage carol");
    let added = tmc.ask(&format!("add alice {}", kp[0]));
    tmc.ask("merge alice");
    let joined = tmc.try_ask(&format!("join carol {}", added[1]));
    assert!(
        joined.is_err(),
        "Carol joins a group whose extension she does not support"
    );
}

/// A tmc/mls member does not put a GroupInfo-only extension in the group
/// context by a GroupContextExtensions proposal: RFC 9420 Section 17.3
/// registers each extension type with "the messages in which the extension
/// may appear", and external_pub (0x0004) may appear only in a GroupInfo.
/// The section is an IANA registry template with no MUST of its own, so
/// this is a deviation from the registry, not from a normative step; and
/// Section 11 lets a creator choose "any values", so creation is not
/// tested. If Alice builds the commit, tmc/mls's Carol's reaction is
/// reported too.
#[test]
#[ignore = "tmc/mls: a GroupInfo-only extension is accepted in the group context (RFC 9420 Section 17.3)"]
fn tmcmls_refuses_group_info_extension_in_group_context() {
    let mut tmc = Tmc::start();
    tmc.ask("client alice 1");
    tmc.ask(&format!("create alice {}", hex(b"tmcmls-placement")));
    tmc.ask("client carol 1");
    let kp = tmc.ask("keypackage carol");
    let added = tmc.ask(&format!("add alice {}", kp[0]));
    tmc.ask("merge alice");
    tmc.ask(&format!("join carol {}", added[1]));
    let mut external_pub = vec![32];
    external_pub.extend([1; 32]);
    let built = tmc.try_ask(&format!(
        "commit-gce alice {} public",
        one_extension(ExtensionType::EXTERNAL_PUB.0, &external_pub)
    ));
    if let Ok(c) = built {
        let carol = tmc.try_ask(&format!("handle carol {}", c[0]));
        panic!("Alice commits external_pub into the group context; Carol, receiving it: {carol:?}");
    }
}

/// A tmc/mls member refuses to add a KeyPackage whose `extensions` holds
/// an extension its leaf's capabilities do not list (RFC 9420 Section 10:
/// "Extensions included in the extensions or leaf_node.extensions fields
/// MUST be included in the leaf_node.capabilities field"). The KeyPackage
/// is tmc/mls's own Carol's, which tmc/mls signs without the check.
/// Section 10.1's receiver steps check only the leaf node's extensions
/// (through Section 7.3), so refusing it on receipt is hardening.
#[test]
#[ignore = "tmc/mls hardening: KeyPackage extensions are not checked against the capabilities"]
fn tmcmls_refuses_key_package_extension_not_in_capabilities() {
    let mut tmc = Tmc::start();
    tmc.ask("client alice 1");
    tmc.ask(&format!("create alice {}", hex(b"tmcmls-kp-ext")));
    tmc.ask("client carol 1");
    let kp = tmc.ask(&format!(
        "keypackage carol {}",
        one_extension(CUSTOM_EXTENSION + 1, b"unlisted")
    ));
    let added = tmc.try_ask(&format!("add alice {}", kp[0]));
    assert!(
        added.is_err(),
        "Alice adds a KeyPackage carrying an extension it does not list"
    );
}

/// A tmc/mls member refuses a KeyPackage whose Ed25519 signature key is a
/// small-order point (the identity) and whose signatures are R = identity,
/// s = 0, which verify for every message under that key and need no
/// private key. RFC 8032 Section 5.1.7's verification accepts them, so this
/// is hardening, not an RFC 9420 violation; emls's backend shares it
/// (docs/audit/openmls-issues.md, OpenMLS #2266).
#[test]
#[ignore = "tmc/mls hardening: Ed25519 verification accepts a small-order key (crypto/ed25519.Verify)"]
fn tmcmls_refuses_small_order_signature_key() {
    let mut tmc = Tmc::start();
    tmc.ask("client alice 1");
    tmc.ask(&format!("create alice {}", hex(b"tmcmls-small-order")));
    tmc.ask("client mallory 1");
    let forged = tmc.ask("forged-keypackage mallory");
    let added = tmc.try_ask(&format!("add alice {}", forged[0]));
    assert!(
        added.is_err(),
        "Alice adds a KeyPackage signed with no private key"
    );
}

/// A tmc/mls member refuses to send an Update proposal whose leaf, signed
/// by the caller, carries a signature that does not verify, as every
/// receiver refuses the leaf (RFC 9420 Section 7.3). `Group.ProposeUpdate`
/// checks the new encryption key and the caller's possession of the
/// signature key, but not the leaf's signature. Not an RFC violation (the
/// check is the receiver's); the API's equivalent of OpenMLS #1981.
#[test]
#[ignore = "tmc/mls: ProposeUpdate does not verify the caller's leaf signature"]
fn tmcmls_refuses_to_send_update_with_bad_leaf_signature() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(13);
    let mut tmc = Tmc::start();
    let mut bob = tmcmls_group_with_emls(&env, rng, &mut tmc, b"tmcmls-badsig");
    if let Ok(m) = tmc.try_ask("update alice public badsig") {
        let emls_outcome = bob
            .group()
            .process(&env, &message(&m[0]), &NoPsks)
            .map(|r| r.0);
        panic!("Alice sends the Update (emls, receiving it: {emls_outcome:?})");
    }
}

/// An emls member's GroupInfo, as an MLSMessage, with the ratchet tree.
fn emls_group_info(env: &Env<'_>, rng: &mut TestRng, member: &mut Emls) -> MlsMessage {
    let gi = drive(
        member
            .group()
            .frame_group_info(env, emls::group::RatchetTreeExtension::Included)
            .expect("emls frames its GroupInfo"),
        env,
        rng,
        &member.signer(),
    )
    .expect("Ed25519 signing does not fail");
    MlsMessage {
        version: ProtocolVersion::MLS10,
        body: MlsMessageBody::GroupInfo(gi),
    }
}

/// A tmc/mls member's GroupInfo.
#[track_caller]
fn tmcmls_group_info(tmc: &mut Tmc, name: &str) -> GroupInfo {
    let gi = tmc.ask(&format!("group-info {name}"));
    let MlsMessageBody::GroupInfo(gi) = message(&gi[0]).body else {
        panic!("expected a GroupInfo")
    };
    gi
}

/// An emls member that lost its state rejoins a tmc/mls group by an
/// external commit that removes its old leaf (a resync, RFC 9420 Section
/// 12.4.3.2), under the same credential; tmc/mls follows the commit and
/// data flows both ways.
#[test]
fn emls_member_resyncs_among_tmcmls() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(14);
    let mut tmc = Tmc::start();
    let bob = tmcmls_group_with_emls(&env, rng, &mut tmc, b"tmcmls-resync");
    let gi = tmcmls_group_info(&mut tmc, "alice");
    let mut rejoined = Emls {
        group: None,
        sig: bob.sig.clone(),
        public: bob.public.clone(),
        name: bob.name,
        suite: bob.suite,
    };
    let commit = rejoined
        .rejoin(&env, rng, &gi, Some(LeafIndex(1)))
        .expect("emls resyncs");
    assert_eq!(tmc.ask_with("handle", "alice", &commit), ["commit", "2"]);
    agree(&mut rejoined, &mut tmc, &["alice"]);
    let m = rejoined.send(&env, rng, b"back");
    assert_eq!(
        tmc.ask_with("handle", "alice", &m),
        ["application", hex(b"back").as_str()]
    );
    let m = tmc.ask(&format!("send alice {}", hex(b"welcome back")));
    assert!(matches!(
        rejoined.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"welcome back"
    ));
}

/// A tmc/mls member rejoins an emls group by external commit; tmc/mls
/// finds its old leaf by its signature key and removes it in the same
/// commit (a resync, RFC 9420 Section 12.4.3.2), which emls follows.
#[test]
fn tmcmls_member_resyncs_among_emls() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(15);
    let mut tmc = Tmc::start();
    let mut dave = Emls::new(rng, "dave");
    dave.create(&env, rng, b"emls-resync");
    tmc.ask("client erin 1");
    let gi = emls_group_info(&env, rng, &mut dave);
    let commit = tmc.ask_with("external-join", "erin", &gi);
    assert!(matches!(
        dave.process(&env, &commit[0]),
        Received::Commit { .. }
    ));
    agree(&mut dave, &mut tmc, &["erin"]);

    let gi = emls_group_info(&env, rng, &mut dave);
    let commit = tmc.ask_with("external-join", "erin", &gi);
    let Received::Commit { removed, .. } = dave.process(&env, &commit[0]) else {
        panic!("expected a Commit")
    };
    assert_eq!(removed, [LeafIndex(1)], "Erin's old leaf is removed");
    agree(&mut dave, &mut tmc, &["erin"]);
    let m = tmc.ask(&format!("send erin {}", hex(b"back")));
    assert!(matches!(
        dave.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"back"
    ));
    let m = dave.send(&env, rng, b"welcome back");
    assert_eq!(
        tmc.ask_with("handle", "erin", &m),
        ["application", hex(b"welcome back").as_str()]
    );
}

/// A tmc/mls member refuses a resync that removes another member's leaf
/// (RFC 9420 Section 12.4.3.2: the credential in the joiner's leaf "MUST
/// present a set of identifiers that is acceptable to the application for
/// the removed participant"), comparing credentials byte for byte when the
/// application sets no `SameIdentity`, and stays in its epoch. emls
/// refuses to build the commit by default, so Mallory builds it where
/// identity changes are allowed.
#[test]
fn tmcmls_refuses_resync_of_another_identity() {
    let mut registry = Registry::new();
    registry.allow_identity_changes();
    let env = env(&registry);
    let rng = &mut TestRng::new(16);
    let mut tmc = Tmc::start();
    tmc.ask("client alice 1");
    tmc.ask(&format!("create alice {}", hex(b"tmcmls-successor")));
    tmc.ask("client carol 1");
    let kp = tmc.ask("keypackage carol");
    let added = tmc.ask(&format!("add alice {}", kp[0]));
    tmc.ask("merge alice");
    tmc.ask(&format!("join carol {}", added[1]));
    let before = tmc.ask("state alice");
    let gi = tmcmls_group_info(&mut tmc, "alice");

    let mut mallory = Emls::new(rng, "mallory");
    let commit = mallory
        .rejoin(&env, rng, &gi, Some(LeafIndex(1)))
        .expect("where identity changes are allowed, emls builds the resync");
    let refused = tmc
        .try_ask(&format!(
            "handle alice {}",
            hex(&commit.to_bytes().expect("emls encodes its commit"))
        ))
        .expect_err("Alice refuses Mallory's removal of Carol");
    assert!(
        refused.contains("remove of another member"),
        "tmc/mls refuses the resync for its identity: {refused}"
    );
    assert_eq!(tmc.ask("state alice"), before, "Alice stays in her epoch");
}

/// A tmc/mls member that follows a commit carrying a ReInit sends no more
/// messages in the group (RFC 9420 Section 12.4.2: "If the Commit included
/// a ReInit proposal, the client MUST NOT use the group to send messages
/// anymore"). emls's Bob commits a ReInit; tmc/mls's Alice follows it and
/// is asked to send application data. tmc/mls refuses proposals, commits
/// and GroupInfos in such a group (`ErrReinitialized`), but not
/// application data.
#[test]
#[ignore = "tmc/mls bug: Group.Protect sends application data after a ReInit commit"]
fn tmcmls_stops_sending_after_reinit() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(17);
    let mut tmc = Tmc::start();
    let mut bob = tmcmls_group_with_emls(&env, rng, &mut tmc, b"tmcmls-reinit");
    let (c, _) = bob.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::ReInit(ReInit {
                group_id: b"tmcmls-reinit-2".to_vec(),
                version: ProtocolVersion::MLS10,
                cipher_suite: SUITE,
                extensions: Extensions::default(),
            })],
            ..CommitOptions::default()
        },
    );
    assert_eq!(tmc.ask_with("handle", "alice", &c), ["commit", "2"]);
    assert!(
        tmc.try_ask("commit alice").is_err(),
        "Alice refuses to commit in the reinitialized group"
    );
    let sent = tmc.try_ask(&format!("send alice {}", hex(b"after reinit")));
    assert!(
        sent.is_err(),
        "Alice sends application data in the reinitialized group"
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

/// Which Ed25519 verification equation tmc/mls uses.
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
/// records where tmc/mls falls, so that which behaviour is the common
/// one is settled by measurement rather than by reading.
#[test]
fn tmc_refuses_the_torsion_signature() {
    let mut tmc = Tmc::start();
    // A control first: an ordinary signature over the same content,
    // which every implementation accepts. Without it a "false" below
    // could mean a mis-built request rather than a judgement.
    assert_eq!(
        tmc.ask(&format!(
            "verify-label {} {HONEST_KEY} LeafNodeTBS {COFACTOR_CONTENT} {HONEST_SIG}",
            SUITE.0
        ))
        .first()
        .map(String::as_str),
        Some("true"),
        "the control signature must verify, or the request is malformed"
    );

    let reply = tmc.ask(&format!(
        "verify-label {} {COFACTOR_KEY} LeafNodeTBS {COFACTOR_CONTENT} {COFACTOR_SIG}",
        SUITE.0
    ));
    let accepted = reply.first().map(String::as_str) == Some("true");
    println!("tmc/mls accepts the torsion signature: {accepted}");
    assert!(
        !accepted,
        "tmc/mls accepted it, so it verifies cofactored and lands opposite emls"
    );
}

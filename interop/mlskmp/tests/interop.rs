//! emls and mls-kmp (Kotlin) share groups: each side creates groups the
//! other joins by Welcome and by external commit, both send commits with
//! paths (as PublicMessage and PrivateMessage), removals, Update and Remove
//! proposals the other side commits by reference, and application data,
//! and every member agrees on the epoch, the epoch authenticator and an
//! exported secret after every step. Further tests send an mls-kmp member a
//! commit naming a proposal it never received, a Remove proposal and
//! commit that remove it, and a commit injecting a PSK it does not hold,
//! both as a member the commit keeps and as one it removes. Others check
//! that mls-kmp deletes the keys of the application messages it sends,
//! that an altered copy of a message leaves the genuine one's ratchet
//! generation unused, and exercise SelfRemove (draft-ietf-mls-extensions
//! Section 6.3): its wire format when sent and received, a Remove of the
//! same leaf, and an external commit that carries it by reference.
//!
//! mls-kmp runs on the JVM as a child process (`java/Driver.java`, compiled
//! by the test with `javac` into `CARGO_TARGET_TMPDIR`) that takes one
//! command per line and answers one line, binary values in hex, as the
//! bcmls, ts-mls, MLSpp and tmc/mls drivers do. Its jars come from
//! `scripts/fetch-test-vectors.sh`, pinned by SHA-256; the environment
//! variable `MLSKMP_JAR`, if set, names an mls-kmp jar to run instead of
//! the pinned one, such as a local build of a fix. mls-kmp is not
//! treated as a reference: a disagreement is adjudicated against RFC 9420.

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
    Capabilities, CipherSuite, Content, Credential, Extensions, Lifetime, MlsMessage,
    MlsMessageBody, PreSharedKeyId, Proposal, ProposalOrRef, ProtocolVersion, Psk, WireFormat,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls_codec::{Encode, decode_exact};
use emls_crypto::{CryptoProvider as _, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The suite both sides use, the only one mls-kmp implements:
/// MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// A lifetime that never expires, as the driver gives mls-kmp's
/// KeyPackages.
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

/// The jars the driver runs on, as `scripts/fetch-test-vectors.sh` names
/// them: mls-kmp, its crypto-kmp primitives and the Kotlin standard library.
/// [`MLSKMP_JAR`] replaces the first.
const JARS: [&str; 3] = [
    "mls-jvm-1.6.0.jar",
    "crypto-jvm-2.1.2.jar",
    "kotlin-stdlib-2.4.21.jar",
];

/// The environment variable that, if set, names the mls-kmp jar the driver
/// runs on instead of the pinned `mls-jvm-1.6.0.jar`: for instance a local
/// build (`./gradlew :mls:jvmJar`) of a fix to test against emls. The
/// driver is still compiled against the pinned jar, so the build must stay
/// binary compatible with 1.6.0 (a Kotlin parameter added with a default
/// is not source compatible for Java callers), and the other jars stay the
/// pinned ones, so it must use the same crypto-kmp and Kotlin versions.
const MLSKMP_JAR: &str = "MLSKMP_JAR";

/// The emls suite operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("the backend implements the mandatory-to-implement suite")
}

/// The build directory: the compiled driver and the JVM's scratch
/// directory.
fn build_dir() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("mlskmp-driver")
}

/// Points a `java` or `javac` command at the scratch directory inside the
/// build directory, so that it writes nothing outside it: the temporary
/// directory (`java.io.tmpdir`, passed to javac's JVM with `-J`), and no
/// `hsperfdata` file, which the JVM otherwise writes under the system
/// temporary directory (`-XX:-UsePerfData`). `tool_prefix` is `"-J"` for
/// javac and empty for java.
///
/// # Panics
///
/// Panics if the scratch directory cannot be created.
fn isolate_jvm<'a>(command: &'a mut Command, tool_prefix: &str) -> &'a mut Command {
    let scratch = build_dir().join("tmp");
    std::fs::create_dir_all(&scratch)
        .unwrap_or_else(|e| panic!("cannot create {} ({e})", scratch.display()));
    command
        .arg(format!("{tool_prefix}-XX:-UsePerfData"))
        .arg(format!(
            "{tool_prefix}-Djava.io.tmpdir={}",
            scratch.display()
        ))
        .env("TMPDIR", &scratch)
}

/// Compiles the driver once per run with `javac` into the build directory,
/// against the pinned jars, and returns the Java class path to run it
/// with: the compiled driver and the pinned jars, the mls-kmp one replaced
/// by [`MLSKMP_JAR`] if that is set.
///
/// # Panics
///
/// Panics if a jar is missing, `javac` is missing, or the driver does not
/// compile: the tests must not pass without the oracle.
fn class_path() -> &'static str {
    static CLASS_PATH: OnceLock<String> = OnceLock::new();
    CLASS_PATH.get_or_init(|| {
        let jar_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/mls-kmp-jars");
        let pinned: Vec<PathBuf> = JARS.iter().map(|name| jar_dir.join(name)).collect();
        let mut run = pinned.clone();
        if let Some(jar) = std::env::var_os(MLSKMP_JAR) {
            run[0] = PathBuf::from(jar);
        }
        for jar in pinned.iter().chain(&run) {
            assert!(
                jar.exists(),
                "{} is missing: run scripts/fetch-test-vectors.sh, or check {MLSKMP_JAR}",
                jar.display()
            );
        }
        let join = |jars: &[PathBuf]| {
            jars.iter()
                .map(|jar| jar.display().to_string())
                .collect::<Vec<_>>()
                .join(":")
        };
        let version = isolate_jvm(Command::new("javac").arg("-version"), "-J")
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(
            version,
            "cannot run javac: the mls-kmp interop tests need a JDK 17+ to \
             compile and run the driver"
        );
        let classes = build_dir().join("classes");
        let output = isolate_jvm(&mut Command::new("javac"), "-J")
            .args(["-Xlint:all", "-Werror", "-d"])
            .arg(&classes)
            .arg("-cp")
            .arg(join(&pinned))
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("java/Driver.java"))
            .output()
            .unwrap_or_else(|e| panic!("cannot run javac ({e})"));
        assert!(
            output.status.success(),
            "compiling the mls-kmp driver failed ({}); the tests need a JDK 17+:\n{}{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        format!("{}:{}", classes.display(), join(&run))
    })
}

/// A running mls-kmp driver.
struct Kmp {
    /// The process.
    child: Child,
    /// Its requests.
    stdin: ChildStdin,
    /// Its replies.
    stdout: BufReader<ChildStdout>,
}

impl Kmp {
    /// Starts a driver, compiling it first if this run has not.
    ///
    /// # Panics
    ///
    /// Panics if the driver cannot be compiled or started.
    fn start() -> Self {
        let mut child = isolate_jvm(&mut Command::new("java"), "")
            .arg("-cp")
            .arg(class_path())
            .arg("Driver")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("cannot run the mls-kmp driver with java ({e})"));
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
            .unwrap_or_else(|e| panic!("mls-kmp {command}: {e}"))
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

impl Drop for Kmp {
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
    decode_exact(&unhex(s)).expect("emls decodes mls-kmp's message")
}

/// Decodes an MLSMessage from hex with the proposal types and wire formats
/// `registry` adds, such as SelfRemove.
#[track_caller]
fn message_in(registry: &Registry, s: &str) -> MlsMessage {
    registry
        .decode(&unhex(s))
        .expect("emls decodes mls-kmp's message")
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
    /// The capabilities of the member's leaves.
    capabilities: Capabilities,
}

impl Emls {
    /// A new member named `name`.
    fn new(rng: &mut TestRng, name: &'static str) -> Self {
        let (sig, public) = ops()
            .signature_key_pair(rng)
            .expect("the test RNG does not fail");
        Self {
            group: None,
            sig,
            public,
            name,
            capabilities: Capabilities::default(),
        }
    }

    /// The member's group.
    fn group(&mut self) -> &mut Group {
        self.group.as_mut().expect("the member is in a group")
    }

    /// The member's signer.
    fn signer(&self) -> KeySigner<'_> {
        KeySigner {
            ops: ops(),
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
                cipher_suite: SUITE,
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: self.capabilities.clone(),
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
                cipher_suite: SUITE,
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: self.capabilities.clone(),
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
        .expect("emls joins from mls-kmp's Welcome");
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
        let signer = KeySigner {
            ops: ops(),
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
        let sig = self.sig.clone();
        let group = self.group();
        let unsigned = group
            .frame_application(env, data.to_vec(), vec![])
            .expect("emls frames application data");
        let signature = ops()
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
        let group = self.group();
        let unsigned = group
            .frame_proposal(env, proposal, wire_format, vec![])
            .expect("emls frames the proposal");
        let signature = ops()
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
            ops: ops(),
            key: &self.sig,
        };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .frame_update(env, rng, LeafChange::default(), wire_format, vec![])
            .expect("the Update starts");
        let unsigned = drive(step, env, rng, &signer).expect("emls signs the new leaf");
        let signature = ops()
            .sign(&self.sig, &unsigned.request().content)
            .expect("Ed25519 signing does not fail");
        group
            .send(env, rng, unsigned, signature, 0)
            .expect("emls sends the Update")
            .message
    }

    /// Processes a message from mls-kmp, given in hex.
    #[track_caller]
    fn process(&mut self, env: &Env<'_>, m: &str) -> Received {
        self.group()
            .process(env, &message_in(env.registry, m), &NoPsks)
            .expect("emls processes mls-kmp's message")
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

/// Asserts that an emls member and the mls-kmp clients `names` agree on
/// the epoch, its authenticator and an exported secret.
#[track_caller]
fn agree(emls: &mut Emls, kmp: &mut Kmp, names: &[&str]) {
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
        assert_eq!(kmp.ask(&format!("state {name}")), ours, "{name} agrees");
    }
}

/// emls creates the group and adds two mls-kmp members by Welcome;
/// everyone exchanges data; mls-kmp commits with a path as a PublicMessage
/// and as a PrivateMessage; emls commits privately; emls removes one
/// mls-kmp member, who sees that it was removed.
#[test]
fn emls_creates_mlskmp_joins() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let mut kmp = Kmp::start();
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"emls-mlskmp");
    for name in ["bob", "carol"] {
        kmp.ask(&format!("client {name} 1"));
        let kp = kmp.ask(&format!("keypackage {name}"));
        let (commit, welcome) = alice.commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![key_package(&kp[0])],
                ..CommitOptions::default()
            },
        );
        if name == "carol" {
            assert_eq!(kmp.ask_with("handle", "bob", &commit), ["commit", "2"]);
        }
        kmp.ask_with("join", name, &welcome.expect("an Add yields a Welcome"));
    }
    agree(&mut alice, &mut kmp, &["bob", "carol"]);

    let m = alice.send(&env, rng, b"hello from emls");
    for name in ["bob", "carol"] {
        assert_eq!(
            kmp.ask_with("handle", name, &m),
            ["application", hex(b"hello from emls").as_str()]
        );
    }
    let m = kmp.ask(&format!("send bob {}", hex(b"hello from mls-kmp")));
    assert!(matches!(
        alice.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"hello from mls-kmp"
    ));
    assert_eq!(
        kmp.ask(&format!("handle carol {}", m[0])),
        ["application", hex(b"hello from mls-kmp").as_str()]
    );

    for wire in ["public", "private"] {
        let c = kmp.ask(&format!("commit bob {wire}"));
        assert!(matches!(
            alice.process(&env, &c[0]),
            Received::Commit { .. }
        ));
        kmp.ask(&format!("handle carol {}", c[0]));
        kmp.ask("merge bob");
        agree(&mut alice, &mut kmp, &["bob", "carol"]);
    }

    let (c, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            ..CommitOptions::default()
        },
    );
    kmp.ask_with("handle", "bob", &c);
    kmp.ask_with("handle", "carol", &c);
    agree(&mut alice, &mut kmp, &["bob", "carol"]);

    let (c, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(2))],
            ..CommitOptions::default()
        },
    );
    kmp.ask_with("handle", "bob", &c);
    assert_eq!(kmp.ask_with("handle", "carol", &c), ["removed"]);
    agree(&mut alice, &mut kmp, &["bob"]);
}

/// mls-kmp creates the group and adds an emls member; emls adds a second
/// mls-kmp member; each side commits the other's Update proposal and
/// Remove proposal by reference, and an mls-kmp member accepts a Remove
/// proposal naming itself and follows the commit that removes it; mls-kmp
/// adds a member the emls member follows; data flows both ways; finally
/// mls-kmp removes the emls member, who sees that it was removed.
#[test]
fn mlskmp_creates_emls_joins() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let mut kmp = Kmp::start();
    kmp.ask("client alice 1");
    kmp.ask(&format!("create alice {}", hex(b"mlskmp-emls")));
    let mut bob = Emls::new(rng, "bob");
    let (kp, kp_message) = bob.key_package(&env, rng);
    let added = kmp.ask_with("add", "alice", &kp_message);
    kmp.ask("merge alice");
    bob.join(&env, &added[1], &kp);
    agree(&mut bob, &mut kmp, &["alice"]);

    kmp.ask("client carol 1");
    let carol_kp = kmp.ask("keypackage carol");
    let (c, w) = bob.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![key_package(&carol_kp[0])],
            ..CommitOptions::default()
        },
    );
    kmp.ask_with("handle", "alice", &c);
    kmp.ask_with("join", "carol", &w.expect("an Add yields a Welcome"));
    agree(&mut bob, &mut kmp, &["alice", "carol"]);

    // An Update from mls-kmp, committed by emls by reference: Alice's path
    // secret is encrypted to her new leaf key. mls-kmp's Update also
    // replaces her signature key, and she signs with the new one from the
    // commit on. mls-kmp keeps its own proposal when it sends it, so Alice
    // needs no echo.
    let update = kmp.ask("update alice public");
    assert!(matches!(
        bob.process(&env, &update[0]),
        Received::Proposal { .. }
    ));
    assert_eq!(
        kmp.ask(&format!("handle carol {}", update[0])),
        ["proposal"]
    );
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    kmp.ask_with("handle", "alice", &c);
    kmp.ask_with("handle", "carol", &c);
    agree(&mut bob, &mut kmp, &["alice", "carol"]);
    let m = kmp.ask(&format!("send alice {}", hex(b"new key")));
    assert!(matches!(
        bob.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"new key"
    ));
    kmp.ask(&format!("handle carol {}", m[0]));

    // An Update from emls, sent privately and committed by mls-kmp by
    // reference.
    let update = bob.propose_update(&env, rng, WireFormat::PRIVATE_MESSAGE);
    assert_eq!(kmp.ask_with("handle", "alice", &update), ["proposal"]);
    assert_eq!(kmp.ask_with("handle", "carol", &update), ["proposal"]);
    let c = kmp.ask("commit carol private");
    assert!(matches!(bob.process(&env, &c[0]), Received::Commit { .. }));
    kmp.ask(&format!("handle alice {}", c[0]));
    kmp.ask("merge carol");
    agree(&mut bob, &mut kmp, &["alice", "carol"]);

    // A Remove proposal from mls-kmp, committed by emls by reference:
    // Carol proposes removing Alice, who accepts the proposal (RFC 9420
    // Section 12.1.3; MLSpp and bcmls refuse it, see interop/README.md)
    // and follows the commit that removes her.
    let remove = kmp.ask("propose-remove carol 0 private");
    assert!(matches!(
        bob.process(&env, &remove[0]),
        Received::Proposal { .. }
    ));
    assert_eq!(
        kmp.ask(&format!("handle alice {}", remove[0])),
        ["proposal"]
    );
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    kmp.ask_with("handle", "carol", &c);
    assert_eq!(kmp.ask_with("handle", "alice", &c), ["removed"]);
    agree(&mut bob, &mut kmp, &["carol"]);

    // mls-kmp adds Dave in the blank leaf Alice left.
    kmp.ask("client dave 1");
    let dave_kp = kmp.ask("keypackage dave");
    let added = kmp.ask(&format!("add carol {} private", dave_kp[0]));
    let Received::Commit { added: leaves, .. } = bob.process(&env, &added[0]) else {
        panic!("expected a Commit")
    };
    assert_eq!(leaves, [LeafIndex(0)], "Dave takes the leftmost blank leaf");
    kmp.ask("merge carol");
    kmp.ask(&format!("join dave {}", added[1]));
    agree(&mut bob, &mut kmp, &["carol", "dave"]);

    // A Remove proposal from emls, committed by mls-kmp by reference; Dave
    // accepts the proposal naming him and follows the commit.
    let remove = bob.propose(
        &env,
        rng,
        Proposal::Remove(LeafIndex(0)),
        WireFormat::PUBLIC_MESSAGE,
    );
    assert_eq!(kmp.ask_with("handle", "carol", &remove), ["proposal"]);
    assert_eq!(kmp.ask_with("handle", "dave", &remove), ["proposal"]);
    let c = kmp.ask("commit carol public");
    assert!(matches!(bob.process(&env, &c[0]), Received::Commit { .. }));
    assert_eq!(kmp.ask(&format!("handle dave {}", c[0])), ["removed"]);
    kmp.ask("merge carol");
    agree(&mut bob, &mut kmp, &["carol"]);

    let m = kmp.ask(&format!("send carol {}", hex(b"still here")));
    assert!(matches!(
        bob.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"still here"
    ));
    let m = bob.send(&env, rng, b"so am I");
    assert_eq!(
        kmp.ask_with("handle", "carol", &m),
        ["application", hex(b"so am I").as_str()]
    );

    // mls-kmp removes the emls member (Bob is at leaf 1).
    let c = kmp.ask("remove carol 1 private");
    assert!(matches!(bob.process(&env, &c[0]), Received::Removed { .. }));
}

/// Each side joins the other's group by external commit, and application
/// data flows both ways afterwards.
#[test]
fn external_joins_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);
    let mut kmp = Kmp::start();

    // emls joins an mls-kmp group.
    kmp.ask("client alice 1");
    kmp.ask(&format!("create alice {}", hex(b"mlskmp-external")));
    // Alice's leaf still has the lifetime mls-kmp stamped on it from the
    // system clock (`MlsGroup.create` takes none); emls does not check the
    // lifetimes of a tree it joins (RFC 9420 Section 7.3 only recommends
    // it), so no outcome depends on the clock.
    let gi = kmp.ask("group-info alice");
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
        kmp.ask_with("handle", "alice", &joined.message),
        ["commit", "1"]
    );
    agree(&mut bob, &mut kmp, &["alice"]);
    let m = bob.send(&env, rng, b"joined");
    assert_eq!(
        kmp.ask_with("handle", "alice", &m),
        ["application", hex(b"joined").as_str()]
    );
    let m = kmp.ask(&format!("send alice {}", hex(b"welcome")));
    assert!(matches!(
        bob.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"welcome"
    ));

    // mls-kmp joins an emls group.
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
    kmp.ask("client erin 1");
    let commit = kmp.ask_with("external-join", "erin", &gi);
    assert!(matches!(
        dave.process(&env, &commit[0]),
        Received::Commit { .. }
    ));
    agree(&mut dave, &mut kmp, &["erin"]);
    let m = kmp.ask(&format!("send erin {}", hex(b"joined")));
    assert!(matches!(
        dave.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"joined"
    ));
    let m = dave.send(&env, rng, b"welcome");
    assert_eq!(
        kmp.ask_with("handle", "erin", &m),
        ["application", hex(b"welcome").as_str()]
    );
}

/// The proposal an mls-kmp member misses in [`missed_proposal_refused`].
enum Missed {
    /// Alice's Update of her own leaf.
    Update,
    /// Alice's proposal to remove Dave.
    Remove,
}

/// mls-kmp creates a group of Alice, the emls member Bob, Carol and (for a
/// missed Remove) Dave; Alice sends a proposal that reaches Bob but not
/// Carol, and Bob commits it by reference. Alice follows the commit; Dave,
/// when the proposal removes him, accepts it and follows the commit as a
/// removal; Carol refuses the commit as naming an unknown proposal and
/// stays in her epoch, rather than skipping the reference as bcmls 1.87
/// does (bcgit/bc-java#2596). RFC 9420 Section 12.4.2 applies the commit's
/// proposal list, which a member that lacks one cannot do.
fn missed_proposal_refused(missed: Missed, seed: u64) {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(seed);
    let mut kmp = Kmp::start();
    kmp.ask("client alice 1");
    kmp.ask(&format!("create alice {}", hex(b"mlskmp-missed")));
    let mut bob = Emls::new(rng, "bob");
    let (kp, kp_message) = bob.key_package(&env, rng);
    let added = kmp.ask_with("add", "alice", &kp_message);
    kmp.ask("merge alice");
    bob.join(&env, &added[1], &kp);
    let mut others = vec!["carol"];
    if matches!(missed, Missed::Remove) {
        others.push("dave");
    }
    for name in &others {
        kmp.ask(&format!("client {name} 1"));
        let kp = kmp.ask(&format!("keypackage {name}"));
        let added = kmp.ask(&format!("add alice {}", kp[0]));
        kmp.ask("merge alice");
        assert!(matches!(
            bob.process(&env, &added[0]),
            Received::Commit { .. }
        ));
        if *name == "dave" {
            kmp.ask(&format!("handle carol {}", added[0]));
        }
        kmp.ask(&format!("join {name} {}", added[1]));
    }
    let mut members = vec!["alice"];
    members.extend(&others);
    agree(&mut bob, &mut kmp, &members);
    let before = kmp.ask("state carol");

    // Alice's proposal reaches Bob (and Dave) but not Carol.
    let proposal = match missed {
        Missed::Update => kmp.ask("update alice public"),
        Missed::Remove => kmp.ask("propose-remove alice 3 public"),
    };
    assert!(matches!(
        bob.process(&env, &proposal[0]),
        Received::Proposal { .. }
    ));
    if matches!(missed, Missed::Remove) {
        assert_eq!(
            kmp.ask(&format!("handle dave {}", proposal[0])),
            ["proposal"]
        );
    }
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    kmp.ask_with("handle", "alice", &c);
    agree(&mut bob, &mut kmp, &["alice"]);
    if matches!(missed, Missed::Remove) {
        assert_eq!(kmp.ask_with("handle", "dave", &c), ["removed"]);
    }

    let bytes = hex(&c.to_bytes().expect("emls encodes its commit"));
    let refused = kmp
        .try_ask(&format!("handle carol {bytes}"))
        .expect_err("mls-kmp refuses a commit naming a proposal it never received");
    assert!(
        refused.contains("Commit references unknown proposal"),
        "mls-kmp refuses the unresolved reference: {refused}"
    );
    assert_eq!(kmp.ask("state carol"), before, "Carol stays in her epoch");
}

/// A commit naming an Update proposal the mls-kmp member never received
/// is refused; see [`missed_proposal_refused`].
#[test]
fn mlskmp_refuses_commit_naming_unreceived_update() {
    missed_proposal_refused(Missed::Update, 4);
}

/// A commit naming a Remove proposal the mls-kmp member never received is
/// refused, and the member it removes accepts the proposal and follows the
/// commit; see [`missed_proposal_refused`].
#[test]
fn mlskmp_refuses_commit_naming_unreceived_remove() {
    missed_proposal_refused(Missed::Remove, 5);
}

/// The outcome [`psk_commit_removing_carol`] sets up: the commit, and the
/// state each mls-kmp member held before it.
struct PskRemoval {
    /// The mls-kmp members Bob (leaf 1) and Carol (leaf 2).
    kmp: Kmp,
    /// Alice's commit, removing Carol and injecting the PSK, in hex.
    commit: String,
    /// Bob's state before the commit.
    bob_before: Vec<String>,
    /// Carol's state before the commit.
    carol_before: Vec<String>,
}

/// emls creates a group, adds the mls-kmp members Bob and Carol, and
/// commits a Remove of Carol together with an external PSK only emls
/// holds. Neither mls-kmp member is given the PSK.
fn psk_commit_removing_carol(seed: u64) -> PskRemoval {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(seed);
    let mut kmp = Kmp::start();
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"emls-mlskmp-psk");
    for name in ["bob", "carol"] {
        kmp.ask(&format!("client {name} 1"));
        let kp = kmp.ask(&format!("keypackage {name}"));
        let (commit, welcome) = alice.commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![key_package(&kp[0])],
                ..CommitOptions::default()
            },
        );
        if name == "carol" {
            kmp.ask_with("handle", "bob", &commit);
        }
        kmp.ask_with("join", name, &welcome.expect("an Add yields a Welcome"));
    }
    agree(&mut alice, &mut kmp, &["bob", "carol"]);
    let bob_before = kmp.ask("state bob");
    let carol_before = kmp.ask("state carol");

    let psk_id = b"emls-only".to_vec();
    let psks: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::from([(psk_id.clone(), b"secret".to_vec())]);
    let (commit, _) = alice.commit_with_psks(
        &env,
        rng,
        CommitOptions {
            proposals: vec![
                Proposal::Remove(LeafIndex(2)),
                Proposal::Psk(PreSharedKeyId {
                    psk: Psk::External { psk_id },
                    psk_nonce: vec![7; 32],
                }),
            ],
            ..CommitOptions::default()
        },
        &psks,
    );
    PskRemoval {
        kmp,
        commit: hex(&commit.to_bytes().expect("emls encodes its commit")),
        bob_before,
        carol_before,
    }
}

/// An mls-kmp member that a commit leaves in the group refuses the commit
/// when it injects a PSK the member does not hold (RFC 9420 Section
/// 12.4.2: "Verify that all PreSharedKey proposals in the proposals vector
/// are available"), and stays in its epoch.
#[test]
fn mlskmp_remaining_member_refuses_commit_with_unknown_psk() {
    let mut r = psk_commit_removing_carol(6);
    let refused = r
        .kmp
        .try_ask(&format!("handle bob {}", r.commit))
        .expect_err("Bob refuses a commit whose PSK he lacks");
    assert!(
        refused.contains("PSK not available"),
        "mls-kmp refuses the unknown PSK: {refused}"
    );
    assert_eq!(
        r.kmp.ask("state bob"),
        r.bob_before,
        "Bob stays in his epoch"
    );
}

/// An mls-kmp member that a commit removes refuses it, as every remaining
/// member does, when the commit injects a PSK the member does not hold
/// (RFC 9420 Section 12.4.2: "Verify that all PreSharedKey proposals in the
/// proposals vector are available"), and stays in its epoch rather than
/// following its removal into an epoch no remaining member enters.
#[test]
#[ignore = "mls-kmp bug: a removed member skips the commit's PSK check (MlsGroup.kt validateProposalList)"]
fn mlskmp_removed_member_refuses_commit_with_unknown_psk() {
    let mut r = psk_commit_removing_carol(7);
    let refused = r
        .kmp
        .try_ask(&format!("handle carol {}", r.commit))
        .expect_err("Carol refuses a commit whose PSK she lacks");
    assert!(
        refused.contains("PSK not available"),
        "mls-kmp refuses the unknown PSK: {refused}"
    );
    assert_eq!(
        r.kmp.ask("state carol"),
        r.carol_before,
        "Carol stays in her epoch"
    );
}

/// mls-kmp creates a group and adds the emls member Bob (leaf 1), and
/// Alice (mls-kmp, leaf 0) sends three application messages that Bob
/// opens. Returns Bob and the messages, in hex.
fn mlskmp_sends_three(env: &Env<'_>, rng: &mut TestRng, kmp: &mut Kmp) -> (Emls, Vec<String>) {
    kmp.ask("client alice 1");
    kmp.ask(&format!("create alice {}", hex(b"mlskmp-keys")));
    let mut bob = Emls::new(rng, "bob");
    let (kp, kp_message) = bob.key_package(env, rng);
    let added = kmp.ask_with("add", "alice", &kp_message);
    kmp.ask("merge alice");
    bob.join(env, &added[1], &kp);
    let sent: Vec<String> = (0u8..3)
        .map(|i| kmp.ask(&format!("send alice {}", hex(&[i]))).remove(0))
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

/// An mls-kmp member deletes the key and nonce of each application
/// message as soon as it encrypts it (RFC 9420 Section 9.2: a value is
/// consumed if it "was used to encrypt or (successfully) decrypt a
/// message", and "As soon as a group member consumes a value, they MUST
/// immediately delete (all representations of) that value"). It refuses
/// an altered copy of each of its messages, which is not the echo of what
/// it sent, as naming a generation already consumed: it holds no key to
/// try. A member that kept the keys would try them and refuse the copies
/// on their AEAD tag instead. (The echo itself proves nothing: a member
/// may recognize it by its bytes.)
#[test]
#[ignore = "mls-kmp bug: encrypt keeps each sent key and nonce in sentKeys (MlsGroup.kt encrypt), against RFC 9420 Section 9.2"]
fn mlskmp_deletes_sent_application_keys() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(8);
    let mut kmp = Kmp::start();
    let (_bob, sent) = mlskmp_sends_three(&env, rng, &mut kmp);
    for (i, m) in sent.iter().enumerate() {
        let refused = kmp
            .try_ask(&format!(
                "handle alice {}",
                hex(&tampered(&message(m))
                    .to_bytes()
                    .expect("emls encodes the copy"))
            ))
            .expect_err("Alice refuses an altered copy of her own message");
        assert!(
            refused.contains("already consumed"),
            "Alice refuses the copy of her message {i} as a consumed generation, \
             not by trying a key she kept: {refused}"
        );
    }
}

/// An mls-kmp member uses up a sender's ratchet generation only once a
/// PrivateMessage of that generation decrypts (RFC 9420 Section 9.2: a
/// value is consumed once it is used to "(successfully) decrypt a
/// message"). It refuses an altered copy of an emls member's application
/// message, which names the genuine message's generation and fails its
/// AEAD check, and then still opens the genuine message delivered after
/// it, and the sender's next one.
///
/// Section 9.2 also says "Members MAY keep unconsumed values around for
/// some reasonable amount of time", so deleting the key on the copy would
/// not violate the RFC; but it would let anyone who sees a message deny
/// its delivery, as interop/README.md describes.
#[test]
#[ignore = "mls-kmp: generation used up before AEAD"]
fn mlskmp_tampered_copy_keeps_generation() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(9);
    let mut kmp = Kmp::start();
    let (mut bob, _) = mlskmp_sends_three(&env, rng, &mut kmp);

    let genuine = bob.send(&env, rng, b"genuine");
    let refused = kmp
        .try_ask(&format!(
            "handle alice {}",
            hex(&tampered(&genuine)
                .to_bytes()
                .expect("emls encodes the copy"))
        ))
        .expect_err("Alice refuses the altered copy");
    assert!(
        !refused.contains("generation"),
        "the copy fails its AEAD, not the ratchet: {refused}"
    );
    assert_eq!(
        kmp.ask_with("handle", "alice", &genuine),
        ["application", hex(b"genuine").as_str()],
        "Alice still opens the genuine message after the altered copy"
    );
    let next = bob.send(&env, rng, b"next");
    assert_eq!(
        kmp.ask_with("handle", "alice", &next),
        ["application", hex(b"next").as_str()]
    );
}

/// The capabilities of a leaf that supports the SelfRemove proposal
/// (draft-ietf-mls-extensions Section 6.3).
fn self_remove_capabilities() -> Capabilities {
    Capabilities {
        proposals: vec![emls_extensions::SELF_REMOVE],
        ..Capabilities::default()
    }
}

/// A registry with the rules of draft-ietf-mls-extensions, SelfRemove's
/// among them.
fn extensions_registry() -> Registry {
    let mut registry = Registry::new();
    emls_extensions::register(&mut registry, []);
    registry
}

/// A self-remove-capable group: mls-kmp's Alice (leaf 0) creates it and
/// adds emls's Bob (leaf 1) and mls-kmp's Carol (leaf 2), who is created
/// with the driver's client `carol_flags`. Every leaf lists SelfRemove.
/// `env` must carry [`extensions_registry`]. Returns Bob.
fn self_remove_group(env: &Env<'_>, rng: &mut TestRng, kmp: &mut Kmp, carol_flags: &str) -> Emls {
    kmp.ask("client alice 1 selfremove");
    kmp.ask(&format!("create alice {}", hex(b"mlskmp-self-remove")));
    let mut bob = Emls::new(rng, "bob");
    bob.capabilities = self_remove_capabilities();
    let (kp, kp_message) = bob.key_package(env, rng);
    let added = kmp.ask_with("add", "alice", &kp_message);
    kmp.ask("merge alice");
    bob.join(env, &added[1], &kp);
    kmp.ask(&format!("client carol 1 selfremove {carol_flags}"));
    let kp = kmp.ask("keypackage carol");
    let added = kmp.ask(&format!("add alice {}", kp[0]));
    kmp.ask("merge alice");
    assert!(matches!(
        bob.process(env, &added[0]),
        Received::Commit { .. }
    ));
    kmp.ask(&format!("join carol {}", added[1]));
    agree(&mut bob, kmp, &["alice", "carol"]);
    bob
}

/// An mls-kmp member whose policy sends handshake messages as
/// PrivateMessages still sends its SelfRemove as a PublicMessage
/// (draft-ietf-mls-extensions-11 Section 6.3.1: "these proposals MUST be
/// sent in an MLS PublicMessage").
#[test]
#[ignore = "mls-kmp bug: buildSelfRemoveProposalMessage uses the policy's wire format, a PrivateMessage under the ciphertext policies"]
fn mlskmp_sends_self_remove_as_public_message() {
    let registry = extensions_registry();
    let env = env(&registry);
    let rng = &mut TestRng::new(10);
    let mut kmp = Kmp::start();
    let mut bob = self_remove_group(&env, rng, &mut kmp, "ciphertext");
    let sent = message_in(&registry, &kmp.ask("self-remove carol")[0]);
    let emls_outcome = bob.group().process(&env, &sent, &NoPsks).map(|r| r.0);
    assert_eq!(
        sent.wire_format(),
        WireFormat::PUBLIC_MESSAGE,
        "Carol's SelfRemove is not a PublicMessage (emls, receiving it: {emls_outcome:?})"
    );
}

/// An mls-kmp member refuses a SelfRemove that arrives as a
/// PrivateMessage, as emls does: draft-ietf-mls-extensions-11 Section
/// 6.3.1 says "these proposals MUST be sent in an MLS PublicMessage".
/// The draft states no separate rule for the receiver; the refusal is the
/// receiving side of the sender's MUST. The PrivateMessage comes from
/// emls's Bob, framed under a registry that knows SelfRemove's body but
/// not its rules, since emls under the draft's rules refuses to send it.
/// (An mls-kmp member under a ciphertext policy also sent one until
/// mls-kmp fixed [`mlskmp_sends_self_remove_as_public_message`].)
#[test]
#[ignore = "mls-kmp bug: receiveProposal accepts a SelfRemove sent as a PrivateMessage"]
fn mlskmp_refuses_self_remove_as_private_message() {
    let registry = extensions_registry();
    let env = env(&registry);
    let rng = &mut TestRng::new(11);
    let mut kmp = Kmp::start();
    let mut bob = self_remove_group(&env, rng, &mut kmp, "");
    assert!(
        bob.group()
            .frame_proposal(
                &env,
                emls_extensions::self_remove(),
                WireFormat::PRIVATE_MESSAGE,
                vec![],
            )
            .is_err(),
        "emls refuses to send a SelfRemove as a PrivateMessage"
    );
    let mut lax = Registry::new();
    lax.register_proposal(emls_extensions::SELF_REMOVE, |_| Ok(()));
    let private = bob.propose(
        &Env {
            registry: &lax,
            ..env
        },
        rng,
        emls_extensions::self_remove(),
        WireFormat::PRIVATE_MESSAGE,
    );
    let accepted = kmp.try_ask(&format!(
        "handle alice {}",
        hex(&private.to_bytes().expect("emls encodes its message"))
    ));
    let refused = accepted.expect_err("Alice refuses the SelfRemove as a PrivateMessage");
    assert!(
        refused.contains("PublicMessage"),
        "Alice refuses it for its wire format: {refused}"
    );
}

/// With a Remove of Carol and Carol's SelfRemove both pending, an mls-kmp
/// committer commits the SelfRemove and leaves out the Remove, which
/// draft-ietf-mls-extensions-11 Section 6.3.1 makes invalid: "If there is
/// a pending SelfRemove proposal for a specific leaf node and a pending
/// Remove proposal for the same leaf node, the Remove proposal is
/// invalid." The Remove (from emls's Bob) arrives first.
#[test]
#[ignore = "mls-kmp bug: selectProposalsForCommit keeps whichever of Remove and SelfRemove arrived first"]
fn mlskmp_commits_self_remove_over_remove_of_same_leaf() {
    let registry = extensions_registry();
    let env = env(&registry);
    let rng = &mut TestRng::new(12);
    let mut kmp = Kmp::start();
    let mut bob = self_remove_group(&env, rng, &mut kmp, "");
    let remove = bob.propose(
        &env,
        rng,
        Proposal::Remove(LeafIndex(2)),
        WireFormat::PUBLIC_MESSAGE,
    );
    assert_eq!(kmp.ask_with("handle", "alice", &remove), ["proposal"]);
    let self_remove = kmp.ask("self-remove carol");
    let Received::Proposal { reference, .. } = bob.process(&env, &self_remove[0]) else {
        panic!("expected a proposal")
    };
    assert_eq!(
        kmp.ask(&format!("handle alice {}", self_remove[0])),
        ["proposal"]
    );

    let c = kmp.ask("commit alice public");
    let MlsMessageBody::PublicMessage(pm) = message_in(&registry, &c[0]).body else {
        panic!("expected a PublicMessage")
    };
    let Content::Commit(commit) = pm.content.content else {
        panic!("expected a Commit")
    };
    assert_eq!(
        commit.proposals,
        [ProposalOrRef::Reference(reference)],
        "Alice commits Carol's SelfRemove, not Bob's Remove"
    );
}

/// An mls-kmp member accepts an external commit that carries a pending
/// SelfRemove by reference, as draft-ietf-mls-extensions-11 Section 6.3.1
/// provides: SelfRemove "is allowed in external Commits", and a joiner
/// "MUST fetch any pending SelfRemove Proposals along with the GroupInfo
/// object, and include the SelfRemove Proposals in its external Commit by
/// reference". emls's Dave joins with Carol's SelfRemove; Alice and emls's
/// Bob follow the commit and Carol sees that she was removed.
#[test]
#[ignore = "mls-kmp bug: applyCommit refuses every reference in an external commit, SelfRemove's included"]
fn mlskmp_accepts_external_commit_with_self_remove() {
    let registry = extensions_registry();
    let env = env(&registry);
    let rng = &mut TestRng::new(13);
    let mut kmp = Kmp::start();
    let mut bob = self_remove_group(&env, rng, &mut kmp, "");
    let self_remove = kmp.ask("self-remove carol");
    assert_eq!(
        kmp.ask(&format!("handle alice {}", self_remove[0])),
        ["proposal"]
    );
    assert!(matches!(
        bob.process(&env, &self_remove[0]),
        Received::Proposal { .. }
    ));

    let gi = kmp.ask("group-info alice");
    let MlsMessageBody::GroupInfo(gi) = message(&gi[0]).body else {
        panic!("expected a GroupInfo")
    };
    let mut dave = Emls::new(rng, "dave");
    dave.capabilities = self_remove_capabilities();
    let step = Group::join_external(
        &env,
        rng,
        &gi,
        None,
        ExternalJoinParams {
            credential: dave.credential(),
            signature_key: dave.public.clone(),
            capabilities: dave.capabilities.clone(),
            leaf_extensions: Extensions::default(),
            resync: None,
            authenticated_data: vec![],
            policy: policy(),
            pending: vec![message_in(&registry, &self_remove[0])],
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        &NoPsks,
    )
    .expect("the external join starts");
    let joined = drive(step, &env, rng, &dave.signer()).expect("emls joins externally");
    let MlsMessageBody::PublicMessage(pm) = &joined.message.body else {
        panic!("an external commit is a PublicMessage")
    };
    let Content::Commit(commit) = &pm.content.content else {
        panic!("expected a Commit")
    };
    assert!(
        commit
            .proposals
            .iter()
            .any(|p| matches!(p, ProposalOrRef::Reference(_))),
        "Dave's commit carries the SelfRemove by reference"
    );
    dave.group = Some(joined.group);
    assert!(matches!(
        bob.process(&env, &hex(&joined.message.to_bytes().expect("emls encodes its commit"))),
        Received::Commit { removed, .. } if removed == [LeafIndex(2)]
    ));
    assert_eq!(
        kmp.ask_with("handle", "alice", &joined.message),
        ["commit", "3"]
    );
    assert_eq!(
        kmp.ask_with("handle", "carol", &joined.message),
        ["removed"]
    );
    agree(&mut dave, &mut kmp, &["alice"]);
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

/// Which Ed25519 verification equation mls-kmp uses.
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
/// emls refuses this signature and Bouncy Castle accepts it. mls-kmp
/// does not use Bouncy Castle here: it carries its own Ed25519
/// (`com.vitorpamplona.crypto.curve25519`). This records where it
/// falls, so that which behaviour is the common one is settled by
/// measurement rather than by reading.
#[test]
fn mls_kmp_refuses_the_torsion_signature() {
    let mut kmp = Kmp::start();
    // A control first: an ordinary signature over the same content,
    // which every implementation accepts. Without it a "false" below
    // could mean a mis-built request rather than a judgement.
    assert_eq!(
        kmp.ask(&format!(
            "verify-label {} {HONEST_KEY} LeafNodeTBS {COFACTOR_CONTENT} {HONEST_SIG}",
            SUITE.0
        ))
        .first()
        .map(String::as_str),
        Some("true"),
        "the control signature must verify, or the request is malformed"
    );

    let reply = kmp.ask(&format!(
        "verify-label {} {COFACTOR_KEY} LeafNodeTBS {COFACTOR_CONTENT} {COFACTOR_SIG}",
        SUITE.0
    ));
    let accepted = reply.first().map(String::as_str) == Some("true");
    println!("mls-kmp accepts the torsion signature: {accepted}");
    assert!(
        !accepted,
        "mls-kmp accepted it, so it verifies cofactored and lands opposite emls"
    );
}

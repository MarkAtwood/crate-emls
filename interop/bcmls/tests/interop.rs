//! emls and Bouncy Castle's MLS client (bcmls, Java) share groups: each
//! side creates groups the other joins by Welcome and by external commit,
//! both send commits with paths (as PublicMessage and PrivateMessage),
//! removals, Update proposals and application data, and every member
//! agrees on the epoch, the epoch authenticator and an exported secret
//! after every step. Further tests have bcmls join a subgroup branch and
//! a reinitialized group whose members do not match the old group's.
//!
//! bcmls runs as a child process (`java/Driver.java`) that takes one
//! command per line and answers one line, binary values in hex. Its jars
//! come from `scripts/fetch-test-vectors.sh`. bcmls is not treated as a
//! reference: a disagreement is adjudicated against RFC 9420.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::OnceLock;

use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, NoPsks, PskStore, Received,
};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal, ProtocolVersion, ReInit, ResumptionPskUsage, WireFormat,
};
use emls::registry::Registry;
use emls::state::{GroupState, Policy};
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_codec::{Encode, decode_exact};
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The suite most scenarios use: MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// bcmls 1.87's post-quantum suites, numbered in the private-use range,
/// with the draft-ietf-mls-pq-ciphersuites-08 suite of the same
/// algorithms: the eleven suites of the draft, in the draft's order.
const PQ_PAIRS: [(CipherSuite, CipherSuite); 11] = [
    (
        CipherSuite(0xf001),
        CipherSuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_ED25519,
    ),
    (
        CipherSuite(0xf002),
        CipherSuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_ED25519,
    ),
    (
        CipherSuite(0xf003),
        CipherSuite::MLS_128_MLKEM768P256_AES128GCM_SHA256_P256,
    ),
    (
        CipherSuite(0xf004),
        CipherSuite::MLS_128_MLKEM768P256_AES256GCM_SHA384_P256,
    ),
    (
        CipherSuite(0xf005),
        CipherSuite::MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384,
    ),
    (
        CipherSuite(0xf006),
        CipherSuite::MLS_128_MLKEM768_AES256GCM_SHA384_ED25519,
    ),
    (
        CipherSuite(0xf007),
        CipherSuite::MLS_128_MLKEM768_AES256GCM_SHA384_P256,
    ),
    (
        CipherSuite(0xf008),
        CipherSuite::MLS_192_MLKEM1024_AES256GCM_SHA384_P384,
    ),
    (
        CipherSuite(0xf009),
        CipherSuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
    ),
    (
        CipherSuite(0xf00a),
        CipherSuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
    ),
    (
        CipherSuite(0xf00b),
        CipherSuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
    ),
];

/// emls's backend, which also answers to each bcmls code point in
/// [`PQ_PAIRS`] with the operations of emls's suite of the same
/// algorithms, so that the two can share groups in them.
#[derive(Debug)]
struct Aliased;

impl CryptoProvider for Aliased {
    fn suite(&self, suite: CipherSuite) -> Option<&dyn SuiteOps> {
        let ours = PQ_PAIRS
            .iter()
            .find(|(theirs, _)| *theirs == suite)
            .map_or(suite, |(_, ours)| *ours);
        RustCryptoProvider.suite(ours)
    }

    fn supported_suites(&self) -> Vec<CipherSuite> {
        let mut suites = RustCryptoProvider.supported_suites();
        suites.extend(PQ_PAIRS.iter().map(|(theirs, _)| *theirs));
        suites
    }
}

/// A lifetime that never expires, as bcmls's leaves have.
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

/// The directory of the bcmls jars.
fn jar_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/bcmls")
}

/// Compiles the driver once and returns the Java class path.
fn class_path() -> &'static str {
    static CLASS_PATH: OnceLock<String> = OnceLock::new();
    CLASS_PATH.get_or_init(|| {
        let jars: Vec<String> = ["bcmls", "bcprov", "bcutil", "bcpkix"]
            .iter()
            .map(|n| {
                let jar = jar_dir().join(format!("{n}-jdk18on-1.87.jar"));
                assert!(
                    jar.exists(),
                    "{} is missing: run scripts/fetch-test-vectors.sh",
                    jar.display()
                );
                jar.display().to_string()
            })
            .collect();
        let classes = Path::new(env!("CARGO_TARGET_TMPDIR")).join("bcmls-driver");
        let status = Command::new("javac")
            .arg("-d")
            .arg(&classes)
            .arg("-cp")
            .arg(jars.join(":"))
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("java/Driver.java"))
            .status()
            .expect("javac runs");
        assert!(status.success(), "the driver compiles");
        format!("{}:{}", classes.display(), jars.join(":"))
    })
}

/// A running bcmls driver.
struct Bc {
    /// The process.
    child: Child,
    /// Its requests.
    stdin: ChildStdin,
    /// Its replies.
    stdout: BufReader<ChildStdout>,
}

impl Bc {
    /// Starts a driver.
    fn start() -> Self {
        let mut child = Command::new("java")
            .arg("-cp")
            .arg(class_path())
            .arg("Driver")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("java runs");
        let stdin = child.stdin.take().expect("piped");
        let stdout = BufReader::new(child.stdout.take().expect("piped"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    /// Sends a request and returns the reply's words after "ok", or the
    /// error text.
    fn try_ask(&mut self, request: &str) -> Result<Vec<String>, String> {
        writeln!(self.stdin, "{request}").expect("the driver reads");
        self.stdin.flush().expect("the driver reads");
        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .expect("the driver answers");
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
            .unwrap_or_else(|e| panic!("bcmls {command}: {e}"))
    }

    /// Sends a request carrying `message`.
    #[track_caller]
    fn ask_with(&mut self, command: &str, name: &str, message: &MlsMessage) -> Vec<String> {
        self.ask(&format!(
            "{command} {name} {}",
            hex(&message.to_bytes().expect("encodes"))
        ))
    }
}

impl Drop for Bc {
    fn drop(&mut self) {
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
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Decodes an MLSMessage from hex.
fn message(s: &str) -> MlsMessage {
    decode_exact(&unhex(s)).expect("emls decodes bcmls's message")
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
        let (sig, public) = ops(suite).signature_key_pair(rng).expect("key generation");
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
        .expect("starts");
        self.group = Some(
            drive(step, env, rng, &self.signer())
                .expect("creates")
                .group,
        );
    }

    /// A KeyPackage.
    fn key_package(&self, env: &Env<'_>, rng: &mut TestRng) -> NewKeyPackage {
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
        .expect("starts");
        drive(step, env, rng, &self.signer()).expect("creates a KeyPackage")
    }

    /// Joins from `welcome` with `kp`.
    fn join(&mut self, env: &Env<'_>, welcome: &MlsMessage, kp: &NewKeyPackage) {
        let MlsMessageBody::Welcome(w) = &welcome.body else {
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
        .expect("emls joins");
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
            .expect("commit starts");
        let out = drive(step, env, rng, &signer).expect("commit completes");
        let _ = group.stage(&out.staged).expect("stages");
        let _ = group.merge(out.staged).expect("merges");
        (out.message, out.welcome)
    }

    /// Encrypts application data.
    fn send(&mut self, env: &Env<'_>, rng: &mut TestRng, data: &[u8]) -> MlsMessage {
        let sig = self.sig.clone();
        let ops = ops(self.suite);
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

    /// Processes a message from bcmls, given in hex.
    #[track_caller]
    fn process(&mut self, env: &Env<'_>, m: &str) -> Received {
        self.group()
            .process(env, &message(m), &NoPsks)
            .expect("emls processes bcmls's message")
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

/// Asserts that an emls member and the bcmls clients `names` agree on the
/// epoch, its authenticator and an exported secret.
#[track_caller]
fn agree(emls: &mut Emls, bc: &mut Bc, names: &[&str]) {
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
        assert_eq!(bc.ask(&format!("state {name}")), ours, "{name} agrees");
    }
}

/// emls creates the group and adds two bcmls members by Welcome; everyone
/// exchanges data; bcmls commits with a path as a PublicMessage and as a
/// PrivateMessage; emls commits privately; emls removes one bcmls member,
/// which refuses the commit that removes it.
#[test]
fn emls_creates_bcmls_joins() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let mut bc = Bc::start();
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"emls-bcmls");
    for name in ["bob", "carol"] {
        bc.ask(&format!("client {name} 1"));
        let kp = bc.ask(&format!("keypackage {name}"));
        let MlsMessageBody::KeyPackage(kp) = message(&kp[0]).body else {
            panic!("a KeyPackage")
        };
        let (commit, welcome) = alice.commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![Proposal::Add(Box::new(kp))],
                ..CommitOptions::default()
            },
        );
        if name == "carol" {
            assert_eq!(bc.ask_with("handle", "bob", &commit), ["commit", "2"]);
        }
        bc.ask_with("join", name, &welcome.expect("a Welcome"));
    }
    agree(&mut alice, &mut bc, &["bob", "carol"]);

    let m = alice.send(&env, rng, b"hello from emls");
    for name in ["bob", "carol"] {
        assert_eq!(
            bc.ask_with("handle", name, &m),
            ["application", hex(b"hello from emls").as_str()]
        );
    }
    let m = bc.ask(&format!("send bob {}", hex(b"hello from bcmls")));
    assert!(matches!(
        alice.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"hello from bcmls"
    ));
    bc.ask(&format!("handle carol {}", m[0]));

    for wire in ["public", "private"] {
        let c = bc.ask(&format!("commit bob {wire}"));
        assert!(matches!(
            alice.process(&env, &c[0]),
            Received::Commit { .. }
        ));
        bc.ask(&format!("handle carol {}", c[0]));
        bc.ask("merge bob");
        agree(&mut alice, &mut bc, &["bob", "carol"]);
    }

    let (c, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            ..CommitOptions::default()
        },
    );
    bc.ask_with("handle", "bob", &c);
    bc.ask_with("handle", "carol", &c);
    agree(&mut alice, &mut bc, &["bob", "carol"]);

    let (c, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(2))],
            ..CommitOptions::default()
        },
    );
    bc.ask_with("handle", "bob", &c);
    agree(&mut alice, &mut bc, &["bob"]);

    // The removed member refuses the commit that removes it, though RFC
    // 9420 makes it valid (§12.1.3, §12.2): bcmls's Remove check compares
    // the removed leaf with the receiving member's own index. Asserted so
    // a fix shows up here.
    let refused = bc
        .try_ask(&format!(
            "handle carol {}",
            hex(&c.to_bytes().expect("encodes"))
        ))
        .expect_err("bcmls refuses its own removal");
    assert!(refused.contains("Invalid proposal list"), "{refused}");
}

/// bcmls creates the group and adds an emls member; emls adds a second
/// bcmls member with a path; bcmls sends an Update proposal and a Remove
/// proposal, which emls commits by reference.
#[test]
fn bcmls_creates_emls_joins() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let mut bc = Bc::start();
    bc.ask("client alice 1");
    bc.ask(&format!("create alice {}", hex(b"bcmls-emls")));
    let mut bob = Emls::new(rng, "bob");
    let kp = bob.key_package(&env, rng);
    let added = bc.ask(&format!(
        "add alice {}",
        hex(&MlsMessage {
            version: ProtocolVersion::MLS10,
            body: MlsMessageBody::KeyPackage(kp.key_package.clone()),
        }
        .to_bytes()
        .expect("encodes"))
    ));
    bc.ask("merge alice");
    bob.join(&env, &message(&added[1]), &kp);
    agree(&mut bob, &mut bc, &["alice"]);

    bc.ask("client carol 1");
    let carol_kp = bc.ask("keypackage carol");
    let MlsMessageBody::KeyPackage(carol_kp) = message(&carol_kp[0]).body else {
        panic!("a KeyPackage")
    };
    let (c, w) = bob.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(carol_kp))],
            ..CommitOptions::default()
        },
    );
    bc.ask_with("handle", "alice", &c);
    bc.ask_with("join", "carol", &w.expect("a Welcome"));
    agree(&mut bob, &mut bc, &["alice", "carol"]);

    // An Update from bcmls, committed by emls by reference.
    let update = bc.ask("update alice");
    assert!(matches!(
        bob.process(&env, &update[0]),
        Received::Proposal { .. }
    ));
    bc.ask(&format!("handle carol {}", update[0]));
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    bc.ask_with("handle", "alice", &c);
    bc.ask_with("handle", "carol", &c);
    agree(&mut bob, &mut bc, &["alice", "carol"]);

    // A Remove proposal from bcmls, committed by emls by reference: Carol
    // proposes removing Alice (bcmls does not cache a proposal to remove
    // the member itself, so Alice is not given it).
    let remove = bc.ask("propose-remove carol 0");
    assert!(matches!(
        bob.process(&env, &remove[0]),
        Received::Proposal { .. }
    ));
    let (c, _) = bob.commit(&env, rng, CommitOptions::default());
    bc.ask_with("handle", "carol", &c);
    agree(&mut bob, &mut bc, &["carol"]);

    let m = bc.ask(&format!("send carol {}", hex(b"still here")));
    assert!(matches!(
        bob.process(&env, &m[0]),
        Received::Application { data, .. } if data == b"still here"
    ));
}

/// Each side joins the other's group by external commit.
#[test]
fn external_joins_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);
    let mut bc = Bc::start();

    // emls joins a bcmls group.
    bc.ask("client alice 1");
    bc.ask(&format!("create alice {}", hex(b"bcmls-external")));
    let gi = bc.ask("group-info alice");
    let MlsMessageBody::GroupInfo(gi) = message(&gi[0]).body else {
        panic!("a GroupInfo")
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
    .expect("starts");
    let joined = drive(step, &env, rng, &bob.signer()).expect("emls joins externally");
    bob.group = Some(joined.group);
    assert_eq!(
        bc.ask_with("handle", "alice", &joined.message),
        ["commit", "1"]
    );
    agree(&mut bob, &mut bc, &["alice"]);

    // bcmls joins an emls group.
    let mut dave = Emls::new(rng, "dave");
    dave.create(&env, rng, b"emls-external");
    let gi = drive(
        dave.group()
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .expect("frames"),
        &env,
        rng,
        &dave.signer(),
    )
    .expect("signs");
    let gi = MlsMessage {
        version: ProtocolVersion::MLS10,
        body: MlsMessageBody::GroupInfo(gi),
    };
    bc.ask("client erin 1");
    let commit = bc.ask_with("external-join", "erin", &gi);
    assert!(matches!(
        dave.process(&env, &commit[0]),
        Received::Commit { .. }
    ));
    agree(&mut dave, &mut bc, &["erin"]);
}

/// In each of bcmls's eleven post-quantum suites, matched by algorithm to
/// draft-ietf-mls-pq-ciphersuites-08's: emls creates a group a bcmls
/// member joins by Welcome, bcmls creates one an emls member joins, both
/// sides commit with paths (as PublicMessage and PrivateMessage), so that
/// each encapsulates to the other's keys and verifies the other's
/// signatures, and both send data. Every member agrees after every step.
/// Bouncy Castle's ML-KEM, X-Wing, ML-DSA and HPKE are its own, independent
/// of the RustCrypto crates emls uses.
#[test]
fn post_quantum_suites_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(5);
    let mut bc = Bc::start();
    for (theirs, _) in PQ_PAIRS {
        // The driver reads the code point as a Java short.
        let code = theirs.0 as i16;
        let alice_name = format!("alice{code}");
        let bob_name = format!("bob{code}");
        let mut alice = Emls::in_suite(rng, "alice", theirs);
        alice.create(&env, rng, format!("emls-{code}").as_bytes());
        bc.ask(&format!("client {bob_name} {code}"));
        let kp = bc.ask(&format!("keypackage {bob_name}"));
        let MlsMessageBody::KeyPackage(kp) = message(&kp[0]).body else {
            panic!("a KeyPackage")
        };
        let (_, welcome) = alice.commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![Proposal::Add(Box::new(kp))],
                ..CommitOptions::default()
            },
        );
        bc.ask_with("join", &bob_name, &welcome.expect("a Welcome"));
        agree(&mut alice, &mut bc, &[&bob_name]);
        for wire in ["public", "private"] {
            let c = bc.ask(&format!("commit {bob_name} {wire}"));
            assert!(
                matches!(alice.process(&env, &c[0]), Received::Commit { .. }),
                "suite {theirs:?}"
            );
            bc.ask(&format!("merge {bob_name}"));
            agree(&mut alice, &mut bc, &[&bob_name]);
        }
        let (c, _) = alice.commit(
            &env,
            rng,
            CommitOptions {
                wire_format: WireFormat::PRIVATE_MESSAGE,
                ..CommitOptions::default()
            },
        );
        bc.ask_with("handle", &bob_name, &c);
        agree(&mut alice, &mut bc, &[&bob_name]);
        let m = alice.send(&env, rng, b"post-quantum");
        assert_eq!(
            bc.ask_with("handle", &bob_name, &m),
            ["application", hex(b"post-quantum").as_str()]
        );

        bc.ask(&format!("client {alice_name} {code}"));
        bc.ask(&format!(
            "create {alice_name} {}",
            hex(format!("bcmls-{code}").as_bytes())
        ));
        let mut dave = Emls::in_suite(rng, "dave", theirs);
        let kp = dave.key_package(&env, rng);
        let added = bc.ask(&format!(
            "add {alice_name} {}",
            hex(&MlsMessage {
                version: ProtocolVersion::MLS10,
                body: MlsMessageBody::KeyPackage(kp.key_package.clone()),
            }
            .to_bytes()
            .expect("encodes"))
        ));
        bc.ask(&format!("merge {alice_name}"));
        dave.join(&env, &message(&added[1]), &kp);
        agree(&mut dave, &mut bc, &[&alice_name]);
        let (c, _) = dave.commit(&env, rng, CommitOptions::default());
        bc.ask_with("handle", &alice_name, &c);
        agree(&mut dave, &mut bc, &[&alice_name]);
        let m = bc.ask(&format!("send {alice_name} {}", hex(b"from bcmls")));
        assert!(matches!(
            dave.process(&env, &m[0]),
            Received::Application { data, .. } if data == b"from bcmls"
        ));
    }
}
/// An Add proposal of a KeyPackage MLSMessage given in hex.
fn kp_proposal(s: &str) -> Proposal {
    let MlsMessageBody::KeyPackage(kp) = message(s).body else {
        panic!("expected a KeyPackage")
    };
    Proposal::Add(Box::new(kp))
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
        let signer = KeySigner {
            ops: ops(self.suite),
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
            let kp = Emls::new(rng, name).key_package(env, rng);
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
    /// The driver holding the bcmls member Bob.
    bc: Bc,
    /// The emls member Alice, who created the group.
    alice: Emls,
    /// The other emls members, in the order they were named.
    others: Vec<Emls>,
}

/// emls's Alice creates the group `group_id` at epoch 1 with the bcmls
/// member Bob and the emls members `others`, all added in one commit and
/// joined by Welcome.
fn parent(env: &Env<'_>, rng: &mut TestRng, group_id: &[u8], others: &[&'static str]) -> Parent {
    let mut bc = Bc::start();
    let mut alice = Emls::new(rng, "alice");
    alice.create(env, rng, group_id);
    bc.ask(&format!("client bob {}", SUITE.0));
    let bob_kp = bc.ask("keypackage bob");
    let mut proposals = vec![kp_proposal(&bob_kp[0])];
    let mut members = Vec::new();
    for name in others {
        let member = Emls::new(rng, name);
        let kp = member.key_package(env, rng);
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
    let welcome = welcome.expect("an Add yields a Welcome");
    bc.ask_with("join", "bob", &welcome);
    let others = members
        .into_iter()
        .map(|(mut member, kp)| {
            member.join(env, &welcome, &kp);
            member
        })
        .collect();
    agree(&mut alice, &mut bc, &["bob"]);
    Parent { bc, alice, others }
}

/// What became of a Welcome to a group linked to an old one.
struct Linked {
    /// The driver holding the bcmls member Bob.
    bc: Bc,
    /// Alice, in the new group she created.
    alice: Emls,
    /// bcmls's answer to Bob's join.
    bc_join: Result<Vec<String>, String>,
    /// emls's Carol's join.
    emls_join: Result<Group, Error>,
}

impl Linked {
    /// Asserts that bcmls's Bob joined at epoch 1 and agrees with Alice.
    #[track_caller]
    fn assert_bc_joined(&mut self) {
        assert_eq!(self.bc_join, Ok(vec!["1".to_owned()]), "bcmls joins");
        agree(&mut self.alice, &mut self.bc, &["bob"]);
    }
}

/// emls's Alice branches a group of Alice, bcmls's Bob and emls's Carol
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
        mut bc,
        mut alice,
        mut others,
    } = parent(&env, rng, b"parent", &["carol"]);
    let carol = others.pop().expect("Carol is a member");
    let old = alice.group.take().expect("Alice is in the old group");
    let psk = old
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a branch PSK ID");
    alice.create(&env, rng, b"branch");
    let bob_kp = bc.ask("keypackage bob");
    let carol_kp = carol.key_package(&env, rng);
    let mut proposals = vec![
        Proposal::Psk(psk),
        kp_proposal(&bob_kp[0]),
        Proposal::Add(Box::new(carol_kp.key_package.clone())),
    ];
    let welcome = if outsider {
        let mallory_kp = Emls::new(rng, "mallory").key_package(&env, rng);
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
        bc_join: bc.try_ask(&format!("join-branch bob {wire}")),
        emls_join: join_linked(
            &env,
            &welcome,
            &carol_kp,
            carol.group.as_ref().expect("Carol is in the old group"),
        ),
        bc,
        alice,
    }
}

/// Control for [`bcmls_accepts_branch_with_a_non_member`]: bcmls and emls
/// both join a subgroup branched with members of the old group only.
#[test]
fn bcmls_joins_branch_of_old_members() {
    let mut linked = branch(9, false);
    linked.assert_bc_joined();
    let carol = linked.emls_join.expect("emls joins the branch");
    assert_eq!(
        carol.epoch_authenticator(),
        linked.alice.group().epoch_authenticator(),
        "Carol agrees"
    );
}

/// Finding: bcmls joins a subgroup branch whose Welcome adds a member the
/// old group never had. RFC 9420 §11.3 requires that "Each LeafNode in a
/// new subgroup MUST match some LeafNode in the original group", and
/// §12.4.3.1 that "the members of the new group compose a subset of the
/// members of the old group"; `Group.handleBranch` checks only the
/// suite and epoch 1. emls refuses the same Welcome
/// ([`Check::ResumptionMembers`]). See interop/README.md, Findings.
#[test]
fn bcmls_accepts_branch_with_a_non_member() {
    let mut linked = branch(10, true);
    linked.assert_bc_joined();
    assert_eq!(
        linked.emls_join.err(),
        Some(Error::Check(Check::ResumptionMembers)),
        "emls refuses the branch"
    );
}

/// emls's Alice reinitializes a group of Alice, bcmls's Bob and emls's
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
        mut bc,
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
    bc.ask_with("handle-reinit", "bob", &c);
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
    let bob_kp = bc.ask("keypackage bob");
    let carol_kp = carol.key_package(&env, rng);
    let mut proposals = vec![
        Proposal::Psk(psk),
        kp_proposal(&bob_kp[0]),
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
        let dave_kp = dave.key_package(&env, rng);
        proposals.push(Proposal::Add(Box::new(dave_kp.key_package)));
        alice.commit_linked(&env, rng, proposals, &old)
    }
    .expect("Alice commits the new group");
    let wire = hex(&welcome.to_bytes().expect("emls encodes its Welcome"));
    Linked {
        bc_join: bc.try_ask(&format!("join-reinit bob {wire}")),
        emls_join: join_linked(
            &env,
            &welcome,
            &carol_kp,
            carol.group.as_ref().expect("Carol is in the old group"),
        ),
        bc,
        alice,
    }
}

/// Control for [`bcmls_accepts_reinit_without_an_old_member`]: bcmls and
/// emls both join a reinitialized group of every old member.
#[test]
fn bcmls_joins_reinit_of_every_old_member() {
    let mut linked = reinit(11, false);
    linked.assert_bc_joined();
    let carol = linked.emls_join.expect("emls joins the new group");
    assert_eq!(
        carol.epoch_authenticator(),
        linked.alice.group().epoch_authenticator(),
        "Carol agrees"
    );
}

/// Finding: bcmls joins a reinitialized group that leaves out a member of
/// the old group. RFC 9420 §12.4.3.1 requires, for a reinit PSK, to
/// "verify that all the members of the old group are also members of the
/// new group"; `Group.Tombstone.handleWelcome` checks only the suite
/// and epoch 1. emls refuses the same Welcome
/// ([`Check::ResumptionMembers`]). See interop/README.md, Findings.
#[test]
fn bcmls_accepts_reinit_without_an_old_member() {
    let mut linked = reinit(12, true);
    linked.assert_bc_joined();
    assert_eq!(
        linked.emls_join.err(),
        Some(Error::Check(Check::ResumptionMembers)),
        "emls refuses the new group"
    );
}

/// A point of order 8 on Curve25519, compressed. The test that uses it
/// checks the order rather than trusting this comment.
const ORDER_8_POINT: &str = "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a";

/// The label every signature here carries, so that both sides build the
/// same `SignContent` (RFC 9420 §5.1.2). Both prepend `MLS 1.0 `
/// themselves, so each is given the label without that prefix.
const LABEL: &str = "LeafNodeTBS";

/// Crafts an Ed25519 public key and a signature over `content` that the
/// cofactored verification equation accepts and the cofactorless one
/// refuses, and returns them.
///
/// RFC 8032 §5.1.7 lets a verifier check either `[S]B = R + [k]A` or
/// `[8][S]B = [8]R + [8][k]A`. The two differ exactly when the
/// difference is a non-identity point of small order. The key here is an
/// honest key plus a point `T` of order 8, and `S` is computed for that
/// key, so the difference is `-[k]T`: not the identity when `k` is not a
/// multiple of 8, and killed by multiplying by the cofactor. No honest
/// signer produces this; a member that wants the group to split does.
fn torsion_split_signature(content: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT as B;
    use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
    use curve25519_dalek::scalar::Scalar;
    use curve25519_dalek::traits::Identity;
    use sha2::{Digest, Sha512};

    let wide = |parts: &[&[u8]]| {
        let mut h = Sha512::new();
        for p in parts {
            h.update(p);
        }
        let mut out = [0u8; 64];
        out.copy_from_slice(&h.finalize());
        Scalar::from_bytes_mod_order_wide(&out)
    };

    let torsion = CompressedEdwardsY(unhex(ORDER_8_POINT).try_into().expect("32 bytes"))
        .decompress()
        .expect("the order-8 point decompresses");
    assert_ne!(torsion, EdwardsPoint::identity(), "T is not the identity");
    assert_ne!(
        torsion * Scalar::from(4u8),
        EdwardsPoint::identity(),
        "T is not of order 4 or less"
    );
    assert_eq!(
        torsion * Scalar::from(8u8),
        EdwardsPoint::identity(),
        "T is of order 8"
    );

    // The honest key, and the key the member publishes instead.
    let secret = Scalar::from_bytes_mod_order([7u8; 32]);
    let public = B * secret + torsion;
    assert!(
        !public.is_small_order(),
        "the published key is not itself of small order, so refusing \
         small-order keys does not settle this case"
    );

    // Sign for the published key. k has to miss the multiples of 8, or
    // [k]T is the identity and the two rules agree after all.
    let message =
        emls_crypto::labeled::sign_content(LABEL.as_bytes(), content).expect("content encodes");
    for counter in 0u8..64 {
        let r = wide(&[b"emls interop torsion", &[counter], content]);
        let commitment = B * r;
        let k = wide(&[
            commitment.compress().as_bytes(),
            public.compress().as_bytes(),
            &message,
        ]);
        if k.to_bytes()[0] & 7 == 0 {
            continue;
        }
        let s = r + k * secret;

        // What the two rules make of it, before either implementation sees it.
        let difference = B * s - (commitment + public * k);
        assert_ne!(
            difference,
            EdwardsPoint::identity(),
            "the cofactorless equation does not hold"
        );
        assert_eq!(
            difference.mul_by_cofactor(),
            EdwardsPoint::identity(),
            "the cofactored equation holds"
        );

        assert!(
            !commitment.is_small_order(),
            "R is not of small order either, so a verifier that refuses \
             small-order points still has to judge the equation"
        );

        let mut signature = commitment.compress().as_bytes().to_vec();
        signature.extend_from_slice(&s.to_bytes());
        return (public.compress().as_bytes().to_vec(), signature);
    }
    panic!("no k missed the multiples of 8 in 64 tries");
}

/// bcmls accepts an Ed25519 signature that emls refuses, because the two
/// read RFC 8032 §5.1.7 differently: emls verifies cofactorless (through
/// ed25519-dalek's `verify_strict`) and bcmls cofactored.
///
/// Both are allowed. The consequence is not: a member can sign a commit
/// that one half of a group accepts and the other refuses outright, so
/// the half that refuses is left at its old epoch while the rest move on
/// and no re-delivery helps, the signature being the one the signer
/// meant. Reported on the MLS list as "Signature verification can split
/// an MLS group" (Ronald Peters, 2026-11-24), where the working group has
/// not yet chosen a rule.
/// Neither side is wrong against RFC 9420 today, so this test records the
/// divergence rather than asserting that either must change.
///
/// The honest signature is the control: it shows the two build the same
/// `SignContent`, so the disagreement is about the equation and not the
/// bytes being verified.
#[test]
fn bcmls_accepts_an_ed25519_signature_emls_refuses() {
    let provider = RustCryptoProvider;
    let ops = provider.suite(SUITE).expect("suite 1");
    let mut rng = TestRng::new(0x5169);
    let mut bc = Bc::start();
    let content = b"a leaf node that every member has to judge the same way".as_slice();

    let ask_bcmls = |bc: &mut Bc, key: &[u8], signature: &[u8]| -> bool {
        let suite = SUITE.0;
        let reply = bc.ask(&format!(
            "verify-label {suite} {} {LABEL} {} {}",
            hex(key),
            hex(content),
            hex(signature)
        ));
        match reply.first().map(String::as_str) {
            Some("true") => true,
            Some("false") => false,
            other => panic!("bcmls verify-label answered {other:?}"),
        }
    };

    // The control: an ordinary emls signature, which both must accept.
    let (private, public) = ops.signature_key_pair(&mut rng).expect("a key pair");
    let signed = ops
        .sign(
            &private,
            &emls_crypto::labeled::sign_content(LABEL.as_bytes(), content).expect("encodes"),
        )
        .expect("signs");
    assert!(
        emls_crypto::labeled::verify_with_label(ops, &public, LABEL.as_bytes(), content, &signed)
            .is_ok(),
        "emls accepts its own signature"
    );
    assert!(
        ask_bcmls(&mut bc, &public, &signed),
        "bcmls accepts an emls signature, so both build the same SignContent"
    );

    // The crafted one.
    let (key, signature) = torsion_split_signature(content);
    let emls_accepts =
        emls_crypto::labeled::verify_with_label(ops, &key, LABEL.as_bytes(), content, &signature)
            .is_ok();
    let bcmls_accepts = ask_bcmls(&mut bc, &key, &signature);
    println!("torsion signature: emls {emls_accepts}, bcmls {bcmls_accepts}");

    assert!(
        !emls_accepts,
        "emls refuses it: verify_strict is cofactorless"
    );
    assert!(
        bcmls_accepts,
        "bcmls accepts it: Bouncy Castle is cofactored"
    );

    // The same bytes the rest of the survey uses, so that bcmls is
    // recorded against one signature and not merely one of its shape.
    // The other six peers each refuse exactly this one; see
    // interop/README.md.
    assert!(
        ask_bcmls(&mut bc, &unhex(COFACTOR_KEY), &unhex(COFACTOR_SIG)),
        "bcmls accepts the survey's vector too"
    );
}

/// An honest Ed25519 key plus a point of order 8: the survey's vector,
/// which `torsion_split_signature` above rebuilds for the same content.
const COFACTOR_KEY: &str = "5e3c61e750df5f4b2c2d91c167ef3f6c5636c71b5cdc5e117920f6b9c33d9780";
/// A signature the cofactored equation accepts and the cofactorless one refuses.
const COFACTOR_SIG: &str = "3d4144cb3bf171aff24675965046e551e7e9a75158b190f999ef0ec30ad5db698be087e9b8ec07746b750375184ed095ee4ea88a9fcd12763200ccab7d956504";

/// The ECDSA suite both implementations support, for the malleability
/// case: MLS_128_DHKEMP256_AES128GCM_SHA256_P256.
const ECDSA_SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;

/// Returns `signature` with its `s` replaced by `n - s`, the other value
/// that satisfies the ECDSA verification equation.
///
/// This is the re-encoding anyone who holds the message can do, no key
/// needed: ECDSA is unforgeable but not *strongly* unforgeable.
fn flip_s(signature: &[u8]) -> Vec<u8> {
    let parsed = p256::ecdsa::Signature::from_der(signature).expect("emls signs valid DER");
    let (r, s) = parsed.split_scalars();
    p256::ecdsa::Signature::from_scalars(r, -s)
        .expect("n - s is a valid scalar")
        .to_der()
        .as_bytes()
        .to_vec()
}

/// Whether `signature` carries the larger of its two `s` values.
fn is_high_s(signature: &[u8]) -> bool {
    let parsed = p256::ecdsa::Signature::from_der(signature).expect("valid DER");
    parsed.normalize_s() != parsed
}

/// An ECDSA signature can be re-encoded by anyone who relays it, and
/// emls and bcmls both accept either form.
///
/// RFC 9420 §8.2 puts the signature in `ConfirmedTranscriptHashInput`,
/// so two members that accept different encodings of one commit's
/// signature derive different confirmed transcript hashes and different
/// epoch secrets. Unlike the Ed25519 case this needs no disagreement
/// between implementations: emls splits against emls, because both
/// halves are doing what RFC 9420 asks.
///
/// Who can re-encode depends on the membership tag, which covers the
/// signature (§6.1) but is present only for a PublicMessage whose
/// sender is a member. For those, the re-encoder must know the
/// membership key, which every other member does. An external commit
/// has no membership tag, so there any relay will do.
///
/// The test also checks emls as a signer: it normalizes to `s <= n/2`,
/// the mitigation proposed on the MLS list, so what emls itself emits
/// has one encoding. That does not close the hole, since the re-encoded
/// form still verifies; it only means emls is not the one producing the
/// second encoding.
#[test]
fn ecdsa_signatures_are_malleable_and_both_sides_accept_both_forms() {
    let provider = RustCryptoProvider;
    let ops = provider.suite(ECDSA_SUITE).expect("suite 2");
    let mut rng = TestRng::new(0x5170);
    let mut bc = Bc::start();
    let (private, public) = ops.signature_key_pair(&mut rng).expect("a key pair");

    let ask_bcmls = |bc: &mut Bc, content: &[u8], signature: &[u8]| -> bool {
        let suite = ECDSA_SUITE.0;
        let reply = bc.ask(&format!(
            "verify-label {suite} {} {LABEL} {} {}",
            hex(&public),
            hex(content),
            hex(signature)
        ));
        match reply.first().map(String::as_str) {
            Some("true") => true,
            Some("false") => false,
            other => panic!("bcmls verify-label answered {other:?}"),
        }
    };

    // What emls emits. RFC 6979 makes signing deterministic, so the
    // sample has to vary the message rather than sign one twice.
    // Unnormalized, about half of these would carry the high s.
    for i in 0..256u32 {
        let content = format!("leaf {i}").into_bytes();
        let signed = ops
            .sign(
                &private,
                &emls_crypto::labeled::sign_content(LABEL.as_bytes(), &content).expect("encodes"),
            )
            .expect("signs");
        assert!(
            !is_high_s(&signed),
            "emls normalizes what it signs: signature {i} carries the low s"
        );
    }

    // What each accepts. Both forms satisfy the verification equation,
    // so a verifier refuses one only by having a rule about s.
    let content = b"a commit whose signature a relay can re-encode".as_slice();
    let signed = ops
        .sign(
            &private,
            &emls_crypto::labeled::sign_content(LABEL.as_bytes(), content).expect("encodes"),
        )
        .expect("signs");
    let flipped = flip_s(&signed);
    assert_ne!(signed, flipped, "the two encodings differ");
    assert_ne!(
        is_high_s(&signed),
        is_high_s(&flipped),
        "exactly one of the two is the high-s form"
    );

    let verify = |signature: &[u8]| {
        emls_crypto::labeled::verify_with_label(ops, &public, LABEL.as_bytes(), content, signature)
            .is_ok()
    };
    let emls_original = verify(&signed);
    let emls_flipped = verify(&flipped);
    let bcmls_original = ask_bcmls(&mut bc, content, &signed);
    let bcmls_flipped = ask_bcmls(&mut bc, content, &flipped);
    println!(
        "original: emls {emls_original}, bcmls {bcmls_original}; \
         re-encoded: emls {emls_flipped}, bcmls {bcmls_flipped}"
    );

    assert!(
        !is_high_s(&signed) && is_high_s(&flipped),
        "emls signed the low form, and the relay made the high one"
    );
    assert!(
        emls_original && bcmls_original,
        "both accept what was signed"
    );
    assert!(
        emls_flipped,
        "emls accepts the re-encoded signature: it has no rule about s"
    );
    assert!(
        bcmls_flipped,
        "bcmls accepts the re-encoded signature: it has no rule about s"
    );
}

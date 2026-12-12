//! emls against itself through the MLS WG interop test runner
//! (`mls-implementations/interop/test-runner`): for every script config,
//! every script passes in every cipher suite the client offers, with
//! handshakes as PublicMessages and as PrivateMessages, except the ones
//! listed as needing a feature emls lacks, which fail with UNIMPLEMENTED
//! at the step that needs it.
//!
//! The runner is a Go program; `build-runner.sh` builds it from the pinned
//! mls-implementations clone. These tests fail, rather than skip, when Go
//! or protoc is missing.
//!
//! No test waits on a clock: the client prints its address once its
//! listener is bound, and the runner's connection then succeeds at once.

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;

/// The directory of this crate.
fn here() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

/// The runner's configs.
fn configs() -> PathBuf {
    here().join("../../testdata/mls-implementations/interop/configs")
}

/// Builds the runner once per test binary and returns its path.
///
/// # Panics
///
/// Panics with the build script's output if the build fails, for example
/// because Go or protoc is missing.
fn runner() -> &'static Path {
    static RUNNER: OnceLock<PathBuf> = OnceLock::new();
    RUNNER.get_or_init(|| {
        let out = Command::new("bash")
            .arg(here().join("build-runner.sh"))
            .output()
            .expect("bash runs build-runner.sh");
        assert!(
            out.status.success(),
            "building the Go test runner failed (it needs go and protoc):\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("the runner's path is UTF-8");
        PathBuf::from(
            stdout
                .lines()
                .last()
                .expect("build-runner.sh prints the runner's path"),
        )
    })
}

/// A running `emls-interop-client`, killed on drop.
struct Client {
    /// The child process.
    child: Child,
    /// The address it listens on.
    addr: String,
}

impl Client {
    /// Starts the client on a free port and waits for its readiness line.
    ///
    /// # Panics
    ///
    /// Panics if the client cannot start or prints no address.
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_emls-interop-client"))
            .args(["--port", "0"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("the client starts");
        let mut line = String::new();
        BufReader::new(child.stdout.take().expect("stdout is piped"))
            .read_line(&mut line)
            .expect("the client prints its address");
        let addr = line
            .trim()
            .strip_prefix("listening on ")
            .unwrap_or_else(|| panic!("unexpected readiness line {line:?}"))
            .to_owned();
        Self { child, addr }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// One failed run of a script, as the runner reports it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Failure {
    /// The script's name.
    script: String,
    /// The cipher suite.
    suite: u64,
    /// Whether handshakes were PrivateMessages.
    encrypt: bool,
    /// The failed step.
    step: u64,
    /// The runner's error text.
    error: String,
}

/// Runs `config` with `args` against a fresh client and returns the number
/// of script runs and the failed ones.
///
/// # Panics
///
/// Panics if the runner does not run or prints no results.
fn run(config: &str, args: &[&str]) -> (usize, Vec<Failure>) {
    let client = Client::start();
    let out = Command::new(runner())
        .args(["-client", &client.addr, "-config"])
        .arg(configs().join(format!("{config}.json")))
        .args(args)
        .output()
        .expect("the runner runs");
    let results: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "the runner printed no results ({e}):\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    let mut runs = 0;
    let mut failures = Vec::new();
    for (script, results) in results["scripts"].as_object().expect("results by script") {
        for r in results.as_array().expect("a list of runs") {
            runs += 1;
            if let Some(step) = r["failed_step"].as_u64() {
                failures.push(Failure {
                    script: script.clone(),
                    suite: r["cipher_suite"].as_u64().expect("a suite"),
                    encrypt: r["encrypt_flag"].as_bool().expect("a flag"),
                    step,
                    error: r["error"].as_str().unwrap_or_default().to_owned(),
                });
            }
        }
    }
    failures.sort();
    (runs, failures)
}

/// The suites the client offers (RFC 9420 §17.1: 1 to 7).
const SUITES: usize = 7;

/// Asserts that every run of every script in `config` passes, in each of
/// `suites` suites and both handshake wire formats, except that each
/// script in `unsupported` fails in every run with UNIMPLEMENTED at its
/// step.
#[track_caller]
fn passes(
    config: &str,
    args: &[&str],
    (scripts, suites): (usize, usize),
    unsupported: &[(&str, u64)],
) {
    let (runs, failures) = run(config, args);
    assert_eq!(runs, scripts * suites * 2, "runs of {config}");
    let (expected, unexpected): (Vec<_>, Vec<_>) = failures.into_iter().partition(|f| {
        unsupported
            .iter()
            .any(|(s, step)| f.script == *s && f.step == *step && f.error.contains("Unimplemented"))
    });
    assert!(unexpected.is_empty(), "{config}: {unexpected:#?}");
    assert_eq!(
        expected.len(),
        unsupported.len() * suites * 2,
        "{config}: every run of {unsupported:?} reaches the unsupported step"
    );
}

/// Joining by Welcome, with and without a path secret, an external PSK
/// and a tree outside the Welcome: all pass.
#[test]
fn welcome_join() {
    passes("welcome_join", &[], (4, SUITES), &[]);
}

/// Application data in order, out of order, and across an epoch change:
/// all pass.
#[test]
fn application() {
    passes("application", &[], (3, SUITES), &[]);
}

/// Commits of every proposal type, by value and by reference: all pass.
#[test]
fn commit() {
    passes("commit", &[], (9, SUITES), &[]);
}

/// External joins, with and without resync, and with PSK proposals in
/// the external commit: all pass.
#[test]
fn external_join() {
    passes("external_join", &[], (5, SUITES), &[]);
}

/// Proposals from external senders and a would-be member's own Add,
/// including an external ReInit: all pass.
#[test]
fn external_proposals() {
    passes("external_proposals", &[], (8, SUITES), &[]);
}

/// Reinitialization, also into another cipher suite: all pass.
#[test]
fn reinit() {
    passes("reinit", &[], (6, SUITES), &[]);
}

/// Branching a subgroup: all pass.
#[test]
fn branch() {
    passes("branch", &[], (4, SUITES), &[]);
}

/// The long random script (Updates, Adds, external joins in groups of
/// dozens) passes in suite 1, in both wire formats. All seven suites take
/// most of an hour; `run.sh` runs them.
#[test]
fn deep_random() {
    passes("deep_random", &["-suite", "1"], (1, 1), &[]);
}

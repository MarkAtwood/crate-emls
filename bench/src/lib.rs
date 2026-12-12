//! Shared fixtures for the benchmarks of emls, OpenMLS and mls-rs.
//!
//! Each implementation under test is a [`Side`]: a group of `n` members
//! of which two are live, the committer and sender A (leaf 0) and the
//! receiver B (leaf 1). The other `n - 2` leaves hold KeyPackages whose
//! owners never join; they only give the tree its size. The group is
//! built with one commit that adds all `n - 1` members at once.
//!
//! [`round`] runs one iteration of an [`Op`] and keeps both live members
//! in the same epoch, so every operation can be repeated indefinitely at a
//! stable group size. Only the operation itself is bracketed by the
//! [`Meter`]; the work that keeps the group in sync is not measured.
//!
//! Messages cross between members as encoded bytes, and the receiving
//! side decodes them inside the measured window, as a real client would.

use std::collections::BTreeMap;

use rand_chacha::ChaCha20Rng;
use rand_core::{Rng as _, SeedableRng as _};

pub mod emls_core;
pub mod emls_driver;
pub mod mls_rs_side;
pub mod openmls_side;

/// The application payload size, in bytes.
pub const PAYLOAD_LEN: usize = 100;

/// The application payload every encryption sends.
pub const PAYLOAD: [u8; PAYLOAD_LEN] = [0x5a; PAYLOAD_LEN];

/// The group sizes measured unless `BENCH_SIZES` says otherwise.
pub const DEFAULT_SIZES: &[usize] = &[2, 10, 100, 1000];

/// The group sizes to measure: `BENCH_SIZES`, a comma-separated list,
/// or [`DEFAULT_SIZES`].
///
/// # Panics
///
/// Panics if `BENCH_SIZES` holds something other than integers of at
/// least 2.
#[must_use]
pub fn sizes() -> Vec<usize> {
    match std::env::var("BENCH_SIZES") {
        Ok(s) => s
            .split(',')
            .map(|n| {
                let n: usize = n.trim().parse().expect("BENCH_SIZES holds integers");
                assert!(n >= 2, "a group needs at least the two live members");
                n
            })
            .collect(),
        Err(_) => DEFAULT_SIZES.to_vec(),
    }
}

/// A ChaCha20 generator for the emls side, the same algorithm OpenMLS's
/// RustCrypto provider draws from. It is seeded with a constant so runs
/// are repeatable; the seed has no bearing on cost.
#[derive(Debug)]
pub struct ChaRng(ChaCha20Rng);

impl ChaRng {
    /// Returns a generator seeded with `seed`.
    #[must_use]
    pub fn new(seed: u64) -> Self {
        Self(ChaCha20Rng::seed_from_u64(seed))
    }
}

impl emls_crypto::RandomSource for ChaRng {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), emls_crypto::RandomError> {
        self.0.fill_bytes(buf);
        Ok(())
    }
}

/// A view of one member's persisted state.
#[derive(Debug, Clone, Default)]
pub struct StoreView {
    /// Every stored entry: its storage key and its value.
    pub entries: BTreeMap<Vec<u8>, Vec<u8>>,
    /// The store's own count of value bytes written so far, where the
    /// store keeps one.
    pub bytes_written: Option<usize>,
}

impl StoreView {
    /// The total size of keys and values.
    #[must_use]
    pub fn size(&self) -> usize {
        self.entries.iter().map(|(k, v)| k.len() + v.len()).sum()
    }

    /// The bytes of the values that `self` holds and `before` did not
    /// hold, or held with other contents: a lower bound on the bytes a
    /// change wrote, comparable across stores that count nothing.
    #[must_use]
    pub fn changed_since(&self, before: &Self) -> usize {
        self.entries
            .iter()
            .filter(|(k, v)| before.entries.get(*k) != Some(*v))
            .map(|(_, v)| v.len())
            .sum()
    }
}

/// Which live member a store view is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    /// The committer and sender, leaf 0.
    A,
    /// The receiver, leaf 1.
    B,
}

/// One implementation under test, holding a built group.
pub trait Side: Sized {
    /// A would-be member's private state, from its KeyPackage.
    type Joiner;
    /// A member that has joined from a Welcome.
    type Joined;

    /// The implementation's label in reports.
    const NAME: &'static str;

    /// Builds a group of `n` members with one commit adding `n - 1`.
    fn build(n: usize) -> Self;

    /// A encrypts [`PAYLOAD`] and returns the encoded message.
    fn encrypt(&mut self) -> Vec<u8>;

    /// B decodes and decrypts an application message.
    fn decrypt(&mut self, message: &[u8]);

    /// A commits with an UpdatePath and no proposals, as a
    /// PrivateMessage, and merges it; returns the encoded commit.
    fn commit(&mut self) -> Vec<u8>;

    /// B decodes and processes a commit and moves to its epoch.
    fn process(&mut self, commit: &[u8]);

    /// Creates a fresh would-be member; returns its encoded KeyPackage.
    fn new_joiner(&mut self) -> (Vec<u8>, Self::Joiner);

    /// A decodes and validates a KeyPackage, commits an Add of it (with an
    /// UpdatePath, as a PrivateMessage, with the ratchet tree in the
    /// Welcome) and merges; returns the encoded commit and Welcome.
    fn add(&mut self, key_package: &[u8]) -> (Vec<u8>, Vec<u8>);

    /// The joiner decodes the Welcome and joins.
    fn join(&mut self, joiner: Self::Joiner, welcome: &[u8]) -> Self::Joined;

    /// A removes the highest leaf, the member the last [`Side::add`]
    /// added, and merges; returns the encoded commit.
    fn remove_last(&mut self) -> Vec<u8>;

    /// The persisted state of A or B, if the side persists anything.
    fn view(&self, who: Who) -> Option<StoreView>;

    /// The joiner's persisted state before it joins.
    fn joiner_view(joiner: &Self::Joiner) -> Option<StoreView>;

    /// The joined member's persisted state.
    fn joined_view(joined: &Self::Joined) -> Option<StoreView>;

    /// B's group as it is held in memory between operations: loaded from
    /// storage where the side persists, cloned otherwise.
    fn load_b(&mut self) -> Box<dyn std::any::Any>;
}

/// The operations measured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// A encrypts one application message.
    Encrypt,
    /// B decrypts one application message.
    Decrypt,
    /// A commits with an UpdatePath and merges.
    Commit,
    /// B processes that commit.
    Process,
    /// A commits an Add of one member and merges.
    Add,
    /// The added member joins from the Welcome.
    Join,
}

impl Op {
    /// Every operation, in run order.
    pub const ALL: [Self; 6] = [
        Self::Encrypt,
        Self::Decrypt,
        Self::Commit,
        Self::Process,
        Self::Add,
        Self::Join,
    ];

    /// The operation's label in reports.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Encrypt => "encrypt",
            Self::Decrypt => "decrypt",
            Self::Commit => "commit",
            Self::Process => "process_commit",
            Self::Add => "add_member",
            Self::Join => "join_welcome",
        }
    }
}

/// Brackets the measured part of a [`round`].
pub trait Meter {
    /// Called just before the measured operation; `view` gives the
    /// persisted state of the member about to act.
    fn start(&mut self, view: &dyn Fn() -> Option<StoreView>);

    /// Called just after it; `view` gives that member's state now.
    fn stop(&mut self, view: &dyn Fn() -> Option<StoreView>);
}

/// Runs one iteration of `op` on `side`, measuring only the operation,
/// and leaves A and B in the same epoch at the same group size.
pub fn round<S: Side>(side: &mut S, op: Op, meter: &mut impl Meter) {
    match op {
        Op::Encrypt => {
            meter.start(&|| side.view(Who::A));
            let m = side.encrypt();
            meter.stop(&|| side.view(Who::A));
            side.decrypt(&m);
        }
        Op::Decrypt => {
            let m = side.encrypt();
            meter.start(&|| side.view(Who::B));
            side.decrypt(&m);
            meter.stop(&|| side.view(Who::B));
        }
        Op::Commit => {
            meter.start(&|| side.view(Who::A));
            let c = side.commit();
            meter.stop(&|| side.view(Who::A));
            side.process(&c);
        }
        Op::Process => {
            let c = side.commit();
            meter.start(&|| side.view(Who::B));
            side.process(&c);
            meter.stop(&|| side.view(Who::B));
        }
        Op::Add => {
            let (kp, _joiner) = side.new_joiner();
            meter.start(&|| side.view(Who::A));
            let (c, _welcome) = side.add(&kp);
            meter.stop(&|| side.view(Who::A));
            side.process(&c);
            let r = side.remove_last();
            side.process(&r);
        }
        Op::Join => {
            let (kp, joiner) = side.new_joiner();
            let (c, welcome) = side.add(&kp);
            side.process(&c);
            meter.start(&|| S::joiner_view(&joiner));
            let joined = side.join(joiner, &welcome);
            meter.stop(&|| S::joined_view(&joined));
            drop(joined);
            let r = side.remove_last();
            side.process(&r);
        }
    }
}

/// A second copy of `group`, rebuilt from its own parts; `Group` is not
/// `Clone`, since a copy that sends reuses the original's keys.
pub(crate) fn copy(env: &emls::Env<'_>, group: &emls::group::Group) -> emls::group::Group {
    let parts = group.state().to_parts().expect("a group's state encodes");
    emls::group::Group::from_parts(
        parts.put.iter().map(|(k, v)| (k, v.as_slice())),
        env.registry,
    )
    .expect("a group's own parts rebuild it")
}

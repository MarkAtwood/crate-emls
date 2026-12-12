//! The group-evolution model run as an ordinary test, so that every test
//! run exercises it: the curated seeds of the `group` target, then random
//! programs from a fixed generator.

use emls_crypto::RandomSource;
use emls_fuzz::group::{Choice, Coverage, Op, Program, run_program};
use emls_test_vectors::TestRng;
use std::path::{Path, PathBuf};

/// The directory of the `group` target's curated seeds.
fn seed_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds/group")
}

/// Whether a program's coverage shows a feature.
type Shows = fn(&Coverage) -> bool;

/// The features a seed is chosen for, by file name.
const FEATURES: [(&str, Shows); 10] = [
    ("reinit", |c| c.reinit),
    ("removal", |c| c.removed > 0),
    ("echo", |c| c.echoes > 0),
    ("late", |c| c.late > 1),
    ("race", |c| c.lost > 0 && c.external > 0),
    ("hub", |c| c.hub && c.commits >= 4),
    ("refusal", |c| c.refused > 1),
    ("adopt", |c| c.adopted > 0),
    ("age", |c| c.aged > 0),
    ("per-joiner", |c| c.welcomed_alone > 0),
];

/// `n` random inputs of fewer than `max` bytes from a generator seeded
/// with `seed`.
fn random_inputs(seed: u64, n: usize, max: usize) -> impl Iterator<Item = Vec<u8>> {
    let mut rng = TestRng::new(seed);
    (0..n).map(move |_| {
        let mut len = [0u8; 2];
        rng.fill(&mut len).expect("the test generator never fails");
        let mut data = vec![0; usize::from(u16::from_le_bytes(len)) % max];
        rng.fill(&mut data).expect("the test generator never fails");
        data
    })
}

/// Every curated seed runs without breaking an invariant and still shows
/// the feature it is named for, so the seeds stay useful as the model
/// changes.
#[test]
fn seeds_hold_and_show_their_features() {
    for (feature, shows) in FEATURES {
        let path = seed_dir().join(feature);
        let data = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let coverage = run_program(&Program::decode(&data));
        assert!(
            shows(&coverage),
            "seed {feature} no longer shows it: {coverage:?}"
        );
    }
}

/// Random programs from a fixed generator run without breaking an
/// invariant, and together show every feature.
#[test]
fn random_programs_hold() {
    let coverage: Vec<Coverage> = random_inputs(0x6702_f022, 2000, 300)
        .map(|data| run_program(&Program::decode(&data)))
        .collect();
    for (feature, shows) in FEATURES {
        assert!(coverage.iter().any(shows), "no program shows {feature}");
    }
}

/// A commit adding two members, one by a cached proposal and one by
/// value, with one Welcome per joiner: each joins from its own, which
/// holds only its secrets and names its leaf. The random programs rarely
/// add two members in one commit, which is where Welcomes could be
/// mixed up.
#[test]
fn two_joiners_join_from_their_own_welcomes() {
    let program = Program {
        seed: 1,
        size: 0,
        ops: vec![
            Op::Propose {
                who: 0,
                what: Choice::Add,
                private: false,
                drop_first: false,
            },
            Op::DeliverAll,
            Op::Commit {
                who: 0,
                by_value: Some(Choice::Add),
                cached: true,
                path: true,
                private: false,
                tree_in_welcome: true,
                per_joiner: true,
                drop_first: false,
            },
            Op::Submit {
                who: 0,
                merge_now: true,
                group_info: false,
                drop_first: false,
            },
            Op::DeliverAll,
        ],
    };
    let coverage = run_program(&program);
    assert_eq!(coverage.commits, 1, "{coverage:?}");
    assert_eq!(coverage.welcomed_alone, 2, "{coverage:?}");
}

/// Writes the curated seeds: for each feature, the shortest of a fixed
/// set of random inputs that shows it. Run it when the model changes:
/// `cargo test --release --test group -- --ignored write_seeds`.
#[test]
#[ignore = "writes fuzz/seeds/group; run by hand when the model changes"]
fn write_seeds() {
    let mut best: Vec<Option<Vec<u8>>> = vec![None; FEATURES.len()];
    for data in random_inputs(0x5eed, 20_000, 300) {
        let coverage = run_program(&Program::decode(&data));
        for (slot, (_, shows)) in best.iter_mut().zip(FEATURES) {
            if shows(&coverage) && slot.as_ref().is_none_or(|b| data.len() < b.len()) {
                *slot = Some(data.clone());
            }
        }
    }
    std::fs::create_dir_all(seed_dir()).expect("creates the seed directory");
    for (slot, (feature, _)) in best.into_iter().zip(FEATURES) {
        let data = slot.unwrap_or_else(|| panic!("no input shows {feature}"));
        std::fs::write(seed_dir().join(feature), data).expect("writes the seed");
    }
}

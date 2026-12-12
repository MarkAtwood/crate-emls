//! The curated seeds of the `parts`, `decode` and `didwebvh` targets,
//! built from the fixture and the DIF did:webvh fixtures: they match the
//! files under `seeds/`, and each reaches the code its target is for,
//! which random bytes almost never do.

use emls::messages::RatchetTree;
use emls::state::GroupState;
use emls_codec::decode_exact_with;
use std::path::{Path, PathBuf};

/// The directory of `target`'s curated seeds.
fn seed_dir(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("seeds")
        .join(target)
}

/// A target's seeds: each file's name and content.
type Seeds = Vec<(String, Vec<u8>)>;

/// Each target with its seeds, as built from the fixtures.
fn seeds() -> [(&'static str, Seeds); 3] {
    let fixture = emls_fuzz::fixture();
    let numbered = |seeds: Vec<Vec<u8>>| {
        seeds
            .into_iter()
            .enumerate()
            .map(|(i, s)| (i.to_string(), s))
            .collect()
    };
    [
        ("parts", numbered(emls_fuzz::parts_seeds(fixture))),
        ("decode", numbered(emls_fuzz::decode_seeds(fixture))),
        ("didwebvh", emls_fuzz::didwebvh_seeds()),
    ]
}

/// The seed files are the ones the fixture builds, so a fixture change
/// that leaves them stale fails here rather than starving the fuzzer.
#[test]
fn seed_files_are_current() {
    for (target, seeds) in seeds() {
        for (name, seed) in &seeds {
            let path = seed_dir(target).join(name);
            let stored = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("{}: {e}; run write_seeds", path.display()));
            assert!(
                stored == *seed,
                "{} is stale; run write_seeds",
                path.display()
            );
        }
    }
}

/// The `parts` seed loads as a state, so the target's round trip runs on
/// it, and round-trips.
#[test]
fn the_parts_seed_loads_and_round_trips() {
    let fixture = emls_fuzz::fixture();
    for seed in emls_fuzz::parts_seeds(fixture) {
        let parts = emls_fuzz::parse_parts(&seed);
        let state = GroupState::from_parts(
            parts.iter().map(|(k, v)| (k, v.as_slice())),
            fixture.registry,
        )
        .expect("Alice's parts load");
        let again = state.to_parts().expect("encodes");
        let reloaded = GroupState::from_parts(
            again.put.iter().map(|(k, v)| (k, v.as_slice())),
            fixture.registry,
        )
        .expect("reloads");
        assert_eq!(reloaded, state);
    }
}

/// Every `decode` seed decodes, and the tree seed passes validation, so
/// the fuzzer starts past the first leaf signature.
#[test]
fn the_decode_seeds_decode_and_the_tree_validates() {
    let fixture = emls_fuzz::fixture();
    let mut trees = 0;
    for seed in emls_fuzz::decode_seeds(fixture) {
        let (kind, bytes) = seed.split_first().expect("a kind byte");
        if kind % 2 == 0 {
            decode_exact_with::<emls::messages::MlsMessage>(bytes, fixture.registry)
                .expect("a fixture message decodes");
        } else {
            let tree: RatchetTree =
                decode_exact_with(bytes, fixture.registry).expect("Alice's tree decodes");
            emls_fuzz::check_tree(fixture.registry, &tree)
                .expect("loads")
                .expect("validates");
            trees += 1;
        }
    }
    assert_eq!(trees, 1);
}

/// The `didwebvh` seeds include the DIF suite's ten valid scenarios,
/// which the verifier accepts, so the fuzzer starts from verifying logs
/// as well as from the refused ones, rather than from JSON it cannot
/// parse.
#[test]
fn the_didwebvh_seeds_include_verifying_logs() {
    let verifying = emls_fuzz::didwebvh_seeds()
        .iter()
        .filter(|(_, seed)| {
            let credential = emls_fuzz::didwebvh_credential(seed).expect("a credential");
            emls_didwebvh_verify::verify(&credential).is_ok()
        })
        .count();
    assert_eq!(verifying, 10);
}

/// Writes the curated seeds of `parts` and `decode`. Run it when the
/// fixture changes: `cargo test --release --test seeds -- --ignored write_seeds`.
#[test]
#[ignore = "writes fuzz/seeds/{parts,decode,didwebvh}; run by hand when a fixture changes"]
fn write_seeds() {
    for (target, seeds) in seeds() {
        let dir = seed_dir(target);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("creates the seed directory");
        for (name, seed) in &seeds {
            std::fs::write(dir.join(name), seed).expect("writes the seed");
        }
    }
}

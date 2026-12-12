//! The memory a log costs to verify, measured by counting allocations; a
//! test binary of its own, so no other test allocates meanwhile.

mod support;

use emls_didwebvh_verify::verify;
use emls_test_vectors::TestRng;
use serde_json::json;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;
use support::{Log, keys, time};

/// Counts every allocation of this test binary.
#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// A log whose DID has a 100 KB path segment and whose document has 2,000
/// verification methods allocates a small multiple of its own length to
/// verify, not the methods' count times the DID's length (200 MB).
#[test]
fn a_long_did_with_many_methods_costs_its_length() {
    let mut rng = TestRng::new(9);
    let [update] = <[_; 1]>::try_from(keys(&mut rng, 1)).expect("one key");
    let did = format!("did:webvh:{{SCID}}:example.com:{}", "a".repeat(100_000));
    let methods: Vec<_> = (0..2_000)
        .map(|i| json!({"id": format!("#m{i}")}))
        .collect();
    let references: Vec<_> = (0..2_000).map(|i| format!("#m{i}")).collect();
    let log = Log::create(
        json!({"updateKeys": [update.multikey()]}),
        json!({"id": did, "verificationMethod": methods, "authentication": references}),
        &time(0),
        &update,
    );
    let credential = log.credential();
    let length = credential.did_log.len();
    let region = Region::new(GLOBAL);
    verify(&credential).expect("a valid log");
    let allocated = region.change().bytes_allocated;
    assert!(
        allocated < 100 * length,
        "{allocated} bytes allocated for a {length}-byte log"
    );
}

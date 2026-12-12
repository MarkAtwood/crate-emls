//! The corpus an interop test with another verifier shares
//! (`support::corpus`): each case's outcome under this crate is the one
//! the corpus records.

mod support;

use emls_didwebvh_verify::verify;

/// Every corpus case verifies or is refused for the rule the corpus
/// names, so the interop test compares the other verifier against the
/// intended outcomes.
#[test]
fn corpus_outcomes() {
    for case in support::corpus::corpus() {
        let outcome = verify(&case.credential).map_err(|e| e.kind());
        match case.refusal {
            None => assert!(outcome.is_ok(), "{}: {outcome:?}", case.name),
            Some(kind) => assert_eq!(outcome.err(), Some(kind), "{}", case.name),
        }
    }
}

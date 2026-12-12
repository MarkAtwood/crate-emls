//! The round trip of `common::round_trip` against mls-rs on its stable
//! crypto backend, `mls-rs-crypto-awslc`, in the suites it implements:
//! 1, 2, 3, 5 and 7 (RFC 9420 §17.1). Suite 5 (P-521) is in no other
//! mls-rs backend this harness builds.
//!
//! Needs the `awslc` feature, which builds AWS-LC's C sources with a C
//! compiler: `cargo test --features awslc --test awslc`.

mod common;

use common::*;
use mls_rs_crypto_awslc::AwsLcCryptoProvider;

/// Suite 1 on AWS-LC: every member agrees after every step.
#[test]
fn awslc_suite_1() {
    round_trip(AwsLcCryptoProvider::default(), SUITE_1, 51);
}

/// Suite 2 on AWS-LC: every member agrees after every step.
#[test]
fn awslc_suite_2() {
    round_trip(AwsLcCryptoProvider::default(), SUITE_2, 52);
}

/// Suite 3 on AWS-LC: every member agrees after every step.
#[test]
fn awslc_suite_3() {
    round_trip(AwsLcCryptoProvider::default(), SUITE_3, 53);
}

/// Suite 5 (P-521, AES-256-GCM, SHA-512) on AWS-LC: every member agrees
/// after every step.
#[test]
fn awslc_suite_5() {
    round_trip(AwsLcCryptoProvider::default(), SUITE_5, 55);
}

/// Suite 7 on AWS-LC: every member agrees after every step.
#[test]
fn awslc_suite_7() {
    round_trip(AwsLcCryptoProvider::default(), SUITE_7, 57);
}

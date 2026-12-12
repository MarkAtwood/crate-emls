//! Random group histories: members propose, commit, join, rejoin, send
//! and restart while a delivery service sequences, reorders, delays,
//! duplicates and drops their messages, and everyone keeps agreeing. The
//! model and its invariants are in `emls_fuzz::group`.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| emls_fuzz::group::run(data));

//! `Debug` output never carries a secret's bytes: an application that logs
//! a value with `{:?}` leaks no key. [`Changes`] holds the encoded state
//! parts, which include epoch secrets, ratchets and private keys, and the
//! Welcome's [`GroupSecrets`] holds the joiner and path secrets; both
//! print lengths in their place.

extern crate alloc;

mod common;

use common::three;
use emls::Env;
use emls::group::CommitOptions;
use emls::messages::{GroupSecrets, PathSecret};
use emls::registry::Registry;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The `Debug` form of `bytes` as a vector, which a derived `Debug` prints.
fn as_listed(bytes: &[u8]) -> String {
    format!("{bytes:?}")
}

/// No part a commit writes appears in the `Debug` output of its
/// [`Changes`](emls::state::Changes), whose parts include the new epoch's
/// secrets.
#[test]
fn changes_print_no_part_values() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(89);
    let [alice, _bob, _carol] = three(&env, rng);
    let step = alice
        .group
        .commit(&env, rng, CommitOptions::default(), &emls::group::NoPsks)
        .expect("commit starts");
    let out = emls::step::drive(
        step,
        &env,
        rng,
        &emls::step::KeySigner {
            ops: common::ops(),
            key: &alice.sig,
        },
    )
    .expect("commit completes");
    let mut group = common::copy(&env, &alice.group);
    let (_, changes) = group.merge(out.staged).expect("merges");
    let printed = format!("{changes:?}");
    assert!(!changes.put.is_empty());
    for (key, value) in &changes.put {
        assert!(
            !printed.contains(&as_listed(value)),
            "{key:?} is printed by value"
        );
    }
}

/// A [`GroupSecrets`] prints its joiner and path secrets' lengths, not
/// their bytes.
#[test]
fn group_secrets_print_no_secrets() {
    let secrets = GroupSecrets {
        joiner_secret: vec![0xab; 32],
        path_secret: Some(PathSecret {
            path_secret: vec![0xcd; 32],
        }),
        psks: Vec::new(),
    };
    let printed = format!("{secrets:?}");
    assert!(!printed.contains("171"), "{printed}");
    assert!(!printed.contains("205"), "{printed}");
    assert!(printed.contains("32 bytes"), "{printed}");
}

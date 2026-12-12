//! A last-resort KeyPackage is not consumed by a join. The mark is
//! draft-ietf-mls-extensions-11 §6.4's: the `last_resort_key_package`
//! component, with empty data, in the KeyPackage's `app_data_dictionary`.
//! Anything else, including extension type 0x000a, leaves a one-time
//! KeyPackage, which a join reports consumed so its init key is deleted.

extern crate alloc;

mod common;

use common::{MAX_LIFETIME, SUITE, create, credential, ops};
use emls::Env;
use emls::group::{CommitOptions, Group, JoinInput, NoPsks};
use emls::key_package::{
    APP_DATA_DICTIONARY, KeyPackageParams, LAST_RESORT_KEY_PACKAGE, create_key_package,
    is_last_resort,
};
use emls::messages::{
    Capabilities, Extension, ExtensionType, Extensions, MlsMessageBody, Proposal,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The `last_resort_key_package` component's value, as the raw dictionary
/// entries here are written.
const LAST_RESORT: u16 = LAST_RESORT_KEY_PACKAGE.0;

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// Encodes an `app_data_dictionary` body from `(component_id, data)`
/// entries, in the order given.
fn dictionary(entries: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (id, data) in entries {
        body.extend_from_slice(&id.to_be_bytes());
        body.push(u8::try_from(data.len()).expect("short test data"));
        body.extend_from_slice(data);
    }
    let mut out = vec![u8::try_from(body.len()).expect("short test dictionary")];
    out.extend(body);
    out
}

/// Has Bob join Alice's group with a KeyPackage carrying `extension`
/// (listed in its capabilities), and returns whether the join reports the
/// KeyPackage consumed.
fn consumed_with(seed: u64, extension: Extension) -> bool {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(seed);
    let mut alice = create(&env, rng, b"last-resort", "alice", Extensions::default());
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential("bob"),
            signature_key: public,
            capabilities: Capabilities {
                extensions: vec![extension.extension_type],
                ..Capabilities::default()
            },
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions(vec![extension]),
        },
    )
    .expect("KeyPackage starts");
    let bob = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("KeyPackage completes");
    let (_, welcome) = common::commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("an Add produces a Welcome").body else {
        panic!("expected a Welcome")
    };
    let joined = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &bob.key_package,
            private: &bob.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("Bob joins");
    assert_eq!(
        is_last_resort(&bob.key_package),
        joined.consumed.is_none(),
        "the join and is_last_resort disagree"
    );
    match joined.consumed {
        Some(reference) => {
            assert_eq!(reference, bob.reference);
            true
        }
        None => false,
    }
}

/// The `app_data_dictionary` extension holding `entries`.
fn dictionary_extension(entries: &[(u16, &[u8])]) -> Extension {
    Extension {
        extension_type: APP_DATA_DICTIONARY,
        extension_data: dictionary(entries),
    }
}

/// OpenMLS #2318: 0x000a is not in the IANA registry, and
/// draft-ietf-mls-ratchet-tree-options-02 proposes it for another
/// extension. A one-time KeyPackage carrying a 0x000a extension with data
/// is reported consumed.
#[test]
fn a_non_empty_0x000a_extension_is_not_a_last_resort_mark() {
    assert!(consumed_with(
        9004,
        Extension {
            extension_type: ExtensionType(0x000a),
            extension_data: b"\x0bexample.com".to_vec(),
        }
    ));
}

/// The empty 0x000a extension of drafts -04 and -05, which OpenMLS 0.9
/// writes, is not the mark either: draft -06 replaced it with the
/// component.
#[test]
fn the_pre_standard_0x000a_extension_is_not_a_last_resort_mark() {
    assert!(consumed_with(
        1,
        Extension {
            extension_type: ExtensionType(0x000a),
            extension_data: Vec::new(),
        }
    ));
}

/// The component with empty data, alone or among others, marks the
/// KeyPackage: the join does not consume it.
#[test]
fn the_last_resort_component_marks_a_key_package() {
    assert!(!consumed_with(
        2,
        dictionary_extension(&[(LAST_RESORT, b"")])
    ));
    assert!(!consumed_with(
        3,
        dictionary_extension(&[(0x0001, b"\x00"), (LAST_RESORT, b""), (0x8000, b"x")])
    ));
}

/// §6.4.2 defines the component's data as empty: with data it is
/// malformed and marks nothing, and neither does a dictionary that is not
/// sorted by component, holds one twice or is followed by stray bytes. A
/// dictionary without the component marks nothing.
#[test]
fn anything_but_the_exact_mark_leaves_a_one_time_key_package() {
    for (seed, entries) in [
        (4, &[(LAST_RESORT, &b"x"[..])][..]),
        (5, &[(0x0005, &b""[..]), (LAST_RESORT, &b""[..])][..]),
        (6, &[(LAST_RESORT, &b""[..]), (LAST_RESORT, &b""[..])][..]),
        (7, &[(0x0001, &b"\x00"[..])][..]),
    ] {
        assert!(
            consumed_with(seed, dictionary_extension(entries)),
            "{entries:?} marked the KeyPackage last-resort"
        );
    }
    let mut trailing = dictionary_extension(&[(LAST_RESORT, b"")]);
    trailing.extension_data.push(0);
    assert!(
        consumed_with(8, trailing),
        "a malformed dictionary marked it"
    );
}

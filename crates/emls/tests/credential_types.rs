//! RFC 9420 §7.3: every leaf must support every credential type in use
//! in the group. A group with a basic member and a member whose
//! credential is of an add-on type, here [`BADGE`], forms only when each
//! leaf lists both types.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{MAX_LIFETIME, Member, SUITE, commit, credential, ops};
use emls::group::{CommitOptions, CreateParams, Group};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{Capabilities, Credential, CredentialType, Extensions, Proposal};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::TreeError;
use emls::{Env, Error};
use emls_codec::{Decode as _, DecodeError, Encode as _, Reader};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// An add-on credential type, with no meaning beyond these tests.
const BADGE: CredentialType = CredentialType(0xf0b1);

/// Reads a [`BADGE`] credential's body: one `opaque<V>` name.
fn parse_badge(r: &mut Reader<'_>) -> Result<(), DecodeError> {
    Vec::<u8>::decode(r).map(|_| ())
}

/// A registry that parses [`BADGE`] credentials.
fn registry() -> Registry {
    let mut registry = Registry::new();
    registry.register_credential(BADGE, parse_badge);
    registry
}

/// Capabilities listing the credential types `types`.
fn supporting(types: &[CredentialType]) -> Capabilities {
    Capabilities {
        credentials: types.to_vec(),
        ..Capabilities::default()
    }
}

/// Alice's one-member group, her basic leaf listing `types`.
fn alice(env: &Env<'_>, rng: &mut TestRng, types: &[CredentialType]) -> Member {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"credential types".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: public,
            capabilities: supporting(types),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )
    .expect("creation starts");
    let created = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("creation completes");
    let mut member = Member {
        group: created.group,
        sig,
        store: BTreeMap::new(),
    };
    member.persist(&created.changes, env.registry);
    member
}

/// A KeyPackage for Bob with a [`BADGE`] credential, his leaf listing
/// `types`.
fn bob(env: &Env<'_>, rng: &mut TestRng, types: &[CredentialType]) -> NewKeyPackage {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: Credential::Other {
                credential_type: BADGE,
                body: b"bob".to_vec().to_bytes().expect("a short name encodes"),
            },
            signature_key: public,
            capabilities: supporting(types),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("KeyPackage starts");
    drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("KeyPackage completes")
}

/// Alice's commit adding `kp`, unmerged.
fn add(
    env: &Env<'_>,
    rng: &mut TestRng,
    alice: &Member,
    kp: &NewKeyPackage,
) -> emls::Result<emls::group::CommitOutput> {
    let step = alice.group.commit(
        env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp.key_package.clone()))],
            ..CommitOptions::default()
        },
        &emls::group::NoPsks,
    )?;
    drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
}

/// Adding Bob, whose badge credential Alice's leaf does not list, is
/// refused with [`TreeError::CredentialType`] naming Alice's leaf;
/// adding him when his own leaf does not list Alice's basic type names
/// his; and when each leaf lists both types the Add commits. Alice's
/// commit changing her leaf to drop the badge type Bob uses is then
/// refused before it is returned, as every receiver would refuse it.
#[test]
fn every_leaf_supports_every_credential_type_in_use() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(126);
    let both = [CredentialType::BASIC, BADGE];

    let basic_only = alice(&env, rng, &[CredentialType::BASIC]);
    let kp = bob(&env, rng, &both);
    assert_eq!(
        add(&env, rng, &basic_only, &kp).expect_err("Alice lacks badges"),
        Error::Tree(TreeError::CredentialType(emls::tree::LeafIndex(0)))
    );

    let mut both_alice = alice(&env, rng, &both);
    let kp = bob(&env, rng, &[BADGE]);
    assert_eq!(
        add(&env, rng, &both_alice, &kp).expect_err("Bob lacks basic"),
        Error::Tree(TreeError::CredentialType(emls::tree::LeafIndex(1)))
    );

    let kp = bob(&env, rng, &both);
    let _ = commit(
        &env,
        rng,
        &mut both_alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp.key_package))],
            ..CommitOptions::default()
        },
    );
    assert_eq!(both_alice.group.state().tree().leaves().count(), 2);

    let mut basic_only = both_alice
        .group
        .state()
        .tree()
        .leaf(both_alice.group.own_leaf())
        .expect("Alice's leaf")
        .capabilities
        .clone();
    basic_only.credentials = vec![CredentialType::BASIC];
    let step = both_alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                leaf: Some(emls::group::LeafChange {
                    capabilities: Some(basic_only),
                    ..emls::group::LeafChange::default()
                }),
                ..CommitOptions::default()
            },
            &emls::group::NoPsks,
        )
        .expect("the commit starts");
    let signer = KeySigner {
        ops: ops(),
        key: &both_alice.sig,
    };
    assert_eq!(
        drive(step, &env, rng, &signer).expect_err("Alice's new leaf lacks badges"),
        Error::Tree(TreeError::CredentialType(emls::tree::LeafIndex(0)))
    );
}

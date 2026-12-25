//! GREASE (RFC 9420 §13.5): unknown values in capabilities and unknown
//! leaf extensions are ignored, so a client advertising them can join;
//! a GroupInfo emls builds can carry a caller's GREASE extensions.

extern crate alloc;

mod common;

use common::{MAX_LIFETIME, Member, SUITE, agree, commit, create, credential, key_package, ops};
use emls::group::{
    CommitOptions, ExternalJoinParams, Group, JoinInput, LeafChange, NoPsks, Received,
};
use emls::hub::HubGroup;
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, CredentialType, Extension, ExtensionType, Extensions,
    MlsMessageBody, Proposal, ProposalType, ProtocolVersion,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::{Check, Env, Error, grease};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// A KeyPackage whose capabilities carry a GREASE value in every list
/// RFC 9420 §13.5 names, and whose leaf carries a GREASE extension, is
/// added to a group, and its holder joins and agrees with the committer.
#[test]
fn grease_values_are_ignored() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(1);
    let mut alice = create(&env, rng, b"grease", "alice", Extensions::default());

    let grease = ExtensionType(0x4a4a);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential("bob"),
            signature_key: public,
            capabilities: Capabilities {
                cipher_suites: vec![SUITE, CipherSuite(0x0a0a)],
                extensions: vec![ExtensionType(0x1a1a), grease],
                proposals: vec![ProposalType(0x2a2a)],
                credentials: vec![CredentialType::BASIC, CredentialType(0x3a3a)],
                ..Capabilities::default()
            },
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions(vec![Extension {
                extension_type: grease,
                extension_data: b"grease".to_vec(),
            }]),
            extensions: Extensions::default(),
        },
    )
    .expect("starts");
    let kp = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("creates");

    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("an Add produces a Welcome").body else {
        panic!("a Welcome")
    };
    let joined = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("Bob joins");
    let bob = Member {
        group: joined.group,
        sig,
        store: alloc::collections::BTreeMap::new(),
    };
    agree(&env, &[&alice, &bob]);
}

/// With the `grease` helpers applied to every field §13.5 names that a
/// KeyPackage carries, the KeyPackage is added and its holder joins; a
/// commit whose path leaf gets fresh GREASE values is followed; and every
/// value the helpers add is a reserved GREASE value.
#[test]
fn the_grease_helpers_produce_acceptable_values() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(2);
    let mut alice = create(&env, rng, b"grease", "alice", Extensions::default());

    let mut capabilities = Capabilities {
        versions: vec![ProtocolVersion::MLS10],
        cipher_suites: vec![SUITE],
        credentials: vec![CredentialType::BASIC],
        ..Capabilities::default()
    };
    let mut leaf_extensions = Extensions::default();
    let mut extensions = Extensions::default();
    grease::capabilities(rng, &mut capabilities).expect("randomness");
    grease::leaf_extension(rng, &mut capabilities, &mut leaf_extensions).expect("randomness");
    grease::key_package_extension(rng, &mut capabilities, &mut extensions).expect("randomness");
    assert!(grease::is_grease(capabilities.cipher_suites[1].0));
    assert!(grease::is_grease(capabilities.proposals[0].0));
    assert!(grease::is_grease(capabilities.credentials[1].0));
    assert!(
        capabilities
            .extensions
            .iter()
            .all(|e| grease::is_grease(e.0))
    );
    assert!(
        capabilities
            .extensions
            .contains(&leaf_extensions.0[0].extension_type)
    );
    assert!(grease::is_grease(extensions.0[0].extension_type.0));

    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let signer = KeySigner {
        ops: ops(),
        key: &sig,
    };
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential("bob"),
            signature_key: public,
            capabilities: capabilities.clone(),
            lifetime: MAX_LIFETIME,
            leaf_extensions,
            extensions,
        },
    )
    .expect("starts");
    let kp = drive(step, &env, rng, &signer).expect("creates");
    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("an Add produces a Welcome").body else {
        panic!("a Welcome")
    };
    let joined = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("Bob joins");
    let mut store = alloc::collections::BTreeMap::new();
    joined.changes.apply_to(&mut store);
    let mut bob = Member {
        group: joined.group,
        sig,
        store,
    };
    agree(&env, &[&alice, &bob]);

    let mut leaf_extensions = Extensions::default();
    grease::leaf_extension(rng, &mut capabilities, &mut leaf_extensions).expect("randomness");
    let (message, _) = commit(
        &env,
        rng,
        &mut bob,
        CommitOptions {
            leaf: Some(LeafChange {
                capabilities: Some(capabilities),
                extensions: Some(leaf_extensions),
                ..LeafChange::default()
            }),
            ..CommitOptions::default()
        },
    );
    let (received, _) = alice
        .group
        .process(&env, &message, &NoPsks)
        .expect("Alice follows");
    assert!(matches!(received, Received::Commit { .. }));
    agree(&env, &[&alice, &bob]);
}

/// The reserved values are the fifteen 0x?A?A values below 0xFAFA, which
/// is private use (§13.5).
#[test]
fn grease_values_are_the_reserved_ones() {
    assert_eq!(grease::VALUES.len(), 15);
    for (i, v) in grease::VALUES.iter().enumerate() {
        let nibble = u16::try_from(i).expect("fifteen values");
        assert_eq!(*v, (nibble << 12) | 0x0A00 | (nibble << 4) | 0x000A);
    }
    assert!(!grease::is_grease(0xFAFA));
}

/// RFC 9420 §12.4.3 and §13.5: a GroupInfo's creator "SHOULD include
/// some random GREASE extensions". A caller adds them to the GroupInfos
/// emls builds: a published one, from which a hub follows the group and
/// a client joins by external commit, and a Welcome's, from which a new
/// member joins; each carries them, signed. A list naming a type twice,
/// or an extension emls sets itself, is refused as a duplicate, and one
/// that belongs only in a group context as misplaced.
#[test]
fn group_infos_carry_the_callers_extensions() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(4);
    let mut alice = create(&env, rng, b"grease-info", "alice", Extensions::default());
    let mut extra = Extensions::default();
    grease::extension(rng, &mut extra).expect("draws");
    let signer = KeySigner {
        ops: ops(),
        key: &alice.sig,
    };

    let step = alice
        .group
        .frame_group_info_with(
            &env,
            emls::group::RatchetTreeExtension::Included,
            extra.clone(),
        )
        .expect("frames");
    let gi = drive(step, &env, rng, &signer).expect("signs");
    assert!(gi.extensions.0.contains(&extra.0[0]), "published");
    let (_hub, _) =
        HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("a hub follows");
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::join_external(
        &env,
        rng,
        &gi,
        None,
        ExternalJoinParams {
            credential: credential("carol"),
            signature_key: public,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync: None,
            authenticated_data: Vec::new(),
            policy: Policy::default(),
            pending: Vec::new(),
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        &NoPsks,
    )
    .expect("the join starts");
    drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("Carol joins");

    let (dave, _) = key_package(&env, rng, "dave");
    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(dave.key_package.clone()))],
            group_info_extensions: extra.clone(),
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("a Welcome").body else {
        panic!("a Welcome")
    };
    let mut carried = Extensions::default();
    common::rewrap(
        &welcome,
        &dave,
        &dave.key_package,
        &NoPsks,
        None,
        |_, info| carried = info.extensions.clone(),
    );
    assert!(carried.0.contains(&extra.0[0]), "in the Welcome");
    Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &dave.key_package,
            private: &dave.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("Dave joins");

    let one = |extension_type| Extension {
        extension_type,
        extension_data: Vec::new(),
    };
    let twice = Extensions(vec![extra.0[0].clone(), extra.0[0].clone()]);
    let duplicate = Error::Check(Check::DuplicateExtension);
    let misplaced = Error::Check(Check::ExtensionPlacement);
    for (extensions, refused) in [
        (twice, &duplicate),
        (
            Extensions(vec![one(ExtensionType::RATCHET_TREE)]),
            &duplicate,
        ),
        (
            Extensions(vec![one(ExtensionType::EXTERNAL_PUB)]),
            &duplicate,
        ),
        (
            Extensions(vec![one(ExtensionType::REQUIRED_CAPABILITIES)]),
            &misplaced,
        ),
    ] {
        let framed = alice
            .group
            .frame_group_info_with(
                &env,
                emls::group::RatchetTreeExtension::Omitted,
                extensions.clone(),
            )
            .map(|_| ());
        assert_eq!(framed.as_ref(), Err(refused), "published {extensions:?}");
        let (erin, _) = key_package(&env, rng, "erin");
        let committed = alice
            .group
            .commit(
                &env,
                rng,
                CommitOptions {
                    proposals: vec![Proposal::Add(Box::new(erin.key_package))],
                    group_info_extensions: extensions.clone(),
                    ..CommitOptions::default()
                },
                &NoPsks,
            )
            .map(|_| ());
        assert_eq!(committed.as_ref(), Err(refused), "Welcome {extensions:?}");
    }
}

//! `supported_wire_formats` and `required_wire_formats`
//! (draft-ietf-mls-extensions-11 §5): every leaf of a group supports
//! every wire format the group requires.

use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessageBody, Proposal,
    WireFormat,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::TreeError;
use emls::{Env, Error};
use emls_codec::{Encode, decode_exact};
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_extensions::{
    REQUIRED_WIRE_FORMATS, Registration, SUPPORTED_WIRE_FORMATS, ValidationPolicy, WireFormats,
};
use emls_test_vectors::TestRng;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// An add-on wire format the tests require.
const CUSTOM: WireFormat = WireFormat(0xf0f0);

/// A registry with the extension, making the leaf check that
/// [`ValidationPolicy::skip_leaf_wire_formats`] relaxes.
///
/// The default does not make it, because mimid does not send
/// `supported_wire_formats` at all. These tests are about the check, so
/// they ask for it rather than take whatever the default is.
fn registry() -> Registry {
    let mut registry = Registry::new();
    emls_extensions::register_with(
        &mut registry,
        Registration::default()
            .with_policy(ValidationPolicy::default().with_skip_leaf_wire_formats(false)),
    );
    registry
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// Capabilities listing both extensions.
fn capabilities() -> Capabilities {
    Capabilities {
        extensions: vec![SUPPORTED_WIRE_FORMATS, REQUIRED_WIRE_FORMATS],
        ..Capabilities::default()
    }
}

/// Leaf extensions announcing support for `formats`.
fn supporting(formats: &[WireFormat]) -> Extensions {
    Extensions(vec![
        WireFormats(formats.to_vec())
            .to_extension(SUPPORTED_WIRE_FORMATS)
            .expect("encodes"),
    ])
}

/// Group context extensions requiring `formats`.
fn requiring(formats: &[WireFormat]) -> Extensions {
    Extensions(vec![
        WireFormats(formats.to_vec())
            .to_extension(REQUIRED_WIRE_FORMATS)
            .expect("encodes"),
    ])
}

/// The signer for `sig`.
fn signer(sig: &SignaturePrivateKey) -> KeySigner<'_> {
    KeySigner {
        ops: ops(),
        key: sig,
    }
}

/// Alice's group with context `extensions`, her leaf supporting
/// `formats`.
fn create(
    env: &Env<'_>,
    rng: &mut TestRng,
    formats: &[WireFormat],
    extensions: Extensions,
) -> emls::Result<(Group, SignaturePrivateKey)> {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams::new(
            b"wire-formats".to_vec(),
            SUITE,
            Credential::Basic {
                identity: b"alice".to_vec(),
            },
            public,
            MAX_LIFETIME,
        )
        .with_capabilities(capabilities())
        .with_leaf_extensions(supporting(formats))
        .with_extensions(extensions)
        .with_policy(Policy::default()),
    )?;
    let group = drive(step, env, rng, &signer(&sig))?.group;
    Ok((group, sig))
}

/// A KeyPackage for `name` whose leaf supports `formats`.
fn key_package(
    env: &Env<'_>,
    rng: &mut TestRng,
    name: &str,
    formats: &[WireFormat],
) -> NewKeyPackage {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams::new(
            SUITE,
            Credential::Basic {
                identity: name.as_bytes().to_vec(),
            },
            public,
            MAX_LIFETIME,
        )
        .with_capabilities(capabilities())
        .with_leaf_extensions(supporting(formats)),
    )
    .expect("starts");
    drive(step, env, rng, &signer(&sig)).expect("creates")
}

/// Commits `proposals` from `group` and merges.
fn commit(
    env: &Env<'_>,
    rng: &mut TestRng,
    group: &mut Group,
    sig: &SignaturePrivateKey,
    proposals: Vec<Proposal>,
) -> emls::Result<emls::group::CommitOutput> {
    let step = group.commit(
        env,
        rng,
        CommitOptions::default().with_proposals(proposals),
        &NoPsks,
    )?;
    let out = drive(step, env, rng, &signer(sig))?;
    let _ = group.merge(out.staged.clone())?;
    Ok(out)
}

/// Whether `result` failed because an add-on refused a leaf or the group.
fn refused<T: core::fmt::Debug>(result: emls::Result<T>) -> bool {
    matches!(
        result.expect_err("the operation is refused"),
        Error::Tree(TreeError::Rejected { .. }) | Error::Check(emls::error::Check::AddOnRule(_))
    )
}

/// A group requiring a wire format admits a member supporting it and
/// refuses one that does not, by Add and by Welcome; a group cannot be
/// created by a leaf lacking it; RFC 9420's own wire formats need no
/// listing.
#[test]
fn members_must_support_required_wire_formats() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(1);
    assert!(refused(create(&env, rng, &[], requiring(&[CUSTOM]))));
    let (mut alice, sig) = create(
        &env,
        rng,
        &[CUSTOM],
        requiring(&[CUSTOM, WireFormat::PRIVATE_MESSAGE]),
    )
    .expect("Alice supports what her group requires");

    let lacking = key_package(&env, rng, "bob", &[]);
    assert!(refused(commit(
        &env,
        rng,
        &mut alice,
        &sig,
        vec![Proposal::Add(Box::new(lacking.key_package))],
    )));
    let bob = key_package(&env, rng, "bob", &[CUSTOM]);
    let out = commit(
        &env,
        rng,
        &mut alice,
        &sig,
        vec![Proposal::Add(Box::new(bob.key_package.clone()))],
    )
    .expect("Bob supports the required wire format");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("a Welcome")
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
        joined.group.epoch_authenticator(),
        alice.epoch_authenticator()
    );
}

/// A GroupContextExtensions proposal that starts requiring a wire format
/// is refused while a member lacks it, and accepted once every member
/// supports it.
#[test]
fn a_new_requirement_must_be_met_by_every_member() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(2);
    let (mut alice, sig) = create(&env, rng, &[CUSTOM], Extensions::default()).expect("creates");
    let bob = key_package(&env, rng, "bob", &[]);
    commit(
        &env,
        rng,
        &mut alice,
        &sig,
        vec![Proposal::Add(Box::new(bob.key_package))],
    )
    .expect("adds Bob");
    let require = Proposal::GroupContextExtensions(requiring(&[CUSTOM]));
    assert!(refused(commit(
        &env,
        rng,
        &mut alice,
        &sig,
        vec![require.clone()]
    )));

    let (mut alice, sig) = create(&env, rng, &[CUSTOM], Extensions::default()).expect("creates");
    let carol = key_package(&env, rng, "carol", &[CUSTOM]);
    commit(
        &env,
        rng,
        &mut alice,
        &sig,
        vec![Proposal::Add(Box::new(carol.key_package))],
    )
    .expect("adds Carol");
    commit(&env, rng, &mut alice, &sig, vec![require]).expect("every member supports it");
    assert_eq!(
        emls_extensions::required_wire_formats(&alice.state().context().extensions)
            .expect("decodes"),
        WireFormats(vec![CUSTOM])
    );
}

/// A wire-format list encodes as a vector of `uint16` and decodes back.
#[test]
fn wire_formats_round_trip() {
    let list = WireFormats(vec![WireFormat(6), CUSTOM]);
    let bytes = list.to_bytes().expect("encodes");
    assert_eq!(bytes, [4, 0x00, 0x06, 0xf0, 0xf0]);
    assert_eq!(decode_exact::<WireFormats>(&bytes).expect("decodes"), list);
}

/// Registering the extension twice with one registry panics instead of
/// replacing the first call's components, whose updates would then be
/// refused as unknown.
#[test]
#[should_panic(expected = "already called for this registry")]
fn registering_twice_panics() {
    let mut registry = registry();
    emls_extensions::register(&mut registry, []);
}

/// supported_wire_formats belongs in leaf nodes only (§7.1.2): a group
/// context carrying it, which would require nothing, is refused at
/// creation, though the creator's capabilities list the type.
#[test]
fn supported_wire_formats_is_refused_in_a_group_context() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(5);
    assert_eq!(
        create(&env, rng, &[CUSTOM], supporting(&[CUSTOM])).expect_err("misplaced"),
        Error::Check(emls::error::Check::ExtensionPlacement)
    );
}

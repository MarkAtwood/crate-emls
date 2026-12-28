//! The four checks of draft-ietf-mls-extensions-11 that
//! [`ValidationPolicy`] relaxes, each enforced by default and relaxed
//! only by its own field: GREASE in the group's required lists, a
//! SafeAAD item for an unlisted component, a leaf that does not list the
//! group's required wire formats, and a leaf component list that does
//! not decode. A relaxed check stays narrow: nothing else it refused is
//! accepted.

extern crate alloc;

use alloc::sync::Arc;
use emls::error::Check;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extension, Extensions, Lifetime, MlsMessageBody,
    Proposal, WireFormat,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::TreeError;
use emls::{Env, Error};
use emls_codec::Encode;
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_extensions::{
    APP_COMPONENTS, APP_DATA_DICTIONARY, AppDataDictionary, Component, ComponentId, ComponentsList,
    GREASE_COMPONENTS, REQUIRED_WIRE_FORMATS, Registration, SAFE_AAD, SUPPORTED_WIRE_FORMATS,
    SafeAad, ValidationPolicy, WireFormats, grease_component, grease_leaf_support, leaf_support,
};
use emls_test_vectors::TestRng;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The longest lifetime the default policy admits.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// The application component the tests use.
const LOG: ComponentId = ComponentId(0x8000);

/// A component the tests never list in a leaf.
const UNLISTED: ComponentId = ComponentId(0x8001);

/// A GREASE component ID a group context requires.
const GREASE: ComponentId = ComponentId(0x3A3A);

/// An add-on wire format a group requires.
const CUSTOM: WireFormat = WireFormat(0xf0f0);

/// A component with no rules of its own: the tests judge leaves and
/// messages, not component state.
#[derive(Debug)]
struct Any;

impl Component for Any {
    fn update(
        &self,
        _current: Option<&[u8]>,
        updates: &[(emls::messages::Sender, &[u8])],
    ) -> core::result::Result<Vec<u8>, emls::error::Refusal> {
        Ok(updates
            .last()
            .map(|(_, u)| (*u).to_vec())
            .unwrap_or_default())
    }
}

/// A registry with the extension registered under `policy`.
fn registry(policy: ValidationPolicy) -> Registry {
    let mut registry = Registry::new();
    emls_extensions::register_with(
        &mut registry,
        Registration::default()
            .with_components(vec![(LOG, Arc::new(Any) as Arc<dyn Component>)])
            .with_policy(policy),
    );
    registry
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// Capabilities for every extension type the tests put in a leaf.
fn capabilities() -> Capabilities {
    Capabilities {
        extensions: vec![
            APP_DATA_DICTIONARY,
            SUPPORTED_WIRE_FORMATS,
            REQUIRED_WIRE_FORMATS,
        ],
        ..Capabilities::default()
    }
}

/// The signer for `sig`.
fn signer(sig: &SignaturePrivateKey) -> KeySigner<'_> {
    KeySigner {
        ops: ops(),
        key: sig,
    }
}

/// A member.
#[derive(Debug)]
struct Member {
    /// The group.
    group: Group,
    /// Its signature key.
    sig: SignaturePrivateKey,
}

/// A group context dictionary requiring `components` and, if `safe_aad`
/// is given, that Safe AAD list.
fn requiring(components: &[ComponentId], safe_aad: Option<&[ComponentId]>) -> Extensions {
    let mut d = AppDataDictionary::default();
    d.0.insert(
        APP_COMPONENTS,
        ComponentsList(components.to_vec())
            .to_bytes()
            .expect("encodes"),
    );
    if let Some(aad) = safe_aad {
        d.0.insert(
            SAFE_AAD,
            ComponentsList(aad.to_vec()).to_bytes().expect("encodes"),
        );
    }
    Extensions(vec![d.to_extension().expect("encodes")])
}

/// Group context extensions requiring the `CUSTOM` wire format.
fn requiring_custom() -> Extensions {
    Extensions(vec![
        WireFormats(vec![CUSTOM])
            .to_extension(REQUIRED_WIRE_FORMATS)
            .expect("encodes"),
    ])
}

/// A leaf `app_data_dictionary` whose `app_components` is `data`,
/// which the tests give bytes that are not a `ComponentsList`.
fn malformed_list(data: &[u8], other: &[(ComponentId, &[u8])]) -> Extension {
    let mut d = AppDataDictionary::default();
    d.0.insert(APP_COMPONENTS, data.to_vec());
    for (id, value) in other {
        d.0.insert(*id, (*value).to_vec());
    }
    d.to_extension().expect("encodes")
}

/// Alice's group with context `extensions` and her leaf's
/// `leaf_extensions`.
fn create(
    env: &Env<'_>,
    rng: &mut TestRng,
    extensions: Extensions,
    leaf_extensions: Extensions,
) -> emls::Result<Member> {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams::new(
            b"policy".to_vec(),
            SUITE,
            Credential::Basic {
                identity: b"alice".to_vec(),
            },
            public,
            MAX_LIFETIME,
        )
        .with_capabilities(capabilities())
        .with_leaf_extensions(leaf_extensions)
        .with_extensions(extensions)
        .with_policy(Policy::default()),
    )?;
    let group = drive(step, env, rng, &signer(&sig))?.group;
    Ok(Member { group, sig })
}

/// A KeyPackage whose leaf has `leaf_extensions`.
fn key_package(
    env: &Env<'_>,
    rng: &mut TestRng,
    leaf_extensions: Extensions,
) -> (NewKeyPackage, SignaturePrivateKey) {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams::new(
            SUITE,
            Credential::Basic {
                identity: b"bob".to_vec(),
            },
            public,
            MAX_LIFETIME,
        )
        .with_capabilities(capabilities())
        .with_leaf_extensions(leaf_extensions)
        .with_extensions(Extensions::default()),
    )
    .expect("starts");
    let kp = drive(step, env, rng, &signer(&sig)).expect("creates");
    (kp, sig)
}

/// Adds a member whose leaf has `leaf_extensions` to `alice`'s group.
/// The commit carries `authenticated_data`, which a group that requires
/// Safe AAD needs even for a commit (§4.9).
fn add(
    env: &Env<'_>,
    rng: &mut TestRng,
    alice: &mut Member,
    leaf_extensions: Extensions,
    authenticated_data: Vec<u8>,
) -> emls::Result<Group> {
    let (bob, _) = key_package(env, rng, leaf_extensions);
    let step = alice.group.commit(
        env,
        rng,
        CommitOptions::default()
            .with_proposals(vec![Proposal::Add(Box::new(bob.key_package.clone()))])
            .with_authenticated_data(authenticated_data),
        &NoPsks,
    )?;
    let out = drive(step, env, rng, &signer(&alice.sig))?;
    let _ = alice.group.merge(out.staged)?;
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("a Welcome")
    };
    Ok(Group::join(
        env,
        &welcome,
        JoinInput {
            key_package: &bob.key_package,
            private: &bob.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )?
    .group)
}

/// Sends application data with `authenticated_data` from `member`.
fn send_app(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    authenticated_data: Vec<u8>,
) -> emls::Result<emls::messages::MlsMessage> {
    let unsigned = member
        .group
        .frame_application(env, b"hello".to_vec(), authenticated_data)?;
    let signature = ops()
        .sign(&member.sig, &unsigned.request().content)
        .expect("signs");
    Ok(member.group.send(env, rng, unsigned, signature, 0)?.message)
}

/// Whether an add-on refused a leaf or the group.
#[track_caller]
fn refused<T: core::fmt::Debug>(result: emls::Result<T>) -> bool {
    matches!(
        result.expect_err("refused"),
        Error::Tree(TreeError::Rejected { .. }) | Error::Check(Check::AddOnRule(_))
    )
}

/// A group whose required `app_components` holds a GREASE ID is
/// accepted with `ignore_required_grease`, which is on by default, and
/// refused without it, since §5 gives GREASE no exception and §5.2 puts
/// no GREASE in a GroupContext. A required component that is not GREASE
/// is still required either way.
///
/// Both policies are spelled out rather than taken from [`Default`], so
/// that this keeps testing the two readings if the default moves.
#[test]
fn grease_in_a_required_list() {
    let strict = registry(ValidationPolicy::default().with_ignore_required_grease(false));
    let lenient = registry(ValidationPolicy::default().with_ignore_required_grease(true));
    let leaf = || Extensions(vec![leaf_support(&[LOG], &[]).expect("encodes")]);
    for (registry, accepted) in [(&strict, false), (&lenient, true)] {
        let env = Env {
            crypto: &RustCryptoProvider,
            registry,
            now: 0,
        };
        let rng = &mut TestRng::new(71);
        let made = create(&env, rng, requiring(&[LOG, GREASE], None), leaf());
        assert_eq!(made.is_ok(), accepted, "GREASE required, leaf without it");
        // The relaxation is only about GREASE: a component the leaf
        // does not list is still missing.
        assert!(refused(create(
            &env,
            rng,
            requiring(&[LOG, UNLISTED], None),
            leaf()
        )));
    }
}

/// A leaf whose `app_components` does not decode is read as supporting
/// nothing by default, so it joins a group that requires nothing but
/// still fails a requirement; without `empty_malformed_leaf_lists` it
/// is refused, and a malformed dictionary is refused either way.
///
/// Both policies are named rather than taken from [`Default`], so that
/// each arm keeps testing its own reading if the default moves again.
#[test]
fn a_malformed_leaf_list() {
    let strict = registry(ValidationPolicy::default().with_empty_malformed_leaf_lists(false));
    let lenient = registry(ValidationPolicy::default().with_empty_malformed_leaf_lists(true));
    // A single byte 0xff opens a vector longer than the data.
    let leaf = || Extensions(vec![malformed_list(b"\xff", &[])]);
    for (registry, accepted) in [(&strict, false), (&lenient, true)] {
        let env = Env {
            crypto: &RustCryptoProvider,
            registry,
            now: 0,
        };
        let rng = &mut TestRng::new(72);
        let made = create(&env, rng, Extensions::default(), leaf());
        assert_eq!(made.is_ok(), accepted, "a malformed app_components");
        // Read as empty, the leaf supports nothing the group requires,
        // and its other entry is still not listed.
        assert!(refused(create(&env, rng, requiring(&[LOG], None), leaf())));
        assert!(refused(create(
            &env,
            rng,
            Extensions::default(),
            Extensions(vec![malformed_list(b"\xff", &[(LOG, b"state")])])
        )));
        // A dictionary that does not decode at all is refused by both.
        assert!(refused(create(
            &env,
            rng,
            Extensions::default(),
            Extensions(vec![Extension {
                extension_type: APP_DATA_DICTIONARY,
                extension_data: b"\xff".to_vec(),
            }])
        )));
    }
}

/// A leaf that does not list the group's `required_wire_formats` is
/// admitted by default and refused without `skip_leaf_wire_formats`.
///
/// Both policies are named rather than taken from [`Default`], so that
/// each arm keeps testing its own reading if the default moves again.
#[test]
fn a_leaf_lacking_a_required_wire_format() {
    let strict = registry(ValidationPolicy::default().with_skip_leaf_wire_formats(false));
    let lenient = registry(ValidationPolicy::default().with_skip_leaf_wire_formats(true));
    for (registry, accepted) in [(&strict, false), (&lenient, true)] {
        let env = Env {
            crypto: &RustCryptoProvider,
            registry,
            now: 0,
        };
        let rng = &mut TestRng::new(73);
        let made = create(&env, rng, requiring_custom(), Extensions::default());
        assert_eq!(made.is_ok(), accepted, "no supported_wire_formats");
        let Ok(mut alice) = made else { continue };
        // The check is dropped wherever it is made, Adds included.
        let joined = add(&env, rng, &mut alice, Extensions::default(), Vec::new())
            .expect("a member that lists nothing joins");
        assert_eq!(
            joined.epoch_authenticator(),
            alice.group.epoch_authenticator()
        );
    }
}

/// A SafeAAD item for a component the group's `safe_aad` does not list
/// is accepted with `allow_unlisted_safe_aad`, which is on by default,
/// and refused without it. A receiver that
/// has not relaxed the check still refuses the message a relaxed sender
/// made, which is why the policy belongs to the group and not to one
/// member. Data that is not a SafeAAD at all is refused either way.
#[test]
fn an_unlisted_safe_aad_item() {
    let strict = registry(ValidationPolicy::default().with_allow_unlisted_safe_aad(false));
    let lenient = registry(ValidationPolicy::default().with_allow_unlisted_safe_aad(true));
    let mut stray = SafeAad::default();
    stray.0.insert(UNLISTED, b"item".to_vec());
    let stray = stray.to_authenticated_data_unchecked().expect("encodes");
    for (registry, accepted) in [(&strict, false), (&lenient, true)] {
        let env = Env {
            crypto: &RustCryptoProvider,
            registry,
            now: 0,
        };
        let rng = &mut TestRng::new(74);
        let leaf = Extensions(vec![leaf_support(&[LOG], &[LOG]).expect("encodes")]);
        let mut alice =
            create(&env, rng, requiring(&[LOG], Some(&[LOG])), leaf.clone()).expect("creates");
        let empty = SafeAad::default()
            .to_authenticated_data(&alice.group.state().context().extensions)
            .expect("encodes");
        let mut bob = add(&env, rng, &mut alice, leaf, empty).expect("Bob joins");
        let sent = send_app(&env, rng, &mut alice, stray.clone());
        assert_eq!(sent.is_ok(), accepted, "a SafeAAD item for {UNLISTED:?}");
        if let Ok(message) = sent {
            // First at a member that did not relax the check: refused,
            // and its group is unchanged, so the key is still there.
            let strict_env = Env {
                crypto: &RustCryptoProvider,
                registry: &strict,
                now: 0,
            };
            let before = bob.state().clone();
            assert!(refused(bob.process(&strict_env, &message, &NoPsks)));
            assert_eq!(bob.state(), &before);
            let (received, _) = bob
                .process(&env, &message, &NoPsks)
                .expect("Bob accepts what Alice sent");
            assert!(matches!(
                received,
                emls::group::Received::Application { .. }
            ));
        }
        // Framing is still checked: this is not a SafeAAD.
        assert!(refused(send_app(
            &env,
            rng,
            &mut alice,
            b"anything".to_vec()
        )));
    }
}

/// Every GREASE component ID drawn is one the component registry
/// reserves for GREASE: the MLS registry's values from 0x8A8A on are
/// Private Use for components, so they are never drawn.
#[test]
fn drawn_grease_component_ids_are_reserved_for_components() {
    let rng = &mut TestRng::new(75);
    for _ in 0..64 {
        let id = grease_component(rng, &[]).expect("draws");
        assert!(GREASE_COMPONENTS.contains(&id), "{id:?}");
    }
    let extension = grease_leaf_support(rng, &[LOG], &[LOG]).expect("encodes");
    let dictionary = AppDataDictionary::from_extensions(&Extensions(vec![extension]))
        .expect("decodes")
        .expect("a dictionary");
    for id in dictionary.0.keys() {
        assert!(
            *id == APP_COMPONENTS || *id == SAFE_AAD || GREASE_COMPONENTS.contains(id),
            "{id:?}"
        );
    }
    for which in [APP_COMPONENTS, SAFE_AAD] {
        for id in dictionary.components(which).expect("decodes") {
            assert!(id == LOG || GREASE_COMPONENTS.contains(&id), "{id:?}");
        }
    }
}

/// [`SafeAad::to_authenticated_data`] refuses an item for a component
/// the group's `safe_aad` does not list, and
/// [`SafeAad::to_authenticated_data_unchecked`] encodes it anyway.
///
/// The receive side of this is a policy
/// ([`ValidationPolicy::allow_unlisted_safe_aad`], on by default); the
/// send side is not, because a sender always knows what its own group
/// agreed to carry. A peer reading §4.9 strictly throws away the whole
/// message, application payload included, so emls does not make one by
/// accident.
#[test]
fn an_unlisted_item_is_not_sent_by_accident() {
    let group = requiring(&[LOG], Some(&[LOG]));
    let mut stray = SafeAad::default();
    stray.0.insert(UNLISTED, b"item".to_vec());
    assert_eq!(
        stray.to_authenticated_data(&group),
        Err(emls::Error::Check(emls::error::Check::AddOnRule(
            "a SafeAAD item the group's safe_aad does not list".into()
        )))
    );
    stray
        .to_authenticated_data_unchecked()
        .expect("unchecked encodes it");

    // A listed component goes out, and so does an empty SafeAAD.
    let mut listed = SafeAad::default();
    listed.0.insert(LOG, b"item".to_vec());
    listed.to_authenticated_data(&group).expect("LOG is listed");
    SafeAad::default()
        .to_authenticated_data(&group)
        .expect("nothing to check");
}

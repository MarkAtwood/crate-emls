//! RFC 9420 §12.4.3, §13.4: every GroupContext extension is supported by
//! every member. A client joining by Welcome, by external commit, or
//! following the group as a hub refuses a group whose context carries a
//! type some leaf does not list, a joiner refuses one it does not support
//! itself, and no extension list it is given holds a type twice. A
//! creator refuses to start such a group, and a member to sign a leaf of
//! its own that drops a context extension.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;

use common::{MAX_LIFETIME, Member, SUITE, credential, ops};
use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, LeafChange, NoPsks,
};
use emls::hub::HubGroup;
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, Extension, ExtensionType, Extensions, GroupInfo, GroupSecrets, Proposal,
    WireFormat,
};
use emls::registry::Registry;
use emls::schedule;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::welcome::{Recipient, build_welcome, group_info_signature_content};
use emls::{Check, Env, Error};
use emls_codec::Encode;
use emls_crypto::{Secret, SignaturePrivateKey};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// An extension type no registry here knows, listed by the clients that
/// support it.
const KNOWN: ExtensionType = ExtensionType(0xff20);

/// Another such type, which no client lists.
const UNLISTED: ExtensionType = ExtensionType(0xff21);

/// A GREASE extension type (§13.5): clients may list it in capabilities,
/// but none supports it.
const GREASE: ExtensionType = ExtensionType(0x0a0a);

/// The error for a context extension some member does not support.
const UNSUPPORTED: Error = Error::Check(Check::ExtensionNotSupported);

/// The error for an extension list with a type twice.
const DUPLICATE: Error = Error::Check(Check::DuplicateExtension);

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// Extensions of the given types, each with a one-byte body.
fn extensions(types: &[ExtensionType]) -> Extensions {
    Extensions(
        types
            .iter()
            .map(|t| Extension {
                extension_type: *t,
                extension_data: vec![0],
            })
            .collect(),
    )
}

/// Capabilities listing the extension types `types`.
fn listing(types: &[ExtensionType]) -> Capabilities {
    Capabilities {
        extensions: types.to_vec(),
        ..Capabilities::default()
    }
}

/// The parameters for creating Alice's group, her leaf listing `caps` and
/// the context carrying `context`.
fn create_params(public: Vec<u8>, caps: Capabilities, context: Extensions) -> CreateParams {
    CreateParams {
        group_id: b"support".to_vec(),
        cipher_suite: SUITE,
        credential: credential("alice"),
        signature_key: public,
        capabilities: caps,
        lifetime: MAX_LIFETIME,
        leaf_extensions: Extensions::default(),
        extensions: context,
        policy: Policy::default(),
    }
}

/// Creates Alice's group, her leaf listing `caps` and the context carrying
/// `context`.
fn create_alice(
    env: &Env<'_>,
    rng: &mut TestRng,
    caps: Capabilities,
    context: Extensions,
) -> Member {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(env, rng, create_params(public, caps, context)).expect("starts");
    let created = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("creates");
    let mut member = Member {
        group: created.group,
        sig,
        store: BTreeMap::new(),
    };
    member.persist(&created.changes, env.registry);
    member
}

/// A KeyPackage for Bob whose leaf lists `caps`.
fn bob_key_package(
    env: &Env<'_>,
    rng: &mut TestRng,
    caps: Capabilities,
) -> (NewKeyPackage, SignaturePrivateKey) {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential("bob"),
            signature_key: public,
            capabilities: caps,
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("starts");
    let kp = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("creates");
    (kp, sig)
}

/// Alice adds Bob, both listing `caps`, to her group with no context
/// extensions, and returns her member and Bob's KeyPackage.
fn alice_adds_bob(
    env: &Env<'_>,
    rng: &mut TestRng,
    caps: &Capabilities,
) -> (Member, NewKeyPackage) {
    let mut alice = create_alice(env, rng, caps.clone(), Extensions::default());
    let (bob, _) = bob_key_package(env, rng, caps.clone());
    common::commit(
        env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    (alice, bob)
}

/// Signs `gi` with Alice's key, as the epoch's GroupInfo signer.
fn sign(alice: &Member, gi: &mut GroupInfo) {
    gi.signature = ops()
        .sign(
            &alice.sig,
            &group_info_signature_content(gi).expect("encodes"),
        )
        .expect("signs");
}

/// A Welcome to Alice's current epoch for Bob, as a committer that skips
/// the §13.4 checks would build it: its group context carries `context`
/// in place of the group's extensions, and its GroupInfo `more` besides
/// the ratchet tree. The tree and its hash are the group's, and the
/// GroupInfo signature and confirmation tag verify.
fn forged_welcome(
    alice: &Member,
    bob: &NewKeyPackage,
    context: Extensions,
    more: &Extensions,
) -> emls::messages::Welcome {
    let ops = ops();
    let rng = &mut TestRng::new(77);
    let mut group_context = alice.group.state().context().clone();
    group_context.extensions = context;
    let joiner = vec![7u8; 32];
    let secrets = schedule::from_joiner(
        ops,
        Secret::new(joiner.clone()),
        &schedule::zero_secret(ops),
        &group_context.to_bytes().expect("encodes"),
    )
    .expect("derives");
    let mut gi_extensions = extensions(&[]);
    gi_extensions.0.push(Extension {
        extension_type: ExtensionType::RATCHET_TREE,
        extension_data: alice
            .group
            .state()
            .tree()
            .to_message()
            .to_bytes()
            .expect("encodes"),
    });
    gi_extensions.0.extend(more.0.iter().cloned());
    let mut gi = GroupInfo {
        confirmation_tag: ops.mac(
            secrets.confirmation_key.as_bytes(),
            &group_context.confirmed_transcript_hash,
        ),
        group_context,
        extensions: gi_extensions,
        signer: alice.group.own_leaf(),
        signature: Vec::new(),
    };
    sign(alice, &mut gi);
    let gs = GroupSecrets {
        joiner_secret: joiner,
        path_secret: None,
        psks: Vec::new(),
    };
    build_welcome(
        ops,
        secrets.welcome_secret.as_bytes(),
        &gi,
        &[Recipient {
            key_package_ref: &bob.reference,
            init_key: &bob.key_package.init_key,
            secrets: &gs,
        }],
        rng,
    )
    .expect("builds")
}

/// Bob joins from `welcome`.
fn join(env: &Env<'_>, welcome: &emls::messages::Welcome, bob: &NewKeyPackage) -> emls::Result<()> {
    Group::join(
        env,
        welcome,
        JoinInput {
            key_package: &bob.key_package,
            private: &bob.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .map(|_| ())
}

/// The forged Welcome is accepted when it is faithful, so each refusal
/// below is for the one thing changed. Bob then refuses a context
/// extension Alice's leaf does not list (§13.4-10), one he lists only as
/// GREASE, which he does not support (§13.4-8, §13.5), and a type twice
/// in the context or in the GroupInfo's own extensions (§13.4-5).
#[test]
fn a_joiner_refuses_a_context_some_member_does_not_support() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let none = Extensions::default();

    let caps = listing(&[KNOWN, GREASE]);
    let (alice, bob) = alice_adds_bob(&env, rng, &caps);
    let faithful = forged_welcome(&alice, &bob, extensions(&[KNOWN]), &none);
    join(&env, &faithful, &bob).expect("Bob joins a group every member supports");

    let grease = forged_welcome(&alice, &bob, extensions(&[GREASE]), &none);
    assert_eq!(join(&env, &grease, &bob), Err(UNSUPPORTED));

    let twice = forged_welcome(&alice, &bob, extensions(&[KNOWN, KNOWN]), &none);
    assert_eq!(join(&env, &twice, &bob), Err(DUPLICATE));

    let unknown = ExtensionType(0xff30);
    let more = extensions(&[unknown, unknown]);
    let twice = forged_welcome(&alice, &bob, extensions(&[KNOWN]), &more);
    assert_eq!(join(&env, &twice, &bob), Err(DUPLICATE));

    // Bob lists KNOWN, Alice does not.
    let mut alice = create_alice(&env, rng, Capabilities::default(), none.clone());
    let (bob, _) = bob_key_package(&env, rng, listing(&[KNOWN]));
    common::commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    let unlisted = forged_welcome(&alice, &bob, extensions(&[KNOWN]), &none);
    assert_eq!(join(&env, &unlisted, &bob), Err(UNSUPPORTED));
}

/// A GroupInfo with the epoch's real tree, its context or extensions
/// changed and signed again by Alice: a hub following the group refuses
/// a context extension a leaf does not list and a type listed twice,
/// and an external joiner the same.
#[test]
fn an_observer_refuses_a_context_some_member_does_not_support() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let caps = listing(&[KNOWN]);
    let (alice, _) = alice_adds_bob(&env, rng, &caps);
    let real = common::group_info(&env, &alice, true);
    let forged = |context: &[ExtensionType], more: &[ExtensionType]| {
        let mut gi = real.clone();
        gi.group_context.extensions = extensions(context);
        gi.extensions.0.extend(extensions(more).0);
        sign(&alice, &mut gi);
        gi
    };
    let follow =
        |gi: &GroupInfo| HubGroup::from_group_info(&env, gi, None, Policy::default()).map(|_| ());
    let (_, joiner_key) = ops().signature_key_pair(rng).expect("key generation");
    let join_external = |gi: &GroupInfo, rng: &mut TestRng| {
        Group::join_external(
            &env,
            rng,
            gi,
            None,
            ExternalJoinParams {
                credential: credential("dave"),
                signature_key: joiner_key.clone(),
                capabilities: caps.clone(),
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
        .map(|_| ())
    };

    let faithful = forged(&[KNOWN], &[]);
    follow(&faithful).expect("a hub follows a group every member supports");
    join_external(&faithful, rng).expect("an external joiner joins it");

    for (gi, error) in [
        (forged(&[UNLISTED], &[]), UNSUPPORTED),
        (forged(&[KNOWN, KNOWN], &[]), DUPLICATE),
        (forged(&[KNOWN], &[UNLISTED, UNLISTED]), DUPLICATE),
    ] {
        assert_eq!(follow(&gi), Err(error.clone()), "hub: {gi:?}");
        assert_eq!(join_external(&gi, rng), Err(error), "joiner: {gi:?}");
    }
}

/// A hub that is sent a commit with the GroupInfo of the epoch it starts
/// refuses the GroupInfo if its extensions list a type twice (§13.4-5).
#[test]
fn a_hub_refuses_a_commit_group_info_with_a_type_twice() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(6);
    let caps = listing(&[KNOWN]);
    let (mut alice, _) = alice_adds_bob(&env, rng, &caps);
    let gi = common::group_info(&env, &alice, true);
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    let (commit, _) = common::commit(&env, rng, &mut alice, CommitOptions::default());
    let faithful = common::group_info(&env, &alice, false);
    hub.validate(&env, &commit, Some(&faithful))
        .expect("the hub accepts the commit with its GroupInfo");
    let mut twice = faithful;
    twice
        .extensions
        .0
        .extend(extensions(&[UNLISTED, UNLISTED]).0);
    sign(&alice, &mut twice);
    assert_eq!(
        hub.validate(&env, &commit, Some(&twice)).map(|_| ()),
        Err(DUPLICATE)
    );
}

/// An external joiner whose own capabilities lack a context extension,
/// or list it only as GREASE, refuses to join before its leaf is signed,
/// rather than send a commit every member refuses.
#[test]
fn an_external_joiner_refuses_a_context_it_does_not_support() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);
    let alice = create_alice(&env, rng, listing(&[KNOWN]), extensions(&[KNOWN]));
    let gi = common::group_info(&env, &alice, true);
    let (_, joiner_key) = ops().signature_key_pair(rng).expect("key generation");
    for caps in [Capabilities::default(), listing(&[GREASE])] {
        let started = Group::join_external(
            &env,
            rng,
            &gi,
            None,
            ExternalJoinParams {
                credential: credential("dave"),
                signature_key: joiner_key.clone(),
                capabilities: caps.clone(),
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
        .map(|_| ());
        assert_eq!(started, Err(UNSUPPORTED), "{caps:?}");
    }
}

/// A creator refuses a context with a type twice (§13.4-5) or with a type
/// its own leaf does not list (§13.4-7), before asking for a signature.
#[test]
fn a_creator_refuses_a_context_it_does_not_support() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(4);
    let (_, public) = ops().signature_key_pair(rng).expect("key generation");
    for (caps, context, error) in [
        (listing(&[KNOWN]), extensions(&[KNOWN, KNOWN]), DUPLICATE),
        (listing(&[KNOWN]), extensions(&[UNLISTED]), UNSUPPORTED),
        (Capabilities::default(), extensions(&[KNOWN]), UNSUPPORTED),
    ] {
        let started = Group::create(
            &env,
            rng,
            create_params(public.clone(), caps, context.clone()),
        )
        .map(|_| ());
        assert_eq!(started, Err(error), "{context:?}");
    }
}

/// A member whose new leaf would drop a context extension from its
/// capabilities refuses to sign it, in a commit's path or an Update
/// proposal (§13.4-7).
#[test]
fn a_member_refuses_to_drop_a_context_extension() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(5);
    let alice = create_alice(&env, rng, listing(&[KNOWN]), extensions(&[KNOWN]));
    let change = || LeafChange {
        capabilities: Some(Capabilities::default()),
        ..LeafChange::default()
    };
    let committed = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                leaf: Some(change()),
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .map(|_| ());
    assert_eq!(committed, Err(UNSUPPORTED));
    let updated = alice
        .group
        .frame_update(&env, rng, change(), WireFormat::PUBLIC_MESSAGE, Vec::new())
        .map(|_| ());
    assert_eq!(updated, Err(UNSUPPORTED));

    let kept = LeafChange {
        capabilities: Some(listing(&[KNOWN])),
        ..LeafChange::default()
    };
    // Only the start is under test: the commit it begins is dropped.
    let _ = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                leaf: Some(kept),
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .expect("a leaf that keeps the extension is signed");
}

//! Multi-credentials (draft-ietf-mls-extensions-11 §6.5): bindings
//! signed by their credentials' keys over the leaf's signature key, all
//! valid for `multi`, the supported ones for `weak-multi`, and every
//! member supporting what the credential needs.

extern crate alloc;

use emls::group::{CommitOptions, CommitOutput, CreateParams, Group, LeafChange, NoPsks};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, CredentialType, Extensions, Lifetime, Proposal,
};
use emls::registry::{LeafCheck, Registry};
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::TreeError;
use emls::{Env, Error};
use emls_codec::{Encode, decode_exact_with};
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_extensions::multi::{
    BindingValidator, CredentialBinding, MULTI, MultiCredential, MultiKind, WEAK_MULTI,
};
use emls_test_vectors::TestRng;

/// The group's suite.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// A second suite, with P-256 signatures, for a binding.
const P256: CipherSuite = CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// The crypto provider the rules check bindings with.
static CRYPTO: RustCryptoProvider = RustCryptoProvider;

/// Supports basic credentials and accepts any but `"revoked"`, and
/// `"expiring"` only up to time 100.
#[derive(Debug)]
struct Basic;

impl BindingValidator for Basic {
    fn supports(&self, credential_type: CredentialType) -> bool {
        credential_type == CredentialType::BASIC
    }

    fn validate(
        &self,
        credential: &Credential,
        _: &[u8],
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        match credential {
            Credential::Basic { identity } if identity == b"expiring" && check.now > 100 => {
                Err("expired".into())
            }
            Credential::Basic { identity } if identity != b"revoked" => Ok(()),
            _ => Err("not acceptable".into()),
        }
    }
}

/// A registry with multi-credentials.
fn registry() -> Registry {
    let mut registry = Registry::new();
    emls_extensions::multi::register(
        &mut registry,
        alloc::sync::Arc::new(RustCryptoProvider),
        alloc::sync::Arc::new(Basic),
    );
    registry
}

/// The operations of `suite`.
fn ops(suite: CipherSuite) -> &'static dyn SuiteOps {
    CRYPTO.suite(suite).expect("the suite is implemented")
}

/// Capabilities for multi-credentials whose bindings use `suites`.
fn capabilities(suites: &[CipherSuite]) -> Capabilities {
    Capabilities {
        cipher_suites: suites.to_vec(),
        credentials: vec![
            CredentialType::BASIC,
            CredentialType::X509,
            MULTI,
            WEAK_MULTI,
        ],
        ..Capabilities::default()
    }
}

/// A binding of `credential` with a fresh key of `suite`, signed for a
/// leaf whose signature key is `leaf_key`.
fn binding(
    rng: &mut TestRng,
    suite: CipherSuite,
    credential: Credential,
    leaf_key: &[u8],
) -> CredentialBinding {
    let (private, public) = ops(suite).signature_key_pair(rng).expect("key generation");
    let mut b = CredentialBinding {
        cipher_suite: suite,
        credential,
        credential_key: public,
        signature: Vec::new(),
    };
    let content = b.sign_content(leaf_key).expect("encodes");
    b.signature = ops(suite).sign(&private, &content).expect("signs");
    b
}

/// A basic credential for `name`.
fn basic(name: &str) -> Credential {
    Credential::Basic {
        identity: name.as_bytes().to_vec(),
    }
}

/// Creates a group whose creator holds `credential` and signs with the
/// key pair `(sig, public)`.
fn create(
    env: &Env<'_>,
    rng: &mut TestRng,
    credential: Credential,
    (sig, public): (SignaturePrivateKey, Vec<u8>),
) -> emls::Result<(Group, SignaturePrivateKey)> {
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"multi".to_vec(),
            cipher_suite: SUITE,
            credential,
            signature_key: public,
            capabilities: capabilities(&[SUITE, P256]),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )?;
    let group = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(SUITE),
            key: &sig,
        },
    )?
    .group;
    Ok((group, sig))
}

/// Alice, signing with `sig`, commits an Add of Bob, whose leaf has
/// `capabilities` and a basic credential.
fn add_bob(
    env: &Env<'_>,
    rng: &mut TestRng,
    alice: &Group,
    sig: &SignaturePrivateKey,
    capabilities: Capabilities,
) -> emls::Result<CommitOutput> {
    let (bob_sig, bob_public) = ops(SUITE).signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: basic("bob"),
            signature_key: bob_public,
            capabilities,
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
            ops: ops(SUITE),
            key: &bob_sig,
        },
    )
    .expect("creates");
    let step = alice.commit(
        env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp.key_package))],
            ..CommitOptions::default()
        },
        &NoPsks,
    )?;
    drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(SUITE),
            key: sig,
        },
    )
}

/// The reason the multi-credential rules refused a leaf or the group in
/// `result`.
///
/// # Panics
///
/// Panics if `result` succeeded or failed for another reason.
fn refusal<T: core::fmt::Debug>(result: emls::Result<T>) -> emls::error::Refusal {
    match result.expect_err("the credential is refused") {
        Error::Tree(TreeError::Rejected { reason, .. })
        | Error::Check(emls::error::Check::AddOnRule(reason)) => reason,
        other => panic!("refused for another reason: {other:?}"),
    }
}

/// A `multi` credential whose bindings are all supported and validly
/// signed over the leaf's key is accepted; one with a binding signed
/// over another key, a binding of an unsupported type, a binding the
/// validator refuses, at the time of the check, or no binding at all is
/// refused.
#[test]
fn every_binding_of_a_multi_credential_must_hold() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(1);
    let multi = |rng: &mut TestRng, extra: Option<CredentialBinding>, kind| {
        let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
        let mut bindings = vec![
            binding(rng, SUITE, basic("alice@corp"), &keys.1),
            binding(rng, P256, basic("alice@chat"), &keys.1),
        ];
        bindings.extend(extra);
        let credential = MultiCredential { bindings }
            .to_credential(kind)
            .expect("encodes");
        create(&env, rng, credential, keys)
    };
    multi(rng, None, MultiKind::Multi).expect("a valid multi-credential");
    let elsewhere = binding(rng, SUITE, basic("alice@other"), b"another leaf key");
    assert_eq!(
        refusal(multi(rng, Some(elsewhere), MultiKind::Multi)),
        "a credential binding's signature does not verify"
    );
    let x509 = binding(
        rng,
        SUITE,
        Credential::X509 {
            certificates: vec![],
        },
        b"",
    );
    assert_eq!(
        refusal(multi(rng, Some(x509), MultiKind::Multi)),
        "a multi-credential binding this client does not support"
    );
    let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
    let revoked = binding(rng, SUITE, basic("revoked"), &keys.1);
    let credential = MultiCredential {
        bindings: vec![revoked],
    }
    .to_credential(MultiKind::Multi)
    .expect("encodes");
    assert_eq!(
        refusal(create(&env, rng, credential, keys)),
        "not acceptable"
    );
    // The validator judges a binding at the time of the leaf's check.
    let expiring = |rng: &mut TestRng| {
        let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
        let credential = MultiCredential {
            bindings: vec![binding(rng, SUITE, basic("expiring"), &keys.1)],
        }
        .to_credential(MultiKind::Multi)
        .expect("encodes");
        (credential, keys)
    };
    let (credential, keys) = expiring(rng);
    create(&env, rng, credential, keys).expect("valid at time 0");
    let (credential, keys) = expiring(rng);
    let later = Env { now: 101, ..env };
    assert_eq!(refusal(create(&later, rng, credential, keys)), "expired");
    let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
    let empty = MultiCredential::default()
        .to_credential(MultiKind::Multi)
        .expect("encodes");
    assert_eq!(
        refusal(create(&env, rng, empty, keys)),
        "a multi-credential with no bindings"
    );
}

/// A `weak-multi` credential needs only the bindings this client supports
/// to be valid, and at least one of them.
#[test]
fn a_weak_multi_credential_is_judged_by_its_supported_bindings() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(2);
    let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
    let unsupported = |rng: &mut TestRng| {
        binding(
            rng,
            SUITE,
            Credential::X509 {
                certificates: vec![],
            },
            b"not checked",
        )
    };
    let bindings = vec![
        unsupported(rng),
        binding(rng, SUITE, basic("alice"), &keys.1),
    ];
    let credential = MultiCredential { bindings }
        .to_credential(MultiKind::WeakMulti)
        .expect("encodes");
    create(&env, rng, credential, keys).expect("the supported binding holds");

    let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
    let credential = MultiCredential {
        bindings: vec![unsupported(rng)],
    }
    .to_credential(MultiKind::WeakMulti)
    .expect("encodes");
    assert_eq!(
        refusal(create(&env, rng, credential, keys)),
        "a weak multi-credential with no binding this client supports"
    );
}

/// A member whose capabilities lack a binding's suite cannot join a
/// group with a `multi` credential using it, but can join one whose
/// `weak-multi` credential also has a binding it supports.
#[test]
fn every_member_must_support_the_bindings() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(3);
    for (kind, admitted) in [(MultiKind::Multi, false), (MultiKind::WeakMulti, true)] {
        let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
        let bindings = vec![
            binding(rng, SUITE, basic("alice@corp"), &keys.1),
            binding(rng, P256, basic("alice@chat"), &keys.1),
        ];
        let credential = MultiCredential { bindings }
            .to_credential(kind)
            .expect("encodes");
        let (alice, sig) = create(&env, rng, credential, keys).expect("creates");

        let result = add_bob(&env, rng, &alice, &sig, capabilities(&[SUITE]));
        if admitted {
            result.expect("Bob supports a binding of the weak multi-credential");
        } else {
            assert_eq!(
                refusal(result),
                "a member does not support a multi-credential's bindings"
            );
        }
    }
}

/// draft-ietf-mls-extensions-11 §6.5.2: "A credential binding is
/// supported by a client if the client supports the credential type and
/// cipher suite of the binding." Alice's `weak-multi` credential has an
/// X.509 binding in the group's suite and a basic one in P-256. Bob, whose
/// capabilities list only the group's suite, supports the X.509 binding
/// only if he also lists the X.509 type: without it he supports no
/// binding and his Add is refused, with it he is added.
#[test]
fn a_member_supports_a_binding_only_with_its_credential_type() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(8);
    let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
    let bindings = vec![
        binding(
            rng,
            SUITE,
            Credential::X509 {
                certificates: vec![],
            },
            b"not checked",
        ),
        binding(rng, P256, basic("alice@chat"), &keys.1),
    ];
    let credential = MultiCredential { bindings }
        .to_credential(MultiKind::WeakMulti)
        .expect("encodes");
    let (alice, sig) = create(&env, rng, credential, keys).expect("creates");
    let without_x509 = Capabilities {
        credentials: vec![CredentialType::BASIC, MULTI, WEAK_MULTI],
        ..capabilities(&[SUITE])
    };
    assert_eq!(
        refusal(add_bob(&env, rng, &alice, &sig, without_x509)),
        "a member does not support a multi-credential's bindings"
    );
    add_bob(&env, rng, &alice, &sig, capabilities(&[SUITE]))
        .expect("Bob supports the X.509 binding");
}

/// A multi-credential encodes as its bindings and decodes back, with the
/// registry decoding bound credentials.
#[test]
fn multi_credentials_round_trip() {
    let registry = registry();
    let rng = &mut TestRng::new(4);
    let multi = MultiCredential {
        bindings: vec![binding(rng, SUITE, basic("a"), b"leaf")],
    };
    let credential = multi.to_credential(MultiKind::WeakMulti).expect("encodes");
    let bytes = credential.to_bytes().expect("encodes");
    assert_eq!(&bytes[..2], &[0x00, 0x04]);
    let decoded: Credential = decode_exact_with(&bytes, &registry).expect("decodes");
    assert_eq!(
        MultiCredential::from_credential(&decoded, &registry).expect("decodes"),
        Some((multi, MultiKind::WeakMulti))
    );
}

/// draft-ietf-mls-extensions-11 §6.5.2: every member supports the
/// credential type `multi` or `weak-multi` when a member uses it (RFC 9420
/// §7.2's rule for any credential type in use). Alice cannot add Bob,
/// whose capabilities support every binding but list neither type: the
/// commit is refused with `TreeError::CredentialType` naming Bob's leaf.
#[test]
fn every_member_must_support_the_multi_credential_type() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(5);
    for kind in [MultiKind::Multi, MultiKind::WeakMulti] {
        let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
        let bindings = vec![binding(rng, SUITE, basic("alice@corp"), &keys.1)];
        let credential = MultiCredential { bindings }
            .to_credential(kind)
            .expect("encodes");
        let (alice, sig) = create(&env, rng, credential, keys).expect("creates");
        let basic_only = Capabilities {
            cipher_suites: vec![SUITE, P256],
            credentials: vec![CredentialType::BASIC],
            ..Capabilities::default()
        };
        assert_eq!(
            add_bob(&env, rng, &alice, &sig, basic_only)
                .map(|_| ())
                .unwrap_err(),
            Error::Tree(TreeError::CredentialType(emls::tree::LeafIndex(1))),
            "{kind:?}"
        );
        add_bob(&env, rng, &alice, &sig, capabilities(&[SUITE, P256])).expect("Bob lists the type");
    }
}

/// draft-ietf-mls-extensions-11 §6.5.2: with a `weak-multi` credential,
/// each member supports at least one of its bindings. Alice, whose
/// bindings all use P-256 signatures, cannot add Bob, whose capabilities
/// list only the group's suite.
#[test]
fn a_weak_multi_credential_needs_a_binding_every_member_supports() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(6);
    let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
    let bindings = vec![
        binding(rng, P256, basic("alice@chat"), &keys.1),
        binding(rng, P256, basic("alice@corp"), &keys.1),
    ];
    let credential = MultiCredential { bindings }
        .to_credential(MultiKind::WeakMulti)
        .expect("encodes");
    let (alice, sig) = create(&env, rng, credential, keys).expect("creates");
    assert_eq!(
        refusal(add_bob(&env, rng, &alice, &sig, capabilities(&[SUITE]))),
        "a member does not support a multi-credential's bindings"
    );
}

/// draft-ietf-mls-extensions-11 §6.5.2: with a `weak-multi` credential,
/// every binding the client supports must be valid for the leaf, not just
/// one of them. A credential whose first binding holds is refused when a
/// later supported binding is signed over another leaf key, or carries a
/// credential the validator refuses.
#[test]
fn every_supported_binding_of_a_weak_multi_credential_must_hold() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(7);
    let weak = |rng: &mut TestRng, bad: fn(&mut TestRng, &[u8]) -> CredentialBinding| {
        let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
        let bindings = vec![
            binding(rng, SUITE, basic("alice@corp"), &keys.1),
            bad(rng, &keys.1),
        ];
        let credential = MultiCredential { bindings }
            .to_credential(MultiKind::WeakMulti)
            .expect("encodes");
        create(&env, rng, credential, keys)
    };
    assert_eq!(
        refusal(weak(rng, |rng, _| binding(
            rng,
            P256,
            basic("alice@chat"),
            b"another leaf key"
        ))),
        "a credential binding's signature does not verify"
    );
    assert_eq!(
        refusal(weak(rng, |rng, key| binding(
            rng,
            P256,
            basic("revoked"),
            key
        ))),
        "not acceptable"
    );
    weak(rng, |rng, key| binding(rng, P256, basic("alice@chat"), key)).expect("both bindings hold");
}

/// RFC 9420 §5.3.1: a replacement leaf's credential must be a valid
/// successor to the old one's. Alice, whose `multi` credential binds
/// `alice@corp`, may commit a new leaf binding the same credential under
/// a fresh credential key, but not one binding `mallory@corp`, which the
/// rules refuse as having no successor to her binding; with the default
/// successor rule a bound credential succeeds only itself.
#[test]
fn a_multi_credential_is_replaced_only_by_its_successor() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(7);
    let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
    let leaf_key = keys.1.clone();
    let multi = |rng: &mut TestRng, name: &str| {
        MultiCredential {
            bindings: vec![binding(rng, SUITE, basic(name), &leaf_key)],
        }
        .to_credential(MultiKind::Multi)
        .expect("encodes")
    };
    let first = multi(rng, "alice@corp");
    let (alice, sig) = create(&env, rng, first, keys).expect("a valid multi-credential");
    let recommit = |rng: &mut TestRng, credential| {
        let step = alice.commit(
            &env,
            rng,
            CommitOptions {
                leaf: Some(LeafChange {
                    credential: Some(credential),
                    ..LeafChange::default()
                }),
                ..CommitOptions::default()
            },
            &NoPsks,
        )?;
        drive(
            step,
            &env,
            rng,
            &KeySigner {
                ops: ops(SUITE),
                key: &sig,
            },
        )
    };
    let renewed = multi(rng, "alice@corp");
    recommit(rng, renewed).expect("the same credential, bound anew, succeeds itself");
    let other = multi(rng, "mallory@corp");
    assert_eq!(
        refusal(recommit(rng, other)),
        "a multi-credential binding with no successor"
    );
}

/// The encoding of `n` multi-credentials each bound in the one before,
/// cut off below the innermost binding's credential type. Built back to
/// front, since each level's length covers all the levels inside it.
fn nested_multi(n: usize) -> Vec<u8> {
    let mut reversed = Vec::new();
    for _ in 0..n {
        let len = u32::try_from(reversed.len()).expect("under 1 GiB");
        let varint = match len {
            0..=0x3f => vec![len as u8],
            0x40..=0x3fff => (0x4000 | len as u16).to_be_bytes().to_vec(),
            _ => (0x8000_0000 | len).to_be_bytes().to_vec(),
        };
        // The binding's suite, its credential's type, and the bindings
        // vector's length, read in that order.
        let header = [&SUITE.0.to_be_bytes()[..], &MULTI.0.to_be_bytes(), &varint].concat();
        reversed.extend(header.iter().rev());
    }
    // The outermost credential's type.
    reversed.extend(MULTI.0.to_be_bytes().iter().rev());
    reversed.reverse();
    reversed
}

/// A binding whose credential is a multi-credential of either type is
/// refused when it is decoded, in a credential of either type; so a
/// credential nested 100,000 deep is refused at the first level instead
/// of overflowing the stack.
#[test]
fn a_multi_credential_in_a_binding_is_refused() {
    let registry = registry();
    let rng = &mut TestRng::new(34);
    let leaf_key = b"leaf key";
    for outer in [MultiKind::Multi, MultiKind::WeakMulti] {
        for inner in [MultiKind::Multi, MultiKind::WeakMulti] {
            let wrap = |rng: &mut TestRng, credential, kind| {
                MultiCredential {
                    bindings: vec![binding(rng, SUITE, credential, leaf_key)],
                }
                .to_credential(kind)
                .expect("encodes")
            };
            let flat = wrap(rng, basic("alice"), inner);
            let bytes = flat.to_bytes().expect("encodes");
            decode_exact_with::<Credential>(&bytes, &registry).expect("one level decodes");
            let nested = wrap(rng, flat, outer).to_bytes().expect("encodes");
            assert!(decode_exact_with::<Credential>(&nested, &registry).is_err());
        }
    }
    let deep = nested_multi(100_000);
    assert!(decode_exact_with::<Credential>(&deep, &registry).is_err());
}

/// Counts the bindings it validates, accepting all basic credentials.
#[derive(Debug, Default)]
struct Counting(core::sync::atomic::AtomicUsize);

impl BindingValidator for Counting {
    fn supports(&self, credential_type: CredentialType) -> bool {
        credential_type == CredentialType::BASIC
    }

    fn validate(
        &self,
        _: &Credential,
        _: &[u8],
        _: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        self.0.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        Ok(())
    }
}

/// One check of a leaf by every registered handler validates each of its
/// multi-credential's bindings once, for either type: each type's rules
/// judge only that type's credentials.
#[test]
fn each_binding_is_validated_once_per_leaf_check() {
    let counting = alloc::sync::Arc::new(Counting::default());
    let mut registry = Registry::new();
    emls_extensions::multi::register(
        &mut registry,
        alloc::sync::Arc::new(RustCryptoProvider),
        counting.clone(),
    );
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(31);
    for kind in [MultiKind::Multi, MultiKind::WeakMulti] {
        let keys = ops(SUITE).signature_key_pair(rng).expect("key generation");
        let bindings = vec![
            binding(rng, SUITE, basic("alice@corp"), &keys.1),
            binding(rng, P256, basic("alice@chat"), &keys.1),
        ];
        let credential = MultiCredential { bindings }
            .to_credential(kind)
            .expect("encodes");
        let (group, _) = create(&env, rng, credential, keys).expect("creates");
        let leaf = group
            .state()
            .tree()
            .leaf(emls::tree::LeafIndex(0))
            .expect("the creator's leaf");
        let check = LeafCheck {
            origin: emls::registry::LeafOrigin::Update,
            now: 0,
            extensions: None,
        };
        counting.0.store(0, core::sync::atomic::Ordering::Relaxed);
        for handler in registry.extension_handlers() {
            handler.validate_leaf(leaf, &check).expect("valid");
        }
        assert_eq!(
            counting.0.load(core::sync::atomic::Ordering::Relaxed),
            2,
            "{kind:?}"
        );
    }
}

/// The multi-credential rules hold the caller's provider, which need not
/// be static, only as long as the registry: dropping the registry
/// releases it.
#[test]
fn the_registry_releases_its_provider() {
    let provider = alloc::sync::Arc::new(RustCryptoProvider);
    let mut registry = Registry::new();
    emls_extensions::multi::register(
        &mut registry,
        provider.clone(),
        alloc::sync::Arc::new(Basic),
    );
    assert!(alloc::sync::Arc::strong_count(&provider) > 1);
    drop(registry);
    assert_eq!(alloc::sync::Arc::strong_count(&provider), 1);
}

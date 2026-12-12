//! KeyPackage creation through signing steps, and validation.

extern crate alloc;

use emls::key_package::{
    KeyPackageParams, LifetimePolicy, create_key_package, key_package_ref, validate_key_package,
};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extension, ExtensionType, Extensions, Lifetime,
    ProtocolVersion,
};
use emls::registry::{ExtensionHandler, Registry};
use emls::state::{DEFAULT_MAX_LEAF_LIFETIME, Policy};
use emls::step::{KeySigner, Step, drive};
use emls::tree::{LeafIndex, TreeError};
use emls::{Check, Env, Error};
use emls_crypto::{CryptoProvider, SuiteOps, labeled};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The suite used throughout.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// Parameters for a KeyPackage valid from 1000 to 2000.
fn params(signature_key: Vec<u8>) -> KeyPackageParams {
    KeyPackageParams {
        cipher_suite: SUITE,
        credential: Credential::Basic {
            identity: b"alice".to_vec(),
        },
        signature_key,
        capabilities: Capabilities::default(),
        lifetime: Lifetime {
            not_before: 1000,
            not_after: 2000,
        },
        leaf_extensions: Extensions::default(),
        extensions: Extensions::default(),
    }
}

/// A KeyPackage built through the two signature steps validates, and its
/// reference matches a recomputation; a tampered or expired one does not.
#[test]
fn create_then_validate() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1500,
    };
    let ops: &dyn SuiteOps = RustCryptoProvider.suite(SUITE).unwrap();
    let mut rng = TestRng::new(1);
    let (sk, pk) = ops.signature_key_pair(&mut rng).unwrap();

    let step = create_key_package(&env, &mut rng, params(pk)).unwrap();
    let Step::NeedSignature(first, _) = &step else {
        panic!("the leaf signature comes first")
    };
    assert!(first.content.starts_with(b"\x13MLS 1.0 LeafNodeTBS"));
    let kp = drive(step, &env, &mut rng, &KeySigner { ops, key: &sk }).unwrap();

    let r = validate_key_package(
        &env,
        &kp.key_package,
        Some((kp.key_package.version, SUITE)),
        &Policy::default(),
    )
    .unwrap();
    assert_eq!(r, kp.reference);
    assert_eq!(key_package_ref(ops, &kp.key_package).unwrap(), r);
    assert_ne!(
        kp.key_package.init_key,
        kp.key_package.leaf_node.encryption_key
    );
    assert_eq!(
        ops.kem_public_key(&kp.private.init_key).unwrap(),
        kp.key_package.init_key
    );

    let mut tampered = kp.key_package.clone();
    tampered.extensions.0.push(emls::messages::Extension {
        extension_type: emls::messages::ExtensionType(0xff00),
        extension_data: vec![],
    });
    assert_eq!(
        validate_key_package(&env, &tampered, None, &Policy::default()).unwrap_err(),
        Error::Check(Check::KeyPackageSignature)
    );

    let late = Env { now: 2001, ..env };
    assert_eq!(
        validate_key_package(&late, &kp.key_package, None, &Policy::default()).unwrap_err(),
        Error::Tree(TreeError::Lifetime(emls::tree::LeafIndex(0)))
    );
    validate_key_package(
        &late,
        &kp.key_package,
        None,
        &Policy {
            lifetime: LifetimePolicy::Skip,
            ..Policy::default()
        },
    )
    .unwrap();

    let other_suite = CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256;
    assert_eq!(
        validate_key_package(
            &env,
            &kp.key_package,
            Some((kp.key_package.version, other_suite)),
            &Policy::default()
        )
        .unwrap_err(),
        Error::Check(Check::KeyPackageSuite)
    );
}

/// A signer that returns a wrong signature is caught when the KeyPackage is
/// finished, not by its receivers.
#[test]
fn bad_signer_is_caught() {
    struct Wrong;
    impl emls::step::Signer for Wrong {
        fn sign(&self, _: &[u8]) -> Result<Vec<u8>, emls_crypto::CryptoError> {
            Ok(vec![0; 64])
        }
    }
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1500,
    };
    let ops = RustCryptoProvider.suite(SUITE).unwrap();
    let mut rng = TestRng::new(2);
    let (_, pk) = ops.signature_key_pair(&mut rng).unwrap();
    let step = create_key_package(&env, &mut rng, params(pk)).unwrap();
    assert_eq!(
        drive(step, &env, &mut rng, &Wrong).unwrap_err(),
        Error::Signer
    );
}

/// An add-on KeyPackage extension type.
const ADD_ON: ExtensionType = ExtensionType(0xf0a0);

/// A handler for [`ADD_ON`], which makes the type known to a registry.
#[derive(Debug)]
struct AddOn;

impl ExtensionHandler for AddOn {}

/// One [`ADD_ON`] extension.
fn add_on_extension() -> Extensions {
    Extensions(vec![Extension {
        extension_type: ADD_ON,
        extension_data: vec![1, 2, 3],
    }])
}

/// OpenMLS #2280: RFC 9420 §10 says extensions in a KeyPackage's
/// `extensions` field MUST be listed in its leaf's capabilities. Its
/// creator refuses one that is not, unknown to it or not, before asking for
/// any signature; listed, or of a type RFC 9420 defines, it is accepted.
#[test]
fn key_package_extensions_must_be_in_capabilities() {
    let mut registry = Registry::new();
    let unknown = Registry::new();
    registry.register_extension_handler(ADD_ON, alloc::sync::Arc::new(AddOn));
    let mut rng = TestRng::new(9001);
    let ops: &dyn SuiteOps = RustCryptoProvider.suite(SUITE).unwrap();
    let (sk, pk) = ops.signature_key_pair(&mut rng).unwrap();
    for registry in [&registry, &unknown] {
        let env = Env {
            crypto: &RustCryptoProvider,
            registry,
            now: 1500,
        };
        let unlisted = KeyPackageParams {
            extensions: add_on_extension(),
            ..params(pk.clone())
        };
        assert_eq!(
            create_key_package(&env, &mut rng, unlisted).map(|_| ()),
            Err(Error::Check(Check::UnlistedKeyPackageExtension))
        );
        let listed = KeyPackageParams {
            capabilities: Capabilities {
                extensions: vec![ADD_ON],
                ..Capabilities::default()
            },
            extensions: add_on_extension(),
            ..params(pk.clone())
        };
        let step = create_key_package(&env, &mut rng, listed).unwrap();
        drive(step, &env, &mut rng, &KeySigner { ops, key: &sk }).unwrap();
        // RFC 9420's own types are supported by every client and need not
        // be listed (§7.2).
        let default = KeyPackageParams {
            extensions: Extensions(vec![Extension {
                extension_type: ExtensionType::APPLICATION_ID,
                extension_data: vec![0],
            }]),
            ..params(pk.clone())
        };
        let step = create_key_package(&env, &mut rng, default).unwrap();
        drive(step, &env, &mut rng, &KeySigner { ops, key: &sk }).unwrap();
    }
}

/// A receiver refuses a KeyPackage whose extension of a type it knows is
/// missing from the capabilities, and ignores one of a type it does not
/// know (§10, §13).
#[test]
fn receivers_check_known_key_package_extensions() {
    let mut registry = Registry::new();
    registry.register_extension_handler(ADD_ON, alloc::sync::Arc::new(AddOn));
    let unknown = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1500,
    };
    let ops: &dyn SuiteOps = RustCryptoProvider.suite(SUITE).unwrap();
    let mut rng = TestRng::new(3);
    let (sk, pk) = ops.signature_key_pair(&mut rng).unwrap();
    let listed = KeyPackageParams {
        capabilities: Capabilities {
            extensions: vec![ADD_ON],
            ..Capabilities::default()
        },
        extensions: add_on_extension(),
        ..params(pk)
    };
    let step = create_key_package(&env, &mut rng, listed).unwrap();
    let mut kp = drive(step, &env, &mut rng, &KeySigner { ops, key: &sk })
        .unwrap()
        .key_package;
    // Unlist the type and sign again, as a creator that skips the check
    // would.
    kp.leaf_node.capabilities.extensions.clear();
    let sign = |label: &[u8], tbs: Vec<u8>| {
        ops.sign(&sk, &labeled::sign_content(label, &tbs).unwrap())
            .unwrap()
    };
    kp.leaf_node.signature = sign(b"LeafNodeTBS", kp.leaf_node.tbs(&[], LeafIndex(0)).unwrap());
    kp.signature = sign(b"KeyPackageTBS", kp.tbs().unwrap());

    assert_eq!(
        validate_key_package(&env, &kp, None, &Policy::default()),
        Err(Error::Check(Check::UnlistedKeyPackageExtension))
    );
    let ignoring = Env {
        registry: &unknown,
        ..env
    };
    validate_key_package(&ignoring, &kp, None, &Policy::default())
        .expect("an unknown extension is ignored");
}

/// RFC 9420 §7.2: "Applications MUST define a maximum total lifetime that
/// is acceptable for a LeafNode, and reject any LeafNode where the total
/// lifetime is longer than this duration." A KeyPackage valid for 1000
/// seconds passes a policy bound of 1000 and is refused under a bound of
/// 999 with `TreeError::LifetimeTooLong`, unless the policy skips
/// lifetimes. The default bound admits the default KeyPackage lifetimes
/// of OpenMLS (12 weeks and an hour) and mls-rs (365 days), and refuses
/// an unbounded one.
#[test]
fn total_lifetime_is_bounded() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1500,
    };
    let ops: &dyn SuiteOps = RustCryptoProvider.suite(SUITE).unwrap();
    let mut rng = TestRng::new(7);
    let (sk, pk) = ops.signature_key_pair(&mut rng).unwrap();
    let mut make = |lifetime: Lifetime| {
        let step = create_key_package(
            &env,
            &mut rng,
            KeyPackageParams {
                lifetime,
                ..params(pk.clone())
            },
        )
        .unwrap();
        drive(step, &env, &mut rng, &KeySigner { ops, key: &sk })
            .unwrap()
            .key_package
    };
    let bounded = |max_leaf_lifetime| Policy {
        max_leaf_lifetime,
        ..Policy::default()
    };

    let kp = make(Lifetime {
        not_before: 1000,
        not_after: 2000,
    });
    validate_key_package(&env, &kp, None, &bounded(1000)).unwrap();
    assert_eq!(
        validate_key_package(&env, &kp, None, &bounded(999)).unwrap_err(),
        Error::Tree(TreeError::LifetimeTooLong(emls::tree::LeafIndex(0)))
    );
    let skip = Policy {
        lifetime: LifetimePolicy::Skip,
        ..bounded(999)
    };
    validate_key_package(&env, &kp, None, &skip).unwrap();

    let day = 24 * 60 * 60;
    assert_eq!(
        Policy::default().max_leaf_lifetime,
        DEFAULT_MAX_LEAF_LIFETIME
    );
    for span in [12 * 7 * day + 60 * 60, 365 * day] {
        let kp = make(Lifetime {
            not_before: 1000,
            not_after: 1000 + span,
        });
        validate_key_package(&env, &kp, None, &Policy::default()).unwrap();
    }
    let unbounded = make(Lifetime {
        not_before: 0,
        not_after: u64::MAX,
    });
    assert_eq!(
        validate_key_package(&env, &unbounded, None, &Policy::default()).unwrap_err(),
        Error::Tree(TreeError::LifetimeTooLong(emls::tree::LeafIndex(0)))
    );
}

/// A KeyPackage creator refuses a lifetime every receiver that checks
/// lifetimes will refuse: one that has ended by `env.now`, or one that
/// ends before it begins. One that begins after `env.now` is made, ahead
/// of its time, and so is an unbounded one, whose length is the
/// receivers' policy.
#[test]
fn a_key_package_is_not_made_with_a_lifetime_receivers_refuse() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1500,
    };
    let ops: &dyn SuiteOps = RustCryptoProvider.suite(SUITE).unwrap();
    let mut rng = TestRng::new(8);
    let (sk, pk) = ops.signature_key_pair(&mut rng).unwrap();
    for (not_before, not_after) in [(0, 1499), (1000, 900)] {
        assert_eq!(
            create_key_package(
                &env,
                &mut rng,
                KeyPackageParams {
                    lifetime: Lifetime {
                        not_before,
                        not_after
                    },
                    ..params(pk.clone())
                },
            )
            .map(|_| ())
            .unwrap_err(),
            Error::Tree(TreeError::Lifetime(LeafIndex(0))),
            "{not_before}..{not_after}"
        );
    }
    let unbounded = create_key_package(
        &env,
        &mut rng,
        KeyPackageParams {
            lifetime: Lifetime {
                not_before: 0,
                not_after: u64::MAX,
            },
            ..params(pk.clone())
        },
    )
    .unwrap();
    drive(unbounded, &env, &mut rng, &KeySigner { ops, key: &sk })
        .expect("an unbounded KeyPackage is made");
    let later = create_key_package(
        &env,
        &mut rng,
        KeyPackageParams {
            lifetime: Lifetime {
                not_before: 2000,
                not_after: 3000,
            },
            ..params(pk)
        },
    )
    .unwrap();
    drive(later, &env, &mut rng, &KeySigner { ops, key: &sk })
        .expect("a KeyPackage valid from later is made");
}

/// RFC 9420 §7.2: "the credential type used in the LeafNode MUST be
/// included in the credentials field of the capabilities field." A
/// KeyPackage whose leaf, signed again as a creator that skips the check
/// would sign it, no longer lists its own basic credential type is
/// refused with `TreeError::CredentialType`: a lone leaf has no other
/// leaves whose types would catch it.
#[test]
fn a_leaf_lists_its_own_credential_type() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1500,
    };
    let ops: &dyn SuiteOps = RustCryptoProvider
        .suite(SUITE)
        .expect("the backend implements the mandatory-to-implement suite");
    let mut rng = TestRng::new(4);
    let (sk, pk) = ops.signature_key_pair(&mut rng).expect("key generation");
    let step = create_key_package(&env, &mut rng, params(pk)).expect("KeyPackage starts");
    let mut kp = drive(step, &env, &mut rng, &KeySigner { ops, key: &sk })
        .expect("KeyPackage completes")
        .key_package;
    validate_key_package(&env, &kp, None, &Policy::default())
        .expect("the KeyPackage as created is valid");
    kp.leaf_node.capabilities.credentials.clear();
    let sign = |label: &[u8], tbs: Vec<u8>| {
        ops.sign(
            &sk,
            &labeled::sign_content(label, &tbs).expect("the content encodes"),
        )
        .expect("signs")
    };
    kp.leaf_node.signature = sign(
        b"LeafNodeTBS",
        kp.leaf_node
            .tbs(&[], LeafIndex(0))
            .expect("the leaf encodes"),
    );
    kp.signature = sign(b"KeyPackageTBS", kp.tbs().expect("the KeyPackage encodes"));
    assert_eq!(
        validate_key_package(&env, &kp, None, &Policy::default()),
        Err(Error::Tree(TreeError::CredentialType(
            emls::tree::LeafIndex(0)
        )))
    );
}

/// emls speaks MLS 1.0 only (RFC 9420 §6), so a KeyPackage of another
/// version, correctly signed, is refused with [`Check::KeyPackageSuite`]
/// even when no group version is given to compare it with (§10.1:
/// "Verify that the cipher suite and protocol version of the KeyPackage
/// match those in the GroupContext").
#[test]
fn a_key_package_of_another_version_is_refused() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1500,
    };
    let ops: &dyn SuiteOps = RustCryptoProvider.suite(SUITE).unwrap();
    let mut rng = TestRng::new(5);
    let (sk, pk) = ops.signature_key_pair(&mut rng).unwrap();
    let step = create_key_package(&env, &mut rng, params(pk)).unwrap();
    let mut kp = drive(step, &env, &mut rng, &KeySigner { ops, key: &sk })
        .unwrap()
        .key_package;
    kp.version = ProtocolVersion(2);
    kp.signature = ops
        .sign(
            &sk,
            &labeled::sign_content(b"KeyPackageTBS", &kp.tbs().unwrap()).unwrap(),
        )
        .unwrap();
    assert_eq!(
        validate_key_package(&env, &kp, None, &Policy::default()),
        Err(Error::Check(Check::KeyPackageSuite))
    );
}

/// RFC 9420 §13.4: "Any field containing a list of extensions MUST NOT
/// have more than one extension of any given type." A KeyPackage whose
/// extensions list a type twice is refused with
/// `Check::DuplicateExtension`, and one whose leaf's extensions do with
/// `TreeError::DuplicateExtension`: by its creator, which validates what
/// it signed, and by a receiver given one re-signed by a creator that
/// skips the check. The same KeyPackage with each type once is valid.
#[test]
fn an_extension_type_listed_twice_is_refused() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1500,
    };
    let ops: &dyn SuiteOps = RustCryptoProvider.suite(SUITE).unwrap();
    let mut rng = TestRng::new(12);
    let (sk, pk) = ops.signature_key_pair(&mut rng).unwrap();
    let signer = KeySigner { ops, key: &sk };
    let custom = ExtensionType(0xff01);
    let once = Extensions(vec![Extension {
        extension_type: custom,
        extension_data: vec![1],
    }]);
    let mut twice = once.clone();
    twice.0.push(Extension {
        extension_type: custom,
        extension_data: vec![2],
    });
    let with = |leaf_extensions: &Extensions, extensions: &Extensions| KeyPackageParams {
        capabilities: Capabilities {
            extensions: vec![custom],
            ..Capabilities::default()
        },
        leaf_extensions: leaf_extensions.clone(),
        extensions: extensions.clone(),
        ..params(pk.clone())
    };
    let mut create = |p: KeyPackageParams| {
        let step = create_key_package(&env, &mut rng, p).expect("starts");
        drive(step, &env, &mut rng, &signer).map(|kp| kp.key_package)
    };
    let duplicate_kp = Error::Check(Check::DuplicateExtension);
    let duplicate_leaf = Error::Tree(TreeError::DuplicateExtension(emls::tree::LeafIndex(0)));
    assert_eq!(create(with(&once, &twice)).unwrap_err(), duplicate_kp);
    assert_eq!(create(with(&twice, &once)).unwrap_err(), duplicate_leaf);
    let valid = create(with(&once, &once)).expect("each type once");

    let sign = |label: &[u8], tbs: Vec<u8>| {
        ops.sign(&sk, &labeled::sign_content(label, &tbs).unwrap())
            .unwrap()
    };
    let receive = |kp: &emls::messages::KeyPackage| {
        validate_key_package(&env, kp, None, &Policy::default()).map(|_| ())
    };
    receive(&valid).expect("each type once");
    let mut kp = valid.clone();
    kp.extensions = twice.clone();
    kp.signature = sign(b"KeyPackageTBS", kp.tbs().unwrap());
    assert_eq!(receive(&kp).unwrap_err(), duplicate_kp);
    let mut kp = valid;
    kp.leaf_node.extensions = twice;
    kp.leaf_node.signature = sign(b"LeafNodeTBS", kp.leaf_node.tbs(&[], LeafIndex(0)).unwrap());
    kp.signature = sign(b"KeyPackageTBS", kp.tbs().unwrap());
    assert_eq!(receive(&kp).unwrap_err(), duplicate_leaf);
}

/// A KeyPackage whose init key or leaf encryption key cannot be
/// encrypted to (RFC 9180 §7.1.4), correctly signed, is refused on
/// receipt: X25519's all-zero point, of small order, and a key of the
/// wrong length. Caching it would fail every later commit that adds it.
#[test]
fn a_key_package_with_an_unusable_key_is_refused() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1500,
    };
    let ops: &dyn SuiteOps = RustCryptoProvider.suite(SUITE).unwrap();
    let mut rng = TestRng::new(6);
    let (sk, pk) = ops.signature_key_pair(&mut rng).unwrap();
    let step = create_key_package(&env, &mut rng, params(pk)).unwrap();
    let valid = drive(step, &env, &mut rng, &KeySigner { ops, key: &sk })
        .unwrap()
        .key_package;
    let resign = |kp: &mut emls::messages::KeyPackage| {
        kp.signature = ops
            .sign(
                &sk,
                &labeled::sign_content(b"KeyPackageTBS", &kp.tbs().unwrap()).unwrap(),
            )
            .unwrap();
    };
    for bad in [vec![0; 32], vec![9; 31]] {
        let mut kp = valid.clone();
        kp.init_key = bad.clone();
        resign(&mut kp);
        assert_eq!(
            validate_key_package(&env, &kp, None, &Policy::default()),
            Err(Error::Check(Check::UnusableKey))
        );

        let mut kp = valid.clone();
        kp.leaf_node.encryption_key = bad;
        let tbs = kp.leaf_node.tbs(b"", LeafIndex(0)).unwrap();
        kp.leaf_node.signature = ops
            .sign(&sk, &labeled::sign_content(b"LeafNodeTBS", &tbs).unwrap())
            .unwrap();
        resign(&mut kp);
        assert_eq!(
            validate_key_package(&env, &kp, None, &Policy::default()),
            Err(Error::Tree(TreeError::UnusableEncryptionKey(LeafIndex(0))))
        );
    }
    assert!(validate_key_package(&env, &valid, None, &Policy::default()).is_ok());
}

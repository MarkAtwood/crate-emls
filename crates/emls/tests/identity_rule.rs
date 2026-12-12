//! The identity rule of `Registry::new` (RFC 9420 §5.3.1): a leaf that
//! replaces a member's leaf must name the same member, unless the
//! application allows identity changes. Update, commit-path and resync
//! scenarios are in `update_proposals.rs` and `member_round_trip.rs`;
//! these tests judge leaves directly, for the cases no group can reach
//! without an add-on credential type.

extern crate alloc;

mod common;

use common::{create, credential};
use emls::messages::{Certificate, Credential, CredentialType, Extensions, LeafNode};
use emls::registry::{ExtensionHandler, LeafCheck, LeafOrigin, Registry};
use emls::{Check, Env, Error};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// An add-on credential type, with no meaning beyond these tests.
const BADGE: CredentialType = CredentialType(0xf0b0);

/// The check of an Update's leaf, which the successor checks are given.
const CHECK: LeafCheck<'static> = LeafCheck {
    origin: LeafOrigin::Update,
    now: 1,
    extensions: None,
};

/// Vouches for a basic credential replaced by a [`BADGE`] credential,
/// and for nothing else.
#[derive(Debug)]
struct BadgeUpgrade;

impl ExtensionHandler for BadgeUpgrade {
    fn accepts_credential_type_change(&self, old: &LeafNode, new: &LeafNode) -> bool {
        old.credential.credential_type() == CredentialType::BASIC
            && new.credential.credential_type() == BADGE
    }
}

/// A real leaf, Alice's in a group she created.
fn leaf() -> LeafNode {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let alice = create(
        &env,
        &mut TestRng::new(7),
        b"identity",
        "alice",
        Extensions::default(),
    );
    alice
        .group
        .state()
        .tree()
        .leaf(alice.group.own_leaf())
        .expect("Alice's leaf")
        .clone()
}

/// `old` with its credential replaced by `credential` and a fresh
/// encryption key.
fn successor(old: &LeafNode, credential: Credential) -> LeafNode {
    let mut new = old.clone();
    new.credential = credential;
    new.encryption_key = vec![0x5a; old.encryption_key.len()];
    new
}

/// An x509 credential holding one certificate, `der`.
fn x509(der: &[u8]) -> Credential {
    Credential::X509 {
        certificates: vec![Certificate {
            cert_data: der.to_vec(),
        }],
    }
}

/// A [`BADGE`] credential.
fn badge() -> Credential {
    Credential::Other {
        credential_type: BADGE,
        body: b"alice".to_vec(),
    }
}

/// By default, and from `Registry::default`, a basic credential keeps its
/// identity and its type: fresh keys under the same name are accepted, a
/// rename or a change to another type is refused.
#[test]
fn the_default_keeps_a_basic_identity() {
    let old = leaf();
    for registry in [Registry::new(), Registry::default()] {
        assert_eq!(
            registry.validate_successor(&old, &successor(&old, credential("alice")), &CHECK),
            Ok(())
        );
        for new in [credential("mallory"), x509(b"alice"), badge()] {
            assert_eq!(
                registry.validate_successor(&old, &successor(&old, new.clone()), &CHECK),
                Err(Error::Check(Check::IdentityChanged)),
                "{new:?}"
            );
        }
    }
}

/// A change of credential type passes only where a registered handler
/// vouches for it.
#[test]
fn a_type_change_needs_a_handler_that_vouches_for_it() {
    let old = leaf();
    let mut registry = Registry::new();
    registry.register_credential_handler(BADGE, alloc::sync::Arc::new(BadgeUpgrade));
    assert_eq!(
        registry.validate_successor(&old, &successor(&old, badge()), &CHECK),
        Ok(())
    );
    assert_eq!(
        registry.validate_successor(&old, &successor(&old, x509(b"alice")), &CHECK),
        Err(Error::Check(Check::IdentityChanged)),
        "the handler vouches for its own type only"
    );
    let badged = successor(&old, badge());
    assert_eq!(
        registry.validate_successor(&badged, &successor(&badged, credential("alice")), &CHECK),
        Err(Error::Check(Check::IdentityChanged)),
        "nor for a change back"
    );
}

/// A same-type change of a credential other than basic is its credential
/// handler's to judge; with none registered for the type, nothing checks
/// the new credential, so only the same credential is accepted. Without
/// this, anyone with a GroupInfo could resync over an x509 member's leaf
/// with any bytes as a certificate.
#[test]
fn a_same_type_change_needs_a_credential_handler() {
    let certified = successor(&leaf(), x509(b"one"));
    let same = successor(&certified, x509(b"one"));
    let other = successor(&certified, x509(b"two"));
    let unhandled = Registry::new();
    assert_eq!(
        unhandled.validate_successor(&certified, &same, &CHECK),
        Ok(())
    );
    assert_eq!(
        unhandled.validate_successor(&certified, &other, &CHECK),
        Err(Error::Check(Check::IdentityChanged))
    );
    let mut handled = Registry::new();
    handled.register_credential_handler(CredentialType::X509, alloc::sync::Arc::new(BadgeUpgrade));
    assert_eq!(
        handled.validate_successor(&certified, &other, &CHECK),
        Ok(())
    );
}

/// `allow_identity_changes` lifts the rule: any rename or type change is
/// accepted.
#[test]
fn identity_changes_can_be_allowed() {
    let old = leaf();
    let mut registry = Registry::new();
    registry.allow_identity_changes();
    for new in [credential("mallory"), x509(b"alice"), badge()] {
        assert_eq!(
            registry.validate_successor(&old, &successor(&old, new.clone()), &CHECK),
            Ok(()),
            "{new:?}"
        );
    }
}

//! Draft-02 targeted messages between emls and OpenMLS 0.10, which
//! implements draft-ietf-mls-targeted-messages-02 behind its
//! `targeted-messages-draft` feature: an OpenMLS member and an emls
//! member share a group, and each opens the other's targeted messages
//! with the sender, application data, authenticated data and padding that
//! were sent. emls also opens an OpenMLS message from a past epoch it
//! keeps; OpenMLS opens only messages of its current epoch, so the
//! reverse is not tried.
//!
//! OpenMLS stamps KeyPackage lifetimes from its own clock, so the emls side
//! skips lifetime checks here rather than read a clock itself.

use emls::Env;
use emls::group::{Group, JoinInput, NoPsks};
use emls::key_package::{KeyPackageParams, LifetimePolicy, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls_codec::Encode;
use emls_crypto::{CryptoProvider as _, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_targeted::{open_in_group, seal_in_group};
use emls_test_vectors::TestRng;
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage, LeafNodeIndex,
    MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY, MlsGroup, MlsGroupCreateConfig, MlsMessageBodyIn,
    MlsMessageIn, MlsMessageOut, OpenMlsProvider, TargetedMessageIn,
};
use openmls::treesync::LeafNodeParameters;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tls_codec::{Deserialize as _, Serialize as _};

/// The cipher suite both sides use (RFC 9420 §17.1 suite 1).
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The OpenMLS name of [`SUITE`].
const OPENMLS_SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// A lifetime that never expires, so OpenMLS's clock always falls inside it.
const FOREVER: Lifetime = Lifetime {
    not_before: 0,
    not_after: u64::MAX,
};

/// The zero bytes OpenMLS pads its targeted messages with: its group's
/// padding size.
const OPENMLS_PADDING: usize = 32;

/// The emls suite operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// The OpenMLS member, Alice, at leaf 0: her provider, signer and group.
struct Alice {
    /// Crypto, randomness and storage.
    provider: OpenMlsRustCrypto,
    /// The signature key pair.
    signer: SignatureKeyPair,
    /// The group she created.
    group: MlsGroup,
}

impl Alice {
    /// Alice and the group she creates, padding targeted messages by
    /// [`OPENMLS_PADDING`].
    fn new() -> Self {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(OPENMLS_SUITE.signature_algorithm()).expect("keys");
        signer.store(provider.storage()).expect("stores");
        let credential = CredentialWithKey {
            credential: BasicCredential::new(b"alice".to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(OPENMLS_SUITE)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .padding_size(OPENMLS_PADDING)
            .build();
        let group =
            MlsGroup::new(&provider, &signer, &config, credential).expect("OpenMLS creates");
        Self {
            provider,
            signer,
            group,
        }
    }

    /// Adds the member whose KeyPackage is `key_package`, merges, and
    /// returns the Welcome as an emls message.
    fn add(&mut self, key_package: &KeyPackage) -> MlsMessage {
        let (_, welcome, _) = self
            .group
            .add_members(
                &self.provider,
                &self.signer,
                std::slice::from_ref(key_package),
            )
            .expect("OpenMLS adds");
        self.group
            .merge_pending_commit(&self.provider)
            .expect("merges");
        to_emls(&welcome)
    }

    /// Commits a self-update with a path, merges, and returns the commit.
    fn self_update(&mut self) -> MlsMessage {
        let bundle = self
            .group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .expect("OpenMLS commits");
        self.group
            .merge_pending_commit(&self.provider)
            .expect("merges");
        to_emls(bundle.commit())
    }

    /// Sends `data` with `aad` to the member at `recipient`, as the bytes
    /// the wire carries.
    fn send_targeted(&mut self, recipient: u32, aad: &[u8], data: &[u8]) -> Vec<u8> {
        self.group.set_aad(aad.to_vec());
        self.group
            .create_targeted_message(
                &self.provider,
                &self.signer,
                LeafNodeIndex::new(recipient),
                data,
            )
            .expect("OpenMLS creates a targeted message")
            .tls_serialize_detached()
            .expect("OpenMLS encodes")
    }

    /// Opens targeted message `bytes`, returning the sender's leaf, the
    /// application data and the authenticated data.
    fn open_targeted(&self, bytes: &[u8]) -> (u32, Vec<u8>, Vec<u8>) {
        let message = targeted(bytes);
        let opened = self
            .group
            .process_targeted_message(&self.provider, &message)
            .expect("OpenMLS opens");
        (
            opened.sender_leaf_index().u32(),
            opened.application_data().to_vec(),
            opened.authenticated_data().to_vec(),
        )
    }
}

/// Decodes targeted message `bytes` as OpenMLS receives them.
fn targeted(bytes: &[u8]) -> TargetedMessageIn {
    let MlsMessageBodyIn::TargetedMessage(message) = MlsMessageIn::tls_deserialize_exact(bytes)
        .expect("OpenMLS decodes")
        .extract()
    else {
        panic!("expected a targeted message")
    };
    message
}

/// Converts an OpenMLS message to emls by its encoding.
fn to_emls(m: &MlsMessageOut) -> MlsMessage {
    emls_codec::decode_exact(&m.tls_serialize_detached().expect("OpenMLS encodes"))
        .expect("emls decodes OpenMLS's encoding")
}

/// The emls member, Bob: his signature key and, once he joins, his group.
struct Bob {
    /// The signature key.
    sig: SignaturePrivateKey,
    /// The KeyPackage he joins with.
    key_package: NewKeyPackage,
}

impl Bob {
    /// Bob with a KeyPackage.
    fn new(env: &Env<'_>, rng: &mut TestRng) -> Self {
        let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
        let step = create_key_package(
            env,
            rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential: Credential::Basic {
                    identity: b"bob".to_vec(),
                },
                signature_key: public,
                capabilities: Capabilities::default(),
                lifetime: FOREVER,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("starts");
        let key_package = drive(
            step,
            env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &sig,
            },
        )
        .expect("creates a KeyPackage");
        Self { sig, key_package }
    }

    /// Bob's KeyPackage as OpenMLS validates it.
    fn openmls_key_package(&self, provider: &OpenMlsRustCrypto) -> KeyPackage {
        let message = MlsMessage {
            version: emls::messages::ProtocolVersion::MLS10,
            body: MlsMessageBody::KeyPackage(self.key_package.key_package.clone()),
        };
        let MlsMessageBodyIn::KeyPackage(kp) =
            MlsMessageIn::tls_deserialize_exact(message.to_bytes().expect("encodes"))
                .expect("OpenMLS decodes")
                .extract()
        else {
            panic!("expected a KeyPackage")
        };
        kp.validate(provider.crypto(), openmls::prelude::ProtocolVersion::Mls10)
            .expect("OpenMLS accepts the KeyPackage")
    }

    /// Joins from `welcome`, skipping lifetime checks.
    fn join(&self, env: &Env<'_>, welcome: &MlsMessage) -> Group {
        let MlsMessageBody::Welcome(w) = &welcome.body else {
            panic!("expected a Welcome")
        };
        Group::join(
            env,
            w,
            JoinInput {
                key_package: &self.key_package.key_package,
                private: &self.key_package.private,
                ratchet_tree: None,
                policy: Policy {
                    lifetime: LifetimePolicy::Skip,
                    ..Policy::default()
                },
            },
            &NoPsks,
        )
        .expect("emls joins")
        .group
    }

    /// Sends `data` with `aad` and `padding` from `group` to the member at
    /// `recipient`, as the bytes the wire carries.
    #[allow(clippy::too_many_arguments, reason = "seal_in_group's inputs")]
    fn send_targeted(
        &self,
        env: &Env<'_>,
        rng: &mut TestRng,
        group: &Group,
        recipient: u32,
        aad: &[u8],
        data: &[u8],
        padding: usize,
    ) -> Vec<u8> {
        let unsigned = seal_in_group(
            env,
            group,
            LeafIndex(recipient),
            aad.to_vec(),
            data,
            padding,
            rng,
        )
        .expect("seals");
        let signature = ops()
            .sign(&self.sig, unsigned.signature_content())
            .expect("signs");
        unsigned
            .finish(ops(), signature)
            .expect("finishes")
            .to_bytes()
            .expect("encodes")
    }
}

/// Decodes targeted message `bytes` as emls receives them.
fn decode(registry: &Registry, bytes: &[u8]) -> MlsMessage {
    registry.decode(bytes).expect("emls decodes the MLSMessage")
}

/// Each side opens the other's targeted messages, with and without
/// authenticated data and padding, and their encodings round-trip
/// through the other's decoder byte for byte. Neither opens a message
/// meant for the other recipient leaf.
#[test]
fn targeted_messages_both_ways() {
    let mut registry = Registry::new();
    emls_targeted::register(&mut registry);
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(40);
    let mut alice = Alice::new();
    let bob = Bob::new(&env, rng);
    let welcome = alice.add(&bob.openmls_key_package(&alice.provider));
    let group = bob.join(&env, &welcome);
    assert_eq!(group.own_leaf(), LeafIndex(1));

    for (aad, data) in [(&b""[..], &b"to bob"[..]), (b"request-id=42", b"")] {
        let bytes = alice.send_targeted(1, aad, data);
        let message = decode(&registry, &bytes);
        assert_eq!(message.to_bytes().expect("encodes"), bytes, "re-encodes");
        let opened = open_in_group(&env, &group, &message).expect("emls opens OpenMLS's");
        assert_eq!(opened.sender_leaf_index.0, 0);
        assert_eq!(opened.application_data, data);
        assert_eq!(opened.authenticated_data, aad);
        assert_eq!(opened.padding, OPENMLS_PADDING);
    }

    for (aad, data, padding) in [
        (&b""[..], &b"to alice"[..], 0),
        (b"request-id=43", b"padded", 100),
    ] {
        let bytes = bob.send_targeted(&env, rng, &group, 0, aad, data, padding);
        let reencoded = MlsMessageIn::tls_deserialize_exact(&bytes)
            .expect("OpenMLS decodes")
            .tls_serialize_detached()
            .expect("OpenMLS encodes");
        assert_eq!(reencoded, bytes, "re-encodes");
        assert_eq!(
            alice.open_targeted(&bytes),
            (1, data.to_vec(), aad.to_vec()),
            "OpenMLS opens emls's"
        );
    }

    // A message for Bob does not open for Alice, nor one for Alice for Bob.
    let to_bob = alice.send_targeted(1, b"", b"for bob");
    let message = targeted(&to_bob);
    assert!(
        alice
            .group
            .process_targeted_message(&alice.provider, &message)
            .is_err()
    );
    let to_alice = bob.send_targeted(&env, rng, &group, 0, b"", b"for alice", 0);
    assert!(open_in_group(&env, &group, &decode(&registry, &to_alice)).is_err());
}

/// emls opens an OpenMLS targeted message from an epoch the group has
/// since left by Alice's commit, while it keeps that epoch, with that
/// epoch's secrets and sender key; messages of the new epoch open both
/// ways.
#[test]
fn emls_opens_openmls_messages_from_kept_past_epochs() {
    let mut registry = Registry::new();
    emls_targeted::register(&mut registry);
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(41);
    let mut alice = Alice::new();
    let bob = Bob::new(&env, rng);
    let welcome = alice.add(&bob.openmls_key_package(&alice.provider));
    let mut group = bob.join(&env, &welcome);

    let earlier = decode(&registry, &alice.send_targeted(1, b"ad", b"before"));
    let epoch = group.state().epoch();
    let commit = alice.self_update();
    let _ = group
        .process(&env, &commit, &NoPsks)
        .expect("emls follows OpenMLS's commit");
    assert_eq!(group.state().epoch(), epoch + 1);

    let opened = open_in_group(&env, &group, &earlier).expect("a kept past epoch");
    assert_eq!(
        (opened.sender_leaf_index.0, opened.application_data.as_slice()),
        (0, &b"before"[..])
    );
    // And a message of the new epoch, both ways.
    let now = decode(&registry, &alice.send_targeted(1, b"", b"after"));
    assert_eq!(
        open_in_group(&env, &group, &now)
            .expect("the current epoch")
            .application_data,
        b"after"
    );
    let reply = bob.send_targeted(&env, rng, &group, 0, b"", b"reply", 8);
    assert_eq!(alice.open_targeted(&reply).1, b"reply");
}

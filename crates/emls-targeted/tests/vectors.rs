//! Targeted-message known-answer vectors, and negative cases derived from
//! them: each vector opens to its application data with the recipient's
//! key, and any change to the message, or reading it as another member,
//! epoch or group, is refused.
//!
//! Two sets: draft-01 messages, written for OpenMLS (copied from its
//! `test_vectors/targeted-messages.json`), which open as
//! [`Revision::Draft01`] and not as draft-02; and the vectors of
//! draft-ietf-mls-targeted-messages-02's Appendix A (transcribed from the
//! draft's text into `draft-02-vectors.json`), which open as
//! [`Revision::Draft02`] and not as draft-01. Each message decodes and
//! re-encodes to the same bytes.

use emls::error::Check;
use emls::messages::{LeafNode, MlsMessage, MlsMessageBody};
use emls::registry::Registry;
use emls::tree::LeafIndex;
use emls_codec::Encode;
use emls_crypto::{CryptoProvider, HpkePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_targeted::{Revision, TargetedKeys, TargetedMessage, WIRE_FORMAT, open_revision};
use emls_test_vectors::Hex;
use serde::Deserialize;

/// One vector.
#[derive(Deserialize)]
struct Vector {
    /// The cipher suite.
    cipher_suite: u16,
    /// The group's ID.
    group_id: Hex,
    /// The epoch.
    epoch: u64,
    /// The epoch's exporter secret.
    exporter_secret: Hex,
    /// The sender's leaf index.
    sender_leaf_index: u32,
    /// The sender's encoded LeafNode.
    sender_leaf_node: Hex,
    /// The recipient's leaf index.
    recipient_leaf_index: u32,
    /// The recipient's leaf encryption private key.
    recipient_encryption_priv: Hex,
    /// The authenticated data.
    authenticated_data: Hex,
    /// The application data.
    application_data: Hex,
    /// The padding length.
    padding_length: usize,
    /// The encoded MLSMessage.
    targeted_message: Hex,
}

/// Both revisions, each with the other.
const REVISIONS: [(Revision, Revision); 2] = [
    (Revision::Draft01, Revision::Draft02),
    (Revision::Draft02, Revision::Draft01),
];

/// The parsed vectors of `revision` and their suite's operations.
fn vectors(revision: Revision) -> Vec<(Vector, &'static dyn SuiteOps)> {
    let text = match revision {
        Revision::Draft01 => include_str!("targeted-messages.json"),
        Revision::Draft02 => include_str!("draft-02-vectors.json"),
        other => panic!("no vectors for {other:?}"),
    };
    let vectors: Vec<Vector> = serde_json::from_str(text).expect("the vector file parses");
    assert!(!vectors.is_empty());
    vectors
        .into_iter()
        .map(|v| {
            let ops = RustCryptoProvider
                .suite(emls::messages::CipherSuite(v.cipher_suite))
                .expect("the vector's suite is implemented");
            (v, ops)
        })
        .collect()
}

/// The vector's message, decoded through the registry as an MLSMessage.
fn message(v: &Vector) -> TargetedMessage {
    let mut registry = Registry::new();
    emls_targeted::register(&mut registry);
    let m: MlsMessage = registry
        .decode(&v.targeted_message.0)
        .expect("the MLSMessage decodes");
    let MlsMessageBody::Other { wire_format, body } = m.body else {
        panic!("an add-on wire format")
    };
    assert_eq!(wire_format, WIRE_FORMAT);
    emls_codec::decode_exact(&body).expect("the TargetedMessage decodes")
}

/// Opens `m` as a message of `revision`, as the vector's recipient with
/// `keys`.
fn open_as(
    revision: Revision,
    v: &Vector,
    ops: &dyn SuiteOps,
    keys: &TargetedKeys,
    recipient: u32,
    m: &TargetedMessage,
) -> emls::Result<emls_targeted::Opened> {
    let sender: LeafNode =
        emls_codec::decode_exact(&v.sender_leaf_node.0).expect("the leaf decodes");
    let private = HpkePrivateKey::from(v.recipient_encryption_priv.0.clone());
    open_revision(
        revision,
        ops,
        keys,
        LeafIndex(recipient),
        &private,
        m,
        |leaf| (leaf == LeafIndex(v.sender_leaf_index)).then(|| sender.signature_key.clone()),
    )
}

/// The vector's epoch keys.
fn keys(v: &Vector, ops: &dyn SuiteOps) -> TargetedKeys {
    TargetedKeys::from_exporter_secret(ops, &v.group_id.0, v.epoch, &v.exporter_secret.0)
        .expect("derives")
}

/// Every vector opens as its revision to its sender, application data,
/// authenticated data and padding. As the other revision its signature
/// still verifies, but HPKE does not open it: the revisions differ only in
/// the HPKE info and AAD.
#[test]
fn vectors_open() {
    for (revision, other) in REVISIONS {
        for (v, ops) in vectors(revision) {
            let opened = open_as(
                revision,
                &v,
                ops,
                &keys(&v, ops),
                v.recipient_leaf_index,
                &message(&v),
            )
            .expect("the vector opens");
            assert_eq!(opened.sender_leaf_index, LeafIndex(v.sender_leaf_index));
            assert_eq!(opened.application_data, v.application_data.0);
            assert_eq!(opened.authenticated_data, v.authenticated_data.0);
            assert_eq!(opened.padding, v.padding_length);

            let err = open_as(
                other,
                &v,
                ops,
                &keys(&v, ops),
                v.recipient_leaf_index,
                &message(&v),
            )
            .expect_err("a message of one revision is not of the other");
            assert_eq!(err, emls::Error::Crypto(emls_crypto::CryptoError::HpkeOpen));
        }
    }
}

/// The draft-02 vectors open through [`emls_targeted::open`], which reads
/// the revision the crate sends.
#[test]
fn open_reads_draft_02() {
    for (v, ops) in vectors(Revision::Draft02) {
        let sender: LeafNode = emls_codec::decode_exact(&v.sender_leaf_node.0).expect("decodes");
        let private = HpkePrivateKey::from(v.recipient_encryption_priv.0.clone());
        let opened = emls_targeted::open(
            ops,
            &keys(&v, ops),
            LeafIndex(v.recipient_leaf_index),
            &private,
            &message(&v),
            |_| Some(sender.signature_key.clone()),
        )
        .expect("a draft-02 vector opens");
        assert_eq!(opened.application_data, v.application_data.0);
    }
}

/// Every vector's message decodes and encodes again to the same bytes,
/// as a `TargetedMessage` and as the `MLSMessage` carrying it.
#[test]
fn vectors_re_encode() {
    for (revision, _) in REVISIONS {
        for (v, _) in vectors(revision) {
            let mut registry = Registry::new();
            emls_targeted::register(&mut registry);
            let m: MlsMessage = registry
                .decode(&v.targeted_message.0)
                .expect("the MLSMessage decodes");
            assert_eq!(
                m.to_bytes().expect("encodes"),
                v.targeted_message.0,
                "the MLSMessage"
            );
            let MlsMessageBody::Other { body, .. } = &m.body else {
                panic!("an add-on wire format")
            };
            assert_eq!(
                message(&v).to_bytes().expect("encodes"),
                *body,
                "the TargetedMessage"
            );
        }
    }
}

/// Changing the ciphertext, the sender auth data or the authenticated
/// data, or reading the message as another recipient, in another epoch or
/// group, or with another sender's key, is refused.
#[test]
fn altered_vectors_are_refused() {
    for (revision, _) in REVISIONS {
        for (v, ops) in vectors(revision) {
            altered_vector_is_refused(revision, &v, ops);
        }
    }
}

/// [`altered_vectors_are_refused`] for one vector.
fn altered_vector_is_refused(revision: Revision, v: &Vector, ops: &dyn SuiteOps) {
    let k = keys(v, ops);
    let original = message(v);
    let refused = |m: &TargetedMessage, k: &TargetedKeys, recipient: u32| {
        open_as(revision, v, ops, k, recipient, m).is_err()
    };
    let mut m = original.clone();
    m.ciphertext[0] ^= 0xff;
    assert!(
        refused(&m, &k, v.recipient_leaf_index),
        "tampered ciphertext"
    );
    let mut m = original.clone();
    m.encrypted_sender_auth_data[0] ^= 0xff;
    assert!(
        refused(&m, &k, v.recipient_leaf_index),
        "tampered sender auth data"
    );
    let mut m = original.clone();
    m.authenticated_data.push(0);
    assert!(
        refused(&m, &k, v.recipient_leaf_index),
        "changed authenticated data"
    );
    let mut m = original.clone();
    m.recipient_leaf_index += 1;
    assert!(
        refused(&m, &k, v.recipient_leaf_index + 1),
        "another recipient"
    );
    assert!(matches!(
        open_as(revision, v, ops, &k, v.recipient_leaf_index + 1, &original),
        Err(emls::Error::Check(Check::AddOnRule(reason)))
            if reason == "a targeted message for another member"
    ));

    let other_epoch =
        TargetedKeys::from_exporter_secret(ops, &v.group_id.0, v.epoch + 1, &v.exporter_secret.0)
            .expect("derives");
    assert!(matches!(
        open_as(
            revision,
            v,
            ops,
            &other_epoch,
            v.recipient_leaf_index,
            &original
        ),
        Err(emls::Error::Check(Check::PastEpoch))
    ));
    let other_group =
        TargetedKeys::from_exporter_secret(ops, b"other", v.epoch, &v.exporter_secret.0)
            .expect("derives");
    assert!(matches!(
        open_as(
            revision,
            v,
            ops,
            &other_group,
            v.recipient_leaf_index,
            &original
        ),
        Err(emls::Error::Check(Check::GroupId))
    ));
    let mut secret = v.exporter_secret.0.clone();
    secret[0] ^= 1;
    let wrong_secret =
        TargetedKeys::from_exporter_secret(ops, &v.group_id.0, v.epoch, &secret).expect("derives");
    assert!(
        refused(&original, &wrong_secret, v.recipient_leaf_index),
        "another epoch's secrets"
    );

    let private = HpkePrivateKey::from(v.recipient_encryption_priv.0.clone());
    let err = open_revision(
        revision,
        ops,
        &k,
        LeafIndex(v.recipient_leaf_index),
        &private,
        &original,
        |_| None,
    )
    .expect_err("no sender");
    assert_eq!(err, emls::Error::Check(Check::SenderLeaf));
}

//! The MLS WG `messages.json` vectors: every structure decodes and
//! re-encodes to exactly its input bytes.

use emls::messages::{
    Commit, Extensions, GroupSecrets, KeyPackage, LeafNode, MlsMessage, MlsMessageBody,
    PreSharedKeyId, RatchetTree, ReInit, WireFormat,
};
use emls::tree::LeafIndex;
use emls_codec::read::decode_from_read;
use emls_codec::{Decode, DecodeErrorKind, Encode, decode_exact};
use emls_test_vectors::{Messages, load};

/// Decodes `bytes` as a `T`, re-encodes it, and returns the value.
fn round_trip<T: Decode + Encode>(what: &str, i: usize, bytes: &[u8]) -> T {
    let value: T = decode_exact(bytes).unwrap_or_else(|e| panic!("case {i} {what}: {e}"));
    assert_eq!(
        value
            .to_bytes()
            .expect("a decoded value is within the encoding limits"),
        bytes,
        "case {i} {what} re-encodes differently"
    );
    value
}

/// Every structure in every case round-trips, and each `MLSMessage` has the
/// wire format its field name says.
#[test]
fn messages_json() {
    let cases: Vec<Messages> = load("messages.json");
    assert_eq!(cases.len(), 300);
    for (i, c) in cases.iter().enumerate() {
        for (what, bytes, wf) in [
            ("mls_welcome", &c.mls_welcome, WireFormat::WELCOME),
            ("mls_group_info", &c.mls_group_info, WireFormat::GROUP_INFO),
            (
                "mls_key_package",
                &c.mls_key_package,
                WireFormat::KEY_PACKAGE,
            ),
            (
                "public_message_application",
                &c.public_message_application,
                WireFormat::PUBLIC_MESSAGE,
            ),
            (
                "public_message_proposal",
                &c.public_message_proposal,
                WireFormat::PUBLIC_MESSAGE,
            ),
            (
                "public_message_commit",
                &c.public_message_commit,
                WireFormat::PUBLIC_MESSAGE,
            ),
            (
                "private_message",
                &c.private_message,
                WireFormat::PRIVATE_MESSAGE,
            ),
        ] {
            let m: MlsMessage = round_trip(what, i, bytes);
            assert_eq!(m.wire_format(), wf, "case {i} {what}");
            assert!(!matches!(m.body, MlsMessageBody::Other { .. }));
        }
        round_trip::<RatchetTree>("ratchet_tree", i, &c.ratchet_tree);
        round_trip::<GroupSecrets>("group_secrets", i, &c.group_secrets);
        round_trip::<KeyPackage>("add_proposal", i, &c.add_proposal);
        round_trip::<LeafNode>("update_proposal", i, &c.update_proposal);
        round_trip::<LeafIndex>("remove_proposal", i, &c.remove_proposal);
        round_trip::<PreSharedKeyId>("pre_shared_key_proposal", i, &c.pre_shared_key_proposal);
        round_trip::<ReInit>("re_init_proposal", i, &c.re_init_proposal);
        round_trip::<Vec<u8>>("external_init_proposal", i, &c.external_init_proposal);
        round_trip::<Extensions>(
            "group_context_extensions_proposal",
            i,
            &c.group_context_extensions_proposal,
        );
        round_trip::<Commit>("commit", i, &c.commit);
    }
}

/// The Read boundary decodes an MLSMessage from a stream and leaves the
/// fields that follow it, re-encoding to exactly its input.
#[test]
fn read_boundary_stops_at_the_message() {
    let cases: Vec<Messages> = load("messages.json");
    let tail = [0xde, 0xad, 0xbe, 0xef];
    for c in &cases {
        for bytes in [
            &c.mls_welcome,
            &c.mls_group_info,
            &c.mls_key_package,
            &c.public_message_application,
            &c.public_message_proposal,
            &c.public_message_commit,
            &c.private_message,
        ] {
            let bytes: &[u8] = bytes;
            let mut stream = bytes.to_vec();
            stream.extend_from_slice(&tail);
            let mut reader = &stream[..];
            let decoded = decode_from_read::<MlsMessage, _>(&mut reader, bytes.len()).unwrap();
            assert_eq!(decoded.bytes(), bytes);
            assert_eq!(reader, tail);
            assert_eq!(decoded.into_value().to_bytes().unwrap(), bytes);
        }
    }
}

/// Returns the kind of error decoding `bytes` as an `MLSMessage` gives.
fn decode_error(bytes: &[u8]) -> DecodeErrorKind {
    decode_exact::<MlsMessage>(bytes)
        .expect_err("the message is refused")
        .kind
}

/// RFC 9420 §6 defines `MLSMessage` with `ProtocolVersion version = mls10`,
/// so a message of any other version is refused when it is decoded, whatever
/// its body.
#[test]
fn other_message_versions_are_refused() {
    let cases: Vec<Messages> = load("messages.json");
    let refused = DecodeErrorKind::InvalidValue {
        what: "MLSMessage version",
    };
    for message in [
        &cases[0].mls_welcome,
        &cases[0].mls_key_package,
        &cases[0].public_message_commit,
        &cases[0].private_message,
    ] {
        assert_eq!(message[..2], [0, 1], "the vectors are MLS 1.0");
        for version in [[0, 0], [0, 2], [0xff, 0xff]] {
            let mut other = message.to_vec();
            other[..2].copy_from_slice(&version);
            assert_eq!(decode_error(&other), refused);
        }
    }
}

/// RFC 9420 §10: "If a client receives a KeyPackage carried within an
/// MLSMessage object, then it MUST verify that the version field of the
/// KeyPackage has the same value as the version field of the MLSMessage."
/// A KeyPackage message whose KeyPackage has another version is refused
/// when it is decoded.
#[test]
fn key_package_version_must_match_its_message() {
    let cases: Vec<Messages> = load("messages.json");
    let refused = DecodeErrorKind::InvalidValue {
        what: "KeyPackage version",
    };
    for c in &cases {
        let message: &[u8] = &c.mls_key_package;
        // MLSMessage.version, MLSMessage.wire_format, KeyPackage.version.
        assert_eq!(message[..6], [0, 1, 0, 5, 0, 1]);
        for version in [[0, 0], [0, 2]] {
            let mut other = message.to_vec();
            other[4..6].copy_from_slice(&version);
            assert_eq!(decode_error(&other), refused);
        }
    }
}

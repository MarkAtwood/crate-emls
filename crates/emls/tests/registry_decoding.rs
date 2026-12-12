//! Decoding of type codes RFC 9420 does not define.

use emls::messages::{
    Credential, CredentialType, Extension, ExtensionType, Proposal, ProposalType,
};
use emls::registry::Registry;
use emls_codec::{DecodeErrorKind, Encode, Reader, decode_exact};

/// An add-on proposal type whose body is one `uint16`.
const TWO_BYTE_PROPOSAL: ProposalType = ProposalType(0xf0f0);

/// Consumes the add-on proposal's body.
fn two_bytes(r: &mut Reader<'_>) -> Result<(), emls_codec::DecodeError> {
    r.u16().map(|_| ())
}

/// Without a registered handler, an add-on proposal is reported as
/// unsupported, naming its type, rather than misparsed.
#[test]
fn unknown_proposal_without_handler_is_unsupported() {
    let bytes = [0xf0, 0xf0, 0x12, 0x34];
    let e = decode_exact::<Proposal>(&bytes).unwrap_err();
    assert_eq!(
        e.kind,
        DecodeErrorKind::Unsupported {
            what: "proposal type",
            code: 0xf0f0
        }
    );
    let e = Registry::new().decode::<Proposal>(&bytes).unwrap_err();
    assert!(matches!(e.kind, DecodeErrorKind::Unsupported { .. }));
}

/// With a registered parser, the proposal decodes into `Other` with exactly
/// the body bytes and re-encodes unchanged, even nested in a vector.
#[test]
fn registered_proposal_round_trips() {
    let mut registry = Registry::new();
    registry.register_proposal(TWO_BYTE_PROPOSAL, two_bytes);
    let bytes = [0xf0, 0xf0, 0x12, 0x34];
    let p: Proposal = registry.decode(&bytes).unwrap();
    assert_eq!(
        p,
        Proposal::Other {
            proposal_type: TWO_BYTE_PROPOSAL,
            body: vec![0x12, 0x34]
        }
    );
    assert_eq!(p.to_bytes().unwrap(), bytes);

    let list = vec![p.clone(), Proposal::Remove(emls::tree::LeafIndex(3))];
    let encoded = list.to_bytes().unwrap();
    let decoded: Vec<Proposal> = registry.decode(&encoded).unwrap();
    assert_eq!(decoded, list);
}

/// A credential type is like a proposal type: its body has no length
/// prefix, so without a registered parser it is unsupported, naming the
/// type, and with one it decodes into `Other` and re-encodes unchanged.
#[test]
fn an_unknown_credential_decodes_only_with_its_parser() {
    let bytes = [0xf0, 0xf1, 0x12, 0x34];
    assert_eq!(
        Registry::new()
            .decode::<Credential>(&bytes)
            .unwrap_err()
            .kind,
        DecodeErrorKind::Unsupported {
            what: "credential type",
            code: 0xf0f1
        }
    );
    let mut registry = Registry::new();
    registry.register_credential(CredentialType(0xf0f1), two_bytes);
    let c: Credential = registry.decode(&bytes).unwrap();
    assert_eq!(c.credential_type(), CredentialType(0xf0f1));
    assert_eq!(c.to_bytes().unwrap(), bytes);
}

/// An extension carries its length, so an unknown type decodes with no
/// registration and re-encodes byte for byte.
#[test]
fn an_unknown_extension_round_trips_unregistered() {
    let bytes = [0xf0, 0xf2, 0x02, 0x12, 0x34];
    let e: Extension = Registry::new().decode(&bytes).unwrap();
    assert_eq!(e.extension_type, ExtensionType(0xf0f2));
    assert_eq!(e.to_bytes().unwrap(), bytes);
}

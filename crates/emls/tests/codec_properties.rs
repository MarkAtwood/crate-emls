//! Proptest strategies for the core message types, and the property that
//! every value they generate encodes canonically: it decodes back to
//! itself, and the decoder consumes exactly its encoding.

use emls::messages::{
    CipherSuite, Extension, ExtensionType, Extensions, PreSharedKeyId, Proposal, ProtocolVersion,
    Psk, ReInit, ResumptionPskUsage,
};
use emls::tree::LeafIndex;
use emls_codec::{Decode, Encode, decode_exact};
use proptest::collection::{btree_map, vec};
use proptest::prelude::*;

/// Short opaque byte strings.
fn bytes() -> impl Strategy<Value = Vec<u8>> {
    vec(any::<u8>(), 0..40)
}

/// Extension lists with distinct types, as RFC 9420 §13.4 requires.
fn extensions() -> impl Strategy<Value = Extensions> {
    btree_map(any::<u16>(), bytes(), 0..4).prop_map(|m| {
        Extensions(
            m.into_iter()
                .map(|(t, data)| Extension {
                    extension_type: ExtensionType(t),
                    extension_data: data,
                })
                .collect(),
        )
    })
}

/// PSK identifiers of both kinds.
fn psk_id() -> impl Strategy<Value = PreSharedKeyId> {
    let psk = prop_oneof![
        bytes().prop_map(|psk_id| Psk::External { psk_id }),
        (
            prop_oneof![
                Just(ResumptionPskUsage::Application),
                Just(ResumptionPskUsage::Reinit),
                Just(ResumptionPskUsage::Branch)
            ],
            bytes(),
            any::<u64>()
        )
            .prop_map(|(usage, psk_group_id, psk_epoch)| Psk::Resumption {
                usage,
                psk_group_id,
                psk_epoch,
            }),
    ];
    (psk, bytes()).prop_map(|(psk, psk_nonce)| PreSharedKeyId { psk, psk_nonce })
}

/// The proposals whose bodies need no signatures or keys.
fn proposal() -> impl Strategy<Value = Proposal> {
    prop_oneof![
        any::<u32>().prop_map(|i| Proposal::Remove(LeafIndex(i))),
        psk_id().prop_map(Proposal::Psk),
        (bytes(), any::<u16>(), any::<u16>(), extensions()).prop_map(
            |(group_id, version, suite, extensions)| Proposal::ReInit(ReInit {
                group_id,
                version: ProtocolVersion(version),
                cipher_suite: CipherSuite(suite),
                extensions,
            })
        ),
        bytes().prop_map(Proposal::ExternalInit),
        extensions().prop_map(Proposal::GroupContextExtensions),
    ]
}

/// Encodes `value` and decodes it back.
fn round_trip<T: Encode + Decode + PartialEq + core::fmt::Debug>(
    value: &T,
) -> Result<(), TestCaseError> {
    let bytes = value.to_bytes().expect("generated values encode");
    let back: T = decode_exact(&bytes).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
    prop_assert_eq!(&back, value);
    Ok(())
}

proptest! {
    /// Proposals round-trip through their encoding.
    #[test]
    fn proposals_round_trip(p in proposal()) {
        round_trip(&p)?;
    }

    /// Extension lists round-trip through their encoding.
    #[test]
    fn extensions_round_trip(e in extensions()) {
        round_trip(&e)?;
    }

    /// A proposal's encoding followed by a trailing byte is refused by the
    /// exact decoder, so no value has two encodings that differ in length.
    #[test]
    fn trailing_bytes_are_refused(p in proposal(), extra in any::<u8>()) {
        let mut bytes = p.to_bytes().expect("generated values encode");
        bytes.push(extra);
        prop_assert!(decode_exact::<Proposal>(&bytes).is_err());
    }
}

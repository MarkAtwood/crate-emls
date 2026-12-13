//! `registry::external_senders` walks a group's `external_senders`
//! extension into its entries without decoding their credentials, so a
//! handler can read entries of any credential type, and refuses a list
//! that is not one vector of entries.

use emls::emls_codec::Encode as _;
use emls::messages::{
    Credential, CredentialType, Extension, ExtensionType, Extensions, ExternalSender,
};
use emls::registry::external_senders;

/// Group context extensions holding only `external_senders` with `data`.
fn listing(data: Vec<u8>) -> Extensions {
    Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: data,
    }])
}

/// Each entry gives its signature key, its credential's type, encoding
/// and body contents, for RFC 9420's types and for one no handler knows.
#[test]
fn entries_are_walked_without_decoding_their_credentials() {
    let basic = Credential::Basic {
        identity: b"hub".to_vec(),
    };
    let senders = vec![
        ExternalSender {
            signature_key: vec![1; 32],
            credential: basic.clone(),
        },
        ExternalSender {
            signature_key: vec![2; 32],
            credential: Credential::Other {
                credential_type: CredentialType(0xf0f0),
                // One vector of two octets, as every credential body is.
                body: vec![2, 7, 7],
            },
        },
    ];
    let extensions = listing(senders.to_bytes().expect("external senders encode"));
    let walked = external_senders(&extensions).expect("a well-formed list walks");
    assert_eq!(walked.len(), 2);
    assert_eq!(walked[0].signature_key, [1; 32]);
    assert_eq!(walked[0].credential_type, CredentialType::BASIC);
    assert_eq!(
        walked[0].credential,
        basic.to_bytes().expect("a credential encodes")
    );
    assert_eq!(walked[0].body, b"hub");
    assert_eq!(walked[1].signature_key, [2; 32]);
    assert_eq!(walked[1].credential_type, CredentialType(0xf0f0));
    assert_eq!(walked[1].body, [7, 7]);
}

/// Extensions without `external_senders` have no entries.
#[test]
fn no_extension_has_no_entries() {
    assert_eq!(external_senders(&Extensions::default()), Ok(Vec::new()));
}

/// A list with an octet after it, or an entry cut short, is refused.
#[test]
fn a_malformed_list_is_refused() {
    let senders = vec![ExternalSender {
        signature_key: vec![1; 32],
        credential: Credential::Basic {
            identity: b"hub".to_vec(),
        },
    }];
    let good = senders.to_bytes().expect("external senders encode");
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(external_senders(&listing(trailing)).is_err());
    // The list's length prefix still claims the octets cut off.
    assert!(external_senders(&listing(good[..good.len() - 1].to_vec())).is_err());
}

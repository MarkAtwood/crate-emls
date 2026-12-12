//! The MLS WG `key-schedule.json` and `psk_secret.json` vectors.

use emls::messages::{CipherSuite, Extensions, GroupContext, PreSharedKeyId, ProtocolVersion, Psk};
use emls::schedule;
use emls_codec::Encode;
use emls_crypto::CryptoProvider;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::{KeySchedule, PskSecret, load};

/// Every epoch of every suite reproduces the group context, all
/// derived secrets, the external public key and the exporter output.
#[test]
fn key_schedule_json() {
    let cases: Vec<KeySchedule> = load("key-schedule.json");
    let mut tested = 0;
    for case in &cases {
        let ops = RustCryptoProvider
            .suite(CipherSuite(case.cipher_suite))
            .expect("the backend implements every suite in the vectors");
        let mut init = case.initial_init_secret.to_vec();
        for (epoch, e) in (0u64..).zip(&case.epochs) {
            let ctx = GroupContext {
                version: ProtocolVersion::MLS10,
                cipher_suite: CipherSuite(case.cipher_suite),
                group_id: case.group_id.to_vec(),
                epoch,
                tree_hash: e.tree_hash.to_vec(),
                confirmed_transcript_hash: e.confirmed_transcript_hash.to_vec(),
                extensions: Extensions::default(),
            };
            let ctx = ctx.to_bytes().unwrap();
            assert_eq!(ctx, *e.group_context, "group context, epoch {epoch}");
            let s =
                schedule::derive_epoch(ops, &init, &e.commit_secret, &e.psk_secret, &ctx).unwrap();
            for (name, got, want) in [
                ("joiner", &s.joiner_secret, &e.joiner_secret),
                ("welcome", &s.welcome_secret, &e.welcome_secret),
                ("init", &s.init_secret, &e.init_secret),
                ("sender_data", &s.sender_data_secret, &e.sender_data_secret),
                ("encryption", &s.encryption_secret, &e.encryption_secret),
                ("exporter", &s.exporter_secret, &e.exporter_secret),
                (
                    "authenticator",
                    &s.epoch_authenticator,
                    &e.epoch_authenticator,
                ),
                ("external", &s.external_secret, &e.external_secret),
                ("confirmation", &s.confirmation_key, &e.confirmation_key),
                ("membership", &s.membership_key, &e.membership_key),
                ("resumption", &s.resumption_psk, &e.resumption_psk),
            ] {
                assert_eq!(
                    got.as_bytes(),
                    &want[..],
                    "{name}, suite {}, epoch {epoch}",
                    case.cipher_suite
                );
            }
            let (_, pk) = schedule::external_key_pair(ops, s.external_secret.as_bytes()).unwrap();
            assert_eq!(pk, *e.external_pub, "external_pub");
            let x = &e.exporter;
            let out = schedule::export(
                ops,
                s.exporter_secret.as_bytes(),
                x.label.as_bytes(),
                &x.context,
                x.length as usize,
            )
            .unwrap();
            assert_eq!(out.as_bytes(), &*x.secret, "exporter, epoch {epoch}");
            init = s.init_secret.as_bytes().to_vec();
        }
        tested += 1;
    }
    assert_eq!(tested, 7);
}

/// Every PSK combination of every suite produces the expected
/// `psk_secret`.
#[test]
fn psk_secret_json() {
    let cases: Vec<PskSecret> = load("psk_secret.json");
    let mut tested = 0;
    for case in &cases {
        let ops = RustCryptoProvider
            .suite(CipherSuite(case.cipher_suite))
            .expect("the backend implements every suite in the vectors");
        let psks: Vec<(PreSharedKeyId, &[u8])> = case
            .psks
            .iter()
            .map(|p| {
                let id = PreSharedKeyId {
                    psk: Psk::External {
                        psk_id: p.psk_id.to_vec(),
                    },
                    psk_nonce: p.psk_nonce.to_vec(),
                };
                (id, &*p.psk)
            })
            .collect();
        let got = schedule::psk_secret(ops, &psks).unwrap();
        assert_eq!(
            got.as_bytes(),
            &*case.psk_secret,
            "suite {} with {} PSKs",
            case.cipher_suite,
            psks.len()
        );
        tested += 1;
    }
    assert_eq!(tested, 77);
}

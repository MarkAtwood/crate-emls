//! A hub validating a corrupted message never panics, and accepts a
//! PublicMessage only if its content and signature are unchanged. The
//! membership tag and a commit's confirmation tag need epoch secrets a hub
//! does not have, so it cannot detect changes to them.
#![no_main]

use emls::messages::{MlsMessage, MlsMessageBody};
use emls_codec::decode_exact_with;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let fixture = emls_fuzz::fixture();
    let env = fixture.env();
    let Some(bytes) = emls_fuzz::mutate(&fixture.messages, data) else {
        return;
    };
    let Ok(message) = decode_exact_with::<MlsMessage>(&bytes, fixture.registry) else {
        return;
    };
    if fixture.hub.validate(&env, &message, None).is_err() {
        return;
    }
    if let MlsMessageBody::PublicMessage(pm) = &message.body {
        let original = fixture.messages.iter().any(|seed| {
            decode_exact_with::<MlsMessage>(seed, fixture.registry).is_ok_and(|m| match m.body {
                MlsMessageBody::PublicMessage(o) => {
                    o.content == pm.content && o.auth.signature == pm.auth.signature
                }
                _ => false,
            })
        });
        assert!(original, "the hub accepted altered content");
    }
});

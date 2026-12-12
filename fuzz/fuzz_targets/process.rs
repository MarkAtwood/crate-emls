//! A member processing a corrupted message never panics: it either refuses
//! the message and stays unchanged, or the corruption did not change the
//! decoded message.
#![no_main]

use emls::group::NoPsks;
use emls::messages::MlsMessage;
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
    let mut group = fixture.alice_copy();
    match group.process(&env, &message, &NoPsks) {
        Err(_) => assert!(
            group == fixture.alice,
            "a refused message changed the group"
        ),
        Ok(_) => assert!(
            fixture.messages.contains(&bytes),
            "a corrupted message was accepted"
        ),
    }
});

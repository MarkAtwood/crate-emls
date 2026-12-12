//! Loading a group from arbitrary stored parts never panics, and a state
//! that loads round-trips through its parts.
#![no_main]

use emls::state::GroupState;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let fixture = emls_fuzz::fixture();
    let parts = emls_fuzz::parse_parts(data);
    if let Ok(state) = GroupState::from_parts(
        parts.iter().map(|(k, v)| (k, v.as_slice())),
        fixture.registry,
    ) {
        let again = state.to_parts().expect("a loaded state encodes");
        let reloaded = GroupState::from_parts(
            again.put.iter().map(|(k, v)| (k, v.as_slice())),
            fixture.registry,
        )
        .expect("a state's own parts load");
        assert_eq!(reloaded, state);
    }
});

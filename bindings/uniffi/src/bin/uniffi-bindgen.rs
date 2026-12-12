//! Generates foreign-language bindings from the built library; see
//! `run-kotlin-test.sh`.

fn main() {
    uniffi::uniffi_bindgen_main();
}

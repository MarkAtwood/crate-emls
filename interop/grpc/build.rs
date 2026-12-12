//! Compiles the interop framework's `mls_client.proto` into the gRPC server
//! traits, with a pure-Rust protobuf compiler so that no `protoc` is needed.
//!
//! The proto comes from the mls-implementations clone that
//! `scripts/fetch-test-vectors.sh` fetches; it is not vendored, as that
//! repository carries no licence.

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/mls-implementations/interop/proto");
    let proto = dir.join("mls_client.proto");
    if !proto.is_file() {
        return Err(format!(
            "{} is missing: run scripts/fetch-test-vectors.sh first",
            proto.display()
        )
        .into());
    }
    println!("cargo:rerun-if-changed={}", proto.display());
    let descriptors = protox::compile([&proto], [&dir])?;
    tonic_prost_build::configure()
        .build_client(false)
        .compile_fds(descriptors)?;
    Ok(())
}

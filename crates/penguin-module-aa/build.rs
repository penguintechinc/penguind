//! Compiles `waddleai.assistant.v1.AssistantService` protobuf bindings on native targets.

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32") {
        return Ok(());
    }

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_root = manifest_dir.join("proto");
    let assistant_proto = proto_root.join("waddleai/assistant/v1/assistant.proto");

    println!("cargo:rerun-if-changed={}", assistant_proto.display());

    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_protos(&[assistant_proto], &[proto_root])?;

    Ok(())
}

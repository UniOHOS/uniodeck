use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let schema_dir = manifest_dir.join("../../protocol/schema");
    let proto_file = schema_dir.join("control.proto");

    println!("cargo:rerun-if-changed={}", proto_file.display());
    println!("cargo:rerun-if-env-changed=PROTOC");

    let mut config = prost_build::Config::new();
    let protoc_path = match std::env::var_os("PROTOC") {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => {
            let sys_protoc = PathBuf::from("/usr/bin/protoc");
            if sys_protoc.is_file() {
                sys_protoc
            } else {
                prost_build::protoc_from_env()
            }
        }
    };

    config.protoc_executable(protoc_path);
    config.type_attribute(".", "#[derive(serde::Serialize, serde::Deserialize)]");
    config.compile_protos(&[proto_file], &[schema_dir])?;
    Ok(())
}

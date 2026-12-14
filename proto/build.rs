fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Point prost at the vendored protoc (affects this build script process only).
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);

    println!("cargo:rerun-if-changed=feature_flags/v1/feature_flags.proto");
    tonic_prost_build::compile_protos("feature_flags/v1/feature_flags.proto")?;
    Ok(())
}

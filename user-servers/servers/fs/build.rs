use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=NOMAD_FS_MOUNT_TABLE");
    println!("cargo:rustc-check-cfg=cfg(bundled_mount_table)");
    if env::var_os("CARGO_FEATURE_BOOT").is_none() {
        return;
    }
    let Some(input) = env::var_os("NOMAD_FS_MOUNT_TABLE").map(PathBuf::from) else {
        return;
    };
    println!("cargo:rerun-if-changed={}", input.display());
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo's output directory"));
    fs::copy(&input, output.join("fs.db"))
        .unwrap_or_else(|error| panic!("cannot bundle mount table {}: {error}", input.display()));
    println!("cargo:rustc-cfg=bundled_mount_table");
}

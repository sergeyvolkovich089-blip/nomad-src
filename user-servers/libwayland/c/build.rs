//! Host builds compile `wayland-c.c` (and the C end-to-end test) with the
//! system C compiler. nomad builds do not: `libc/build.py` compiles the
//! same file into libposix.a and libmalloc.a with the nomad toolchain.

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=wayland-c.c");
    println!("cargo:rerun-if-changed=tests/e2e.c");
    println!("cargo:rerun-if-changed=include");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let cc = std::env::var("CC").unwrap_or_else(|_| "cc".into());
    let mut objects = Vec::new();
    for (src, obj) in [("wayland-c.c", "wayland-c.o"), ("tests/e2e.c", "e2e.o")] {
        let o = out.join(obj);
        let ok = Command::new(&cc)
            .args(["-std=c11", "-O1", "-g", "-fPIC", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Iinclude", "-c", src, "-o"])
            .arg(&o)
            .status()
            .expect("run the C compiler")
            .success();
        assert!(ok, "compiling {src} failed");
        objects.push(o);
    }
    let lib = out.join("libwayland_c_shim.a");
    let _ = std::fs::remove_file(&lib);
    let ok = Command::new("ar").arg("crs").arg(&lib).args(&objects).status().expect("run ar").success();
    assert!(ok, "ar failed");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=wayland_c_shim");
}

//! The build of the runtime as a number: a library and the program that
//! loads it share variables, so their layouts must be the same.
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::{Path, PathBuf};
use std::{env, fs, process::Command};

/// What a shared variable may consist of.
const SOURCES: [&str; 7] = [
    "lib/nomad-rt/src", "lib/libnomad/src", "lib/libmalloc/src", "include/abi/fs/src", "include/abi/permabi/src",
    "include/abi/pipeabi/src", "include/abi/netsockabi/src",
];

fn list(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() { list(&path, out) } else { out.push(path) }
    }
}

fn main() {
    let root = Path::new(&env::var_os("CARGO_MANIFEST_DIR").unwrap()).ancestors().nth(2).unwrap().to_path_buf();
    let mut hash = DefaultHasher::new();
    let rustc = Command::new(env::var_os("RUSTC").unwrap()).arg("-Vv").output().unwrap().stdout;
    // Another machine's compiler of the same commit lays out the same.
    for line in String::from_utf8(rustc).unwrap().lines().filter(|l| !l.starts_with("host:")) {
        line.hash(&mut hash);
    }
    for dir in SOURCES {
        println!("cargo::rerun-if-changed={}", root.join(dir).display());
        let mut files = Vec::new();
        list(&root.join(dir), &mut files);
        files.sort();
        for file in files {
            file.strip_prefix(&root).unwrap().to_str().hash(&mut hash);
            fs::read(&file).unwrap().hash(&mut hash);
        }
    }
    println!("cargo::rerun-if-changed=build.rs");
    fs::write(Path::new(&env::var_os("OUT_DIR").unwrap()).join("id.rs"), format!("{:#x}", hash.finish())).unwrap();
}

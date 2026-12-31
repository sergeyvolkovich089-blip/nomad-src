//! `nidl` regenerates every protocol module and header from `include/proto/`.
//! `nidl --check` changes nothing and fails when a copy is stale.

fn main() {
    let root = nidl::workspace_root();
    let check = std::env::args().any(|a| a == "--check");
    let result = if check { nidl::stale(&root) } else { nidl::write_tree(&root) };
    match result {
        Ok(paths) if check && !paths.is_empty() => {
            for path in paths {
                eprintln!("stale: {}", path.display());
            }
            eprintln!("run `cargo run -p nidl` to regenerate");
            std::process::exit(1);
        }
        Ok(paths) => {
            for path in paths {
                println!("wrote {}", path.display());
            }
        }
        Err(error) => {
            eprintln!("nidl: {error}");
            std::process::exit(2);
        }
    }
}

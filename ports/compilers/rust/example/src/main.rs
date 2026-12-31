#[derive(macros::Fields)]
#[allow(dead_code)]
struct Launch {
    program: String,
    env: std::collections::BTreeMap<String, String>,
    rights: Vec<u64>,
}

fn main() {
    for line in greeting::all(&["kernel", "servers", "programs"]) {
        println!("{line}");
    }
    println!("a launch: {}", Launch::fields().join(", "));
    // The shell shows a code that is not 0: this one says "built and run".
    std::process::exit(64);
}

fn main() {
    for line in greeting::all(&["kernel", "servers", "programs"]) {
        println!("{line}");
    }
    // The shell shows a code that is not 0: this one says "built and run".
    std::process::exit(64);
}

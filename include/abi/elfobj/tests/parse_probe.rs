//! Probe: parse a real built server and print its entry (run with
//! `cargo test -p mimoza-elfobj --test parse_probe -- --nocapture`).

#[test]
fn parses_the_built_srv_fs_entry() {
    // The port note: the artifact path moved with the old kernel's
    // tree (esp/mimoza came from the QEMU build); the probe runs
    // wherever the boot bundle lands it and SKIPS when no image has
    // been built yet (a probe without its artifact is not a failure
    // — the pinned parses live in the unit tests).
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../boot-bundle/srv-fs.elf"
    );
    let Ok(bytes) = std::fs::read(path) else {
        eprintln!("SKIP: no built srv-fs.elf (build the boot bundle first)");
        return;
    };
    let img = elfobj::parse(&bytes).expect("parse");
    println!(
        "PROBE: entry={:#x} base={:#x} top={:#x} segs={} size={}",
        img.entry,
        img.base_vaddr,
        img.top_vaddr,
        img.count,
        bytes.len()
    );
    // The file header's own e_entry, read raw from the ident table's
    // tail (ELF64: the 8 LE bytes at offset 0x18) — an independent
    // witness against the parser, not a pin to one build's layout
    // (the pinned literal went stale with every srv-fs rebuild).
    let raw_entry = u64::from_le_bytes(bytes[0x18..0x20].try_into().unwrap());
    assert_eq!(img.entry, raw_entry, "the file header's own e_entry");
}

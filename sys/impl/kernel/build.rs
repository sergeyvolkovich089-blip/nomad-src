//! Линкер-флаги freestanding-бинарника. Эмитятся только для bin-таргетов:
//! на host-сборке (bin выключен required-features) аргументы не применяются,
//! поэтому команды из корня workspace не задеваются.

fn main() {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/linker.ld");
    println!("cargo:rustc-link-arg-bins=-T{script}");
    // rust-lld на x86_64-unknown-none: без crt0/динамики; PIE у none-таргета
    // нет, но запрет дублируется для устойчивости к смене таргета.
    println!("cargo:rustc-link-arg-bins=-no-pie");
    println!("cargo:rustc-link-arg-bins=-static");
}

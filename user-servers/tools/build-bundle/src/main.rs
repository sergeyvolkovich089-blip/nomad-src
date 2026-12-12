//! build-bundle — the boot-bundle step (PORT.md §4 №8, BRIEF-5 §4):
//! builds the boot binaries for the nomad target, generates the
//! page-aligned VarTable facts pages out of the readable stand
//! manifests (`tools/stand-facts/`), writes the guest's boot plan and
//! packs everything into `servers/init/images/<guest>/boot.pak` — the
//! file the loader reads from the ESP (`/nomad/boot.pak`). init itself
//! embeds nothing and is the same binary for every guest.
//!
//! Usage (run from the workspace root, cargo in PATH):
//!
//! ```text
//! cargo run -p build-bundle -- [--guest a|b|both|usb] [--release]
//! ```
//!
//! The step is deliberately a plain std script (no build-system
//! surgery): the images land in `servers/init/images/<guest>/<bin>`
//! and the facts pages in `servers/init/images/<guest>/facts-*.bin`;
//! `boot.pak` carries the ones the plan names. The kernel
//! image is NOT this step's word (the smoke takes its path as an
//! argument — the kernel build is outside the brief).
//!
//! The manifest format (one fact per line, `#` comments):
//!
//! ```text
//! u64  <name> <value>            # a u64 fact
//! str  <name> <value>            # a string fact (no spaces)
//! ```

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The boot binaries the stand raises (per guest — the manifest's own
/// word lists the roles; the images' names are the bins').
const GUEST_A_BINS: &[&str] = &[
    "srv-timer", "drv-rtc", "drv-power", "srv-dev", "srv-net", "srv-fs", "srv-perm",
    "srv-exec", "srv-auth", "smoke-auth", "c-smoke", "srv-acpi",
];
/// The console guest (stage 6): one machine, the PS/2 keyboard through
/// srv-input, local auth, lwsyslogin on the framebuffer.
const GUEST_CONSOLE_BINS: &[&str] = &[
    "srv-timer", "drv-rtc", "drv-power", "srv-dev", "srv-net", "srv-fs", "drv-ps2", "srv-input",
    "srv-auth", "srv-perm", "srv-exec", "lwsyslogin", "srv-acpi", "srv-log",
];
const GUEST_B_BINS: &[&str] = &[
    "srv-timer", "drv-rtc", "drv-power", "srv-dev", "srv-net", "srv-fs", "srv-perm",
    "srv-exec", "authrem",
];

/// The PCI drivers SRV.Dev spawns: `(crate, bin, FS file name, the
/// manifest's source path, the manifest's FS file name)`. The images
/// ride SRV.FS (`/system/drv/<name>`) as raw ELF trimmed to the loadable
/// bytes; SRV.Dev relocates them at load. The order is the FS boot
/// files' (`fs.file.N`) and init's `FS_MODULES_*` order.
type Driver = (&'static str, &'static str, &'static str, &'static str, &'static str);

const DRIVERS: &[Driver] = &[
    ("drv-net", "drv-net", "net.elf", "drivers/net/net.drv", "net.drv"),
    ("drv-net", "drv-nic", "nic.elf", "drivers/net/nic.drv", "nic.drv"),
    ("drv-net", "drv-rng", "rng.elf", "drivers/net/rng.drv", "rng.drv"),
    ("srv-serial", "srv-serial", "serial.elf", "drivers/serial/pci-serial.drv", "pci-serial.drv"),
    ("drv-usb", "drv-usb", "usb.elf", "drivers/usb/usb.drv", "usb.drv"),
];

const FULL_DRIVERS: &[Driver] = &[
    ("ioserver-disk", "ioserver-disk", "disk.elf", "servers/disk/disk.drv", "disk.drv"),
    ("drv-ahci", "drv-ahci", "ahci.elf", "drivers/ahci/ahci.drv", "ahci.drv"),
];

fn drivers(full: bool) -> impl Iterator<Item = &'static Driver> {
    let extra = if full { FULL_DRIVERS } else { &[] };
    DRIVERS.iter().chain(extra)
}

/// SRV.Dev's claim door brand: the `devs` word (devabi's
/// `DEV_BRAND_SERVICE`) — srv-net and smoke-auth claim under it.
const DEV_BRAND_SERVICE: u64 = u32::from_le_bytes(*b"devs") as u64;

/// The boot binaries per crate (the build's own map).
const CRATE_BINS: &[(&str, &[&str])] = &[
    ("srv-auth", &["srv-auth", "authrem", "kdcref", "smoke-auth"]),
    ("srv-timer", &["srv-timer"]),
    ("srv-log", &["srv-log"]),
    ("srv-serial", &["srv-serial"]),
    ("drv-net", &["drv-net", "drv-nic", "drv-rng"]),
    ("drv-rtc", &["drv-rtc"]),
    ("drv-power", &["drv-power"]),
    ("drv-usb", &["drv-usb"]),
    ("srv-net", &["srv-net"]),
    // The FS chain's own crates (the spine round): the file server,
    // the gate, the application loader, the linker.
    ("srv-fs", &["srv-fs"]),
    ("srv-perm", &["srv-perm"]),
    ("srv-exec", &["srv-exec"]),
    // The device manager: walks ECAM, claims the PCI resources and
    // spawns the drivers on claim (the drivers themselves are built by
    // the `DRIVERS` step).
    ("srv-dev", &["srv-dev"]),
    // The input chain: the PS/2 keyboard and the seat server.
    ("drv-ps2", &["drv-ps2"]),
    ("srv-input", &["srv-input"]),
    // The display class server (no stand lists it yet: the console
    // stand is the recovery world, lwsyslogin on the framebuffer).
    ("srv-display", &["srv-display"]),
];

/// The facts pages each guest carries (the manifest base names; the
/// generated pages are `facts-<name>.bin`).
const GUEST_A_FACTS: &[(&str, &str)] = &[
    ("net", "net-a.txt"),
    ("auth", "auth-a.txt"),
    // BRIEF-6 §3: the registry's facts — the class rows (the NIC's
    // identity and the class its service speaks).
    // The gate's own page (the spine round): signcheck off — the
    // local-dev world (the checking mode is the default when the
    // word is missing; the stand's images are unsigned).
    ("perm", "perm.txt"),
];
const GUEST_CONSOLE_FACTS: &[(&str, &str)] = &[("auth", "auth-console.txt"), ("perm", "perm.txt")];
const GUEST_B_FACTS: &[(&str, &str)] = &[
    ("net", "net-b.txt"),
    ("authrem", "authrem-b.txt"),
    ("perm", "perm.txt"),
];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let guest = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| "both".into());
    let release = args.iter().any(|a| a == "--release");
    match guest.as_str() {
        "a" => build_guest("a", GUEST_A_BINS, GUEST_A_FACTS, release, false),
        "toolchain" => build_guest("a", GUEST_A_BINS, GUEST_A_FACTS, release, true),
        "b" => build_guest("b", GUEST_B_BINS, GUEST_B_FACTS, release, false),
        "usb" => build_guest("usb", &["srv-fs", "drv-usb"], &[], release, false),
        "console" | "full" => build_guest(&guest, GUEST_CONSOLE_BINS, GUEST_CONSOLE_FACTS, release, false),
        "both" => {
            build_guest("a", GUEST_A_BINS, GUEST_A_FACTS, release, false);
            build_guest("b", GUEST_B_BINS, GUEST_B_FACTS, release, false);
        }
        other => {
            eprintln!("usage: build-bundle [--guest a|b|both|usb|console|full|toolchain] [--release] (got: {other})");
            std::process::exit(2);
        }
    }
}

/// One guest's whole step: build the bins, place the images, generate
/// the facts pages, rebuild init with the guest's feature.
fn build_guest(guest: &str, bins: &[&str], facts: &[(&str, &str)], release: bool, toolchain_smoke: bool) {
    let root = root();
    let profile = if release { "release" } else { "debug" };
    let target_dir = root.join("target/x86_64-unknown-none").join(profile);
    let images_dir = root.join("servers/init/images").join(guest);
    fs::create_dir_all(&images_dir).expect("create the images dir");

    // 1. Build every crate's boot bins for the target.
    for (crate_name, crate_bins) in CRATE_BINS {
        for bin in *crate_bins {
            if !bins.contains(bin) {
                continue; // not this guest's role list
            }
            let mut cmd = Command::new("cargo");
            cmd.arg("build")
                .arg("-p").arg(crate_name)
                .arg("--target").arg("x86_64-unknown-none")
                .arg("--features").arg("boot")
                .arg("--bin").arg(bin);
            if release {
                cmd.arg("--release");
            }
            let status = cmd.status().expect("cargo");
            if !status.success() {
                eprintln!("build-bundle: {crate_name}'s bin {bin} refused");
                std::process::exit(1);
            }
        }
    }

    let sdk = root.join("target/sdk");
    if bins.contains(&"c-smoke") {
        build_c_smoke(&root, &sdk, &target_dir);
    }
    if bins.contains(&"srv-acpi") {
        build_srv_acpi(&root, &sdk, &target_dir);
    }
    if bins.contains(&"lwsyslogin") {
        build_lwsyslogin(&root, &sdk, &target_dir);
    }
    let extra_bins: &[&str] = if toolchain_smoke {
        build_toolchain_smoke(&root, &sdk, &target_dir, release);
        &["zig-smoke", "rust-smoke", "rust-std-smoke"]
    } else {
        &[]
    };

    // 2. Place the images (the init crate embeds them by name).
    //    Полигон 2026-12-05: cargo отдаёт обычный PIE-ELF (p_offset !=
    //    p_vaddr, .bss за пределами файла), а контракт загрузчика —
    //    ПЛОСКИЙ memory image: содержимое сегмента живёт в файле по
    //    его link-time VA, файл покрывает memsz последнего сегмента,
    //    длина кратна странице (SpawnPlan проверяет voff+memsz <=
    //    module_len; loader.rs читает байты по va-IMAGE_BASE).
    //    Разворачиваем каждый ELF в такой образ: байты [p_offset..
    //    p_offset+filesz) едут на [p_vaddr..p_vaddr+filesz), хвост
    //    .bss и промежутки — нули, длина — ceil(max(vaddr+memsz)) по
    //    страницам. Ehdr/phdrs остаются на месте (сегмент 0 с va=0
    //    накрывает их) — apply_relatives_windowed читает phdrs и
    //    DT_RELA из образа: в плоском образе VA == файловый офсет.
    for bin in bins.iter().chain(extra_bins) {
        let from = match *bin {
            "rust-smoke" | "rust-std-smoke" => root.join("target/x86_64-unknown-nomad").join(profile).join(bin),
            _ => target_dir.join(bin),
        };
        let to = images_dir.join(bin);
        let raw = fs::read(&from).unwrap_or_else(|e| {
            panic!("read {}: {e} (did the bin build?)", from.display())
        });
        let flat = flatten_memory_image(&raw)
            .unwrap_or_else(|e| panic!("flatten {}: {e}", from.display()));
        fs::write(&to, &flat).unwrap_or_else(|e| {
            panic!("write {}: {e}", to.display())
        });
        println!(
            "image  {} -> {} ({} -> {} bytes, flat)",
            from.display(),
            to.display(),
            raw.len(),
            flat.len()
        );
    }

    // 2b. The PCI drivers: built for the target, trimmed, placed with
    //     their manifests under `fs/` (init embeds them as SRV.FS boot
    //     files), plus the two generated pages: SRV.FS's file names
    //     and SRV.Dev's config.
    if guest != "usb" {
        bundle_pci_drivers(&root, &sdk, &target_dir, &images_dir, release, toolchain_smoke, guest);
    }

    // 3. Generate the facts pages out of the manifests.
    let stand_facts = root.join("tools/stand-facts");
    for (name, manifest) in facts {
        let page = var_table_page(&stand_facts.join(manifest));
        let to = images_dir.join(format!("facts-{name}.bin"));
        fs::write(&to, &page).expect("write the facts page");
        println!("facts  {} -> {} ({} bytes)", manifest, to.display(), page.len());
    }

    // 4. The boot plan and the pack: every file the plan names.
    write_boot_pack(guest, &images_dir, toolchain_smoke);

    // 5. init: one binary for every guest (it embeds nothing).
    let mut cmd = Command::new("cargo");
    cmd.arg("build")
        .arg("-p").arg("srv-init")
        .arg("--target").arg("x86_64-unknown-none")
        .arg("--features").arg("boot");
    if release {
        cmd.arg("--release");
    }
    let status = cmd.status().expect("cargo");
    if !status.success() {
        eprintln!("build-bundle: init (guest {guest}) refused");
        std::process::exit(1);
    }
    let init_image = target_dir.join("srv-init");
    println!("bundle guest-{guest}: init {}", init_image.display());
}

/// SRV.FS's boot files in the plan's `modules=` form: every driver's
/// image and manifest, in `DRIVERS` order (the facts page names them so).
fn fs_modules(guest: &str) -> String {
    let mut items: Vec<&str> = drivers(guest == "full")
        .flat_map(|(_, _, elf, _, drv)| [*elf, *drv])
        .collect();
    if guest == "a" {
        items.extend(["libsmoke.so", "dyn-smoke", "dyn-smoke.mf", "posix-smoke", "posix-smoke.mf"]);
    }
    items.join(",")
}

/// The guest's boot plan (`boot.plan`, grammar: srv_init::facts::
/// parse_plan_line). The order is the doors': a server's clients come
/// after it.
fn boot_plan(guest: &str, toolchain_smoke: bool) -> String {
    let fs_line = format!("fs fs 110 srv-fs facts=facts-fs.bin modules={}", fs_modules(guest));
    let spine = [
        "rtc platform:PNP0B00 125 drv-rtc",
        "timer timer 120 srv-timer",
        fs_line.as_str(),
        "power platform:NMD0001 97 drv-power",
    ];
    let mut lines: Vec<String> = Vec::new();
    match guest {
        "usb" => {
            lines.push("fs fs 110 srv-fs".into());
            lines.push("usb usb 105 drv-usb".into());
        }
        "a" | "b" => {
            lines.extend(spine.iter().map(|l| l.to_string()));
            lines.push("dev dev 105 srv-dev facts=facts-dev.bin".into());
            // NOMAD_NET_DHCP=1: no static address facts — the stack
            // takes its address from DHCPv4.
            let dhcp = std::env::var("NOMAD_NET_DHCP").is_ok_and(|v| v == "1");
            lines.push(if dhcp { "srv-net net 90 srv-net" } else { "srv-net net 90 srv-net facts=facts-net.bin" }.into());
            // srv-auth before exec: Init hands the manager its door.
            if guest == "a" {
                lines.push("srv-auth auth 74 srv-auth facts=facts-auth.bin".into());
            }
            lines.push("perm perm 82 srv-perm facts=facts-perm.bin".into());
            lines.push("exec exec 80 srv-exec".into());
            if guest == "a" {
                lines.push("srv-acpi acpi 72 srv-acpi".into());
                lines.push("smoke-auth smoke-auth 70 smoke-auth".into());
                lines.push("c-smoke c-smoke 60 c-smoke".into());
                if toolchain_smoke {
                    lines.push("zig-smoke zig-smoke 60 zig-smoke".into());
                    lines.push("rust-smoke rust-smoke 60 rust-smoke".into());
                    lines.push("rust-std-smoke rust-std-smoke 60 rust-std-smoke".into());
                }
            } else {
                lines.push("authrem authrem 74 authrem facts=facts-authrem.bin".into());
            }
        }
        "console" | "full" => {
            lines.extend(spine.iter().map(|l| l.to_string()));
            lines.push("ps2 platform:PNP0303 115 drv-ps2".into());
            lines.push("dev dev 105 srv-dev facts=facts-dev.bin".into());
            lines.push("input input 112 srv-input".into());
            // Before exec: Init hands the manager its door. DHCP.
            lines.push("srv-net net 90 srv-net".into());
            lines.push("srv-auth auth 74 srv-auth facts=facts-auth.bin".into());
            lines.push("perm perm 82 srv-perm facts=facts-perm.bin".into());
            lines.push("exec exec 80 srv-exec".into());
            lines.push("srv-acpi acpi 72 srv-acpi".into());
            lines.push("srv-log log 20 srv-log".into());
            lines.push("lwsyslogin console 100 lwsyslogin".into());
        }
        other => panic!("no boot plan for guest {other}"),
    }
    let mut text = format!("# boot plan, guest {guest} (build-bundle)\n# name role prio image [facts=] [modules=]\n");
    for l in lines {
        text.push_str(&l);
        text.push('\n');
    }
    text
}

/// Writes `images/<guest>/boot.plan` and `boot.pak`: the plan plus every
/// image, facts page and boot file it names (images and facts from the
/// guest's directory, boot files from its `fs/`).
fn write_boot_pack(guest: &str, images_dir: &Path, toolchain_smoke: bool) {
    let plan = boot_plan(guest, toolchain_smoke);
    fs::write(images_dir.join("boot.plan"), &plan).expect("write boot.plan");
    let mut files: Vec<(String, Vec<u8>)> = vec![(bootpak::PLAN.to_string(), plan.clone().into_bytes())];
    let mut add = |name: &str, path: PathBuf| {
        if files.iter().any(|(n, _)| n == name) {
            return;
        }
        let bytes = fs::read(&path).unwrap_or_else(|e| panic!("boot pack: read {}: {e}", path.display()));
        files.push((name.to_string(), bytes));
    };
    for line in plan.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
        let words: Vec<&str> = line.split_whitespace().collect();
        add(words[3], images_dir.join(words[3]));
        for opt in &words[4..] {
            if let Some(f) = opt.strip_prefix("facts=") {
                add(f, images_dir.join(f));
            } else if let Some(list) = opt.strip_prefix("modules=") {
                for m in list.split(',').filter(|m| !m.is_empty()) {
                    add(m, images_dir.join("fs").join(m));
                }
            }
        }
    }
    let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
    let pack = bootpak::write(&refs).unwrap_or_else(|e| panic!("boot pack: {e:?}"));
    let to = images_dir.join("boot.pak");
    fs::write(&to, &pack).expect("write boot.pak");
    println!("bootpak {} ({} files, {} bytes)", to.display(), refs.len(), pack.len());
}

fn run_checked(cmd: &mut Command, what: &str) {
    match cmd.status() {
        Ok(status) if status.success() => return,
        Ok(status) => eprintln!("build-bundle: {what} failed ({status})"),
        Err(error) => eprintln!("build-bundle: {what} failed to start ({error})"),
    }
    std::process::exit(1);
}

fn build_c_smoke(root: &Path, sdk: &Path, target_dir: &Path) {
    let driver = sdk.join("bin/nomad-clang");
    let object = target_dir.join("c-smoke.o");
    run_checked(
        Command::new("python3").arg(root.join("libc/build.py")).arg("--sdk").arg(sdk),
        "SDK build",
    );
    run_checked(
        Command::new(&driver).args(["compile", "-O2", "-Wall", "-Wextra"])
            .arg(root.join("libc/tests/c-smoke.c")).arg("-o").arg(&object),
        "c-smoke compile",
    );
    run_checked(
        Command::new(&driver).arg("link").arg(&object).arg("-o").arg(target_dir.join("c-smoke")),
        "c-smoke link",
    );
}

/// srv-acpi (`native/srv-acpi`, C23) over uACPI (`third_party/uacpi`).
fn build_srv_acpi(root: &Path, sdk: &Path, target_dir: &Path) {
    let driver = sdk.join("bin/nomad-clang");
    run_checked(
        Command::new("python3").arg(root.join("libc/build.py")).arg("--sdk").arg(sdk),
        "SDK build",
    );
    let native = root.join("native");
    let uacpi = root.join("../third_party/uacpi");
    let ours = ["srv-acpi/src/main.c", "srv-acpi/src/host.c", "srv-acpi/src/backend_nomad.c", "srv-acpi/src/discover.c", "srv-acpi/src/fdt.c", "libnomad-c/src/nm.c"];
    let mut sources: Vec<(PathBuf, bool)> = ours.iter().map(|s| (native.join(s), true)).collect();
    let libdtb = root.join("../third_party/libdtb");
    let mut theirs: Vec<PathBuf> = [uacpi.join("source"), libdtb.join("src")]
        .iter()
        .flat_map(|dir| fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display())))
        .map(|e| e.expect("read a source directory").path())
        .filter(|p| p.extension().is_some_and(|e| e == "c"))
        .collect();
    theirs.sort();
    sources.extend(theirs.into_iter().map(|p| (p, false)));

    let objdir = target_dir.join("native");
    fs::create_dir_all(&objdir).expect("create the native object dir");
    let mut objects = Vec::new();
    for (source, strict) in sources {
        let stem = source.file_stem().unwrap().to_string_lossy();
        let object = objdir.join(format!("{}_{stem}.o", if strict { "acpi" } else { "uacpi" }));
        let mut cmd = Command::new(&driver);
        cmd.args(["compile", "-std=c23", "-O2"]);
        if strict {
            cmd.args(["-Wall", "-Wextra", "-Werror"]);
        } else {
            cmd.arg("-w");
        }
        run_checked(
            cmd.arg("-I").arg(native.join("srv-acpi/include"))
                .arg("-I").arg(uacpi.join("include"))
                .arg("-I").arg(libdtb.join("include"))
                .arg("-I").arg(native.join("libnomad-c/include"))
                .arg("-I").arg(root.join("include"))
                .arg(&source)
                .arg("-o").arg(&object),
            &format!("{} compile", source.display()),
        );
        objects.push(object);
    }
    run_checked(
        Command::new(&driver).arg("link").args(&objects).arg("-o").arg(target_dir.join("srv-acpi")),
        "srv-acpi link",
    );
}

/// The native console (`native/`, C23): libgfx, libpad, nsh, libnomad-c
/// and lwsyslogin itself, linked against the SDK's libc.
fn build_lwsyslogin(root: &Path, sdk: &Path, target_dir: &Path) {
    let driver = sdk.join("bin/nomad-clang");
    run_checked(
        Command::new("python3").arg(root.join("libc/build.py")).arg("--sdk").arg(sdk),
        "SDK build",
    );
    let native = root.join("native");
    let sources = [
        "libgfx/src/gfx.c",
        "libgfx/src/font8x16.c",
        "libpad/src/pad.c",
        "libpad/src/wire.c",
        "libpad/src/draw.c",
        "nsh/src/nsh.c",
        "libnomad-c/src/nm.c",
        "lwsyslogin/src/login.c",
        "lwsyslogin/src/keymap.c",
        "lwsyslogin/src/term.c",
        "lwsyslogin/src/terminal.c",
        "lwsyslogin/src/padhost.c",
        "lwsyslogin/src/main.c",
    ];
    let objdir = target_dir.join("native");
    fs::create_dir_all(&objdir).expect("create the native object dir");
    let mut objects = Vec::new();
    for source in sources {
        let object = objdir.join(source.replace('/', "_")).with_extension("o");
        run_checked(
            Command::new(&driver)
                .args(["compile", "--posix", "-std=c23", "-O2", "-Wall", "-Wextra", "-Werror"])
                .arg("-I").arg(native.join("libgfx/include"))
                .arg("-I").arg(native.join("libpad/include"))
                .arg("-I").arg(native.join("libnomad-c/include"))
                .arg(native.join(source))
                .arg("-o").arg(&object),
            &format!("{source} compile"),
        );
        objects.push(object);
    }
    run_checked(
        Command::new(&driver).args(["link", "--posix"]).args(&objects).arg("-o").arg(target_dir.join("lwsyslogin")),
        "lwsyslogin link",
    );
}

fn build_toolchain_smoke(root: &Path, sdk: &Path, target_dir: &Path, release: bool) {
    let toolchain = root.join("tools/toolchain");
    let mut zig = Command::new(sdk.join("bin/nomad-zig"));
    zig.arg(toolchain.join("zig/smoke.zig")).arg("-o").arg(target_dir.join("zig-smoke"));
    if !release {
        zig.arg("--debug");
    }
    run_checked(&mut zig, "zig-smoke build");

    let rust_driver = toolchain.join("rust-std/prepare.py");
    let mut rust_core = Command::new("python3");
    rust_core.arg(&rust_driver).args(["--core", "-p", "nomad-rt", "--features", "smoke", "--bin", "rust-smoke"]);
    let mut rust_std = Command::new("python3");
    rust_std.arg(&rust_driver).arg("--manifest-path").arg(toolchain.join("rust-std/smoke/Cargo.toml"));
    for (build, label) in [(&mut rust_core, "rust-smoke build"), (&mut rust_std, "rust-std-smoke build")] {
        build.current_dir(root).env("CARGO_TARGET_DIR", root.join("target"));
        if release {
            build.arg("--release");
        }
        run_checked(build, label);
    }
}

fn build_dyn_smoke(root: &Path, sdk: &Path, target_dir: &Path, fs_dir: &Path) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    use sha2::{Digest, Sha256};

    let driver = sdk.join("bin/nomad-clang");
    let lib_obj = target_dir.join("libsmoke.o");
    let lib_so = target_dir.join("libsmoke.so");
    let app_obj = target_dir.join("dyn-smoke.o");
    let app_elf = target_dir.join("dyn-smoke");
    run_checked(
        Command::new(&driver)
            .args(["compile", "--pic", "-O2", "-Wall", "-Wextra"])
            .arg(root.join("libc/tests/libsmoke.c"))
            .arg("-o")
            .arg(&lib_obj),
        "libsmoke compile",
    );
    run_checked(
        Command::new(&driver)
            .args(["shared", "--soname", "libsmoke.so"])
            .arg(&lib_obj)
            .arg("-o")
            .arg(&lib_so),
        "libsmoke link",
    );
    run_checked(
        Command::new(&driver)
            .args(["compile", "-O2", "-Wall", "-Wextra"])
            .arg(root.join("libc/tests/dyn-smoke.c"))
            .arg("-o")
            .arg(&app_obj),
        "dyn-smoke compile",
    );
    run_checked(
        Command::new(&driver)
            .args(["link", "--dynamic"])
            .arg(&app_obj)
            .arg(&lib_so)
            .arg("-o")
            .arg(&app_elf),
        "dyn-smoke link",
    );

    let so_bytes = trim_elf(&fs::read(&lib_so).expect("read libsmoke.so")).expect("trim libsmoke.so");
    let app_bytes = trim_elf(&fs::read(&app_elf).expect("read dyn-smoke")).expect("trim dyn-smoke");
    let digest: [u8; 32] = Sha256::digest(&so_bytes).into();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let mut mf = format!(
        "<?xml version=\"1.0\"?><app name=\"dyn-smoke\"><grant service=\"fs\"/><lib name=\"libsmoke.so\" pin=\"{hex}\"/></app>"
    )
    .into_bytes();
    mf.extend([0u8; 64]);

    let _ = fs_dir;
    vec![
        ("libsmoke.so", "/lib/libsmoke.so", so_bytes),
        ("dyn-smoke", "/system/bin/dyn-smoke", app_bytes),
        ("dyn-smoke.mf", "/system/bin/dyn-smoke.mf", mf),
    ]
}

/// posix-smoke (PLAN 5.3): a C program over libposix (`--posix`), launched
/// by smoke-auth like dyn-smoke; proves hardware faults arrive as POSIX
/// signals on a real image.
fn build_posix_smoke(root: &Path, sdk: &Path, target_dir: &Path) -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let driver = sdk.join("bin/nomad-clang");
    let obj = target_dir.join("posix-smoke.o");
    let elf = target_dir.join("posix-smoke");
    run_checked(
        Command::new(&driver)
            .args(["compile", "--posix", "-O1", "-Wall", "-Wextra"])
            .arg(root.join("libc/tests/posix-smoke.c"))
            .arg("-o")
            .arg(&obj),
        "posix-smoke compile",
    );
    run_checked(
        Command::new(&driver).args(["link", "--posix"]).arg(&obj).arg("-o").arg(&elf),
        "posix-smoke link",
    );
    let bytes = trim_elf(&fs::read(&elf).expect("read posix-smoke")).expect("trim posix-smoke");
    let mut mf = b"<?xml version=\"1.0\"?><app name=\"posix-smoke\"><grant service=\"fs\"/></app>".to_vec();
    mf.extend([0u8; 64]);
    vec![
        ("posix-smoke", "/system/bin/posix-smoke", bytes),
        ("posix-smoke.mf", "/system/bin/posix-smoke.mf", mf),
    ]
}

fn bundle_pci_drivers(root: &Path, sdk: &Path, target_dir: &Path, images_dir: &Path, release: bool, toolchain_smoke: bool, guest: &str) {
    let full = guest == "full";
    let console = full || guest == "console";
    let fs_dir = images_dir.join("fs");
    fs::create_dir_all(&fs_dir).expect("create the fs dir");
    let mut fs_facts = Vec::new();
    let mut dev_facts = Vec::new();
    // The system key driver manifests are signed with: srv-dev admits no
    // other.
    let key = driver_key(root);
    for (i, word) in key.pk[..].chunks_exact(8).enumerate() {
        dev_facts.push(Fact::U64(format!("dev.key.w{i}"), u64::from_le_bytes(word.try_into().unwrap())));
    }
    for (crate_name, bin, elf_name, manifest, manifest_name) in drivers(full) {
        let mut cmd = Command::new("cargo");
        cmd.arg("build")
            .arg("-p").arg(crate_name)
            .arg("--target").arg("x86_64-unknown-none")
            .arg("--features").arg("boot")
            .arg("--bin").arg(bin);
        if release {
            cmd.arg("--release");
        }
        if !cmd.status().expect("cargo").success() {
            eprintln!("build-bundle: driver {crate_name}'s bin {bin} refused");
            std::process::exit(1);
        }
        let raw = fs::read(target_dir.join(bin)).expect("read the driver ELF");
        let image = trim_elf(&raw).unwrap_or_else(|e| panic!("trim {bin}: {e}"));
        let sidecar = sign_driver(&key, &image, &fs::read(root.join(manifest)).expect("read the driver manifest"));
        // The driver manifest is the image's own fork (srv-fs serves
        // `.forks/<file>/<fork>` as the file's named fork): staged
        // under its own name, served at the fork's path.
        let fork_path = format!("/system/drv/.forks/{elf_name}/{DRIVER_FORK}");
        for (name, served, bytes) in [
            (*elf_name, format!("/system/drv/{elf_name}"), &image),
            (*manifest_name, fork_path, &sidecar),
        ] {
            let n = fs_facts.len() / 2;
            fs::write(fs_dir.join(name), bytes).expect("write an fs boot file");
            fs_facts.push(Fact::Str(format!("fs.file.{n}"), served.clone()));
            fs_facts.push(Fact::U64(format!("fs.len.{n}"), bytes.len() as u64));
            println!("fsfile {served} ({} bytes)", bytes.len());
        }
    }
    if guest == "a" {
        let mut smokes = build_dyn_smoke(root, sdk, target_dir, &fs_dir);
        smokes.extend(build_posix_smoke(root, sdk, target_dir));
        for (name, served, bytes) in smokes {
            let n = fs_facts.len() / 2;
            fs::write(fs_dir.join(name), &bytes).expect("write dyn-smoke boot file");
            fs_facts.push(Fact::Str(format!("fs.file.{n}"), served.into()));
            fs_facts.push(Fact::U64(format!("fs.len.{n}"), bytes.len() as u64));
            println!("fsfile {served} ({} bytes)", bytes.len());
        }
    }
    if console {
        run_checked(Command::new("python3").arg(root.join("ports/nethack/build.py")), "NetHack build");
        let game = root.join("target/nethack");
        let raw = fs::read(game.join("nethack")).expect("read NetHack");
        let mut manifest = b"<app name=\"nethack\"><grant service=\"fs\"/></app>".to_vec();
        // The console stand uses the same development gate facts as guest A.
        manifest.extend([0; 64]);
        let files = [
            ("nethack", trim_elf(&raw).expect("trim NetHack ELF")),
            ("nethack.mf", manifest),
            ("nhdat", fs::read(game.join("data/nhdat")).expect("read nhdat")),
            ("license", fs::read(game.join("data/license")).expect("read license")),
            ("symbols", fs::read(game.join("data/symbols")).expect("read symbols")),
        ];
        bundle_lynx(root, &fs_dir);
        // Staged for the root volume's tree (stage_root_tree), not
        // a boot file: the game lives on the stick.
        for (name, bytes) in files {
            fs::write(fs_dir.join(name), &bytes).expect("write a NetHack file");
        }
    }
    if console {
        bundle_native_utils(root, images_dir, full);
        stage_root_tree(images_dir, full);
        // The root volume this init boots: scripts/disk.py stamps the
        // same GUID on the stick's root partition, srv-fs pivots `//`
        // to that partition only.
        let guid = root_volume_guid();
        fs::write(images_dir.join("root.guid"), &guid).expect("write root.guid");
        fs_facts.push(Fact::Str("fs.root.guid".into(), guid));
    }
    if toolchain_smoke {
        fs_facts.extend([
            Fact::U64("fs.session.count".into(), 1),
            Fact::U64("fs.session.0.brand".into(), u64::from_le_bytes(*b"fseszig\0")),
            Fact::Str("fs.session.0.user".into(), "zig-smoke".into()),
            Fact::Str("fs.session.0.root".into(), "/tmp".into()),
            Fact::U64("fs.session.0.rights".into(), 0xf),
        ]);
    }
    dev_facts.push(Fact::U64("dev.claim.brand.0".into(), DEV_BRAND_SERVICE));
    // How often SRV.Dev looks for PCI cards plugged in or out.
    dev_facts.push(Fact::U64("dev.rewalk.ms".into(), 2000));
    // The catalog's configured names: `console` is the first stream
    // instance (the PCI serial on the stand) — the name a shell or
    // libc's stdio claims, never a bus address.
    dev_facts.push(Fact::Str("dev.alias.0".into(), "console".into()));
    dev_facts.push(Fact::U64("dev.alias.class.0".into(), 1)); // DEV_CLASS_STREAM
    dev_facts.push(Fact::U64("dev.alias.index.0".into(), 0));
    for (name, facts) in [("fs", &fs_facts), ("dev", &dev_facts)] {
        let page = var_table_of(facts);
        assert!(page.len() <= 4096, "the {name} facts outgrow their page");
        fs::write(images_dir.join(format!("facts-{name}.bin")), &page).expect("write the facts page");
    }

}

/// The driver signing key: `sign/driver.key` (hex seed, kept out of
/// git), made on the first build. Production images bring the owner's.
fn driver_key(root: &Path) -> ed25519_compact::KeyPair {
    use ed25519_compact::{KeyPair, Seed};
    let path = root.join("sign/driver.key");
    let seed = match fs::read_to_string(&path) {
        Ok(hex) => {
            let hex = hex.trim();
            let bytes: Vec<u8> = (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("sign/driver.key is hex"))
                .collect();
            Seed::from_slice(&bytes).expect("sign/driver.key holds a 32-byte seed")
        }
        Err(_) => {
            let mut bytes = [0u8; 32];
            std::io::Read::read_exact(&mut fs::File::open("/dev/urandom").expect("urandom"), &mut bytes)
                .expect("urandom read");
            fs::create_dir_all(root.join("sign")).expect("create sign/");
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            fs::write(&path, hex).expect("write sign/driver.key");
            println!("new driver signing key {}", path.display());
            Seed::new(bytes)
        }
    };
    KeyPair::from_seed(seed)
}

/// A signed driver manifest: the text, NUL-padded, then the Ed25519
/// signature of `SHA-256(image) ‖ SHA-256(text)` — `mimoza-sign
/// app-sidecar`'s page, srv-dev's `admit_signed`.
fn sign_driver(key: &ed25519_compact::KeyPair, image: &[u8], text: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    assert!(text.len() <= 4096 - 64 && !text.contains(&0), "a driver manifest fits its page");
    let mut msg = [0u8; 64];
    msg[..32].copy_from_slice(&sha2::Sha256::digest(image));
    msg[32..].copy_from_slice(&sha2::Sha256::digest(text));
    let mut page = vec![0u8; 4096];
    page[..text.len()].copy_from_slice(text);
    page[4096 - 64..].copy_from_slice(&key.sk.sign(msg, None)[..]);
    page
}

/// The workspace root (this crate lives in `tools/`).
fn root() -> PathBuf {
    // `tools/build-bundle/` → the workspace root (two parents).
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

// ---------------------------------------------------------------------------
// The ELF → flat memory image step (the loader's own image contract)
// ---------------------------------------------------------------------------

/// The page size the loader/planner speak (segments' page grid).
const PAGE: u64 = 4096;

/// One program header, the fields the flatten step needs.
struct Phdr64 {
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
}

fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    let mut w = [0u8; 8];
    w.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(w)
}

/// Turns cargo's static-PIE ELF into the loader's flat memory image:
/// every `PT_LOAD`'s file bytes land at its link-time `p_vaddr`, the
/// `.bss` tails and the inter-segment gaps are zero, the length is
/// `max(vaddr + memsz)` rounded up to a page. The ELF header and the
/// phdr table ride along inside the first (vaddr 0) segment — the
/// image stays a parseable ELF for the loader's `PT_DYNAMIC` walk
/// (in a flat image a VA *is* a file offset).
///
/// Refuses, loudly, everything the loader would refuse downstream:
/// non-ELF, non-x86_64, non-ET_DYN. A `PT_TLS` rides along
/// (2026-12-07): its `.tdata` lies inside a `PT_LOAD`, so the flat
/// image already holds the template at its VA, and the plan parser
/// records it for the loader (`nomad::tls`).
fn flatten_memory_image(raw: &[u8]) -> Result<Vec<u8>, String> {
    const PT_LOAD: u32 = 1;
    if raw.len() < 64 {
        return Err("shorter than an ELF header".into());
    }
    if &raw[0..4] != b"\x7fELF" {
        return Err("not an ELF".into());
    }
    if raw[4] != 2 || raw[5] != 1 {
        return Err("not ELF64 little-endian".into());
    }
    let etype = rd_u16(raw, 16);
    let machine = rd_u16(raw, 18);
    if machine != 0x3E {
        return Err(format!("not x86-64 (e_machine={machine:#x})"));
    }
    if etype != 3 {
        return Err(format!("not ET_DYN/PIE (e_type={etype}; the loader builds from PIE only)"));
    }
    let phoff = rd_u64(raw, 32) as usize;
    let phentsize = rd_u16(raw, 54) as usize;
    let phnum = rd_u16(raw, 56) as usize;
    if phentsize != 56 || phnum == 0 || phnum > 64 {
        return Err(format!("bad phdr table (entsize={phentsize}, num={phnum})"));
    }
    let mut loads: Vec<Phdr64> = Vec::new();
    for i in 0..phnum {
        let p = phoff + i * phentsize;
        if p + 56 > raw.len() {
            return Err("phdr table overruns the file".into());
        }
        let ptype = rd_u32(raw, p);
        if ptype != PT_LOAD {
            continue;
        }
        loads.push(Phdr64 {
            offset: rd_u64(raw, p + 8),
            vaddr: rd_u64(raw, p + 16),
            filesz: rd_u64(raw, p + 32),
            memsz: rd_u64(raw, p + 40),
        });
    }
    if loads.is_empty() {
        return Err("no PT_LOAD".into());
    }
    // The image length: every segment's memory end, page-rounded up.
    let mut image_end: u64 = 0;
    for ph in &loads {
        let end = ph
            .vaddr
            .checked_add(ph.memsz)
            .ok_or_else(|| "vaddr+memsz wraps".to_string())?;
        image_end = image_end.max(end);
    }
    let len = ((image_end + PAGE - 1) / PAGE) * PAGE;
    let mut flat = vec![0u8; len as usize];
    // The ELF header + the phdr table ride first (a PT_LOAD at vaddr 0
    // normally covers them; the explicit copy keeps the image parseable
    // even for odd layouts — the same bytes, written twice at worst).
    let ehdr_len = 64 + phnum * phentsize;
    if phoff + ehdr_len <= raw.len() {
        let take = ehdr_len.min(len as usize);
        flat[..take].copy_from_slice(&raw[..take]);
    }
    for ph in &loads {
        let src = ph.offset as usize;
        let take = ph.filesz as usize;
        let dst = ph.vaddr as usize;
        if src + take > raw.len() {
            return Err(format!(
                "PT_LOAD file span [{:#x}..{:#x}) overruns the file ({:#x})",
                src,
                src + take,
                raw.len()
            ));
        }
        if dst + take > flat.len() {
            return Err(format!(
                "PT_LOAD memory span [{:#x}..{:#x}) overruns the image ({:#x})",
                dst,
                dst + take,
                flat.len()
            ));
        }
        flat[dst..dst + take].copy_from_slice(&raw[src..src + take]);
    }
    Ok(flat)
}

/// Trims a raw ELF to its loadable bytes: everything past the last
/// `PT_LOAD`'s (and `PT_DYNAMIC`'s) file bytes — the section headers,
/// the symbols, the debug info — goes, and the header's section-table
/// words are zeroed (a loader walks program headers only). The FS
/// serves the result; SRV.Dev parses and relocates it.
fn trim_elf(raw: &[u8]) -> Result<Vec<u8>, String> {
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    if raw.len() < 64 || &raw[0..4] != b"\x7fELF" || raw[4] != 2 || raw[5] != 1 {
        return Err("not a little-endian ELF64".into());
    }
    let phoff = rd_u64(raw, 32) as usize;
    let phentsize = rd_u16(raw, 54) as usize;
    let phnum = rd_u16(raw, 56) as usize;
    if phentsize != 56 || phoff + phnum * 56 > raw.len() {
        return Err("program headers outside the file".into());
    }
    let mut end = phoff + phnum * 56;
    for i in 0..phnum {
        let p = phoff + i * 56;
        let kind = rd_u32(raw, p);
        if kind == PT_LOAD || kind == PT_DYNAMIC {
            let off = rd_u64(raw, p + 8) as usize;
            let filesz = rd_u64(raw, p + 32) as usize;
            end = end.max(off + filesz);
        }
    }
    if end > raw.len() {
        return Err("a segment runs past the file".into());
    }
    let mut out = raw[..end].to_vec();
    out[40..48].copy_from_slice(&0u64.to_le_bytes()); // e_shoff
    out[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum
    out[62..64].copy_from_slice(&0u16.to_le_bytes()); // e_shstrndx
    Ok(out)
}

// ---------------------------------------------------------------------------
// The VarTable page generator (the frozen format's own writer)
// ---------------------------------------------------------------------------

/// One manifest fact.
enum Fact {
    U64(String, u64),
    Str(String, String),
}

/// Parses one manifest into facts (the readable form).
fn parse_manifest(path: &Path) -> Vec<Fact> {
    let text = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut words = line.split_whitespace();
        let kind = words.next().expect("a fact's kind");
        let name = words.next().expect("a fact's name").to_string();
        let value = words.next().expect("a fact's value");
        match kind {
            "u64" => out.push(Fact::U64(name, value.parse().expect("a u64 value"))),
            "str" => out.push(Fact::Str(name, value.to_string())),
            other => panic!("{}: unknown fact kind {other}", path.display()),
        }
    }
    out
}

/// The FNV-1a over the name (the loader's frozen lookup's own word).
fn var_id(name: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in name.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// The entry kinds (the frozen table's own words).
const KIND_U64: u64 = 1;
const KIND_STRING: u64 = 2;
/// The frozen VarTable format version (the reader's own word — pinned
/// by every facts test).
const VAR_FORMAT_VERSION: u64 = 5;

/// Builds one page-aligned VarTable out of the manifest.
///
/// The layout (the reader's own frozen shape, restated):
/// `+0` version (u64), `+8` count, `+16` entries_off (40),
/// `+24` strings_off, `+32` strings_len, then `count` entries of 40
/// bytes (`id`, `kind`, `value` | `offset`, `len`), then the strings.
fn var_table_page(manifest: &Path) -> Vec<u8> {
    var_table_of(&parse_manifest(manifest))
}

/// The VarTable writer over facts in hand (the generated pages' road).
fn var_table_of(facts: &[Fact]) -> Vec<u8> {
    let count = facts.len() as u64;
    let entries_off = 40usize;
    let strings_off = entries_off + facts.len() * 40;
    let mut strings: Vec<u8> = Vec::new();
    let mut entries: Vec<u8> = Vec::new();
    for fact in facts {
        entries.extend_from_slice(&var_id(name_of(fact)).to_le_bytes());
        match fact {
            Fact::U64(_, v) => {
                entries.extend_from_slice(&KIND_U64.to_le_bytes());
                entries.extend_from_slice(&v.to_le_bytes());
                entries.extend_from_slice(&0u64.to_le_bytes());
                entries.extend_from_slice(&0u64.to_le_bytes());
            }
            Fact::Str(_, s) => {
                entries.extend_from_slice(&KIND_STRING.to_le_bytes());
                entries.extend_from_slice(&0u64.to_le_bytes());
                entries.extend_from_slice(&strings.len().to_le_bytes());
                strings.extend_from_slice(s.as_bytes());
                strings.push(0);
                entries.extend_from_slice(&(s.len() as u64).to_le_bytes());
            }
        }
    }
    let mut out = Vec::new();
    out.extend_from_slice(&VAR_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(entries_off as u64).to_le_bytes());
    out.extend_from_slice(&(strings_off as u64).to_le_bytes());
    out.extend_from_slice(&(strings.len() as u64).to_le_bytes());
    out.extend_from_slice(&entries);
    out.extend_from_slice(&strings);
    // The page alignment (the init's embedding discipline: whole
    // pages, the facts' own budget).
    while out.len() % 4096 != 0 {
        out.push(0);
    }
    out
}

fn name_of(fact: &Fact) -> &str {
    match fact {
        Fact::U64(n, _) | Fact::Str(n, _) => n,
    }
}

/// The script's own self-check (the VarTable writer against the
/// frozen shape — the facts pages must open under the same
/// `VarWindow::open` every server runs).
#[cfg(test)]
mod tests {
    use super::*;

    /// A generated page holds the frozen header shape and round-trips
    /// its facts through the reader crate itself (the strongest check
    /// the tool can run: the real reader, not a restatement).
    #[test]
    fn a_generated_page_round_trips() {
        let dir = std::env::temp_dir().join("build-bundle-selftest");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("probe.txt");
        fs::write(
            &path,
            "# the probe manifest\nu64 probe.one 7\nstr probe.word kerberos\n",
        )
        .unwrap();
        let page = var_table_page(&path);
        assert_eq!(page.len() % 4096, 0, "the page's own alignment");

        // The frozen header (the reader's own shape).
        let h = |at: usize| u64::from_le_bytes(page[at..at + 8].try_into().unwrap());
        assert_eq!(h(0), VAR_FORMAT_VERSION);
        assert_eq!(h(8), 2);
        assert_eq!(h(16), 40);
        assert_eq!(h(24), 40 + 2 * 40);

        // The reader crate itself opens the page (the real discipline —
        // the same `VarWindow` every server runs).
        let w = boot_protocol::vars::VarWindow::open(&page).expect("the frozen reader opens");
        assert_eq!(w.u64_var(var_id("probe.one")), Ok(7));
        assert_eq!(w.str_var(var_id("probe.word")), Ok("kerberos"));
    }
}

/// The commands `native/build-utils.sh` builds that land in
/// //system/binaries (`shut` needs a power grant: not in the image).
const NATIVE_COMMANDS: &[&str] = &["ld", "catf", "cpf", "crd", "dlf", "mvf", "chn", "lvolfs", "date", "load", "tasks", "pst", "usr", "chpass", "salvol", "invol", "devtree"];

const FULL_COMMANDS: &[&str] = &[
    "part", "df", "uptime", "free", "logread", "stat",
    "head", "tail", "grep", "wc", "hexdump", "netstat", "find", "du", "resolve", "tcpcheck", "sha256sum",
];

fn native_commands(full: bool) -> impl Iterator<Item = &'static &'static str> {
    let extra = if full { FULL_COMMANDS } else { &[] };
    NATIVE_COMMANDS.iter().chain(extra)
}

/// The native utilities (`native/utils`, SHELL.md §9.3) for the root
/// volume's //system: each ELF with its sidecar manifest (unsigned:
/// the stand's development gate). `shut` needs a power grant the manifest
/// schema does not offer, so it stays out of the image.
fn bundle_native_utils(root: &Path, images_dir: &Path, full: bool) {
    let out = root.join("target/native/bin");
    run_checked(
        Command::new("sh").arg(root.join("native/build-utils.sh")).arg(&out)
            .env("NOMAD_SDK", root.join("target/sdk")),
        "native utilities build",
    );
    let fs_dir = images_dir.join("fs");
    for cmd in native_commands(full) {
        let raw = fs::read(out.join(cmd)).expect("read a native utility");
        let mut manifest = fs::read(out.join(format!("{cmd}.xml"))).expect("read a utility manifest");
        while manifest.last() == Some(&b'\n') {
            manifest.pop();
        }
        manifest.extend([0; 64]);
        let files = [(cmd.to_string(), trim_elf(&raw).expect("trim a utility ELF")), (format!("{cmd}.mf"), manifest)];
        for (name, bytes) in files {
            fs::write(fs_dir.join(&name), &bytes).expect("write a utility file");
        }
    }
}


/// Lynx (ports/lynx): the browser, its configuration and start page.
fn bundle_lynx(root: &Path, fs_dir: &Path) {
    run_checked(Command::new("python3").arg(root.join("ports/lynx/build.py")), "Lynx build");
    let out = root.join("target/lynx");
    let raw = fs::read(out.join("lynx")).expect("read Lynx");
    fs::write(fs_dir.join("lynx"), trim_elf(&raw).expect("trim Lynx ELF")).expect("write Lynx");
    let mut manifest = b"<app name=\"lynx\"><grant service=\"fs\"/><grant service=\"net\"/></app>".to_vec();
    manifest.extend([0; 64]);
    fs::write(fs_dir.join("lynx.mf"), manifest).expect("write the Lynx manifest");
    for name in LYNX_DATA {
        fs::copy(out.join("data").join(name), fs_dir.join(name)).expect("copy Lynx data");
    }
}

const LYNX_DATA: &[&str] = &["lynx.cfg", "lynx.lss", "start.html"];

/// The root volume's tree for the USB stick (`scripts/build.py usb`):
/// `//system/binaries` holds the commands, `//system/drv` the
/// drivers, `//system/configs` the configuration, `//games` and
/// `//home` the rest. Built from the boot files staged above, so the
/// disk and the boot set carry the same bytes.
/// A fresh GUID (text form, version 4 layout) for the root partition:
/// one per build, so a stick of another build never becomes `//`.
/// `NOMAD_ROOT_GUID` pins it (a reproducible image).
fn root_volume_guid() -> String {
    if let Ok(pinned) = std::env::var("NOMAD_ROOT_GUID") {
        return pinned.to_ascii_lowercase();
    }
    let mut bytes = [0u8; 16];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut bytes))
        .expect("read /dev/urandom");
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// The fork names srv-fs serves (permabi::MANIFEST_FORK, srv-dev's
/// DRIVER_FORK): an app's signed sidecar, a driver's manifest.
const MANIFEST_FORK: &str = "nomad.manifest";
const DRIVER_FORK: &str = "nomad.driver";

fn stage_root_tree(images_dir: &Path, full: bool) {
    let fs_dir = images_dir.join("fs");
    let tree = images_dir.join("root");
    if tree.exists() {
        fs::remove_dir_all(&tree).expect("clear the root tree");
    }
    let place = |dir: &str, names: &[&str]| {
        let at = tree.join(dir);
        fs::create_dir_all(&at).expect("create a root tree directory");
        for name in names {
            fs::copy(fs_dir.join(name), at.join(name)).expect("copy into the root tree");
        }
    };
    // A file's fork: the staged bytes at `<dir>/.forks/<file>/<fork>`
    // (srv-fs's emulation on a backing without native forks).
    let fork = |dir: &str, file: &str, fork: &str, staged: &str| {
        let at = tree.join(dir).join(".forks").join(file);
        fs::create_dir_all(&at).expect("create a fork home");
        fs::copy(fs_dir.join(staged), at.join(fork)).expect("copy a fork");
    };
    let commands: Vec<_> = native_commands(full).copied().collect();
    place("system/binaries", &commands);
    for cmd in native_commands(full) {
        fork("system/binaries", cmd, MANIFEST_FORK, &format!("{cmd}.mf"));
    }
    for (_, _, elf, _, manifest) in drivers(full) {
        place("system/drv", &[*elf]);
        fork("system/drv", elf, DRIVER_FORK, manifest);
    }
    place("system/configs", &[]);
    // The login script of every console session (lwsyslogin runs it,
    // then /home/<user>/session.nsh): nsh builtins, one per line.
    fs::write(
        tree.join("system/configs/session.nsh"),
        "# Every session runs this at login, then /home/<user>/session.nsh.\n\
         # nsh builtins: path add|first|del|set DIR..., env NAME=value, env del NAME.\n\
         path set /system/binaries /games/nethack /apps/lynx\n\
         env LANG=C.UTF-8\n",
    )
    .expect("write the session script");
    place("system/lib", &[]);
    place("games/nethack", &["nethack", "nhdat", "license", "symbols"]);
    fork("games/nethack", "nethack", MANIFEST_FORK, "nethack.mf");
    place("apps/lynx", &["lynx"]);
    place("apps/lynx", LYNX_DATA);
    fork("apps/lynx", "lynx", MANIFEST_FORK, "lynx.mf");
    place("home/sergey", &[]);
    println!("root tree {}", tree.display());
}

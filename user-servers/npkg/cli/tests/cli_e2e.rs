use std::fs;
use std::process::Command;

use npkg_format::elf::build_test_elf;
use npkg_format::{hex_encode, sha256};

fn npkg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_npkg")
}

fn run_ok(args: &[&str]) -> String {
    let out = Command::new(npkg_bin())
        .args(args)
        .output()
        .expect("run npkg");
    assert!(
        out.status.success(),
        "npkg {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn field(output: &str, key: &str) -> String {
    for line in output.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest.trim().to_string();
        }
    }
    panic!("missing field '{key}' in:\n{output}");
}

#[test]
fn cli_end_to_end_spec_build_batch_txn_rpm_and_giraffa() {
    let tmp = std::env::temp_dir().join(format!("npkg-cli-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("libs1")).unwrap();
    fs::create_dir_all(tmp.join("libs2")).unwrap();

    let p = |name: &str| tmp.join(name).to_string_lossy().into_owned();

    // 1. Keygen: root CA, intermediate CA, publisher leaf.
    let root_pub = field(&run_ok(&["keygen", &p("root.key")]), "pubkey:");
    let inter_out = run_ok(&["keygen", &p("inter.key")]);
    let inter_pub = field(&inter_out, "pubkey:");
    let inter_id = field(&inter_out, "key_id:");
    let leaf_pub = field(&run_ok(&["keygen", &p("leaf.key")]), "pubkey:");

    run_ok(&[
        "cert-issue", "--issuer", &p("root.key"), "--subject-pub", &inter_pub,
        "--purposes", "app-sign,ca", "--days", "30", "--path-len", "1", "--out", &p("inter.cert"),
    ]);
    run_ok(&[
        "cert-issue", "--issuer", &p("inter.key"), "--subject-pub", &leaf_pub,
        "--purposes", "app-sign", "--days", "7", "--path-len", "0", "--out", &p("leaf.cert"),
    ]);

    let root_dir = p("sysroot");
    run_ok(&["--root", &root_dir, "trust", "init"]);
    run_ok(&[
        "--root", &root_dir, "trust", "add-anchor",
        "--pub", &root_pub, "--purposes", "app-sign,ca", "--path-len", "2",
    ]);

    // 2. Build two incompatible versions of libmath.so.
    let lib1_bytes = build_test_elf(Some("libmath.so"), &[], b"math-v1");
    let lib2_bytes = build_test_elf(Some("libmath.so"), &[], b"math-v2");
    let h1 = hex_encode(&sha256(&lib1_bytes));
    let h2 = hex_encode(&sha256(&lib2_bytes));
    fs::write(p("libs1/libmath.so"), &lib1_bytes).unwrap();
    fs::write(p("libs2/libmath.so"), &lib2_bytes).unwrap();

    run_ok(&[
        "pack", "--kind", "library", "--name", "libmath", "--version", "1.0.0",
        "--key", &p("leaf.key"), "--cert", &p("leaf.cert"), "--cert", &p("inter.cert"),
        "--file", &format!("lib:lib/libmath.so={}", p("libs1/libmath.so")),
        "--out", &p("libmath-1.npk"),
    ]);
    run_ok(&[
        "pack", "--kind", "library", "--name", "libmath", "--version", "2.0.0",
        "--key", &p("leaf.key"), "--cert", &p("leaf.cert"), "--cert", &p("inter.cert"),
        "--file", &format!("lib:lib/libmath.so={}", p("libs2/libmath.so")),
        "--out", &p("libmath-2.npk"),
    ]);

    // 3. Build calc v1 and v2 via declarative spec (`npkg build`) with auto DT_NEEDED pinning!
    let exe1 = build_test_elf(None, &["libmath.so"], b"calc-v1");
    let exe2 = build_test_elf(None, &["libmath.so"], b"calc-v2");
    fs::write(p("calc1"), &exe1).unwrap();
    fs::write(p("calc2"), &exe2).unwrap();
    fs::write(p("idle.svg"), "<svg/>").unwrap();

    fs::write(
        p("calc1.spec"),
        "[package]\nname = \"calc\"\nversion = \"1.0.0\"\nkind = \"app\"\n\n\
         [capabilities]\ngrants = [\"fs\", \"wayland\"]\nfs_handles = 256\n\n\
         [desktop]\nid = \"giraffa-calc\"\nname = \"Calc\"\ncategory = \"Utilities\"\naccepts = [\"text/x-calc\"]\nsettings = true\n\n\
         [files]\nexe:bin/calc = \"calc1\"\n\n\
         [forks]\nbin/calc:idle.svg = \"idle.svg\"\n",
    ).unwrap();
    fs::write(
        p("calc2.spec"),
        "[package]\nname = \"calc\"\nversion = \"2.0.0\"\nkind = \"app\"\n\n\
         [capabilities]\ngrants = [\"fs\", \"wayland\"]\nfs_handles = 256\n\n\
         [files]\nexe:bin/calc = \"calc2\"\n",
    ).unwrap();

    run_ok(&[
        "build", &p("calc1.spec"), "--key", &p("leaf.key"),
        "--cert", &p("leaf.cert"), "--cert", &p("inter.cert"),
        "--lib-dir", &p("libs1"), "--out", &p("calc-1.npk"),
    ]);
    run_ok(&[
        "build", &p("calc2.spec"), "--key", &p("leaf.key"),
        "--cert", &p("leaf.cert"), "--cert", &p("inter.cert"),
        "--lib-dir", &p("libs2"), "--out", &p("calc-2.npk"),
    ]);

    // 4. Dry-run batch install (`--test`) must leave /apps empty.
    let dry = run_ok(&["--root", &root_dir, "install", &p("calc-1.npk"), &p("libmath-1.npk"), "--test"]);
    assert!(dry.contains("dry-run OK: 2 package(s)"));
    assert!(!tmp.join("sysroot/apps/calc").exists());

    // 5. Real batch install commits app + lib together in gen-1!
    let inst1 = run_ok(&["--root", &root_dir, "install", &p("calc-1.npk"), &p("libmath-1.npk"), "--user", "tester"]);
    assert!(inst1.contains("generation: gen-1"));
    assert_eq!(hex_encode(&sha256(&fs::read(tmp.join("sysroot/apps/calc/lib/libmath.so")).unwrap())), h1);

    // 6. RPM queries & GiraffaDesktop forks.
    assert!(run_ok(&["--root", &root_dir, "files", "calc"]).contains("file.mf"));
    assert!(run_ok(&["--root", &root_dir, "files", "calc"]).contains("idle.svg"));
    assert!(run_ok(&["--root", &root_dir, "owner", "/apps/calc/bin/calc"]).contains("calc"));
    assert!(run_ok(&["--root", &root_dir, "owner", "/apps/calc/lib/libmath.so"]).contains("libmath"));
    assert!(run_ok(&["--root", &root_dir, "provides", "mime:text/x-calc"]).contains("calc"));
    assert!(run_ok(&["--root", &root_dir, "provides", "libmath.so"]).contains("libmath"));
    assert!(run_ok(&["--root", &root_dir, "requires", "calc"]).contains("libmath.so"));
    assert!(run_ok(&["--root", &root_dir, "whatrequires", "libmath.so"]).contains("calc"));

    // 7. Upgrade to calc v2 + libmath v2, verify, rollback to gen 1, and GC v2.
    run_ok(&["--root", &root_dir, "install", &p("libmath-2.npk"), &p("calc-2.npk"), "--user", "tester"]);
    assert_eq!(hex_encode(&sha256(&fs::read(tmp.join("sysroot/apps/calc/lib/libmath.so")).unwrap())), h2);
    run_ok(&["--root", &root_dir, "verify"]);
    run_ok(&["--root", &root_dir, "rollback", "1"]);
    assert_eq!(hex_encode(&sha256(&fs::read(tmp.join("sysroot/apps/calc/lib/libmath.so")).unwrap())), h1);
    let gc_out = run_ok(&["--root", &root_dir, "gc", "--keep", "1"]);
    assert!(gc_out.contains("gc removed 2 derivation(s), kept 2"));

    // 8. Signature receipt & revocation audit.
    let sig_out = run_ok(&["--root", &root_dir, "sig", "calc"]);
    assert!(sig_out.contains("verdict:      VERIFIED"));
    assert!(sig_out.contains("chain_len:    3"));

    run_ok(&["--root", &root_dir, "trust", "revoke", "--key-id", &inter_id]);
    let rev_out = Command::new(npkg_bin()).args(["--root", &root_dir, "audit"]).output().expect("run audit");
    assert!(!rev_out.status.success());
    assert!(String::from_utf8_lossy(&rev_out.stdout).contains("REVOKED"));

    let _ = fs::remove_dir_all(&tmp);
}

/// A real program without libc: prints its arguments and LD_LIBRARY_PATH, ends with 7.
#[cfg(target_arch = "x86_64")]
const PROBE_C: &str = r#"
static long sys(long n, long a, long b, long c) {
  long r;
  __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
  return r;
}
static void line(const char *s) {
  long n = 0;
  while (s[n]) n++;
  sys(1, 1, (long)s, n);
  sys(1, 1, (long)"\n", 1);
}
__attribute__((used)) void probe(long *sp) {
  long argc = sp[0];
  char **argv = (char **)(sp + 1), **env = argv + argc + 1;
  for (long i = 1; i < argc; i++) line(argv[i]);
  for (; *env; env++) {
    const char *want = "LD_LIBRARY_PATH=", *e = *env;
    while (*want && *want == *e) want++, e++;
    if (!*want) line(*env);
  }
  sys(60, 7, 0, 0);
}
__asm__(".globl _start\n_start: mov %rsp, %rdi\n and $-16, %rsp\n call probe\n");
"#;

#[test]
#[cfg(target_arch = "x86_64")]
fn run_starts_only_what_was_signed() {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let tmp = std::env::temp_dir().join(format!("npkg-cli-run-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let p = |name: &str| tmp.join(name).to_string_lossy().into_owned();
    fs::write(p("probe.c"), PROBE_C).unwrap();
    let cc = Command::new("cc")
        .args(["-O1", "-nostdlib", "-static", "-fno-stack-protector", "-o", &p("probe"), &p("probe.c")])
        .status()
        .expect("run cc");
    assert!(cc.success());
    fs::write(p("libmath.so"), build_test_elf(Some("libmath.so"), &[], b"math")).unwrap();

    let key = run_ok(&["keygen", &p("dev.key")]);
    let root = p("sysroot");
    run_ok(&["--root", &root, "trust", "init"]);
    run_ok(&[
        "--root", &root, "trust", "add-anchor", "--pub", &field(&key, "pubkey:"),
        "--purposes", "app-sign,ca", "--path-len", "1",
    ]);
    fs::write(
        p("probe.spec"),
        "[package]\nname = \"probe\"\nversion = \"1.0.0\"\nkind = \"app\"\n\n\
         [files]\nexe:bin/probe = \"probe\"\nlib:lib/libmath.so = \"libmath.so\"\n",
    )
    .unwrap();
    run_ok(&["build", &p("probe.spec"), "--key", &p("dev.key"), "--out", &p("probe.npk")]);
    run_ok(&["--root", &root, "install", &p("probe.npk")]);

    let run = |target: &str| {
        let mut c = Command::new(npkg_bin());
        c.args(["--root", &root, "run", target]).env("LD_LIBRARY_PATH", "/inherited");
        c
    };
    // Arguments reach the program byte for byte, options included.
    let odd = std::ffi::OsString::from_vec(b"/doc/\xff.txt".to_vec());
    for target in ["probe", "probe/probe", "probe/bin/probe"] {
        let out = run(target).arg("--root").arg(&odd).output().unwrap();
        assert_eq!(out.status.code(), Some(7), "{}", String::from_utf8_lossy(&out.stderr));
        let mut want = b"--root\n".to_vec();
        want.extend_from_slice(odd.as_bytes());
        assert!(out.stdout.starts_with(&want), "{:?}", String::from_utf8_lossy(&out.stdout));
    }

    let refused = |target: &str, why: &str| {
        let out = run(target).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{target}");
        assert!(out.stdout.is_empty(), "{target} was started");
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(err.contains(why), "{err}");
    };
    refused("nope", "nope");
    refused("probe/lib/libmath.so", "libmath.so");
    refused("probe/../probe/bin/probe", "executable");

    // A changed program is not started, although its signature is still on record.
    let image = tmp.join("sysroot/apps/probe/bin/probe");
    let good = fs::read(&image).unwrap();
    let mut bad = good.clone();
    bad.push(0);
    fs::write(&image, &bad).unwrap();
    refused("probe", "/apps/probe/bin/probe");
    fs::write(&image, &good).unwrap();
    assert_eq!(run("probe").output().unwrap().status.code(), Some(7));

    run_ok(&["--root", &root, "trust", "revoke", "--key-id", &field(&key, "key_id:")]);
    refused("probe", "");
    let _ = fs::remove_dir_all(&tmp);
}

/// The program gets the library that was pinned at build time, and only that one.
#[test]
#[cfg(target_arch = "x86_64")]
fn run_gives_the_pinned_library_or_nothing() {
    let tmp = std::env::temp_dir().join(format!("npkg-cli-lib-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let p = |name: &str| tmp.join(name).to_string_lossy().into_owned();
    let cc = |args: &[&str]| {
        let base = ["-O1", "-nostdlib", "-fno-stack-protector"];
        assert!(Command::new("cc").args(base).args(args).status().expect("run cc").success());
    };
    fs::write(p("lib.c"), "int answer(void) { return CODE; }\n").unwrap();
    for (dir, code) in [("pinned", "-DCODE=42"), ("other", "-DCODE=13")] {
        fs::create_dir_all(tmp.join(dir)).unwrap();
        let out = p(&format!("{dir}/libanswer.so"));
        cc(&["-shared", "-fPIC", "-Wl,-soname,libanswer.so", code, "-o", &out, &p("lib.c")]);
    }
    // Ends with what the library says, after printing its arguments and library path.
    let probe = PROBE_C.replace("sys(60, 7, 0, 0);", "extern int answer(void); sys(60, answer(), 0, 0);");
    fs::write(p("probe.c"), probe).unwrap();
    cc(&["-o", &p("probe"), &p("probe.c"), &p("pinned/libanswer.so")]);

    let key = run_ok(&["keygen", &p("dev.key")]);
    let root = p("sysroot");
    run_ok(&["--root", &root, "trust", "init"]);
    run_ok(&[
        "--root", &root, "trust", "add-anchor", "--pub", &field(&key, "pubkey:"),
        "--purposes", "app-sign,ca", "--path-len", "1",
    ]);
    fs::write(
        p("probe.spec"),
        "[package]\nname = \"probe\"\nversion = \"1.0.0\"\nkind = \"app\"\n\n[files]\nexe:bin/probe = \"probe\"\n",
    )
    .unwrap();
    run_ok(&[
        "build", &p("probe.spec"), "--key", &p("dev.key"), "--lib-dir", &p("pinned"), "--out", &p("probe.npk"),
    ]);
    run_ok(&[
        "pack", "--kind", "library", "--name", "libanswer", "--version", "1.0.0", "--key", &p("dev.key"),
        "--file", &format!("lib:lib/libanswer.so={}", p("pinned/libanswer.so")), "--out", &p("lib.npk"),
    ]);
    run_ok(&["--root", &root, "install", &p("probe.npk"), &p("lib.npk")]);

    // Another library of the same name comes from the session: the pinned one wins.
    // The root is relative here; the program must get a path that is not.
    let run = || {
        Command::new(npkg_bin())
            .current_dir(&tmp)
            .args(["--root", "sysroot", "run", "probe"])
            .env("LD_LIBRARY_PATH", p("other"))
            .output()
            .unwrap()
    };
    let out = run();
    assert_eq!(out.status.code(), Some(42), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("LD_LIBRARY_PATH={root}/apps/probe/lib:{}\n", p("other"))
    );

    let lib = tmp.join("sysroot/apps/probe/lib/libanswer.so");
    fs::copy(tmp.join("other/libanswer.so"), &lib).unwrap();
    let out = run();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("/apps/probe/lib/libanswer.so"));
    let _ = fs::remove_dir_all(&tmp);
}

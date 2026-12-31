mod common;

use common::*;
use npkg_format::archive::{ArchiveFile, FileKind, PackageArchive, PackageKind, PackageMeta};
use npkg_format::elf::build_test_elf;
use npkg_format::manifest::{RIGHT_FS, RIGHT_NET};
use npkg_format::{MANIFEST_FORK, sha256};
use npkg_store::{
    AuditState, MemFs, MockLauncher, PkgFs, StoreEngine, StoreError, TxnAction, TxnOptions,
};

#[test]
fn nix_like_multi_version_library_isolation_under_apps() {
    let keys = Keys::new(false);
    let mut engine = StoreEngine::new(MemFs::new(), keys.oracle.clone());
    engine.init().unwrap();

    let (lib_v1, hash_v1) = build_lib_pkg("libmath", "1.0.0", "libmath.so", &[], b"math-v1", &keys.leaf_seed, keys.chain());
    let (lib_v2, hash_v2) = build_lib_pkg("libmath", "2.0.0", "libmath.so", &[], b"math-v2", &keys.leaf_seed, keys.chain());
    assert_ne!(hash_v1, hash_v2);

    let opts = keys.sign_opts(false);
    engine.install(&lib_v1, &opts).unwrap();
    engine.install(&lib_v2, &opts).unwrap();

    let app_old = build_app_pkg("calc-old", "1.0.0", &["libmath.so"], &[("libmath.so", hash_v1)], RIGHT_FS, b"old-exe", &keys.leaf_seed, keys.chain());
    let app_new = build_app_pkg("calc-new", "2.0.0", &["libmath.so"], &[("libmath.so", hash_v2)], RIGHT_FS | RIGHT_NET, b"new-exe", &keys.leaf_seed, keys.chain());
    engine.install(&app_old, &opts).unwrap();
    engine.install(&app_new, &opts).unwrap();

    assert_eq!(sha256(&engine.fs.read_file("/apps/calc-old/lib/libmath.so").unwrap()), hash_v1);
    assert_eq!(sha256(&engine.fs.read_file("/apps/calc-new/lib/libmath.so").unwrap()), hash_v2);
    assert!(engine.fs.xget("/apps/calc-old/bin/calc-old", MANIFEST_FORK).is_ok());
    assert!(!engine.fs.exists("/system"));
    assert!(!engine.fs.exists("/lib"));

    let verify = engine.verify(None).unwrap();
    assert!(verify.is_ok(), "failures: {:?}", verify.failures);

    let mut launcher = MockLauncher::default();
    engine.run(&mut launcher, "calc-old", None, vec![], vec![], "/apps/calc-old".into(), Some(NOW)).unwrap();
    engine.run(&mut launcher, "calc-new", None, vec![], vec![], "/apps/calc-new".into(), Some(NOW)).unwrap();
    assert_eq!(launcher.launched[0].lib_dir, "/apps/calc-old/lib");
    assert_eq!(launcher.launched[1].lib_dir, "/apps/calc-new/lib");
}

#[test]
fn atomic_batch_transaction_and_dry_run() {
    let keys = Keys::new(false);
    let mut engine = StoreEngine::new(MemFs::new(), keys.oracle.clone());
    engine.init().unwrap();

    let (lib_v1, h1) = build_lib_pkg("libcore", "1.0.0", "libcore.so", &[], b"core-1", &keys.leaf_seed, keys.chain());
    // Pass app BEFORE lib in the batch — transaction must order libs first.
    let app = build_app_pkg("viewer", "1.0.0", &["libcore.so"], &[("libcore.so", h1)], RIGHT_FS | RIGHT_NET, b"viewer", &keys.leaf_seed, keys.chain());
    let actions = vec![TxnAction::Install(app), TxnAction::Install(lib_v1)];

    // Dry-run (`--test`) must verify everything and leave /apps untouched.
    let dry = engine.execute_txn(&actions, &TxnOptions { install: keys.sign_opts(false), dry_run: true }).unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.installed.len(), 2);
    assert_eq!(dry.planned_capabilities, vec![("viewer".into(), RIGHT_FS | RIGHT_NET)]);
    assert!(engine.list_store().is_empty());
    assert!(!engine.fs.exists("/apps/viewer"));

    // Real commit installs both in a SINGLE generation.
    let committed = engine.execute_txn(&actions, &TxnOptions { install: keys.sign_opts(false), dry_run: false }).unwrap();
    assert_eq!(committed.generation, Some(1));
    assert_eq!(sha256(&engine.fs.read_file("/apps/viewer/lib/libcore.so").unwrap()), h1);
}

#[test]
fn giraffa_widget_datatype_theme_and_rpm_queries() {
    let keys = Keys::new(false);
    let mut engine = StoreEngine::new(MemFs::new(), keys.oracle.clone());
    engine.init().unwrap();
    let opts = keys.sign_opts(false);

    // 1. Widget with GiraffaDesktop file.mf + icon forks.
    let widget_mf = b"[app]\nid = \"giraffa-clock\"\nname = \"Clock\"\nrole = \"widget\"\naccepts = [\"text/plain\"]\n\n[widget]\nslots = [\"rail\", \"desktop\"]\nsize = \"small\"\n\n[settings]\n";
    let widget = build_app_pkg_with_forks(
        PackageKind::Widget,
        "giraffa-clock",
        "1.0.0",
        &[],
        &[],
        RIGHT_FS,
        b"clock",
        vec![
            ("file.mf".into(), widget_mf.to_vec()),
            ("idle.svg".into(), b"<svg id=\"idle\"/>".to_vec()),
            ("active.svg".into(), b"<svg id=\"active\"/>".to_vec()),
        ],
        &keys.leaf_seed,
        keys.chain(),
    );
    engine.install(&widget, &opts).unwrap();
    assert_eq!(engine.fs.xget("/apps/giraffa-clock/bin/giraffa-clock", "file.mf").unwrap(), widget_mf);
    assert_eq!(engine.fs.xget("/apps/giraffa-clock/bin/giraffa-clock", "idle.svg").unwrap(), b"<svg id=\"idle\"/>");

    // The desktop reads a plain file, with a command that is the store's word.
    let entry = engine.fs.read_file("/apps/giraffa-clock/desktop.giraffa-app").unwrap();
    let entry = String::from_utf8(entry).unwrap();
    assert!(entry.contains("exec = [\"/apps/giraffa-clock/bin/giraffa-clock\"]\nid = \"giraffa-clock\""), "{entry}");
    assert!(entry.contains("slots = [\"rail\", \"desktop\"]"), "{entry}");

    // 2. Datatype plugin materialized into /apps/.datatypes/.
    let dt_so = build_test_elf(Some("ppm.datatype"), &[], b"ppm-v1");
    let mut dt_pkg = PackageArchive {
        meta: PackageMeta {
            name: "ppm-datatype".into(),
            version: "1.0.0".into(),
            kind: PackageKind::Datatype,
            description: "PPM image datatype".into(),
            deps: Vec::new(),
        },
        files: vec![ArchiveFile {
            rel_path: "ppm.datatype".into(),
            kind: FileKind::Plugin,
            sha256: sha256(&dt_so),
            data: dt_so.clone(),
            manifest_sidecar: None,
            extra_forks: Vec::new(),
        }],
        signature: empty_sig(),
    };
    dt_pkg.sign(&keys.leaf_seed, keys.chain()).unwrap();
    engine.install(&dt_pkg.encode().unwrap(), &opts).unwrap();
    assert_eq!(engine.fs.read_file("/apps/.datatypes/ppm.datatype").unwrap(), dt_so);

    // 3. Theme package materialized into /apps/.themes/<name>/.
    let css = b":root { --bg: #161A21; }";
    let mut th_pkg = PackageArchive {
        meta: PackageMeta {
            name: "material-dark".into(),
            version: "1.0.0".into(),
            kind: PackageKind::Theme,
            description: "Material 3 dark theme".into(),
            deps: Vec::new(),
        },
        files: vec![ArchiveFile {
            rel_path: "tokens.css".into(),
            kind: FileKind::Asset,
            sha256: sha256(css),
            data: css.to_vec(),
            manifest_sidecar: None,
            extra_forks: Vec::new(),
        }],
        signature: empty_sig(),
    };
    th_pkg.sign(&keys.leaf_seed, keys.chain()).unwrap();
    engine.install(&th_pkg.encode().unwrap(), &opts).unwrap();
    assert_eq!(engine.fs.read_file("/apps/.themes/material-dark/tokens.css").unwrap(), css);

    // RPM queries.
    let files = engine.query_files("giraffa-clock").unwrap();
    assert_eq!(files.len(), 1);
    assert!(files[0].forks.contains(&String::from("file.mf")));
    assert!(files[0].forks.contains(&String::from("idle.svg")));

    assert_eq!(engine.query_owner("/apps/.datatypes/ppm.datatype").unwrap().unwrap().name, "ppm-datatype");
    assert_eq!(engine.query_owner("/apps/.themes/material-dark/tokens.css").unwrap().unwrap().name, "material-dark");
    assert_eq!(engine.query_owner("/apps/giraffa-clock/bin/giraffa-clock").unwrap().unwrap().name, "giraffa-clock");

    assert_eq!(engine.query_provides("slot:rail").len(), 1);
    assert_eq!(engine.query_provides("mime:text/plain")[0].name, "giraffa-clock");
    assert_eq!(engine.query_provides("datatype:ppm-datatype").len(), 1);
    assert_eq!(engine.query_provides("theme:material-dark").len(), 1);

    let verify = engine.verify(None).unwrap();
    assert!(verify.is_ok(), "failures: {:?}", verify.failures);
}

#[test]
fn transitive_library_dependency_closure_and_whatrequires() {
    let keys = Keys::new(false);
    let mut engine = StoreEngine::new(MemFs::new(), keys.oracle.clone());
    engine.init().unwrap();
    let opts = keys.sign_opts(false);

    let (libgfx, hgfx) = build_lib_pkg("libgfx", "1.0.0", "libgfx.so", &[], b"gfx-v1", &keys.leaf_seed, keys.chain());
    let (libui, hui) = build_lib_pkg("libui", "1.0.0", "libui.so", &["libgfx.so"], b"ui-v1", &keys.leaf_seed, keys.chain());
    engine.install(&libgfx, &opts).unwrap();
    engine.install(&libui, &opts).unwrap();

    let app_missing = build_app_pkg("editor", "1.0.0", &["libui.so"], &[("libui.so", hui)], RIGHT_FS, b"ed", &keys.leaf_seed, keys.chain());
    assert!(matches!(engine.install(&app_missing, &opts), Err(StoreError::UndeclaredNeeded { .. })));

    let app_ok = build_app_pkg("editor", "1.0.0", &["libui.so"], &[("libui.so", hui), ("libgfx.so", hgfx)], RIGHT_FS, b"ed", &keys.leaf_seed, keys.chain());
    engine.install(&app_ok, &opts).unwrap();
    assert_eq!(engine.query_requires("editor").unwrap().len(), 2);
    assert_eq!(engine.query_whatrequires("libgfx.so"), vec!["editor"]);
}

#[test]
fn what_others_need_stays() {
    let keys = Keys::new(false);
    let mut engine = StoreEngine::new(MemFs::new(), keys.oracle.clone());
    engine.init().unwrap();
    let opts = TxnOptions { install: keys.sign_opts(false), dry_run: false };
    let theme = |version: &str, deps: &[(&str, &str)]| {
        let css = format!("/* {version} */");
        let name = if deps.is_empty() { "base" } else { "dark" };
        build_dep_pkg(PackageKind::Theme, name, version, &[("t.css", FileKind::Asset, css.as_bytes())], deps, &keys)
    };
    let base = |version| TxnAction::Install(theme(version, &[]));
    let dark = || TxnAction::Install(theme("1.0.0", &[("base", "1.0.0")]));
    let remove = |name: &str| TxnAction::Remove(name.into());
    let needed = Err(StoreError::Needed { package: "base".into(), by: "dark".into() });
    let mut run = |actions: &[TxnAction]| engine.execute_txn(actions, &opts).map(|_| ());

    run(&[base("1.0.0"), dark()]).unwrap();
    assert_eq!(run(&[remove("base")]), needed);
    // A newer one takes its place, and is needed as much.
    run(&[base("1.1.0")]).unwrap();
    assert_eq!(run(&[remove("base")]), needed);
    // Together they may go, in any order.
    run(&[remove("base"), remove("dark")]).unwrap();
    // In the store is not installed.
    assert_eq!(run(&[dark()]), Err(StoreError::MissingDependency("base-1.0.0".into())));
    run(&[base("1.0.0"), dark()]).unwrap();
    run(&[remove("dark")]).unwrap();
    run(&[remove("base")]).unwrap();
}

#[test]
fn installation_signature_receipt_and_revocation_audit() {
    let keys = Keys::new(false);
    let mut engine = StoreEngine::new(MemFs::new(), keys.oracle.clone());
    engine.init().unwrap();
    let opts = keys.sign_opts(false);

    let app = build_app_pkg("nettool", "1.0.0", &[], &[], RIGHT_FS | RIGHT_NET, b"nettool", &keys.leaf_seed, keys.chain());
    let rcpt = engine.install(&app, &opts).unwrap();
    assert!(!rcpt.via_dev);
    assert_eq!(rcpt.cert_chain_ids.len(), 3);
    assert_eq!(engine.audit(Some(NOW)).unwrap().entries[0].state, AuditState::Ok);

    engine.trust.revoke(keys.inter_cert.subject_id);
    assert_eq!(engine.audit(Some(NOW)).unwrap().entries[0].state, AuditState::Revoked);

    let mut launcher = MockLauncher::default();
    assert!(matches!(
        engine.run(&mut launcher, "nettool", None, vec![], vec![], "/apps/nettool".into(), Some(NOW)),
        Err(StoreError::Revoked(_))
    ));
}

#[test]
fn dev_mode_gating_for_dev_signed_packages() {
    let keys = Keys::new(false);
    let mut engine = StoreEngine::new(MemFs::new(), keys.oracle.clone());
    engine.init().unwrap();

    let dev_app = build_app_pkg("scratch", "0.1.0", &[], &[], RIGHT_FS, b"dev", &keys.dev_seed, Vec::new());
    assert!(engine.install(&dev_app, &keys.sign_opts(true)).is_err());

    engine.trust.set_dev_mode(true);
    assert_eq!(engine.install(&dev_app, &keys.sign_opts(false)), Err(StoreError::DevModeRequired));
    let rcpt = engine.install(&dev_app, &keys.sign_opts(true)).unwrap();
    assert!(rcpt.via_dev);
    assert_eq!(engine.audit(Some(NOW)).unwrap().entries[0].state, AuditState::DevSigned);
}

#[test]
fn generations_rollback_and_gc() {
    let keys = Keys::new(false);
    let mut engine = StoreEngine::new(MemFs::new(), keys.oracle.clone());
    engine.init().unwrap();
    let opts = keys.sign_opts(false);

    let (lib_v1, h1) = build_lib_pkg("libfoo", "1.0.0", "libfoo.so", &[], b"foo-1", &keys.leaf_seed, keys.chain());
    let (lib_v2, h2) = build_lib_pkg("libfoo", "2.0.0", "libfoo.so", &[], b"foo-2", &keys.leaf_seed, keys.chain());
    engine.install(&lib_v1, &opts).unwrap();
    engine.install(&lib_v2, &opts).unwrap();

    let app_v1 = build_app_pkg("tool", "1.0.0", &["libfoo.so"], &[("libfoo.so", h1)], RIGHT_FS, b"tool-1", &keys.leaf_seed, keys.chain());
    engine.install(&app_v1, &opts).unwrap();
    let app_v2 = build_app_pkg("tool", "2.0.0", &["libfoo.so"], &[("libfoo.so", h2)], RIGHT_FS, b"tool-2", &keys.leaf_seed, keys.chain());
    engine.install(&app_v2, &opts).unwrap();

    assert_eq!(engine.rollback(1, Some(NOW)).unwrap(), 3);
    assert_eq!(sha256(&engine.fs.read_file("/apps/tool/lib/libfoo.so").unwrap()), h1);
    assert!(engine.gc(2).unwrap().removed_store_ids.is_empty());
    let gc2 = engine.gc(1).unwrap();
    assert_eq!(gc2.removed_store_ids.len(), 2);
    assert_eq!(gc2.kept_store_ids, 2);
}

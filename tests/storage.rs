use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("src")).unwrap();
    fs::create_dir(root.join(".cargo")).unwrap();
    fs::write(
        root.join(".cargo/config.toml"),
        "[build]\ntarget-dir='outside'\n",
    )
    .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='disk_probe'\nversion='1.0.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "#[test] fn check(){assert_eq!(env!(\"BUILT\"),\"yes\");}",
    )
    .unwrap();
    fs::write(
        root.join("build.rs"),
        r#"fn main(){
        println!("cargo:rustc-env=BUILT=yes");
        std::fs::write(std::path::Path::new(&std::env::var_os("OUT_DIR").unwrap()).join("probe.bin"),vec![5u8;65536]).unwrap();
    }"#,
    )
    .unwrap();
    dir
}

fn cmd(root: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_dyrust"));
    c.current_dir(root)
        .env("DYRUST_STORAGE_DIR", root.join("store"))
        .env("DYRUST_STORAGE_MODE", "auto")
        .env("CARGO_HOME", root.join("cargo-home"))
        .env_remove("DYRUST_STORAGE_SLOT")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env("CARGO_NET_OFFLINE", "true");
    c
}

fn ok(root: &Path, args: &[&str]) -> Output {
    let output = cmd(root).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn report(root: &Path, args: &[&str]) -> Value {
    serde_json::from_slice(&ok(root, args).stdout).unwrap()
}

fn cargo_supports_build_dir(root: &Path) -> bool {
    let metadata = Command::new("cargo")
        .current_dir(root)
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .args(["metadata", "--no-deps", "--format-version=1"])
        .output()
        .unwrap();
    !serde_json::from_slice::<Value>(&metadata.stdout).unwrap()["build_directory"].is_null()
}

#[test]
fn shell_hook_forwards_cargo_arguments_and_failures() {
    let project = project();
    let root = project.path();
    let mut manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    manifest.push_str("\n[features]\na = []\nb = []\n");
    fs::write(root.join("Cargo.toml"), manifest).unwrap();
    let bin = Path::new(env!("CARGO_BIN_EXE_dyrust")).parent().unwrap();
    let path = std::env::var_os("PATH").unwrap();
    let paths =
        std::env::join_paths(std::iter::once(bin.to_owned()).chain(std::env::split_paths(&path)))
            .unwrap();
    #[cfg(windows)]
    let (shell, args) = (
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            r#"
        Set-StrictMode -Version Latest
        Invoke-Expression (dyrust setup powershell | Out-String)
        cargo | Out-Null
        if ($LASTEXITCODE -ne 0) { exit 9 }
        cargo --version
        if ($LASTEXITCODE -ne 0) { exit 10 }
        $targs = @('--offline', '--lib')
        $bargs = @('--exact', 'check')
        $result = cargo test @targs -- @bargs
        if ($LASTEXITCODE -ne 0 -or !($result -match '1 passed')) { exit 16 }
        $empty = @()
        $result = cargo test @empty --offline --lib -- @bargs
        if ($LASTEXITCODE -ne 0 -or !($result -match '1 passed')) { exit 17 }
        cargo test --offline --lib -- --exact check
        if ($LASTEXITCODE -ne 0) { exit 11 }
        cargo test --invalid-dyrust-test-flag
        if ($LASTEXITCODE -eq 0) { exit 18 }
        $result = cargo test --offline --lib -- --exact no_such_test
        if ($LASTEXITCODE -ne 0 -or !($result -match '0 passed')) { exit 19 }
        cargo check --offline --features a,b
        if ($LASTEXITCODE -ne 0) { exit 12 }
        cargo check --invalid-dyrust-test-flag
        exit $LASTEXITCODE
    "#,
        ][..],
    );
    #[cfg(not(windows))]
    let (shell, args) = (
        "sh",
        &[
            "-c",
            r#"
        eval "$(dyrust setup bash)"
        cargo >/dev/null || exit 9
        cargo --version || exit 10
        cargo test --offline --lib -- --exact check || exit 11
        cargo check --invalid-dyrust-test-flag
    "#,
        ][..],
    );
    let out = Command::new(shell)
        .args(args)
        .current_dir(root)
        .env("PATH", paths)
        .env("DYRUST_STORAGE_DIR", root.join("store"))
        .env("DYRUST_STORAGE_MODE", "auto")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env_remove("CARGO_TARGET_DIR")
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "{out:?}"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("invalid-dyrust-test-flag"),
        "{out:?}"
    );
    assert!(!out.status.success());
    assert!(!matches!(out.status.code(), Some(9..=19)), "{out:?}");
}

#[test]
fn storage_modes_are_visible_and_off_keeps_cargo_in_charge() {
    let project = project();
    let root = project.path();
    let store = root.join("store");
    let invoke = |mode: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_dyrust"));
        c.current_dir(root)
            .args(["status", "--json"])
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", mode)
            .env_remove("CARGO_BUILD_BUILD_DIR");
        c
    };
    for mode in ["auto", "lean", "compact", "off"] {
        let out = invoke(mode).output().unwrap();
        assert!(out.status.success(), "{out:?}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        let settings = &report["managed"]["settings"];
        assert_eq!(settings["mode"], mode);
        assert_eq!(settings["enabled"], mode != "off");
        assert_eq!(settings["lean_test"], mode == "lean");
        assert_eq!(settings["pack_after_test"], mode == "compact");
        assert_eq!(report["managed"]["exists"], false);
    }
    assert!(!store.exists());
    let out = invoke("unknown").output().unwrap();
    assert!(!out.status.success());
    let err: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(err["ok"], false);
    assert!(
        err["error"]
            .as_str()
            .unwrap()
            .contains("DYRUST_STORAGE_MODE")
    );
    assert!(err.get("diagnostics").is_none());
    let out = cmd(root)
        .env("DYRUST_STORAGE_MODE", "off")
        .env("DYRUST_STORAGE_DIR", root.join("untouched"))
        .args(["check", "--offline"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!root.join("untouched").exists());
}

#[test]
fn lean_tests_keep_assertions_and_rebuild_when_debug_is_restored() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    let run = |mode: &str, debug: Option<&str>| {
        let mut c = cmd(root);
        c.env("DYRUST_STORAGE_MODE", mode).args([
            "test",
            "--offline",
            "--lib",
            "--",
            "--nocapture",
        ]);
        for key in [
            "CARGO_PROFILE_TEST_DEBUG",
            "CARGO_PROFILE_DEV_DEBUG",
            "CARGO_PROFILE_DEV_STRIP",
            "CARGO_PROFILE_TEST_STRIP",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
        ] {
            c.env_remove(key);
        }
        if let Some(value) = debug {
            c.env("CARGO_PROFILE_TEST_DEBUG", value);
        }
        c.output().unwrap()
    };
    let source = root.join("src/lib.rs");
    fs::write(
        &source,
        r#"#[test] fn check() {
        assert!(cfg!(debug_assertions));
        assert_eq!(option_env!("CARGO_PROFILE_TEST_DEBUG"), std::env::var("CARGO_PROFILE_TEST_DEBUG").ok().as_deref());
        assert_eq!(option_env!("CARGO_PROFILE_TEST_STRIP"), std::env::var("CARGO_PROFILE_TEST_STRIP").ok().as_deref());
        println!("profile {:?} {:?}", option_env!("CARGO_PROFILE_TEST_DEBUG"), option_env!("CARGO_PROFILE_TEST_STRIP"));
    }"#,
    )
    .unwrap();
    for (mode, debug, expected) in [
        ("lean", None, r#"profile Some("0") Some("debuginfo")"#),
        ("auto", None, "profile None None"),
        ("lean", Some("2"), r#"profile Some("2") None"#),
    ] {
        let out = run(mode, debug);
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains(expected),
            "{out:?}"
        );
    }
    fs::write(
        source,
        "#[test] fn edited(){panic!(\"lean edit reached\");}",
    )
    .unwrap();
    let out = run("lean", None);
    assert!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("lean edit reached"),
        "{out:?}"
    );
}

#[test]
fn automatic_builds_keep_final_outputs_and_respect_overrides() {
    let project = project();
    let root = project.path();
    let build = || {
        let mut c = cmd(root);
        c.args(["build", "--offline"]);
        c
    };
    let out = build().output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(root.join("outside/debug/libdisk_probe.rlib").exists());
    if !cargo_supports_build_dir(root) {
        assert!(!root.join("store").exists());
        return;
    }
    assert!(!root.join("outside/debug/incremental").exists());
    let out = build().arg("--message-format=json").output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"fresh\":true"));
    let status = || report(root, &["status", "--json"]);
    assert_eq!(status()["managed"]["slots"][0]["builds"], 2);
    assert!(
        build()
            .arg("--target-dir=override")
            .status()
            .unwrap()
            .success()
    );
    assert!(root.join("override/debug/libdisk_probe.rlib").is_file());
    assert!(
        build()
            .env("CARGO_BUILD_BUILD_DIR", root.join("custom"))
            .status()
            .unwrap()
            .success()
    );
    assert!(root.join("custom/debug/build").is_dir());
    ok(root, &["policy", "--min-free-space", "9999TiB"]);
    let denied = build().output().unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("reserve"));
    ok(root, &["policy", "--disable"]);
    assert!(build().status().unwrap().success());
    assert!(root.join("outside/debug/build").is_dir());
    assert_eq!(status()["managed"]["slots"][0]["builds"], 2);
}

#[test]
fn cargo_target_is_read_only_and_managed_outputs_round_trip() {
    let project = project();
    let root = project.path();
    let external = root.join("outside/debug/incremental");
    fs::create_dir_all(&external).unwrap();
    let sentinel = external.join("sentinel");
    fs::write(&sentinel, "unmanaged").unwrap();
    let status = report(root, &["status", "--json"]);
    assert_eq!(status["target"]["unique_bytes"], 9, "{status}");
    assert_eq!(status["managed"]["exists"], false);
    assert!(!root.join("store").exists());
    assert!(!root.join("Cargo.lock").exists());
    let test = ["test", "--lib", "--quiet", "--offline"];
    ok(root, &test);
    if !cargo_supports_build_dir(root) {
        return;
    }
    let before = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(before["slots"][0]["active"], false);
    let size = before["before_bytes"].as_u64().unwrap();
    assert!(size > 65536);
    let status_text = String::from_utf8(ok(root, &["status"]).stdout).unwrap();
    assert!(!status_text.contains("Preview:"));
    assert!(!status_text.contains("{\""));
    let pack_preview =
        String::from_utf8(ok(root, &["pack", "--archive", "--dry-run"]).stdout).unwrap();
    assert!(pack_preview.contains("selected for packing:"));
    assert!(!pack_preview.contains("removal"));
    let preview = report(root, &["prune", "--max-size", "0", "--dry-run", "--json"]);
    assert_eq!(preview["applied"], false);
    assert_eq!(preview["planned_removal_bytes"], size);
    assert_eq!(
        report(root, &["status", "--json"])["managed"]["before_bytes"],
        size
    );
    let pack_applied =
        String::from_utf8(ok(root, &["pack", "--archive", "--apply"]).stdout).unwrap();
    assert!(pack_applied.contains("Packed:"));
    let packed = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(packed["slots"][0]["archived"], true);
    assert!(packed["objects_bytes"].as_u64().unwrap() > 0);
    ok(root, &test);
    assert_eq!(
        report(root, &["status", "--json"])["managed"]["objects_bytes"],
        0
    );
    fs::write(
        root.join("src/lib.rs"),
        "#[test] fn edited(){panic!(\"new source\");}",
    )
    .unwrap();
    let fail = cmd(root).args(test).output().unwrap();
    assert_eq!(fail.status.code(), Some(101), "{fail:?}");
    assert!(String::from_utf8_lossy(&fail.stdout).contains("new source"));
    ok(root, &["prune", "--inactive-days", "0", "--apply"]);
    assert_eq!(
        report(root, &["status", "--json"])["managed"]["before_bytes"],
        0
    );
    assert_eq!(fs::read(&sentinel).unwrap(), b"unmanaged");
}

#[test]
fn status_detects_duplicates_works_outside_workspace_and_missing_manifest_falls_back() {
    let project = project();
    let root = project.path();
    let target = root.join("target");
    fs::create_dir_all(&target).unwrap();
    fs::write(target.join("a"), b"duplicate-bytes").unwrap();
    fs::write(target.join("b"), b"duplicate-bytes").unwrap();
    let analysis = report(
        root,
        &["status", "--target-dir", "target", "--duplicates", "--json"],
    );
    assert_eq!(analysis["target"]["duplicates"]["group_count"], 1);
    assert_eq!(analysis["target"]["duplicates"]["bytes"], 15);
    let outside = tempfile::tempdir().unwrap();
    let bare = report(outside.path(), &["status", "--json"]);
    assert!(bare["target"].is_null());
    assert_eq!(bare["managed"]["exists"], false);
    assert!(!outside.path().join("store").exists());
    let out = cmd(root)
        .args(["check", "--manifest-path"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--manifest-path"), "{stderr}");
}

#[test]
fn automatic_eviction_respects_active_jobs() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    fs::write(
        root.join("build.rs"),
        r#"fn main(){
        println!("cargo:rustc-env=BUILT=yes");
        std::fs::write("ready","").unwrap();
        for _ in 0..1500{
            if std::path::Path::new("release").exists(){return;}
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        panic!("timeout");
    }"#,
    )
    .unwrap();
    ok(root, &["policy", "--max-size", "0", "--inactive-days", "0"]);
    let mut first = cmd(root)
        .args(["check", "--offline"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !root.join("ready").exists() {
        assert!(first.try_wait().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(90));
        std::thread::sleep(Duration::from_millis(30));
    }
    let prune = report(root, &["prune", "--apply", "--json"]);
    assert_eq!(prune["active_excluded"], 1);
    assert!(prune["actions"].as_array().unwrap().is_empty());
    let mut waiter = cmd(root)
        .args(["check", "--offline"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(250));
    assert!(waiter.try_wait().unwrap().is_none());
    fs::write(root.join("release"), "").unwrap();
    assert!(first.wait().unwrap().success());
    assert!(waiter.wait().unwrap().success());
    let slot = fs::read_dir(root.join("store/managed-v1/slots"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(slot.join("target/debug/build").is_dir());
    assert!(!slot.join("target/debug/incremental").exists());
    ok(root, &["policy", "--disable"]);
}

#[test]
fn cargo_proxy_resolves_config_changes_slots_and_clean() {
    let project = project();
    let root = project.path();
    let run = |args: &[&str], slot: &str| {
        let out = cmd(root)
            .args(args)
            .env("DYRUST_STORAGE_SLOT", slot)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    };
    let status = || report(root, &["status", "--json"])["managed"].clone();
    let ide = report(root, &["setup", "ide"]);
    assert_eq!(ide["rust-analyzer.check.overrideCommand"][1], "check");
    assert_eq!(
        ide["rust-analyzer.cargo.extraEnv"]["DYRUST_STORAGE_SLOT"],
        "rust-analyzer"
    );
    run(&["check", "--offline"], "editor");
    if !root.join("store/managed-v1/slots").exists() {
        return;
    }
    run(&["check", "--offline"], "agent");
    assert_eq!(status()["slots"].as_array().unwrap().len(), 2);
    run(&["clean"], "agent");
    let data = status();
    assert_eq!(
        data["slots"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["bytes"].as_u64().unwrap() > 0)
            .count(),
        1,
        "{data}"
    );
    fs::write(
        root.join(".cargo/config.toml"),
        "[build]\ntarget-dir='next'\n",
    )
    .unwrap();
    run(&["build", "--offline"], "editor");
    assert!(root.join("next/debug/libdisk_probe.rlib").exists());
    assert_eq!(status()["slots"].as_array().unwrap().len(), 3);
}

#[test]
fn interrupted_wrapper_protects_live_child_and_recovers_after_exit() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    fs::write(
        root.join("build.rs"),
        r#"fn main(){
        println!("cargo:rustc-env=BUILT=yes");
        std::fs::write("ready","").unwrap();
        for _ in 0..500 {
            if std::path::Path::new("release").exists(){return;}
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }"#,
    )
    .unwrap();
    let mut parent = cmd(root)
        .args(["check", "--offline"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !root.join("ready").exists() {
        assert!(parent.try_wait().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(20));
    }
    parent.kill().unwrap();
    parent.wait().unwrap();
    let report_live = report(
        root,
        &["prune", "--inactive-days", "0", "--apply", "--json"],
    );
    fs::write(root.join("release"), "").unwrap();
    assert_eq!(report_live["active_excluded"], 1);
    let start = Instant::now();
    while report(root, &["status", "--json"])["managed"]["active_excluded"] != 0 {
        assert!(start.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(50));
    }
    ok(root, &["test", "--lib", "--offline"]);
}

#[test]
fn compact_mode_packs_after_passing_tests_and_keeps_requested_executables() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    let run = |opts: &[&str]| {
        cmd(root)
            .env("DYRUST_STORAGE_MODE", "compact")
            .args(["test", "--offline", "--lib"])
            .args(opts)
            .output()
            .unwrap()
    };
    let archived = || {
        report(root, &["status", "--json"])["managed"]["slots"][0]["archived"]
            .as_bool()
            .unwrap()
    };
    assert!(run(&[]).status.success());
    assert!(archived());
    assert!(run(&["--no-run"]).status.success());
    assert!(!archived());
    assert!(run(&["--message-format=json"]).status.success());
    assert!(!archived());
    assert!(run(&[]).status.success());
    assert!(archived());
    fs::write(
        root.join("src/lib.rs"),
        "#[test] fn changed(){panic!(\"changed\")}",
    )
    .unwrap();
    let failed = run(&[]);
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stdout).contains("changed"));
    assert!(!archived());
}

#[test]
fn corrupt_archive_is_quarantined_and_rebuilt() {
    let project = project();
    let root = project.path();
    let build = || {
        cmd(root)
            .args(["test", "--lib", "--offline"])
            .output()
            .unwrap()
    };
    assert!(build().status.success());
    if !root.join("store").exists() {
        return;
    }
    ok(root, &["pack", "--archive", "--apply"]);
    let file = fs::read_dir(root.join("store/managed-v1/objects"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(file, "broken").unwrap();
    let out = build();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        report(root, &["status", "--json"])["managed"]["quarantine_bytes"],
        6
    );
}

#[test]
fn foreign_stores_fail_closed() {
    let project = project();
    let root = project.path();
    fs::create_dir_all(root.join("store/managed-v1")).unwrap();
    assert!(
        !cmd(root)
            .args(["prune", "--max-size", "0", "--apply"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(root.join("store/managed-v1").exists());
}

#[test]
fn incremental_prune_keeps_build_outputs_and_shared_archives() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    for name in ["agent-one", "agent-two"] {
        let out = cmd(root)
            .env("DYRUST_STORAGE_SLOT", name)
            .args(["check", "--offline"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }
    let slots = root.join("store/managed-v1/slots");
    let paths: Vec<_> = fs::read_dir(&slots)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(paths.len(), 2);
    for path in &paths {
        let inc = path.join("target/debug/incremental");
        fs::create_dir_all(&inc).unwrap();
        fs::write(inc.join("sample"), "retire only this generation").unwrap();
        fs::write(path.join("target/debug/common"), [3; 2048]).unwrap();
    }
    let plan = report(
        root,
        &["prune", "--incremental-days", "0", "--apply", "--json"],
    );
    assert_eq!(plan["actions"].as_array().unwrap().len(), 2, "{plan}");
    for path in &paths {
        assert!(!path.join("target/debug/incremental").exists());
        assert!(path.join("target/debug/build").exists());
    }
    ok(root, &["pack", "--archive", "--apply"]);
    for name in ["agent-one", "agent-two"] {
        let out = cmd(root)
            .env("DYRUST_STORAGE_SLOT", name)
            .args(["check", "--offline"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }
    for path in paths {
        assert_eq!(
            fs::read(path.join("target/debug/common")).unwrap(),
            [3; 2048]
        );
    }
    assert_eq!(
        report(root, &["status", "--json"])["managed"]["objects_bytes"],
        0
    );
}

#[test]
fn reserve_prevents_cargo_start_and_does_not_touch_external_target() {
    let project = project();
    let root = project.path();
    ok(
        root,
        &[
            "policy",
            "--min-free-space",
            "9999TiB",
            "--host-volume",
            root.to_str().unwrap(),
        ],
    );
    let result = cmd(root).args(["check", "--offline"]).output().unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("reserve"));
    assert!(!root.join("Cargo.lock").exists());
    assert!(!root.join("outside").exists());
}

#[test]
fn policy_view_disable_and_reset_work_as_expected() {
    let project = project();
    let root = project.path();
    let initial = report(root, &["policy", "--json"]);
    assert_eq!(initial["exists"], false);
    assert_eq!(initial["policy"]["enabled"], true);
    assert!(!root.join("store").exists());

    let saved = report(root, &["policy", "--max-size", "1GiB", "--json"]);
    assert_eq!(saved["policy"]["enabled"], true);
    assert_eq!(saved["policy"]["max_size"], 1u64 << 30);

    let disabled = report(root, &["policy", "--disable", "--json"]);
    assert_eq!(disabled["policy"]["enabled"], false);

    let reset = report(root, &["policy", "--reset", "--json"]);
    assert_eq!(reset["policy"]["enabled"], true);
    assert_eq!(reset["policy"]["max_size"], 20u64 << 30);
    assert!(!root.join("store/managed-v1/policy.json").exists());
}

fn plain_project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='scan_probe'\nversion='1.0.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn val() -> u32 { 42 }\n#[test] fn ok() { assert_eq!(val(), 42); }\n",
    )
    .unwrap();
    dir
}

#[test]
fn scan_discovers_and_adopts_unmanaged_target_preserving_binaries_and_auto_restoring() {
    let project = plain_project();
    let root = project.path();
    let build = Command::new("cargo")
        .current_dir(root)
        .args(["build", "--offline"])
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .output()
        .unwrap();
    assert!(build.status.success(), "{build:?}");
    let rlib = root.join("target/debug/libscan_probe.rlib");
    assert!(rlib.is_file());

    let scanned = report(root, &["scan", root.to_str().unwrap(), "--json"]);
    assert_eq!(scanned["projects"].as_array().unwrap().len(), 1);
    assert!(scanned["adoptable_bytes"].as_u64().unwrap() > 0);
    assert!(!root.join("store").exists());

    let preview = report(
        root,
        &[
            "scan",
            root.to_str().unwrap(),
            "--pack",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(preview["applied"], false);
    assert_eq!(preview["actions"][0]["action"], "adopt");
    assert!(root.join("target/debug/deps").is_dir() || root.join("target/debug/build").is_dir());

    let adopted = report(
        root,
        &[
            "scan",
            root.to_str().unwrap(),
            "--pack",
            "--apply",
            "--json",
        ],
    );
    assert_eq!(adopted["applied"], true);
    assert_eq!(adopted["actions"][0]["action"], "adopt");
    assert!(rlib.is_file());
    assert!(!root.join("target/debug/deps").exists());
    assert!(!root.join("target/debug/.fingerprint").exists());
    assert!(!root.join("target/debug/build").exists());

    let status = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(status["slots"][0]["archived"], true);
    assert!(status["objects_bytes"].as_u64().unwrap() > 0);

    ok(root, &["test", "--lib", "--offline"]);
    assert!(rlib.is_file());
    let after = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(after["slots"].as_array().unwrap().len(), 1, "{after}");
    assert_eq!(after["objects_bytes"], 0, "{after}");
}

#[test]
fn scan_skips_target_with_active_cargo_lock() {
    let project = plain_project();
    let root = project.path();
    let deps = root.join("target/debug/deps");
    fs::create_dir_all(&deps).unwrap();
    fs::write(deps.join("libscan_probe.rlib"), vec![7u8; 4096]).unwrap();
    let lock_path = root.join("target/debug/.cargo-lock");
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    fs2::FileExt::lock_exclusive(&lock_file).unwrap();

    let res = report(
        root,
        &[
            "scan",
            root.to_str().unwrap(),
            "--pack",
            "--apply",
            "--json",
        ],
    );
    assert_eq!(res["actions"][0]["action"], "skip_busy");
    assert!(deps.is_dir());
    drop(lock_file);
}

#[test]
fn profile_partitioned_restore_keeps_unused_profiles_packed() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["build", "--offline"]);
    ok(root, &["build", "--release", "--offline"]);
    ok(root, &["pack", "--archive", "--apply"]);
    let packed = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(packed["slots"][0]["archived"], true);
    assert_eq!(
        packed["slots"][0]["packed_profiles"],
        serde_json::json!(["debug", "release"])
    );

    ok(root, &["test", "--lib", "--offline"]);
    let after_debug = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(
        after_debug["slots"][0]["unpacked_profiles"],
        serde_json::json!(["debug"])
    );
    assert_eq!(
        after_debug["slots"][0]["packed_profiles"],
        serde_json::json!(["release"])
    );
    assert!(after_debug["objects_bytes"].as_u64().unwrap() > 0);

    ok(root, &["build", "--release", "--offline"]);
    let after_release = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(after_release["objects_bytes"], 0);
}

#[test]
fn orphaned_workspace_is_flagged_and_evicted_before_inactive_days() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let project_dir = holder.path().join("temp_ws");
    fs::create_dir_all(project_dir.join("src")).unwrap();
    fs::write(
        project_dir.join("Cargo.toml"),
        "[package]\nname='orphan_probe'\nversion='1.0.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(project_dir.join("src/lib.rs"), "pub fn x() -> u8 { 1 }\n").unwrap();
    if !cargo_supports_build_dir(&project_dir) {
        return;
    }
    let out = Command::new(env!("CARGO_BIN_EXE_dyrust"))
        .current_dir(&project_dir)
        .env("DYRUST_STORAGE_DIR", &store)
        .env("DYRUST_STORAGE_MODE", "auto")
        .env("CARGO_NET_OFFLINE", "true")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .args(["check", "--offline"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");

    fs::remove_dir_all(&project_dir).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_dyrust"))
        .current_dir(holder.path())
        .env("DYRUST_STORAGE_DIR", &store)
        .env("DYRUST_STORAGE_MODE", "auto")
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(status.status.success(), "{status:?}");
    let val: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(val["managed"]["slots"][0]["orphaned"], true);

    let prune = Command::new(env!("CARGO_BIN_EXE_dyrust"))
        .current_dir(holder.path())
        .env("DYRUST_STORAGE_DIR", &store)
        .env("DYRUST_STORAGE_MODE", "auto")
        .args(["prune", "--inactive-days", "365", "--apply", "--json"])
        .output()
        .unwrap();
    assert!(prune.status.success(), "{prune:?}");
    let pruned: Value = serde_json::from_slice(&prune.stdout).unwrap();
    assert_eq!(pruned["actions"][0]["action"], "evict_orphan");

    let after = Command::new(env!("CARGO_BIN_EXE_dyrust"))
        .current_dir(holder.path())
        .env("DYRUST_STORAGE_DIR", &store)
        .env("DYRUST_STORAGE_MODE", "auto")
        .args(["status", "--json"])
        .output()
        .unwrap();
    let after_val: Value = serde_json::from_slice(&after.stdout).unwrap();
    assert_eq!(after_val["managed"]["slots"], serde_json::json!([]));
}

#[test]
fn worktree_warm_seed_reuses_external_dependency_across_checkouts() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let dep = holder.path().join("shared_dep");
    fs::create_dir_all(dep.join("src")).unwrap();
    fs::write(
        dep.join("Cargo.toml"),
        "[package]\nname='shared_dep'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(dep.join("src/lib.rs"), "pub fn answer() -> u32 { 7 }\n").unwrap();

    let make_wt = |name: &str| {
        let wt = holder.path().join(name);
        fs::create_dir_all(wt.join("src")).unwrap();
        let dep_path = dep.to_string_lossy().replace('\\', "/");
        fs::write(
            wt.join("Cargo.toml"),
            format!(
                "[package]\nname='wt_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep={{path='{dep_path}'}}\n"
            ),
        )
        .unwrap();
        fs::write(
            wt.join("src/lib.rs"),
            "pub fn run() -> u32 { shared_dep::answer() }\n",
        )
        .unwrap();
        wt
    };

    let wt1 = make_wt("wt1");
    if !cargo_supports_build_dir(&wt1) {
        return;
    }
    let wt2 = make_wt("wt2");
    let wt3 = make_wt("wt3");

    let run_dy = |cwd: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run_dy(&wt1, &["check", "--offline"]).status.success());
    let lock_bytes = fs::read(wt1.join("Cargo.lock")).unwrap();
    fs::write(wt2.join("Cargo.lock"), &lock_bytes).unwrap();
    fs::write(wt3.join("Cargo.lock"), &lock_bytes).unwrap();

    let out2 = run_dy(&wt2, &["check", "--offline", "--message-format=json"]);
    assert!(out2.status.success(), "{out2:?}");
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        stdout2.contains("\"name\":\"shared_dep\"") && stdout2.contains("\"fresh\":true"),
        "{stdout2}"
    );

    assert!(
        run_dy(&wt1, &["pack", "--archive", "--apply"])
            .status
            .success()
    );
    assert!(
        run_dy(&wt2, &["pack", "--archive", "--apply"])
            .status
            .success()
    );
    let out3 = run_dy(&wt3, &["check", "--offline", "--message-format=json"]);
    assert!(out3.status.success(), "{out3:?}");
    let stdout3 = String::from_utf8_lossy(&out3.stdout);
    assert!(
        stdout3.contains("\"name\":\"shared_dep\"") && stdout3.contains("\"fresh\":true"),
        "{stdout3}"
    );
    let status = run_dy(&wt3, &["status", "--json"]);
    let val: Value = serde_json::from_slice(&status.stdout).unwrap();
    let slots = val["managed"]["slots"].as_array().unwrap();
    let wt2_slot = slots
        .iter()
        .find(|s| s["project"].as_str().unwrap().ends_with("wt2"))
        .unwrap();
    let wt3_slot = slots
        .iter()
        .find(|s| s["project"].as_str().unwrap().ends_with("wt3"))
        .unwrap();
    assert!(wt2_slot["seeded_bytes"].as_u64().unwrap() > 0, "{wt2_slot}");
    assert!(wt3_slot["seeded_bytes"].as_u64().unwrap() > 0, "{wt3_slot}");
}

#[test]
fn setup_install_and_uninstall_round_trip_for_shell_and_ide() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    for (target, file_name) in [
        ("bash", ".bashrc"),
        ("powershell", "profile.ps1"),
        ("ide", "settings.json"),
    ] {
        let dest = root.join(file_name);
        ok(
            root,
            &[
                "setup",
                target,
                "--install",
                "--path",
                dest.to_str().unwrap(),
            ],
        );
        let once = fs::read_to_string(&dest).unwrap();
        ok(
            root,
            &[
                "setup",
                target,
                "--install",
                "--path",
                dest.to_str().unwrap(),
            ],
        );
        let twice = fs::read_to_string(&dest).unwrap();
        assert_eq!(once, twice, "{target} install not idempotent");
        ok(
            root,
            &[
                "setup",
                target,
                "--uninstall",
                "--path",
                dest.to_str().unwrap(),
            ],
        );
        let after = fs::read_to_string(&dest).unwrap();
        assert!(!after.contains("dyrust"), "{target}: {after}");
    }
}

#[test]
fn status_and_prune_handle_cargo_home_cache_safely() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cargo_home = root.join("cargo_home");
    for rel in [
        "registry/cache/index",
        "registry/src/index",
        "registry/index/index",
        "git/checkouts/repo",
        "git/db/repo",
        "bin",
    ] {
        fs::create_dir_all(cargo_home.join(rel)).unwrap();
    }
    fs::write(
        cargo_home.join("registry/cache/index/a.crate"),
        vec![1u8; 100],
    )
    .unwrap();
    fs::write(cargo_home.join("registry/src/index/lib.rs"), vec![2u8; 200]).unwrap();
    fs::write(
        cargo_home.join("git/checkouts/repo/main.rs"),
        vec![3u8; 300],
    )
    .unwrap();
    fs::write(cargo_home.join("bin/tool"), b"keep").unwrap();

    let status_out = cmd(root)
        .env("CARGO_HOME", &cargo_home)
        .args(["status", "--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success(), "{status_out:?}");
    let status_val: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_val["cargo_home"]["reclaimable_bytes"], 600);

    let preview_out = cmd(root)
        .env("CARGO_HOME", &cargo_home)
        .args(["prune", "--cargo-cache", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(preview_out.status.success(), "{preview_out:?}");
    let preview_val: Value = serde_json::from_slice(&preview_out.stdout).unwrap();
    assert_eq!(preview_val["planned_removal_bytes"], 600);
    assert!(cargo_home.join("registry/cache/index/a.crate").is_file());

    let lock_path = cargo_home.join(".package-cache");
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    fs2::FileExt::lock_exclusive(&lock_file).unwrap();
    let locked_out = cmd(root)
        .env("CARGO_HOME", &cargo_home)
        .args(["prune", "--cargo-cache", "--apply", "--json"])
        .output()
        .unwrap();
    assert!(!locked_out.status.success(), "{locked_out:?}");
    assert!(cargo_home.join("registry/cache/index/a.crate").is_file());
    drop(lock_file);

    let apply_out = cmd(root)
        .env("CARGO_HOME", &cargo_home)
        .args(["prune", "--cargo-cache", "--apply", "--json"])
        .output()
        .unwrap();
    assert!(apply_out.status.success(), "{apply_out:?}");
    assert!(!cargo_home.join("registry/cache").exists());
    assert!(!cargo_home.join("registry/src").exists());
    assert!(!cargo_home.join("git/checkouts").exists());
    assert_eq!(fs::read(cargo_home.join("bin/tool")).unwrap(), b"keep");
}

#[test]
fn corrupt_single_profile_quarantines_only_damaged_bucket() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["build", "--offline"]);
    ok(root, &["build", "--release", "--offline"]);
    ok(root, &["pack", "--archive", "--apply"]);

    let slots = root.join("store/managed-v1/slots");
    let slot_path = fs::read_dir(&slots)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let archive: Value =
        serde_json::from_slice(&fs::read(slot_path.join("archive.json")).unwrap()).unwrap();
    let release_hashes: std::collections::HashSet<&str> = archive["buckets"]["release"]["entries"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|e| e["hash"].as_str().filter(|h| !h.is_empty()))
        .collect();
    let debug_only_hash = archive["buckets"]["debug"]["entries"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|e| e["hash"].as_str().filter(|h| !h.is_empty()))
        .find(|h| !release_hashes.contains(h))
        .unwrap()
        .to_owned();
    let object = root.join("store/managed-v1/objects").join(&debug_only_hash);
    fs::write(&object, b"broken").unwrap();

    ok(root, &["test", "--lib", "--offline"]);
    let after_debug = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(after_debug["quarantine_bytes"], 6);
    assert_eq!(
        after_debug["slots"][0]["packed_profiles"],
        serde_json::json!(["release"])
    );
    ok(root, &["build", "--release", "--offline"]);
    let after_release = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(after_release["objects_bytes"], 0);
}

#[test]
fn status_reports_savings_summary_when_packed() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["test", "--lib", "--offline"]);
    ok(root, &["pack", "--archive", "--apply"]);
    let status = report(root, &["status", "--json"])["managed"].clone();
    let logical = status["total_logical_bytes"].as_u64().unwrap();
    let stored = status["before_bytes"].as_u64().unwrap();
    let saved = status["saved_bytes"].as_u64().unwrap();
    assert!(logical > stored, "{status}");
    assert_eq!(saved, logical - stored);
    assert!(status["saved_percent"].as_f64().unwrap() > 0.0);

    let text = String::from_utf8(ok(root, &["status"]).stdout).unwrap();
    assert!(text.contains("Saved:"), "{text}");
}

#[test]
fn worktree_warm_seed_reuses_external_dependency_with_modified_cargo_lock() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let shared = holder.path().join("shared_dep");
    let extra = holder.path().join("extra_dep");
    for (dir, name, body) in [
        (&shared, "shared_dep", "pub fn answer() -> u32 { 7 }\n"),
        (&extra, "extra_dep", "pub fn extra() -> u32 { 11 }\n"),
    ] {
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n"),
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), body).unwrap();
    }

    let shared_path = shared.to_string_lossy().replace('\\', "/");
    let extra_path = extra.to_string_lossy().replace('\\', "/");
    let wt1 = holder.path().join("wt1");
    fs::create_dir_all(wt1.join("src")).unwrap();
    fs::write(
        wt1.join("Cargo.toml"),
        format!(
            "[package]\nname='wt_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep={{path='{shared_path}'}}\n"
        ),
    )
    .unwrap();
    fs::write(
        wt1.join("src/lib.rs"),
        "pub fn run() -> u32 { shared_dep::answer() }\n",
    )
    .unwrap();
    if !cargo_supports_build_dir(&wt1) {
        return;
    }

    let wt2 = holder.path().join("wt2");
    fs::create_dir_all(wt2.join("src")).unwrap();
    fs::write(
        wt2.join("Cargo.toml"),
        format!(
            "[package]\nname='wt_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep={{path='{shared_path}'}}\nextra_dep={{path='{extra_path}'}}\n"
        ),
    )
    .unwrap();
    fs::write(
        wt2.join("src/lib.rs"),
        "pub fn run() -> u32 { shared_dep::answer() + extra_dep::extra() }\n",
    )
    .unwrap();

    let run_dy = |cwd: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run_dy(&wt1, &["check", "--offline"]).status.success());
    let lockgen = Command::new("cargo")
        .current_dir(&wt2)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen.status.success(), "{lockgen:?}");
    assert_ne!(
        fs::read(wt1.join("Cargo.lock")).unwrap(),
        fs::read(wt2.join("Cargo.lock")).unwrap()
    );
    let out2 = run_dy(&wt2, &["check", "--offline", "--message-format=json"]);
    assert!(out2.status.success(), "{out2:?}");
    let stdout2 = String::from_utf8_lossy(&out2.stdout);
    assert!(
        stdout2.contains("\"name\":\"shared_dep\"") && stdout2.contains("\"fresh\":true"),
        "{stdout2}"
    );
    let status = run_dy(&wt2, &["status", "--json"]);
    assert!(status.status.success(), "{status:?}");
    let val: Value = serde_json::from_slice(&status.stdout).unwrap();
    let wt2_slot = val["managed"]["slots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["project"].as_str().unwrap().ends_with("wt2"))
        .unwrap();
    assert!(wt2_slot["seeded_bytes"].as_u64().unwrap() > 0, "{wt2_slot}");
}

#[test]
fn prune_all_previews_and_clears_idle_storage() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["test", "--lib", "--offline"]);
    ok(root, &["pack", "--archive", "--apply"]);

    let preview = report(root, &["prune", "--all", "--dry-run", "--json"]);
    assert_eq!(preview["applied"], false);
    assert_eq!(preview["slots"].as_array().unwrap().len(), 1);
    assert!(preview["planned_removal_bytes"].as_u64().unwrap() > 0);
    let still_there = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(still_there["slots"].as_array().unwrap().len(), 1);

    let applied = report(root, &["prune", "--all", "--apply", "--json"]);
    assert_eq!(applied["applied"], true);
    let after = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(after["slots"], serde_json::json!([]));
    assert_eq!(after["objects_bytes"], 0);
}

#[test]
fn global_pool_seeds_unrelated_project_and_clears_on_prune_all() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let shared = holder.path().join("shared_dep");
    fs::create_dir_all(shared.join("src")).unwrap();
    fs::write(
        shared.join("Cargo.toml"),
        "[package]\nname='shared_dep'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(shared.join("src/lib.rs"), "pub fn answer() -> u32 { 7 }\n").unwrap();
    let shared_path = shared.to_string_lossy().replace('\\', "/");

    let make_app = |dir_name: &str, pkg: &str| {
        let dir = holder.path().join(dir_name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!(
                "[package]\nname='{pkg}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep={{path='{shared_path}'}}\n"
            ),
        )
        .unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "pub fn run() -> u32 { shared_dep::answer() }\n",
        )
        .unwrap();
        dir
    };

    let app_a = make_app("app_a", "app_a");
    if !cargo_supports_build_dir(&app_a) {
        return;
    }
    let app_b = make_app("app_b", "app_b");

    let run_dy = |cwd: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run_dy(&app_a, &["check", "--offline"]).status.success());
    assert!(
        run_dy(&app_a, &["pack", "--archive", "--apply"])
            .status
            .success()
    );
    let after_pack: Value =
        serde_json::from_slice(&run_dy(&app_a, &["status", "--json"]).stdout).unwrap();
    assert!(
        after_pack["managed"]["pool_crates"].as_u64().unwrap() >= 1,
        "{after_pack}"
    );

    assert!(
        run_dy(holder.path(), &["prune", "--inactive-days", "0", "--apply"])
            .status
            .success()
    );
    let after_evict: Value =
        serde_json::from_slice(&run_dy(holder.path(), &["status", "--json"]).stdout).unwrap();
    assert_eq!(after_evict["managed"]["slots"], serde_json::json!([]));
    assert!(after_evict["managed"]["pool_crates"].as_u64().unwrap() >= 1);

    let lockgen = Command::new("cargo")
        .current_dir(&app_b)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen.status.success(), "{lockgen:?}");

    let out_b = run_dy(&app_b, &["check", "--offline", "--message-format=json"]);
    assert!(out_b.status.success(), "{out_b:?}");
    let stdout_b = String::from_utf8_lossy(&out_b.stdout);
    assert!(
        stdout_b.contains("\"name\":\"shared_dep\"") && stdout_b.contains("\"fresh\":true"),
        "{stdout_b}"
    );
    let status_b: Value =
        serde_json::from_slice(&run_dy(&app_b, &["status", "--json"]).stdout).unwrap();
    assert!(
        status_b["managed"]["slots"][0]["seeded_bytes"]
            .as_u64()
            .unwrap()
            > 0,
        "{status_b}"
    );

    let pruned: Value = serde_json::from_slice(
        &run_dy(holder.path(), &["prune", "--all", "--apply", "--json"]).stdout,
    )
    .unwrap();
    assert_eq!(pruned["pool_crates"], 0, "{pruned}");
    let after_all: Value =
        serde_json::from_slice(&run_dy(holder.path(), &["status", "--json"]).stdout).unwrap();
    assert_eq!(after_all["managed"]["pool_crates"], 0, "{after_all}");
    assert_eq!(after_all["managed"]["objects_bytes"], 0, "{after_all}");
}

#[test]
fn delta_reseed_syncs_new_dependency_into_existing_slot() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let shared = holder.path().join("shared_dep");
    let extra = holder.path().join("extra_dep");
    for (dir, name, body) in [
        (&shared, "shared_dep", "pub fn answer() -> u32 { 7 }\n"),
        (&extra, "extra_dep", "pub fn extra() -> u32 { 11 }\n"),
    ] {
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n"),
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), body).unwrap();
    }
    let shared_path = shared.to_string_lossy().replace('\\', "/");
    let extra_path = extra.to_string_lossy().replace('\\', "/");

    let app = holder.path().join("app");
    fs::create_dir_all(app.join("src")).unwrap();
    fs::write(
        app.join("Cargo.toml"),
        format!(
            "[package]\nname='delta_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep={{path='{shared_path}'}}\n"
        ),
    )
    .unwrap();
    fs::write(
        app.join("src/lib.rs"),
        "pub fn run() -> u32 { shared_dep::answer() }\n",
    )
    .unwrap();
    if !cargo_supports_build_dir(&app) {
        return;
    }
    let lockgen = Command::new("cargo")
        .current_dir(&app)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen.status.success(), "{lockgen:?}");

    let run_slot = |slot: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(&app)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("DYRUST_STORAGE_SLOT", slot)
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(
        run_slot("default", &["check", "--offline"])
            .status
            .success()
    );
    assert!(
        run_slot("rust-analyzer", &["check", "--offline"])
            .status
            .success()
    );

    fs::write(
        app.join("Cargo.toml"),
        format!(
            "[package]\nname='delta_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep={{path='{shared_path}'}}\nextra_dep={{path='{extra_path}'}}\n"
        ),
    )
    .unwrap();
    fs::write(
        app.join("src/lib.rs"),
        "pub fn run() -> u32 { shared_dep::answer() + extra_dep::extra() }\n",
    )
    .unwrap();
    let lockgen2 = Command::new("cargo")
        .current_dir(&app)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen2.status.success(), "{lockgen2:?}");

    assert!(
        run_slot("default", &["check", "--offline"])
            .status
            .success()
    );
    let out_ra = run_slot(
        "rust-analyzer",
        &["check", "--offline", "--message-format=json"],
    );
    assert!(out_ra.status.success(), "{out_ra:?}");
    let stdout_ra = String::from_utf8_lossy(&out_ra.stdout);
    assert!(
        stdout_ra.contains("\"name\":\"extra_dep\"") && stdout_ra.contains("\"fresh\":true"),
        "{stdout_ra}"
    );
    let status: Value =
        serde_json::from_slice(&run_slot("rust-analyzer", &["status", "--json"]).stdout).unwrap();
    let ra_slot = status["managed"]["slots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["slot"] == "rust-analyzer")
        .unwrap();
    assert!(ra_slot["seeded_bytes"].as_u64().unwrap() > 0, "{ra_slot}");
}

#[test]
fn cold_only_pack_compresses_incremental_while_keeping_deps_live() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["test", "--lib", "--offline"]);
    let slots = root.join("store/managed-v1/slots");
    let slot_path = fs::read_dir(&slots)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let inc_dir = slot_path.join("target/debug/incremental");
    if fs::read_dir(&inc_dir)
        .ok()
        .and_then(|mut it| it.next())
        .is_none()
    {
        fs::create_dir_all(&inc_dir).unwrap();
        fs::write(inc_dir.join("state"), vec![9u8; 4096]).unwrap();
    }

    ok(root, &["pack", "--cold-only", "--apply"]);
    let status = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(
        status["slots"][0]["packed_profiles"],
        serde_json::json!(["debug@incremental"])
    );
    assert_eq!(
        status["slots"][0]["unpacked_profiles"],
        serde_json::json!(["debug"])
    );
    assert!(
        slot_path.join("target/debug/deps").is_dir()
            || slot_path.join("target/debug/build").is_dir()
    );
    assert!(!inc_dir.exists());

    ok(root, &["test", "--lib", "--offline"]);
}

#[test]
fn background_pack_and_schedule_setup_round_trip() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["test", "--lib", "--offline"]);

    let bg = report(
        root,
        &["pack", "--archive", "--apply", "--background", "--json"],
    );
    assert_eq!(bg["background"], true, "{bg}");
    assert!(bg["pid"].as_u64().unwrap() > 0, "{bg}");

    let mut archived = false;
    for _ in 0..100 {
        let status = report(root, &["status", "--json"])["managed"].clone();
        if status["slots"][0]["archived"] == true {
            archived = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    assert!(archived, "background pack did not finish in time");

    let custom = root.join(if cfg!(target_os = "linux") {
        "systemd-user"
    } else {
        "dyrust-task.xml"
    });
    ok(
        root,
        &[
            "setup",
            "schedule",
            "--install",
            "--path",
            custom.to_str().unwrap(),
        ],
    );
    assert!(custom.exists());
    ok(
        root,
        &[
            "setup",
            "schedule",
            "--uninstall",
            "--path",
            custom.to_str().unwrap(),
        ],
    );
    if cfg!(target_os = "linux") {
        assert!(!custom.join("dyrust-maintenance.timer").exists());
    } else {
        assert!(!custom.exists());
    }

    ok(root, &["policy", "--disable"]);
    let skipped = report(root, &["prune", "--apply", "--if-enabled", "--json"]);
    assert_eq!(skipped["skipped"], true, "{skipped}");
    let after = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(after["slots"].as_array().unwrap().len(), 1);
}

#[test]
fn leading_global_flags_and_meta_cache_route_through_managed_storage() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["--offline", "check"]);
    let first = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(first["slots"].as_array().unwrap().len(), 1);
    assert!(root.join("store/managed-v1/meta-cache").is_dir());

    ok(root, &["--offline", "check"]);
    let second = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(second["slots"].as_array().unwrap().len(), 1);
    assert_eq!(second["slots"][0]["builds"], 2);
}

#[test]
fn prune_apply_packs_cold_slot_outside_global_lock() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["check", "--offline"]);
    let pruned = report(root, &["prune", "--cold-days", "0", "--apply", "--json"]);
    assert_eq!(pruned["applied"], true, "{pruned}");
    assert!(
        pruned["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "pack"),
        "{pruned}"
    );
    let after = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(after["slots"][0]["archived"], true, "{after}");
}

#[test]
fn pack_apply_returns_updated_stats_and_unmanaged_cargo_ignores_mode_typo() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    let ver = Command::new(env!("CARGO_BIN_EXE_dyrust"))
        .current_dir(root)
        .env("DYRUST_STORAGE_MODE", "typo")
        .args(["cargo", "--version"])
        .output()
        .unwrap();
    assert!(ver.status.success(), "{ver:?}");

    ok(root, &["check", "--offline"]);
    let packed = report(root, &["pack", "--archive", "--apply", "--json"]);
    assert_eq!(packed["applied"], true, "{packed}");
    assert_eq!(packed["slots"][0]["archived"], true, "{packed}");
    assert!(packed["objects_bytes"].as_u64().unwrap() > 0, "{packed}");
}

#[test]
fn unmanaged_clean_does_not_initialize_store() {
    let project = project();
    let root = project.path();
    let store = root.join("store");
    let out = cmd(root).args(["clean", "--offline"]).output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!store.join("managed-v1").exists());
    assert!(!store.join("managed-v1/meta-cache").exists());
}

#[test]
fn pack_in_place_reduces_disk_usage_without_archiving() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    fs::write(
        root.join("src/lib.rs"),
        "pub static PAYLOAD: [u8; 262_144] = [0x5Au8; 262_144];\npub fn check() -> u8 { PAYLOAD[0] }\n",
    )
    .unwrap();
    ok(root, &["build", "--offline"]);

    let packed = report(root, &["pack", "--in-place", "--apply", "--json"]);
    assert_eq!(packed["applied"], true, "{packed}");
    assert_eq!(packed["slots"][0]["archived"], false, "{packed}");
    assert_eq!(packed["objects_bytes"], 0, "{packed}");
    if packed["in_place_supported"] == true {
        let action = packed["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["action"] == "compress_in_place")
            .unwrap();
        let before = action["disk_before_bytes"].as_u64().unwrap();
        let after = action["disk_after_bytes"].as_u64().unwrap();
        assert!(after <= before, "{action}");
        #[cfg(windows)]
        assert!(after < before, "{action}");
    }
    ok(root, &["check", "--offline"]);
}

#[test]
fn debuginfo_bucket_is_skipped_on_check_and_merged_on_build() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["build", "--offline"]);
    ok(root, &["pack", "--archive", "--apply"]);
    let slots = root.join("store/managed-v1/slots");
    let slot_path = fs::read_dir(&slots)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let archive: Value =
        serde_json::from_slice(&fs::read(slot_path.join("archive.json")).unwrap()).unwrap();
    let has_dbg = archive["buckets"]
        .as_object()
        .is_some_and(|b| b.contains_key("debug@debuginfo"));
    if !has_dbg {
        return;
    }
    ok(root, &["check", "--offline"]);
    let after_check = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(
        after_check["slots"][0]["packed_profiles"],
        serde_json::json!(["debug@debuginfo"]),
        "{after_check}"
    );
    ok(root, &["build", "--offline"]);
    let after_build = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(
        after_build["slots"][0]["packed_profiles"],
        serde_json::json!([]),
        "{after_build}"
    );
    assert_eq!(after_build["objects_bytes"], 0, "{after_build}");
}

#[test]
fn hot_layer_accelerates_pool_seed_and_clears_on_prune_all() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let shared = holder.path().join("shared_dep");
    fs::create_dir_all(shared.join("src")).unwrap();
    fs::write(
        shared.join("Cargo.toml"),
        "[package]\nname='shared_dep'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        shared.join("src/lib.rs"),
        "pub static TABLE: [u8; 131_072] = [0x33u8; 131_072];\npub fn answer() -> u32 { TABLE[0] as u32 + 7 }\n",
    )
    .unwrap();
    let shared_path = shared.to_string_lossy().replace('\\', "/");

    let make_app = |dir_name: &str, pkg: &str| {
        let dir = holder.path().join(dir_name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!(
                "[package]\nname='{pkg}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep={{path='{shared_path}'}}\n"
            ),
        )
        .unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "pub fn run() -> u32 { shared_dep::answer() }\n",
        )
        .unwrap();
        dir
    };

    let app_a = make_app("app_a", "app_a");
    if !cargo_supports_build_dir(&app_a) {
        return;
    }
    let app_b = make_app("app_b", "app_b");
    let run_dy = |cwd: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run_dy(&app_a, &["build", "--offline"]).status.success());
    assert!(
        run_dy(&app_a, &["pack", "--archive", "--apply"])
            .status
            .success()
    );
    let lockgen = Command::new("cargo")
        .current_dir(&app_b)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen.status.success(), "{lockgen:?}");
    assert!(run_dy(&app_b, &["build", "--offline"]).status.success());
    let after_b: Value =
        serde_json::from_slice(&run_dy(&app_b, &["status", "--json"]).stdout).unwrap();
    assert!(
        after_b["managed"]["hot_bytes"].as_u64().unwrap() > 0,
        "{after_b}"
    );
    assert!(run_dy(&app_a, &["build", "--offline"]).status.success());

    let pruned: Value = serde_json::from_slice(
        &run_dy(holder.path(), &["prune", "--all", "--apply", "--json"]).stdout,
    )
    .unwrap();
    assert_eq!(pruned["hot_bytes"], 0, "{pruned}");
    assert_eq!(pruned["pool_crates"], 0, "{pruned}");
    let after_all: Value =
        serde_json::from_slice(&run_dy(holder.path(), &["status", "--json"]).stdout).unwrap();
    assert_eq!(after_all["managed"]["hot_bytes"], 0, "{after_all}");
    assert_eq!(after_all["managed"]["objects_bytes"], 0, "{after_all}");
}

#[test]
fn single_slot_restore_skips_hot_by_default_and_respects_hot_max_size() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let shared = holder.path().join("shared_dep");
    fs::create_dir_all(shared.join("src")).unwrap();
    fs::write(
        shared.join("Cargo.toml"),
        "[package]\nname='shared_dep'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        shared.join("src/lib.rs"),
        "pub static TABLE: [u8; 131_072] = [0x44u8; 131_072];\npub fn answer() -> u32 { TABLE[0] as u32 + 1 }\n",
    )
    .unwrap();
    let shared_path = shared.to_string_lossy().replace('\\', "/");
    let app = holder.path().join("app");
    fs::create_dir_all(app.join("src")).unwrap();
    fs::write(
        app.join("Cargo.toml"),
        format!(
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep={{path='{shared_path}'}}\n"
        ),
    )
    .unwrap();
    fs::write(
        app.join("src/lib.rs"),
        "pub fn run() -> u32 { shared_dep::answer() }\n",
    )
    .unwrap();
    if !cargo_supports_build_dir(&app) {
        return;
    }

    let run_dy = |cwd: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run_dy(&app, &["build", "--offline"]).status.success());
    assert!(
        run_dy(&app, &["pack", "--archive", "--apply"])
            .status
            .success()
    );
    assert!(run_dy(&app, &["build", "--offline"]).status.success());
    let default_status: Value =
        serde_json::from_slice(&run_dy(&app, &["status", "--json"]).stdout).unwrap();
    assert_eq!(
        default_status["managed"]["hot_bytes"], 0,
        "{default_status}"
    );

    assert!(
        run_dy(&app, &["policy", "--hot-max-size", "64MiB"])
            .status
            .success()
    );
    assert!(
        run_dy(&app, &["pack", "--archive", "--apply"])
            .status
            .success()
    );
    assert!(run_dy(&app, &["build", "--offline"]).status.success());
    let explicit_status: Value =
        serde_json::from_slice(&run_dy(&app, &["status", "--json"]).stdout).unwrap();
    assert!(
        explicit_status["managed"]["hot_bytes"].as_u64().unwrap() > 0,
        "{explicit_status}"
    );
    assert!(
        run_dy(&app, &["pack", "--archive", "--apply"])
            .status
            .success()
    );
    let packed_status: Value =
        serde_json::from_slice(&run_dy(&app, &["status", "--json"]).stdout).unwrap();
    let hot_logical = packed_status["managed"]["hot_bytes"].as_u64().unwrap();
    let hot_disk = packed_status["managed"]["hot_disk_bytes"].as_u64().unwrap();
    #[cfg(any(windows, target_os = "macos"))]
    assert!(hot_disk < hot_logical, "{packed_status}");
    #[cfg(not(any(windows, target_os = "macos")))]
    assert!(hot_disk <= hot_logical, "{packed_status}");

    let pruned: Value = serde_json::from_slice(
        &run_dy(
            holder.path(),
            &["prune", "--hot-max-size", "0", "--apply", "--json"],
        )
        .stdout,
    )
    .unwrap();
    assert_eq!(pruned["hot_bytes"], 0, "{pruned}");
    assert!(pruned["pool_crates"].as_u64().unwrap() > 0, "{pruned}");
}

#[test]
fn pack_in_place_fast_and_include_target_compress_final_target() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let app = holder.path().join("app");
    fs::create_dir_all(app.join("src")).unwrap();
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        app.join("src/lib.rs"),
        "pub static PAD: [u8; 262_144] = [0x5Au8; 262_144];\n#[test] fn ok() { assert_eq!(PAD[0], 0x5A); }\n",
    )
    .unwrap();
    fs::write(
        app.join("src/main.rs"),
        "fn main() { println!(\"{}\", app::PAD[0]); }\n",
    )
    .unwrap();
    if !cargo_supports_build_dir(&app) {
        return;
    }

    let run_dy = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(&app)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run_dy(&["build", "--offline"]).status.success());
    assert!(run_dy(&["test", "--lib", "--offline"]).status.success());
    assert!(run_dy(&["pack", "--archive", "--apply"]).status.success());
    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(
            app.join("Cargo.toml"),
            app.join("target/debug/symlink-test"),
        );
    }
    let fresh_skip = run_dy(&[
        "pack",
        "--in-place",
        "--in-place-fast",
        "--include-target",
        "--min-age-days",
        "1",
        "--apply",
        "--json",
    ]);
    assert!(
        fresh_skip.status.success(),
        "{}",
        String::from_utf8_lossy(&fresh_skip.stderr)
    );
    let fresh_report: Value = serde_json::from_slice(&fresh_skip.stdout).unwrap();
    assert!(
        fresh_report["actions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["scope"] != "target"),
        "{fresh_report}"
    );
    let pack_out = run_dy(&[
        "pack",
        "--in-place",
        "--in-place-fast",
        "--include-target",
        "--apply",
        "--json",
    ]);
    assert!(
        pack_out.status.success(),
        "{}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let report: Value = serde_json::from_slice(&pack_out.stdout).unwrap();
    let actions = report["actions"].as_array().unwrap();
    let target_action = actions
        .iter()
        .find(|a| a["scope"] == "target")
        .unwrap_or_else(|| panic!("missing target scope action: {report}"));
    if report["in_place_supported"] == true {
        assert_eq!(target_action["action"], "compress_in_place", "{report}");
        #[cfg(windows)]
        assert_eq!(report["in_place_backend"], "windows-wof-xpress16k");
        assert!(
            target_action["files_compressed"].as_u64().unwrap() > 0,
            "{report}"
        );
        assert!(
            target_action["disk_after_bytes"].as_u64().unwrap()
                < target_action["disk_before_bytes"].as_u64().unwrap(),
            "{report}"
        );
    } else {
        assert_eq!(
            target_action["action"], "skip_unsupported_in_place",
            "{report}"
        );
    }
    assert!(run_dy(&["test", "--lib", "--offline"]).status.success());
}

#[test]
fn policy_background_pack_in_place_persists_and_runs_in_auto_mode() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let app = holder.path().join("app");
    fs::create_dir_all(app.join("src")).unwrap();
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        app.join("src/lib.rs"),
        "#[test] fn ok() { assert!(true); }\n",
    )
    .unwrap();
    if !cargo_supports_build_dir(&app) {
        return;
    }

    let run_dy = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(&app)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    let pol_out = run_dy(&["policy", "--background-pack-in-place", "--json"]);
    assert!(
        pol_out.status.success(),
        "{}",
        String::from_utf8_lossy(&pol_out.stderr)
    );
    let pol: Value = serde_json::from_slice(&pol_out.stdout).unwrap();
    assert_eq!(pol["policy"]["background_pack_in_place"], true, "{pol}");
    assert_eq!(pol["policy"]["background_pack"], false, "{pol}");
    let test_out = run_dy(&["test", "--lib", "--offline"]);
    assert!(
        test_out.status.success(),
        "{}",
        String::from_utf8_lossy(&test_out.stderr)
    );
    let status: Value = serde_json::from_slice(&run_dy(&["status", "--json"]).stdout).unwrap();
    assert_eq!(
        status["managed"]["policy"]["background_pack_in_place"], true,
        "{status}"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let slots_dir = store.join("managed-v1/slots");
        let busy = fs::read_dir(&slots_dir).ok().is_some_and(|it| {
            it.flatten().any(|e| {
                let lock = e.path().join("lease.lock");
                lock.exists()
                    && fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&lock)
                        .ok()
                        .is_some_and(|f| fs2::FileExt::try_lock_exclusive(&f).is_err())
            })
        });
        if !busy {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn pack_apply_rejects_corrupt_cached_blob_when_verify_pack_is_enabled() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    let _ = fs::remove_file(root.join("build.rs"));
    fs::write(
        root.join("src/lib.rs"),
        "pub static PAD: [u8; 262_144] = [0x5Au8; 262_144];\npub fn v() -> u8 { PAD[0] }\n",
    )
    .unwrap();
    ok(root, &["build", "--offline"]);
    ok(root, &["pack", "--archive", "--apply"]);

    let slots_dir = root.join("store/managed-v1/slots");
    let slot_dir = fs::read_dir(&slots_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let archive: Value =
        serde_json::from_slice(&fs::read(slot_dir.join("archive.json")).unwrap()).unwrap();
    let mut target_hash = None;
    for manifest in archive["buckets"].as_object().unwrap().values() {
        for (name, entry) in manifest["entries"].as_object().unwrap() {
            let size = entry["size"].as_u64().unwrap_or(0);
            if name.ends_with(".rlib") && size >= 64 * 1024 {
                target_hash = entry["hash"].as_str().map(str::to_owned);
                break;
            }
        }
        if target_hash.is_some() {
            break;
        }
    }
    let hash = target_hash.expect("expected large rlib blob in archive");
    let obj_path = root.join("store/managed-v1/objects").join(&hash);
    let saved_blob = fs::read(&obj_path).unwrap();
    let saved_index = fs::read(slot_dir.join("index.json")).unwrap();

    ok(root, &["build", "--offline"]);

    let mut corrupt = saved_blob;
    let mid = corrupt.len() / 2;
    corrupt[mid] ^= 0xFF;
    fs::write(&obj_path, &corrupt).unwrap();
    let mut index: Value = serde_json::from_slice(&saved_index).unwrap();
    index["saved_at"] = serde_json::json!({ "secs": u64::MAX / 2, "nanos": 0 });
    fs::write(
        slot_dir.join("index.json"),
        serde_json::to_vec(&index).unwrap(),
    )
    .unwrap();

    let out = cmd(root)
        .env("DYRUST_VERIFY_PACK", "1")
        .args(["pack", "--archive", "--apply"])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected pack --apply to fail with DYRUST_VERIFY_PACK=1 on corrupt blob\nstdout:{}\nstderr:{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(fs::read(&obj_path).unwrap(), corrupt);
}

#[test]
fn prune_protect_slot_skips_eviction_and_packing_for_target_slot() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["build", "--offline"]);
    let slots_dir = root.join("store/managed-v1/slots");
    let slot_path = fs::read_dir(&slots_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let slot_id = slot_path.file_name().unwrap().to_str().unwrap().to_owned();

    let pruned = report(
        root,
        &[
            "prune",
            "--max-size",
            "1",
            "--cold-days",
            "0",
            "--protect-slot",
            &slot_id,
            "--apply",
            "--json",
        ],
    );
    let slot_str = slot_path.to_string_lossy().into_owned();
    assert!(
        pruned["actions"].as_array().unwrap().iter().all(|a| {
            let act = a["action"].as_str().unwrap_or_default();
            let path = a["path"].as_str().unwrap_or_default();
            !((act == "evict" || act == "pack") && path == slot_str)
        }),
        "{pruned}"
    );
    assert!(slot_path.exists());
    let after = report(root, &["status", "--json"])["managed"].clone();
    assert_eq!(after["slots"].as_array().unwrap().len(), 1, "{after}");
    assert_eq!(after["slots"][0]["archived"], false, "{after}");
}

#[test]
fn background_pack_in_place_skips_failed_builds() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let app = holder.path().join("app");
    fs::create_dir_all(app.join("src")).unwrap();
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        app.join("src/lib.rs"),
        "pub static PAD: [u8; 262_144] = [0x5Au8; 262_144];\npub fn ok() -> u8 { PAD[0] }\n",
    )
    .unwrap();
    if !cargo_supports_build_dir(&app) {
        return;
    }

    let run_dy = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(&app)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run_dy(&["build", "--offline"]).status.success());
    let before_status: Value =
        serde_json::from_slice(&run_dy(&["status", "--json"]).stdout).unwrap();
    let logical_before = before_status["managed"]["slots"][0]["bytes"]
        .as_u64()
        .unwrap();
    let disk_before = before_status["managed"]["slots"][0]["disk_bytes"]
        .as_u64()
        .unwrap();
    let saved_before = logical_before.saturating_sub(disk_before);
    assert!(
        run_dy(&[
            "policy",
            "--max-size",
            "20GiB",
            "--cold-days",
            "30",
            "--background-pack-in-place"
        ])
        .status
        .success()
    );

    fs::create_dir_all(app.join("src/bin")).unwrap();
    fs::write(app.join("src/bin/broken.rs"), "fn main() { let x: = ; }\n").unwrap();
    let failed = run_dy(&["build", "--bin", "broken", "--offline"]);
    assert!(!failed.status.success());
    std::thread::sleep(std::time::Duration::from_millis(600));

    let status: Value = serde_json::from_slice(&run_dy(&["status", "--json"]).stdout).unwrap();
    let logical_after = status["managed"]["slots"][0]["bytes"].as_u64().unwrap();
    let disk_after = status["managed"]["slots"][0]["disk_bytes"]
        .as_u64()
        .unwrap();
    let saved_after = logical_after.saturating_sub(disk_after);
    assert!(
        saved_after <= saved_before,
        "saved_before={saved_before} saved_after={saved_after} status={status}"
    );
    #[cfg(windows)]
    assert_eq!(disk_after, logical_after, "{status}");
}

#[test]
fn pack_in_place_include_target_compresses_live_hardlinked_binaries() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let app = holder.path().join("app");
    fs::create_dir_all(app.join("src")).unwrap();
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        app.join("src/lib.rs"),
        "pub static PAD: [u8; 262_144] = [0x5Au8; 262_144];\n#[test] fn ok() { assert_eq!(PAD[0], 0x5A); }\n",
    )
    .unwrap();
    fs::write(
        app.join("src/main.rs"),
        "fn main() { println!(\"{}\", app::PAD[0]); }\n",
    )
    .unwrap();
    if !cargo_supports_build_dir(&app) {
        return;
    }

    let run_dy = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(&app)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run_dy(&["build", "--offline"]).status.success());
    let pack_out = run_dy(&[
        "pack",
        "--in-place",
        "--include-target",
        "--apply",
        "--json",
    ]);
    assert!(
        pack_out.status.success(),
        "{}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let report: Value = serde_json::from_slice(&pack_out.stdout).unwrap();
    let actions = report["actions"].as_array().unwrap();
    let target_action = actions
        .iter()
        .find(|a| a["scope"] == "target")
        .unwrap_or_else(|| panic!("missing target scope action: {report}"));
    if report["in_place_supported"] == true {
        assert_eq!(target_action["action"], "compress_in_place", "{report}");
        assert!(
            target_action["files_compressed"].as_u64().unwrap() > 0,
            "{report}"
        );
        assert!(
            target_action["disk_after_bytes"].as_u64().unwrap()
                < target_action["disk_before_bytes"].as_u64().unwrap(),
            "{report}"
        );
    } else {
        assert_eq!(
            target_action["action"], "skip_unsupported_in_place",
            "{report}"
        );
    }

    let bin = app
        .join("target/debug")
        .join(if cfg!(windows) { "app.exe" } else { "app" });
    let run_bin = Command::new(&bin).output().unwrap();
    assert!(run_bin.status.success());
    assert_eq!(String::from_utf8_lossy(&run_bin.stdout).trim(), "90");
    assert!(run_dy(&["test", "--lib", "--offline"]).status.success());
}

#[test]
fn pack_in_place_compresses_seeded_cross_slot_hardlinks() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let dep = holder.path().join("shared_dep");
    fs::create_dir_all(dep.join("src")).unwrap();
    fs::write(
        dep.join("Cargo.toml"),
        "[package]\nname='shared_dep'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        dep.join("src/lib.rs"),
        "pub static PAD: [u8; 262_144] = [0x5Au8; 262_144];\npub fn answer() -> u8 { PAD[0] }\n",
    )
    .unwrap();

    let make_wt = |name: &str| {
        let wt = holder.path().join(name);
        fs::create_dir_all(wt.join("src")).unwrap();
        let dep_path = dep.to_string_lossy().replace('\\', "/");
        fs::write(
            wt.join("Cargo.toml"),
            format!(
                "[package]\nname='wt_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep={{path='{dep_path}'}}\n"
            ),
        )
        .unwrap();
        fs::write(
            wt.join("src/lib.rs"),
            "pub fn run() -> u8 { shared_dep::answer() }\n#[test] fn ok() { assert_eq!(run(), 0x5A); }\n",
        )
        .unwrap();
        wt
    };

    let wt1 = make_wt("wt1");
    if !cargo_supports_build_dir(&wt1) {
        return;
    }
    let wt2 = make_wt("wt2");

    let run_dy = |cwd: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run_dy(&wt1, &["build", "--offline"]).status.success());
    let lock_bytes = fs::read(wt1.join("Cargo.lock")).unwrap();
    fs::write(wt2.join("Cargo.lock"), &lock_bytes).unwrap();
    assert!(run_dy(&wt2, &["build", "--offline"]).status.success());

    let pack_out = run_dy(&wt1, &["pack", "--in-place", "--apply", "--json"]);
    assert!(
        pack_out.status.success(),
        "{}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let report: Value = serde_json::from_slice(&pack_out.stdout).unwrap();
    #[cfg(windows)]
    {
        let shared = report["actions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["scope"] == "shared")
            .unwrap_or_else(|| panic!("missing shared scope action: {report}"));
        assert_eq!(shared["action"], "compress_in_place", "{report}");
        assert!(shared["files_compressed"].as_u64().unwrap() > 0, "{report}");
        assert!(
            shared["disk_after_bytes"].as_u64().unwrap()
                < shared["disk_before_bytes"].as_u64().unwrap(),
            "{report}"
        );
    }
    #[cfg(not(windows))]
    {
        if report["in_place_supported"] == true {
            assert!(
                report["before_disk_bytes"].as_u64().unwrap()
                    < report["total_logical_bytes"].as_u64().unwrap(),
                "{report}"
            );
        }
    }
    assert!(
        run_dy(&wt1, &["test", "--lib", "--offline"])
            .status
            .success()
    );
    assert!(
        run_dy(&wt2, &["test", "--lib", "--offline"])
            .status
            .success()
    );
}

#[test]
fn pack_auto_defaults_to_in_place_with_target_on_supported_fs_and_archive_forces_cas() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    fs::write(
        root.join("src/lib.rs"),
        "pub static PAYLOAD: [u8; 262_144] = [0x5Au8; 262_144];\npub fn check() -> u8 { PAYLOAD[0] }\n",
    )
    .unwrap();
    ok(root, &["build", "--offline"]);

    let packed = report(root, &["pack", "--apply", "--json"]);
    assert_eq!(packed["applied"], true, "{packed}");
    if packed["in_place_supported"] == true {
        assert_eq!(packed["slots"][0]["archived"], false, "{packed}");
        assert_eq!(packed["objects_bytes"], 0, "{packed}");
        let actions = packed["actions"].as_array().unwrap();
        assert!(
            actions
                .iter()
                .any(|a| a["action"] == "compress_in_place" && a["scope"] == "target"),
            "{packed}"
        );
        #[cfg(windows)]
        {
            assert!(packed["disk_saved_bytes"].as_u64().unwrap() > 0, "{packed}");
            let status_text = String::from_utf8(ok(root, &["status"]).stdout).unwrap();
            assert!(status_text.contains("Saved on disk:"), "{status_text}");
        }
    } else {
        assert_eq!(packed["slots"][0]["archived"], true, "{packed}");
        assert!(packed["objects_bytes"].as_u64().unwrap() > 0, "{packed}");
    }

    let archived = report(root, &["pack", "--archive", "--apply", "--json"]);
    assert_eq!(archived["applied"], true, "{archived}");
    assert_eq!(archived["slots"][0]["archived"], true, "{archived}");
    assert!(
        archived["objects_bytes"].as_u64().unwrap() > 0,
        "{archived}"
    );
}

#[test]
fn policy_background_and_sync_unified_flags_work() {
    let project = project();
    let root = project.path();
    let bg = report(root, &["policy", "--background", "--json"]);
    assert_eq!(bg["policy"]["enabled"], true, "{bg}");
    assert_eq!(bg["policy"]["background_pack_in_place"], true, "{bg}");
    assert_eq!(bg["policy"]["background_pack"], false, "{bg}");

    let sync = report(root, &["policy", "--sync", "--json"]);
    assert_eq!(sync["policy"]["enabled"], true, "{sync}");
    assert_eq!(sync["policy"]["background_pack_in_place"], false, "{sync}");
    assert_eq!(sync["policy"]["background_pack"], false, "{sync}");

    ok(root, &["policy", "--background"]);
    let sync_legacy = report(root, &["policy", "--sync-pack", "--json"]);
    assert_eq!(
        sync_legacy["policy"]["background_pack_in_place"], false,
        "{sync_legacy}"
    );
    assert_eq!(
        sync_legacy["policy"]["background_pack"], false,
        "{sync_legacy}"
    );
}

#[test]
fn setup_omitted_target_auto_detects_shell() {
    let project = project();
    let root = project.path();
    let expected_nu = ok(root, &["setup", "nushell"]).stdout;
    let detected_nu = cmd(root)
        .env("NU_VERSION", "0.100.0")
        .env_remove("FISH_VERSION")
        .env_remove("ZSH_VERSION")
        .args(["setup"])
        .output()
        .unwrap();
    assert!(detected_nu.status.success(), "{detected_nu:?}");
    assert_eq!(detected_nu.stdout, expected_nu);

    let expected_fish = ok(root, &["setup", "fish"]).stdout;
    let detected_fish = cmd(root)
        .env_remove("NU_VERSION")
        .env("FISH_VERSION", "3.7.0")
        .env_remove("ZSH_VERSION")
        .args(["setup"])
        .output()
        .unwrap();
    assert!(detected_fish.status.success(), "{detected_fish:?}");
    assert_eq!(detected_fish.stdout, expected_fish);
}

#[test]
fn status_reports_on_disk_bytes_for_target_and_cargo_home() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    let cargo_home = root.join("cargo-home");
    fs::create_dir_all(cargo_home.join("registry/src/idx")).unwrap();
    fs::write(
        cargo_home.join("registry/src/idx/lib.rs"),
        vec![0x5Au8; 64 * 1024],
    )
    .unwrap();
    ok(root, &["build", "--offline"]);
    let packed = report(root, &["pack", "--apply", "--json"]);
    assert_eq!(packed["applied"], true, "{packed}");

    let status_val = report(root, &["status", "--json"]);
    assert!(status_val["target"]["disk_bytes"].is_u64(), "{status_val}");
    assert!(
        status_val["target"]["unique_disk_bytes"].is_u64(),
        "{status_val}"
    );
    assert!(
        status_val["cargo_home"]["total_disk_bytes"].is_u64(),
        "{status_val}"
    );
    assert!(
        status_val["cargo_home"]["disk_saved_bytes"].is_u64(),
        "{status_val}"
    );
    #[cfg(any(windows, target_os = "macos"))]
    {
        let text = String::from_utf8(ok(root, &["status"]).stdout).unwrap();
        assert!(text.contains("on disk"), "{text}");
    }
}

#[test]
fn pack_compresses_cargo_home_non_destructively_and_skips_when_locked() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    let cargo_home = root.join("cargo-home");
    fs::create_dir_all(cargo_home.join("registry/src/idx")).unwrap();
    fs::create_dir_all(cargo_home.join("registry/cache/idx")).unwrap();
    fs::create_dir_all(cargo_home.join("git/checkouts/repo")).unwrap();
    fs::create_dir_all(cargo_home.join("bin")).unwrap();
    let payload = vec![0x5Au8; 64 * 1024];
    fs::write(cargo_home.join("registry/src/idx/lib.rs"), &payload).unwrap();
    fs::write(cargo_home.join("registry/cache/idx/pkg.crate"), &payload).unwrap();
    fs::write(cargo_home.join("git/checkouts/repo/main.rs"), &payload).unwrap();
    fs::write(cargo_home.join("bin/tool"), &payload).unwrap();

    ok(root, &["build", "--offline"]);
    let status_val = report(root, &["status", "--json"]);
    if status_val["managed"]["in_place_supported"] != true {
        return;
    }

    let pc_existed_before = cargo_home.join(".package-cache").exists();
    let pcm_existed_before = cargo_home.join(".package-cache-mutate").exists();
    let preview = report(root, &["pack", "--json"]);
    assert!(
        preview["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "compress_in_place" && a["scope"] == "cargo_home"),
        "{preview}"
    );
    assert_eq!(
        cargo_home.join(".package-cache").exists(),
        pc_existed_before
    );
    assert_eq!(
        cargo_home.join(".package-cache-mutate").exists(),
        pcm_existed_before
    );

    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(cargo_home.join(".package-cache"))
        .unwrap();
    fs2::FileExt::lock_exclusive(&lock_file).unwrap();
    let locked_pack = report(root, &["pack", "--apply", "--json"]);
    assert!(
        locked_pack["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "skip_busy_cargo_home"),
        "{locked_pack}"
    );
    drop(lock_file);

    let applied = report(root, &["pack", "--apply", "--json"]);
    assert!(
        applied["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "compress_in_place" && a["scope"] == "cargo_home"),
        "{applied}"
    );
    assert_eq!(
        fs::read(cargo_home.join("registry/src/idx/lib.rs")).unwrap(),
        payload
    );
    assert_eq!(
        fs::read(cargo_home.join("git/checkouts/repo/main.rs")).unwrap(),
        payload
    );
    assert_eq!(
        fs::read(cargo_home.join("registry/cache/idx/pkg.crate")).unwrap(),
        payload
    );
    assert_eq!(fs::read(cargo_home.join("bin/tool")).unwrap(), payload);
}

#[test]
fn live_cross_repo_dedup_deduplicates_external_rlibs_and_keeps_builds_fresh() {
    let temp = tempfile::tempdir().unwrap();
    let base = temp.path();
    let store = base.join("store");
    let cargo_home = base.join("cargo-home");
    let shared_dep = base.join("shared_dep");
    fs::create_dir_all(shared_dep.join("src")).unwrap();
    fs::write(
        shared_dep.join("Cargo.toml"),
        "[package]\nname='shared_dep'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    let big_src = "pub static DATA: [u8; 128 * 1024] = [0x5Au8; 128 * 1024];\npub fn val() -> usize { DATA[0] as usize + 3909 }\n";
    fs::write(shared_dep.join("src/lib.rs"), big_src).unwrap();

    let dep_path = shared_dep.to_string_lossy().replace('\\', "/");
    let mut repos = Vec::new();
    for name in ["repo_one", "repo_two"] {
        let repo = base.join(name);
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(
            repo.join("Cargo.toml"),
            format!(
                "[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep={{path='{dep_path}'}}\n"
            ),
        )
        .unwrap();
        fs::write(
            repo.join("src/main.rs"),
            "fn main() { assert_eq!(shared_dep::val(), 3999); }\n",
        )
        .unwrap();
        repos.push(repo);
    }
    if !cargo_supports_build_dir(&repos[0]) {
        return;
    }

    let run_in = |cwd: &Path, args: &[&str]| -> Output {
        let out = Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_HOME", &cargo_home)
            .env_remove("DYRUST_STORAGE_SLOT")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .env("CARGO_NET_OFFLINE", "true")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };

    for repo in &repos {
        run_in(repo, &["build", "--offline"]);
    }
    // Break any link created during seeding so live cross-repo dedup handles distinct inodes.
    let mut rlib_paths = Vec::new();
    fn find_shared_rlibs(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    find_shared_rlibs(&p, out);
                } else if p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("libshared_dep-") && n.ends_with(".rlib"))
                {
                    out.push(p);
                }
            }
        }
    }
    find_shared_rlibs(&store, &mut rlib_paths);
    rlib_paths.sort_by_key(|p| (fs::metadata(p).and_then(|m| m.modified()).ok(), p.clone()));
    assert_eq!(rlib_paths.len(), 2, "{rlib_paths:?}");
    let bytes = fs::read(&rlib_paths[0]).unwrap();
    fs::remove_file(&rlib_paths[1]).unwrap();
    fs::write(&rlib_paths[1], &bytes).unwrap();
    let newer = std::time::SystemTime::now();
    fs::File::options()
        .write(true)
        .open(&rlib_paths[1])
        .unwrap()
        .set_modified(newer)
        .unwrap();

    let packed_out = run_in(
        &repos[0],
        &["pack", "--min-age-days", "7", "--apply", "--json"],
    );
    let packed: Value = serde_json::from_slice(&packed_out.stdout).unwrap();
    assert_eq!(packed["applied"], true, "{packed}");
    let dedup = packed["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["action"] == "dedup_live")
        .unwrap_or_else(|| panic!("missing dedup_live action: {packed}"));
    assert!(
        dedup["files_deduplicated"].as_u64().unwrap() >= 1,
        "{dedup}"
    );

    let status_out = run_in(&repos[0], &["status", "--json"]);
    let status_val: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let slots = status_val["managed"]["slots"].as_array().unwrap();
    assert_eq!(slots.len(), 2, "{status_val}");

    for repo in &repos {
        let build = run_in(repo, &["build", "--offline", "-v", "--color", "never"]);
        let stderr = String::from_utf8_lossy(&build.stderr);
        assert!(stderr.contains("Fresh shared_dep"), "{stderr}");
        run_in(repo, &["run", "--offline"]);
    }
}

#[cfg(unix)]
fn file_inode_id(path: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path).unwrap();
    (m.dev(), m.ino())
}

#[cfg(windows)]
fn file_inode_id(path: &Path) -> (u64, u64) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let file = fs::File::open(path).unwrap();
    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: file owns a live handle and info is writable for the call.
    assert_ne!(
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) },
        0
    );
    // SAFETY: call succeeded and initialized info.
    let info = unsafe { info.assume_init() };
    (
        u64::from(info.dwVolumeSerialNumber),
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    )
}

fn collect_crate_artifacts(dir: &Path, prefix: &str, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_crate_artifacts(&p, prefix, out);
            } else if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with(prefix) && (n.ends_with(".rlib") || n.ends_with(".rmeta"))
            }) {
                out.push(p);
            }
        }
    }
}

fn json_msg_fresh(stdout: &[u8], pkg_name: &str) -> Option<bool> {
    let text = String::from_utf8_lossy(stdout);
    for line in text.lines() {
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if val["reason"] == "compiler-artifact" && val["target"]["name"] == pkg_name {
            return val["fresh"].as_bool();
        }
    }
    None
}

fn create_workspace_fixture(root: &Path) {
    fs::create_dir_all(root.join("crates/core_lib/src")).unwrap();
    fs::create_dir_all(root.join("crates/mid_lib/src")).unwrap();
    fs::create_dir_all(root.join("crates/leaf_lib/src")).unwrap();
    fs::create_dir_all(root.join("crates/app_bin/src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_lib\", \"crates/mid_lib\", \"crates/leaf_lib\", \"crates/app_bin\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\nextra = []\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/core_lib/src/lib.rs"),
        "pub fn val() -> u32 { if cfg!(feature = \"extra\") || cfg!(dyrust_seed_flag) { 99 } else { 42 } }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/mid_lib/Cargo.toml"),
        "[package]\nname = \"mid_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/mid_lib/src/lib.rs"),
        "pub fn doubled() -> u32 { core_lib::val() * 2 }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/leaf_lib/Cargo.toml"),
        "[package]\nname = \"leaf_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.join("crates/leaf_lib/src/data.txt"), "leaf-v1").unwrap();
    fs::write(
        root.join("crates/leaf_lib/src/lib.rs"),
        "pub fn tag() -> &'static str { include_str!(\"data.txt\") }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmid_lib = { path = \"../mid_lib\" }\nleaf_lib = { path = \"../leaf_lib\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/app_bin/src/main.rs"),
        "fn main() { println!(\"{}|{}\", mid_lib::doubled(), leaf_lib::tag()); }\n#[test] fn ok() { assert_eq!(mid_lib::doubled(), 84); }\n",
    )
    .unwrap();
}

#[test]
fn workspace_seeding_reuses_unchanged_crates_without_hardlinks() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let cargo_home = holder.path().join("cargo-home");
    let wt1 = holder.path().join("wt1");
    create_workspace_fixture(&wt1);
    if !cargo_supports_build_dir(&wt1) {
        return;
    }

    let has_git = Command::new("git")
        .args(["--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    let wt2 = holder.path().join("wt2");
    if has_git {
        let init = Command::new("git")
            .args(["init"])
            .current_dir(&wt1)
            .output()
            .unwrap();
        assert!(init.status.success(), "{init:?}");
        let cfg = Command::new("git")
            .args(["config", "core.autocrlf", "false"])
            .current_dir(&wt1)
            .output()
            .unwrap();
        assert!(cfg.status.success(), "{cfg:?}");
        let add = Command::new("git")
            .args(["add", "."])
            .current_dir(&wt1)
            .output()
            .unwrap();
        assert!(add.status.success(), "{add:?}");
        let commit = Command::new("git")
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-m",
                "base",
            ])
            .current_dir(&wt1)
            .output()
            .unwrap();
        assert!(commit.status.success(), "{commit:?}");
        let wt_add = Command::new("git")
            .args(["worktree", "add", "--detach"])
            .arg(&wt2)
            .current_dir(&wt1)
            .output()
            .unwrap();
        assert!(wt_add.status.success(), "{wt_add:?}");
    } else {
        fn copy_dir(src: &Path, dst: &Path) {
            fs::create_dir_all(dst).unwrap();
            for e in fs::read_dir(src).unwrap().flatten() {
                let sp = e.path();
                let dp = dst.join(e.file_name());
                if sp.is_dir() {
                    copy_dir(&sp, &dp);
                } else {
                    fs::copy(&sp, &dp).unwrap();
                }
            }
        }
        copy_dir(&wt1, &wt2);
    }

    let run_dy = |cwd: &Path, args: &[&str]| -> Output {
        let out = Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_HOME", &cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("DYRUST_STORAGE_SLOT")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .env_remove("RUSTFLAGS")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };

    run_dy(&wt1, &["check", "--offline"]);
    run_dy(&wt1, &["test", "--offline"]);
    let lock = fs::read(wt1.join("Cargo.lock")).unwrap();
    fs::write(wt2.join("Cargo.lock"), &lock).unwrap();
    fs::write(
        wt2.join("crates/app_bin/src/main.rs"),
        "fn main() { println!(\"wt2|{}|{}\", mid_lib::doubled(), leaf_lib::tag()); }\n#[test] fn ok() { assert_eq!(mid_lib::doubled(), 84); }\n",
    )
    .unwrap();

    let check2 = run_dy(&wt2, &["check", "--offline", "--message-format=json"]);
    assert_eq!(json_msg_fresh(&check2.stdout, "core_lib"), Some(true));
    assert_eq!(json_msg_fresh(&check2.stdout, "mid_lib"), Some(true));
    assert_eq!(json_msg_fresh(&check2.stdout, "leaf_lib"), Some(true));
    assert_eq!(json_msg_fresh(&check2.stdout, "app_bin"), Some(false));
    run_dy(&wt2, &["test", "--offline"]);

    let status_out = run_dy(&wt2, &["status", "--json"]);
    let status_val: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let slots = status_val["managed"]["slots"].as_array().unwrap();
    let wt2_slot = slots
        .iter()
        .find(|s| s["project"].as_str().unwrap().ends_with("wt2"))
        .unwrap();
    assert!(wt2_slot["seeded_bytes"].as_u64().unwrap() > 0, "{wt2_slot}");

    let mut core_arts = Vec::new();
    collect_crate_artifacts(
        &store.join("managed-v1/slots"),
        "libcore_lib-",
        &mut core_arts,
    );
    let mut ids = std::collections::HashSet::new();
    let mut by_name: std::collections::HashMap<String, Vec<std::path::PathBuf>> =
        std::collections::HashMap::new();
    for p in core_arts {
        by_name
            .entry(p.file_name().unwrap().to_string_lossy().into_owned())
            .or_default()
            .push(p);
    }
    assert!(!by_name.is_empty());
    for (name, paths) in by_name {
        if paths.len() == 2 {
            let a = file_inode_id(&paths[0]);
            let b = file_inode_id(&paths[1]);
            assert_ne!(a, b, "workspace artifact {name} must not be hardlinked");
            ids.insert(a);
            ids.insert(b);
        }
    }
    assert!(ids.len() >= 2, "expected independent copies for core_lib");
}

#[test]
fn workspace_seeding_zero_false_hits_gauntlet() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let cargo_home = holder.path().join("cargo-home");
    let base_wt = holder.path().join("wt_base");
    create_workspace_fixture(&base_wt);
    if !cargo_supports_build_dir(&base_wt) {
        return;
    }

    let run_dy = |cwd: &Path, extra_env: &[(&str, &str)], args: &[&str]| -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_dyrust"));
        c.current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_HOME", &cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("DYRUST_STORAGE_SLOT")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .env_remove("RUSTFLAGS")
            .args(args);
        for (k, v) in extra_env {
            c.env(k, v);
        }
        let out = c.output().unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };

    fn clone_tree(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for e in fs::read_dir(src).unwrap().flatten() {
            let sp = e.path();
            let dp = dst.join(e.file_name());
            if sp.is_dir() {
                clone_tree(&sp, &dp);
            } else {
                fs::copy(&sp, &dp).unwrap();
            }
        }
    }

    // Add outside include, manifest dir, build.rs, and proc-macro crates to base fixture.
    fs::write(holder.path().join("outside.txt"), "base-outside").unwrap();
    fs::create_dir_all(base_wt.join("crates/ext_inc/src")).unwrap();
    fs::write(
        base_wt.join("crates/ext_inc/Cargo.toml"),
        "[package]\nname = \"ext_inc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        base_wt.join("crates/ext_inc/src/lib.rs"),
        "pub fn outside() -> &'static str { include_str!(\"../../../../outside.txt\") }\npub fn manifest() -> &'static str { env!(\"CARGO_MANIFEST_DIR\") }\n",
    )
    .unwrap();
    fs::create_dir_all(base_wt.join("crates/bs_crate/src")).unwrap();
    fs::write(
        base_wt.join("crates/bs_crate/Cargo.toml"),
        "[package]\nname = \"bs_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        base_wt.join("crates/bs_crate/build.rs"),
        "fn main() { println!(\"cargo:rustc-env=BS_VAL={}\", std::env::var(\"CARGO_MANIFEST_DIR\").unwrap()); }\n",
    )
    .unwrap();
    fs::write(
        base_wt.join("crates/bs_crate/src/lib.rs"),
        "pub fn bs_dir() -> &'static str { env!(\"BS_VAL\") }\n",
    )
    .unwrap();
    fs::create_dir_all(base_wt.join("crates/pm_crate/src")).unwrap();
    fs::write(
        base_wt.join("crates/pm_crate/Cargo.toml"),
        "[package]\nname = \"pm_crate\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[lib]\nproc-macro = true\n",
    )
    .unwrap();
    fs::write(
        base_wt.join("crates/pm_crate/src/lib.rs"),
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn pm_tag(_: TokenStream) -> TokenStream { \"\\\"base-pm\\\"\".parse().unwrap() }\n",
    )
    .unwrap();
    fs::write(
        base_wt.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_lib\", \"crates/mid_lib\", \"crates/leaf_lib\", \"crates/ext_inc\", \"crates/bs_crate\", \"crates/pm_crate\", \"crates/app_bin\"]\n",
    )
    .unwrap();
    fs::write(
        base_wt.join("crates/app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmid_lib = { path = \"../mid_lib\" }\nleaf_lib = { path = \"../leaf_lib\" }\next_inc = { path = \"../ext_inc\" }\nbs_crate = { path = \"../bs_crate\" }\npm_crate = { path = \"../pm_crate\" }\n",
    )
    .unwrap();
    fs::write(
        base_wt.join("crates/app_bin/src/main.rs"),
        "fn main() { println!(\"{}|{}|{}|{}|{}|{}\", mid_lib::doubled(), leaf_lib::tag(), ext_inc::outside(), ext_inc::manifest(), bs_crate::bs_dir(), pm_crate::pm_tag!()); }\n",
    )
    .unwrap();

    run_dy(&base_wt, &[], &["check", "--offline"]);
    run_dy(&base_wt, &[], &["run", "--offline"]);

    // 1. 1-byte edit in core_lib invalidates core_lib and transitive dependent mid_lib.
    let wt_edit = holder.path().join("wt_edit");
    clone_tree(&base_wt, &wt_edit);
    fs::write(
        wt_edit.join("crates/core_lib/src/lib.rs"),
        "pub fn val() -> u32 { if cfg!(feature = \"extra\") || cfg!(dyrust_seed_flag) { 99 } else { 43 } }\n",
    )
    .unwrap();
    let out_edit = run_dy(
        &wt_edit,
        &[],
        &["check", "--offline", "--message-format=json"],
    );
    assert_eq!(json_msg_fresh(&out_edit.stdout, "core_lib"), Some(false));
    assert_eq!(json_msg_fresh(&out_edit.stdout, "mid_lib"), Some(false));
    assert_eq!(json_msg_fresh(&out_edit.stdout, "leaf_lib"), Some(true));
    let run_edit = run_dy(&wt_edit, &[], &["run", "--offline"]);
    let edit_stdout = String::from_utf8_lossy(&run_edit.stdout);
    assert!(edit_stdout.starts_with("86|leaf-v1|"), "{edit_stdout}");

    // 2. Feature toggle rebuilds core_lib and mid_lib.
    let wt_feat = holder.path().join("wt_feat");
    clone_tree(&base_wt, &wt_feat);
    let out_feat = run_dy(
        &wt_feat,
        &[],
        &[
            "check",
            "--offline",
            "--features",
            "core_lib/extra",
            "--message-format=json",
        ],
    );
    assert_eq!(json_msg_fresh(&out_feat.stdout, "core_lib"), Some(false));
    assert_eq!(json_msg_fresh(&out_feat.stdout, "mid_lib"), Some(false));

    // 3. RUSTFLAGS change rebuilds core_lib and mid_lib.
    let wt_flags = holder.path().join("wt_flags");
    clone_tree(&base_wt, &wt_flags);
    let out_flags = run_dy(
        &wt_flags,
        &[("RUSTFLAGS", "--cfg dyrust_seed_flag")],
        &["check", "--offline", "--message-format=json"],
    );
    assert_eq!(json_msg_fresh(&out_flags.stdout, "core_lib"), Some(false));
    assert_eq!(json_msg_fresh(&out_flags.stdout, "mid_lib"), Some(false));

    // 4. In-package include_str! edit invalidates leaf_lib.
    let wt_inc = holder.path().join("wt_inc");
    clone_tree(&base_wt, &wt_inc);
    fs::write(wt_inc.join("crates/leaf_lib/src/data.txt"), "leaf-v2").unwrap();
    let out_inc = run_dy(
        &wt_inc,
        &[],
        &["check", "--offline", "--message-format=json"],
    );
    assert_eq!(json_msg_fresh(&out_inc.stdout, "leaf_lib"), Some(false));
    let run_inc = run_dy(&wt_inc, &[], &["run", "--offline"]);
    assert!(
        String::from_utf8_lossy(&run_inc.stdout).contains("|leaf-v2|"),
        "{}",
        String::from_utf8_lossy(&run_inc.stdout)
    );

    // 5-8. Sibling checkout verifies outside include_str!, CARGO_MANIFEST_DIR, build.rs, proc-macro are never cross-seeded.
    let wt_iso = holder.path().join("wt_iso");
    clone_tree(&base_wt, &wt_iso);
    fs::write(holder.path().join("outside.txt"), "changed-outside").unwrap();
    fs::write(
        wt_iso.join("crates/pm_crate/src/lib.rs"),
        "use proc_macro::TokenStream;\n#[proc_macro]\npub fn pm_tag(_: TokenStream) -> TokenStream { \"\\\"iso-pm\\\"\".parse().unwrap() }\n",
    )
    .unwrap();
    let out_iso = run_dy(
        &wt_iso,
        &[],
        &["check", "--offline", "--message-format=json"],
    );
    assert_eq!(json_msg_fresh(&out_iso.stdout, "ext_inc"), Some(false));
    assert_eq!(json_msg_fresh(&out_iso.stdout, "bs_crate"), Some(false));
    assert_eq!(json_msg_fresh(&out_iso.stdout, "pm_crate"), Some(false));
    let run_iso = run_dy(&wt_iso, &[], &["run", "--offline"]);
    let iso_stdout = String::from_utf8_lossy(&run_iso.stdout);
    assert!(iso_stdout.contains("|changed-outside|"), "{iso_stdout}");
    assert!(iso_stdout.contains("wt_iso"), "{iso_stdout}");
    assert!(iso_stdout.contains("|iso-pm"), "{iso_stdout}");
    assert!(!iso_stdout.contains("wt_base"), "{iso_stdout}");
}

#[test]
fn doctor_readonly_does_not_initialize_store_and_reports_findings_fast() {
    let project = project();
    let root = project.path();
    let store_dir = root.join("store");
    let out = cmd(root)
        .env("CARGO_BUILD_BUILD_DIR", root.join("custom-bd"))
        .env("DYRUST_STORAGE_MODE", "off")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!store_dir.exists(), "readonly doctor must not create store");

    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["applied"], false, "{val}");
    assert!(val["findings"].is_array(), "{val}");
    assert!(val["summary"].is_object(), "{val}");
    assert!(val["cargo_version"].is_string(), "{val}");
    assert!(val["in_place_backend"].is_string(), "{val}");
    assert!(val["elapsed_ms"].as_u64().unwrap() < 5000, "{val}");

    let ids: Vec<&str> = val["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["id"].as_str())
        .collect();
    assert!(ids.contains(&"build_dir_override"), "{ids:?}");
    assert!(ids.contains(&"mode_off"), "{ids:?}");
}

#[test]
fn doctor_apply_reclaims_orphans_enables_background_and_preserves_healthy_slots() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let cargo_home = holder.path().join("cargo-home");
    let healthy = holder.path().join("healthy");
    let doomed = holder.path().join("doomed");
    for proj in [&healthy, &doomed] {
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::write(
            proj.join("Cargo.toml"),
            "[package]\nname = \"doc_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            proj.join("src/lib.rs"),
            "#[test] fn works() { assert_eq!(2 + 2, 4); }\n",
        )
        .unwrap();
    }
    if !cargo_supports_build_dir(&healthy) {
        return;
    }

    fs::create_dir_all(cargo_home.join("registry/src/idx")).unwrap();
    fs::write(
        cargo_home.join("registry/src/idx/lib.rs"),
        vec![0x5Au8; 64 * 1024],
    )
    .unwrap();

    let run_in = |cwd: &Path, args: &[&str]| -> Output {
        let out = Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_HOME", &cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("DYRUST_STORAGE_SLOT")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out
    };

    let healthy_toml = fs::read_to_string(healthy.join("Cargo.toml")).unwrap();
    let healthy_lib = fs::read_to_string(healthy.join("src/lib.rs")).unwrap();
    run_in(&healthy, &["build", "--offline"]);
    run_in(&doomed, &["build", "--offline"]);
    fs::remove_dir_all(&doomed).unwrap();

    let applied_out = run_in(&healthy, &["doctor", "--apply", "--json"]);
    let applied: Value = serde_json::from_slice(&applied_out.stdout).unwrap();
    assert_eq!(applied["applied"], true, "{applied}");
    let actions = applied["actions"].as_array().unwrap();
    assert!(
        actions.iter().any(|a| a["action"] == "evict_orphan"),
        "{applied}"
    );
    assert!(
        actions
            .iter()
            .any(|a| a["action"] == "enable_background_policy"),
        "{applied}"
    );

    let status_out = run_in(&healthy, &["status", "--json"]);
    let status_val: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let slots = status_val["managed"]["slots"].as_array().unwrap();
    assert_eq!(slots.len(), 1, "{status_val}");
    assert!(slots[0]["project"].as_str().unwrap().ends_with("healthy"));
    assert_eq!(
        status_val["managed"]["policy"]["background_pack_in_place"],
        true
    );
    assert_eq!(
        fs::read_to_string(healthy.join("Cargo.toml")).unwrap(),
        healthy_toml
    );
    assert_eq!(
        fs::read_to_string(healthy.join("src/lib.rs")).unwrap(),
        healthy_lib
    );
    run_in(&healthy, &["test", "--offline"]);
}

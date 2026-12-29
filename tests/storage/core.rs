use crate::common::*;
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn shell_hook_forwards_cargo_arguments_and_failures() {
    let project = project();
    let root = project.path();
    let mut manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    manifest.push_str("\n[features]\na = []\nb = []\n");
    fs::write(root.join("Cargo.toml"), manifest).unwrap();
    fs::write(
        root.join("src/main.rs"),
        "use std::io::Read;\nfn main() { let mut s = String::new(); std::io::stdin().read_to_string(&mut s).unwrap(); println!(\"PIPE:{}\", s.trim_start_matches('\\u{feff}').trim()); }\n",
    )
    .unwrap();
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
        $piped = 'hello-from-pipe' | cargo run --offline --quiet
        if ($LASTEXITCODE -ne 0 -or !(($piped -join "`n") -match 'PIPE:hello-from-pipe')) {
            [Console]::Error.WriteLine("pipe check failed: ec=$LASTEXITCODE piped=[$($piped -join '|')]")
            exit 20
        }
        $flags = @('--offline', '--lib')
        cargo check $flags
        if ($LASTEXITCODE -ne 0) { exit 21 }
        $empty = @()
        cargo check $empty --offline --lib
        if ($LASTEXITCODE -ne 0) { exit 22 }
        $result = cargo test $flags -- --exact check
        if ($LASTEXITCODE -ne 0 -or !($result -match '1 passed')) { exit 23 }
        $result = cargo test --offline --lib `
          -- --exact check
        if ($LASTEXITCODE -ne 0 -or !($result -match '1 passed')) { exit 24 }
        $targs = @('--offline', '--lib')
        $bargs = @('--exact', 'check')
        $result = cargo test @targs -- @bargs
        if ($LASTEXITCODE -ne 0 -or !($result -match '1 passed')) { exit 16 }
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
        cargo check --% --offline --features a,b
        if ($LASTEXITCODE -ne 0) { exit 25 }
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
        .env("CARGO_HOME", root.join("cargo-home"))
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
    assert!(!matches!(out.status.code(), Some(9..=25)), "{out:?}");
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

#[cfg(unix)]
#[test]
fn sigint_to_process_group_lets_wrapper_reap_child_and_finish_lease() {
    use std::os::unix::process::CommandExt;

    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    fs::write(
        root.join("build.rs"),
        r#"fn main(){
        std::fs::write("ready","").unwrap();
        for _ in 0..500 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }"#,
    )
    .unwrap();
    let mut command = cmd(root);
    command
        .args(["check", "--offline"])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: libc::setpgid(0, 0) is async-signal-safe and isolates the test process group.
    unsafe {
        command.pre_exec(|| {
            libc::setpgid(0, 0);
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let start = Instant::now();
    while !root.join("ready").exists() {
        assert!(child.try_wait().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = i32::try_from(child.id()).unwrap();
    // SAFETY: sends SIGINT only to the isolated process group created for this test child.
    let rc = unsafe { libc::kill(-pid, libc::SIGINT) };
    assert_eq!(rc, 0);
    let wait_start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(wait_start.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());

    let slots_dir = root.join("store/managed-v1/slots");
    let slot = fs::read_dir(&slots_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    let meta: Value = serde_json::from_slice(&fs::read(slot.join("meta.json")).unwrap()).unwrap();
    assert_eq!(meta["running"], false, "{meta}");
    assert!(!slot.join("child.json").exists());
    assert_eq!(
        report(root, &["status", "--json"])["managed"]["active_excluded"],
        0
    );
}

#[cfg(unix)]
#[test]
fn sigterm_to_wrapper_forwards_to_child_and_finishes_lease() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    fs::write(
        root.join("build.rs"),
        r#"fn main(){
        std::fs::write("ready","").unwrap();
        for _ in 0..500 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }"#,
    )
    .unwrap();
    let mut child = cmd(root)
        .args(["check", "--offline"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !root.join("ready").exists() {
        assert!(child.try_wait().unwrap().is_none());
        assert!(start.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = i32::try_from(child.id()).unwrap();
    // SAFETY: sends SIGTERM only to the test wrapper child spawned above.
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    assert_eq!(rc, 0);
    let wait_start = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(wait_start.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(!status.success());

    let slots_dir = root.join("store/managed-v1/slots");
    let slot = fs::read_dir(&slots_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    let meta: Value = serde_json::from_slice(&fs::read(slot.join("meta.json")).unwrap()).unwrap();
    assert_eq!(meta["running"], false, "{meta}");
    assert!(!slot.join("child.json").exists());
    assert_eq!(
        report(root, &["status", "--json"])["managed"]["active_excluded"],
        0
    );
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

#[cfg(windows)]
#[test]
fn powershell_hook_preserves_scopes_stop_parsing_quoted_calls_and_subexpressions() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let mock_rs = root.join("mock_dyrust.rs");
    let mock_exe = root.join("mock_dyrust.exe");
    fs::write(
        &mock_rs,
        r#"fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 2 && args[0] == "cargo" && args[1] == "pkgid" {
        println!("demo#0.1.0");
        return;
    }
    let out = args
        .iter()
        .map(|s| {
            let mut esc = String::with_capacity(s.len() + 2);
            esc.push('"');
            for ch in s.chars() {
                match ch {
                    '\\' => esc.push_str("\\\\"),
                    '"' => esc.push_str("\\\""),
                    c => esc.push(c),
                }
            }
            esc.push('"');
            esc
        })
        .collect::<Vec<_>>()
        .join(",");
    println!("[{out}]");
}"#,
    )
    .unwrap();
    let compile = Command::new("rustc")
        .arg(&mock_rs)
        .arg("-o")
        .arg(&mock_exe)
        .output()
        .unwrap();
    assert!(compile.status.success(), "{compile:?}");

    let hook_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/shell.ps1");
    let script = format!(
        r#"
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. '{hook}'
$global:DyRustPath = '{mock}'

function Test-ScopeSplat {{
    $r1 = cargo test -- @args
    $local:lf = @('--lib')
    $r2 = cargo test @local:lf --features a,b
    $private:pf = @('--bins')
    $r3 = cargo test @private:pf --features c,d
    return @($r1, $r2, $r3)
}}

$env:DY_STOP_TEST = 'EXPANDED'
$mod = New-Module -ScriptBlock {{
    function Invoke-UnalignedStop {{
        $sp = @('x', '--%', 'y')
        cargo @sp --% %DY_STOP_TEST%
    }}
}}
$res = @()
$res += (Test-ScopeSplat 'alpha' 'beta')
$r4 = cargo test -- --% "" "a\"b" "c\\" "foo\"bar baz"
$res += $r4
$r5 = & $mod {{ Invoke-UnalignedStop }}
$res += $r5
$res += (& 'cargo' test -- quoted_ok)
$res += (cargo run -- $(cargo pkgid))
$res -join "`n"
"#,
        hook = hook_path.display().to_string().replace('\'', "''"),
        mock = mock_exe.display().to_string().replace('\'', "''"),
    );

    let expected = [
        r#"["cargo","test","--","alpha","beta"]"#,
        r#"["cargo","test","--lib","--features","a,b"]"#,
        r#"["cargo","test","--bins","--features","c,d"]"#,
        r#"["cargo","test","--","","a\"b","c\\","foo\"bar baz"]"#,
        r#"["cargo","x","y","EXPANDED"]"#,
        r#"["cargo","test","--","quoted_ok"]"#,
        r#"["cargo","run","--","demo#0.1.0"]"#,
    ];

    let mut tested = 0usize;
    for shell in ["powershell", "pwsh"] {
        let out = match Command::new(shell)
            .args(["-NoProfile", "-Command", &script])
            .output()
        {
            Ok(o) => o,
            Err(_) => continue,
        };
        assert!(
            out.status.success(),
            "{shell} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .trim_start_matches('\u{feff}')
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(lines.len(), expected.len(), "{shell} lines: {lines:?}");
        for (idx, (got, want)) in lines.iter().zip(expected.iter()).enumerate() {
            assert_eq!(got, want, "{shell} case #{idx} mismatch");
        }
        tested += 1;
    }
    assert!(
        tested >= 1,
        "expected at least powershell or pwsh on Windows"
    );
}

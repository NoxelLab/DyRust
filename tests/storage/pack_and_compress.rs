use crate::common::*;
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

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
    let orig_mtime = fs::metadata(&rlib_paths[0]).unwrap().modified().unwrap();
    fs::remove_file(&rlib_paths[1]).unwrap();
    fs::write(&rlib_paths[1], &bytes).unwrap();
    fs::File::options()
        .write(true)
        .open(&rlib_paths[1])
        .unwrap()
        .set_modified(orig_mtime)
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

#[test]
fn background_pack_yields_when_yield_marker_is_present() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["build", "--offline"]);
    let slots_dir = root.join("store/managed-v1/slots");
    let slot = fs::read_dir(&slots_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    let slot_id = slot.file_name().unwrap().to_string_lossy().into_owned();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    fs::write(slot.join(".dyrust-yield"), now.to_string()).unwrap();

    let packed = report(
        root,
        &[
            "pack",
            "--apply",
            "--if-enabled",
            "--min-age-days",
            "0",
            "--slot-id",
            &slot_id,
            "--json",
        ],
    );
    let yielded = packed["actions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["action"] == "yield_to_foreground");
    assert!(yielded, "{packed}");
    assert_eq!(packed["background_status"]["pack"]["ok"], true, "{packed}");
    assert!(slot.join("target").is_dir());
    ok(root, &["check", "--offline"]);
    assert!(!slot.join(".dyrust-yield").exists());
}

#[test]
fn background_pack_yields_mid_scan_for_foreground_check() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["build", "--offline"]);
    let slots_dir = root.join("store/managed-v1/slots");
    let slot = fs::read_dir(&slots_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    let slot_id = slot.file_name().unwrap().to_string_lossy().into_owned();
    let filler = slot.join("target/debug/deps/filler");
    fs::create_dir_all(&filler).unwrap();
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut buf = vec![0u8; 128 * 1024];
    for i in 0..256u64 {
        for b in &mut buf {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            *b = u8::try_from((seed >> 56) & 0xff).unwrap();
        }
        fs::write(filler.join(format!("f{i}.rlib")), &buf).unwrap();
    }
    assert!(!slot.join(".dyrust-yield").exists());
    let objects_dir = root.join("store/managed-v1/objects");
    assert!(
        !fs::read_dir(&objects_dir).is_ok_and(|mut it| it.next().is_some()),
        "expected objects/ to be empty before background pack starts"
    );

    let root_bg = root.to_owned();
    let slot_id_bg = slot_id.clone();
    let bg = std::thread::spawn(move || {
        cmd(&root_bg)
            .args([
                "pack",
                "--apply",
                "--archive",
                "--if-enabled",
                "--min-age-days",
                "0",
                "--slot-id",
                &slot_id_bg,
                "--json",
            ])
            .output()
            .unwrap()
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut saw_activity = false;
    while std::time::Instant::now() < deadline {
        if fs::read_dir(&objects_dir).is_ok_and(|mut it| it.next().is_some()) {
            saw_activity = true;
            break;
        }
        if bg.is_finished() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(
        saw_activity,
        "expected background pack to begin writing objects while scanning"
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    fs::write(slot.join(".dyrust-yield"), now.to_string()).unwrap();
    let fg = cmd(root)
        .env("DYRUST_BUSY_WAIT_SECS", "30")
        .args(["check", "--offline"])
        .output()
        .unwrap();
    assert!(
        fg.status.success(),
        "foreground check failed: {}",
        String::from_utf8_lossy(&fg.stderr)
    );
    let bg_out = bg.join().unwrap();
    assert!(
        bg_out.status.success(),
        "background pack failed: {}",
        String::from_utf8_lossy(&bg_out.stderr)
    );
    let bg_val: Value = serde_json::from_slice(&bg_out.stdout).unwrap();
    assert_eq!(bg_val["applied"], true, "{bg_val}");
    assert_eq!(bg_val["yielded"], true, "{bg_val}");
    assert!(bg_val.get("slots").is_none(), "{bg_val}");
    assert!(
        bg_val["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "yield_to_foreground"),
        "{bg_val}"
    );
    assert!(!slot.join(".dyrust-yield").exists());
}

#[test]
fn background_pack_dedup_yield_returns_lightweight_report() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let proj_a = holder.path().join("proj_a");
    let proj_b = holder.path().join("proj_b");
    for (dir, name) in [(&proj_a, "app_a"), (&proj_b, "app_b")] {
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n"),
        )
        .unwrap();
        fs::write(
            dir.join("src/lib.rs"),
            "pub static PAD: [u8; 65_536] = [0x44u8; 65_536];\npub fn v() -> u8 { PAD[0] }\n",
        )
        .unwrap();
    }
    if !cargo_supports_build_dir(&proj_a) {
        return;
    }
    let run_in = |cwd: &Path, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_HOME", holder.path().join("cargo-home"))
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
    run_in(&proj_a, &["build", "--offline"]);
    run_in(&proj_b, &["build", "--offline"]);
    let slots: Vec<_> = fs::read_dir(store.join("managed-v1/slots"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    assert_eq!(slots.len(), 2);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    fs::write(slots[0].join(".dyrust-yield"), now.to_string()).unwrap();

    let out = run_in(
        &proj_a,
        &[
            "pack",
            "--apply",
            "--archive",
            "--min-age-days",
            "1",
            "--if-enabled",
            "--json",
        ],
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["applied"], true, "{val}");
    assert_eq!(val["yielded"], true, "{val}");
    assert!(val.get("slots").is_none(), "{val}");
    assert!(
        val["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "yield_to_foreground" && a["scope"] == "dedup_live"),
        "{val}"
    );
}

#[test]
fn verify_pack_rehashes_source_replaced_with_same_size_and_mtime() {
    let project = project();
    let root = project.path();
    let store = root.join("store");
    let cargo_home = root.join("cargo_home");
    fs::create_dir_all(&cargo_home).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n").unwrap();
    if !cargo_supports_build_dir(root) {
        return;
    }

    let run = |args: &[&str], extra: &[(&str, &str)]| -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_dyrust"));
        c.current_dir(root)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_HOME", &cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("DYRUST_STORAGE_SLOT")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args);
        for (k, v) in extra {
            c.env(k, v);
        }
        c.output().unwrap()
    };

    let build = run(&["build", "--offline"], &[]);
    assert!(build.status.success(), "{build:?}");
    let pack1 = run(&["pack", "--archive", "--apply", "--json"], &[]);
    assert!(pack1.status.success(), "{pack1:?}");
    let restore = run(&["check", "--offline"], &[]);
    assert!(restore.status.success(), "{restore:?}");

    let slots_dir = store.join("managed-v1/slots");
    let slot = fs::read_dir(&slots_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    let mut artifacts = Vec::new();
    collect_crate_artifacts(&slot.join("target/debug"), "", &mut artifacts);
    let target_file = artifacts
        .into_iter()
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("rmeta"))
        .unwrap();
    let orig_bytes = fs::read(&target_file).unwrap();
    let orig_mtime = target_file.symlink_metadata().unwrap().modified().unwrap();
    let mut flipped = orig_bytes.clone();
    flipped[0] ^= 0xFF;
    fs::write(&target_file, &flipped).unwrap();
    fs::File::options()
        .write(true)
        .open(&target_file)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();

    // Backdate index.json saved_at to simulate a non-racy cached entry hit.
    let index_path = slot.join("index.json");
    if let Ok(text) = fs::read_to_string(&index_path)
        && let Ok(mut val) = serde_json::from_str::<Value>(&text)
        && let Some(secs) = val["saved_at"]["secs"].as_u64()
    {
        val["saved_at"]["secs"] = serde_json::json!(secs.saturating_add(10));
        fs::write(&index_path, serde_json::to_vec(&val).unwrap()).unwrap();
    }

    let objects_before: std::collections::HashSet<String> =
        fs::read_dir(store.join("managed-v1/objects"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
    let pack2 = run(
        &["pack", "--archive", "--apply", "--json"],
        &[("DYRUST_VERIFY_PACK", "1")],
    );
    assert!(pack2.status.success(), "{pack2:?}");
    let objects_after: std::collections::HashSet<String> =
        fs::read_dir(store.join("managed-v1/objects"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
    assert!(
        objects_after.difference(&objects_before).next().is_some(),
        "expected DYRUST_VERIFY_PACK=1 to hash replaced source into a new blob"
    );
}

#[test]
fn failed_clean_preserves_archived_buckets_and_unsafe_profile_bypasses() {
    let project = project();
    let root = project.path();
    let store = root.join("store");
    let cargo_home = root.join("cargo_home");
    fs::create_dir_all(&cargo_home).unwrap();
    if !cargo_supports_build_dir(root) {
        return;
    }

    let run = |args: &[&str]| -> Output {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(root)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_HOME", &cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("DYRUST_STORAGE_SLOT")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run(&["check", "--offline"]).status.success());
    assert!(run(&["pack", "--archive", "--apply"]).status.success());

    let slot = fs::read_dir(store.join("managed-v1/slots"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    let archive_path = slot.join("archive.json");
    let before = fs::read(&archive_path).unwrap();

    let bad_clean = run(&["clean", "--definitely-invalid-flag"]);
    assert!(!bad_clean.status.success());
    assert_eq!(fs::read(&archive_path).unwrap(), before);

    let bad_profile = run(&["check", "--profile", "../../escape", "--offline"]);
    assert!(!bad_profile.status.success());
    assert!(!root.join("escape").exists());
    assert!(!slot.join("escape").exists());
}

#[test]
fn custom_profile_pack_restore_and_clean_round_trip() {
    let project = project();
    let root = project.path();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='demo'\nversion='0.1.0'\nedition='2021'\n[profile.fast-dev]\ninherits='dev'\nopt-level=1\n",
    )
    .unwrap();
    if !cargo_supports_build_dir(root) {
        return;
    }

    ok(root, &["build", "--profile", "fast-dev", "--offline"]);
    ok(
        root,
        &["pack", "--archive", "--apply", "--min-age-days", "0"],
    );
    let slot = fs::read_dir(root.join("store/managed-v1/slots"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    let before: Value =
        serde_json::from_slice(&fs::read(slot.join("archive.json")).unwrap()).unwrap();
    assert!(
        before["buckets"].get("fast-dev").is_some(),
        "expected fast-dev bucket in {before}"
    );

    ok(root, &["check", "--profile", "fast-dev", "--offline"]);
    ok(root, &["clean", "--profile", "fast-dev"]);
    let archive_path = slot.join("archive.json");
    if archive_path.exists() {
        let after: Value = serde_json::from_slice(&fs::read(&archive_path).unwrap()).unwrap();
        assert!(
            after["buckets"].get("fast-dev").is_none(),
            "expected fast-dev bucket dropped in {after}"
        );
    }
}

#[test]
fn scoped_archived_clean_matches_cargo_bucket_scope() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }

    ok(root, &["build", "--release", "--offline"]);
    ok(
        root,
        &["pack", "--archive", "--apply", "--min-age-days", "0"],
    );
    let slot = fs::read_dir(root.join("store/managed-v1/slots"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    let archive_path = slot.join("archive.json");
    let mut archive: Value = serde_json::from_slice(&fs::read(&archive_path).unwrap()).unwrap();
    let rel_bucket = archive["buckets"]["release"].clone();
    assert!(
        rel_bucket.is_object(),
        "expected release bucket in {archive}"
    );
    let target_triple = "x86_64-unknown-linux-musl";
    archive["buckets"]["doc"] = rel_bucket.clone();
    archive["buckets"][format!("{target_triple}/release")] = rel_bucket.clone();
    archive["buckets"][format!("{target_triple}/doc")] = rel_bucket;
    fs::write(&archive_path, serde_json::to_vec(&archive).unwrap()).unwrap();

    ok(root, &["clean", "--release", "--target", target_triple]);
    let after_rel: Value = serde_json::from_slice(&fs::read(&archive_path).unwrap()).unwrap();
    assert!(after_rel["buckets"].get("release").is_none());
    assert!(
        after_rel["buckets"]
            .get(format!("{target_triple}/release"))
            .is_some(),
        "host release clean must retain target triple bucket: {after_rel}"
    );

    ok(root, &["clean", "--doc", "--target", target_triple]);
    let after_doc: Value = serde_json::from_slice(&fs::read(&archive_path).unwrap()).unwrap();
    assert!(after_doc["buckets"].get("doc").is_none());
    assert!(
        after_doc["buckets"]
            .get(format!("{target_triple}/doc"))
            .is_some(),
        "host doc clean must retain target triple doc bucket: {after_doc}"
    );
}

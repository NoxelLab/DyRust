use crate::common::*;
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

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

#[test]
fn readonly_status_and_doctor_do_not_mutate_store_and_report_incompatible_slots() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["build", "--offline"]);

    let slots_dir = root.join("store/managed-v1/slots");
    let hot_dir = root.join("store/managed-v1/hot");
    fs::create_dir_all(&hot_dir).unwrap();

    let healthy_slot = fs::read_dir(&slots_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    let meta_path = healthy_slot.join("meta.json");
    let mut meta: Value = serde_json::from_slice(&fs::read(&meta_path).unwrap()).unwrap();
    meta["running"] = serde_json::json!(true);
    let meta_bytes = serde_json::to_vec(&meta).unwrap();
    fs::write(&meta_path, &meta_bytes).unwrap();
    let child_path = healthy_slot.join("child.json");
    fs::write(&child_path, "999999").unwrap();

    let slot_tmp = slots_dir.join(".dyrust-tmp-dummy");
    fs::write(&slot_tmp, "keep").unwrap();
    let hot_tmp = hot_dir.join(".dyrust-hot-tmp-dummy");
    fs::write(&hot_tmp, "keep").unwrap();

    let legacy_slot = slots_dir.join("0".repeat(64));
    fs::create_dir_all(&legacy_slot).unwrap();
    fs::write(
        legacy_slot.join("meta.json"),
        r#"{"automatic":true,"project":"/tmp/old","slot":"default","last_used":1,"builds":1,"cost_ms":1,"running":false}"#,
    )
    .unwrap();
    fs::write(legacy_slot.join("payload.bin"), vec![0x5Au8; 4096]).unwrap();
    let legacy_probe = root.join("store/managed-v1/probe-legacy.json");
    fs::write(&legacy_probe, vec![b'x'; 128]).unwrap();

    let status_val = report(root, &["status", "--json"]);
    let compat = status_val["managed"]["incompatible_slots"]
        .as_array()
        .unwrap();
    assert_eq!(compat.len(), 1, "{status_val}");
    assert!(
        compat[0]["bytes"].as_u64().unwrap_or(0) >= 4096,
        "{status_val}"
    );
    assert!(
        status_val["managed"]["before_bytes"].as_u64().unwrap_or(0) >= 4096 + 128,
        "{status_val}"
    );

    let status_text = String::from_utf8(ok(root, &["status"]).stdout).unwrap();
    assert!(
        status_text.contains("Incompatible/corrupt slot(s): 1"),
        "{status_text}"
    );

    let doctor_val = report(root, &["doctor", "--json"]);
    let ids: Vec<&str> = doctor_val["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["id"].as_str())
        .collect();
    assert!(ids.contains(&"incompatible_slots"), "{ids:?}");

    assert_eq!(fs::read(&meta_path).unwrap(), meta_bytes);
    assert!(child_path.is_file());
    assert!(slot_tmp.is_file());
    assert!(hot_tmp.is_file());

    let prune_out = cmd(root).args(["prune", "--apply"]).output().unwrap();
    assert!(
        !prune_out.status.success(),
        "prune must fail closed on legacy slot"
    );

    let doctor_apply_out = cmd(root).args(["doctor", "--apply"]).output().unwrap();
    assert!(
        !doctor_apply_out.status.success(),
        "doctor --apply must fail closed on legacy slot"
    );
    assert!(!root.join("store/managed-v1/policy.json").exists());
    assert_eq!(fs::read(&meta_path).unwrap(), meta_bytes);

    let policy_val = report(root, &["policy", "--json"]);
    assert_eq!(policy_val["exists"], true);
    assert_eq!(fs::read(&meta_path).unwrap(), meta_bytes);
    assert!(child_path.is_file());

    let prune_all_val = report(root, &["prune", "--all", "--apply", "--json"]);
    assert!(!legacy_slot.exists(), "{prune_all_val}");
    assert!(!legacy_probe.exists(), "{prune_all_val}");
    let after_status = report(root, &["status", "--json"]);
    assert_eq!(
        after_status["managed"]["incompatible_slots"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let _ = report(root, &["prune", "--apply", "--json"]);
}

#[test]
fn doctor_apply_on_uninitialized_store_does_not_create_managed_dir() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let cargo_home = holder.path().join("cargo-home");
    let proj = holder.path().join("proj");
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"init_probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(proj.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::create_dir_all(cargo_home.join("registry/src/idx")).unwrap();
    fs::write(
        cargo_home.join("registry/src/idx/lib.rs"),
        vec![0x5Au8; 64 * 1024],
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_dyrust"))
        .current_dir(&proj)
        .env("DYRUST_STORAGE_DIR", &store)
        .env("CARGO_HOME", &cargo_home)
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .args(["doctor", "--apply", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!store.join("managed-v1").exists());
}

#[test]
fn doctor_apply_fails_closed_on_corrupt_pool_index_without_deleting_blobs() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["build", "--offline"]);
    ok(
        root,
        &["pack", "--archive", "--apply", "--min-age-days", "0"],
    );

    let managed = root.join("store/managed-v1");
    let pool_index = managed.join("pool/index.json");
    let objects_dir = managed.join("objects");
    let mut before_blobs: Vec<_> = fs::read_dir(&objects_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    before_blobs.sort();
    assert!(!before_blobs.is_empty());

    fs::create_dir_all(pool_index.parent().unwrap()).unwrap();
    fs::write(&pool_index, "{corrupt").unwrap();
    let policy_path = managed.join("policy.json");
    assert!(!policy_path.exists());

    let out = cmd(root).args(["doctor", "--apply"]).output().unwrap();
    assert!(
        !out.status.success(),
        "doctor --apply must fail closed on corrupt pool/index.json"
    );
    assert!(!policy_path.exists());

    let mut after_blobs: Vec<_> = fs::read_dir(&objects_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    after_blobs.sort();
    assert_eq!(after_blobs, before_blobs);
}

#[test]
fn scan_pack_apply_continues_past_project_error_and_exits_nonzero() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    let store = root.join("store");
    let bad = root.join("bad_proj");
    let good = root.join("good_proj");

    fs::create_dir_all(bad.join("target/debug/deps")).unwrap();
    fs::create_dir_all(bad.join("target/debug/.cargo-lock")).unwrap();
    fs::write(bad.join("Cargo.toml"), "[package]\nname='bad'\n").unwrap();
    fs::write(bad.join("target/debug/deps/libbad.rlib"), vec![1u8; 4096]).unwrap();

    fs::create_dir_all(good.join("target/debug/deps")).unwrap();
    fs::write(good.join("Cargo.toml"), "[package]\nname='good'\n").unwrap();
    fs::write(good.join("target/debug/deps/libgood.rlib"), vec![2u8; 2048]).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_dyrust"))
        .env("DYRUST_STORAGE_DIR", &store)
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .args([
            "scan",
            root.to_str().unwrap(),
            "--pack",
            "--min-age-days",
            "0",
            "--apply",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "expected non-zero exit when one project errors"
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["errors"], 1, "{val}");
    let actions = val["actions"].as_array().unwrap();
    assert!(
        actions.iter().any(|a| a["action"] == "error"
            && a["project"]
                .as_str()
                .is_some_and(|p| p.ends_with("bad_proj"))),
        "{val}"
    );
    assert!(
        actions.iter().any(|a| a["action"] == "adopt"
            && a["project"]
                .as_str()
                .is_some_and(|p| p.ends_with("good_proj"))),
        "{val}"
    );
    assert!(!good.join("target/debug/deps").exists());
}

#[test]
fn worker_preflight_errors_record_background_status() {
    let temp = plain_project();
    let root = temp.path();
    let _ = cmd(root)
        .args(["policy", "--background", "--json"])
        .output()
        .unwrap();
    let managed = root.join("store/managed-v1");
    fs::write(managed.join("policy.json"), b"{corrupt").unwrap();

    let pack_out = cmd(root)
        .args(["pack", "--apply", "--if-enabled", "--json"])
        .output()
        .unwrap();
    assert!(!pack_out.status.success());
    let bg_after_pack: Value =
        serde_json::from_slice(&fs::read(managed.join("bg-status.json")).unwrap()).unwrap();
    assert_eq!(bg_after_pack["pack"]["ok"], false);
    assert!(bg_after_pack["pack"]["error"].is_string());

    let prune_out = cmd(root)
        .args(["prune", "--apply", "--if-enabled", "--json"])
        .output()
        .unwrap();
    assert!(!prune_out.status.success());
    let bg_after_prune: Value =
        serde_json::from_slice(&fs::read(managed.join("bg-status.json")).unwrap()).unwrap();
    assert_eq!(bg_after_prune["pack"]["ok"], false);
    assert_eq!(bg_after_prune["prune"]["ok"], false);
    assert!(bg_after_prune["prune"]["error"].is_string());
}

#[test]
fn json_schema_keys_match_between_uninitialized_and_initialized_commands() {
    use std::collections::BTreeSet;

    let temp = plain_project();
    let root = temp.path();

    let uninit_status = report(root, &["status", "--json"]);
    let uninit_managed = uninit_status["managed"].as_object().unwrap();
    assert_eq!(uninit_managed["exists"], false);
    assert!(uninit_managed["before_bytes"].is_u64());
    assert!(uninit_managed["quarantine_bytes"].is_u64());
    assert!(uninit_managed["objects_bytes"].is_u64());
    assert!(uninit_managed["in_place_supported"].is_boolean());
    assert!(uninit_managed.contains_key("background_status"));
    let uninit_keys: BTreeSet<&str> = uninit_managed.keys().map(String::as_str).collect();

    let uninit_doctor = report(root, &["doctor", "--json"]);
    for key in [
        "applied",
        "actions",
        "managed_root",
        "cargo_version",
        "in_place_backend",
        "in_place_supported",
        "elapsed_ms",
        "findings",
        "summary",
    ] {
        assert!(uninit_doctor.get(key).is_some(), "doctor missing {key}");
    }
    let uninit_policy = report(root, &["policy", "--json"]);
    assert_eq!(uninit_policy["exists"], false);
    assert!(uninit_policy.get("policy").is_some());
    assert!(uninit_policy.get("root").is_some());
    let uninit_policy_keys: BTreeSet<&str> = uninit_policy
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let uninit_scan = report(root, &["scan", root.to_str().unwrap(), "--json"]);
    assert!(uninit_scan["projects"].is_array());

    let preview_pack = report(root, &["pack", "--json"]);
    assert_eq!(preview_pack["applied"], false);
    assert!(!root.join("store/managed-v1").exists());
    let _init_pack = report(root, &["pack", "--apply", "--json"]);
    let init_status = report(root, &["status", "--json"]);
    let init_managed = init_status["managed"].as_object().unwrap();
    assert_eq!(init_managed["exists"], true);
    let init_keys: BTreeSet<&str> = init_managed.keys().map(String::as_str).collect();
    assert_eq!(uninit_keys, init_keys);

    let pack_val = report(root, &["pack", "--json"]);
    assert_eq!(pack_val["applied"], false);
    assert!(pack_val["actions"].is_array());

    let prune_val = report(root, &["prune", "--json"]);
    assert_eq!(prune_val["applied"], false);
    assert!(prune_val["planned_removal_bytes"].is_u64());
    assert!(prune_val["actions"].is_array());

    let init_policy = report(root, &["policy", "--json"]);
    assert_eq!(init_policy["exists"], true);
    assert!(init_policy["policy"]["enabled"].is_boolean());
    let init_policy_keys: BTreeSet<&str> = init_policy
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(uninit_policy_keys, init_policy_keys);
}

#[test]
fn pack_and_prune_previews_do_not_initialize_store() {
    let project = project();
    let root = project.path();
    let store = root.join("store");
    let pack_val = report(root, &["pack", "--json"]);
    assert_eq!(pack_val["applied"], false);
    assert!(!store.join("managed-v1").exists());
    let prune_val = report(root, &["prune", "--json"]);
    assert_eq!(prune_val["applied"], false);
    assert!(!store.join("managed-v1").exists());
}

#[test]
fn uninitialized_prune_preview_merges_limits_and_validates_host_volume() {
    let project = project();
    let root = project.path();
    let store = root.join("store");

    let uninit_prune = report(root, &["prune", "--max-size", "1GiB", "--json"]);
    assert_eq!(uninit_prune["applied"], false);
    assert_eq!(uninit_prune["policy"]["max_size"], 1u64 << 30);
    assert_eq!(uninit_prune["policy"]["enabled"], false);
    assert!(!store.join("managed-v1").exists());

    let missing_vol = root.join("nonexistent-volume");
    let bad_vol = cmd(root)
        .args([
            "prune",
            "--host-volume",
            missing_vol.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad_vol.status.success(), "{bad_vol:?}");
    assert!(!store.join("managed-v1").exists());

    for args in [
        &["pack", "--slot-id", "../bad", "--json"][..],
        &["pack", "--if-enabled", "--slot-id", "../bad", "--json"][..],
        &["pack", "--apply", "--slot-id", "../bad", "--json"][..],
        &[
            "pack",
            "--apply",
            "--background",
            "--slot-id",
            "../bad",
            "--json",
        ][..],
        &[
            "pack",
            "--apply",
            "--background",
            "--if-enabled",
            "--slot-id",
            "../bad",
            "--json",
        ][..],
        &[
            "prune",
            "--cargo-cache",
            "--protect-slot",
            "../bad",
            "--json",
        ][..],
    ] {
        let out = cmd(root).args(args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected failure for {args:?}: {out:?}"
        );
    }

    let _init = report(root, &["pack", "--apply", "--json"]);
    let init_prune = report(root, &["prune", "--max-size", "1GiB", "--json"]);
    assert_eq!(init_prune["applied"], false);
    assert_eq!(uninit_prune["policy"], init_prune["policy"]);
}

#[test]
fn doctor_apply_fails_closed_on_corrupt_archive_without_writing_policy() {
    let project = project();
    let root = project.path();
    if !cargo_supports_build_dir(root) {
        return;
    }
    ok(root, &["build", "--offline"]);
    ok(
        root,
        &["pack", "--archive", "--apply", "--min-age-days", "0"],
    );
    let managed = root.join("store/managed-v1");
    let slot = fs::read_dir(managed.join("slots"))
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    fs::write(slot.join("archive.json"), "{corrupt").unwrap();
    let policy_path = managed.join("policy.json");
    assert!(!policy_path.exists());
    let out = cmd(root).args(["doctor", "--apply"]).output().unwrap();
    assert!(!out.status.success());
    assert!(!policy_path.exists());
}

#[test]
fn cli_json_parse_error_emits_valid_json_error() {
    let project = project();
    let root = project.path();
    let out = cmd(root)
        .args(["pack", "--unknown-flag-xyz", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let val: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("expected JSON on stdout: {e}: {:?}", out.stdout));
    assert_eq!(val["ok"], false);
    assert_eq!(val["exit_code"], 2);
    assert!(val["error"].is_string());
}

#[cfg(unix)]
#[test]
fn cli_handles_non_utf8_storage_dir_and_cargo_home() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let temp = plain_project();
    let root = temp.path();
    let mut storage_bytes = root.as_os_str().as_bytes().to_vec();
    storage_bytes.extend_from_slice(b"/store-\xff");
    let mut cargo_bytes = root.as_os_str().as_bytes().to_vec();
    cargo_bytes.extend_from_slice(b"/cargo-\xfe");
    let non_utf8_storage = OsStr::from_bytes(&storage_bytes);
    let non_utf8_cargo = OsStr::from_bytes(&cargo_bytes);
    for args in [
        &["policy"][..],
        &["policy", "--json"][..],
        &["status"][..],
        &["status", "--json"][..],
    ] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(root)
            .env("DYRUST_STORAGE_DIR", non_utf8_storage)
            .env("CARGO_HOME", non_utf8_cargo)
            .env("DYRUST_ENABLED", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "args={args:?} out={out:?}");
        if args.contains(&"--json") {
            let val: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert!(val.is_object(), "args={args:?} val={val}");
        }
    }
}

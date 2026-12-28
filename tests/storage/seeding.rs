use crate::common::*;
use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

#[test]
fn worktree_warm_seed_reuses_external_dependency_across_checkouts() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let vendor = holder.path().join("vendor");
    add_vendored_crates(
        &vendor,
        &[("shared_dep", "0.1.0", "pub fn answer() -> u32 { 7 }\n")],
    );

    let make_wt = |name: &str| {
        let wt = holder.path().join(name);
        fs::create_dir_all(wt.join("src")).unwrap();
        write_vendor_config(&wt, &vendor);
        fs::write(
            wt.join("Cargo.toml"),
            "[package]\nname='wt_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep='0.1.0'\n",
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
fn worktree_warm_seed_reuses_external_dependency_with_modified_cargo_lock() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let vendor = holder.path().join("vendor");
    add_vendored_crates(
        &vendor,
        &[
            ("shared_dep", "0.1.0", "pub fn answer() -> u32 { 7 }\n"),
            ("extra_dep", "0.1.0", "pub fn extra() -> u32 { 11 }\n"),
        ],
    );

    let wt1 = holder.path().join("wt1");
    fs::create_dir_all(wt1.join("src")).unwrap();
    write_vendor_config(&wt1, &vendor);
    fs::write(
        wt1.join("Cargo.toml"),
        "[package]\nname='wt_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep='0.1.0'\n",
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
    write_vendor_config(&wt2, &vendor);
    fs::write(
        wt2.join("Cargo.toml"),
        "[package]\nname='wt_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep='0.1.0'\nextra_dep='0.1.0'\n",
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
fn global_pool_seeds_unrelated_project_and_clears_on_prune_all() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let vendor = holder.path().join("vendor");
    add_vendored_crates(
        &vendor,
        &[("shared_dep", "0.1.0", "pub fn answer() -> u32 { 7 }\n")],
    );

    let make_app = |dir_name: &str, pkg: &str| {
        let dir = holder.path().join(dir_name);
        fs::create_dir_all(dir.join("src")).unwrap();
        write_vendor_config(&dir, &vendor);
        fs::write(
            dir.join("Cargo.toml"),
            format!(
                "[package]\nname='{pkg}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep='0.1.0'\n"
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
    let vendor = holder.path().join("vendor");
    add_vendored_crates(
        &vendor,
        &[
            ("shared_dep", "0.1.0", "pub fn answer() -> u32 { 7 }\n"),
            ("extra_dep", "0.1.0", "pub fn extra() -> u32 { 11 }\n"),
        ],
    );

    let app = holder.path().join("app");
    fs::create_dir_all(app.join("src")).unwrap();
    write_vendor_config(&app, &vendor);
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname='delta_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep='0.1.0'\n",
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
        "[package]\nname='delta_app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep='0.1.0'\nextra_dep='0.1.0'\n",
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
fn hot_layer_accelerates_pool_seed_and_clears_on_prune_all() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let vendor = holder.path().join("vendor");
    add_vendored_crates(
        &vendor,
        &[(
            "shared_dep",
            "0.1.0",
            "pub static TABLE: [u8; 131_072] = [0x33u8; 131_072];\npub fn answer() -> u32 { TABLE[0] as u32 + 7 }\n",
        )],
    );

    let make_app = |dir_name: &str, pkg: &str| {
        let dir = holder.path().join(dir_name);
        fs::create_dir_all(dir.join("src")).unwrap();
        write_vendor_config(&dir, &vendor);
        fs::write(
            dir.join("Cargo.toml"),
            format!(
                "[package]\nname='{pkg}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep='0.1.0'\n"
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
    let vendor = holder.path().join("vendor");
    add_vendored_crates(
        &vendor,
        &[(
            "shared_dep",
            "0.1.0",
            "pub static TABLE: [u8; 131_072] = [0x44u8; 131_072];\npub fn answer() -> u32 { TABLE[0] as u32 + 1 }\n",
        )],
    );
    let app = holder.path().join("app");
    fs::create_dir_all(app.join("src")).unwrap();
    write_vendor_config(&app, &vendor);
    fs::write(
        app.join("Cargo.toml"),
        "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nshared_dep='0.1.0'\n",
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

    let lockgen = Command::new("cargo")
        .current_dir(&wt1)
        .env("CARGO_HOME", &cargo_home)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen.status.success(), "{lockgen:?}");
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

    let lockgen = Command::new("cargo")
        .current_dir(&base_wt)
        .env("CARGO_HOME", &cargo_home)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen.status.success(), "{lockgen:?}");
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

    // 9. Gitignored include_str! input differs across clean sibling Git worktrees.
    let has_git = Command::new("git")
        .args(["--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if has_git {
        let wt_ig1 = holder.path().join("wt_ig1");
        let wt_ig2 = holder.path().join("wt_ig2");
        fs::create_dir_all(wt_ig1.join("crates/core_lib/src")).unwrap();
        fs::create_dir_all(wt_ig1.join("crates/app_bin/src")).unwrap();
        fs::write(wt_ig1.join(".gitignore"), "ignored_secret.txt\ntarget/\n").unwrap();
        fs::write(
            wt_ig1.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_lib\", \"crates/app_bin\"]\n",
        )
        .unwrap();
        fs::write(
            wt_ig1.join("crates/core_lib/Cargo.toml"),
            "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            wt_ig1.join("crates/core_lib/src/lib.rs"),
            "pub fn secret() -> &'static str { include_str!(\"../ignored_secret.txt\") }\n",
        )
        .unwrap();
        fs::write(
            wt_ig1.join("crates/app_bin/Cargo.toml"),
            "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
        )
        .unwrap();
        fs::write(
            wt_ig1.join("crates/app_bin/src/main.rs"),
            "fn main() { println!(\"{}\", core_lib::secret()); }\n",
        )
        .unwrap();
        for args in [
            vec!["init"],
            vec!["config", "core.autocrlf", "false"],
            vec!["add", "."],
            vec![
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "-m",
                "base",
            ],
        ] {
            let st = Command::new("git")
                .args(&args)
                .current_dir(&wt_ig1)
                .output()
                .unwrap();
            assert!(st.status.success(), "{args:?}: {st:?}");
        }
        let wt_add = Command::new("git")
            .args(["worktree", "add", "--detach"])
            .arg(&wt_ig2)
            .current_dir(&wt_ig1)
            .output()
            .unwrap();
        assert!(wt_add.status.success(), "{wt_add:?}");

        fs::write(wt_ig1.join("crates/core_lib/ignored_secret.txt"), "ig-one").unwrap();
        fs::write(wt_ig2.join("crates/core_lib/ignored_secret.txt"), "ig-two").unwrap();
        let ig_store = holder.path().join("ig_store");
        let run_ig = |cwd: &Path, args: &[&str]| -> Output {
            let out = Command::new(env!("CARGO_BIN_EXE_dyrust"))
                .current_dir(cwd)
                .env("DYRUST_STORAGE_DIR", &ig_store)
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
        let out1 = run_ig(&wt_ig1, &["run", "--offline"]);
        assert_eq!(String::from_utf8_lossy(&out1.stdout).trim(), "ig-one");
        let chk2 = run_ig(&wt_ig2, &["check", "--offline", "--message-format=json"]);
        assert_eq!(json_msg_fresh(&chk2.stdout, "core_lib"), Some(false));
        let out2 = run_ig(&wt_ig2, &["run", "--offline"]);
        assert_eq!(String::from_utf8_lossy(&out2.stdout).trim(), "ig-two");
    }
}

#[test]
fn first_release_build_seeds_after_prior_debug_build() {
    let base = tempfile::tempdir().unwrap();
    let store = base.path().join("store");
    let cargo_home = base.path().join("cargo_home");
    fs::create_dir_all(&cargo_home).unwrap();
    let vendor = base.path().join("vendor");
    add_vendored_crates(
        &vendor,
        &[("ext_dep", "0.1.0", "pub fn num() -> u32 { 7 }\n")],
    );

    let wt1 = base.path().join("wt1");
    let wt2 = base.path().join("wt2");
    for repo in [&wt1, &wt2] {
        fs::create_dir_all(repo.join("src")).unwrap();
        write_vendor_config(repo, &vendor);
        fs::write(
            repo.join("Cargo.toml"),
            "[package]\nname='app'\nversion='0.1.0'\nedition='2021'\n[dependencies]\next_dep='0.1.0'\n",
        )
        .unwrap();
        fs::write(
            repo.join("src/main.rs"),
            "fn main() { assert_eq!(ext_dep::num(), 7); }\n",
        )
        .unwrap();
    }
    if !cargo_supports_build_dir(&wt1) {
        return;
    }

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

    run_in(&wt1, &["build", "--release", "--offline"]);
    run_in(&wt2, &["build", "--offline"]);
    let rel2 = run_in(
        &wt2,
        &["build", "--release", "--offline", "--message-format=json"],
    );
    assert_eq!(json_msg_fresh(&rel2.stdout, "ext_dep"), Some(true));
}

#[test]
fn workspace_seed_rejects_stale_donor_failed_build_and_partial_dep_rebuild() {
    let base = tempfile::tempdir().unwrap();
    let cargo_home = base.path().join("cargo_home");
    fs::create_dir_all(&cargo_home).unwrap();

    let make_ws = |dir: &Path, val: &str| {
        fs::create_dir_all(dir.join("crates/core_lib/src")).unwrap();
        fs::create_dir_all(dir.join("crates/app_lib/src")).unwrap();
        fs::create_dir_all(dir.join("crates/app_bin/src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_lib\", \"crates/app_lib\", \"crates/app_bin\"]\n",
        )
        .unwrap();
        fs::write(
            dir.join("crates/core_lib/Cargo.toml"),
            "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("crates/core_lib/src/lib.rs"),
            format!("pub fn msg() -> &'static str {{ \"{val}\" }}\n"),
        )
        .unwrap();
        fs::write(
            dir.join("crates/app_lib/Cargo.toml"),
            "[package]\nname = \"app_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
        )
        .unwrap();
        fs::write(
            dir.join("crates/app_lib/src/lib.rs"),
            "pub fn render() -> &'static str { core_lib::msg() }\n",
        )
        .unwrap();
        fs::write(
            dir.join("crates/app_bin/Cargo.toml"),
            "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\napp_lib = { path = \"../app_lib\" }\n",
        )
        .unwrap();
        fs::write(
            dir.join("crates/app_bin/src/main.rs"),
            "fn main() { println!(\"{}\", app_lib::render()); }\n",
        )
        .unwrap();
    };

    let run_dy = |store: &Path, cwd: &Path, args: &[&str]| -> Output {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", store)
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

    let probe = base.path().join("probe");
    make_ws(&probe, "rev1");
    if !cargo_supports_build_dir(&probe) {
        return;
    }

    let assert_donor_prov = |store_dir: &Path, marker: &str| {
        let slots_dir = store_dir.join("managed-v1/slots");
        let mut checked = false;
        for entry in fs::read_dir(&slots_dir).unwrap().flatten() {
            let meta_path = entry.path().join("meta.json");
            if let Ok(text) = fs::read_to_string(&meta_path)
                && text.contains(marker)
            {
                let prov_text =
                    fs::read_to_string(entry.path().join("workspace-provenance.json")).unwrap();
                let prov: Value = serde_json::from_str(&prov_text).unwrap();
                let members = prov["profiles"]["debug"]["members"].as_object().unwrap();
                assert!(members.contains_key("core_lib"), "{marker}: {prov}");
                assert!(members.contains_key("app_lib"), "{marker}: {prov}");
                let app_units = members["app_lib"]["units"].as_object().unwrap();
                assert!(!app_units.is_empty(), "{marker}: {prov}");
                for unit in app_units.values() {
                    let dep_digests = unit["dep_member_digests"].as_object().unwrap();
                    assert!(dep_digests.contains_key("core_lib"), "{marker}: {prov}");
                }
                checked = true;
            }
        }
        assert!(checked, "missing provenance for {marker}");
    };

    // 0. Positive control: matching donor with copied Cargo.lock seeds core_lib and app_lib fresh.
    let store_ctrl = base.path().join("store_ctrl");
    let donor_ctrl = base.path().join("donor_ctrl");
    make_ws(&donor_ctrl, "rev1");
    let lockgen = Command::new("cargo")
        .current_dir(&donor_ctrl)
        .env("CARGO_HOME", &cargo_home)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen.status.success(), "{lockgen:?}");
    let out = run_dy(&store_ctrl, &donor_ctrl, &["build", "--offline"]);
    assert!(out.status.success(), "{out:?}");
    assert_donor_prov(&store_ctrl, "donor_ctrl");
    let rec_ctrl = base.path().join("rec_ctrl");
    make_ws(&rec_ctrl, "rev1");
    fs::copy(donor_ctrl.join("Cargo.lock"), rec_ctrl.join("Cargo.lock")).unwrap();
    let ctrl_build = run_dy(
        &store_ctrl,
        &rec_ctrl,
        &["build", "--offline", "--message-format=json"],
    );
    assert!(ctrl_build.status.success(), "{ctrl_build:?}");
    assert_eq!(json_msg_fresh(&ctrl_build.stdout, "core_lib"), Some(true));
    assert_eq!(json_msg_fresh(&ctrl_build.stdout, "app_lib"), Some(true));
    let ctrl_run = run_dy(&store_ctrl, &rec_ctrl, &["run", "--offline"]);
    assert!(ctrl_run.status.success(), "{ctrl_run:?}");
    assert_eq!(String::from_utf8_lossy(&ctrl_run.stdout).trim(), "rev1");

    // 1. Donor edited to rev2 without rebuilding must not seed recipient rev2.
    let store_stale = base.path().join("store_stale");
    let donor_stale = base.path().join("donor_stale");
    make_ws(&donor_stale, "rev1");
    let lockgen = Command::new("cargo")
        .current_dir(&donor_stale)
        .env("CARGO_HOME", &cargo_home)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen.status.success(), "{lockgen:?}");
    assert!(
        run_dy(&store_stale, &donor_stale, &["build", "--offline"])
            .status
            .success()
    );
    assert_donor_prov(&store_stale, "donor_stale");
    fs::write(
        donor_stale.join("crates/core_lib/src/lib.rs"),
        "pub fn msg() -> &'static str { \"rev2\" }\n",
    )
    .unwrap();
    let rec_stale = base.path().join("rec_stale");
    make_ws(&rec_stale, "rev2");
    fs::copy(donor_stale.join("Cargo.lock"), rec_stale.join("Cargo.lock")).unwrap();
    let stale_build = run_dy(
        &store_stale,
        &rec_stale,
        &["build", "--offline", "--message-format=json"],
    );
    assert!(stale_build.status.success(), "{stale_build:?}");
    assert_eq!(json_msg_fresh(&stale_build.stdout, "core_lib"), Some(false));
    assert_eq!(json_msg_fresh(&stale_build.stdout, "app_lib"), Some(false));
    let out = run_dy(&store_stale, &rec_stale, &["run", "--offline"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "rev2");

    // 2. Partial donor rebuild (core_lib only) seeds core_lib rev2 but must not reuse stale app_lib.
    let store_partial = base.path().join("store_partial");
    let donor_partial = base.path().join("donor_partial");
    make_ws(&donor_partial, "rev1");
    let lockgen = Command::new("cargo")
        .current_dir(&donor_partial)
        .env("CARGO_HOME", &cargo_home)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen.status.success(), "{lockgen:?}");
    assert!(
        run_dy(&store_partial, &donor_partial, &["build", "--offline"])
            .status
            .success()
    );
    assert_donor_prov(&store_partial, "donor_partial");
    fs::write(
        donor_partial.join("crates/core_lib/src/lib.rs"),
        "pub fn msg() -> &'static str { \"rev2\" }\n",
    )
    .unwrap();
    let core_only = run_dy(
        &store_partial,
        &donor_partial,
        &["build", "-p", "core_lib", "--offline"],
    );
    assert!(core_only.status.success(), "{core_only:?}");
    let rec_partial = base.path().join("rec_partial");
    make_ws(&rec_partial, "rev2");
    fs::copy(
        donor_partial.join("Cargo.lock"),
        rec_partial.join("Cargo.lock"),
    )
    .unwrap();
    let partial_build = run_dy(
        &store_partial,
        &rec_partial,
        &["build", "--offline", "--message-format=json"],
    );
    assert!(partial_build.status.success(), "{partial_build:?}");
    assert_eq!(
        json_msg_fresh(&partial_build.stdout, "core_lib"),
        Some(true)
    );
    assert_eq!(
        json_msg_fresh(&partial_build.stdout, "app_lib"),
        Some(false)
    );
    assert_eq!(
        json_msg_fresh(&partial_build.stdout, "app_bin"),
        Some(false)
    );
    let out = run_dy(&store_partial, &rec_partial, &["run", "--offline"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "rev2");

    // 3. Failed donor build followed by dep-only rebuild must not re-associate old app_lib.
    let store_fail = base.path().join("store_fail");
    let donor_fail = base.path().join("donor_fail");
    make_ws(&donor_fail, "rev1");
    let lockgen = Command::new("cargo")
        .current_dir(&donor_fail)
        .env("CARGO_HOME", &cargo_home)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen.status.success(), "{lockgen:?}");
    assert!(
        run_dy(&store_fail, &donor_fail, &["build", "--offline"])
            .status
            .success()
    );
    assert_donor_prov(&store_fail, "donor_fail");
    fs::write(
        donor_fail.join("crates/core_lib/src/lib.rs"),
        "pub fn msg() -> &'static str { let broken: = ; \"bad\" }\n",
    )
    .unwrap();
    let failed = run_dy(&store_fail, &donor_fail, &["build", "--offline"]);
    assert!(!failed.status.success());
    let slots_dir = store_fail.join("managed-v1/slots");
    let mut found_donor_prov = false;
    for entry in fs::read_dir(&slots_dir).unwrap().flatten() {
        let meta_path = entry.path().join("meta.json");
        if let Ok(text) = fs::read_to_string(&meta_path)
            && text.contains("donor_fail")
            && entry.path().join("workspace-provenance.json").exists()
        {
            found_donor_prov = true;
        }
    }
    assert!(!found_donor_prov);

    fs::write(
        donor_fail.join("crates/core_lib/src/lib.rs"),
        "pub fn msg() -> &'static str { \"rev2\" }\n",
    )
    .unwrap();
    let dep_only = run_dy(
        &store_fail,
        &donor_fail,
        &["build", "-p", "core_lib", "--offline"],
    );
    assert!(dep_only.status.success(), "{dep_only:?}");
    let mut checked_dep_only_prov = false;
    for entry in fs::read_dir(&slots_dir).unwrap().flatten() {
        let meta_path = entry.path().join("meta.json");
        if let Ok(text) = fs::read_to_string(&meta_path)
            && text.contains("donor_fail")
        {
            let prov_text =
                fs::read_to_string(entry.path().join("workspace-provenance.json")).unwrap();
            let prov: Value = serde_json::from_str(&prov_text).unwrap();
            let members = prov["profiles"]["debug"]["members"].as_object().unwrap();
            assert!(members.contains_key("core_lib"), "{prov}");
            assert!(!members.contains_key("app_lib"), "{prov}");
            checked_dep_only_prov = true;
        }
    }
    assert!(checked_dep_only_prov);
    let rec_after_fail = base.path().join("rec_after_fail");
    make_ws(&rec_after_fail, "rev2");
    fs::copy(
        donor_fail.join("Cargo.lock"),
        rec_after_fail.join("Cargo.lock"),
    )
    .unwrap();
    let after_fail_build = run_dy(
        &store_fail,
        &rec_after_fail,
        &["build", "--offline", "--message-format=json"],
    );
    assert!(after_fail_build.status.success(), "{after_fail_build:?}");
    assert_eq!(
        json_msg_fresh(&after_fail_build.stdout, "core_lib"),
        Some(true)
    );
    assert_eq!(
        json_msg_fresh(&after_fail_build.stdout, "app_lib"),
        Some(false)
    );
    assert_eq!(
        json_msg_fresh(&after_fail_build.stdout, "app_bin"),
        Some(false)
    );
    let out = run_dy(&store_fail, &rec_after_fail, &["run", "--offline"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "rev2");
}

#[test]
fn partial_fingerprint_rollback_with_foreign_file_causes_cargo_rebuild() {
    let base = tempfile::tempdir().unwrap();
    let store = base.path().join("store");
    let proj = base.path().join("ws");
    fs::create_dir_all(proj.join("crates/core_lib/src")).unwrap();
    fs::write(
        proj.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/core_lib\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    fs::write(
        proj.join("crates/core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        proj.join("crates/core_lib/src/lib.rs"),
        "pub fn val() -> u32 { 1 }\n",
    )
    .unwrap();
    if !cargo_supports_build_dir(&proj) {
        return;
    }

    let run_dy = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(&proj)
            .env("DYRUST_STORAGE_DIR", &store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    let first = run_dy(&["build", "--offline", "--message-format=json"]);
    assert!(first.status.success(), "{first:?}");
    let slots_dir = store.join("managed-v1/slots");
    let slot = fs::read_dir(&slots_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir())
        .unwrap();
    let fp_root = slot.join("target/debug/.fingerprint");
    let fp_dir = if fp_root.is_dir() {
        fs::read_dir(&fp_root)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("core_lib-"))
            })
            .unwrap()
    } else {
        let pkg_dir = slot.join("target/debug/build/core_lib");
        fs::read_dir(&pkg_dir)
            .unwrap()
            .flatten()
            .map(|e| e.path().join("fingerprint"))
            .find(|p| p.is_dir())
            .unwrap()
    };
    let foreign = fp_dir.join("foreign.txt");
    fs::write(&foreign, b"preserve-me").unwrap();
    for entry in fs::read_dir(&fp_dir).unwrap().flatten() {
        if entry.file_name() != "foreign.txt" {
            let _ = fs::remove_file(entry.path());
        }
    }
    let second = run_dy(&["build", "--offline", "--message-format=json"]);
    assert!(second.status.success(), "{second:?}");
    let stdout = String::from_utf8_lossy(&second.stdout);
    let mut fresh = None;
    for line in stdout.lines() {
        if let Ok(v) = serde_json::from_str::<Value>(line)
            && v["reason"] == "compiler-artifact"
            && v["target"]["name"] == "core_lib"
        {
            fresh = v["fresh"].as_bool();
        }
    }
    assert_eq!(fresh, Some(false), "{stdout}");
    assert_eq!(fs::read(&foreign).unwrap(), b"preserve-me");
}

#[test]
fn local_path_dependency_is_excluded_from_external_pool_and_seeding() {
    let holder = tempfile::tempdir().unwrap();
    let store = holder.path().join("store");
    let dep = holder.path().join("local_lib");
    fs::create_dir_all(dep.join("src")).unwrap();
    fs::write(
        dep.join("Cargo.toml"),
        "[package]\nname='local_lib'\nversion='0.1.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(dep.join("src/lib.rs"), "pub fn answer() -> u32 { 1 }\n").unwrap();
    let dep_path = dep.to_string_lossy().replace('\\', "/");

    let make_app = |name: &str| {
        let dir = holder.path().join(name);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!(
                "[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n[dependencies]\nlocal_lib={{path='{dep_path}'}}\n"
            ),
        )
        .unwrap();
        fs::write(
            dir.join("src/main.rs"),
            "fn main() { println!(\"{}\", local_lib::answer()); }\n",
        )
        .unwrap();
        dir
    };

    let app_a = make_app("app_a");
    if !cargo_supports_build_dir(&app_a) {
        return;
    }
    let app_b = make_app("app_b");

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
    let status_a: Value =
        serde_json::from_slice(&run_dy(&app_a, &["status", "--json"]).stdout).unwrap();
    assert_eq!(status_a["managed"]["pool_crates"], 0, "{status_a}");

    let lockgen = Command::new("cargo")
        .current_dir(&app_b)
        .args(["generate-lockfile", "--offline"])
        .output()
        .unwrap();
    assert!(lockgen.status.success(), "{lockgen:?}");

    let out_b = run_dy(&app_b, &["build", "--offline", "--message-format=json"]);
    assert!(out_b.status.success(), "{out_b:?}");
    assert_eq!(json_msg_fresh(&out_b.stdout, "local_lib"), Some(false));
    let status_b: Value =
        serde_json::from_slice(&run_dy(&app_b, &["status", "--json"]).stdout).unwrap();
    let slot_b = status_b["managed"]["slots"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["project"].as_str().unwrap().ends_with("app_b"))
        .unwrap();
    assert_eq!(slot_b["seeded_bytes"], 0, "{slot_b}");
}

use crate::common::cargo_supports_build_dir;
use serde_json::Value;
use std::{fs, path::Path, process::Command, sync::Arc};

fn make_stress_project(dir: &Path, name: &str) {
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("Cargo.toml"),
        format!("[package]\nname='{name}'\nversion='0.1.0'\nedition='2021'\n"),
    )
    .unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        "pub fn add(a: u32, b: u32) -> u32 { a + b }\n#[test] fn works() { assert_eq!(add(2, 3), 5); }\n",
    )
    .unwrap();
}

fn extract_error_message(out: &std::process::Output) -> String {
    if let Ok(val) = serde_json::from_slice::<Value>(&out.stdout)
        && let Some(err) = val["error"].as_str()
    {
        return err.to_owned();
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.trim().is_empty() {
        stderr.into_owned()
    } else {
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

#[test]
fn concurrent_multi_process_store_operations_stay_consistent() {
    let base = tempfile::tempdir().unwrap();
    let store = Arc::new(base.path().join("store"));
    let cargo_home = Arc::new(base.path().join("cargo-home"));
    fs::create_dir_all(cargo_home.as_ref()).unwrap();
    let proj_a = Arc::new(base.path().join("proj_a"));
    let proj_b = Arc::new(base.path().join("proj_b"));
    make_stress_project(&proj_a, "proj_a");
    make_stress_project(&proj_b, "proj_b");
    if !cargo_supports_build_dir(&proj_a) {
        return;
    }

    let run_in = |cwd: &Path, store: &Path, cargo_home: &Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_dyrust"))
            .current_dir(cwd)
            .env("DYRUST_STORAGE_DIR", store)
            .env("DYRUST_STORAGE_MODE", "auto")
            .env("DYRUST_BUSY_WAIT_SECS", "60")
            .env("CARGO_HOME", cargo_home)
            .env("CARGO_NET_OFFLINE", "true")
            .env_remove("DYRUST_STORAGE_SLOT")
            .env_remove("CARGO_TARGET_DIR")
            .env_remove("CARGO_BUILD_BUILD_DIR")
            .env_remove("CARGO_BUILD_TARGET_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    let init_a = run_in(&proj_a, &store, &cargo_home, &["check", "--offline"]);
    assert!(
        init_a.status.success(),
        "{}",
        String::from_utf8_lossy(&init_a.stderr)
    );
    let init_b = run_in(&proj_b, &store, &cargo_home, &["check", "--offline"]);
    assert!(
        init_b.status.success(),
        "{}",
        String::from_utf8_lossy(&init_b.stderr)
    );

    let pack_ok = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let prune_ok = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::new();
    for worker in 0..5 {
        let store = Arc::clone(&store);
        let cargo_home = Arc::clone(&cargo_home);
        let proj_a = Arc::clone(&proj_a);
        let proj_b = Arc::clone(&proj_b);
        let pack_ok = Arc::clone(&pack_ok);
        let prune_ok = Arc::clone(&prune_ok);
        handles.push(std::thread::spawn(move || {
            for iter in 0..3 {
                match worker {
                    0 => {
                        let out = run_in(&proj_a, &store, &cargo_home, &["check", "--offline"]);
                        assert!(
                            out.status.success(),
                            "proj_a check iter {iter}: {}",
                            String::from_utf8_lossy(&out.stderr)
                        );
                    }
                    1 => {
                        let out = run_in(&proj_b, &store, &cargo_home, &["check", "--offline"]);
                        assert!(
                            out.status.success(),
                            "proj_b check iter {iter}: {}",
                            String::from_utf8_lossy(&out.stderr)
                        );
                    }
                    2 => {
                        let out = run_in(
                            &proj_a,
                            &store,
                            &cargo_home,
                            &["pack", "--apply", "--min-age-days", "0", "--json"],
                        );
                        if out.status.success() {
                            let val: Value = serde_json::from_slice(&out.stdout).unwrap();
                            assert_eq!(val["applied"], true);
                            pack_ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        } else {
                            let msg = extract_error_message(&out);
                            assert!(
                                msg.contains("active or interrupted")
                                    || msg.contains("changed while packing")
                                    || msg.contains("No such file")
                                    || msg.contains("Access is denied")
                                    || msg.contains("being used by another process"),
                                "unexpected pack failure iter {iter}: {msg}"
                            );
                        }
                    }
                    3 => {
                        let out = run_in(
                            &proj_a,
                            &store,
                            &cargo_home,
                            &["prune", "--apply", "--json"],
                        );
                        if out.status.success() {
                            let val: Value = serde_json::from_slice(&out.stdout).unwrap();
                            assert_eq!(val["applied"], true);
                            prune_ok.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        } else {
                            let msg = extract_error_message(&out);
                            assert!(
                                msg.contains("active or interrupted")
                                    || msg.contains("No such file")
                                    || msg.contains("Access is denied")
                                    || msg.contains("being used by another process"),
                                "unexpected prune failure iter {iter}: {msg}"
                            );
                        }
                    }
                    _ => {
                        let status_out =
                            run_in(&proj_a, &store, &cargo_home, &["status", "--json"]);
                        assert!(
                            status_out.status.success(),
                            "status iter {iter}: {}",
                            String::from_utf8_lossy(&status_out.stderr)
                        );
                        let status_val: Value = serde_json::from_slice(&status_out.stdout).unwrap();
                        assert!(status_val["managed"]["slots"].is_array());

                        let doctor_out =
                            run_in(&proj_b, &store, &cargo_home, &["doctor", "--json"]);
                        assert!(
                            doctor_out.status.success(),
                            "doctor iter {iter}: {}",
                            String::from_utf8_lossy(&doctor_out.stderr)
                        );
                        let doctor_val: Value = serde_json::from_slice(&doctor_out.stdout).unwrap();
                        assert!(doctor_val["findings"].is_array());
                    }
                }
            }
        }));
    }
    for handle in handles {
        handle.join().unwrap();
    }
    assert!(
        pack_ok.load(std::sync::atomic::Ordering::Relaxed) >= 1,
        "expected at least one successful pack"
    );
    assert!(
        prune_ok.load(std::sync::atomic::Ordering::Relaxed) >= 1,
        "expected at least one successful prune"
    );

    let status_out = run_in(&proj_a, &store, &cargo_home, &["status", "--json"]);
    assert!(status_out.status.success());
    let status_val: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert!(
        status_val["managed"]["incompatible_slots"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "{status_val}"
    );
    assert_eq!(status_val["managed"]["quarantine_bytes"], 0, "{status_val}");
    for proj in [proj_a.as_path(), proj_b.as_path()] {
        let test_out = run_in(proj, &store, &cargo_home, &["test", "--lib", "--offline"]);
        assert!(
            test_out.status.success(),
            "{proj:?}: {}",
            String::from_utf8_lossy(&test_out.stderr)
        );
    }
}

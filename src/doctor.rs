use crate::{
    cargo_home, display,
    fs_util::{format_bytes, now_secs, same_volume, strip_trailing_sep},
    os_compress,
    settings::{Mode, Settings},
    setup::{self, SetupState},
    store,
};
use anyhow::Result;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub(crate) struct Finding {
    pub id: &'static str,
    pub severity: &'static str,
    pub category: &'static str,
    pub message: String,
    pub estimated_reclaim_bytes: u64,
    pub auto_fixable: bool,
    pub suggested_command: Option<String>,
}

struct DoctorInput {
    managed_root: PathBuf,
    managed: Value,
    target: Option<Value>,
    cargo_home: Option<Value>,
    cargo_home_dir: Option<PathBuf>,
    cargo_target_dir: Option<PathBuf>,
    setup: SetupState,
    cargo_version: Option<String>,
    mode: Mode,
    in_place_backend: &'static str,
    in_place_supported: bool,
    build_dir_env_set: bool,
    rustc_wrapper: Option<String>,
    cargo_incremental_env: Option<String>,
    is_wsl: bool,
    is_windows: bool,
    now_secs: u64,
}

fn parse_cargo_version(output: &str) -> Option<(u64, u64)> {
    let token = output.split_whitespace().nth(1)?;
    let core = token.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    Some((major, minor))
}

fn detect_cargo_version() -> Option<String> {
    let out = Command::new("cargo").arg("--version").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn detect_wsl() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/version")
            .is_ok_and(|s| s.to_ascii_lowercase().contains("microsoft"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn normalize_target_key(raw: &str) -> String {
    if cfg!(windows) {
        let mut s = raw.replace('/', "\\");
        if s.len() >= 8 && s[..8].eq_ignore_ascii_case(r"\\?\UNC\") {
            s = format!(r"\\{}", &s[8..]);
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            s = rest.to_owned();
        }
        strip_trailing_sep(Path::new(&s))
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase()
    } else {
        strip_trailing_sep(Path::new(raw))
            .to_string_lossy()
            .into_owned()
    }
}

fn check_bloat_findings(input: &DoctorInput, can_auto_fix_pack: bool, findings: &mut Vec<Finding>) {
    let Some(target) = &input.target else {
        return;
    };
    let unique = target["unique_bytes"].as_u64().unwrap_or(0);
    let debuginfo = target["debuginfo_bytes"].as_u64().unwrap_or(0);
    if input.mode == Mode::Auto
        && (debuginfo >= 100 * MIB || (unique >= 32 * MIB && debuginfo * 4 >= unique))
    {
        let top_crate = target["top_crates"]
            .as_array()
            .and_then(|arr| arr.first())
            .and_then(|c| c["name"].as_str());
        let extra = top_crate
            .map(|c| format!(" (largest crate: {c})"))
            .unwrap_or_default();
        findings.push(Finding {
            id: "debuginfo_bloat",
            severity: "info",
            category: "debuginfo_bloat",
            message: format!(
                "Debuginfo occupies {} of {} unique build output{extra}.",
                format_bytes(debuginfo),
                format_bytes(unique),
            ),
            estimated_reclaim_bytes: debuginfo / 2,
            auto_fixable: false,
            suggested_command: Some("DYRUST_STORAGE_MODE=lean".to_owned()),
        });
    }
    let inc_bytes = target["categories"]["cargo.incremental"]["bytes"]
        .as_u64()
        .unwrap_or(0);
    let doc_bytes = target["categories"]["cargo.doc"]["bytes"]
        .as_u64()
        .unwrap_or(0);
    if inc_bytes >= 128 * MIB || doc_bytes >= 64 * MIB {
        let managed_targets: std::collections::HashSet<String> = input.managed["slots"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s["target_dir"].as_str())
            .map(normalize_target_key)
            .collect();
        let is_managed = target["roots"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r["path"].as_str())
            .any(|p| managed_targets.contains(&normalize_target_key(p)));
        findings.push(Finding {
            id: "incremental_or_doc_bloat",
            severity: "info",
            category: "debuginfo_bloat",
            message: format!(
                "Target holds {} of incremental caches and {} of doc outputs.",
                format_bytes(inc_bytes),
                format_bytes(doc_bytes),
            ),
            estimated_reclaim_bytes: (inc_bytes.saturating_add(doc_bytes)) * 60 / 100,
            auto_fixable: is_managed && input.in_place_supported && can_auto_fix_pack,
            suggested_command: Some(if is_managed {
                "dyrust pack --apply".to_owned()
            } else {
                "dyrust scan --pack --apply".to_owned()
            }),
        });
    }
}

fn check_volume_findings(input: &DoctorInput, policy: &Value, findings: &mut Vec<Finding>) {
    let mut cross_target: Option<PathBuf> = input.cargo_target_dir.clone();
    if cross_target.is_none() {
        cross_target = input
            .target
            .as_ref()
            .and_then(|t| t["roots"].as_array())
            .and_then(|arr| arr.first())
            .and_then(|r| r["path"].as_str())
            .map(PathBuf::from);
    }
    if let Some(ref td) = cross_target
        && same_volume(&input.managed_root, td) == Some(false)
    {
        findings.push(Finding {
            id: "cross_volume_storage",
            severity: "warn",
            category: "volume_placement",
            message: format!(
                "Managed storage ({}) is on a different volume from target ({}); hardlinks and reflinks are disabled.",
                input.managed_root.display(),
                td.display(),
            ),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: Some("DYRUST_STORAGE_DIR=<same-volume-path>".to_owned()),
        });
    } else if let Some(ref ch) = input.cargo_home_dir
        && same_volume(&input.managed_root, ch) == Some(false)
    {
        findings.push(Finding {
            id: "cross_volume_cargo_home",
            severity: "warn",
            category: "volume_placement",
            message: format!(
                "Managed storage ({}) is on a different volume from CARGO_HOME ({}).",
                input.managed_root.display(),
                ch.display(),
            ),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: Some("DYRUST_STORAGE_DIR=<same-volume-path>".to_owned()),
        });
    }
    let min_free = policy["min_free_space"].as_u64().unwrap_or(2 * GIB);
    let low_floor = (10 * GIB).max(min_free.max(2 * GIB).saturating_mul(2));
    let free = input.managed["free_before_bytes"].as_u64();
    let host_free = input.managed["host_free_bytes"].as_u64();
    if free.is_some_and(|f| f < low_floor) || host_free.is_some_and(|f| f < low_floor) {
        let reported = free.unwrap_or(u64::MAX).min(host_free.unwrap_or(u64::MAX));
        findings.push(Finding {
            id: "low_free_space",
            severity: "warn",
            category: "volume_placement",
            message: format!(
                "Available disk space is low ({}, recommended floor {}).",
                format_bytes(reported),
                format_bytes(low_floor),
            ),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: Some("dyrust prune --apply".to_owned()),
        });
    }
}

#[derive(Clone, Copy)]
struct AutoFixCaps {
    store: bool,
    pack: bool,
    cargo_home: bool,
}

fn check_compression_and_automation_findings(
    input: &DoctorInput,
    policy: &Value,
    policy_enabled: bool,
    caps: AutoFixCaps,
    slots: &[Value],
    findings: &mut Vec<Finding>,
) {
    if input.in_place_supported {
        let uncompressed_idle_bytes: u64 = slots
            .iter()
            .filter(|s| {
                s["active"] != true && s["archived"] != true && {
                    let b = s["bytes"].as_u64().unwrap_or(0);
                    let d = s["disk_bytes"].as_u64().unwrap_or(b);
                    b >= 4 * MIB && d.saturating_mul(10) >= b.saturating_mul(9)
                }
            })
            .map(|s| s["bytes"].as_u64().unwrap_or(0))
            .sum();
        if uncompressed_idle_bytes >= 4 * MIB {
            findings.push(Finding {
                id: "uncompressed_idle_slots",
                severity: "info",
                category: "compression_automation",
                message: format!(
                    "Uncompressed idle managed slots total {} on {}.",
                    format_bytes(uncompressed_idle_bytes),
                    input.in_place_backend,
                ),
                estimated_reclaim_bytes: uncompressed_idle_bytes * 65 / 100,
                auto_fixable: caps.pack,
                suggested_command: Some("dyrust pack --apply".to_owned()),
            });
        }
        if let Some(ch) = &input.cargo_home {
            let logical = ch["registry_src_bytes"]
                .as_u64()
                .unwrap_or(0)
                .saturating_add(ch["git_checkouts_bytes"].as_u64().unwrap_or(0));
            let disk = ch["registry_src_disk_bytes"]
                .as_u64()
                .unwrap_or(ch["registry_src_bytes"].as_u64().unwrap_or(0))
                .saturating_add(
                    ch["git_checkouts_disk_bytes"]
                        .as_u64()
                        .unwrap_or(ch["git_checkouts_bytes"].as_u64().unwrap_or(0)),
                );
            if logical >= 8 * MIB && disk.saturating_mul(10) >= logical.saturating_mul(9) {
                findings.push(Finding {
                    id: "uncompressed_cargo_home",
                    severity: "info",
                    category: "compression_automation",
                    message: format!(
                        "CARGO_HOME unpacked sources (registry/src, git/checkouts) occupy {} uncompressed.",
                        format_bytes(logical),
                    ),
                    estimated_reclaim_bytes: logical * 60 / 100,
                    auto_fixable: caps.cargo_home,
                    suggested_command: Some("dyrust pack --apply".to_owned()),
                });
            }
        }
    } else {
        let live_idle_bytes: u64 = slots
            .iter()
            .filter(|s| s["active"] != true && s["archived"] != true)
            .map(|s| s["bytes"].as_u64().unwrap_or(0))
            .sum();
        if live_idle_bytes >= 32 * MIB {
            findings.push(Finding {
                id: "live_idle_slots_cas",
                severity: "info",
                category: "compression_automation",
                message: format!(
                    "Idle managed slots total {} (transparent compression unavailable on this filesystem).",
                    format_bytes(live_idle_bytes),
                ),
                estimated_reclaim_bytes: live_idle_bytes * 65 / 100,
                auto_fixable: false,
                suggested_command: Some("dyrust pack --apply".to_owned()),
            });
        }
    }

    if !policy_enabled {
        findings.push(Finding {
            id: "policy_disabled",
            severity: "warn",
            category: "compression_automation",
            message: "Automatic storage maintenance policy is disabled.".to_owned(),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: Some("dyrust policy --reset".to_owned()),
        });
    } else if policy["background_pack"] != true && policy["background_pack_in_place"] != true {
        findings.push(Finding {
            id: "background_pack_disabled",
            severity: "info",
            category: "compression_automation",
            message: "Background post-build compression is not enabled.".to_owned(),
            estimated_reclaim_bytes: 0,
            auto_fixable: caps.store,
            suggested_command: Some("dyrust policy --background".to_owned()),
        });
    }
    if !input.setup.shell_hook_installed {
        findings.push(Finding {
            id: "shell_hook_missing",
            severity: "info",
            category: "compression_automation",
            message: format!(
                "Shell hook for `{}` is not installed.",
                input.setup.shell_target
            ),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: Some("dyrust setup --install".to_owned()),
        });
    } else if input.setup.shell_hook_outdated {
        findings.push(Finding {
            id: "shell_hook_outdated",
            severity: "warn",
            category: "compression_automation",
            message: format!(
                "Installed shell hook for `{}` is outdated compared to this dyrust version.",
                input.setup.shell_target
            ),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: Some("dyrust setup --install".to_owned()),
        });
    }
    if !input.setup.schedule_installed {
        findings.push(Finding {
            id: "schedule_missing",
            severity: "info",
            category: "compression_automation",
            message: "Scheduled maintenance task is not installed.".to_owned(),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: Some("dyrust setup schedule --install".to_owned()),
        });
    }
    if let Some(bg) = input
        .managed
        .get("background_status")
        .and_then(Value::as_object)
    {
        let mut push_bg_failure = |cmd_fallback: &str, entry: &Value| {
            if entry["ok"] == false {
                let cmd_name = entry["command"].as_str().unwrap_or(cmd_fallback);
                let err_text = entry["error"].as_str().unwrap_or("unknown error");
                let suggested = if cmd_name == "prune" {
                    "dyrust prune --apply"
                } else {
                    "dyrust pack --apply"
                };
                findings.push(Finding {
                    id: "background_worker_failed",
                    severity: "warn",
                    category: "compression_automation",
                    message: format!("Last background `{cmd_name}` failed: {err_text}"),
                    estimated_reclaim_bytes: 0,
                    auto_fixable: false,
                    suggested_command: Some(suggested.to_owned()),
                });
            }
        };
        if bg.get("ok").is_some() {
            push_bg_failure("pack", &input.managed["background_status"]);
        } else {
            let mut keys: Vec<&str> = bg.keys().map(String::as_str).collect();
            keys.sort_unstable();
            for key in keys {
                if let Some(entry) = bg.get(key).filter(|v| v.is_object()) {
                    push_bg_failure(key, entry);
                }
            }
        }
    }
}

fn check_stale_state_findings(
    input: &DoctorInput,
    policy: &Value,
    can_auto_fix_store: bool,
    slots: &[Value],
    before_bytes: u64,
    findings: &mut Vec<Finding>,
) {
    let orphan_bytes: u64 = slots
        .iter()
        .filter(|s| s["active"] != true && s["orphaned"] == true)
        .map(|s| s["bytes"].as_u64().unwrap_or(0))
        .sum();
    let orphan_count = slots
        .iter()
        .filter(|s| s["active"] != true && s["orphaned"] == true)
        .count();
    if orphan_count > 0 {
        findings.push(Finding {
            id: "orphaned_slots",
            severity: "warn",
            category: "stale_state",
            message: format!(
                "{orphan_count} orphaned managed slot(s) remain from deleted workspaces."
            ),
            estimated_reclaim_bytes: orphan_bytes,
            auto_fixable: can_auto_fix_store,
            suggested_command: Some("dyrust prune --apply".to_owned()),
        });
    }
    if let Some(inc_days) = policy["incremental_days"].as_u64() {
        let cutoff = inc_days.saturating_mul(86_400);
        let expired_count = slots
            .iter()
            .filter(|s| {
                s["active"] != true
                    && s["orphaned"] != true
                    && input
                        .now_secs
                        .saturating_sub(s["last_used"].as_u64().unwrap_or(input.now_secs))
                        >= cutoff
                    && (s["unpacked_profiles"]
                        .as_array()
                        .is_some_and(|a| !a.is_empty())
                        || s["packed_profiles"].as_array().is_some_and(|a| {
                            a.iter().any(|p| {
                                p.as_str()
                                    .is_some_and(|name| name.ends_with("@incremental"))
                            })
                        }))
            })
            .count();
        if expired_count > 0 {
            findings.push(Finding {
                id: "expired_incremental_buckets",
                severity: "info",
                category: "stale_state",
                message: format!(
                    "{expired_count} idle slot(s) have passed incremental_days ({inc_days}d) and may contain expired incremental caches."
                ),
                estimated_reclaim_bytes: 0,
                auto_fixable: can_auto_fix_store,
                suggested_command: Some("dyrust prune --apply".to_owned()),
            });
        }
    }
    let max_size = policy["max_size"].as_u64();
    let quarantine_bytes = input.managed["quarantine_bytes"].as_u64().unwrap_or(0);
    if max_size.is_some_and(|m| before_bytes > m) || quarantine_bytes > 0 {
        let over = max_size.map_or(0, |m| before_bytes.saturating_sub(m));
        findings.push(Finding {
            id: "budget_or_quarantine_state",
            severity: "warn",
            category: "stale_state",
            message: format!(
                "Managed usage is {} (quarantine: {}).",
                format_bytes(before_bytes),
                format_bytes(quarantine_bytes),
            ),
            estimated_reclaim_bytes: over.max(quarantine_bytes),
            auto_fixable: false,
            suggested_command: Some("dyrust prune --apply".to_owned()),
        });
    }
    if let Some(incompat) = input.managed["incompatible_slots"]
        .as_array()
        .filter(|a| !a.is_empty())
    {
        let incompat_bytes: u64 = incompat
            .iter()
            .filter_map(|s| s["bytes"].as_u64())
            .fold(0u64, u64::saturating_add);
        findings.push(Finding {
            id: "incompatible_slots",
            severity: "warn",
            category: "stale_state",
            message: format!(
                "{} incompatible or corrupt managed slot(s) found (e.g. legacy metadata format).",
                incompat.len(),
            ),
            estimated_reclaim_bytes: incompat_bytes,
            auto_fixable: false,
            suggested_command: Some("dyrust prune --all --apply".to_owned()),
        });
    }
}

fn check_environment_findings(
    input: &DoctorInput,
    policy: &Value,
    managed_exists: bool,
    before_bytes: u64,
    findings: &mut Vec<Finding>,
) {
    if let Some(ref ver_text) = input.cargo_version
        && let Some((major, minor)) = parse_cargo_version(ver_text)
        && (major, minor) < (1, 91)
    {
        findings.push(Finding {
            id: "cargo_too_old",
            severity: "warn",
            category: "environment",
            message: format!("Cargo {major}.{minor} is older than 1.91; automatic managed build-dir requires Cargo 1.91+."),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: Some("rustup update stable".to_owned()),
        });
    }
    if input.build_dir_env_set {
        findings.push(Finding {
            id: "build_dir_override",
            severity: "warn",
            category: "environment",
            message: "CARGO_BUILD_BUILD_DIR is set, overriding DyRust automatic management."
                .to_owned(),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: Some(if input.is_windows {
                "Remove-Item Env:CARGO_BUILD_BUILD_DIR".to_owned()
            } else {
                "unset CARGO_BUILD_BUILD_DIR".to_owned()
            }),
        });
    }
    if let Some(ref wrapper) = input.rustc_wrapper {
        findings.push(Finding {
            id: "rustc_wrapper_present",
            severity: "info",
            category: "environment",
            message: format!(
                "RUSTC_WRAPPER={wrapper} is active alongside DyRust (complementary for compile caching)."
            ),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: None,
        });
    }
    if input.cargo_incremental_env.as_deref() == Some("0") {
        findings.push(Finding {
            id: "incremental_disabled",
            severity: "info",
            category: "environment",
            message: "CARGO_INCREMENTAL=0 is set; DyRust skips incremental buckets on restore."
                .to_owned(),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: None,
        });
    }
    if input.mode == Mode::Off {
        findings.push(Finding {
            id: "mode_off",
            severity: "warn",
            category: "environment",
            message: "DYRUST_STORAGE_MODE is set to `off` (automatic management paused)."
                .to_owned(),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: Some("DYRUST_STORAGE_MODE=auto".to_owned()),
        });
    }
    if input.is_wsl && policy["host_volume"].is_null() {
        findings.push(Finding {
            id: "wsl_host_volume_unset",
            severity: "info",
            category: "environment",
            message: "WSL detected without policy.host_volume configured.".to_owned(),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: Some("dyrust policy --host-volume /mnt/c".to_owned()),
        });
    }
    if input.is_windows && managed_exists && before_bytes > 0 {
        findings.push(Finding {
            id: "windows_defender_exclusion_tip",
            severity: "info",
            category: "environment",
            message: format!(
                "Excluding {} from Windows Defender real-time scanning can speed up builds and packing.",
                input.managed_root.display()
            ),
            estimated_reclaim_bytes: 0,
            auto_fixable: false,
            suggested_command: None,
        });
    }
}

fn evaluate_findings(input: &DoctorInput) -> Vec<Finding> {
    let mut findings = Vec::new();
    let policy = &input.managed["policy"];
    let policy_enabled = policy["enabled"] == true;
    let managed_exists = input.managed["exists"] == true;
    let slots = input.managed["slots"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let before_bytes = input.managed["before_bytes"].as_u64().unwrap_or(0);
    let has_incompatible = input.managed["incompatible_slots"]
        .as_array()
        .is_some_and(|a| !a.is_empty());
    let caps = AutoFixCaps {
        store: !has_incompatible && managed_exists,
        pack: !has_incompatible && managed_exists && policy_enabled && input.in_place_supported,
        cargo_home: !has_incompatible
            && (!managed_exists || policy_enabled)
            && input.in_place_supported,
    };

    check_bloat_findings(input, caps.pack, &mut findings);
    check_volume_findings(input, policy, &mut findings);
    check_compression_and_automation_findings(
        input,
        policy,
        policy_enabled,
        caps,
        &slots,
        &mut findings,
    );
    check_stale_state_findings(
        input,
        policy,
        caps.store,
        &slots,
        before_bytes,
        &mut findings,
    );
    check_environment_findings(input, policy, managed_exists, before_bytes, &mut findings);
    findings
}

pub(crate) fn run(apply: bool, json_output: bool) -> Result<i32> {
    let start = Instant::now();
    let settings = Settings::load()?;
    let actions = if apply {
        store::apply_doctor_optimizations()?
    } else {
        Vec::new()
    };
    let (managed, target, cargo_home, setup_state, cargo_version) = std::thread::scope(|s| {
        let managed_h = s.spawn(|| store::inspect_readonly(&settings));
        let target_h = s.spawn(|| crate::inspect_target_opts(Vec::new(), None, false, 10, false));
        let cargo_home_h = s.spawn(cargo_home::inspect_for_doctor);
        let setup_h = s.spawn(setup::inspect_setup_state);
        let ver_h = s.spawn(detect_cargo_version);
        let managed = managed_h
            .join()
            .map_err(|_| anyhow::anyhow!("doctor store thread panicked"))??;
        let target = target_h
            .join()
            .map_err(|_| anyhow::anyhow!("doctor target thread panicked"))??;
        let cargo_home = cargo_home_h
            .join()
            .map_err(|_| anyhow::anyhow!("doctor cargo_home thread panicked"))??;
        let setup_state = setup_h
            .join()
            .map_err(|_| anyhow::anyhow!("doctor setup thread panicked"))?;
        let cargo_version = ver_h
            .join()
            .map_err(|_| anyhow::anyhow!("doctor cargo_version thread panicked"))?;
        Ok::<_, anyhow::Error>((managed, target, cargo_home, setup_state, cargo_version))
    })?;
    let managed_root = PathBuf::from(managed["root"].as_str().unwrap_or_default());
    let cargo_home_dir = cargo_home::cargo_home_dir();
    let cargo_target_dir = crate::fs_util::env_cargo_target_dir();
    let backend = os_compress::detect_backend(&managed_root);

    let input = DoctorInput {
        managed_root: managed_root.clone(),
        managed,
        target,
        cargo_home,
        cargo_home_dir,
        cargo_target_dir,
        setup: setup_state,
        cargo_version: cargo_version.clone(),
        mode: settings.mode,
        in_place_backend: backend.as_str(),
        in_place_supported: backend.is_supported(),
        build_dir_env_set: std::env::var_os("CARGO_BUILD_BUILD_DIR").is_some(),
        rustc_wrapper: std::env::var("RUSTC_WRAPPER")
            .ok()
            .filter(|v| !v.is_empty()),
        cargo_incremental_env: std::env::var("CARGO_INCREMENTAL")
            .ok()
            .filter(|v| !v.is_empty()),
        is_wsl: detect_wsl(),
        is_windows: cfg!(windows),
        now_secs: now_secs(),
    };
    let findings = evaluate_findings(&input);
    let warnings = findings.iter().filter(|f| f.severity == "warn").count();
    let infos = findings.iter().filter(|f| f.severity == "info").count();
    let auto_fixable_count = findings.iter().filter(|f| f.auto_fixable).count();
    let est_reclaim: u64 = findings
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.estimated_reclaim_bytes));
    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    let report = json!({
        "applied": apply,
        "actions": actions,
        "managed_root": managed_root.to_string_lossy(),
        "cargo_version": cargo_version.unwrap_or_else(|| "unknown".to_owned()),
        "in_place_backend": backend.as_str(),
        "in_place_supported": backend.is_supported(),
        "elapsed_ms": elapsed_ms,
        "findings": findings,
        "summary": {
            "findings": findings.len(),
            "warnings": warnings,
            "infos": infos,
            "auto_fixable": auto_fixable_count,
            "estimated_reclaim_bytes": est_reclaim,
        },
    });
    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", display::render_doctor(&report));
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cargo_version_handles_stable_nightly_and_invalid() {
        assert_eq!(
            parse_cargo_version("cargo 1.90.0 (abc 2025-01-01)"),
            Some((1, 90))
        );
        assert_eq!(
            parse_cargo_version("cargo 1.91.0 (abc 2025-02-01)"),
            Some((1, 91))
        );
        assert_eq!(
            parse_cargo_version("cargo 1.100.1-nightly (def 2026-11-05)"),
            Some((1, 100))
        );
        assert_eq!(parse_cargo_version("not-cargo"), None);
        assert_eq!(parse_cargo_version(""), None);
    }

    #[test]
    fn same_volume_matches_current_directory() {
        let temp = tempfile::tempdir().unwrap();
        let a = temp.path().join("a");
        let b = temp.path().join("b");
        assert_eq!(same_volume(&a, &b), Some(true));
        #[cfg(windows)]
        assert_eq!(
            same_volume(Path::new(r"C:\a"), Path::new(r"D:\b")),
            Some(false)
        );
    }

    #[test]
    fn evaluate_findings_covers_all_five_categories() {
        let now = 1_800_000_000u64;
        let input = DoctorInput {
            managed_root: PathBuf::from(if cfg!(windows) {
                r"C:\store\managed-v1"
            } else {
                "/tmp/store/managed-v1"
            }),
            managed: json!({
                "exists": true,
                "before_bytes": 25 * GIB,
                "quarantine_bytes": 1024,
                "free_before_bytes": 3 * GIB,
                "incompatible_slots": [{"slot": "a", "reason": "legacy"}],
                "background_status": {
                    "pack": {
                        "command": "pack",
                        "ok": false,
                        "timestamp": now,
                        "error": "simulated failure"
                    },
                    "prune": {
                        "command": "prune",
                        "ok": true,
                        "timestamp": now + 1,
                        "error": null
                    }
                },
                "policy": {
                    "enabled": true,
                    "max_size": 20 * GIB,
                    "min_free_space": 2 * GIB,
                    "incremental_days": 3,
                    "background_pack": false,
                    "background_pack_in_place": false,
                },
                "slots": [
                    {
                        "active": false,
                        "archived": false,
                        "orphaned": true,
                        "bytes": 6 * MIB,
                        "disk_bytes": 6 * MIB,
                        "last_used": now - 10 * 86_400,
                        "unpacked_profiles": ["debug"],
                        "packed_profiles": []
                    },
                    {
                        "active": false,
                        "archived": false,
                        "orphaned": false,
                        "bytes": 8 * MIB,
                        "disk_bytes": 8 * MIB,
                        "last_used": now - 5 * 86_400,
                        "unpacked_profiles": ["debug"],
                        "packed_profiles": []
                    }
                ]
            }),
            target: Some(json!({
                "unique_bytes": 200 * MIB,
                "debuginfo_bytes": 120 * MIB,
                "top_crates": [{ "name": "huge_crate" }],
                "categories": {
                    "cargo.incremental": { "bytes": 150 * MIB },
                    "cargo.doc": { "bytes": 80 * MIB }
                },
                "roots": [{ "path": if cfg!(windows) { r"D:\proj\target" } else { "/tmp/proj/target" } }]
            })),
            cargo_home: Some(json!({
                "registry_src_bytes": 10 * MIB,
                "registry_src_disk_bytes": 10 * MIB,
                "git_checkouts_bytes": 0,
                "git_checkouts_disk_bytes": 0,
            })),
            cargo_home_dir: Some(PathBuf::from(if cfg!(windows) {
                r"D:\cargo"
            } else {
                "/tmp/cargo"
            })),
            cargo_target_dir: Some(PathBuf::from(if cfg!(windows) {
                r"D:\proj\target"
            } else {
                "/tmp/proj/target"
            })),
            setup: SetupState {
                shell_target: "powershell",
                shell_profile: None,
                shell_hook_installed: false,
                shell_hook_outdated: false,
                schedule_installed: false,
            },
            cargo_version: Some("cargo 1.90.0 (abc 2025-01-01)".to_owned()),
            mode: Mode::Auto,
            in_place_backend: "windows-wof-lzx",
            in_place_supported: true,
            build_dir_env_set: true,
            rustc_wrapper: Some("sccache".to_owned()),
            cargo_incremental_env: Some("0".to_owned()),
            is_wsl: true,
            is_windows: true,
            now_secs: now,
        };
        let findings = evaluate_findings(&input);
        let ids: Vec<&str> = findings.iter().map(|f| f.id).collect();
        for expected in [
            "debuginfo_bloat",
            "incremental_or_doc_bloat",
            "low_free_space",
            "uncompressed_idle_slots",
            "uncompressed_cargo_home",
            "background_pack_disabled",
            "shell_hook_missing",
            "schedule_missing",
            "background_worker_failed",
            "orphaned_slots",
            "expired_incremental_buckets",
            "budget_or_quarantine_state",
            "incompatible_slots",
            "cargo_too_old",
            "build_dir_override",
            "rustc_wrapper_present",
            "incremental_disabled",
            "wsl_host_volume_unset",
            "windows_defender_exclusion_tip",
        ] {
            assert!(ids.contains(&expected), "missing {expected} in {ids:?}");
        }
        #[cfg(windows)]
        assert!(ids.contains(&"cross_volume_storage"));
    }

    #[test]
    fn incremental_or_doc_bloat_auto_fixable_depends_on_managed_target() {
        let now = 1_800_000_000u64;
        let root_path = if cfg!(windows) {
            r"D:\proj\target"
        } else {
            "/tmp/proj/target"
        };
        let slot_path = if cfg!(windows) {
            "d:/proj/target/"
        } else {
            "/tmp/proj/target/"
        };
        let make_input = |managed_slots: Value, in_place_supported: bool| DoctorInput {
            managed_root: PathBuf::from(if cfg!(windows) {
                r"D:\store\managed-v1"
            } else {
                "/tmp/store/managed-v1"
            }),
            managed: json!({
                "exists": true,
                "policy": { "enabled": true },
                "slots": managed_slots,
            }),
            target: Some(json!({
                "unique_bytes": 200 * MIB,
                "debuginfo_bytes": 0,
                "categories": {
                    "cargo.incremental": { "bytes": 150 * MIB },
                    "cargo.doc": { "bytes": 0 }
                },
                "roots": [{ "path": root_path }]
            })),
            cargo_home: None,
            cargo_home_dir: None,
            cargo_target_dir: None,
            setup: SetupState {
                shell_target: "powershell",
                shell_profile: None,
                shell_hook_installed: true,
                shell_hook_outdated: false,
                schedule_installed: true,
            },
            cargo_version: Some("cargo 1.93.0 (abc 2026-01-01)".to_owned()),
            mode: Mode::Lean,
            in_place_backend: if in_place_supported {
                "windows-wof-lzx"
            } else {
                "none"
            },
            in_place_supported,
            build_dir_env_set: false,
            rustc_wrapper: None,
            cargo_incremental_env: None,
            is_wsl: false,
            is_windows: cfg!(windows),
            now_secs: now,
        };

        let unmanaged = evaluate_findings(&make_input(json!([]), true));
        let f_unmanaged = unmanaged
            .iter()
            .find(|f| f.id == "incremental_or_doc_bloat")
            .unwrap();
        assert!(!f_unmanaged.auto_fixable);
        assert_eq!(
            f_unmanaged.suggested_command.as_deref(),
            Some("dyrust scan --pack --apply")
        );

        let managed = evaluate_findings(&make_input(json!([{ "target_dir": slot_path }]), true));
        let f_managed = managed
            .iter()
            .find(|f| f.id == "incremental_or_doc_bloat")
            .unwrap();
        assert!(f_managed.auto_fixable);
        assert_eq!(
            f_managed.suggested_command.as_deref(),
            Some("dyrust pack --apply")
        );

        let managed_no_inplace =
            evaluate_findings(&make_input(json!([{ "target_dir": slot_path }]), false));
        let f_managed_no_inplace = managed_no_inplace
            .iter()
            .find(|f| f.id == "incremental_or_doc_bloat")
            .unwrap();
        assert!(!f_managed_no_inplace.auto_fixable);
    }

    #[test]
    fn low_free_space_reports_host_free_when_store_free_is_missing() {
        let input = DoctorInput {
            managed_root: PathBuf::from(if cfg!(windows) {
                r"D:\store\managed-v1"
            } else {
                "/tmp/store/managed-v1"
            }),
            managed: json!({
                "exists": true,
                "host_free_bytes": 3 * GIB,
                "policy": { "enabled": true, "min_free_space": 2 * GIB },
                "slots": [],
            }),
            target: None,
            cargo_home: None,
            cargo_home_dir: None,
            cargo_target_dir: None,
            setup: SetupState {
                shell_target: "powershell",
                shell_profile: None,
                shell_hook_installed: true,
                shell_hook_outdated: false,
                schedule_installed: true,
            },
            cargo_version: Some("cargo 1.93.0 (abc 2026-01-01)".to_owned()),
            mode: Mode::Auto,
            in_place_backend: "none",
            in_place_supported: false,
            build_dir_env_set: false,
            rustc_wrapper: None,
            cargo_incremental_env: None,
            is_wsl: true,
            is_windows: false,
            now_secs: 1_800_000_000,
        };
        let findings = evaluate_findings(&input);
        let low = findings.iter().find(|f| f.id == "low_free_space").unwrap();
        assert!(low.message.contains("3.00 GiB"), "{}", low.message);
        assert!(!low.message.contains("0 B"), "{}", low.message);
    }

    #[test]
    fn shell_hook_outdated_warns_when_installed_hook_differs() {
        let input = DoctorInput {
            managed_root: PathBuf::from(if cfg!(windows) {
                r"D:\store\managed-v1"
            } else {
                "/tmp/store/managed-v1"
            }),
            managed: json!({
                "exists": true,
                "policy": { "enabled": true, "background_pack_in_place": true },
                "slots": [],
            }),
            target: None,
            cargo_home: None,
            cargo_home_dir: None,
            cargo_target_dir: None,
            setup: SetupState {
                shell_target: "bash",
                shell_profile: None,
                shell_hook_installed: true,
                shell_hook_outdated: true,
                schedule_installed: true,
            },
            cargo_version: Some("cargo 1.93.0 (abc 2026-01-01)".to_owned()),
            mode: Mode::Auto,
            in_place_backend: "none",
            in_place_supported: false,
            build_dir_env_set: false,
            rustc_wrapper: None,
            cargo_incremental_env: None,
            is_wsl: false,
            is_windows: false,
            now_secs: 1_800_000_000,
        };
        let findings = evaluate_findings(&input);
        assert!(findings.iter().any(|f| f.id == "shell_hook_outdated"));
        assert!(!findings.iter().any(|f| f.id == "shell_hook_missing"));
    }

    #[test]
    fn auto_fixable_reflects_policy_disabled_and_incompatible_slots() {
        let base_input = |policy_enabled: bool, incompat: Value| DoctorInput {
            managed_root: PathBuf::from(if cfg!(windows) {
                r"D:\store\managed-v1"
            } else {
                "/tmp/store/managed-v1"
            }),
            managed: json!({
                "exists": true,
                "policy": { "enabled": policy_enabled, "background_pack": false, "background_pack_in_place": false, "incremental_days": 1 },
                "incompatible_slots": incompat,
                "slots": [{
                    "active": false,
                    "archived": false,
                    "orphaned": true,
                    "target_dir": if cfg!(windows) { r"D:\proj\target" } else { "/tmp/proj/target" },
                    "bytes": 10 * MIB,
                    "disk_bytes": 10 * MIB,
                    "last_used": 0,
                    "unpacked_profiles": ["debug"],
                    "packed_profiles": [],
                }],
            }),
            target: Some(json!({
                "unique_bytes": 200 * MIB,
                "debuginfo_bytes": 0,
                "categories": { "cargo.incremental": { "bytes": 150 * MIB }, "cargo.doc": { "bytes": 0 } },
                "roots": [{ "path": if cfg!(windows) { r"D:\proj\target" } else { "/tmp/proj/target" } }]
            })),
            cargo_home: Some(json!({
                "registry_src_bytes": 10 * MIB,
                "registry_src_disk_bytes": 10 * MIB,
                "git_checkouts_bytes": 0,
                "git_checkouts_disk_bytes": 0,
            })),
            cargo_home_dir: None,
            cargo_target_dir: None,
            setup: SetupState {
                shell_target: "bash",
                shell_profile: None,
                shell_hook_installed: true,
                shell_hook_outdated: false,
                schedule_installed: true,
            },
            cargo_version: Some("cargo 1.93.0 (abc 2026-01-01)".to_owned()),
            mode: Mode::Auto,
            in_place_backend: "windows-wof-lzx",
            in_place_supported: true,
            build_dir_env_set: false,
            rustc_wrapper: None,
            cargo_incremental_env: None,
            is_wsl: false,
            is_windows: false,
            now_secs: 1_800_000_000,
        };

        let disabled = evaluate_findings(&base_input(false, json!([])));
        for id in [
            "incremental_or_doc_bloat",
            "uncompressed_idle_slots",
            "uncompressed_cargo_home",
        ] {
            let f = disabled.iter().find(|f| f.id == id).unwrap();
            assert!(!f.auto_fixable, "{id}");
        }
        assert!(
            disabled
                .iter()
                .find(|f| f.id == "orphaned_slots")
                .unwrap()
                .auto_fixable
        );

        let incompat = evaluate_findings(&base_input(
            true,
            json!([{ "slot": "a", "bytes": 4096 }, { "slot": "b", "bytes": 8192 }]),
        ));
        assert!(
            incompat.iter().all(|f| !f.auto_fixable),
            "expected no auto_fixable findings with incompatible_slots: {incompat:?}"
        );
        let inc_f = incompat
            .iter()
            .find(|f| f.id == "incompatible_slots")
            .unwrap();
        assert_eq!(inc_f.estimated_reclaim_bytes, 12288);
        assert_eq!(
            inc_f.suggested_command.as_deref(),
            Some("dyrust prune --all --apply")
        );
    }

    #[test]
    fn normalize_target_key_strips_verbatim_prefixes_and_uninitialized_bg_not_autofixable() {
        #[cfg(windows)]
        {
            assert_eq!(
                normalize_target_key(r"\\?\D:\Proj\Target\"),
                normalize_target_key("d:/proj/target")
            );
            assert_eq!(
                normalize_target_key(r"\\?\unc\Server\Share\Target\"),
                normalize_target_key(r"\\server\share\target")
            );
        }

        let input = DoctorInput {
            managed_root: PathBuf::from(if cfg!(windows) {
                r"D:\store\managed-v1"
            } else {
                "/tmp/store/managed-v1"
            }),
            managed: json!({
                "exists": false,
                "policy": {
                    "enabled": true,
                    "background_pack": false,
                    "background_pack_in_place": false
                },
                "slots": [],
                "incompatible_slots": []
            }),
            target: None,
            cargo_home: Some(json!({
                "registry_src_bytes": 16 * MIB,
                "registry_src_disk_bytes": 16 * MIB,
                "git_checkouts_bytes": 0,
                "git_checkouts_disk_bytes": 0
            })),
            cargo_home_dir: None,
            cargo_target_dir: None,
            setup: SetupState {
                shell_target: "powershell",
                shell_profile: None,
                shell_hook_installed: true,
                shell_hook_outdated: false,
                schedule_installed: true,
            },
            cargo_version: Some("cargo 1.93.0 (abc 2026-01-01)".to_owned()),
            mode: Mode::Auto,
            in_place_backend: "windows-wof-lzx",
            in_place_supported: true,
            build_dir_env_set: false,
            rustc_wrapper: None,
            cargo_incremental_env: None,
            is_wsl: false,
            is_windows: cfg!(windows),
            now_secs: 1_800_000_000,
        };
        let findings = evaluate_findings(&input);
        let bg = findings
            .iter()
            .find(|f| f.id == "background_pack_disabled")
            .unwrap();
        assert!(!bg.auto_fixable);
        let ch = findings
            .iter()
            .find(|f| f.id == "uncompressed_cargo_home")
            .unwrap();
        assert!(ch.auto_fixable);
    }
}

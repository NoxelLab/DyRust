use crate::fs_util::format_bytes;
use serde_json::Value;
use std::{fmt::Write, path::Path};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReportKind {
    Status,
    Pack,
    Prune,
    Policy,
}

fn format_policy(policy: &Value) -> String {
    if policy["enabled"] != true {
        return "disabled".to_owned();
    }
    let mut parts = Vec::new();
    if let Some(n) = policy["max_size"].as_u64() {
        parts.push(format!("max {}", format_bytes(n)));
    }
    if let Some(n) = policy["min_free_space"].as_u64() {
        parts.push(format!("min free {}", format_bytes(n)));
    }
    if let Some(d) = policy["incremental_days"].as_u64() {
        parts.push(format!("inc {d}d"));
    }
    if let Some(d) = policy["cold_days"].as_u64() {
        parts.push(format!("cold {d}d"));
    }
    if let Some(d) = policy["inactive_days"].as_u64() {
        parts.push(format!("inactive {d}d"));
    }
    if let Some(v) = policy["host_volume"].as_str() {
        parts.push(format!("host {v}"));
    }
    if let Some(n) = policy["pool_max_size"].as_u64() {
        parts.push(format!("pool {}", format_bytes(n)));
    }
    if let Some(n) = policy["hot_max_size"].as_u64() {
        parts.push(format!("hot {}", format_bytes(n)));
    }
    if policy["background_pack_in_place"] == true {
        parts.push("background (in-place)".to_owned());
    } else if policy["background_pack"] == true {
        parts.push("background".to_owned());
    }
    if parts.is_empty() {
        "enabled".to_owned()
    } else {
        format!("enabled ({})", parts.join(", "))
    }
}

fn format_profile_list(val: Option<&Value>) -> String {
    let items: Vec<&str> = val
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if items.is_empty() {
        String::new()
    } else {
        items.join(",")
    }
}

pub(crate) fn render(kind: ReportKind, root: &Path, report: &Value) -> String {
    let mut out = String::new();
    if kind == ReportKind::Status {
        let saved = report["saved_bytes"].as_u64().unwrap_or(0);
        let logical = report["total_logical_bytes"].as_u64().unwrap_or(0);
        if saved > 0 {
            let pct = report["saved_percent"].as_f64().unwrap_or(0.0);
            let stored = report["before_bytes"].as_u64().unwrap_or(0);
            let _ = writeln!(
                out,
                "Saved: {} ({pct:.1}%) — {} logical -> {} stored",
                format_bytes(saved),
                format_bytes(logical),
                format_bytes(stored)
            );
        } else {
            let disk_saved = report["disk_saved_bytes"].as_u64().unwrap_or(0);
            if disk_saved > 0 && logical > 0 {
                let disk = report["before_disk_bytes"].as_u64().unwrap_or(0);
                let pct = ((disk_saved as f64 / logical as f64) * 1000.0).round() / 10.0;
                let _ = writeln!(
                    out,
                    "Saved on disk: {} ({pct:.1}%) — {} logical -> {} on disk",
                    format_bytes(disk_saved),
                    format_bytes(logical),
                    format_bytes(disk)
                );
            }
        }
    }
    let suffix = if report.get("exists") == Some(&Value::Bool(false)) {
        " (not initialized)"
    } else {
        ""
    };
    let _ = writeln!(out, "Managed storage: {}{suffix}", root.display());
    if let Some(prefs) = report.get("settings") {
        let _ = writeln!(
            out,
            "Mode: {} (enabled: {})",
            prefs["mode"].as_str().unwrap_or_default(),
            prefs["enabled"]
        );
    }
    let _ = writeln!(out, "Policy: {}", format_policy(&report["policy"]));
    if report.get("exists") == Some(&Value::Bool(false)) {
        if let Some(free) = report["free_before_bytes"].as_u64() {
            let _ = writeln!(out, "Free: {}", format_bytes(free));
        }
        return out;
    }
    if let Some(slots) = report["slots"].as_array() {
        let before = report["before_bytes"].as_u64().unwrap_or(0);
        let objects = report["objects_bytes"].as_u64().unwrap_or(0);
        let pool_only = report["pool_only_objects_bytes"].as_u64().unwrap_or(0);
        let archive_obj = report["archive_objects_bytes"].as_u64().unwrap_or(0);
        let cas_desc = if pool_only > 0 {
            format!(
                "{} in CAS: {} archived, {} shared pool only",
                format_bytes(objects),
                format_bytes(archive_obj),
                format_bytes(pool_only)
            )
        } else {
            format!("{} in CAS", format_bytes(objects))
        };
        let usage_desc = match report["before_disk_bytes"].as_u64() {
            Some(disk) if disk > 0 && disk < before => {
                format!(
                    "{} ({} on disk, {cas_desc})",
                    format_bytes(before),
                    format_bytes(disk)
                )
            }
            _ => format!("{} ({cas_desc})", format_bytes(before)),
        };
        let _ = writeln!(
            out,
            "Usage: {usage_desc}, free: {}, active builds protected: {}",
            format_bytes(report["free_before_bytes"].as_u64().unwrap_or(0)),
            report["active_excluded"]
        );
        let hot_bytes = report["hot_bytes"].as_u64().unwrap_or(0);
        if hot_bytes > 0 {
            let hot_disk = report["hot_disk_bytes"].as_u64().unwrap_or(hot_bytes);
            let hot_desc = if hot_disk < hot_bytes {
                format!(
                    "{} ({} on disk)",
                    format_bytes(hot_bytes),
                    format_bytes(hot_disk)
                )
            } else {
                format_bytes(hot_bytes)
            };
            let _ = writeln!(out, "Hot shared layer: {hot_desc}");
        }
        if let Some(backend) = report["in_place_backend"]
            .as_str()
            .filter(|b| !b.is_empty() && *b != "none")
        {
            let _ = writeln!(out, "In-place compression backend: {backend}");
        }
        let pool_crates = report["pool_crates"].as_u64().unwrap_or(0);
        if pool_crates > 0 {
            let pool_obj = report["pool_objects_bytes"].as_u64().unwrap_or(0);
            let pool_logical = report["pool_logical_bytes"].as_u64().unwrap_or(0);
            if pool_obj > 0 {
                let _ = writeln!(
                    out,
                    "Shared crate pool: {} crate(s) ({} logical, {} in CAS)",
                    pool_crates,
                    format_bytes(pool_logical),
                    format_bytes(pool_obj)
                );
            } else {
                let _ = writeln!(
                    out,
                    "Shared crate pool: {} crate(s) ({})",
                    pool_crates,
                    format_bytes(pool_logical)
                );
            }
        }
        for slot in slots {
            let mut tags = Vec::new();
            let unpacked = format_profile_list(slot.get("unpacked_profiles"));
            let packed = format_profile_list(slot.get("packed_profiles"));
            if !unpacked.is_empty() {
                tags.push(format!("unpacked=[{unpacked}]"));
            }
            if !packed.is_empty() {
                tags.push(format!("packed=[{packed}]"));
            }
            if slot["active"] == true {
                tags.push("active".to_owned());
            }
            if slot["orphaned"] == true {
                tags.push("orphaned".to_owned());
            }
            let extra = if tags.is_empty() {
                String::new()
            } else {
                format!(" {}", tags.join(" "))
            };
            let bytes = slot["bytes"].as_u64().unwrap_or(0);
            let size_desc = match slot["disk_bytes"].as_u64() {
                Some(disk) if disk > 0 && disk < bytes => {
                    format!("{} ({} on disk)", format_bytes(bytes), format_bytes(disk))
                }
                _ => format_bytes(bytes),
            };
            let _ = writeln!(
                out,
                "  {} [{}] {size_desc}{extra}",
                slot["project"].as_str().unwrap_or_default(),
                slot["slot"].as_str().unwrap_or_default(),
            );
        }
        let actions = report["actions"].as_array().cloned().unwrap_or_default();
        let applied = report["applied"] == true;
        match kind {
            ReportKind::Status | ReportKind::Policy => {}
            ReportKind::Pack => {
                let pack_bytes: u64 = actions
                    .iter()
                    .filter(|a| a["action"] == "pack")
                    .map(|a| a["bytes"].as_u64().unwrap_or(0))
                    .sum();
                let in_place_actions: Vec<&Value> = actions
                    .iter()
                    .filter(|a| a["action"] == "compress_in_place")
                    .collect();
                let in_place_selected: u64 = in_place_actions
                    .iter()
                    .map(|a| a["bytes"].as_u64().unwrap_or(0))
                    .sum();
                let in_place_bytes: u64 = in_place_actions
                    .iter()
                    .map(|a| {
                        a["disk_before_bytes"]
                            .as_u64()
                            .unwrap_or(0)
                            .saturating_sub(a["disk_after_bytes"].as_u64().unwrap_or(0))
                    })
                    .sum();
                let verb = if applied {
                    "Packed"
                } else {
                    "Preview: selected for packing"
                };
                if pack_bytes > 0 || in_place_actions.is_empty() {
                    let _ = writeln!(out, "{verb}: {}", format_bytes(pack_bytes));
                }
                if !in_place_actions.is_empty() {
                    if applied {
                        let _ = writeln!(
                            out,
                            "In-place compressed: {} saved on disk",
                            format_bytes(in_place_bytes)
                        );
                    } else {
                        let _ = writeln!(
                            out,
                            "Preview: selected for in-place compression: {}",
                            format_bytes(in_place_selected)
                        );
                    }
                }
            }
            ReportKind::Prune => {
                let verb = if applied {
                    "Applied"
                } else {
                    "Preview: selected for removal"
                };
                let _ = writeln!(
                    out,
                    "{verb}: {}",
                    format_bytes(report["planned_removal_bytes"].as_u64().unwrap_or(0))
                );
            }
        }
        for action in &actions {
            let _ = writeln!(
                out,
                "  {} {}",
                action["action"].as_str().unwrap_or_default(),
                action["path"].as_str().unwrap_or_default()
            );
        }
    }
    out
}

pub(crate) fn render_cargo_home(info: &Value) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Cargo home: {} ({}, reclaimable: {})",
        info["path"].as_str().unwrap_or_default(),
        format_bytes(info["total_bytes"].as_u64().unwrap_or(0)),
        format_bytes(info["reclaimable_bytes"].as_u64().unwrap_or(0)),
    );
    let _ = writeln!(
        out,
        "  registry cache: {}, src: {}, index: {}",
        format_bytes(info["registry_cache_bytes"].as_u64().unwrap_or(0)),
        format_bytes(info["registry_src_bytes"].as_u64().unwrap_or(0)),
        format_bytes(info["registry_index_bytes"].as_u64().unwrap_or(0)),
    );
    let _ = writeln!(
        out,
        "  git checkouts: {}, db: {}, bin: {}",
        format_bytes(info["git_checkouts_bytes"].as_u64().unwrap_or(0)),
        format_bytes(info["git_db_bytes"].as_u64().unwrap_or(0)),
        format_bytes(info["bin_bytes"].as_u64().unwrap_or(0)),
    );
    out
}

pub(crate) fn render_cargo_cache_prune(report: &Value) -> String {
    let mut out = String::new();
    let verb = if report["applied"] == true {
        "Applied"
    } else {
        "Preview: selected for removal"
    };
    let _ = writeln!(
        out,
        "Cargo cache {verb}: {}",
        format_bytes(report["planned_removal_bytes"].as_u64().unwrap_or(0))
    );
    for action in report["actions"].as_array().into_iter().flatten() {
        let _ = writeln!(
            out,
            "  {} {}",
            action["action"].as_str().unwrap_or_default(),
            action["path"].as_str().unwrap_or_default()
        );
    }
    out
}

pub(crate) fn render_scan(report: &Value) -> String {
    let mut out = String::new();
    let projects = report["projects"].as_array().cloned().unwrap_or_default();
    let _ = writeln!(
        out,
        "Found {} Cargo project(s): {} total ({} adoptable)",
        projects.len(),
        format_bytes(report["total_bytes"].as_u64().unwrap_or(0)),
        format_bytes(report["adoptable_bytes"].as_u64().unwrap_or(0)),
    );
    for p in &projects {
        let profiles = format_profile_list(p.get("profiles"));
        let _ = writeln!(
            out,
            "  {}  {} (adoptable: {}, idle: {}d{})",
            format_bytes(p["total_bytes"].as_u64().unwrap_or(0)),
            p["project"].as_str().unwrap_or_default(),
            format_bytes(p["adoptable_bytes"].as_u64().unwrap_or(0)),
            p["idle_days"].as_u64().unwrap_or(0),
            if profiles.is_empty() {
                String::new()
            } else {
                format!(", profiles: {profiles}")
            }
        );
    }
    if report["pack_requested"] == true {
        let verb = if report["applied"] == true {
            "Adopted"
        } else {
            "Preview: selected for adoption"
        };
        let _ = writeln!(
            out,
            "{verb}: {}",
            format_bytes(report["adopted_bytes"].as_u64().unwrap_or(0))
        );
        for action in report["actions"].as_array().into_iter().flatten() {
            let _ = writeln!(
                out,
                "  {} {}",
                action["action"].as_str().unwrap_or_default(),
                action["project"].as_str().unwrap_or_default()
            );
        }
    }
    let external = report["external_targets"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if !external.is_empty() {
        let _ = writeln!(
            out,
            "External Cargo target(s) detected (not auto-adopted by scan):"
        );
        for item in &external {
            let profiles = format_profile_list(item.get("profiles"));
            let mut details = vec![format!(
                "via {}",
                item["source"].as_str().unwrap_or_default()
            )];
            if let Some(over) = item["overridden_by"].as_str() {
                details.push(format!("overridden by {over}"));
            }
            let mut meta = details.join(", ");
            if !profiles.is_empty() {
                let _ = write!(meta, "; profiles: {profiles}");
            }
            let _ = writeln!(
                out,
                "  {}  {} -> {} ({meta})",
                format_bytes(item["total_bytes"].as_u64().unwrap_or(0)),
                item["project"].as_str().unwrap_or_default(),
                item["target_dir"].as_str().unwrap_or_default(),
            );
        }
        let _ = writeln!(
            out,
            "Hint: run `dyrust status --target-dir <path>` to inspect external targets, or pass Cargo commands through `dyrust` to manage intermediates separately."
        );
    }
    out
}

fn windows_drive_letter(path: &Path) -> Option<char> {
    let text = path.to_string_lossy();
    let trimmed = text.strip_prefix(r"\\?\").unwrap_or(&text);
    let mut chars = trimmed.chars();
    let drive = chars.next()?;
    let colon = chars.next()?;
    if drive.is_ascii_alphabetic() && colon == ':' {
        Some(drive.to_ascii_uppercase())
    } else {
        None
    }
}

pub(crate) fn storage_hints(
    managed_root: &Path,
    free_bytes: Option<u64>,
    min_free_space: Option<u64>,
    env_storage_dir_set: bool,
    cargo_home: Option<&Path>,
    cargo_target_dir: Option<&Path>,
    cargo_target_bytes: Option<u64>,
) -> Vec<String> {
    const LOW_FREE_THRESHOLD: u64 = 20 << 30;
    const LARGE_TARGET_THRESHOLD: u64 = 1 << 30;
    let mut hints = Vec::new();
    if !env_storage_dir_set {
        let low_floor = min_free_space.map_or(LOW_FREE_THRESHOLD, |m| {
            LOW_FREE_THRESHOLD.max(m.saturating_mul(2))
        });
        let low_space = free_bytes.is_some_and(|free| free < low_floor);
        let root_drive = windows_drive_letter(managed_root);
        let other_drive = root_drive.is_some_and(|rd| {
            cargo_home
                .and_then(windows_drive_letter)
                .is_some_and(|d| d != rd)
                || cargo_target_dir
                    .and_then(windows_drive_letter)
                    .is_some_and(|d| d != rd)
        });
        if low_space || other_drive {
            let detail = match free_bytes {
                Some(free) => format!("{}, free {}", managed_root.display(), format_bytes(free)),
                None => managed_root.display().to_string(),
            };
            hints.push(format!(
                "Hint: DYRUST_STORAGE_DIR is not set (using {detail}); set DYRUST_STORAGE_DIR to place managed storage on another drive."
            ));
        }
    }
    if let Some(target_dir) = cargo_target_dir
        && let Some(bytes) = cargo_target_bytes
        && bytes >= LARGE_TARGET_THRESHOLD
    {
        hints.push(format!(
            "Hint: CARGO_TARGET_DIR ({}) holds {} outside DyRust's managed store; inspect with `dyrust status --target-dir {}` or clean stale builds to avoid duplicate storage.",
            target_dir.display(),
            format_bytes(bytes),
            target_dir.display()
        ));
    }
    hints
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn status_omits_preview_and_shows_savings_and_profiles() {
        let report = json!({
            "exists": true,
            "policy": {
                "enabled": true,
                "max_size": 21474836480u64,
                "min_free_space": 2147483648u64,
                "incremental_days": 3,
                "cold_days": 7,
                "inactive_days": 30
            },
            "slots": [{
                "project": "/tmp/demo",
                "slot": "default",
                "bytes": 1024,
                "active": false,
                "archived": false,
                "orphaned": true,
                "unpacked_profiles": ["debug"],
                "packed_profiles": ["release"]
            }],
            "before_bytes": 1024,
            "total_logical_bytes": 4096,
            "saved_bytes": 3072,
            "saved_percent": 75.0,
            "objects_bytes": 0,
            "free_before_bytes": 1048576,
            "active_excluded": 0,
            "applied": false,
            "actions": []
        });
        let text = render(ReportKind::Status, Path::new("/store"), &report);
        assert!(text.contains("Saved: 3.00 KiB (75.0%) — 4.00 KiB logical -> 1.00 KiB stored"));
        assert!(text.contains("enabled (max 20.00 GiB, min free 2.00 GiB"));
        assert!(
            text.contains(
                "/tmp/demo [default] 1.00 KiB unpacked=[debug] packed=[release] orphaned"
            )
        );
        assert!(!text.contains("Preview:"));
        assert!(!text.contains("{\""));
    }

    #[test]
    fn status_renders_uninitialized_store() {
        let report = json!({
            "exists": false,
            "settings": { "mode": "auto", "enabled": true },
            "policy": { "enabled": true, "max_size": 21474836480u64 },
            "free_before_bytes": 2048
        });
        let text = render(ReportKind::Status, Path::new("/store"), &report);
        assert!(text.contains("(not initialized)"));
        assert!(text.contains("Mode: auto (enabled: true)"));
        assert!(text.contains("Free: 2.00 KiB"));
    }

    #[test]
    fn pack_summarizes_pack_bytes() {
        let report = json!({
            "policy": { "enabled": false },
            "slots": [],
            "before_bytes": 4096,
            "objects_bytes": 0,
            "free_before_bytes": 1048576,
            "active_excluded": 0,
            "planned_removal_bytes": 0,
            "applied": false,
            "actions": [{ "action": "pack", "path": "/slot/a", "bytes": 4096 }]
        });
        let text = render(ReportKind::Pack, Path::new("/store"), &report);
        assert!(text.contains("Preview: selected for packing: 4.00 KiB"));
        assert!(!text.contains("removal"));
    }

    #[test]
    fn status_renders_disk_bytes_and_cas_pool_breakdown() {
        let report = json!({
            "exists": true,
            "policy": { "enabled": true },
            "slots": [{
                "project": "/tmp/demo",
                "slot": "default",
                "bytes": 2048,
                "disk_bytes": 1024,
                "active": false,
                "archived": false,
                "orphaned": false,
                "unpacked_profiles": ["debug"],
                "packed_profiles": []
            }],
            "before_bytes": 3072,
            "before_disk_bytes": 2048,
            "total_logical_bytes": 4096,
            "saved_bytes": 1024,
            "saved_percent": 25.0,
            "objects_bytes": 1024,
            "archive_objects_bytes": 256,
            "pool_objects_bytes": 768,
            "pool_only_objects_bytes": 768,
            "pool_crates": 3,
            "pool_logical_bytes": 4096,
            "free_before_bytes": 1048576,
            "active_excluded": 0,
            "applied": false,
            "actions": []
        });
        let text = render(ReportKind::Status, Path::new("/store"), &report);
        assert!(text.contains(
            "Usage: 3.00 KiB (2.00 KiB on disk, 1.00 KiB in CAS: 256 B archived, 768 B shared pool only)"
        ));
        assert!(text.contains("Shared crate pool: 3 crate(s) (4.00 KiB logical, 768 B in CAS)"));
        assert!(text.contains("/tmp/demo [default] 2.00 KiB (1.00 KiB on disk) unpacked=[debug]"));
    }

    #[test]
    fn render_scan_lists_external_targets_when_present() {
        let report = json!({
            "projects": [],
            "total_bytes": 0,
            "adoptable_bytes": 0,
            "adopted_bytes": 0,
            "applied": false,
            "pack_requested": false,
            "actions": [],
            "external_targets": [{
                "project": "C:\\work\\app",
                "target_dir": "D:\\rust\\target",
                "source": "CARGO_TARGET_DIR",
                "overridden_by": null,
                "total_bytes": 4096,
                "adoptable_bytes": 2048,
                "profiles": ["debug"]
            }, {
                "project": "C:\\work\\app",
                "target_dir": "D:\\rust\\app\\target",
                "source": ".cargo/config.toml",
                "overridden_by": "CARGO_TARGET_DIR",
                "total_bytes": 2048,
                "adoptable_bytes": 1024,
                "profiles": ["release"]
            }]
        });
        let text = render_scan(&report);
        assert!(text.contains("External Cargo target(s) detected (not auto-adopted by scan):"));
        assert!(text.contains(
            "4.00 KiB  C:\\work\\app -> D:\\rust\\target (via CARGO_TARGET_DIR; profiles: debug)"
        ));
        assert!(text.contains("overridden by CARGO_TARGET_DIR"));
        assert!(text.contains("dyrust status --target-dir <path>"));
    }

    #[test]
    fn storage_hints_detects_other_drive_low_space_and_large_target() {
        let hints = storage_hints(
            Path::new(r"C:\Users\dev\.dyrust\storage\managed-v1"),
            Some(15 << 30),
            Some(5 << 30),
            false,
            Some(Path::new(r"D:\rust\.cargo")),
            Some(Path::new(r"D:\rust\target")),
            Some(10 << 30),
        );
        assert_eq!(hints.len(), 2);
        assert!(hints[0].contains("DYRUST_STORAGE_DIR is not set"));
        assert!(hints[1].contains("CARGO_TARGET_DIR"));

        let quiet = storage_hints(
            Path::new(r"D:\rust\.dyrust\managed-v1"),
            Some(80 << 30),
            Some(5 << 30),
            true,
            Some(Path::new(r"D:\rust\.cargo")),
            Some(Path::new(r"D:\rust\target")),
            Some(512 << 20),
        );
        assert!(quiet.is_empty());
    }

    #[test]
    fn pack_in_place_preview_and_zero_savings_render_accurately() {
        let preview = json!({
            "policy": { "enabled": true },
            "slots": [],
            "before_bytes": 4096,
            "objects_bytes": 0,
            "free_before_bytes": 1048576,
            "active_excluded": 0,
            "applied": false,
            "actions": [{ "action": "compress_in_place", "path": "/slot/a", "bytes": 4096 }]
        });
        let preview_text = render(ReportKind::Pack, Path::new("/store"), &preview);
        assert!(preview_text.contains("Preview: selected for in-place compression: 4.00 KiB"));
        assert!(!preview_text.contains("Packed:"));
        assert!(!preview_text.contains("selected for packing:"));

        let zero_saved = json!({
            "policy": { "enabled": true },
            "slots": [],
            "before_bytes": 4096,
            "objects_bytes": 0,
            "free_before_bytes": 1048576,
            "active_excluded": 0,
            "applied": true,
            "actions": [{
                "action": "compress_in_place",
                "path": "/slot/a",
                "bytes": 4096,
                "disk_before_bytes": 4096,
                "disk_after_bytes": 4096
            }]
        });
        let applied_text = render(ReportKind::Pack, Path::new("/store"), &zero_saved);
        assert!(applied_text.contains("In-place compressed: 0 B saved on disk"));
        assert!(!applied_text.contains("Packed: 0 B"));
    }

    #[test]
    fn status_renders_disk_savings_when_in_place_compressed() {
        let report = json!({
            "exists": true,
            "policy": { "enabled": true },
            "slots": [],
            "before_bytes": 4096,
            "before_disk_bytes": 1024,
            "total_logical_bytes": 4096,
            "saved_bytes": 0,
            "disk_saved_bytes": 3072,
            "saved_percent": 0.0,
            "objects_bytes": 0,
            "free_before_bytes": 1048576,
            "active_excluded": 0,
            "applied": false,
            "actions": []
        });
        let text = render(ReportKind::Status, Path::new("/store"), &report);
        assert!(
            text.contains("Saved on disk: 3.00 KiB (75.0%) — 4.00 KiB logical -> 1.00 KiB on disk"),
            "{text}"
        );
    }

    #[test]
    fn policy_renders_hot_max_size_and_background_in_place() {
        let policy = json!({
            "enabled": true,
            "hot_max_size": 64 << 20,
            "background_pack_in_place": true
        });
        let text = format_policy(&policy);
        assert!(text.contains("hot 64.00 MiB"), "{text}");
        assert!(text.contains("background (in-place)"), "{text}");
    }
}

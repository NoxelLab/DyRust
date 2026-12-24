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
    if policy["background_pack"] == true {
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
        if saved > 0 {
            let pct = report["saved_percent"].as_f64().unwrap_or(0.0);
            let logical = report["total_logical_bytes"].as_u64().unwrap_or(0);
            let stored = report["before_bytes"].as_u64().unwrap_or(0);
            let _ = writeln!(
                out,
                "Saved: {} ({pct:.1}%) — {} logical -> {} stored",
                format_bytes(saved),
                format_bytes(logical),
                format_bytes(stored)
            );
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
        let _ = writeln!(
            out,
            "Usage: {} ({} in CAS), free: {}, active builds protected: {}",
            format_bytes(report["before_bytes"].as_u64().unwrap_or(0)),
            format_bytes(report["objects_bytes"].as_u64().unwrap_or(0)),
            format_bytes(report["free_before_bytes"].as_u64().unwrap_or(0)),
            report["active_excluded"]
        );
        let pool_crates = report["pool_crates"].as_u64().unwrap_or(0);
        if pool_crates > 0 {
            let _ = writeln!(
                out,
                "Shared crate pool: {} crate(s) ({})",
                pool_crates,
                format_bytes(report["pool_logical_bytes"].as_u64().unwrap_or(0))
            );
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
            let _ = writeln!(
                out,
                "  {} [{}] {}{extra}",
                slot["project"].as_str().unwrap_or_default(),
                slot["slot"].as_str().unwrap_or_default(),
                format_bytes(slot["bytes"].as_u64().unwrap_or(0)),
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
                let verb = if applied {
                    "Packed"
                } else {
                    "Preview: selected for packing"
                };
                let _ = writeln!(out, "{verb}: {}", format_bytes(pack_bytes));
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
    out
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
}

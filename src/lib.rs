mod adopt;
mod auto;
mod blob;
mod cargo_home;
mod display;
mod fs_util;
mod hot;
mod layout;
mod lease;
mod lockfile;
mod metadata;
mod os_compress;
mod pack;
mod policy;
mod pool;
mod scan;
mod seed;
mod settings;
mod setup;
mod store;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    ffi::OsString,
    path::PathBuf,
    process::{Command, ExitCode},
};

#[derive(Parser)]
#[command(
    name = "dyrust",
    version,
    about = "Inspect Cargo disk usage and compress idle build artifacts",
    after_help = "Run `dyrust status` for a read-only report or `dyrust scan <dir>` to discover existing targets.\nPass Cargo commands directly (for example `dyrust test` or `dyrust build`) to manage intermediate files and restore them automatically."
)]
struct Cli {
    #[command(subcommand)]
    command: CommandKind,
}

#[derive(Subcommand, Debug)]
enum CommandKind {
    /// Inspect Cargo target usage, Cargo home caches, and managed storage without modifying files
    Status {
        /// Explicit target directories, repeatable. Defaults to Cargo metadata
        #[arg(long = "target-dir", conflicts_with = "manifest_path")]
        targets: Vec<PathBuf>,
        #[arg(long)]
        manifest_path: Option<PathBuf>,
        /// Hash same-sized files to report duplicate content
        #[arg(long)]
        duplicates: bool,
        #[arg(long, default_value_t = 15)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Discover Cargo projects and optionally adopt idle intermediate directories
    Scan {
        /// Directories to scan (defaults to current directory)
        paths: Vec<PathBuf>,
        #[arg(long, default_value_t = 6)]
        max_depth: usize,
        /// Adopt and compress idle intermediate directories while keeping final binaries
        #[arg(long)]
        pack: bool,
        #[arg(long, default_value_t = 0)]
        min_age_days: u64,
        #[arg(long, conflicts_with = "apply", requires = "pack")]
        dry_run: bool,
        #[arg(long, requires = "pack")]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
    /// Preview compression of idle managed targets. Pass --apply to pack
    Pack {
        #[arg(long, default_value_t = 0)]
        min_age_days: u64,
        /// Pack only cold buckets (incremental caches and doc outputs)
        #[arg(long, conflicts_with = "in_place")]
        cold_only: bool,
        /// Compress idle managed targets in place using OS transparent compression (zero-copy restore)
        #[arg(long, conflicts_with = "cold_only")]
        in_place: bool,
        /// Prefer faster OS transparent compression algorithm (XPRESS16K on Windows NTFS)
        #[arg(long, requires = "in_place")]
        in_place_fast: bool,
        /// Also compress idle final Cargo target directories referenced by managed slots
        #[arg(long, requires = "in_place")]
        include_target: bool,
        /// Spawn a detached low-priority worker instead of waiting for packing to finish
        #[arg(long, requires = "apply")]
        background: bool,
        #[arg(long, hide = true)]
        slot_id: Option<String>,
        /// Exit without creating or changing storage when management is disabled
        #[arg(long, hide = true)]
        if_enabled: bool,
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
    /// Preview eviction of managed outputs. Pass --apply to remove
    Prune {
        #[command(flatten)]
        limits: Limits,
        /// Select all idle managed targets regardless of configured policy ages
        #[arg(
            long,
            conflicts_with_all = [
                "max_size",
                "min_free_space",
                "inactive_days",
                "incremental_days",
                "cold_days",
                "host_volume",
                "pool_max_size",
                "hot_max_size",
            ]
        )]
        all: bool,
        /// Also clean regenerable CARGO_HOME caches (registry/cache, registry/src, git/checkouts)
        #[arg(long)]
        cargo_cache: bool,
        /// Exit without creating or changing storage when management is disabled
        #[arg(long)]
        if_enabled: bool,
        #[arg(long, hide = true)]
        protect_slot: Option<String>,
        #[arg(long, hide = true)]
        storage_dir: Option<PathBuf>,
        #[arg(long, conflicts_with = "apply")]
        dry_run: bool,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show, save, disable, or reset the managed storage policy
    Policy {
        #[command(flatten)]
        limits: Limits,
        /// Run post-test packing and non-urgent maintenance in a detached worker
        #[arg(long, conflicts_with_all = ["sync_pack", "background_pack_in_place"])]
        background_pack: bool,
        /// Run in-place OS transparent compression in a detached worker after builds/tests
        #[arg(long, conflicts_with_all = ["sync_pack", "background_pack"])]
        background_pack_in_place: bool,
        /// Run post-test packing synchronously before Cargo exits
        #[arg(long, conflicts_with_all = ["background_pack", "background_pack_in_place"])]
        sync_pack: bool,
        /// Disable automatic maintenance without removing artifacts
        #[arg(
            long,
            conflicts_with_all = [
                "reset",
                "background_pack",
                "background_pack_in_place",
                "sync_pack",
                "max_size",
                "min_free_space",
                "inactive_days",
                "incremental_days",
                "cold_days",
                "host_volume",
                "pool_max_size",
                "hot_max_size",
            ]
        )]
        disable: bool,
        /// Remove saved policy.json and revert to built-in defaults
        #[arg(
            long,
            conflicts_with_all = [
                "disable",
                "background_pack",
                "background_pack_in_place",
                "sync_pack",
                "max_size",
                "min_free_space",
                "inactive_days",
                "incremental_days",
                "cold_days",
                "host_volume",
                "pool_max_size",
                "hot_max_size",
            ]
        )]
        reset: bool,
        #[arg(long)]
        json: bool,
    },
    /// Print or install shell hook, rust-analyzer settings, or scheduled maintenance
    Setup {
        #[arg(value_parser = ["powershell", "bash", "zsh", "fish", "nushell", "ide", "schedule"])]
        target: String,
        #[arg(long, conflicts_with = "uninstall")]
        install: bool,
        #[arg(long, conflicts_with = "install")]
        uninstall: bool,
        #[arg(long)]
        path: Option<PathBuf>,
    },
}

#[derive(clap::Args, Debug)]
pub(crate) struct Limits {
    #[arg(long, value_parser = parse_bytes)]
    pub(crate) max_size: Option<u64>,
    #[arg(long, value_parser = parse_bytes)]
    pub(crate) min_free_space: Option<u64>,
    /// Expire entire managed targets unused for this many days
    #[arg(long)]
    pub(crate) inactive_days: Option<u64>,
    /// Retire incremental state before evicting the complete build
    #[arg(long)]
    pub(crate) incremental_days: Option<u64>,
    /// Compress idle targets after this many days
    #[arg(long)]
    pub(crate) cold_days: Option<u64>,
    /// Also check this host volume before a build (for example /mnt/g in WSL)
    #[arg(long)]
    pub(crate) host_volume: Option<PathBuf>,
    /// Cap the shared cross-project crate pool size (0 disables harvesting)
    #[arg(long, value_parser = parse_bytes)]
    pub(crate) pool_max_size: Option<u64>,
    /// Cap the hot shared artifact layer size (0 disables hot-layer promotion)
    #[arg(long, value_parser = parse_bytes)]
    pub(crate) hot_max_size: Option<u64>,
}

impl Limits {
    pub(crate) fn any_retention_limit_set(&self) -> bool {
        self.max_size.is_some()
            || self.min_free_space.is_some()
            || self.inactive_days.is_some()
            || self.incremental_days.is_some()
            || self.cold_days.is_some()
    }

    pub(crate) fn any_limit_set(&self) -> bool {
        self.any_retention_limit_set()
            || self.pool_max_size.is_some()
            || self.hot_max_size.is_some()
            || self.host_volume.is_some()
    }
}

fn parse_bytes(s: &str) -> Result<u64> {
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    let units = match s[n..].to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "kib" => 1 << 10,
        "mib" => 1 << 20,
        "gib" => 1 << 30,
        "tib" => 1 << 40,
        "kb" => 1000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        _ => bail!("use bytes, KiB, MiB, GiB, TiB, KB, MB or GB"),
    };
    s[..n]
        .parse::<u64>()?
        .checked_mul(units)
        .context("size overflow")
}

pub(crate) fn ci_env_active() -> bool {
    std::env::var("CI").ok().is_some_and(|v| {
        let s = v.trim().to_ascii_lowercase();
        !s.is_empty() && !matches!(s.as_str(), "0" | "false" | "no" | "off")
    })
}

fn inspect_target(
    mut paths: Vec<PathBuf>,
    manifest_path: Option<PathBuf>,
    duplicates: bool,
    limit: usize,
) -> Result<Option<Value>> {
    if paths.is_empty() {
        let explicit_manifest = manifest_path.is_some();
        let mut cmd = Command::new("cargo");
        cmd.args(["metadata", "--no-deps", "--frozen", "--format-version=1"]);
        if let Some(p) = manifest_path {
            cmd.arg("--manifest-path").arg(p);
        }
        let out = cmd.output()?;
        if !out.status.success() {
            ensure!(
                !explicit_manifest,
                "cargo metadata failed, specify --target-dir explicitly: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            return Ok(None);
        }
        let data: Value = serde_json::from_slice(&out.stdout)?;
        paths.push(PathBuf::from(
            data["target_directory"]
                .as_str()
                .context("missing Cargo target")?,
        ));
        if let Some(p) = data["build_directory"].as_str() {
            paths.push(p.into());
        }
        paths = paths
            .into_iter()
            .map(|p| fs_util::strip_trailing_sep(&p))
            .filter(|p| fs_util::is_plain_dir(p))
            .map(|p| p.canonicalize().unwrap_or(p))
            .collect();
    }
    paths.sort();
    paths.dedup();
    let mut report = scan::analyze(&paths, duplicates, limit)?;
    for (root, path) in report["roots"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .zip(&paths)
    {
        if let Ok(available) = fs_util::available_space(path) {
            root["available_bytes"] = json!(available);
        }
    }
    Ok(Some(report))
}

fn is_cargo_subcommand(arg: &std::ffi::OsStr) -> bool {
    let text = arg.to_string_lossy();
    text.starts_with('+') || auto::is_managed_cargo_subcommand(text.as_ref())
}

fn execute(command: CommandKind) -> Result<i32> {
    match command {
        CommandKind::Setup {
            target,
            install,
            uninstall,
            path,
        } => setup::run(&target, install, uninstall, path),
        CommandKind::Scan {
            paths,
            max_depth,
            pack,
            min_age_days,
            apply,
            json,
            ..
        } => adopt::run_scan(paths, max_depth, pack, min_age_days, apply, json),
        CommandKind::Status {
            targets,
            manifest_path,
            duplicates,
            limit,
            json,
        } => {
            let settings = settings::Settings::load()?;
            let target_report = inspect_target(targets, manifest_path, duplicates, limit)?;
            let cargo_info = cargo_home::inspect()?;
            let managed = store::inspect_readonly(&settings)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "target": target_report,
                        "cargo_home": cargo_info,
                        "managed": managed,
                    }))?
                );
            } else {
                if let Some(report) = &target_report {
                    println!("{}", scan::display(report));
                }
                if let Some(info) = &cargo_info {
                    println!("{}", display::render_cargo_home(info));
                }
                let root = PathBuf::from(managed["root"].as_str().unwrap_or_default());
                print!(
                    "{}",
                    display::render(display::ReportKind::Status, &root, &managed)
                );
                let env_storage_set =
                    std::env::var_os("DYRUST_STORAGE_DIR").is_some_and(|v| !v.is_empty());
                let cargo_target_dir = std::env::var_os("CARGO_TARGET_DIR")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from);
                let cargo_target_bytes = cargo_target_dir.as_deref().and_then(|td| {
                    let needle = fs_util::strip_trailing_sep(td)
                        .canonicalize()
                        .unwrap_or_else(|_| fs_util::strip_trailing_sep(td));
                    target_report
                        .as_ref()?
                        .get("roots")?
                        .as_array()?
                        .iter()
                        .find(|r| {
                            r["path"].as_str().is_some_and(|p| {
                                let rp = std::path::Path::new(p);
                                rp == needle || rp.canonicalize().ok().as_deref() == Some(&needle)
                            })
                        })
                        .and_then(|r| r["totals"]["bytes"].as_u64())
                });
                let home = cargo_home::cargo_home_dir();
                for hint in display::storage_hints(
                    &root,
                    managed["free_before_bytes"].as_u64(),
                    managed["policy"]["min_free_space"].as_u64(),
                    env_storage_set,
                    home.as_deref(),
                    cargo_target_dir.as_deref(),
                    cargo_target_bytes,
                ) {
                    println!("{hint}");
                }
            }
            Ok(0)
        }
        other => store::execute(other),
    }
}

fn exit_code_from_status(code: i32) -> ExitCode {
    if code == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(u8::try_from(code).unwrap_or(1))
    }
}

fn finish(result: Result<i32>, json: bool) -> ExitCode {
    match result {
        Ok(code) => exit_code_from_status(code),
        Err(err) => {
            if json {
                println!(
                    "{}",
                    json!({
                        "ok": false,
                        "exit_code": 1,
                        "error": format!("{err:#}")
                    })
                );
            } else {
                eprintln!("dyrust: {err:#}");
            }
            ExitCode::FAILURE
        }
    }
}

pub fn run() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    if let Some(first) = args.get(1) {
        if first == "cargo" {
            return finish(auto::cargo(args[2..].to_vec()), false);
        }
        if is_cargo_subcommand(first) || auto::parse_cargo_invocation(&args[1..]).is_some() {
            return finish(auto::cargo(args[1..].to_vec()), false);
        }
    }
    let json = args
        .iter()
        .take_while(|a| *a != "--")
        .any(|a| a == "--json");
    finish(execute(Cli::parse_from(args).command), json)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_parser() {
        assert_eq!(parse_bytes("2GiB").unwrap(), 2 << 30);
        assert_eq!(parse_bytes("2GB").unwrap(), 2_000_000_000);
        for s in ["", "-1", "1.5", "18446744073709551615TiB", "1x"] {
            assert!(parse_bytes(s).is_err());
        }
    }

    #[test]
    fn exit_code_preserves_nonzero_out_of_range_values() {
        assert_eq!(exit_code_from_status(0), ExitCode::SUCCESS);
        assert_eq!(exit_code_from_status(101), ExitCode::from(101));
        assert_eq!(exit_code_from_status(256), ExitCode::from(1));
        assert_eq!(exit_code_from_status(-1), ExitCode::from(1));
    }

    #[test]
    fn recognizes_cargo_passthrough_subcommands() {
        for sub in auto::CARGO_SUBCOMMANDS {
            assert!(is_cargo_subcommand(std::ffi::OsStr::new(sub)));
        }
        assert!(is_cargo_subcommand(std::ffi::OsStr::new("+stable")));
        for sub in [
            "status",
            "scan",
            "pack",
            "prune",
            "policy",
            "setup",
            "--help",
            "--version",
        ] {
            assert!(!is_cargo_subcommand(std::ffi::OsStr::new(sub)));
        }
    }

    #[test]
    fn prune_rejects_policy_only_packing_flags() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        assert!(Cli::try_parse_from(["dyrust", "prune", "--background-pack"]).is_err());
        assert!(Cli::try_parse_from(["dyrust", "prune", "--sync-pack"]).is_err());
        assert!(Cli::try_parse_from(["dyrust", "policy", "--background-pack"]).is_ok());
        assert!(Cli::try_parse_from(["dyrust", "policy", "--sync-pack"]).is_ok());
        assert!(Cli::try_parse_from(["dyrust", "scan", "--apply"]).is_err());
        assert!(
            Cli::try_parse_from(["dyrust", "policy", "--disable", "--max-size", "1GiB"]).is_err()
        );
        assert!(Cli::try_parse_from(["dyrust", "policy", "--reset", "--background-pack"]).is_err());
        assert!(Cli::try_parse_from(["dyrust", "prune", "--all", "--max-size", "1GiB"]).is_err());
        assert!(Cli::try_parse_from(["dyrust", "prune", "--all", "--hot-max-size", "0"]).is_err());
        assert!(Cli::try_parse_from(["dyrust", "policy", "--hot-max-size", "64MiB"]).is_ok());
        assert!(Cli::try_parse_from(["dyrust", "policy", "--background-pack-in-place"]).is_ok());
        assert!(
            Cli::try_parse_from([
                "dyrust",
                "policy",
                "--background-pack",
                "--background-pack-in-place"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "dyrust",
                "policy",
                "--sync-pack",
                "--background-pack-in-place"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from(["dyrust", "policy", "--disable", "--hot-max-size", "0"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["dyrust", "policy", "--reset", "--background-pack-in-place"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["dyrust", "pack", "--in-place-fast"]).is_err());
        assert!(Cli::try_parse_from(["dyrust", "pack", "--include-target"]).is_err());
        assert!(
            Cli::try_parse_from([
                "dyrust",
                "pack",
                "--in-place",
                "--in-place-fast",
                "--include-target",
                "--apply"
            ])
            .is_ok()
        );
    }
}

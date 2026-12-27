use crate::{
    fs_util::canonical_path_string, lease::Lease, pack::RestoreFilter, settings, store::Store,
};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    collections::HashSet,
    ffi::OsString,
    io::Write,
    path::Path,
    process::{Command, ExitStatus},
    time::{Duration, Instant},
};

pub(crate) const CARGO_SUBCOMMANDS: &[&str] = &[
    "build", "check", "test", "run", "clippy", "bench", "doc", "clean", "nextest", "hack",
    "zigbuild", "miri", "expand",
];

pub(crate) fn is_managed_cargo_subcommand(op: &str) -> bool {
    CARGO_SUBCOMMANDS.contains(&op)
}

#[derive(Debug)]
pub(crate) struct Busy;

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "managed slot active or interrupted; retry later or set another DYRUST_STORAGE_SLOT",
        )
    }
}

impl std::error::Error for Busy {}

#[cfg(windows)]
pub(crate) fn process_gone(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_INVALID_PARAMETER, GetLastError, WAIT_OBJECT_0},
        System::Threading::{OpenProcess, WaitForSingleObject},
    };
    // SAFETY: SYNCHRONIZE requests wait permission only; handle is closed before returning.
    unsafe {
        let h = OpenProcess(0x0010_0000, 0, pid);
        if h.is_null() {
            return GetLastError() == ERROR_INVALID_PARAMETER;
        }
        let ended = WaitForSingleObject(h, 0) == WAIT_OBJECT_0;
        CloseHandle(h);
        ended
    }
}

#[cfg(unix)]
pub(crate) fn process_gone(pid: u32) -> bool {
    let Ok(p) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: signal 0 only checks process existence.
    let rc = unsafe { libc::kill(p, 0) };
    rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

pub(crate) struct ParsedCargoCmd {
    pub toolchain: Option<OsString>,
    pub op: String,
    pub rest: Vec<OsString>,
}

pub(crate) fn parse_cargo_invocation(args: &[OsString]) -> Option<ParsedCargoCmd> {
    let mut iter = args.iter();
    let mut toolchain = None;
    let mut next = iter.next()?;
    if next.to_string_lossy().starts_with('+') {
        toolchain = Some(next.to_owned());
        next = iter.next()?;
    }
    loop {
        let s = next.to_string_lossy();
        if matches!(
            s.as_ref(),
            "--locked" | "--frozen" | "--offline" | "-q" | "--quiet" | "-v" | "-vv" | "--verbose"
        ) || s.starts_with("--color=")
        {
            next = iter.next()?;
            continue;
        }
        if s == "--color" {
            let _ = iter.next()?;
            next = iter.next()?;
            continue;
        }
        if matches!(
            s.split('=').next(),
            Some("--config" | "-C" | "-Z" | "-h" | "--help" | "-V" | "--version")
        ) || (s.starts_with("-C") && s.len() > 2 && !s.starts_with("--"))
            || (s.starts_with("-Z") && s.len() > 2 && !s.starts_with("--"))
        {
            return None;
        }
        break;
    }
    let op = next.to_str()?;
    if !is_managed_cargo_subcommand(op) {
        return None;
    }
    Some(ParsedCargoCmd {
        toolchain,
        op: op.to_owned(),
        rest: iter.cloned().collect(),
    })
}

fn test_intermediates(cmd: &Command) -> bool {
    let raw: Vec<OsString> = cmd.get_args().map(ToOwned::to_owned).collect();
    let Some(parsed) = parse_cargo_invocation(&raw) else {
        return false;
    };
    if parsed.op != "test" {
        return false;
    }
    !parsed
        .rest
        .iter()
        .take_while(|arg| *arg != "--")
        .any(|arg| {
            matches!(
                arg.to_string_lossy().split('=').next(),
                Some(
                    "--no-run" | "--message-format" | "--unit-graph" | "--build-plan" | "--timings"
                )
            )
        })
}

fn short_release_flag(arg: &str, is_nextest: bool) -> bool {
    let Some(cluster) = arg.strip_prefix('-').filter(|s| !s.starts_with('-')) else {
        return false;
    };
    for ch in cluster.chars() {
        match ch {
            'r' => return true,
            'P' | 'E' if is_nextest => return false,
            'p' | 'F' | 'j' | 'C' | 'Z' => return false,
            _ => {}
        }
    }
    false
}

fn short_cluster_bypass(arg: &str, is_clean: bool, is_nextest: bool) -> bool {
    let Some(cluster) = arg.strip_prefix('-').filter(|s| !s.starts_with('-')) else {
        return false;
    };
    for ch in cluster.chars() {
        match ch {
            'h' | 'V' | 'C' | 'Z' => return true,
            'n' if is_clean => return true,
            'P' | 'E' if is_nextest => return false,
            'p' | 'F' | 'j' => return false,
            _ => {}
        }
    }
    false
}

fn lean_candidate(cmd: &Command) -> bool {
    let raw: Vec<OsString> = cmd.get_args().map(ToOwned::to_owned).collect();
    let Some(parsed) = parse_cargo_invocation(&raw) else {
        return false;
    };
    if parsed.op != "test" {
        return false;
    }
    test_intermediates(cmd)
        && !parsed.rest.iter().take_while(|a| *a != "--").any(|arg| {
            let arg = arg.to_string_lossy();
            matches!(arg.split('=').next(), Some("--release" | "--profile"))
                || short_release_flag(&arg, false)
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CleanAction {
    None,
    Full,
    DropMatching,
}

fn incremental_disabled(cmd: &Command) -> bool {
    let mut override_val = None;
    for (k, v) in cmd.get_envs() {
        if k == "CARGO_INCREMENTAL" {
            override_val = Some(v);
        }
    }
    if let Some(val) = override_val {
        return val.is_some_and(|v| v == "0");
    }
    std::env::var_os("CARGO_INCREMENTAL").is_some_and(|v| v == "0")
}

pub(crate) fn requested_restore(cmd: &Command) -> (RestoreFilter, CleanAction) {
    let raw: Vec<OsString> = cmd.get_args().map(ToOwned::to_owned).collect();
    let (op, rest) = match parse_cargo_invocation(&raw) {
        Some(parsed) => (parsed.op, parsed.rest),
        None => return (RestoreFilter::All, CleanAction::None),
    };
    let mut args = rest.into_iter();
    let is_clean = op == "clean";
    let is_nextest = op == "nextest";
    let mut profile: Option<String> = match op.as_str() {
        "bench" => Some("release".to_owned()),
        "clean" | "doc" => None,
        _ => Some("debug".to_owned()),
    };
    let mut target_triples: Vec<String> = Vec::new();
    let mut include_doc = op == "doc";
    let mut clean_scoped = false;
    let mut has_package = false;

    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        let s = arg.to_string_lossy();
        if s == "--release" {
            profile = Some("release".to_owned());
            clean_scoped = true;
        } else if is_nextest && let Some(val) = s.strip_prefix("--cargo-profile=") {
            profile = Some(normalize_profile(val));
        } else if is_nextest && s == "--cargo-profile" {
            if let Some(val) = args.next() {
                profile = Some(normalize_profile(&val.to_string_lossy()));
            }
        } else if let Some(val) = s.strip_prefix("--profile=") {
            if !is_nextest {
                profile = Some(normalize_profile(val));
                clean_scoped = true;
            }
        } else if s == "--profile" {
            if let Some(val) = args.next()
                && !is_nextest
            {
                profile = Some(normalize_profile(&val.to_string_lossy()));
                clean_scoped = true;
            }
        } else if let Some(val) = s.strip_prefix("--target=") {
            let t = normalize_target_triple(&op, val);
            if !target_triples.contains(&t) {
                target_triples.push(t);
            }
            clean_scoped = true;
        } else if s == "--target" {
            if let Some(val) = args.next() {
                let t = normalize_target_triple(&op, &val.to_string_lossy());
                if !target_triples.contains(&t) {
                    target_triples.push(t);
                }
                clean_scoped = true;
            }
        } else if s == "--doc" && is_clean {
            include_doc = true;
            clean_scoped = true;
        } else if s == "--package" || s.starts_with("--package=") || s == "--workspace" {
            if s == "--package" {
                let _ = args.next();
            }
            clean_scoped = true;
            has_package = true;
        } else if let Some(cluster) = s.strip_prefix('-').filter(|c| !c.starts_with('-')) {
            let mut chars = cluster.chars();
            while let Some(ch) = chars.next() {
                match ch {
                    'r' if !is_nextest => {
                        profile = Some("release".to_owned());
                        clean_scoped = true;
                    }
                    'p' => {
                        clean_scoped = true;
                        has_package = true;
                        if chars.as_str().is_empty() {
                            let _ = args.next();
                        }
                        break;
                    }
                    'P' | 'E' if is_nextest => {
                        if chars.as_str().is_empty() {
                            let _ = args.next();
                        }
                        break;
                    }
                    'F' | 'j' | 'C' | 'Z' => {
                        if chars.as_str().is_empty() {
                            let _ = args.next();
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    if is_clean {
        if !clean_scoped {
            return (RestoreFilter::All, CleanAction::Full);
        }
        if include_doc {
            profile = None;
        }
        if has_package && profile.is_none() && !include_doc && target_triples.is_empty() {
            return (RestoreFilter::All, CleanAction::None);
        }
    }
    if op == "doc" && profile.is_none() {
        profile = Some("debug".to_owned());
    }
    let include_incremental = (is_clean || (op != "doc" && !incremental_disabled(cmd)))
        && !(is_clean && include_doc && profile.is_none());
    let include_debuginfo = !matches!(
        op.as_str(),
        "check" | "clippy" | "doc" | "metadata" | "tree"
    );
    let action = if is_clean && !has_package {
        CleanAction::DropMatching
    } else {
        CleanAction::None
    };
    (
        RestoreFilter::Profiles {
            profile,
            target_triples,
            include_doc,
            include_incremental,
            include_debuginfo,
            include_host_for_targets: !is_clean,
        },
        action,
    )
}

fn normalize_target_triple(op: &str, raw: &str) -> String {
    if op == "zigbuild"
        && let Some((triple, suffix)) = raw.split_once('.')
        && !triple.is_empty()
        && !suffix.is_empty()
        && suffix.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return triple.to_owned();
    }
    raw.to_owned()
}

fn normalize_profile(raw: &str) -> String {
    match raw {
        "dev" | "test" => "debug".to_owned(),
        "bench" => "release".to_owned(),
        other => other.to_owned(),
    }
}

fn lean_override_env_set(cmd: &Command) -> bool {
    [
        "CARGO_PROFILE_DEV_DEBUG",
        "CARGO_PROFILE_TEST_DEBUG",
        "CARGO_PROFILE_DEV_STRIP",
        "CARGO_PROFILE_TEST_STRIP",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_RUSTFLAGS",
    ]
    .iter()
    .any(|key| std::env::var_os(key).is_some() || cmd.get_envs().any(|(k, _)| k == *key))
        || std::env::vars_os().any(|(k, _)| crate::metadata::is_target_rustflags_key(&k))
        || cmd
            .get_envs()
            .any(|(k, v)| v.is_some() && crate::metadata::is_target_rustflags_key(k))
}

fn lean_will_activate(cmd: &Command) -> bool {
    lean_candidate(cmd) && !lean_override_env_set(cmd)
}

fn configure_lean_test(cmd: &mut Command) {
    if !lean_will_activate(cmd) {
        return;
    }
    cmd.env("CARGO_PROFILE_TEST_DEBUG", "0")
        .env("CARGO_PROFILE_TEST_STRIP", "debuginfo");
}

fn resolve_slot() -> Result<String> {
    let raw = std::env::var("DYRUST_STORAGE_SLOT").unwrap_or_default();
    if raw.is_empty() {
        return Ok("default".to_owned());
    }
    ensure!(
        raw.len() <= 128 && !raw.contains('\0'),
        "invalid DYRUST_STORAGE_SLOT"
    );
    Ok(raw)
}

fn should_bypass_arg(arg: &str) -> bool {
    matches!(
        arg.split('=').next().unwrap_or(arg),
        "--config"
            | "--target-dir"
            | "--build-dir"
            | "--artifact-dir"
            | "--out-dir"
            | "-C"
            | "-Z"
            | "-h"
            | "--help"
            | "-V"
            | "--version"
            | "--dry-run"
    ) || (!arg.starts_with("--") && (arg.starts_with("-C") || arg.starts_with("-Z")))
}

fn should_bypass_invocation(op: &str, raw_args: &[OsString]) -> bool {
    let mut iter = raw_args.iter();
    let mut first_positional = None;
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        let s = arg.to_string_lossy();
        if should_bypass_arg(&s) || short_cluster_bypass(&s, op == "clean", op == "nextest") {
            return true;
        }
        if matches!(s.as_ref(), "--manifest-path" | "--color")
            || (op == "nextest"
                && matches!(
                    s.as_ref(),
                    "-p" | "--package"
                        | "-j"
                        | "--jobs"
                        | "--target"
                        | "-F"
                        | "--features"
                        | "--bin"
                        | "--example"
                        | "--test"
                        | "--bench"
                        | "--message-format"
                        | "--profile"
                        | "-P"
                        | "--config-file"
                        | "--tool-config-file"
                        | "--user-config-file"
                        | "--workspace-remap"
                        | "--target-dir-remap"
                        | "--archive-file"
                        | "--cargo-profile"
                ))
        {
            let _ = iter.next();
            continue;
        }
        if first_positional.is_none() && !s.starts_with('-') {
            first_positional = Some(s.into_owned());
        }
    }
    op == "nextest"
        && matches!(
            first_positional.as_deref(),
            Some("self" | "show-config" | "debug")
        )
}

fn prepare(cmd: &mut Command, lean_enabled: bool) -> Result<Option<(Lease, bool)>> {
    let raw: Vec<OsString> = cmd.get_args().map(ToOwned::to_owned).collect();
    let Some(parsed) = parse_cargo_invocation(&raw) else {
        return Ok(None);
    };
    let clean = parsed.op == "clean";
    if should_bypass_invocation(&parsed.op, &parsed.rest) {
        return Ok(None);
    }
    if crate::store::is_policy_disabled_readonly()? {
        return Ok(None);
    }
    let mut manifest_arg: Option<std::path::PathBuf> = None;
    let mut probe_manifest_args: Vec<OsString> = Vec::new();
    let mut iter = parsed.rest.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        let bytes = arg.as_encoded_bytes();
        if arg == "--manifest-path" {
            let Some(v) = iter.next() else {
                return Ok(None);
            };
            probe_manifest_args.push(arg.clone());
            probe_manifest_args.push(v.clone());
            manifest_arg = Some(std::path::PathBuf::from(v));
        } else if let Some(val_bytes) = bytes.strip_prefix(b"--manifest-path=") {
            // SAFETY: val_bytes is a suffix sliced immediately after an ASCII prefix from valid OS-encoded bytes.
            let v = unsafe { OsString::from_encoded_bytes_unchecked(val_bytes.to_vec()) };
            probe_manifest_args.push(arg.clone());
            manifest_arg = Some(std::path::PathBuf::from(v));
        }
    }
    let cwd = std::env::current_dir()?;
    let cache_dir = crate::store::storage_base()?.join("managed-v1/meta-cache");
    let cache_key =
        crate::metadata::meta_cache_key(&cwd, manifest_arg.as_deref(), parsed.toolchain.as_deref());
    let (resolved, from_cache) = match crate::metadata::load_cached(&cache_dir, &cache_key) {
        Some(hit) => (hit, true),
        None => {
            let mut probe = Command::new("cargo");
            if let Some(tool) = &parsed.toolchain {
                probe.arg(tool);
            }
            probe.args(["metadata", "--no-deps", "--frozen", "--format-version=1"]);
            probe.args(&probe_manifest_args);
            let metadata = probe.output()?;
            if !metadata.status.success() {
                return Ok(None);
            }
            let data: Value = serde_json::from_slice(&metadata.stdout)?;
            let Some(target_raw) = data["target_directory"].as_str() else {
                return Ok(None);
            };
            if data["build_directory"].is_null() {
                eprintln!(
                    "dyrust: Cargo 1.91+ is required for managed build-dir; running cargo directly"
                );
                return Ok(None);
            }
            if data["build_directory"].as_str() != Some(target_raw) {
                return Ok(None);
            }
            let target_directory = canonical_path_string(Path::new(target_raw))?;
            let workspace_root = Path::new(
                data["workspace_root"]
                    .as_str()
                    .context("missing workspace")?,
            )
            .canonicalize()?;
            let packages: Vec<&Value> = data["packages"].as_array().into_iter().flatten().collect();
            let mut workspace_members = HashSet::new();
            let mut member_manifests = Vec::new();
            for p in &packages {
                if let Some(name) = p["name"].as_str() {
                    workspace_members.insert(name.to_owned());
                }
                if let Some(manifest) = p["manifest_path"].as_str() {
                    let p = std::path::PathBuf::from(manifest);
                    member_manifests.push(p.canonicalize().unwrap_or(p));
                }
            }
            let member_norm_names: HashSet<String> = workspace_members
                .iter()
                .map(|m| m.replace('-', "_"))
                .collect();
            let mut member_info = Vec::new();
            for p in &packages {
                let Some(name) = p["name"].as_str() else {
                    continue;
                };
                let Some(manifest_raw) = p["manifest_path"].as_str() else {
                    continue;
                };
                let manifest_path = Path::new(manifest_raw)
                    .canonicalize()
                    .unwrap_or_else(|_| std::path::PathBuf::from(manifest_raw));
                let Some(member_dir) = manifest_path.parent() else {
                    continue;
                };
                let Ok(rel) = member_dir.strip_prefix(&workspace_root) else {
                    continue;
                };
                let rel_dir = {
                    let joined = rel
                        .iter()
                        .map(|s| s.to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    if joined.is_empty() {
                        ".".to_owned()
                    } else {
                        joined
                    }
                };
                let mut has_proc_macro = false;
                let mut has_build_script = false;
                for target in p["targets"].as_array().into_iter().flatten() {
                    let kinds = target["kind"].as_array().into_iter().flatten();
                    let crate_types = target["crate_types"].as_array().into_iter().flatten();
                    for item in kinds.chain(crate_types) {
                        match item.as_str() {
                            Some("proc-macro") => has_proc_macro = true,
                            Some("custom-build") => has_build_script = true,
                            _ => {}
                        }
                    }
                }
                let mut workspace_deps = Vec::new();
                let mut has_external_path_dep = false;
                for dep in p["dependencies"].as_array().into_iter().flatten() {
                    let dep_name = dep["name"].as_str().unwrap_or_default();
                    let dep_norm = dep_name.replace('-', "_");
                    let is_ws_dep = workspace_members.contains(dep_name)
                        || member_norm_names.contains(&dep_norm);
                    if let Some(dep_path_raw) = dep["path"].as_str() {
                        let dep_path = Path::new(dep_path_raw)
                            .canonicalize()
                            .unwrap_or_else(|_| std::path::PathBuf::from(dep_path_raw));
                        if !is_ws_dep || !dep_path.starts_with(&workspace_root) {
                            has_external_path_dep = true;
                        }
                    }
                    if is_ws_dep && !dep_name.is_empty() {
                        workspace_deps.push(dep_name.to_owned());
                    }
                }
                workspace_deps.sort();
                workspace_deps.dedup();
                member_info.push(crate::metadata::WorkspaceMemberInfo {
                    name: name.to_owned(),
                    rel_dir,
                    has_proc_macro,
                    has_build_script,
                    has_external_path_dep,
                    workspace_deps,
                });
            }
            member_info.sort_by(|a, b| a.name.cmp(&b.name));
            (
                crate::metadata::ResolvedMetadata {
                    workspace_root,
                    target_directory,
                    workspace_members,
                    member_manifests,
                    member_info,
                },
                false,
            )
        }
    };
    let slot = resolve_slot()?;
    if clean
        && !crate::store::has_slot_readonly(
            &resolved.workspace_root,
            &resolved.target_directory,
            &slot,
        )?
    {
        return Ok(None);
    }
    let mut store = Store::open()?;
    store.apply_default_policy();
    if !store.policy.enabled {
        return Ok(None);
    }
    if clean
        && !store.inventories()?.iter().any(|(_, m)| {
            m.slot == slot
                && m.project == resolved.workspace_root
                && m.target_dir == resolved.target_directory
        })
    {
        return Ok(None);
    }
    if !from_cache {
        crate::metadata::save_cached(
            &cache_dir,
            &cache_key,
            &cwd,
            manifest_arg.as_deref(),
            &resolved,
        );
    }
    let lean_active = lean_enabled && lean_will_activate(cmd);
    let (mut restore_filter, clean_action) = requested_restore(cmd);
    if lean_active
        && let RestoreFilter::Profiles {
            ref mut include_debuginfo,
            ..
        } = restore_filter
    {
        *include_debuginfo = false;
    }
    let lease = Lease::begin(crate::lease::LeaseRequest {
        store,
        project: resolved.workspace_root,
        target_dir: resolved.target_directory,
        slot,
        restore_filter,
        clean_action,
        workspace_members: resolved.workspace_members,
        workspace_member_info: resolved.member_info,
        toolchain_arg: parsed.toolchain,
        lean_test: lean_active,
    })?;
    cmd.env("CARGO_BUILD_BUILD_DIR", &lease.target);
    Ok(Some((lease, lean_active)))
}

struct ChildInterruptGuard {
    #[cfg(unix)]
    prev: Option<libc::sigaction>,
    #[cfg(windows)]
    installed: bool,
}

#[cfg(windows)]
unsafe extern "system" fn ignore_ctrl_c_handler(ctrl_type: u32) -> i32 {
    use windows_sys::Win32::System::Console::CTRL_C_EVENT;
    i32::from(ctrl_type == CTRL_C_EVENT)
}

impl ChildInterruptGuard {
    fn install(cmd: &mut Command) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // SAFETY: libc::sigaction queries the current SIGINT disposition into a zeroed struct.
            let prev = unsafe {
                let mut current: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(libc::SIGINT, std::ptr::null(), &mut current) == 0
                    && current.sa_sigaction != libc::SIG_IGN
                {
                    let mut ignore: libc::sigaction = std::mem::zeroed();
                    ignore.sa_sigaction = libc::SIG_IGN;
                    libc::sigemptyset(&mut ignore.sa_mask);
                    if libc::sigaction(libc::SIGINT, &ignore, std::ptr::null_mut()) == 0 {
                        Some(current)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if prev.is_some() {
                // SAFETY: libc::signal with SIG_DFL is async-signal-safe and performs no allocations.
                unsafe {
                    cmd.pre_exec(|| {
                        libc::signal(libc::SIGINT, libc::SIG_DFL);
                        Ok(())
                    });
                }
            }
            Self { prev }
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
            let _ = cmd;
            // SAFETY: ignore_ctrl_c_handler has the required system ABI and touches no shared state.
            let installed = unsafe { SetConsoleCtrlHandler(Some(ignore_ctrl_c_handler), 1) != 0 };
            Self { installed }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = cmd;
            Self {}
        }
    }
}

impl Drop for ChildInterruptGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(prev) = self.prev.take() {
            // SAFETY: prev was captured directly from libc::sigaction for SIGINT.
            unsafe {
                libc::sigaction(libc::SIGINT, &prev, std::ptr::null_mut());
            }
        }
        #[cfg(windows)]
        if self.installed {
            use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
            // SAFETY: removes the exact handler installed by ChildInterruptGuard::install.
            unsafe {
                SetConsoleCtrlHandler(Some(ignore_ctrl_c_handler), 0);
            }
        }
    }
}

fn execute(
    cmd: &mut Command,
    lease_info: Option<(Lease, bool)>,
    settings: Option<&settings::Settings>,
) -> Result<ExitStatus> {
    if lease_info.as_ref().is_some_and(|(_, lean)| *lean) {
        configure_lean_test(cmd);
    }
    let _ctrl_guard = ChildInterruptGuard::install(cmd);
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            if let Some((l, _)) = lease_info {
                let _ = l.abort();
            }
            return Err(err.into());
        }
    };
    let Some((lease, lean_active)) = lease_info else {
        return Ok(child.wait()?);
    };
    let slot = lease.target.parent().context("missing slot")?;
    let register = || -> Result<()> {
        let mut tmp = tempfile::NamedTempFile::new_in(slot)?;
        tmp.write_all(child.id().to_string().as_bytes())?;
        tmp.as_file().sync_all()?;
        let child_path = slot.join("child.json");
        tmp.persist_noclobber(&child_path)?;
        crate::fs_util::sync_parent_dir(&child_path);
        Ok(())
    };
    if let Err(err) = register() {
        eprintln!("dyrust: cannot register child, crash recovery disabled: {err:#}");
    }
    let status = child.wait()?;
    let raw: Vec<OsString> = cmd.get_args().map(ToOwned::to_owned).collect();
    let is_clean = parse_cargo_invocation(&raw).is_some_and(|p| p.op == "clean");
    let in_place_eligible = status.success() && !is_clean;
    let pack =
        status.success() && settings.is_some_and(|s| s.pack_after_test) && test_intermediates(cmd);
    lease.finish(pack, in_place_eligible, lean_active)?;
    Ok(status)
}

fn invoke(cmd: &mut Command) -> Result<ExitStatus> {
    let raw: Vec<OsString> = cmd.get_args().map(ToOwned::to_owned).collect();
    if parse_cargo_invocation(&raw).is_none() {
        return execute(cmd, None, None);
    }
    let settings = settings::Settings::load()?;
    if !settings.enabled {
        return execute(cmd, None, None);
    }
    let start = Instant::now();
    loop {
        match prepare(cmd, settings.lean_test) {
            Err(err) if err.is::<Busy>() && start.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(150));
            }
            result => {
                let lease_info = result?;
                return execute(cmd, lease_info, Some(&settings));
            }
        }
    }
}

fn exit_code_from_status(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        status
            .code()
            .or_else(|| status.signal().map(|s| 128 + s))
            .unwrap_or(1)
    }
    #[cfg(not(unix))]
    {
        status.code().unwrap_or(1)
    }
}

pub(crate) fn cargo(args: Vec<OsString>) -> Result<i32> {
    let mut cmd = Command::new("cargo");
    cmd.args(args);
    Ok(exit_code_from_status(invoke(&mut cmd)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lean_only_for_plain_test_profiles() {
        for (args, expected) in [
            ("+stable test --lib -- -r", true),
            ("--offline test --lib", true),
            ("test -p crate --offline", true),
            ("test -pcore", true),
            ("test -Fserde", true),
            ("test -q -pcore", true),
            ("test -qr", false),
            ("test -r", false),
            ("test --release", false),
            ("test --profile=custom", false),
            ("test --profile dev", false),
            ("test --message-format=json", false),
            ("test --no-run", false),
            ("build", false),
        ] {
            assert_eq!(
                lean_candidate(Command::new("cargo").args(args.split_whitespace())),
                expected,
                "{args}"
            );
        }
    }

    #[test]
    fn requested_restore_parses_profiles_targets_doc_and_clean() {
        let cargo = |args: &[&str]| {
            let mut cmd = Command::new("cargo");
            cmd.env_remove("CARGO_INCREMENTAL").args(args);
            cmd
        };
        let (f, clean) = requested_restore(&cargo(&["test", "--lib"]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("debug"));
        assert!(!f.matches("release"));
        assert!(!f.matches("doc"));

        let (f, clean) = requested_restore(&cargo(&["build", "--release"]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("release"));
        assert!(!f.matches("debug"));

        let (f, clean) = requested_restore(&cargo(&["build", "--profile", "dev"]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("debug"));

        let (f, clean) =
            requested_restore(&cargo(&["build", "--target", "x86_64-unknown-linux-musl"]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("x86_64-unknown-linux-musl/debug"));
        assert!(!f.matches("x86_64-unknown-linux-musl/release"));

        let (f, clean) = requested_restore(&cargo(&["doc", "--no-deps"]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("doc"));

        let (_, clean) = requested_restore(&cargo(&["clean"]));
        assert_eq!(clean, CleanAction::Full);

        let (f, clean) = requested_restore(&cargo(&["clean", "--release"]));
        assert_eq!(clean, CleanAction::DropMatching);
        assert!(f.matches("release"));

        let (f, clean) = requested_restore(&cargo(&["clean", "--doc"]));
        assert_eq!(clean, CleanAction::DropMatching);
        assert!(f.matches("doc"));
        assert!(!f.matches("debug"));
        assert!(!f.matches("release"));

        let (f, clean) =
            requested_restore(&cargo(&["clean", "--target", "x86_64-unknown-linux-musl"]));
        assert_eq!(clean, CleanAction::DropMatching);
        assert!(f.matches("x86_64-unknown-linux-musl/debug"));
        assert!(f.matches("x86_64-unknown-linux-musl/debug@incremental"));
        assert!(f.matches("x86_64-unknown-linux-musl/release"));
        assert!(!f.matches("debug"));

        let (f, clean) = requested_restore(&cargo(&["clean", "-p", "demo"]));
        assert_eq!(clean, CleanAction::None);
        assert_eq!(f, RestoreFilter::All);

        let (f, clean) = requested_restore(&cargo(&[
            "clean",
            "-p",
            "demo",
            "--target",
            "x86_64-unknown-linux-musl",
        ]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("x86_64-unknown-linux-musl/debug"));
        assert!(!f.matches("debug"));

        let (f, clean) = requested_restore(&cargo(&["nextest", "run", "--profile", "ci"]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("debug"));
        assert!(!f.matches("ci"));
        assert!(!f.matches("release"));

        let (f, clean) =
            requested_restore(&cargo(&["nextest", "run", "--cargo-profile", "release"]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("release"));
        assert!(!f.matches("debug"));

        let (f, clean) = requested_restore(&cargo(&["nextest", "run", "--cargo-profile=dev"]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("debug"));
        assert!(!f.matches("release"));

        let (f, clean) = requested_restore(&cargo(&["nextest", "run", "-r", "2"]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("debug"));
        assert!(!f.matches("release"));

        let (f, clean) = requested_restore(&cargo(&[
            "build",
            "--target",
            "a-unknown-linux-gnu",
            "--target",
            "b-unknown-linux-gnu",
        ]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("a-unknown-linux-gnu/debug"));
        assert!(f.matches("b-unknown-linux-gnu/debug"));
        assert!(!f.matches("c-unknown-linux-gnu/debug"));

        let (f, clean) = requested_restore(&cargo(&[
            "doc",
            "--target",
            "a-unknown-linux-gnu",
            "--target",
            "b-unknown-linux-gnu",
        ]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("a-unknown-linux-gnu/doc"));
        assert!(f.matches("b-unknown-linux-gnu/doc"));
        assert!(!f.matches("c-unknown-linux-gnu/doc"));

        let (f, clean) = requested_restore(&cargo(&[
            "clean",
            "--target",
            "a-unknown-linux-gnu",
            "--target",
            "b-unknown-linux-gnu",
        ]));
        assert_eq!(clean, CleanAction::DropMatching);
        assert!(f.matches("a-unknown-linux-gnu/debug"));
        assert!(f.matches("b-unknown-linux-gnu/release"));
        assert!(!f.matches("c-unknown-linux-gnu/debug"));

        let (f, clean) = requested_restore(&cargo(&[
            "clean",
            "--release",
            "--target",
            "x86_64-unknown-linux-musl",
        ]));
        assert_eq!(clean, CleanAction::DropMatching);
        assert!(f.matches("x86_64-unknown-linux-musl/release"));
        assert!(!f.matches("release"));
        assert!(!f.matches("release@incremental"));

        let (f, clean) = requested_restore(&cargo(&[
            "clean",
            "--doc",
            "--target",
            "x86_64-unknown-linux-musl",
        ]));
        assert_eq!(clean, CleanAction::DropMatching);
        assert!(f.matches("x86_64-unknown-linux-musl/doc"));
        assert!(!f.matches("doc"));

        let (f, clean) = requested_restore(&cargo(&[
            "build",
            "--release",
            "--target",
            "x86_64-unknown-linux-musl",
        ]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("x86_64-unknown-linux-musl/release"));
        assert!(f.matches("release"));

        let (f, clean) = requested_restore(&cargo(&[
            "zigbuild",
            "--release",
            "--target",
            "aarch64-unknown-linux-gnu.2.17",
        ]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("aarch64-unknown-linux-gnu/release"));
        assert!(!f.matches("aarch64-unknown-linux-gnu.2.17/release"));

        let (f, clean) = requested_restore(&cargo(&["test", "--doc"]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("debug"));
        assert!(!f.matches("doc"));
    }

    #[test]
    fn incremental_disabled_skips_incremental_bucket_except_clean() {
        let mut build_off = Command::new("cargo");
        build_off.env("CARGO_INCREMENTAL", "0").args(["build"]);
        let (f, clean) = requested_restore(&build_off);
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("debug"));
        assert!(!f.matches("debug@incremental"));

        let mut test_off = Command::new("cargo");
        test_off
            .env("CARGO_INCREMENTAL", "0")
            .args(["test", "--lib"]);
        let (f, clean) = requested_restore(&test_off);
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("debug"));
        assert!(!f.matches("debug@incremental"));

        let mut clean_off = Command::new("cargo");
        clean_off.env("CARGO_INCREMENTAL", "0").args([
            "clean",
            "--target",
            "x86_64-unknown-linux-musl",
        ]);
        let (f, clean) = requested_restore(&clean_off);
        assert_eq!(clean, CleanAction::DropMatching);
        assert!(f.matches("x86_64-unknown-linux-musl/debug@incremental"));

        let mut build_on = Command::new("cargo");
        build_on.env("CARGO_INCREMENTAL", "1").args(["build"]);
        let (f, _) = requested_restore(&build_on);
        assert!(f.matches("debug@incremental"));

        let mut build_unset = Command::new("cargo");
        build_unset.env_remove("CARGO_INCREMENTAL").args(["build"]);
        let (f, _) = requested_restore(&build_unset);
        assert!(f.matches("debug@incremental"));
    }

    #[test]
    fn clean_short_dry_run_and_nextest_short_value_flags_are_handled() {
        let os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
        for args in [
            vec!["-n"],
            vec!["-nr"],
            vec!["-rn"],
            vec!["-qn"],
            vec!["-p", "demo", "-n"],
        ] {
            assert!(should_bypass_invocation("clean", &os(&args)), "{args:?}");
        }
        assert!(!should_bypass_invocation("clean", &os(&["-p", "n"])));
        assert!(!should_bypass_invocation("clean", &os(&["-r"])));

        let (f, clean) =
            requested_restore(Command::new("cargo").args(["nextest", "run", "-Pcoverage"]));
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("debug"));
        assert!(!f.matches("release"));

        let (f, _) =
            requested_restore(Command::new("cargo").args(["nextest", "run", "-Etest(bar)"]));
        assert!(f.matches("debug"));
        assert!(!f.matches("release"));

        let (f, _) =
            requested_restore(Command::new("cargo").args(["nextest", "run", "-P", "release"]));
        assert!(f.matches("debug"));
        assert!(!f.matches("release"));

        let mut lean_cmd = Command::new("cargo");
        lean_cmd
            .env("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "-Copt=1")
            .args(["test", "--lib"]);
        configure_lean_test(&mut lean_cmd);
        assert!(
            !lean_cmd
                .get_envs()
                .any(|(k, v)| k == "CARGO_PROFILE_TEST_DEBUG" && v.is_some())
        );

        for args in [
            vec!["clean", "-qp", "demo"],
            vec!["clean", "-vp", "demo"],
            vec!["clean", "-qpdemo"],
            vec!["clean", "-rp", "demo"],
            vec!["clean", "-qrp", "demo"],
            vec!["clean", "-rpdemo"],
            vec!["clean", "--workspace"],
        ] {
            let (_, action) = requested_restore(Command::new("cargo").args(args));
            assert_eq!(action, CleanAction::None);
        }

        for args in [
            vec!["-qh"],
            vec!["-rh"],
            vec!["-qV"],
            vec!["-qZhelp"],
            vec!["-qCopt=1"],
        ] {
            assert!(should_bypass_invocation("clean", &os(&args)), "{args:?}");
        }
        assert!(!should_bypass_invocation("clean", &os(&["-ph"])));
        assert!(!should_bypass_invocation("build", &os(&["-p", "h"])));

        let (f, action) =
            requested_restore(Command::new("cargo").args(["clean", "--doc", "--release"]));
        assert_eq!(action, CleanAction::DropMatching);
        assert!(f.matches("doc"));
        assert!(!f.matches("release"));
        assert!(!f.matches("release@incremental"));
    }

    #[test]
    fn bypasses_version_help_and_non_build_nextest_commands() {
        let os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(should_bypass_invocation("build", &os(&["-Z", "build-std"])));
        assert!(should_bypass_invocation("build", &os(&["-C", "sub"])));
        assert!(should_bypass_invocation("build", &os(&["-Zbuild-std"])));
        assert!(should_bypass_invocation("clippy", &os(&["-V"])));
        assert!(should_bypass_invocation("nextest", &os(&["--version"])));
        assert!(should_bypass_invocation("nextest", &os(&["self", "setup"])));
        assert!(should_bypass_invocation("nextest", &os(&["show-config"])));
        assert!(should_bypass_invocation(
            "nextest",
            &os(&["debug", "current-exe"])
        ));
        assert!(should_bypass_invocation(
            "nextest",
            &os(&["--color", "always", "show-config"])
        ));
        assert!(should_bypass_invocation(
            "nextest",
            &os(&["--profile", "ci", "self", "setup"])
        ));
        assert!(should_bypass_invocation(
            "nextest",
            &os(&["-P", "ci", "debug", "current-exe"])
        ));
        assert!(!should_bypass_invocation(
            "nextest",
            &os(&["--profile", "ci", "run"])
        ));
        assert!(!should_bypass_invocation("nextest", &os(&["run", "--lib"])));
        assert!(!should_bypass_invocation(
            "nextest",
            &os(&["--manifest-path", "self", "run"])
        ));
        assert!(!should_bypass_invocation(
            "nextest",
            &os(&["run", "-p", "self"])
        ));
        assert!(!should_bypass_invocation(
            "nextest",
            &os(&["-p", "self", "run"])
        ));
        assert!(!should_bypass_invocation("test", &os(&["--", "--version"])));
    }

    #[test]
    fn parses_leading_global_flags_and_rejects_config_or_dir_overrides() {
        let os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
        let p = parse_cargo_invocation(&os(&["--offline", "build"])).unwrap();
        assert!(p.toolchain.is_none());
        assert_eq!(p.op, "build");
        assert!(p.rest.is_empty());

        let p = parse_cargo_invocation(&os(&[
            "+stable", "--locked", "--color", "never", "test", "--lib",
        ]))
        .unwrap();
        assert_eq!(
            p.toolchain.as_deref(),
            Some(std::ffi::OsStr::new("+stable"))
        );
        assert_eq!(p.op, "test");
        assert_eq!(p.rest, os(&["--lib"]));

        let p = parse_cargo_invocation(&os(&["-q", "check"])).unwrap();
        assert_eq!(p.op, "check");

        assert!(parse_cargo_invocation(&os(&["--config", "a=1", "build"])).is_none());
        assert!(parse_cargo_invocation(&os(&["-C", "sub", "build"])).is_none());
        assert!(parse_cargo_invocation(&os(&["--version"])).is_none());
        assert!(parse_cargo_invocation(&os(&["status"])).is_none());
    }

    #[test]
    fn lean_will_activate_respects_debug_env_overrides() {
        let mut plain = Command::new("cargo");
        plain.args(["test", "--lib"]);
        let env_blocked = [
            "CARGO_PROFILE_DEV_DEBUG",
            "CARGO_PROFILE_TEST_DEBUG",
            "CARGO_PROFILE_DEV_STRIP",
            "CARGO_PROFILE_TEST_STRIP",
            "RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
        ]
        .iter()
        .any(|k| std::env::var_os(k).is_some())
            || std::env::vars_os().any(|(k, _)| crate::metadata::is_target_rustflags_key(&k));
        assert_eq!(lean_will_activate(&plain), !env_blocked);

        let mut overridden = Command::new("cargo");
        overridden
            .env("CARGO_PROFILE_TEST_DEBUG", "2")
            .args(["test", "--lib"]);
        assert!(!lean_will_activate(&overridden));

        let mut rustflags = Command::new("cargo");
        rustflags.env("RUSTFLAGS", "-Copt-level=2").args(["test"]);
        assert!(!lean_will_activate(&rustflags));
    }
}

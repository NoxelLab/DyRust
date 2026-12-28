use crate::{
    fs_util::canonical_path_string, lease::Lease, pack::RestoreFilter, settings, store::Store,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ChildRecord {
    pub pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_time: Option<u64>,
}

pub(crate) fn read_child_record(path: &Path) -> Result<ChildRecord> {
    let val: Value = crate::fs_util::read_json(path)?;
    match val {
        Value::Number(num) => {
            let pid = u32::try_from(num.as_u64().context("invalid child pid")?)
                .context("child pid overflow")?;
            Ok(ChildRecord {
                pid,
                start_time: None,
            })
        }
        other => Ok(serde_json::from_value(other)?),
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_proc_stat_starttime(stat: &str) -> Option<u64> {
    let after_comm = stat.rsplit_once(')')?.1;
    after_comm.split_whitespace().nth(19)?.parse::<u64>().ok()
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_proc_stat_is_dead(stat: &str) -> bool {
    stat.rsplit_once(')')
        .and_then(|(_, after_comm)| after_comm.split_whitespace().next())
        .is_some_and(|state| matches!(state, "Z" | "X" | "x"))
}

pub(crate) fn process_start_time(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, FILETIME},
            System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
        };
        // SAFETY: requests limited query access only and always closes the returned handle.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut creation = FILETIME {
                dwLowDateTime: 0,
                dwHighDateTime: 0,
            };
            let mut exit = creation;
            let mut kernel = creation;
            let mut user = creation;
            let ok = GetProcessTimes(h, &mut creation, &mut exit, &mut kernel, &mut user) != 0;
            CloseHandle(h);
            ok.then_some(
                (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime),
            )
        }
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_linux_proc_stat_starttime(&stat)
    }
    #[cfg(target_os = "macos")]
    {
        let p = i32::try_from(pid).ok()?;
        let buf_size = libc::c_int::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).ok()?;
        // SAFETY: proc_bsdinfo is a plain C struct safe to zero-initialize before proc_pidinfo fills it.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        // SAFETY: passes a valid mutable buffer matching buf_size for PROC_PIDTBSDINFO.
        let rc = unsafe {
            libc::proc_pidinfo(
                p,
                libc::PROC_PIDTBSDINFO,
                0,
                std::ptr::from_mut(&mut info).cast(),
                buf_size,
            )
        };
        if rc != buf_size {
            return None;
        }
        Some(
            info.pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(info.pbi_start_tvusec),
        )
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

pub(crate) fn child_process_gone(record: ChildRecord) -> bool {
    if record.pid == 0 {
        return false;
    }
    if process_gone(record.pid) {
        return true;
    }
    if let Some(expected) = record.start_time {
        return match process_start_time(record.pid) {
            Some(actual) => actual != expected,
            None => process_gone(record.pid),
        };
    }
    false
}

#[cfg(unix)]
pub(crate) fn process_gone(pid: u32) -> bool {
    let Ok(p) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: signal 0 only checks process existence.
    let rc = unsafe { libc::kill(p, 0) };
    if rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        return true;
    }
    #[cfg(target_os = "linux")]
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        return parse_linux_proc_stat_is_dead(&stat);
    }
    false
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CleanAction {
    None,
    Full,
    DropBuckets {
        profile: Option<String>,
        target_triples: Vec<String>,
        doc: bool,
    },
}

impl CleanAction {
    pub(crate) fn matches_bucket(&self, bucket: &str) -> bool {
        if bucket == crate::pack::ROOT_BUCKET {
            return false;
        }
        match self {
            Self::None => false,
            Self::Full => true,
            Self::DropBuckets {
                profile,
                target_triples,
                doc,
            } => {
                let match_leaf = |leaf: &str| {
                    if *doc {
                        leaf == "doc"
                    } else if let Some(p) = profile {
                        leaf == p
                            || leaf == format!("{p}@incremental")
                            || leaf == format!("{p}@debuginfo")
                    } else {
                        !target_triples.is_empty()
                    }
                };
                if target_triples.is_empty() {
                    !bucket.contains('/') && match_leaf(bucket)
                } else {
                    bucket.split_once('/').is_some_and(|(triple, rest)| {
                        target_triples.iter().any(|want| want == triple) && match_leaf(rest)
                    })
                }
            }
        }
    }
}

#[derive(Default)]
struct QuarantineCleanFlags {
    locked: bool,
    frozen: bool,
    offline: bool,
    quiet: bool,
    verbose: u8,
    color: bool,
    manifest_path: bool,
}

impl QuarantineCleanFlags {
    fn parse(
        &mut self,
        s: &str,
        iter: &mut std::iter::Peekable<std::process::CommandArgs<'_>>,
        allow_manifest: bool,
    ) -> Option<bool> {
        let valid_color = |v: &str| matches!(v, "auto" | "always" | "never");
        let valid_manifest = |v: &str| !v.is_empty() && !v.starts_with('-');
        let set_once = |flag: &mut bool| -> Option<bool> {
            if *flag {
                return Some(false);
            }
            *flag = true;
            Some(true)
        };
        let mut take_val =
            |flag: &mut bool, inline: Option<&str>, ok: &dyn Fn(&str) -> bool| -> Option<bool> {
                if *flag {
                    return Some(false);
                }
                let val = match inline {
                    Some(v) => v,
                    None => iter.next().and_then(|v| v.to_str())?,
                };
                if !ok(val) {
                    return Some(false);
                }
                *flag = true;
                Some(true)
            };
        match s {
            "--locked" => set_once(&mut self.locked),
            "--frozen" => set_once(&mut self.frozen),
            "--offline" => set_once(&mut self.offline),
            "-q" | "--quiet" => {
                if self.quiet || self.verbose > 0 {
                    return Some(false);
                }
                self.quiet = true;
                Some(true)
            }
            "-v" | "--verbose" => {
                if self.quiet || self.verbose >= 2 {
                    return Some(false);
                }
                self.verbose += 1;
                Some(true)
            }
            "-vv" => {
                if self.quiet || self.verbose > 0 {
                    return Some(false);
                }
                self.verbose = 2;
                Some(true)
            }
            "--color" => take_val(&mut self.color, None, &valid_color),
            _ if s.starts_with("--color=") => {
                take_val(&mut self.color, s.strip_prefix("--color="), &valid_color)
            }
            "--manifest-path" if allow_manifest => {
                take_val(&mut self.manifest_path, None, &valid_manifest)
            }
            _ if allow_manifest && s.starts_with("--manifest-path=") => take_val(
                &mut self.manifest_path,
                s.strip_prefix("--manifest-path="),
                &valid_manifest,
            ),
            _ => None,
        }
    }
}

fn env_build_target(cmd: &Command, op: &str) -> Option<String> {
    let raw = if let Some((_, env_opt)) = cmd
        .get_envs()
        .filter(|(k, _)| *k == "CARGO_BUILD_TARGET")
        .last()
    {
        env_opt.map(|v| v.to_string_lossy().into_owned())
    } else {
        std::env::var("CARGO_BUILD_TARGET").ok()
    }?;
    (!raw.is_empty()).then(|| normalize_target_triple(op, &raw))
}

pub(crate) fn is_unscoped_quarantine_clean(cmd: &Command) -> bool {
    if env_build_target(cmd, "clean").is_some() {
        return false;
    }
    let mut args = cmd.get_args().peekable();
    let mut flags = QuarantineCleanFlags::default();
    let mut saw_toolchain = false;
    let mut seen_clean = false;
    while let Some(arg) = args.next() {
        let Some(s) = arg.to_str() else {
            return false;
        };
        if !seen_clean {
            if !saw_toolchain && s.starts_with('+') && s.len() > 1 {
                saw_toolchain = true;
                continue;
            }
            if let Some(ok) = flags.parse(s, &mut args, false) {
                if !ok {
                    return false;
                }
                continue;
            }
            if s == "clean" {
                seen_clean = true;
                continue;
            }
            return false;
        }
        if let Some(ok) = flags.parse(s, &mut args, true) {
            if !ok {
                return false;
            }
            continue;
        }
        return false;
    }
    seen_clean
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

    if target_triples.is_empty()
        && let Some(env_t) = env_build_target(cmd, &op)
    {
        target_triples.push(env_t);
        if is_clean {
            clean_scoped = true;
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
        if include_doc {
            CleanAction::DropBuckets {
                profile: None,
                target_triples: target_triples.clone(),
                doc: true,
            }
        } else if profile.is_some() || !target_triples.is_empty() {
            CleanAction::DropBuckets {
                profile: profile.clone(),
                target_triples: target_triples.clone(),
                doc: false,
            }
        } else {
            CleanAction::Full
        }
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

pub(crate) fn is_valid_dir_component(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 128 {
        return false;
    }
    if raw == "." || raw == ".." || raw.starts_with('.') || raw.ends_with('.') || raw.ends_with(' ')
    {
        return false;
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return false;
    }
    if raw.bytes().any(|b| {
        matches!(
            b,
            b'/' | b'\\' | b':' | b'@' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|'
        )
    }) {
        return false;
    }
    let stem = raw.split('.').next().unwrap_or(raw);
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit()
            && upper.as_bytes()[3] != b'0')
    {
        return false;
    }
    let mut comps = Path::new(raw).components();
    matches!(comps.next(), Some(std::path::Component::Normal(_))) && comps.next().is_none()
}

pub(crate) fn is_valid_profile_name(raw: &str) -> bool {
    is_valid_dir_component(raw)
        && !crate::pack::is_reserved_bucket_segment(raw)
        && !matches!(
            raw,
            "doc" | "deps" | "build" | "incremental" | "examples" | "CACHEDIR.TAG" | "_root"
        )
}

fn is_valid_target_component(raw: &str) -> bool {
    is_valid_dir_component(raw)
        && !crate::pack::is_reserved_bucket_segment(raw)
        && !raw.to_ascii_lowercase().ends_with(".json")
}

fn should_bypass_invocation(op: &str, raw_args: &[OsString]) -> bool {
    let mut iter = raw_args.iter();
    let mut first_positional = None;
    let is_nextest = op == "nextest";
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        let s = arg.to_string_lossy();
        if should_bypass_arg(&s) || short_cluster_bypass(&s, op == "clean", is_nextest) {
            return true;
        }
        if is_nextest {
            if let Some(val) = s.strip_prefix("--cargo-profile=") {
                if !is_valid_profile_name(val) {
                    return true;
                }
                continue;
            }
            if s == "--cargo-profile" {
                let Some(val) = iter.next() else {
                    return true;
                };
                if !is_valid_profile_name(&val.to_string_lossy()) {
                    return true;
                }
                continue;
            }
        } else {
            if let Some(val) = s.strip_prefix("--profile=") {
                if !is_valid_profile_name(val) {
                    return true;
                }
                continue;
            }
            if s == "--profile" {
                let Some(val) = iter.next() else {
                    return true;
                };
                if !is_valid_profile_name(&val.to_string_lossy()) {
                    return true;
                }
                continue;
            }
        }
        if let Some(val) = s.strip_prefix("--target=") {
            let norm = normalize_target_triple(op, val);
            if !is_valid_target_component(&norm) {
                return true;
            }
            continue;
        }
        if s == "--target" {
            let Some(val) = iter.next() else {
                return true;
            };
            let norm = normalize_target_triple(op, &val.to_string_lossy());
            if !is_valid_target_component(&norm) {
                return true;
            }
            continue;
        }
        if matches!(s.as_ref(), "--manifest-path" | "--color")
            || (is_nextest
                && matches!(
                    s.as_ref(),
                    "-p" | "--package"
                        | "-j"
                        | "--jobs"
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
                ))
        {
            let _ = iter.next();
            continue;
        }
        if first_positional.is_none() && !s.starts_with('-') {
            first_positional = Some(s.into_owned());
        }
    }
    is_nextest
        && matches!(
            first_positional.as_deref(),
            Some("self" | "show-config" | "debug")
        )
}

fn extract_manifest_args(rest: &[OsString]) -> Option<(Option<std::path::PathBuf>, Vec<OsString>)> {
    let mut manifest_arg: Option<std::path::PathBuf> = None;
    let mut probe_manifest_args: Vec<OsString> = Vec::new();
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        let bytes = arg.as_encoded_bytes();
        if arg == "--manifest-path" {
            let v = iter.next()?;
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
    Some((manifest_arg, probe_manifest_args))
}

fn parse_workspace_members(
    workspace_root: &Path,
    packages: &[&Value],
) -> (
    HashSet<String>,
    Vec<std::path::PathBuf>,
    Vec<crate::metadata::WorkspaceMemberInfo>,
) {
    let mut package_names = HashSet::new();
    let mut workspace_members = HashSet::new();
    let mut member_manifests = Vec::new();
    for p in packages {
        if let Some(name) = p["name"].as_str() {
            package_names.insert(name.to_owned());
            workspace_members.insert(name.to_owned());
        }
        for target in p["targets"].as_array().into_iter().flatten() {
            let is_lib_like = target["kind"]
                .as_array()
                .into_iter()
                .flatten()
                .chain(target["crate_types"].as_array().into_iter().flatten())
                .any(|item| {
                    matches!(
                        item.as_str(),
                        Some("lib" | "rlib" | "dylib" | "cdylib" | "staticlib" | "proc-macro")
                    )
                });
            if is_lib_like && let Some(target_name) = target["name"].as_str() {
                workspace_members.insert(target_name.to_owned());
            }
        }
        if let Some(manifest) = p["manifest_path"].as_str() {
            let p = std::path::PathBuf::from(manifest);
            member_manifests.push(p.canonicalize().unwrap_or(p));
        }
    }
    let member_norm_names: HashSet<String> =
        package_names.iter().map(|m| m.replace('-', "_")).collect();
    let mut member_info = Vec::new();
    for p in packages {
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
        let Ok(rel) = member_dir.strip_prefix(workspace_root) else {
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
            let is_ws_dep =
                package_names.contains(dep_name) || member_norm_names.contains(&dep_norm);
            if let Some(dep_path_raw) = dep["path"].as_str() {
                let dep_path = Path::new(dep_path_raw)
                    .canonicalize()
                    .unwrap_or_else(|_| std::path::PathBuf::from(dep_path_raw));
                if !is_ws_dep || !dep_path.starts_with(workspace_root) {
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
    (workspace_members, member_manifests, member_info)
}

fn probe_cargo_metadata(
    toolchain: Option<&OsString>,
    probe_manifest_args: &[OsString],
) -> Result<Option<crate::metadata::ResolvedMetadata>> {
    let mut probe = Command::new("cargo");
    if let Some(tool) = toolchain {
        probe.arg(tool);
    }
    probe.args(["metadata", "--no-deps", "--frozen", "--format-version=1"]);
    probe.args(probe_manifest_args);
    let metadata = probe.output()?;
    if !metadata.status.success() {
        return Ok(None);
    }
    let data: Value = serde_json::from_slice(&metadata.stdout)?;
    let Some(target_raw) = data["target_directory"].as_str() else {
        return Ok(None);
    };
    if data["build_directory"].is_null() {
        eprintln!("dyrust: Cargo 1.91+ is required for managed build-dir; running cargo directly");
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
    let (workspace_members, member_manifests, member_info) =
        parse_workspace_members(&workspace_root, &packages);
    Ok(Some(crate::metadata::ResolvedMetadata {
        workspace_root,
        target_directory,
        workspace_members,
        member_manifests,
        member_info,
    }))
}

fn prepare(
    cmd: &mut Command,
    lean_enabled: bool,
    deadline: Instant,
) -> Result<Option<(Lease, bool)>> {
    let raw: Vec<OsString> = cmd.get_args().map(ToOwned::to_owned).collect();
    let Some(parsed) = parse_cargo_invocation(&raw) else {
        return Ok(None);
    };
    let clean = parsed.op == "clean";
    if should_bypass_invocation(&parsed.op, &parsed.rest) {
        return Ok(None);
    }
    if let Some(env_target) = env_build_target(cmd, &parsed.op)
        && !is_valid_target_component(&env_target)
    {
        return Ok(None);
    }
    if crate::store::is_policy_disabled_readonly()? {
        return Ok(None);
    }
    let Some((manifest_arg, probe_manifest_args)) = extract_manifest_args(&parsed.rest) else {
        return Ok(None);
    };
    let cwd = std::env::current_dir()?;
    let cache_dir = crate::store::storage_base()?
        .join("managed-v1")
        .join("meta-cache");
    let cache_key =
        crate::metadata::meta_cache_key(&cwd, manifest_arg.as_deref(), parsed.toolchain.as_deref());
    let (resolved, from_cache) = match crate::metadata::load_cached(&cache_dir, &cache_key) {
        Some(hit) => {
            crate::fs_util::debug_log("auto", "meta-cache hit");
            (hit, true)
        }
        None => {
            crate::fs_util::debug_log("auto", "meta-cache miss; running cargo metadata");
            let Some(meta) = probe_cargo_metadata(parsed.toolchain.as_ref(), &probe_manifest_args)?
            else {
                return Ok(None);
            };
            (meta, false)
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
    let mut store = Store::open_with_deadline(deadline)?;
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
    let recover_quarantine = is_unscoped_quarantine_clean(cmd);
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
        is_clean: clean,
        recover_quarantine,
        workspace_members: resolved.workspace_members,
        workspace_member_info: resolved.member_info,
        toolchain_arg: parsed.toolchain,
        lean_test: lean_active,
    })?;
    cmd.env("CARGO_BUILD_BUILD_DIR", &lease.target);
    Ok(Some((lease, lean_active)))
}

#[cfg(unix)]
struct ErrnoGuard {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    saved: libc::c_int,
}

#[cfg(unix)]
impl ErrnoGuard {
    fn save() -> Self {
        #[cfg(target_os = "linux")]
        // SAFETY: __errno_location returns the thread-local errno pointer and is async-signal-safe.
        let saved = unsafe { *libc::__errno_location() };
        #[cfg(target_os = "macos")]
        // SAFETY: __error returns the thread-local errno pointer and is async-signal-safe.
        let saved = unsafe { *libc::__error() };
        Self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            saved,
        }
    }
}

#[cfg(unix)]
impl Drop for ErrnoGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        // SAFETY: restores the thread-local errno captured at handler entry.
        unsafe {
            *libc::__errno_location() = self.saved;
        }
        #[cfg(target_os = "macos")]
        // SAFETY: restores the thread-local errno captured at handler entry.
        unsafe {
            *libc::__error() = self.saved;
        }
    }
}

#[cfg(unix)]
static ACTIVE_CHILD_PID: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
#[cfg(unix)]
static TERM_RECEIVED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn forward_sigterm_handler(_sig: libc::c_int) {
    use std::sync::atomic::Ordering;
    let _errno = ErrnoGuard::save();
    TERM_RECEIVED.store(true, Ordering::SeqCst);
    let pid = ACTIVE_CHILD_PID.load(Ordering::SeqCst);
    if pid > 0 {
        // SAFETY: libc::kill is async-signal-safe and forwards SIGTERM to the tracked child process.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
}

struct ChildInterruptGuard {
    #[cfg(unix)]
    prev_int: Option<libc::sigaction>,
    #[cfg(unix)]
    prev_term: Option<libc::sigaction>,
    #[cfg(windows)]
    installed: bool,
}

#[cfg(windows)]
unsafe extern "system" fn ignore_console_ctrl_handler(ctrl_type: u32) -> i32 {
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};
    i32::from(ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT)
}

#[cfg(unix)]
fn disarm_sigterm() {
    use std::sync::atomic::Ordering;
    // SAFETY: blocks SIGTERM on the current thread while clearing ACTIVE_CHILD_PID and TERM_RECEIVED, then restores the prior mask.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        let mut old_mask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGTERM);
        let masked = libc::pthread_sigmask(libc::SIG_BLOCK, &mask, &mut old_mask) == 0;
        ACTIVE_CHILD_PID.store(0, Ordering::SeqCst);
        TERM_RECEIVED.store(false, Ordering::SeqCst);
        if masked {
            libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
        }
    }
}

#[cfg(unix)]
fn wait_child_fallback_disarm(child: &mut std::process::Child) -> std::io::Result<ExitStatus> {
    use std::sync::atomic::Ordering;
    loop {
        // SAFETY: blocks SIGTERM across try_wait and PID disarm so a reaped child's PID cannot be signaled after reuse.
        let (masked, old_mask) = unsafe {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            let mut old_mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGTERM);
            let ok = libc::pthread_sigmask(libc::SIG_BLOCK, &mask, &mut old_mask) == 0;
            (ok, old_mask)
        };
        if !masked {
            ACTIVE_CHILD_PID.store(0, Ordering::SeqCst);
            TERM_RECEIVED.store(false, Ordering::SeqCst);
            return child.wait();
        }
        let polled = child.try_wait();
        match polled {
            Ok(Some(status)) => {
                ACTIVE_CHILD_PID.store(0, Ordering::SeqCst);
                TERM_RECEIVED.store(false, Ordering::SeqCst);
                // SAFETY: restores the signal mask saved immediately above after clearing PID state.
                unsafe {
                    libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
                }
                return Ok(status);
            }
            Err(err) => {
                ACTIVE_CHILD_PID.store(0, Ordering::SeqCst);
                TERM_RECEIVED.store(false, Ordering::SeqCst);
                // SAFETY: restores the signal mask saved immediately above after clearing PID state.
                unsafe {
                    libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
                }
                return Err(err);
            }
            Ok(None) => {
                // SAFETY: restores the prior mask while sleeping so SIGTERM forwarding remains active until exit.
                unsafe {
                    libc::pthread_sigmask(libc::SIG_SETMASK, &old_mask, std::ptr::null_mut());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

impl ChildInterruptGuard {
    fn install(cmd: &mut Command) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            use std::sync::atomic::Ordering;
            // SAFETY: libc::sigaction queries the current SIGINT disposition into a zeroed struct.
            let prev_int = unsafe {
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
            ACTIVE_CHILD_PID.store(0, Ordering::SeqCst);
            TERM_RECEIVED.store(false, Ordering::SeqCst);
            // SAFETY: libc::sigaction queries and installs an async-signal-safe SIGTERM forwarder.
            let prev_term = unsafe {
                let mut current: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut current) == 0
                    && current.sa_sigaction != libc::SIG_IGN
                {
                    let mut action: libc::sigaction = std::mem::zeroed();
                    action.sa_sigaction = forward_sigterm_handler as *const () as usize;
                    action.sa_flags = libc::SA_RESTART;
                    libc::sigemptyset(&mut action.sa_mask);
                    if libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) == 0 {
                        Some(current)
                    } else {
                        None
                    }
                } else {
                    None
                }
            };
            if prev_int.is_some() || prev_term.is_some() {
                // SAFETY: libc::signal with SIG_DFL is async-signal-safe and performs no allocations.
                unsafe {
                    cmd.pre_exec(move || {
                        if prev_int.is_some() {
                            libc::signal(libc::SIGINT, libc::SIG_DFL);
                        }
                        if prev_term.is_some() {
                            libc::signal(libc::SIGTERM, libc::SIG_DFL);
                        }
                        Ok(())
                    });
                }
            }
            Self {
                prev_int,
                prev_term,
            }
        }
        #[cfg(windows)]
        {
            use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
            let _ = cmd;
            // SAFETY: ignore_console_ctrl_handler has the required system ABI and touches no shared state.
            let installed =
                unsafe { SetConsoleCtrlHandler(Some(ignore_console_ctrl_handler), 1) != 0 };
            Self { installed }
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = cmd;
            Self {}
        }
    }

    fn track_child(&self, pid: u32) {
        #[cfg(unix)]
        {
            use std::sync::atomic::Ordering;
            if self.prev_term.is_some()
                && let Ok(p) = i32::try_from(pid)
                && p > 0
            {
                ACTIVE_CHILD_PID.store(p, Ordering::SeqCst);
                if TERM_RECEIVED.load(Ordering::SeqCst) {
                    // SAFETY: forwards a SIGTERM received before spawn registered the child PID.
                    unsafe {
                        libc::kill(p, libc::SIGTERM);
                    }
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
        }
    }

    fn wait_and_disarm_child(
        &self,
        child: &mut std::process::Child,
    ) -> std::io::Result<ExitStatus> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if self.prev_term.is_some() {
            let id = child.id();
            loop {
                // SAFETY: siginfo_t is a plain C struct safe to zero-initialize before waitid writes it.
                let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                // SAFETY: WEXITED | WNOWAIT waits for the child without reaping it, preventing PID reuse until disarm completes.
                let rc = unsafe {
                    libc::waitid(libc::P_PID, id, &mut info, libc::WEXITED | libc::WNOWAIT)
                };
                if rc == 0 {
                    disarm_sigterm();
                    return child.wait();
                }
                let err = std::io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::ECHILD) => {
                        disarm_sigterm();
                        return child.wait();
                    }
                    _ => {
                        crate::fs_util::debug_log(
                            "auto",
                            format!("waitid fallback before reap: {err}"),
                        );
                        return wait_child_fallback_disarm(child);
                    }
                }
            }
        }
        #[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
        if self.prev_term.is_some() {
            return wait_child_fallback_disarm(child);
        }
        #[cfg(not(unix))]
        let _ = self;
        child.wait()
    }
}

impl Drop for ChildInterruptGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::sync::atomic::Ordering;
            ACTIVE_CHILD_PID.store(0, Ordering::SeqCst);
            TERM_RECEIVED.store(false, Ordering::SeqCst);
            if let Some(prev) = self.prev_term.take() {
                // SAFETY: prev was captured directly from libc::sigaction for SIGTERM.
                unsafe {
                    libc::sigaction(libc::SIGTERM, &prev, std::ptr::null_mut());
                }
            }
            if let Some(prev) = self.prev_int.take() {
                // SAFETY: prev was captured directly from libc::sigaction for SIGINT.
                unsafe {
                    libc::sigaction(libc::SIGINT, &prev, std::ptr::null_mut());
                }
            }
        }
        #[cfg(windows)]
        if self.installed {
            use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
            // SAFETY: removes the exact handler installed by ChildInterruptGuard::install.
            unsafe {
                SetConsoleCtrlHandler(Some(ignore_console_ctrl_handler), 0);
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
    let ctrl_guard = ChildInterruptGuard::install(cmd);
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            if let Some((l, _)) = lease_info {
                let _ = l.abort();
            }
            return Err(err.into());
        }
    };
    ctrl_guard.track_child(child.id());
    let Some((mut lease, lean_active)) = lease_info else {
        return Ok(ctrl_guard.wait_and_disarm_child(&mut child)?);
    };
    let slot = lease.target.parent().context("missing slot")?;
    let register = || -> Result<()> {
        let record = ChildRecord {
            pid: child.id(),
            start_time: process_start_time(child.id()),
        };
        let bytes = serde_json::to_vec(&record)?;
        let mut tmp = tempfile::NamedTempFile::new_in(slot)?;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        let child_path = slot.join("child.json");
        tmp.persist_noclobber(&child_path)?;
        crate::fs_util::sync_parent_dir(&child_path);
        Ok(())
    };
    match register() {
        Ok(()) => {
            if let Err(err) = lease.mark_registered() {
                eprintln!("dyrust: cannot mark child registered, crash recovery disabled: {err:#}");
            }
        }
        Err(err) => {
            eprintln!("dyrust: cannot register child, crash recovery disabled: {err:#}");
        }
    }
    let status = ctrl_guard.wait_and_disarm_child(&mut child)?;
    drop(ctrl_guard);
    let raw: Vec<OsString> = cmd.get_args().map(ToOwned::to_owned).collect();
    let is_clean = parse_cargo_invocation(&raw).is_some_and(|p| p.op == "clean");
    let in_place_eligible = status.success() && !is_clean;
    let pack =
        status.success() && settings.is_some_and(|s| s.pack_after_test) && test_intermediates(cmd);
    lease.finish(status.success(), pack, in_place_eligible, lean_active)?;
    Ok(status)
}

const DEFAULT_BUSY_WAIT_SECS: u64 = 30;
const BUSY_WARN_AFTER: Duration = Duration::from_secs(2);

fn parse_busy_wait_secs(raw: Option<&str>) -> u64 {
    raw.and_then(|s| s.trim().parse::<u64>().ok())
        .map_or(DEFAULT_BUSY_WAIT_SECS, |secs| secs.clamp(1, 3600))
}

pub(crate) fn busy_wait_limit() -> Duration {
    let raw = std::env::var("DYRUST_BUSY_WAIT_SECS").ok();
    Duration::from_secs(parse_busy_wait_secs(raw.as_deref()))
}

fn invoke(cmd: &mut Command) -> Result<ExitStatus> {
    let raw: Vec<OsString> = cmd.get_args().map(ToOwned::to_owned).collect();
    if parse_cargo_invocation(&raw).is_none() {
        crate::fs_util::debug_log("auto", "bypass: unmanaged cargo invocation");
        return execute(cmd, None, None);
    }
    let settings = settings::Settings::load()?;
    if !settings.enabled {
        crate::fs_util::debug_log("auto", "bypass: storage mode off");
        return execute(cmd, None, None);
    }
    let start = Instant::now();
    let limit = busy_wait_limit();
    let deadline = start + limit;
    let mut warned = false;
    loop {
        match prepare(cmd, settings.lean_test, deadline) {
            Err(err) if err.is::<Busy>() && start.elapsed() < limit => {
                if !warned && start.elapsed() >= BUSY_WARN_AFTER {
                    warned = true;
                    let slot = resolve_slot().unwrap_or_else(|_| "default".to_owned());
                    eprintln!(
                        "dyrust: waiting for active build or background pack in slot `{slot}`..."
                    );
                }
                crate::fs_util::debug_log("auto", "slot busy; retrying after yield request");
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
            cmd.env_remove("CARGO_INCREMENTAL")
                .env_remove("CARGO_BUILD_TARGET")
                .args(args);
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
        assert_eq!(
            clean,
            CleanAction::DropBuckets {
                profile: Some("release".into()),
                target_triples: Vec::new(),
                doc: false
            }
        );
        assert!(f.matches("release"));
        assert!(clean.matches_bucket("release"));
        assert!(!clean.matches_bucket("x86_64-unknown-linux-musl/release"));

        let (f, clean) = requested_restore(&cargo(&["clean", "--doc"]));
        assert_eq!(
            clean,
            CleanAction::DropBuckets {
                profile: None,
                target_triples: Vec::new(),
                doc: true
            }
        );
        assert!(f.matches("doc"));
        assert!(!f.matches("debug"));
        assert!(!f.matches("release"));
        assert!(clean.matches_bucket("doc"));
        assert!(!clean.matches_bucket("x86_64-unknown-linux-musl/doc"));

        let (f, clean) =
            requested_restore(&cargo(&["clean", "--target", "x86_64-unknown-linux-musl"]));
        assert_eq!(
            clean,
            CleanAction::DropBuckets {
                profile: None,
                target_triples: vec!["x86_64-unknown-linux-musl".into()],
                doc: false
            }
        );
        assert!(f.matches("x86_64-unknown-linux-musl/debug"));
        assert!(f.matches("x86_64-unknown-linux-musl/debug@incremental"));
        assert!(f.matches("x86_64-unknown-linux-musl/release"));
        assert!(!f.matches("debug"));
        assert!(clean.matches_bucket("x86_64-unknown-linux-musl/debug"));
        assert!(clean.matches_bucket("x86_64-unknown-linux-musl/release"));
        assert!(clean.matches_bucket("x86_64-unknown-linux-musl/doc"));
        assert!(!clean.matches_bucket("debug"));
        assert!(!clean.matches_bucket("release"));
        assert!(!clean.matches_bucket(crate::pack::ROOT_BUCKET));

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
        assert_eq!(
            clean,
            CleanAction::DropBuckets {
                profile: None,
                target_triples: vec![
                    "a-unknown-linux-gnu".to_owned(),
                    "b-unknown-linux-gnu".to_owned(),
                ],
                doc: false,
            }
        );
        assert!(clean.matches_bucket("a-unknown-linux-gnu/debug"));
        assert!(clean.matches_bucket("b-unknown-linux-gnu/release"));
        assert!(!clean.matches_bucket("c-unknown-linux-gnu/debug"));
        assert!(!clean.matches_bucket("debug"));
        assert!(!clean.matches_bucket(crate::pack::ROOT_BUCKET));
        assert!(f.matches("a-unknown-linux-gnu/debug"));
        assert!(f.matches("b-unknown-linux-gnu/release"));
        assert!(!f.matches("c-unknown-linux-gnu/debug"));

        let (f, clean) = requested_restore(&cargo(&[
            "clean",
            "--release",
            "--target",
            "x86_64-unknown-linux-musl",
        ]));
        assert_eq!(
            clean,
            CleanAction::DropBuckets {
                profile: Some("release".to_owned()),
                target_triples: vec!["x86_64-unknown-linux-musl".to_owned()],
                doc: false,
            }
        );
        assert!(!clean.matches_bucket("release"));
        assert!(!clean.matches_bucket("release@incremental"));
        assert!(clean.matches_bucket("x86_64-unknown-linux-musl/release"));
        assert!(clean.matches_bucket("x86_64-unknown-linux-musl/release@incremental"));
        assert!(!clean.matches_bucket("x86_64-unknown-linux-musl/debug"));
        assert!(f.matches("x86_64-unknown-linux-musl/release"));
        assert!(!f.matches("release"));
        assert!(!f.matches("release@incremental"));

        let (f, clean) = requested_restore(&cargo(&[
            "clean",
            "--doc",
            "--target",
            "x86_64-unknown-linux-musl",
        ]));
        assert_eq!(
            clean,
            CleanAction::DropBuckets {
                profile: None,
                target_triples: vec!["x86_64-unknown-linux-musl".to_owned()],
                doc: true,
            }
        );
        assert!(!clean.matches_bucket("doc"));
        assert!(clean.matches_bucket("x86_64-unknown-linux-musl/doc"));
        assert!(!clean.matches_bucket("x86_64-unknown-linux-musl/debug"));
        assert!(f.matches("x86_64-unknown-linux-musl/doc"));
        assert!(!f.matches("doc"));

        let mut env_build = cargo(&["build"]);
        env_build.env("CARGO_BUILD_TARGET", "x86_64-unknown-linux-musl");
        let (f, clean) = requested_restore(&env_build);
        assert_eq!(clean, CleanAction::None);
        assert!(f.matches("x86_64-unknown-linux-musl/debug"));
        assert!(!f.matches("x86_64-unknown-linux-musl/release"));

        let mut env_clean = cargo(&["clean"]);
        env_clean.env("CARGO_BUILD_TARGET", "x86_64-unknown-linux-musl");
        let (f, clean) = requested_restore(&env_clean);
        assert_eq!(
            clean,
            CleanAction::DropBuckets {
                profile: None,
                target_triples: vec!["x86_64-unknown-linux-musl".to_owned()],
                doc: false,
            }
        );
        assert!(f.matches("x86_64-unknown-linux-musl/debug"));
        assert!(!f.matches("debug"));
        assert!(clean.matches_bucket("x86_64-unknown-linux-musl/release"));
        assert!(!clean.matches_bucket("release"));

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
        clean_off
            .env("CARGO_INCREMENTAL", "0")
            .env_remove("CARGO_BUILD_TARGET")
            .args(["clean", "--target", "x86_64-unknown-linux-musl"]);
        let (f, clean) = requested_restore(&clean_off);
        assert_eq!(
            clean,
            CleanAction::DropBuckets {
                profile: None,
                target_triples: vec!["x86_64-unknown-linux-musl".to_owned()],
                doc: false,
            }
        );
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

        let (f, action) = requested_restore(
            Command::new("cargo")
                .env_remove("CARGO_BUILD_TARGET")
                .args(["clean", "--doc", "--release"]),
        );
        assert_eq!(
            action,
            CleanAction::DropBuckets {
                profile: None,
                target_triples: Vec::new(),
                doc: true
            }
        );
        assert!(f.matches("doc"));
        assert!(!f.matches("release"));
        assert!(!f.matches("release@incremental"));
    }

    #[test]
    fn unscoped_quarantine_clean_rejects_scoped_dry_run_and_unknown_args() {
        let cargo = |args: &[&str]| {
            let mut cmd = Command::new("cargo");
            cmd.env_remove("CARGO_BUILD_TARGET").args(args);
            cmd
        };
        for ok_args in [
            vec!["clean"],
            vec!["+stable", "clean"],
            vec!["--locked", "clean"],
            vec!["--color", "auto", "clean"],
            vec!["clean", "-v"],
            vec!["clean", "-vv"],
            vec!["clean", "--quiet", "--frozen", "--locked", "--offline"],
            vec!["clean", "--color", "never"],
            vec!["clean", "--color=always"],
            vec!["clean", "--manifest-path", "Cargo.toml"],
            vec!["clean", "--manifest-path=Cargo.toml"],
        ] {
            assert!(
                is_unscoped_quarantine_clean(&cargo(&ok_args)),
                "expected allowed: {ok_args:?}"
            );
        }
        for bad_args in [
            vec!["build"],
            vec!["clean", "-qv"],
            vec!["clean", "-vq"],
            vec!["clean", "-qq"],
            vec!["clean", "-vvv"],
            vec!["clean", "-v", "-q"],
            vec!["--quiet", "clean", "--verbose"],
            vec!["clean", "--locked", "--locked"],
            vec!["clean", "--color", "--dry-run"],
            vec!["clean", "--color=invalid"],
            vec!["--color=invalid", "clean"],
            vec!["--color", "auto", "clean", "--color", "never"],
            vec!["clean", "--manifest-path", "--dry-run"],
            vec!["clean", "--target", "x86_64-unknown-linux-musl"],
            vec![
                "clean",
                "--target",
                "a-unknown-linux-gnu",
                "--target",
                "b-unknown-linux-gnu",
            ],
            vec!["clean", "--release"],
            vec!["clean", "-r"],
            vec!["clean", "--profile", "dev"],
            vec!["clean", "--doc"],
            vec!["clean", "-p", "demo"],
            vec!["clean", "--package", "demo"],
            vec!["clean", "--workspace"],
            vec!["clean", "-n"],
            vec!["clean", "--dry-run"],
            vec!["clean", "--bogus"],
            vec!["clean", "--color"],
            vec!["clean", "--manifest-path"],
            vec!["clean", "extra"],
            vec!["clean", "--"],
        ] {
            assert!(
                !is_unscoped_quarantine_clean(&cargo(&bad_args)),
                "expected rejected: {bad_args:?}"
            );
        }
        assert!(
            !is_unscoped_quarantine_clean(
                cargo(&["clean"]).env("CARGO_BUILD_TARGET", "x86_64-unknown-linux-musl")
            ),
            "CARGO_BUILD_TARGET must disqualify quarantine recovery clean"
        );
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
    fn profile_and_target_validation_bypasses_unsafe_components() {
        let os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(!should_bypass_invocation(
            "build",
            &os(&["--profile", "dev-fast"])
        ));
        assert!(!should_bypass_invocation(
            "build",
            &os(&["--target", "x86_64-unknown-linux-gnu"])
        ));
        assert!(!should_bypass_invocation(
            "zigbuild",
            &os(&["--target", "x86_64-unknown-linux-gnu.2.17"])
        ));
        assert!(!should_bypass_invocation(
            "nextest",
            &os(&["run", "--cargo-profile", "dev-fast"])
        ));
        for bad in [
            vec!["--profile", "../../escape"],
            vec!["--profile=/abs"],
            vec!["--profile", "CON"],
            vec!["--profile", "doc"],
            vec!["--profile", "deps"],
            vec!["--profile", "_root"],
            vec!["--profile", "a/b"],
            vec!["--profile"],
            vec!["--target", "../evil"],
            vec!["--target=custom.json"],
            vec!["--target", "C:\\temp"],
            vec!["--target"],
        ] {
            assert!(should_bypass_invocation("build", &os(&bad)), "{bad:?}");
        }
        assert!(should_bypass_invocation(
            "nextest",
            &os(&["run", "--cargo-profile", "../escape"])
        ));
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

    #[test]
    fn child_record_parses_legacy_and_structured_formats_and_detects_pid_reuse() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let legacy = temp.path().join("legacy.json");
        std::fs::write(&legacy, "4242")?;
        assert_eq!(
            read_child_record(&legacy)?,
            ChildRecord {
                pid: 4242,
                start_time: None,
            }
        );
        let structured = temp.path().join("structured.json");
        std::fs::write(&structured, r#"{"pid":4242,"start_time":999}"#)?;
        assert_eq!(
            read_child_record(&structured)?,
            ChildRecord {
                pid: 4242,
                start_time: Some(999),
            }
        );
        let bad = temp.path().join("bad.json");
        std::fs::write(&bad, "\"not-a-pid\"")?;
        assert!(read_child_record(&bad).is_err());

        let me = std::process::id();
        if let Some(real_start) = process_start_time(me) {
            assert!(!child_process_gone(ChildRecord {
                pid: me,
                start_time: Some(real_start),
            }));
            assert!(child_process_gone(ChildRecord {
                pid: me,
                start_time: Some(real_start.wrapping_add(1)),
            }));
        }
        assert!(!child_process_gone(ChildRecord {
            pid: 0,
            start_time: Some(1),
        }));
        Ok(())
    }

    #[test]
    fn parse_linux_proc_stat_handles_spaces_and_parens_in_comm() {
        let stat = "1234 (my (weird) proc) S 1 1234 1234 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 1024 100 18446744073709551615";
        assert_eq!(parse_linux_proc_stat_starttime(stat), Some(987654));
        assert!(!parse_linux_proc_stat_is_dead(stat));
        let zombie = "1234 (my (weird) proc) Z 1 1234 1234 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0 0";
        assert!(parse_linux_proc_stat_is_dead(zombie));
        let dead = "1234 (proc) X 1 1234 1234 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0 0";
        assert!(parse_linux_proc_stat_is_dead(dead));
        assert!(!parse_linux_proc_stat_is_dead("malformed"));
        assert_eq!(parse_linux_proc_stat_starttime("1234 (short) S 1"), None);
        assert_eq!(parse_linux_proc_stat_starttime("malformed"), None);
    }

    #[test]
    fn parse_busy_wait_secs_handles_defaults_clamping_and_invalid_values() {
        assert_eq!(parse_busy_wait_secs(None), 30);
        assert_eq!(parse_busy_wait_secs(Some("")), 30);
        assert_eq!(parse_busy_wait_secs(Some("abc")), 30);
        assert_eq!(parse_busy_wait_secs(Some("0")), 1);
        assert_eq!(parse_busy_wait_secs(Some("45")), 45);
        assert_eq!(parse_busy_wait_secs(Some("99999")), 3600);
    }

    #[cfg(unix)]
    #[test]
    fn wait_child_fallback_disarm_clears_pid_before_returning() -> Result<()> {
        use std::sync::atomic::Ordering;

        let mut immediate = Command::new("sh").args(["-c", "exit 0"]).spawn()?;
        ACTIVE_CHILD_PID.store(i32::try_from(immediate.id())?, Ordering::SeqCst);
        TERM_RECEIVED.store(true, Ordering::SeqCst);
        assert!(wait_child_fallback_disarm(&mut immediate)?.success());
        assert_eq!(ACTIVE_CHILD_PID.load(Ordering::SeqCst), 0);
        assert!(!TERM_RECEIVED.load(Ordering::SeqCst));

        let mut delayed = Command::new("sh")
            .args(["-c", "sleep 0.05; exit 0"])
            .spawn()?;
        ACTIVE_CHILD_PID.store(i32::try_from(delayed.id())?, Ordering::SeqCst);
        TERM_RECEIVED.store(true, Ordering::SeqCst);
        assert!(wait_child_fallback_disarm(&mut delayed)?.success());
        assert_eq!(ACTIVE_CHILD_PID.load(Ordering::SeqCst), 0);
        assert!(!TERM_RECEIVED.load(Ordering::SeqCst));
        Ok(())
    }
}

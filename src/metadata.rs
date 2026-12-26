use crate::{
    cargo_home,
    fs_util::{
        ensure_dir_create, ensure_regular, is_plain_dir, is_plain_path, read_json,
        write_json_atomic,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

const TOOLCHAIN_ENV_KEYS: [&str; 13] = [
    "RUSTC",
    "CARGO_BUILD_RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_PROFILE_DEV_DEBUG",
    "CARGO_PROFILE_TEST_DEBUG",
    "CARGO_PROFILE_DEV_STRIP",
    "CARGO_PROFILE_TEST_STRIP",
];
const LEAN_OVERRIDE_ENV_KEYS: [&str; 7] = [
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_PROFILE_DEV_DEBUG",
    "CARGO_PROFILE_TEST_DEBUG",
    "CARGO_PROFILE_DEV_STRIP",
    "CARGO_PROFILE_TEST_STRIP",
];
const META_CACHE_ENV_KEYS: [&str; 10] = [
    "CARGO",
    "RUSTUP_TOOLCHAIN",
    "RUSTUP_HOME",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_TARGET",
    "CARGO_HOME",
    "HOME",
    "USERPROFILE",
];
const MAX_CACHE_ENTRIES: usize = 128;
const MAX_WATCHED_FILES: usize = 512;
const MAX_MEMBER_ANCESTOR_DEPTH: usize = 8;
const RACY_MARGIN_NANOS: u128 = 2_000_000_000;

pub(crate) fn is_target_rustflags_key(key: &std::ffi::OsStr) -> bool {
    key.to_str()
        .is_some_and(|s| s.starts_with("CARGO_TARGET_") && s.ends_with("_RUSTFLAGS"))
}

fn target_rustflags_vars() -> Vec<(OsString, OsString)> {
    let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
        .filter(|(k, _)| is_target_rustflags_key(k))
        .collect();
    vars.sort_by(|a, b| a.0.cmp(&b.0));
    vars
}

pub(crate) fn any_toolchain_env_set() -> bool {
    TOOLCHAIN_ENV_KEYS
        .iter()
        .any(|k| std::env::var_os(k).is_some())
        || !target_rustflags_vars().is_empty()
}

fn hash_toolchain_env(rustc_vv: &str, lean_test: bool) -> String {
    let mut hasher = Sha256::new();
    let normalized = rustc_vv.replace("\r\n", "\n");
    hasher.update(normalized.trim().as_bytes());
    hasher.update([0u8]);
    let mut lean_override_set = false;
    for key in TOOLCHAIN_ENV_KEYS {
        hasher.update(key.as_bytes());
        match std::env::var_os(key) {
            Some(val) => {
                if LEAN_OVERRIDE_ENV_KEYS.contains(&key) {
                    lean_override_set = true;
                }
                hasher.update([1u8]);
                hasher.update(val.as_encoded_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update([0u8]);
    }
    let target_flags = target_rustflags_vars();
    if !target_flags.is_empty() {
        lean_override_set = true;
    }
    for (k, v) in target_flags {
        hasher.update([2u8]);
        hasher.update(k.as_encoded_bytes());
        hasher.update([1u8]);
        hasher.update(v.as_encoded_bytes());
        hasher.update([0u8]);
    }
    hasher.update([u8::from(lean_test && !lean_override_set)]);
    hex::encode(hasher.finalize())[..16].to_owned()
}

pub(crate) fn toolchain_key_from_rustc_info(target_dir: &Path, lean_test: bool) -> Option<String> {
    let data: Value = read_json(&target_dir.join(".rustc_info.json")).ok()?;
    let outputs = data.get("outputs")?.as_object()?;
    let mut unique = HashSet::new();
    for entry in outputs.values() {
        if entry.get("success").and_then(Value::as_bool) != Some(true) {
            continue;
        }
        if let Some(stdout) = entry.get("stdout").and_then(Value::as_str)
            && stdout.starts_with("rustc ")
            && stdout.contains("commit-hash:")
        {
            unique.insert(stdout.replace("\r\n", "\n").trim().to_owned());
        }
    }
    if unique.len() != 1 {
        return None;
    }
    let stdout = unique.into_iter().next()?;
    Some(hash_toolchain_env(&stdout, lean_test))
}

pub(crate) fn toolchain_key_from_cmd(
    toolchain_arg: Option<&OsStr>,
    lean_test: bool,
) -> Option<String> {
    let mut cmd = if let Some(rustc) = std::env::var_os("RUSTC")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("CARGO_BUILD_RUSTC").filter(|v| !v.is_empty()))
    {
        Command::new(rustc)
    } else if let Some(tool) = toolchain_arg {
        let mut c = Command::new("rustc");
        c.arg(tool);
        c
    } else {
        Command::new("rustc")
    };
    let out = cmd.arg("-vV").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8(out.stdout).ok()?;
    Some(hash_toolchain_env(&stdout, lean_test))
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct WorkspaceMemberInfo {
    pub name: String,
    pub rel_dir: String,
    pub has_proc_macro: bool,
    pub has_build_script: bool,
    pub has_external_path_dep: bool,
    pub workspace_deps: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct ResolvedMetadata {
    pub workspace_root: PathBuf,
    pub target_directory: String,
    pub workspace_members: HashSet<String>,
    pub member_manifests: Vec<PathBuf>,
    pub member_info: Vec<WorkspaceMemberInfo>,
}

#[derive(Serialize, Deserialize)]
struct WatchedFile {
    path: PathBuf,
    exists: bool,
    #[serde(default)]
    is_dir: bool,
    #[serde(default)]
    is_symlink: bool,
    len: u64,
    mtime_nanos: u128,
}

#[derive(Serialize, Deserialize)]
struct CachedMetadata {
    workspace_root: PathBuf,
    target_directory: String,
    workspace_members: Vec<String>,
    #[serde(default)]
    member_info: Vec<WorkspaceMemberInfo>,
    watched: Vec<WatchedFile>,
}

fn rel_slash(path: &Path) -> String {
    let joined = path
        .iter()
        .map(|s| s.to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    if joined.is_empty() {
        ".".to_owned()
    } else {
        joined
    }
}

pub(crate) fn git_worktree_info(workspace_root: &Path) -> Option<(PathBuf, PathBuf, String)> {
    let ws_canon = workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_owned());
    let mut git_root = None;
    for anc in ws_canon.ancestors() {
        let dot_git = anc.join(".git");
        if let Ok(meta) = dot_git.symlink_metadata() {
            if !is_plain_path(&dot_git, &meta) {
                return None;
            }
            git_root = Some((anc.to_owned(), dot_git, meta));
            break;
        }
    }
    let (root_dir, dot_git, meta) = git_root?;
    let (worktree_git_dir, common_git_dir) = if meta.is_dir() {
        let dir = dot_git.canonicalize().unwrap_or(dot_git);
        (dir.clone(), dir)
    } else if meta.is_file() {
        let content = fs::read_to_string(&dot_git).ok()?;
        let raw = content
            .lines()
            .find_map(|line| line.trim().strip_prefix("gitdir:"))?
            .trim();
        if raw.is_empty() {
            return None;
        }
        let raw_path = PathBuf::from(raw);
        let wt_dir = if raw_path.is_absolute() {
            raw_path
        } else {
            root_dir.join(raw_path)
        };
        let wt_canon = wt_dir.canonicalize().ok()?;
        let commondir_file = wt_canon.join("commondir");
        let common = if commondir_file.symlink_metadata().is_ok_and(|m| m.is_file()) {
            let rel = fs::read_to_string(&commondir_file).ok()?;
            let trimmed = rel.trim();
            if trimmed.is_empty() {
                wt_canon.clone()
            } else {
                let p = PathBuf::from(trimmed);
                let resolved = if p.is_absolute() { p } else { wt_canon.join(p) };
                resolved.canonicalize().ok()?
            }
        } else {
            wt_canon.clone()
        };
        (wt_canon, common)
    } else {
        return None;
    };
    let rel = ws_canon.strip_prefix(&root_dir).ok()?;
    Some((worktree_git_dir, common_git_dir, rel_slash(rel)))
}

pub(crate) fn repo_lineage(workspace_root: &Path) -> Option<String> {
    let (_, common_git_dir, rel) = git_worktree_info(workspace_root)?;
    let mut hasher = Sha256::new();
    hasher.update(common_git_dir.as_os_str().as_encoded_bytes());
    hasher.update([0u8]);
    hasher.update(rel.as_bytes());
    Some(hex::encode(hasher.finalize())[..32].to_owned())
}

pub(crate) fn git_index_path(workspace_root: &Path) -> Option<PathBuf> {
    let (worktree_git_dir, _, _) = git_worktree_info(workspace_root)?;
    Some(worktree_git_dir.join("index"))
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
}

pub(crate) fn meta_cache_key(
    cwd: &Path,
    manifest_arg: Option<&Path>,
    toolchain_arg: Option<&OsStr>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(cwd.as_os_str().as_encoded_bytes());
    hasher.update([0u8]);
    if let Some(m) = manifest_arg {
        hasher.update([1u8]);
        hasher.update(m.as_os_str().as_encoded_bytes());
    } else {
        hasher.update([0u8]);
    }
    hasher.update([0u8]);
    if let Some(t) = toolchain_arg {
        hasher.update([1u8]);
        hasher.update(t.as_encoded_bytes());
    } else {
        hasher.update([0u8]);
    }
    for key in META_CACHE_ENV_KEYS {
        hasher.update([0u8]);
        hasher.update(key.as_bytes());
        match std::env::var_os(key) {
            Some(v) => {
                hasher.update([1u8]);
                hasher.update(v.as_encoded_bytes());
            }
            None => hasher.update([0u8]),
        }
    }
    hex::encode(hasher.finalize())
}

fn snapshot_watched(path: PathBuf) -> WatchedFile {
    match path.symlink_metadata() {
        Ok(meta) => WatchedFile {
            is_dir: meta.is_dir(),
            is_symlink: !is_plain_path(&path, &meta),
            path,
            exists: true,
            len: meta.len(),
            mtime_nanos: meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos()),
        },
        Err(_) => WatchedFile {
            path,
            exists: false,
            is_dir: false,
            is_symlink: false,
            len: 0,
            mtime_nanos: 0,
        },
    }
}

fn collect_watched_files(
    cwd: &Path,
    manifest_arg: Option<&Path>,
    resolved: &ResolvedMetadata,
) -> Option<Vec<WatchedFile>> {
    let cwd_canon = cwd.canonicalize().unwrap_or_else(|_| cwd.to_owned());
    let ws_canon = resolved
        .workspace_root
        .canonicalize()
        .unwrap_or_else(|_| resolved.workspace_root.clone());
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut add = |p: PathBuf| -> bool {
        if seen.insert(p.clone()) {
            if out.len() >= MAX_WATCHED_FILES {
                return false;
            }
            out.push(snapshot_watched(p));
        }
        true
    };
    let workspace_root = ws_canon.as_path();
    if !add(workspace_root.to_owned()) {
        return None;
    }
    if cwd != cwd_canon.as_path() && (!add(cwd.to_owned()) || !add(cwd.join("Cargo.toml"))) {
        return None;
    }
    if !add(cwd_canon.join("Cargo.toml"))
        || !add(workspace_root.join("Cargo.toml"))
        || !add(workspace_root.join("Cargo.lock"))
    {
        return None;
    }
    if let Some(m) = manifest_arg {
        let raw_abs = if m.is_absolute() {
            m.to_owned()
        } else {
            cwd.join(m)
        };
        let abs = raw_abs.canonicalize().unwrap_or_else(|_| raw_abs.clone());
        if !add(abs.clone()) || (raw_abs != abs && !add(raw_abs)) {
            return None;
        }
    }
    let mut scanned_dirs = HashSet::new();
    for raw_manifest in &resolved.member_manifests {
        let manifest = raw_manifest
            .canonicalize()
            .unwrap_or_else(|_| raw_manifest.clone());
        if !add(manifest.clone()) {
            return None;
        }
        let Some(member_dir) = manifest.parent() else {
            continue;
        };
        if !add(member_dir.to_owned()) {
            return None;
        }
        if !member_dir.starts_with(workspace_root) {
            continue;
        }
        let mut cur = member_dir.parent();
        let mut depth = 0usize;
        while let Some(anc) = cur {
            if !anc.starts_with(workspace_root) {
                break;
            }
            if depth >= MAX_MEMBER_ANCESTOR_DEPTH {
                return None;
            }
            if !add(anc.to_owned()) {
                return None;
            }
            if anc == workspace_root {
                if member_dir != workspace_root && scanned_dirs.insert(anc.to_owned()) {
                    let entries = fs::read_dir(anc).ok()?;
                    let mut child_dirs = 0usize;
                    for entry in entries {
                        let entry = entry.ok()?;
                        let path = entry.path();
                        let meta = path.symlink_metadata().ok()?;
                        if !is_plain_path(&path, &meta) {
                            return None;
                        }
                        if meta.is_dir() {
                            if entry.file_name().to_str().is_some_and(|n| {
                                matches!(
                                    n,
                                    ".git"
                                        | "target"
                                        | ".cargo"
                                        | "node_modules"
                                        | ".hg"
                                        | ".svn"
                                        | ".dyrust"
                                )
                            }) {
                                continue;
                            }
                            child_dirs += 1;
                            if child_dirs > 32 {
                                return None;
                            }
                            if !add(path.join("Cargo.toml")) || !add(path) {
                                return None;
                            }
                        }
                    }
                }
                break;
            }
            if scanned_dirs.insert(anc.to_owned()) {
                let entries = fs::read_dir(anc).ok()?;
                let mut child_dirs = 0usize;
                for entry in entries {
                    let entry = entry.ok()?;
                    let path = entry.path();
                    let meta = path.symlink_metadata().ok()?;
                    if !is_plain_path(&path, &meta) {
                        return None;
                    }
                    if meta.is_dir() {
                        child_dirs += 1;
                        if child_dirs > 32 {
                            return None;
                        }
                        if !add(path.join("Cargo.toml")) || !add(path) {
                            return None;
                        }
                    }
                }
            }
            cur = anc.parent();
            depth += 1;
        }
    }
    for anc in cwd_canon.ancestors() {
        if !add(anc.join("Cargo.toml")) {
            return None;
        }
        if anc == workspace_root {
            break;
        }
    }
    for start in [cwd_canon.as_path(), workspace_root] {
        for anc in start.ancestors() {
            if !add(anc.join(".cargo")) {
                return None;
            }
            for rel in [
                ".cargo/config.toml",
                ".cargo/config",
                "rust-toolchain.toml",
                "rust-toolchain",
            ] {
                if !add(anc.join(rel)) {
                    return None;
                }
            }
        }
    }
    if let Some(home) = cargo_home::cargo_home_dir()
        && (!add(home.join("config.toml")) || !add(home.join("config")))
    {
        return None;
    }
    Some(out)
}

fn watched_valid(watched: &[WatchedFile]) -> bool {
    let now = now_nanos();
    for entry in watched {
        if entry.is_symlink {
            return false;
        }
        match entry.path.symlink_metadata() {
            Ok(meta) => {
                if !entry.exists
                    || !is_plain_path(&entry.path, &meta)
                    || entry.is_dir != meta.is_dir()
                    || (!entry.is_dir && meta.len() != entry.len)
                {
                    return false;
                }
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                if mtime != entry.mtime_nanos || now.saturating_sub(mtime) < RACY_MARGIN_NANOS {
                    return false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if entry.exists {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

pub(crate) fn load_cached(cache_dir: &Path, key: &str) -> Option<ResolvedMetadata> {
    if !is_plain_dir(cache_dir) {
        return None;
    }
    let path = cache_dir.join(format!("{key}.json"));
    let cached: CachedMetadata = read_json(&path).ok()?;
    if !watched_valid(&cached.watched) {
        return None;
    }
    if !cached.workspace_members.is_empty() && cached.member_info.is_empty() {
        return None;
    }
    Some(ResolvedMetadata {
        workspace_root: cached.workspace_root,
        target_directory: cached.target_directory,
        workspace_members: cached.workspace_members.into_iter().collect(),
        member_manifests: Vec::new(),
        member_info: cached.member_info,
    })
}

pub(crate) fn save_cached(
    cache_dir: &Path,
    key: &str,
    cwd: &Path,
    manifest_arg: Option<&Path>,
    resolved: &ResolvedMetadata,
) {
    if ensure_dir_create(cache_dir).is_err() {
        return;
    }
    if let Ok(entries) = fs::read_dir(cache_dir) {
        let mut files: Vec<(SystemTime, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.extension().and_then(OsStr::to_str) != Some("json") {
                    return None;
                }
                let meta = p.symlink_metadata().ok()?;
                if !is_plain_path(&p, &meta) || !meta.is_file() {
                    return None;
                }
                let mtime = meta.modified().ok()?;
                Some((mtime, p))
            })
            .collect();
        if files.len() >= MAX_CACHE_ENTRIES {
            files.sort_by_key(|(t, _)| *t);
            let remove_count = files.len() + 1 - MAX_CACHE_ENTRIES;
            for (_, p) in files.into_iter().take(remove_count) {
                if ensure_regular(&p).is_ok() {
                    let _ = fs::remove_file(p);
                }
            }
        }
    }
    let Some(watched) = collect_watched_files(cwd, manifest_arg, resolved) else {
        return;
    };
    let mut members: Vec<String> = resolved.workspace_members.iter().cloned().collect();
    members.sort();
    let cached = CachedMetadata {
        workspace_root: resolved.workspace_root.clone(),
        target_directory: resolved.target_directory.clone(),
        workspace_members: members,
        member_info: resolved.member_info.clone(),
        watched,
    };
    let _ = write_json_atomic(&cache_dir.join(format!("{key}.json")), &cached, false);
}

pub(crate) fn clear_cache(root: &Path) {
    let dir = root.join("meta-cache");
    if is_plain_dir(&dir) && crate::pack::walk(&dir, |_, _| Ok(())).is_ok() {
        let _ = crate::fs_util::remove_dir_all_safe(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toolchain_hash_normalizes_line_endings_and_tracks_lean_flag() {
        let lf = "rustc 1.93.0\ncommit-hash: abc\n";
        let crlf = "rustc 1.93.0\r\ncommit-hash: abc\r\n";
        assert_eq!(
            hash_toolchain_env(lf, false),
            hash_toolchain_env(crlf, false)
        );
        let any_env = LEAN_OVERRIDE_ENV_KEYS
            .iter()
            .any(|k| std::env::var_os(k).is_some());
        if !any_env {
            assert_ne!(hash_toolchain_env(lf, false), hash_toolchain_env(lf, true));
        }
    }

    #[test]
    fn toolchain_key_parses_rustc_info_json() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let stdout = "rustc 1.93.0\ncommit-hash: deadbeef\n";
        let json = serde_json::json!({
            "rustc_fingerprint": 1,
            "outputs": {
                "1": { "success": true, "stdout": "not-rustc" },
                "2": { "success": true, "stdout": stdout }
            }
        });
        fs::write(
            temp.path().join(".rustc_info.json"),
            serde_json::to_vec(&json)?,
        )?;
        assert_eq!(
            toolchain_key_from_rustc_info(temp.path(), false),
            Some(hash_toolchain_env(stdout, false))
        );
        let multi = serde_json::json!({
            "rustc_fingerprint": 1,
            "outputs": {
                "1": { "success": true, "stdout": stdout },
                "2": { "success": true, "stdout": "rustc 1.94.0\ncommit-hash: cafebabe\n" }
            }
        });
        fs::write(
            temp.path().join(".rustc_info.json"),
            serde_json::to_vec(&multi)?,
        )?;
        assert_eq!(toolchain_key_from_rustc_info(temp.path(), false), None);
        Ok(())
    }

    fn set_test_mtime(path: &Path, time: SystemTime) -> anyhow::Result<()> {
        let mut opts = fs::OpenOptions::new();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
            opts.write(true);
            if path.is_dir() {
                opts.custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
            }
        }
        #[cfg(not(windows))]
        {
            if path.is_dir() {
                opts.read(true);
            } else {
                opts.write(true);
            }
        }
        opts.open(path)?.set_modified(time)?;
        Ok(())
    }

    #[test]
    fn meta_cache_invalidates_on_manifest_or_new_config_file() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let ws = temp.path().join("ws");
        let cache = temp.path().join("meta-cache");
        fs::create_dir_all(&ws)?;
        let manifest = ws.join("Cargo.toml");
        fs::write(&manifest, "[package]\nname='demo'\n")?;
        let old = SystemTime::now() - std::time::Duration::from_secs(10);
        set_test_mtime(&manifest, old)?;
        set_test_mtime(&ws, old)?;

        let resolved = ResolvedMetadata {
            workspace_root: ws.clone(),
            target_directory: ws.join("target").to_string_lossy().into_owned(),
            workspace_members: ["demo".to_owned()].into_iter().collect(),
            member_manifests: Vec::new(),
            member_info: vec![WorkspaceMemberInfo {
                name: "demo".to_owned(),
                rel_dir: ".".to_owned(),
                has_proc_macro: false,
                has_build_script: false,
                has_external_path_dep: false,
                workspace_deps: Vec::new(),
            }],
        };
        let key = meta_cache_key(&ws, None, None);
        save_cached(&cache, &key, &ws, None, &resolved);
        assert!(load_cached(&cache, &key).is_some());

        let cargo_dir = ws.join(".cargo");
        fs::create_dir(&cargo_dir)?;
        let cfg = cargo_dir.join("config.toml");
        fs::write(&cfg, "[build]\njobs = 1\n")?;
        assert!(load_cached(&cache, &key).is_none());

        set_test_mtime(&cfg, old)?;
        set_test_mtime(&cargo_dir, old)?;
        set_test_mtime(&ws, old)?;
        save_cached(&cache, &key, &ws, None, &resolved);
        assert!(load_cached(&cache, &key).is_some());
        clear_cache(temp.path());
        assert!(!cache.exists());
        Ok(())
    }

    #[test]
    fn meta_cache_watches_member_manifests_parent_dirs_and_rejects_symlinks() -> anyhow::Result<()>
    {
        let temp = tempfile::tempdir()?;
        let ws = temp.path().join("ws");
        let crates_dir = ws.join("crates");
        let member_dir = crates_dir.join("alpha");
        let cache = temp.path().join("meta-cache");
        fs::create_dir_all(&member_dir)?;
        let ws_manifest = ws.join("Cargo.toml");
        let member_manifest = member_dir.join("Cargo.toml");
        fs::write(&ws_manifest, "[workspace]\nmembers=['crates/*']\n")?;
        fs::write(&member_manifest, "[package]\nname='alpha'\n")?;
        let old = SystemTime::now() - std::time::Duration::from_secs(10);
        for p in [
            &ws_manifest,
            &member_manifest,
            &crates_dir,
            &ws,
            &member_dir,
        ] {
            set_test_mtime(p, old)?;
        }
        let ws_canon = ws.canonicalize()?;
        let member_canon = member_manifest.canonicalize()?;
        let crates_canon = crates_dir.canonicalize()?;
        let member_dir_canon = member_dir.canonicalize()?;
        let resolved = ResolvedMetadata {
            workspace_root: ws_canon.clone(),
            target_directory: ws.join("target").to_string_lossy().into_owned(),
            workspace_members: ["alpha".to_owned()].into_iter().collect(),
            member_manifests: vec![member_manifest.clone()],
            member_info: vec![WorkspaceMemberInfo {
                name: "alpha".to_owned(),
                rel_dir: "crates/alpha".to_owned(),
                has_proc_macro: false,
                has_build_script: false,
                has_external_path_dep: false,
                workspace_deps: Vec::new(),
            }],
        };
        let key = meta_cache_key(&ws, None, None);
        save_cached(&cache, &key, &ws, None, &resolved);
        let watched = collect_watched_files(&ws, None, &resolved).unwrap();
        assert!(watched.iter().any(|w| w.path == member_canon));
        assert!(
            watched
                .iter()
                .any(|w| w.path == member_dir_canon && w.is_dir)
        );
        assert!(watched.iter().any(|w| w.path == crates_canon && w.is_dir));
        assert!(watched.iter().any(|w| w.path == ws_canon.join(".cargo")));

        let cached_path = cache.join(format!("{key}.json"));
        let mut cached: CachedMetadata = read_json(&cached_path)?;
        if let Some(entry) = cached.watched.iter_mut().find(|w| w.path == member_canon) {
            entry.is_symlink = true;
        }
        assert!(!watched_valid(&cached.watched));

        fs::write(
            &member_manifest,
            "[package]\nname='alpha'\nversion='0.2.0'\n",
        )?;
        assert!(load_cached(&cache, &key).is_none());

        for p in [&member_manifest, &crates_dir, &ws, &member_dir] {
            set_test_mtime(p, old)?;
        }
        save_cached(&cache, &key, &ws, None, &resolved);
        assert!(load_cached(&cache, &key).is_some());
        let beta = crates_dir.join("beta");
        fs::create_dir(&beta)?;
        assert!(load_cached(&cache, &key).is_none());

        let group_alpha = crates_dir.join("group/alpha2");
        fs::create_dir_all(&group_alpha)?;
        let nested_manifest = group_alpha.join("Cargo.toml");
        fs::write(&nested_manifest, "[package]\nname='alpha2'\n")?;
        for p in [
            &ws_manifest,
            &member_manifest,
            &member_dir,
            &beta,
            &nested_manifest,
            &group_alpha,
            crates_dir.join("group").as_path(),
            &crates_dir,
            &ws,
        ] {
            set_test_mtime(p, old)?;
        }
        let nested_resolved = ResolvedMetadata {
            workspace_root: ws_canon,
            target_directory: ws.join("target").to_string_lossy().into_owned(),
            workspace_members: ["alpha2".to_owned()].into_iter().collect(),
            member_manifests: vec![nested_manifest],
            member_info: vec![WorkspaceMemberInfo {
                name: "alpha2".to_owned(),
                rel_dir: "crates/group/alpha2".to_owned(),
                has_proc_macro: false,
                has_build_script: false,
                has_external_path_dep: false,
                workspace_deps: Vec::new(),
            }],
        };
        save_cached(&cache, &key, &ws, None, &nested_resolved);
        assert!(load_cached(&cache, &key).is_some());
        fs::create_dir(crates_dir.join("group/beta2"))?;
        assert!(load_cached(&cache, &key).is_none());

        let ws_root_member = ws.join("pkg1");
        let ws_empty_dir = ws.join("pkg2");
        fs::create_dir(&ws_root_member)?;
        fs::create_dir(&ws_empty_dir)?;
        let pkg1_manifest = ws_root_member.join("Cargo.toml");
        fs::write(&pkg1_manifest, "[package]\nname='pkg1'\n")?;
        for p in [
            &ws_manifest,
            &pkg1_manifest,
            &ws_root_member,
            &ws_empty_dir,
            &crates_dir,
            &ws,
        ] {
            set_test_mtime(p, old)?;
        }
        let star_resolved = ResolvedMetadata {
            workspace_root: ws.canonicalize()?,
            target_directory: ws.join("target").to_string_lossy().into_owned(),
            workspace_members: ["pkg1".to_owned()].into_iter().collect(),
            member_manifests: vec![pkg1_manifest],
            member_info: vec![WorkspaceMemberInfo {
                name: "pkg1".to_owned(),
                rel_dir: "pkg1".to_owned(),
                has_proc_macro: false,
                has_build_script: false,
                has_external_path_dep: false,
                workspace_deps: Vec::new(),
            }],
        };
        save_cached(&cache, &key, &ws, None, &star_resolved);
        assert!(load_cached(&cache, &key).is_some());
        fs::write(ws_empty_dir.join("Cargo.toml"), "[package]\nname='pkg2'\n")?;
        assert!(load_cached(&cache, &key).is_none());

        set_test_mtime(&ws_empty_dir, old)?;
        set_test_mtime(&ws_empty_dir.join("Cargo.toml"), old)?;
        set_test_mtime(&ws, old)?;
        save_cached(&cache, &key, &ws, None, &star_resolved);
        assert!(load_cached(&cache, &key).is_some());
        fs::create_dir(ws_empty_dir.join("sub_member"))?;
        assert!(load_cached(&cache, &key).is_none());

        let deep_dir = ws.join("d1/d2/d3/d4/d5/d6/d7/d8/d9/d10");
        fs::create_dir_all(&deep_dir)?;
        let deep_manifest = deep_dir.join("Cargo.toml");
        fs::write(&deep_manifest, "[package]\nname='deep'\n")?;
        let deep_resolved = ResolvedMetadata {
            workspace_root: ws.canonicalize()?,
            target_directory: ws.join("target").to_string_lossy().into_owned(),
            workspace_members: ["deep".to_owned()].into_iter().collect(),
            member_manifests: vec![deep_manifest],
            member_info: Vec::new(),
        };
        assert!(collect_watched_files(&ws, None, &deep_resolved).is_none());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn meta_cache_accepts_wof_compressed_manifest() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let ws = temp.path().join("ws");
        let cache = temp.path().join("meta-cache");
        fs::create_dir_all(&ws)?;
        let manifest = ws.join("Cargo.toml");
        let mut content = "[package]\nname='demo'\n".to_owned();
        content.push_str(&" ".repeat(8192));
        fs::write(&manifest, content)?;
        let backend = crate::os_compress::detect_backend(&ws);
        assert!(crate::os_compress::compress_file_in_place(
            &manifest, backend
        )?);
        let old = SystemTime::now() - std::time::Duration::from_secs(10);
        set_test_mtime(&manifest, old)?;
        set_test_mtime(&ws, old)?;

        let resolved = ResolvedMetadata {
            workspace_root: ws.canonicalize()?,
            target_directory: ws.join("target").to_string_lossy().into_owned(),
            workspace_members: ["demo".to_owned()].into_iter().collect(),
            member_manifests: Vec::new(),
            member_info: vec![WorkspaceMemberInfo {
                name: "demo".to_owned(),
                rel_dir: ".".to_owned(),
                has_proc_macro: false,
                has_build_script: false,
                has_external_path_dep: false,
                workspace_deps: Vec::new(),
            }],
        };
        let key = meta_cache_key(&ws, None, None);
        save_cached(&cache, &key, &ws, None, &resolved);
        assert!(load_cached(&cache, &key).is_some());
        Ok(())
    }

    #[test]
    fn repo_lineage_and_cache_invalidation_for_missing_member_info() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let plain = temp.path().join("plain");
        fs::create_dir_all(&plain)?;
        assert!(git_worktree_info(&plain).is_none());
        assert!(repo_lineage(&plain).is_none());
        assert!(git_index_path(&plain).is_none());

        let main_repo = temp.path().join("repo");
        let common_git = main_repo.join(".git");
        let wt_git = common_git.join("worktrees/wt1");
        let sub = main_repo.join("sub");
        let wt = temp.path().join("wt1");
        let wt_sub = wt.join("sub");
        fs::create_dir_all(&wt_git)?;
        fs::create_dir_all(&sub)?;
        fs::create_dir_all(&wt_sub)?;
        fs::write(wt_git.join("commondir"), "../..\n")?;
        fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", wt_git.to_string_lossy()),
        )?;

        let main_lineage = repo_lineage(&main_repo).unwrap();
        let wt_lineage = repo_lineage(&wt).unwrap();
        assert_eq!(main_lineage, wt_lineage);
        assert_eq!(repo_lineage(&sub).unwrap(), repo_lineage(&wt_sub).unwrap());
        assert_ne!(main_lineage, repo_lineage(&sub).unwrap());
        assert_eq!(
            git_index_path(&wt).unwrap(),
            wt_git.canonicalize()?.join("index")
        );

        let cache = temp.path().join("meta-cache");
        let manifest = plain.join("Cargo.toml");
        fs::write(&manifest, "[package]\nname='demo'\n")?;
        let old = SystemTime::now() - std::time::Duration::from_secs(10);
        set_test_mtime(&manifest, old)?;
        set_test_mtime(&plain, old)?;
        let key = meta_cache_key(&plain, None, None);
        let resolved = ResolvedMetadata {
            workspace_root: plain.canonicalize()?,
            target_directory: plain.join("target").to_string_lossy().into_owned(),
            workspace_members: ["demo".to_owned()].into_iter().collect(),
            member_manifests: Vec::new(),
            member_info: Vec::new(),
        };
        save_cached(&cache, &key, &plain, None, &resolved);
        assert!(load_cached(&cache, &key).is_none());
        Ok(())
    }
}

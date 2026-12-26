use crate::fs_util::{
    ensure_dir, is_plain, is_plain_dir, is_plain_path, remove_dir_all_safe, try_open_lock_exclusive,
};
use crate::scan;
use anyhow::Result;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    fs, io,
    path::{Path, PathBuf},
};

const CACHE_DIRS: [(&str, &str); 3] = [
    ("registry", "cache"),
    ("registry", "src"),
    ("git", "checkouts"),
];

pub(crate) fn cargo_home_dir() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("CARGO_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(path));
    }
    std::env::home_dir().map(|h| h.join(".cargo"))
}

fn dir_size_readonly(root: &Path) -> u64 {
    if !is_plain_dir(root) {
        return 0;
    }
    let mut seen_dirs = HashSet::new();
    let mut seen = HashSet::new();
    let mut total = 0u64;
    let mut pending = vec![root.to_owned()];
    while let Some(dir) = pending.pop() {
        let Ok(dm) = dir.symlink_metadata() else {
            continue;
        };
        if !is_plain(&dm) || !dm.is_dir() {
            continue;
        }
        let Ok(dir_id) = scan::identity(&dir, &dm) else {
            continue;
        };
        if !seen_dirs.insert(dir_id) {
            continue;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(m) = path.symlink_metadata() else {
                continue;
            };
            if !is_plain_path(&path, &m) {
                continue;
            }
            if m.is_dir() {
                pending.push(path);
            } else if m.is_file()
                && scan::identity(&path, &m)
                    .map(|id| seen.insert(id))
                    .unwrap_or(false)
            {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

pub(crate) fn inspect() -> Result<Option<Value>> {
    let Some(home) = cargo_home_dir() else {
        return Ok(None);
    };
    if !is_plain_dir(&home) {
        return Ok(None);
    }
    let registry_cache = dir_size_readonly(&home.join("registry").join("cache"));
    let registry_src = dir_size_readonly(&home.join("registry").join("src"));
    let registry_index = dir_size_readonly(&home.join("registry").join("index"));
    let git_checkouts = dir_size_readonly(&home.join("git").join("checkouts"));
    let git_db = dir_size_readonly(&home.join("git").join("db"));
    let bin = dir_size_readonly(&home.join("bin"));
    let reclaimable = registry_cache
        .saturating_add(registry_src)
        .saturating_add(git_checkouts);
    let total = reclaimable
        .saturating_add(registry_index)
        .saturating_add(git_db)
        .saturating_add(bin);
    Ok(Some(json!({
        "path": home,
        "registry_cache_bytes": registry_cache,
        "registry_src_bytes": registry_src,
        "registry_index_bytes": registry_index,
        "git_checkouts_bytes": git_checkouts,
        "git_db_bytes": git_db,
        "bin_bytes": bin,
        "reclaimable_bytes": reclaimable,
        "total_bytes": total,
    })))
}

pub(crate) fn prune_cache(apply: bool) -> Result<Value> {
    let Some(home) = cargo_home_dir() else {
        return Ok(json!({
            "path": Value::Null,
            "applied": apply,
            "planned_removal_bytes": 0,
            "actions": [],
        }));
    };
    prune_cache_in(&home, apply)
}

fn prune_cache_in(home: &Path, apply: bool) -> Result<Value> {
    let home = crate::fs_util::strip_trailing_sep(home);
    if matches!(
        home.symlink_metadata(),
        Err(e) if e.kind() == io::ErrorKind::NotFound
    ) {
        return Ok(json!({
            "path": home,
            "applied": apply,
            "planned_removal_bytes": 0,
            "actions": [],
        }));
    }
    ensure_dir(&home)?;
    let mut _cache_locks = Vec::new();
    if apply {
        for name in [".package-cache", ".package-cache-mutate"] {
            let lock_path = home.join(name);
            let Some(file) = try_open_lock_exclusive(&lock_path)? else {
                anyhow::bail!("CARGO_HOME cache is in use by another Cargo process");
            };
            _cache_locks.push(file);
        }
    }
    let mut planned = 0u64;
    let mut actions = Vec::new();
    for (parent_name, child_name) in CACHE_DIRS {
        let parent = home.join(parent_name);
        if !parent.try_exists()? {
            continue;
        }
        ensure_dir(&parent)?;
        let dir = parent.join(child_name);
        if !dir.try_exists()? {
            continue;
        }
        ensure_dir(&dir)?;
        let bytes = dir_size_readonly(&dir);
        if bytes == 0 {
            continue;
        }
        actions.push(json!({
            "action": "cargo_cache",
            "path": dir,
            "bytes": bytes,
        }));
        if apply {
            remove_dir_all_safe(&dir)?;
        }
        planned = planned.saturating_add(bytes);
    }
    Ok(json!({
        "path": home,
        "applied": apply,
        "planned_removal_bytes": planned,
        "actions": actions,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prune_cache_handles_internal_symlinks_without_following_them() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().join("cargo_home");
        let outside = temp.path().join("outside");
        fs::create_dir_all(home.join("git/checkouts/repo"))?;
        fs::create_dir_all(&outside)?;
        fs::write(home.join("git/checkouts/repo/file.rs"), vec![1u8; 128])?;
        fs::write(outside.join("keep.txt"), b"safe")?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            outside.join("keep.txt"),
            home.join("git/checkouts/repo/link"),
        )?;

        let preview = prune_cache_in(&home, false)?;
        assert_eq!(preview["planned_removal_bytes"], 128);
        assert!(home.join("git/checkouts/repo/file.rs").is_file());

        let applied = prune_cache_in(&home, true)?;
        assert_eq!(applied["planned_removal_bytes"], 128);
        assert!(!home.join("git/checkouts").exists());
        assert_eq!(fs::read(outside.join("keep.txt"))?, b"safe");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn dir_size_readonly_counts_wof_compressed_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("cached.crate");
        let payload = vec![0x5Au8; 64 * 1024];
        fs::write(&file, &payload)?;
        let backend = crate::os_compress::detect_backend(temp.path());
        assert!(crate::os_compress::compress_file_in_place(&file, backend)?);
        assert_eq!(dir_size_readonly(temp.path()), payload.len() as u64);
        Ok(())
    }
}

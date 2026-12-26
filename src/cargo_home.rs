use crate::fs_util::{
    ensure_dir, is_plain_dir, is_plain_path, remove_dir_all_safe, try_open_lock_exclusive,
};
#[cfg(not(windows))]
use crate::scan;
use anyhow::Result;
use serde_json::{Value, json};
#[cfg(not(windows))]
use std::collections::HashSet;
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{Condvar, Mutex},
};

const CACHE_DIRS: [(&str, &str); 3] = [
    ("registry", "cache"),
    ("registry", "src"),
    ("git", "checkouts"),
];
const COMPRESS_DIRS: [(&str, &str); 3] = [
    ("registry", "src"),
    ("git", "checkouts"),
    ("registry", "cache"),
];

fn is_precompressed_archive(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| {
            matches!(
                ext.to_ascii_lowercase().as_str(),
                "crate" | "gz" | "tgz" | "zst" | "xz" | "bz2" | "zip" | "7z"
            )
        })
}

pub(crate) fn cargo_home_dir() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("CARGO_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(path));
    }
    std::env::home_dir().map(|h| h.join(".cargo"))
}

fn entry_metadata_no_follow(entry: &fs::DirEntry, path: &Path) -> Option<fs::Metadata> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        let _ = path;
        let ft = entry.file_type().ok()?;
        if ft.is_symlink() || ft.is_symlink_dir() || ft.is_symlink_file() {
            return None;
        }
        entry.metadata().ok()
    }
    #[cfg(not(windows))]
    {
        let _ = entry;
        path.symlink_metadata().ok()
    }
}

fn dir_size_pair_readonly(root: &Path) -> (u64, u64) {
    if !is_plain_dir(root) {
        return (0, 0);
    }
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(16));
    let state = Mutex::new((vec![root.to_owned()], 0usize));
    let cvar = Condvar::new();
    #[cfg(windows)]
    {
        let results = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(|| {
                        let mut total = 0u64;
                        let mut total_disk = 0u64;
                        let mut new_dirs = Vec::new();
                        loop {
                            let dir = {
                                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                                loop {
                                    if let Some(d) = guard.0.pop() {
                                        guard.1 += 1;
                                        break Some(d);
                                    }
                                    if guard.1 == 0 {
                                        break None;
                                    }
                                    guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                                }
                            };
                            let Some(dir) = dir else {
                                break;
                            };
                            new_dirs.clear();
                            if let Ok(entries) = fs::read_dir(&dir) {
                                for entry in entries.flatten() {
                                    let path = entry.path();
                                    let Some(m) = entry_metadata_no_follow(&entry, &path) else {
                                        continue;
                                    };
                                    if !is_plain_path(&path, &m) {
                                        continue;
                                    }
                                    if m.is_dir() {
                                        new_dirs.push(path);
                                    } else if m.is_file() {
                                        total = total.saturating_add(m.len());
                                        total_disk = total_disk.saturating_add(
                                            crate::fs_util::file_disk_bytes(&path, &m),
                                        );
                                    }
                                }
                            }
                            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                            guard.1 -= 1;
                            let pushed = !new_dirs.is_empty();
                            guard.0.append(&mut new_dirs);
                            let done = guard.0.is_empty() && guard.1 == 0;
                            drop(guard);
                            if pushed || done {
                                cvar.notify_all();
                            }
                        }
                        (total, total_disk)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("cargo_home scan worker panicked"))
                .collect::<Vec<_>>()
        });
        results
            .into_iter()
            .fold((0u64, 0u64), |(a1, a2), (b1, b2)| {
                (a1.saturating_add(b1), a2.saturating_add(b2))
            })
    }
    #[cfg(not(windows))]
    {
        let results = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..workers)
                .map(|_| {
                    scope.spawn(|| {
                        let mut out = Vec::new();
                        let mut new_dirs = Vec::new();
                        loop {
                            let dir = {
                                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                                loop {
                                    if let Some(d) = guard.0.pop() {
                                        guard.1 += 1;
                                        break Some(d);
                                    }
                                    if guard.1 == 0 {
                                        break None;
                                    }
                                    guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                                }
                            };
                            let Some(dir) = dir else {
                                break;
                            };
                            new_dirs.clear();
                            if let Ok(entries) = fs::read_dir(&dir) {
                                for entry in entries.flatten() {
                                    let path = entry.path();
                                    let Some(m) = entry_metadata_no_follow(&entry, &path) else {
                                        continue;
                                    };
                                    if !is_plain_path(&path, &m) {
                                        continue;
                                    }
                                    if m.is_dir() {
                                        new_dirs.push(path);
                                    } else if m.is_file()
                                        && let Ok(id) = scan::identity(&path, &m)
                                    {
                                        out.push((
                                            id,
                                            m.len(),
                                            crate::fs_util::file_disk_bytes(&path, &m),
                                        ));
                                    }
                                }
                            }
                            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                            guard.1 -= 1;
                            let pushed = !new_dirs.is_empty();
                            guard.0.append(&mut new_dirs);
                            let done = guard.0.is_empty() && guard.1 == 0;
                            drop(guard);
                            if pushed || done {
                                cvar.notify_all();
                            }
                        }
                        out
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("cargo_home scan worker panicked"))
                .collect::<Vec<_>>()
        });
        let total_items: usize = results.iter().map(Vec::len).sum();
        let mut seen = HashSet::with_capacity(total_items);
        let mut total = 0u64;
        let mut total_disk = 0u64;
        for chunk in results {
            for (id, size, disk_size) in chunk {
                if seen.insert(id) {
                    total = total.saturating_add(size);
                    total_disk = total_disk.saturating_add(disk_size);
                }
            }
        }
        (total, total_disk)
    }
}

#[cfg(all(test, windows))]
fn dir_size_readonly(root: &Path) -> u64 {
    dir_size_pair_readonly(root).0
}

pub(crate) fn inspect() -> Result<Option<Value>> {
    let Some(home) = cargo_home_dir() else {
        return Ok(None);
    };
    inspect_in(&home)
}

fn inspect_in(home: &Path) -> Result<Option<Value>> {
    if !is_plain_dir(home) {
        return Ok(None);
    }
    let (registry_cache, registry_cache_disk) =
        dir_size_pair_readonly(&home.join("registry").join("cache"));
    let (registry_src, registry_src_disk) =
        dir_size_pair_readonly(&home.join("registry").join("src"));
    let (registry_index, registry_index_disk) =
        dir_size_pair_readonly(&home.join("registry").join("index"));
    let (git_checkouts, git_checkouts_disk) =
        dir_size_pair_readonly(&home.join("git").join("checkouts"));
    let (git_db, git_db_disk) = dir_size_pair_readonly(&home.join("git").join("db"));
    let (bin, bin_disk) = dir_size_pair_readonly(&home.join("bin"));
    let reclaimable = registry_cache
        .saturating_add(registry_src)
        .saturating_add(git_checkouts);
    let reclaimable_disk = registry_cache_disk
        .saturating_add(registry_src_disk)
        .saturating_add(git_checkouts_disk);
    let total = reclaimable
        .saturating_add(registry_index)
        .saturating_add(git_db)
        .saturating_add(bin);
    let total_disk = reclaimable_disk
        .saturating_add(registry_index_disk)
        .saturating_add(git_db_disk)
        .saturating_add(bin_disk);
    Ok(Some(json!({
        "path": home,
        "registry_cache_bytes": registry_cache,
        "registry_cache_disk_bytes": registry_cache_disk,
        "registry_src_bytes": registry_src,
        "registry_src_disk_bytes": registry_src_disk,
        "registry_index_bytes": registry_index,
        "registry_index_disk_bytes": registry_index_disk,
        "git_checkouts_bytes": git_checkouts,
        "git_checkouts_disk_bytes": git_checkouts_disk,
        "git_db_bytes": git_db,
        "git_db_disk_bytes": git_db_disk,
        "bin_bytes": bin,
        "bin_disk_bytes": bin_disk,
        "reclaimable_bytes": reclaimable,
        "reclaimable_disk_bytes": reclaimable_disk,
        "total_bytes": total,
        "total_disk_bytes": total_disk,
        "disk_saved_bytes": total.saturating_sub(total_disk),
    })))
}

pub(crate) fn compress_cache(apply: bool, fast: bool) -> Result<Option<Value>> {
    let Some(home) = cargo_home_dir() else {
        return Ok(None);
    };
    compress_cache_in(&home, apply, fast)
}

pub(crate) fn compress_cache_in(home: &Path, apply: bool, fast: bool) -> Result<Option<Value>> {
    let home = crate::fs_util::strip_trailing_sep(home);
    if !is_plain_dir(&home) {
        return Ok(None);
    }
    let backend = crate::os_compress::detect_backend_with_mode(&home, fast);
    if !backend.is_supported() {
        return Ok(None);
    }
    let mut dirs = Vec::new();
    for (parent_name, child_name) in COMPRESS_DIRS {
        let parent = home.join(parent_name);
        if !is_plain_dir(&parent) {
            continue;
        }
        let dir = parent.join(child_name);
        if is_plain_dir(&dir) {
            dirs.push(dir);
        }
    }
    if dirs.is_empty() {
        return Ok(None);
    }
    let mut logical = 0u64;
    let mut disk = 0u64;
    let mut uncompressed_count = 0usize;
    for dir in &dirs {
        let (l, d, c) =
            crate::os_compress::count_uncompressed_tree(dir, backend, is_precompressed_archive);
        logical = logical.saturating_add(l);
        disk = disk.saturating_add(d);
        uncompressed_count = uncompressed_count.saturating_add(c);
    }
    if uncompressed_count == 0 {
        return Ok(None);
    }
    if !apply {
        return Ok(Some(json!({
            "action": "compress_in_place",
            "scope": "cargo_home",
            "path": home,
            "bytes": logical,
            "disk_before_bytes": disk,
            "files_uncompressed": uncompressed_count,
        })));
    }
    let mut _cache_locks = Vec::new();
    for name in [".package-cache", ".package-cache-mutate"] {
        let lock_path = home.join(name);
        let Some(file) = try_open_lock_exclusive(&lock_path)? else {
            return Ok(Some(json!({
                "action": "skip_busy_cargo_home",
                "path": home,
            })));
        };
        _cache_locks.push(file);
    }
    let mut files_compressed = 0usize;
    let mut before_disk = 0u64;
    let mut after_disk = 0u64;
    for dir in &dirs {
        let st = crate::os_compress::compress_tree_in_place_filtered(
            dir,
            &[],
            backend,
            is_precompressed_archive,
        )?;
        files_compressed = files_compressed.saturating_add(st.files_compressed);
        before_disk = before_disk.saturating_add(st.before_disk_bytes);
        after_disk = after_disk.saturating_add(st.after_disk_bytes);
    }
    if files_compressed == 0 {
        return Ok(None);
    }
    Ok(Some(json!({
        "action": "compress_in_place",
        "scope": "cargo_home",
        "path": home,
        "bytes": logical,
        "disk_before_bytes": before_disk,
        "disk_after_bytes": after_disk,
        "files_compressed": files_compressed,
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
        let bytes = dir_size_pair_readonly(&dir).0;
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

    #[test]
    fn inspect_in_reports_disk_bytes_and_precompressed_skip_filter() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let home = temp.path().join("cargo_home");
        fs::create_dir_all(home.join("registry/src/idx"))?;
        fs::create_dir_all(home.join("registry/cache/idx"))?;
        fs::create_dir_all(home.join("git/checkouts/repo"))?;
        fs::create_dir_all(home.join("bin"))?;
        let payload = vec![0x5Au8; 64 * 1024];
        fs::write(home.join("registry/src/idx/lib.rs"), &payload)?;
        fs::write(home.join("registry/cache/idx/pkg.crate"), &payload)?;
        fs::write(home.join("git/checkouts/repo/main.rs"), &payload)?;
        fs::write(home.join("bin/tool"), &payload)?;

        assert!(is_precompressed_archive(Path::new("foo.crate")));
        assert!(is_precompressed_archive(Path::new("foo.TAR.GZ")));
        assert!(is_precompressed_archive(Path::new("foo.zst")));
        assert!(!is_precompressed_archive(Path::new("lib.rs")));

        let info = inspect_in(&home)?.unwrap();
        assert_eq!(info["total_bytes"], 4 * payload.len() as u64);
        assert_eq!(info["reclaimable_bytes"], 3 * payload.len() as u64);
        assert!(info["total_disk_bytes"].is_u64());
        assert!(info["reclaimable_disk_bytes"].is_u64());
        assert!(info["disk_saved_bytes"].is_u64());
        assert!(info["registry_src_disk_bytes"].is_u64());
        assert!(info["git_checkouts_disk_bytes"].is_u64());

        let preview = compress_cache_in(&home, false, false)?;
        assert!(!home.join(".package-cache").exists());
        assert!(!home.join(".package-cache-mutate").exists());

        #[cfg(any(windows, target_os = "macos"))]
        {
            let p = preview.unwrap();
            assert_eq!(p["action"], "compress_in_place");
            assert_eq!(p["scope"], "cargo_home");
            assert_eq!(p["files_uncompressed"], 2);

            let lock_file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(home.join(".package-cache"))?;
            fs2::FileExt::lock_exclusive(&lock_file)?;
            let skipped = compress_cache_in(&home, true, false)?.unwrap();
            assert_eq!(skipped["action"], "skip_busy_cargo_home");
            drop(lock_file);

            let applied = compress_cache_in(&home, true, false)?.unwrap();
            assert_eq!(applied["action"], "compress_in_place");
            assert_eq!(applied["scope"], "cargo_home");
            assert_eq!(applied["files_compressed"], 2);
            assert!(
                applied["disk_after_bytes"].as_u64().unwrap()
                    < applied["disk_before_bytes"].as_u64().unwrap()
            );
            let backend = crate::os_compress::detect_backend(&home);
            assert!(!crate::os_compress::is_already_compressed(
                &home.join("registry/cache/idx/pkg.crate"),
                &home
                    .join("registry/cache/idx/pkg.crate")
                    .symlink_metadata()?,
                backend
            ));
            assert!(!crate::os_compress::is_already_compressed(
                &home.join("bin/tool"),
                &home.join("bin/tool").symlink_metadata()?,
                backend
            ));
            assert_eq!(fs::read(home.join("registry/src/idx/lib.rs"))?, payload);
            assert_eq!(fs::read(home.join("git/checkouts/repo/main.rs"))?, payload);
            assert!(compress_cache_in(&home, true, false)?.is_none());
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let _ = preview;
        }
        Ok(())
    }
}

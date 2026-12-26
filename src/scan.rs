use crate::fs_util::{format_bytes, is_plain_path, open_regular_read};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write,
    fs::{self, Metadata},
    io,
    path::{Path, PathBuf},
    sync::{Condvar, Mutex},
};

#[cfg(unix)]
pub(crate) type Id = (u64, u64);
#[cfg(windows)]
pub(crate) type Id = (u64, u128);
#[cfg(not(any(unix, windows)))]
pub(crate) type Id = PathBuf;

fn checked_metadata(path: &Path) -> io::Result<Metadata> {
    let clean = crate::fs_util::strip_trailing_sep(path);
    let mut last = None;
    for part in clean
        .ancestors()
        .filter(|p| !p.as_os_str().is_empty())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        let meta = fs::symlink_metadata(part)?;
        #[cfg(target_os = "macos")]
        let system_link =
            part != clean.as_path() && matches!(part.to_str(), Some("/tmp" | "/var" | "/etc"));
        #[cfg(not(target_os = "macos"))]
        let system_link = false;
        if !system_link && !is_plain_path(part, &meta) {
            return Err(io::Error::other("linked path"));
        }
        last = Some(meta);
    }
    last.ok_or_else(|| io::Error::other("empty path"))
}

#[cfg(unix)]
pub(crate) fn identity(_: &Path, meta: &Metadata) -> io::Result<Id> {
    use std::os::unix::fs::MetadataExt;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(windows)]
fn handle_id(file: &fs::File) -> io::Result<Id> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx,
    };
    let mut fid = std::mem::MaybeUninit::<FILE_ID_INFO>::uninit();
    // SAFETY: file owns a live handle and fid is writable for the entire call.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            fid.as_mut_ptr().cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    } != 0
    {
        // SAFETY: the successful call initialized the entire structure.
        let fid = unsafe { fid.assume_init() };
        return Ok((
            fid.VolumeSerialNumber,
            u128::from_le_bytes(fid.FileId.Identifier),
        ));
    }
    let err = io::Error::last_os_error();
    if !matches!(err.raw_os_error(), Some(1 | 50 | 87 | 120)) {
        return Err(err);
    }
    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: file owns a live handle and info is writable for the entire call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call initialized the entire structure.
    let info = unsafe { info.assume_init() };
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((u64::from(info.dwVolumeSerialNumber), u128::from(index)))
}

#[cfg(windows)]
pub(crate) fn identity_path(path: &Path) -> io::Result<Id> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    };
    let file = fs::File::options()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    handle_id(&file)
}

#[cfg(windows)]
pub(crate) fn identity(path: &Path, _: &Metadata) -> io::Result<Id> {
    identity_path(path)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn identity(path: &Path, _: &Metadata) -> io::Result<Id> {
    Ok(path.to_owned())
}

fn entry_metadata_no_follow(entry: &fs::DirEntry, path: &Path) -> Option<Metadata> {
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
        fs::symlink_metadata(path).ok()
    }
}

fn digest(path: &Path, expected: &Id, size: u64) -> io::Result<[u8; 32]> {
    if !checked_metadata(path)?.is_file() {
        return Err(io::Error::other("candidate changed"));
    }
    let mut file = open_regular_read(path).map_err(io::Error::other)?;
    let meta = file.metadata()?;
    #[cfg(windows)]
    let actual = handle_id(&file)?;
    #[cfg(not(windows))]
    let actual = identity(path, &meta)?;
    if !is_plain_path(path, &meta) || !meta.is_file() || &actual != expected || meta.len() != size {
        return Err(io::Error::other("candidate changed"));
    }
    let mut hash = Sha256::new();
    if io::copy(&mut file, &mut hash)? != size {
        return Err(io::Error::other("candidate changed size"));
    }
    Ok(hash.finalize().into())
}

fn classify(relative: &Path) -> (&'static str, Option<&str>) {
    crate::layout::classify_relative_path(relative)
}

fn is_debuginfo_path(relative: &Path) -> bool {
    if relative
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| matches!(ext.to_ascii_lowercase().as_str(), "pdb" | "dwp" | "dwo"))
    {
        return true;
    }
    relative
        .components()
        .any(|c| c.as_os_str().to_str().is_some_and(|s| s.ends_with(".dSYM")))
}

#[derive(Default, serde::Serialize)]
struct Totals {
    files: u64,
    bytes: u64,
    unique_bytes: u64,
    disk_bytes: u64,
    unique_disk_bytes: u64,
    debuginfo_bytes: u64,
}

impl Totals {
    fn add(&mut self, bytes: u64, disk_bytes: u64, unique: bool) {
        self.files = self.files.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes);
        self.disk_bytes = self.disk_bytes.saturating_add(disk_bytes);
        if unique {
            self.unique_bytes = self.unique_bytes.saturating_add(bytes);
            self.unique_disk_bytes = self.unique_disk_bytes.saturating_add(disk_bytes);
        }
    }
}

struct ScannedFile {
    path: PathBuf,
    size: u64,
    disk_size: u64,
    id: Option<Id>,
}

fn collect_files_single_root(root: &Path) -> (Vec<ScannedFile>, u64) {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(16));
    let state = Mutex::new((vec![root.to_owned()], 0usize));
    let cvar = Condvar::new();
    let results = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut local_files = Vec::new();
                    let mut local_skipped = 0u64;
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
                        match fs::read_dir(&dir) {
                            Ok(entries) => {
                                for entry in entries {
                                    let Ok(entry) = entry else {
                                        local_skipped += 1;
                                        continue;
                                    };
                                    let path = entry.path();
                                    let Some(meta) = entry_metadata_no_follow(&entry, &path) else {
                                        local_skipped += 1;
                                        continue;
                                    };
                                    if !is_plain_path(&path, &meta) {
                                        local_skipped += 1;
                                        continue;
                                    }
                                    if meta.is_dir() {
                                        new_dirs.push(path);
                                    } else if meta.is_file() {
                                        #[cfg(windows)]
                                        let id = None;
                                        #[cfg(not(windows))]
                                        let id = match identity(&path, &meta) {
                                            Ok(id) => Some(id),
                                            Err(_) => {
                                                local_skipped += 1;
                                                continue;
                                            }
                                        };
                                        let size = meta.len();
                                        let disk_size =
                                            crate::fs_util::file_disk_bytes(&path, &meta);
                                        local_files.push(ScannedFile {
                                            path,
                                            size,
                                            disk_size,
                                            id,
                                        });
                                    } else {
                                        local_skipped += 1;
                                    }
                                }
                            }
                            Err(_) => local_skipped += 1,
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
                    (local_files, local_skipped)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("scan worker panicked"))
            .collect::<Vec<_>>()
    });
    let mut files = Vec::new();
    let mut skipped = 0u64;
    for (sub_files, sub_skipped) in results {
        files.extend(sub_files);
        skipped = skipped.saturating_add(sub_skipped);
    }
    (files, skipped)
}

#[derive(Default)]
struct Scan {
    dirs: HashSet<Id>,
    files: HashSet<Id>,
    unique_files: u64,
    totals: Totals,
    categories: BTreeMap<&'static str, Totals>,
    crates: BTreeMap<String, Totals>,
    candidates: HashMap<u64, Vec<(PathBuf, Id)>>,
    skipped: u64,
}

impl Scan {
    fn record_file(
        &mut self,
        root: &Path,
        file: ScannedFile,
        duplicates: bool,
        totals: &mut Totals,
    ) {
        let ScannedFile {
            path,
            size,
            disk_size,
            id,
        } = file;
        let (unique, dup_id) = match id {
            Some(id) => {
                #[cfg(not(any(unix, windows)))]
                let unique = self.files.insert(id.clone());
                #[cfg(any(unix, windows))]
                let unique = self.files.insert(id);
                (unique, Some(id))
            }
            None => (true, None),
        };
        if unique {
            self.unique_files = self.unique_files.saturating_add(1);
        }
        let relative = path.strip_prefix(root).unwrap_or(&path);
        let (category, owner) = classify(relative);
        self.totals.add(size, disk_size, unique);
        totals.add(size, disk_size, unique);
        if unique && is_debuginfo_path(relative) {
            self.totals.debuginfo_bytes = self.totals.debuginfo_bytes.saturating_add(size);
            totals.debuginfo_bytes = totals.debuginfo_bytes.saturating_add(size);
        }
        self.categories
            .entry(category)
            .or_default()
            .add(size, disk_size, unique);
        if let Some(name) = owner.filter(|s| !s.is_empty()) {
            self.crates
                .entry(name.replace('-', "_"))
                .or_default()
                .add(size, disk_size, unique);
        }
        if unique
            && duplicates
            && size > 0
            && let Some(id) = dup_id
        {
            self.candidates.entry(size).or_default().push((path, id));
        }
    }

    fn walk(&mut self, root: &Path, duplicates: bool, multi_root: bool) -> Totals {
        let mut totals = Totals::default();
        let Ok(root_meta) = checked_metadata(root) else {
            self.skipped += 1;
            return totals;
        };
        if !is_plain_path(root, &root_meta) || !root_meta.is_dir() {
            self.skipped += 1;
            return totals;
        }
        let Ok(root_id) = identity(root, &root_meta) else {
            self.skipped += 1;
            return totals;
        };
        if !self.dirs.insert(root_id) {
            return totals;
        }
        if !multi_root {
            let (files, skipped) = collect_files_single_root(root);
            self.skipped = self.skipped.saturating_add(skipped);
            #[cfg(windows)]
            let files: Vec<ScannedFile> = {
                let mut files = files;
                let mut size_counts: HashMap<u64, u32> = HashMap::new();
                for f in &files {
                    if f.size > 0 {
                        *size_counts.entry(f.size).or_insert(0) += 1;
                    }
                }
                let need_id: Vec<usize> = files
                    .iter()
                    .enumerate()
                    .filter_map(|(idx, f)| {
                        (f.size > 0 && size_counts.get(&f.size).copied().unwrap_or(0) > 1)
                            .then_some(idx)
                    })
                    .collect();
                let mut drop_flags = vec![false; files.len()];
                if !need_id.is_empty() {
                    let workers =
                        std::thread::available_parallelism().map_or(1, |n| n.get().min(16));
                    let chunk_size = need_id.len().div_ceil(workers);
                    let files_ref = &files;
                    let resolved: Vec<Vec<(usize, Option<Id>)>> = std::thread::scope(|scope| {
                        let handles: Vec<_> = need_id
                            .chunks(chunk_size)
                            .map(|chunk| {
                                scope.spawn(move || {
                                    chunk
                                        .iter()
                                        .map(|&idx| (idx, identity_path(&files_ref[idx].path).ok()))
                                        .collect::<Vec<_>>()
                                })
                            })
                            .collect();
                        handles
                            .into_iter()
                            .map(|h| h.join().expect("scan identity worker panicked"))
                            .collect()
                    });
                    for batch in resolved {
                        for (idx, id) in batch {
                            match id {
                                Some(id) => files[idx].id = Some(id),
                                None => {
                                    drop_flags[idx] = true;
                                    self.skipped = self.skipped.saturating_add(1);
                                }
                            }
                        }
                    }
                }
                files
                    .into_iter()
                    .enumerate()
                    .filter_map(|(idx, f)| (!drop_flags[idx]).then_some(f))
                    .collect()
            };
            let mut files = files;
            files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
            for f in files {
                self.record_file(root, f, duplicates, &mut totals);
            }
            return totals;
        }
        let mut pending = Vec::new();
        let Ok(entries) = fs::read_dir(root) else {
            self.skipped += 1;
            return totals;
        };
        for entry in entries {
            match entry {
                Ok(entry) => pending.push((entry.path(), Some(entry))),
                Err(_) => self.skipped += 1,
            }
        }
        pending.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        while let Some((path, entry)) = pending.pop() {
            let meta_opt = match entry {
                Some(ref e) => entry_metadata_no_follow(e, &path),
                None => fs::symlink_metadata(&path).ok(),
            };
            let Some(meta) = meta_opt else {
                self.skipped += 1;
                continue;
            };
            if !is_plain_path(&path, &meta) {
                self.skipped += 1;
                continue;
            }
            let Ok(id) = identity(&path, &meta) else {
                self.skipped += 1;
                continue;
            };
            if meta.is_dir() {
                if !self.dirs.insert(id) {
                    continue;
                }
                let Ok(entries) = fs::read_dir(path) else {
                    self.skipped += 1;
                    continue;
                };
                let start = pending.len();
                for entry in entries {
                    match entry {
                        Ok(entry) => pending.push((entry.path(), Some(entry))),
                        Err(_) => self.skipped += 1,
                    }
                }
                pending[start..].sort_unstable_by(|a, b| b.0.cmp(&a.0));
                continue;
            }
            let size = meta.len();
            let disk_size = crate::fs_util::file_disk_bytes(&path, &meta);
            self.record_file(
                root,
                ScannedFile {
                    path,
                    size,
                    disk_size,
                    id: Some(id),
                },
                duplicates,
                &mut totals,
            );
        }
        totals
    }

    fn duplicates(&mut self, limit: usize) -> Value {
        let mut groups = Vec::new();
        let mut bytes = 0u64;
        for (size, candidates) in self.candidates.drain().filter(|(_, files)| files.len() > 1) {
            let mut hashes = HashMap::<_, Vec<PathBuf>>::new();
            for (path, id) in candidates {
                match digest(&path, &id, size) {
                    Ok(hash) => hashes.entry(hash).or_default().push(path),
                    Err(_) => self.skipped += 1,
                }
            }
            for (hash, paths) in hashes.into_iter().filter(|(_, paths)| paths.len() > 1) {
                let extra = size.saturating_mul(paths.len().saturating_sub(1) as u64);
                bytes = bytes.saturating_add(extra);
                groups.push((extra, hash, size, paths));
            }
        }
        groups.sort_unstable_by_key(|g| (std::cmp::Reverse(g.0), g.1));
        let count = groups.len();
        let top: Vec<_> = groups
            .into_iter()
            .take(limit)
            .map(|(extra, hash, size, paths)| {
                json!({
                    "sha256": hex::encode(hash), "bytes": size, "copies": paths.len(),
                    "duplicate_bytes": extra,
                    "paths": paths.iter().map(|p| p.to_string_lossy()).collect::<Vec<_>>(),
                })
            })
            .collect();
        json!({"bytes": bytes, "group_count": count, "groups": top})
    }
}

pub(crate) fn analyze(roots: &[PathBuf], duplicates: bool, limit: usize) -> anyhow::Result<Value> {
    let mut scan = Scan::default();
    let mut by_root = Vec::new();
    let multi_root = roots.len() > 1;
    for root in roots {
        let totals = scan.walk(root, duplicates, multi_root);
        by_root.push(json!({"path": root.to_string_lossy(), "totals": totals}));
    }
    let duplicate_report = duplicates.then(|| scan.duplicates(limit));
    let mut crates: Vec<_> = scan.crates.into_iter().collect();
    crates.sort_unstable_by(|(a, x), (b, y)| y.bytes.cmp(&x.bytes).then(a.cmp(b)));
    let top: Vec<_> = crates
        .into_iter()
        .take(limit)
        .map(|(name, totals)| {
            json!({
                "name": name,
                "bytes": totals.bytes,
                "files": totals.files,
                "unique_bytes": totals.unique_bytes,
                "disk_bytes": totals.disk_bytes,
                "unique_disk_bytes": totals.unique_disk_bytes,
            })
        })
        .collect();
    let unique_files = scan.unique_files;
    Ok(json!({
        "roots": by_root, "files": scan.totals.files, "bytes": scan.totals.bytes,
        "unique_files": unique_files, "unique_bytes": scan.totals.unique_bytes,
        "disk_bytes": scan.totals.disk_bytes,
        "unique_disk_bytes": scan.totals.unique_disk_bytes,
        "disk_saved_bytes": scan.totals.unique_bytes.saturating_sub(scan.totals.unique_disk_bytes),
        "debuginfo_bytes": scan.totals.debuginfo_bytes,
        "hardlinks": scan.totals.files.saturating_sub(unique_files),
        "hardlink_bytes": scan.totals.bytes.saturating_sub(scan.totals.unique_bytes),
        "categories": scan.categories, "top_crates": top,
        "duplicates": duplicate_report, "skipped": scan.skipped,
    }))
}

pub(crate) fn display(report: &Value) -> String {
    let amount = |value: &Value| format_bytes(value.as_u64().unwrap_or(0));
    let unique_bytes = report["unique_bytes"].as_u64().unwrap_or(0);
    let unique_disk = report["unique_disk_bytes"].as_u64().unwrap_or(0);
    let unique_desc = if unique_disk > 0 && unique_disk < unique_bytes {
        format!(
            "{} unique, {} on disk",
            format_bytes(unique_bytes),
            format_bytes(unique_disk)
        )
    } else {
        format!("{} unique", format_bytes(unique_bytes))
    };
    let mut out = format!(
        "{} files, {} ({unique_desc}), {} hardlinks ({} shared), {} skipped\n",
        report["files"],
        amount(&report["bytes"]),
        report["hardlinks"],
        amount(&report["hardlink_bytes"]),
        report["skipped"]
    );
    for root in report["roots"].as_array().into_iter().flatten() {
        let root_bytes = root["totals"]["bytes"].as_u64().unwrap_or(0);
        let root_disk = root["totals"]["unique_disk_bytes"]
            .as_u64()
            .filter(|&d| d > 0)
            .or_else(|| root["totals"]["disk_bytes"].as_u64())
            .unwrap_or(0);
        let root_size = if root_disk > 0 && root_disk < root_bytes {
            format!(
                "{} ({} on disk)",
                format_bytes(root_bytes),
                format_bytes(root_disk)
            )
        } else {
            format_bytes(root_bytes)
        };
        let _ = writeln!(
            out,
            "  {root_size}  {}",
            root["path"].as_str().unwrap_or_default()
        );
    }
    if let Some(categories) = report["categories"].as_object() {
        for (name, totals) in categories {
            let _ = writeln!(out, "  {:>12}  {name}", amount(&totals["bytes"]));
        }
    }
    for entry in report["top_crates"].as_array().into_iter().flatten() {
        let _ = writeln!(
            out,
            "  {:>12}  crate {}",
            amount(&entry["bytes"]),
            entry["name"].as_str().unwrap_or_default()
        );
    }
    let duplicates = &report["duplicates"];
    if duplicates.is_object() {
        let _ = writeln!(
            out,
            "{} duplicate groups, {} redundant content",
            duplicates["group_count"],
            amount(&duplicates["bytes"])
        );
        for group in duplicates["groups"].as_array().into_iter().flatten() {
            let _ = writeln!(
                out,
                "  {} copies of {} bytes  {}",
                group["copies"], group["bytes"], group["paths"]
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(root: &Path, name: &str, data: &[u8]) -> PathBuf {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        path
    }

    #[test]
    fn groups_build_output_and_artifacts_across_roots() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let cargo = base.join("target");
        let dy = base.join("other/target");
        put(
            &cargo,
            "triple/debug/build/my-lib-abcd/out/deps/foo",
            b"12345",
        );
        put(&cargo, "debug/deps/libmy_lib-1111.rlib", b"12");
        put(&dy, "debug/incremental/other-abcd/abc.o", b"123");
        put(&dy, "debug/other", b"1");
        let report = analyze(&[cargo, dy], false, 1).unwrap();
        assert_eq!(report["bytes"], 11);
        assert_eq!(report["categories"]["cargo.build_output"]["bytes"], 5);
        assert_eq!(report["categories"]["cargo.incremental"]["bytes"], 3);
        assert_eq!(report["top_crates"].as_array().unwrap().len(), 1);
        assert_eq!(report["top_crates"][0]["name"], "my_lib");
        assert_eq!(report["top_crates"][0]["bytes"], 7);
        assert!(report["duplicates"].is_null());
        assert!(display(&report).contains("crate my_lib"));
    }

    #[test]
    fn groups_v2_build_dir_layout_artifacts() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let cargo = base.join("target");
        put(
            &cargo,
            "debug/build/my-lib/0123456789abcdef/out/libmy_lib-0123456789abcdef.rlib",
            b"1234567",
        );
        put(
            &cargo,
            "debug/build/my-lib/0123456789abcdef/fingerprint/lib-my_lib",
            b"12",
        );
        put(
            &cargo,
            "debug/build/my-lib/1111111111111111/out/build-script-build",
            b"123",
        );
        put(
            &cargo,
            "debug/build/my-lib/2222222222222222/run/stdout",
            b"1234",
        );
        put(
            &cargo,
            "debug/build/my-lib/2222222222222222/out/generated.rs",
            b"12345",
        );
        let report = analyze(&[cargo], false, 1).unwrap();
        assert_eq!(report["bytes"], 21);
        assert_eq!(report["categories"]["cargo.deps"]["bytes"], 7);
        assert_eq!(report["categories"]["cargo.fingerprint"]["bytes"], 2);
        assert_eq!(report["categories"]["cargo.build_script"]["bytes"], 7);
        assert_eq!(report["categories"]["cargo.build_output"]["bytes"], 5);
        assert_eq!(report["top_crates"].as_array().unwrap().len(), 1);
        assert_eq!(report["top_crates"][0]["name"], "my_lib");
        assert_eq!(report["top_crates"][0]["bytes"], 21);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn overlapping_roots_and_hardlinks_do_not_inflate_duplicates() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.as_path();
        let first = put(root, "debug/one", b"123");
        fs::hard_link(&first, root.join("debug/two")).unwrap();
        put(root, "nested/three", b"123");
        put(root, "debug/different", b"456");
        let roots = [root.to_owned(), root.join("nested"), root.join("missing")];
        let report = analyze(&roots, true, 2).unwrap();
        assert_eq!(report["files"], 4);
        assert_eq!(report["unique_bytes"], 9);
        assert_eq!(report["hardlinks"], 1);
        assert_eq!(report["skipped"], 1);
        assert_eq!(report["duplicates"]["groups"][0]["copies"], 2);
        assert_eq!(report["duplicates"]["bytes"], 3);
        let limited = analyze(&roots, true, 0).unwrap();
        assert_eq!(limited["duplicates"]["group_count"], 1);
        assert_eq!(limited["duplicates"]["groups"], json!([]));
    }

    #[cfg(unix)]
    #[test]
    fn ignores_links_in_tree_and_in_root_ancestors() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.join("target");
        let outside = base.join("outside");
        let file = put(&outside, "debug/a", b"secret");
        fs::create_dir(&root).unwrap();
        symlink(file, root.join("file")).unwrap();
        symlink(outside, root.join("dir")).unwrap();
        let report = analyze(&[root.clone(), root.join("dir/debug")], true, 5).unwrap();
        assert_eq!(report["files"], 0);
        assert_eq!(report["skipped"], 3);
    }

    #[test]
    fn reports_and_displays_disk_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let target = base.join("target");
        put(
            &target,
            "debug/deps/libdemo-0123456789abcdef.rlib",
            b"abcdef",
        );
        let report = analyze(&[target], false, 5).unwrap();
        assert_eq!(report["bytes"], 6);
        assert_eq!(report["unique_bytes"], 6);
        assert!(report["disk_bytes"].is_u64());
        assert!(report["unique_disk_bytes"].is_u64());
        assert!(report["disk_saved_bytes"].is_u64());
        assert!(report["top_crates"][0]["disk_bytes"].is_u64());
        assert!(report["top_crates"][0]["unique_disk_bytes"].is_u64());

        let synthetic = json!({
            "files": 1,
            "bytes": 4096,
            "unique_bytes": 4096,
            "unique_disk_bytes": 1024,
            "hardlinks": 0,
            "hardlink_bytes": 0,
            "skipped": 0,
            "roots": [{
                "path": "/tmp/target",
                "totals": {
                    "bytes": 4096,
                    "unique_disk_bytes": 1024,
                }
            }],
            "categories": {},
            "top_crates": [],
            "duplicates": null
        });
        let text = display(&synthetic);
        assert!(text.contains("4.00 KiB unique, 1.00 KiB on disk"), "{text}");
        assert!(
            text.contains("4.00 KiB (1.00 KiB on disk)  /tmp/target"),
            "{text}"
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn single_root_deduplicates_hardlinks_and_keeps_same_size_distinct() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let first = put(&base, "debug/a", b"123");
        fs::hard_link(&first, base.join("debug/b")).unwrap();
        put(&base, "debug/c", b"123");
        put(&base, "debug/d", b"4567");
        let report = analyze(&[base], true, 5).unwrap();
        assert_eq!(report["files"], 4);
        assert_eq!(report["unique_files"], 3);
        assert_eq!(report["unique_bytes"], 10);
        assert_eq!(report["hardlinks"], 1);
        assert_eq!(report["hardlink_bytes"], 3);
        assert_eq!(report["duplicates"]["group_count"], 1);
        assert_eq!(report["duplicates"]["bytes"], 3);
        assert_eq!(report["duplicates"]["groups"][0]["copies"], 2);
    }
}

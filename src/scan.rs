use crate::fs_util::{format_bytes, is_plain, open_regular_read};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write,
    fs::{self, Metadata},
    io,
    path::{Path, PathBuf},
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
        if !system_link && !is_plain(&meta) {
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
pub(crate) fn identity(path: &Path, _: &Metadata) -> io::Result<Id> {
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

#[cfg(not(any(unix, windows)))]
pub(crate) fn identity(path: &Path, _: &Metadata) -> io::Result<Id> {
    Ok(path.to_owned())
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
    if !is_plain(&meta) || !meta.is_file() || &actual != expected || meta.len() != size {
        return Err(io::Error::other("candidate changed"));
    }
    let mut hash = Sha256::new();
    if io::copy(&mut file, &mut hash)? != size {
        return Err(io::Error::other("candidate changed size"));
    }
    Ok(hash.finalize().into())
}

fn package(name: &str) -> &str {
    name.rsplit_once('-')
        .filter(|(_, suffix)| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_hexdigit()))
        .map_or(name, |(base, _)| base)
}

fn classify(relative: &Path) -> (&'static str, Option<&str>) {
    let mut parts = relative.iter().map(|s| s.to_str().unwrap_or_default());
    while let Some(part) = parts.next() {
        match part {
            "build" => {
                let first = parts.next().unwrap_or_default();
                let second = parts.next();
                if second.is_some_and(crate::seed::is_unit_hash) {
                    let sub = parts.next();
                    let category = match sub {
                        Some("fingerprint") => "cargo.fingerprint",
                        Some("run") => "cargo.build_script",
                        Some("out") => {
                            let file = parts.next().unwrap_or_default();
                            if file.starts_with("build-script-")
                                || file.starts_with("build_script_")
                            {
                                "cargo.build_script"
                            } else if [
                                ".rlib", ".rmeta", ".d", ".so", ".dylib", ".dll", ".a", ".lib",
                                ".pdb",
                            ]
                            .iter()
                            .any(|ext| file.ends_with(ext))
                            {
                                "cargo.deps"
                            } else {
                                "cargo.build_output"
                            }
                        }
                        _ => "cargo.build_output",
                    };
                    return (category, Some(first));
                }
                let category = if second == Some("out") {
                    "cargo.build_output"
                } else {
                    "cargo.build_script"
                };
                return (category, Some(package(first)));
            }
            ".fingerprint" | "incremental" => {
                let name = parts.next().unwrap_or_default();
                let category = if part == ".fingerprint" {
                    "cargo.fingerprint"
                } else {
                    "cargo.incremental"
                };
                let owner = if part == "incremental" {
                    name.split('-').next()
                } else {
                    Some(package(name))
                };
                return (category, owner);
            }
            "deps" | "examples" => {
                let file = parts.next().unwrap_or_default();
                let stem = file.split('.').next().unwrap_or_default();
                let stem = if file.ends_with(".rlib")
                    || file.ends_with(".rmeta")
                    || file.ends_with(".so")
                    || file.ends_with(".dylib")
                    || file.ends_with(".a")
                {
                    stem.strip_prefix("lib").unwrap_or(stem)
                } else {
                    stem
                };
                return (
                    if part == "deps" {
                        "cargo.deps"
                    } else {
                        "cargo.examples"
                    },
                    Some(package(stem)),
                );
            }
            "doc" => return ("cargo.doc", None),
            _ => {}
        }
    }
    ("cargo.other", None)
}

#[derive(Default, serde::Serialize)]
struct Totals {
    files: u64,
    bytes: u64,
    unique_bytes: u64,
}

impl Totals {
    fn add(&mut self, bytes: u64, unique: bool) {
        self.files = self.files.saturating_add(1);
        self.bytes = self.bytes.saturating_add(bytes);
        if unique {
            self.unique_bytes = self.unique_bytes.saturating_add(bytes);
        }
    }
}

#[derive(Default)]
struct Scan {
    dirs: HashSet<Id>,
    files: HashSet<Id>,
    totals: Totals,
    categories: BTreeMap<&'static str, Totals>,
    crates: BTreeMap<String, Totals>,
    candidates: HashMap<u64, Vec<(PathBuf, Id)>>,
    skipped: u64,
}

impl Scan {
    fn walk(&mut self, root: &Path, duplicates: bool) -> Totals {
        let mut totals = Totals::default();
        let mut pending = vec![root.to_owned()];
        while let Some(path) = pending.pop() {
            let metadata = if path == root {
                checked_metadata(root)
            } else {
                fs::symlink_metadata(&path)
            };
            let Ok(meta) = metadata else {
                self.skipped += 1;
                continue;
            };
            if !is_plain(&meta) || (path == root && !meta.is_dir()) {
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
                        Ok(entry) => pending.push(entry.path()),
                        Err(_) => self.skipped += 1,
                    }
                }
                pending[start..].sort_unstable_by(|a, b| b.cmp(a));
                continue;
            }
            let size = meta.len();
            #[cfg(not(any(unix, windows)))]
            let unique = self.files.insert(id.clone());
            #[cfg(any(unix, windows))]
            let unique = self.files.insert(id);
            let (category, owner) = classify(path.strip_prefix(root).unwrap_or(&path));
            self.totals.add(size, unique);
            totals.add(size, unique);
            self.categories
                .entry(category)
                .or_default()
                .add(size, unique);
            if let Some(name) = owner.filter(|s| !s.is_empty()) {
                self.crates
                    .entry(name.replace('-', "_"))
                    .or_default()
                    .add(size, unique);
            }
            if unique && duplicates && size > 0 {
                self.candidates.entry(size).or_default().push((path, id));
            }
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
    for root in roots {
        let totals = scan.walk(root, duplicates);
        by_root.push(json!({"path": root.to_string_lossy(), "totals": totals}));
    }
    let duplicate_report = duplicates.then(|| scan.duplicates(limit));
    let mut crates: Vec<_> = scan.crates.into_iter().collect();
    crates.sort_unstable_by(|(a, x), (b, y)| y.bytes.cmp(&x.bytes).then(a.cmp(b)));
    let top: Vec<_> = crates
        .into_iter()
        .take(limit)
        .map(|(name, totals)| {
            json!({"name": name, "bytes": totals.bytes, "files": totals.files, "unique_bytes": totals.unique_bytes})
        })
        .collect();
    let unique_files = scan.files.len() as u64;
    Ok(json!({
        "roots": by_root, "files": scan.totals.files, "bytes": scan.totals.bytes,
        "unique_files": unique_files, "unique_bytes": scan.totals.unique_bytes,
        "hardlinks": scan.totals.files.saturating_sub(unique_files),
        "hardlink_bytes": scan.totals.bytes.saturating_sub(scan.totals.unique_bytes),
        "categories": scan.categories, "top_crates": top,
        "duplicates": duplicate_report, "skipped": scan.skipped,
    }))
}

pub(crate) fn display(report: &Value) -> String {
    let amount = |value: &Value| format_bytes(value.as_u64().unwrap_or(0));
    let mut out = format!(
        "{} files, {} ({} unique), {} hardlinks ({} shared), {} skipped\n",
        report["files"],
        amount(&report["bytes"]),
        amount(&report["unique_bytes"]),
        report["hardlinks"],
        amount(&report["hardlink_bytes"]),
        report["skipped"]
    );
    for root in report["roots"].as_array().into_iter().flatten() {
        let _ = writeln!(
            out,
            "  {}  {}",
            amount(&root["totals"]["bytes"]),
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
}

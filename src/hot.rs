use crate::{
    blob,
    fs_util::{
        LockGuard, ensure_dir_create, file_disk_bytes, file_link_count, is_plain_path,
        open_regular_read, set_file_metadata_no_write, try_open_lock_exclusive, try_reflink,
        valid_key,
    },
    layout, os_compress, pack, scan,
};
use anyhow::Result;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) const HOT_MIN_FILE_BYTES: u64 = 64 * 1024;
const HOT_TEMP: &str = ".dyrust-hot-";
const HOT_CMP_TEMP: &str = ".dyrust-hot-cmp-";
const APFS_TEMP: &str = ".dyrust-apfs-";
const DEDUP_TEMP: &str = ".dyrust-dedup-";
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LiveDedupStats {
    pub files_scanned: usize,
    pub files_deduplicated: usize,
    pub saved_bytes: u64,
    pub reflinked: usize,
    pub hardlinked: usize,
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn cleanup(&mut self) {
        if let Some(path) = self.0.take()
            && let Ok(meta) = path.symlink_metadata()
            && is_plain_path(&path, &meta)
            && meta.is_file()
        {
            let _ = fs::remove_file(path);
        }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}

struct DedupCandidate {
    slot_idx: usize,
    slot_path: PathBuf,
    path: PathBuf,
    id: scan::Id,
    size: u64,
    disk_bytes: u64,
    compressed: bool,
    mtime: SystemTime,
    #[cfg(unix)]
    mode: u32,
    readonly: bool,
}

fn copy_id(id: &scan::Id) -> scan::Id {
    #[cfg(not(any(unix, windows)))]
    {
        id.clone()
    }
    #[cfg(any(unix, windows))]
    {
        *id
    }
}

fn hash_dedup_file(path: &Path, expected_id: &scan::Id, size: u64) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut file = open_regular_read(path).ok()?;
    let meta = file.metadata().ok()?;
    let actual_id = scan::identity_from_file(path, &file).ok()?;
    if !is_plain_path(path, &meta)
        || !meta.is_file()
        || &actual_id != expected_id
        || meta.len() != size
    {
        return None;
    }
    let mut hasher = Sha256::new();
    if io::copy(&mut file, &mut hasher).ok()? != size {
        return None;
    }
    Some(hasher.finalize().into())
}

struct DedupWalkCtx<'a> {
    slot_idx: usize,
    slot_path: &'a Path,
    norm_members: &'a HashSet<String>,
    backend: os_compress::CompressionBackend,
}

fn walk_dedup_candidates(
    profile_root: &Path,
    subdir: &str,
    ctx: &DedupWalkCtx<'_>,
    should_stop: &impl Fn() -> bool,
    out: &mut Vec<DedupCandidate>,
) -> bool {
    if should_stop() {
        return true;
    }
    let start = profile_root.join(subdir);
    if !start.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return false;
    }
    let mut pending = vec![start];
    while let Some(dir) = pending.pop() {
        if should_stop() {
            return true;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if should_stop() {
                return true;
            }
            let name = entry.file_name();
            if name.to_str().is_some_and(|s| {
                s.starts_with(".dyrust-") || s == ".lock" || layout::CARGO_LOCK_FILES.contains(&s)
            }) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = path.symlink_metadata() else {
                continue;
            };
            if !is_plain_path(&path, &meta) {
                continue;
            }
            if meta.is_dir() {
                pending.push(path);
                continue;
            }
            if !meta.is_file() || meta.len() < HOT_MIN_FILE_BYTES {
                continue;
            }
            let Ok(rel_path) = path.strip_prefix(profile_root) else {
                continue;
            };
            let rel = rel_path
                .iter()
                .map(|c| c.to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            if !is_hardlink_safe_artifact(&rel, ctx.norm_members) {
                continue;
            }
            let Ok(id) = scan::identity(&path, &meta) else {
                continue;
            };
            let Ok(mtime) = meta.modified() else {
                continue;
            };
            #[cfg(windows)]
            let readonly = {
                use std::os::windows::fs::MetadataExt;
                use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;
                meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0
            };
            #[cfg(not(windows))]
            let readonly = false;
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o777
            };
            out.push(DedupCandidate {
                slot_idx: ctx.slot_idx,
                slot_path: ctx.slot_path.to_owned(),
                disk_bytes: file_disk_bytes(&path, &meta),
                compressed: os_compress::is_already_compressed(&path, &meta, ctx.backend),
                path,
                id,
                size: meta.len(),
                mtime,
                #[cfg(unix)]
                mode,
                readonly,
            });
        }
    }
    false
}

pub(crate) fn dedup_live_slots(
    slot_paths: &[PathBuf],
    hot_lock_path: &Path,
) -> Result<(LiveDedupStats, HashSet<PathBuf>)> {
    let (stats, touched, _) =
        dedup_live_slots_interruptible(slot_paths, hot_lock_path, &|_| false)?;
    Ok((stats, touched))
}

type LockedDedupSlot = (PathBuf, PathBuf, HashSet<String>);

fn lock_dedup_slots(
    slot_paths: &[PathBuf],
    should_stop: &(impl Fn(&Path) -> bool + Sync),
) -> (Vec<LockedDedupSlot>, Vec<LockGuard>, bool) {
    let mut sorted = slot_paths.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut locked_slots = Vec::new();
    let mut lease_guards = Vec::new();
    for slot_path in sorted {
        if should_stop(&slot_path) {
            return (Vec::new(), Vec::new(), true);
        }
        let Ok(Some(guard)) = try_open_lock_exclusive(&slot_path.join("lease.lock")) else {
            continue;
        };
        if crate::store::is_slot_quarantined(&slot_path) {
            continue;
        }
        let Ok(meta) =
            crate::fs_util::read_json::<crate::store::Meta>(&slot_path.join("meta.json"))
        else {
            continue;
        };
        if meta.running || meta.workspace_members.is_empty() {
            continue;
        }
        let target = slot_path.join("target");
        if !crate::fs_util::is_plain_dir(&target) {
            continue;
        }
        let norm = normalized_members(&meta.workspace_members.into_iter().collect());
        locked_slots.push((slot_path, target, norm));
        lease_guards.push(guard);
    }
    (locked_slots, lease_guards, false)
}

fn collect_dedup_candidates(
    locked_slots: &[LockedDedupSlot],
    any_stop: &impl Fn() -> bool,
) -> (Vec<DedupCandidate>, bool) {
    let mut candidates = Vec::new();
    for (slot_idx, (slot_path, target, norm_members)) in locked_slots.iter().enumerate() {
        if any_stop() {
            return (Vec::new(), true);
        }
        let backend = os_compress::detect_backend(target);
        let Ok(buckets) = pack::discover_live_buckets(target) else {
            continue;
        };
        for (bucket, root, files_only) in buckets {
            if any_stop() {
                return (Vec::new(), true);
            }
            if files_only
                || bucket == pack::ROOT_BUCKET
                || bucket == "doc"
                || bucket.ends_with("/doc")
            {
                continue;
            }
            let ctx = DedupWalkCtx {
                slot_idx,
                slot_path,
                norm_members,
                backend,
            };
            for sub in ["deps", "build"] {
                if walk_dedup_candidates(&root, sub, &ctx, any_stop, &mut candidates) {
                    return (Vec::new(), true);
                }
            }
        }
    }
    (candidates, false)
}

fn candidate_matches_meta(cand: &DedupCandidate) -> Option<Option<u64>> {
    let meta = cand.path.symlink_metadata().ok()?;
    if !is_plain_path(&cand.path, &meta) || !meta.is_file() || meta.len() != cand.size {
        return None;
    }
    let file = open_regular_read(&cand.path).ok()?;
    let fmeta = file.metadata().ok()?;
    let id = scan::identity_from_file(&cand.path, &file).ok()?;
    if id != cand.id || fmeta.len() != cand.size || fmeta.modified().ok()? != cand.mtime {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fmeta.permissions().mode() & 0o777 != cand.mode {
            return None;
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;
        if fmeta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0 {
            return None;
        }
    }
    Some(file_link_count(&file).ok())
}

fn dedup_candidate_pair(
    canonical: &DedupCandidate,
    other: &DedupCandidate,
    pid: u32,
) -> Option<(bool, Option<u64>)> {
    if other.id == canonical.id || other.readonly {
        return None;
    }
    candidate_matches_meta(canonical)?;
    let other_nlink = candidate_matches_meta(other)?;
    let parent = other.path.parent()?;
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!("{DEDUP_TEMP}{pid}-{seq}"));
    let mut guard = TempFileGuard(None);
    #[cfg(any(unix, windows))]
    let same_vol = canonical.id.0 == other.id.0;
    #[cfg(not(any(unix, windows)))]
    let same_vol = true;
    #[cfg(unix)]
    let same_mode = canonical.mode == other.mode;
    #[cfg(not(unix))]
    let same_mode = true;
    if same_vol
        && same_mode
        && canonical.mtime == other.mtime
        && fs::hard_link(&canonical.path, &tmp).is_ok()
    {
        guard.0 = Some(tmp.clone());
        if crate::fs_util::replace_file_with_retry(&tmp, &other.path).is_ok() {
            guard.0 = None;
            return Some((true, other_nlink));
        }
        guard.cleanup();
    }
    if matches!(try_reflink(&canonical.path, &tmp), Ok(true)) {
        guard.0 = Some(tmp.clone());
        let meta_ok = set_file_metadata_no_write(
            &tmp,
            other.mtime,
            #[cfg(unix)]
            other.mode,
        )
        .is_ok();
        if meta_ok && crate::fs_util::replace_file_with_retry(&tmp, &other.path).is_ok() {
            guard.0 = None;
            return Some((false, other_nlink));
        }
    }
    None
}

pub(crate) fn dedup_live_slots_interruptible(
    slot_paths: &[PathBuf],
    hot_lock_path: &Path,
    should_stop: &(impl Fn(&Path) -> bool + Sync),
) -> Result<(LiveDedupStats, HashSet<PathBuf>, bool)> {
    if slot_paths.len() < 2 {
        return Ok((LiveDedupStats::default(), HashSet::new(), false));
    }
    let Some(_hot_guard) = try_open_lock_exclusive(hot_lock_path)? else {
        return Ok((LiveDedupStats::default(), HashSet::new(), false));
    };
    let (locked_slots, _lease_guards, stopped) = lock_dedup_slots(slot_paths, should_stop);
    if stopped {
        return Ok((LiveDedupStats::default(), HashSet::new(), true));
    }
    if locked_slots.len() < 2 {
        return Ok((LiveDedupStats::default(), HashSet::new(), false));
    }
    let any_stop = || locked_slots.iter().any(|(p, _, _)| should_stop(p));
    let (candidates, stopped) = collect_dedup_candidates(&locked_slots, &any_stop);
    if stopped {
        return Ok((LiveDedupStats::default(), HashSet::new(), true));
    }
    let files_scanned = candidates.len();
    let mut by_size: HashMap<u64, Vec<usize>> = HashMap::new();
    for (idx, cand) in candidates.iter().enumerate() {
        by_size.entry(cand.size).or_default().push(idx);
    }
    let mut hash_targets: HashMap<scan::Id, (PathBuf, u64)> = HashMap::new();
    let mut candidate_indices_to_hash = Vec::new();
    for indices in by_size.into_values() {
        let unique_ids: HashSet<&scan::Id> = indices.iter().map(|&i| &candidates[i].id).collect();
        if unique_ids.len() < 2 {
            continue;
        }
        for idx in indices {
            let c = &candidates[idx];
            hash_targets
                .entry(copy_id(&c.id))
                .or_insert_with(|| (c.path.clone(), c.size));
            candidate_indices_to_hash.push(idx);
        }
    }
    if hash_targets.len() < 2 {
        return Ok((
            LiveDedupStats {
                files_scanned,
                ..Default::default()
            },
            HashSet::new(),
            false,
        ));
    }
    let mut hash_items: Vec<(scan::Id, PathBuf, u64, Option<[u8; 32]>)> = hash_targets
        .into_iter()
        .map(|(id, (path, size))| (id, path, size, None))
        .collect();
    let jobs = pack::jobs().min(4);
    let yielded = std::sync::atomic::AtomicBool::new(false);
    pack::parallel(&mut hash_items, jobs, |(id, path, size, out)| {
        if yielded.load(Ordering::Relaxed) || any_stop() {
            yielded.store(true, Ordering::Relaxed);
            return Ok(());
        }
        *out = hash_dedup_file(path, id, *size);
        Ok(())
    })?;
    if yielded.into_inner() {
        return Ok((
            LiveDedupStats {
                files_scanned,
                ..Default::default()
            },
            HashSet::new(),
            true,
        ));
    }
    let hashes: HashMap<scan::Id, [u8; 32]> = hash_items
        .into_iter()
        .filter_map(|(id, _, _, digest)| digest.map(|d| (id, d)))
        .collect();

    let mut by_content: HashMap<(u64, [u8; 32]), Vec<usize>> = HashMap::new();
    for idx in candidate_indices_to_hash {
        let c = &candidates[idx];
        if let Some(&digest) = hashes.get(&c.id) {
            by_content.entry((c.size, digest)).or_default().push(idx);
        }
    }
    let mut stats = LiveDedupStats {
        files_scanned,
        ..Default::default()
    };
    let mut touched_slots = HashSet::new();
    let mut replaced_ids: HashMap<scan::Id, (Option<u64>, usize, u64)> = HashMap::new();
    let pid = std::process::id();
    for mut indices in by_content.into_values() {
        let distinct: HashSet<&scan::Id> = indices.iter().map(|&i| &candidates[i].id).collect();
        if distinct.len() < 2 {
            continue;
        }
        indices.sort_by_key(|&i| {
            let c = &candidates[i];
            (c.mtime, !c.compressed, c.disk_bytes, c.slot_idx)
        });
        let canonical = &candidates[indices[0]];
        for &other_idx in &indices[1..] {
            if any_stop() {
                return Ok((stats, touched_slots, true));
            }
            let other = &candidates[other_idx];
            if let Some((hardlinked, other_nlink)) = dedup_candidate_pair(canonical, other, pid) {
                stats.files_deduplicated += 1;
                if hardlinked {
                    stats.hardlinked += 1;
                    touched_slots.insert(canonical.slot_path.clone());
                    touched_slots.insert(other.slot_path.clone());
                } else {
                    stats.reflinked += 1;
                }
                let entry = replaced_ids.entry(copy_id(&other.id)).or_insert((
                    other_nlink,
                    0,
                    other.disk_bytes,
                ));
                entry.1 = entry.1.saturating_add(1);
                if let Some(nlink) = entry.0
                    && u64::try_from(entry.1).ok() == Some(nlink)
                {
                    stats.saved_bytes = stats.saved_bytes.saturating_add(entry.2);
                }
            }
        }
    }
    Ok((stats, touched_slots, false))
}

fn is_immutable_artifact_ext(file: &str) -> bool {
    [".rlib", ".rmeta", ".so", ".dylib", ".dll", ".a", ".lib"]
        .iter()
        .any(|ext| file.ends_with(ext))
}

pub(crate) fn is_hardlink_safe_artifact(rel: &str, workspace_members: &HashSet<String>) -> bool {
    (rel.ends_with(".rlib") || rel.ends_with(".rmeta"))
        && is_immutable_dep_artifact(rel, workspace_members)
}

fn crate_stem(file: &str) -> &str {
    let stem = file.split('.').next().unwrap_or(file);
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
    layout::strip_hex_suffix(stem)
}

pub(crate) fn is_immutable_dep_artifact(rel: &str, workspace_members: &HashSet<String>) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let pkg = match parts.as_slice() {
        ["deps", file] => {
            if !is_immutable_artifact_ext(file) || layout::file_hash(file).is_none() {
                return false;
            }
            crate_stem(file)
        }
        ["build", pkg, hash, "out", file] if layout::is_unit_hash(hash) => {
            if !is_immutable_artifact_ext(file) {
                return false;
            }
            *pkg
        }
        _ => return false,
    };
    let norm = pkg.replace('-', "_");
    !workspace_members.contains(&norm)
}

pub(crate) fn normalized_members(members: &HashSet<String>) -> HashSet<String> {
    members.iter().map(|m| m.replace('-', "_")).collect()
}

pub(crate) fn cleanup_temps(hot_dir: &Path) -> Result<()> {
    if !hot_dir.try_exists()? {
        return Ok(());
    }
    for entry in fs::read_dir(hot_dir)? {
        let entry = entry?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !(name_str.starts_with(HOT_TEMP) || name_str.starts_with(APFS_TEMP)) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if !is_plain_path(&path, &meta) || !meta.is_file() {
            continue;
        }
        if let Err(err) = fs::remove_file(&path)
            && err.kind() != io::ErrorKind::NotFound
        {
            crate::fs_util::debug_log(
                "hot",
                format!("failed to clean temp file {}: {err}", path.display()),
            );
        }
    }
    Ok(())
}

pub(crate) fn size_pair(hot_dir: &Path) -> Result<(u64, u64)> {
    if !hot_dir.try_exists()? {
        return Ok((0, 0));
    }
    let mut logical = 0u64;
    let mut disk = 0u64;
    for entry in fs::read_dir(hot_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(valid_key) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if !is_plain_path(&path, &meta) || !meta.is_file() {
            continue;
        }
        logical = logical.saturating_add(meta.len());
        disk = disk.saturating_add(file_disk_bytes(&path, &meta));
    }
    Ok((logical, disk))
}

pub(crate) struct HotRestoreReq<'a> {
    pub hot_dir: &'a Path,
    pub objects_dir: &'a Path,
    pub hash: &'a str,
    pub size: u64,
    pub mtime: Duration,
    #[cfg(unix)]
    pub mode: u32,
    pub dest: &'a Path,
    pub allow_hardlink: bool,
}

pub(crate) fn try_restore_from_hot(req: HotRestoreReq<'_>) -> Result<bool> {
    let HotRestoreReq {
        hot_dir,
        objects_dir,
        hash,
        size,
        mtime,
        #[cfg(unix)]
        mode,
        dest,
        allow_hardlink,
    } = req;
    if !valid_key(hash) || size < HOT_MIN_FILE_BYTES {
        return Ok(false);
    }
    let Some(target_mtime) = UNIX_EPOCH.checked_add(mtime) else {
        return Ok(false);
    };
    let hot_path = hot_dir.join(hash);
    let Ok(mut hot_file) = open_regular_read(&hot_path) else {
        return Ok(false);
    };
    let Ok(meta) = hot_file.metadata() else {
        return Ok(false);
    };
    if !meta.is_file() || meta.len() != size {
        drop(hot_file);
        let _ = fs::remove_file(&hot_path);
        return Ok(false);
    }
    let Ok(initial_mtime) = meta.modified() else {
        return Ok(false);
    };
    #[cfg(unix)]
    let initial_mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o777
    };
    if blob::quick_verify_sized(objects_dir, hash, size).is_err() {
        return Ok(false);
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut actual_len = 0u64;
    loop {
        let Ok(n) = hot_file.read(&mut buf) else {
            return Ok(false);
        };
        if n == 0 {
            break;
        }
        actual_len = actual_len.saturating_add(n as u64);
        if actual_len > size {
            drop(hot_file);
            let _ = fs::remove_file(&hot_path);
            return Ok(false);
        }
        hasher.update(&buf[..n]);
    }
    drop(hot_file);
    if actual_len != size || hex::encode(hasher.finalize()) != hash {
        let _ = fs::remove_file(&hot_path);
        return Ok(false);
    }
    match try_reflink(&hot_path, dest) {
        Ok(true) => {
            let meta_ok = set_file_metadata_no_write(
                dest,
                target_mtime,
                #[cfg(unix)]
                (mode & 0o777),
            )
            .is_ok();
            if !meta_ok {
                let _ = fs::remove_file(dest);
                return Ok(false);
            }
            return Ok(true);
        }
        Ok(false) => {}
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists) =>
        {
            return Err(err);
        }
        Err(_) => return Ok(false),
    }
    if !allow_hardlink || initial_mtime != target_mtime {
        return Ok(false);
    }
    #[cfg(unix)]
    if initial_mode != mode & 0o777 {
        return Ok(false);
    }
    match fs::hard_link(&hot_path, dest) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e.into()),
        Err(_) => Ok(false),
    }
}

pub(crate) fn promote_to_hot(
    hot_dir: &Path,
    hash: &str,
    src: &Path,
    backend: os_compress::CompressionBackend,
    allow_hardlink: bool,
) {
    if !valid_key(hash) || ensure_dir_create(hot_dir).is_err() {
        return;
    }
    let dest = hot_dir.join(hash);
    if dest.symlink_metadata().is_ok() {
        return;
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = hot_dir.join(format!("{HOT_TEMP}{}-{seq}", std::process::id()));
    let mut tmp_guard = TempFileGuard(None);
    match try_reflink(src, &tmp) {
        Ok(true) => {
            tmp_guard.0 = Some(tmp.clone());
            if backend.is_supported() && os_compress::compress_file_in_place(&tmp, backend).is_err()
            {
                return;
            }
        }
        Ok(false) | Err(_) => {
            if !allow_hardlink || fs::hard_link(src, &tmp).is_err() {
                return;
            }
            tmp_guard.0 = Some(tmp.clone());
        }
    }
    let _ = fs::hard_link(&tmp, &dest);
    drop(tmp_guard);
}

fn is_transient_fs_err(err: &io::Error) -> bool {
    let by_kind = matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied | io::ErrorKind::StorageFull
    );
    #[cfg(windows)]
    {
        by_kind || matches!(err.raw_os_error(), Some(5 | 32 | 33 | 112))
    }
    #[cfg(unix)]
    {
        by_kind || matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
    }
    #[cfg(not(any(windows, unix)))]
    {
        by_kind
    }
}

pub(crate) fn compress_idle_entries(
    hot_dir: &Path,
    objects_dir: &Path,
    lock_path: &Path,
    store_lock_path: &Path,
    backend: os_compress::CompressionBackend,
) -> Result<os_compress::InPlaceCompressStats> {
    if !backend.is_supported() || !hot_dir.try_exists()? {
        return Ok(os_compress::InPlaceCompressStats::default());
    }
    let Some(_guard) = try_open_lock_exclusive(lock_path)? else {
        return Ok(os_compress::InPlaceCompressStats::default());
    };
    let mut keys: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(hot_dir)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(valid_key) {
            keys.push(entry.path());
        }
    }
    let files_scanned = keys.len();
    let files_compressed = AtomicUsize::new(0);
    let before_logical_total = AtomicU64::new(0);
    let before_disk_total = AtomicU64::new(0);
    let after_disk_total = AtomicU64::new(0);
    let jobs = pack::jobs().min(4);
    pack::parallel(&mut keys, jobs, |path| {
        let Some(key) = path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| valid_key(s))
        else {
            return Ok(());
        };
        if !objects_dir.join(key).try_exists().unwrap_or(false) {
            return Ok(());
        }
        let Ok(meta) = path.symlink_metadata() else {
            return Ok(());
        };
        if !is_plain_path(path, &meta) || !meta.is_file() || meta.len() < 4096 {
            return Ok(());
        }
        if os_compress::is_already_compressed(path, &meta, backend) {
            return Ok(());
        }
        let mut opened = match open_regular_read(path) {
            Ok(f) => f,
            Err(_) => return Ok(()),
        };
        if !file_link_count(&opened).is_ok_and(|n| n == 1) {
            return Ok(());
        }
        let opened_meta = match opened.metadata() {
            Ok(m) => m,
            Err(err) if is_transient_fs_err(&err) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let id = match scan::identity_from_file(path, &opened) {
            Ok(id) => id,
            Err(err) if is_transient_fs_err(&err) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let need_space = opened_meta.len().saturating_mul(2).saturating_add(32 << 20);
        if crate::fs_util::available_space(hot_dir).is_ok_and(|free| free < need_space) {
            return Ok(());
        }
        let mtime = opened_meta.modified().ok();
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            opened_meta.permissions().mode() & 0o777
        };
        let before_disk = file_disk_bytes(path, &opened_meta);
        let mut tmp = match tempfile::Builder::new()
            .prefix(HOT_CMP_TEMP)
            .rand_bytes(10)
            .tempfile_in(hot_dir)
        {
            Ok(t) => t,
            Err(err) if is_transient_fs_err(&err) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        match io::copy(&mut opened, tmp.as_file_mut()) {
            Ok(_) => {}
            Err(err) if is_transient_fs_err(&err) => return Ok(()),
            Err(err) => return Err(err.into()),
        }
        drop(opened);
        let tmp_path = tmp.into_temp_path();
        if !os_compress::compress_file_in_place(&tmp_path, backend).unwrap_or(false) {
            return Ok(());
        }
        let Ok(after_meta) = tmp_path.symlink_metadata() else {
            return Ok(());
        };
        let after_disk = file_disk_bytes(&tmp_path, &after_meta);
        if after_disk >= before_disk {
            return Ok(());
        }
        if let Some(t) = mtime {
            if set_file_metadata_no_write(
                &tmp_path,
                t,
                #[cfg(unix)]
                mode,
            )
            .is_err()
            {
                return Ok(());
            }
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)).is_err() {
                    return Ok(());
                }
            }
        }
        let _store_guard = crate::fs_util::open_lock(store_lock_path)?;
        if !objects_dir.join(key).try_exists().unwrap_or(false) {
            return Ok(());
        }
        let cur_ok = match open_regular_read(path) {
            Ok(cur) => {
                cur.metadata()
                    .ok()
                    .and_then(|m| scan::identity(path, &m).ok())
                    .as_ref()
                    == Some(&id)
                    && file_link_count(&cur).is_ok_and(|n| n == 1)
            }
            Err(_) => false,
        };
        if !cur_ok {
            return Ok(());
        }
        match tmp_path.persist(path) {
            Ok(_) => {
                files_compressed.fetch_add(1, Ordering::Relaxed);
                before_logical_total.fetch_add(opened_meta.len(), Ordering::Relaxed);
                before_disk_total.fetch_add(before_disk, Ordering::Relaxed);
                after_disk_total.fetch_add(after_disk, Ordering::Relaxed);
            }
            Err(err) if is_transient_fs_err(&err.error) => {}
            Err(err) => return Err(err.error.into()),
        }
        Ok(())
    })?;
    Ok(os_compress::InPlaceCompressStats {
        files_scanned,
        files_compressed: files_compressed.into_inner(),
        skipped_external_links: 0,
        before_logical_bytes: before_logical_total.into_inner(),
        before_disk_bytes: before_disk_total.into_inner(),
        after_disk_bytes: after_disk_total.into_inner(),
        yielded: false,
    })
}

pub(crate) fn enforce_budget(
    hot_dir: &Path,
    live_refs: &HashSet<String>,
    max_disk_bytes: u64,
    apply: bool,
    mut live_inode_refs: Option<&mut HashMap<crate::scan::Id, (u64, usize)>>,
    plans: &mut Vec<Value>,
) -> Result<u64> {
    if !hot_dir.try_exists()? {
        return Ok(0);
    }
    let mut reclaimed = 0u64;
    let mut retained: Vec<(SystemTime, (std::path::PathBuf, u64))> = Vec::new();
    let mut total_disk = 0u64;
    let mut account_evict = |id: Option<crate::scan::Id>, disk: u64| {
        if let Some(inode_refs) = live_inode_refs.as_deref_mut() {
            if let Some(id) = id
                && let Some((len, count)) = inode_refs.get_mut(&id)
                && *count > 0
            {
                *count -= 1;
                if *count == 0 {
                    reclaimed = reclaimed.saturating_add(*len);
                }
            }
        } else {
            reclaimed = reclaimed.saturating_add(disk);
        }
    };
    for entry in fs::read_dir(hot_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(key) = name.to_str() else {
            continue;
        };
        if !valid_key(key) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if !is_plain_path(&path, &meta) || !meta.is_file() {
            continue;
        }
        let disk = file_disk_bytes(&path, &meta);
        if max_disk_bytes == 0 || !live_refs.contains(key) {
            let id = crate::scan::identity(&path, &meta).ok();
            if apply {
                match fs::remove_file(&path) {
                    Ok(()) => {
                        plans.push(json!({
                            "action": "evict_hot",
                            "path": path.to_string_lossy(),
                            "bytes": disk,
                        }));
                        account_evict(id, disk);
                    }
                    Err(err) => {
                        crate::fs_util::debug_log(
                            "hot",
                            format!("failed to evict {}: {err}", path.display()),
                        );
                    }
                }
            } else {
                plans.push(json!({
                    "action": "evict_hot",
                    "path": path.to_string_lossy(),
                    "bytes": disk,
                }));
                account_evict(id, disk);
            }
        } else {
            total_disk = total_disk.saturating_add(disk);
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            retained.push((mtime, (path, disk)));
        }
    }
    if max_disk_bytes > 0 && total_disk > max_disk_bytes {
        retained.sort_by_key(|(t, _)| *t);
        for (_, (path, disk)) in retained {
            if total_disk <= max_disk_bytes {
                break;
            }
            let id = path
                .symlink_metadata()
                .ok()
                .and_then(|meta| crate::scan::identity(&path, &meta).ok());
            if apply {
                match fs::remove_file(&path) {
                    Ok(()) => {
                        plans.push(json!({
                            "action": "evict_hot",
                            "path": path.to_string_lossy(),
                            "bytes": disk,
                        }));
                        account_evict(id, disk);
                        total_disk = total_disk.saturating_sub(disk);
                    }
                    Err(err) => {
                        crate::fs_util::debug_log(
                            "hot",
                            format!("failed to evict {}: {err}", path.display()),
                        );
                    }
                }
            } else {
                plans.push(json!({
                    "action": "evict_hot",
                    "path": path.to_string_lossy(),
                    "bytes": disk,
                }));
                account_evict(id, disk);
                total_disk = total_disk.saturating_sub(disk);
            }
        }
    }
    Ok(reclaimed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immutable_dep_filter_skips_workspace_members_and_non_artifacts() {
        let members = normalized_members(&["my-app".to_owned()].into_iter().collect());
        assert!(is_immutable_dep_artifact(
            "deps/libserde-0123456789abcdef.rlib",
            &members
        ));
        assert!(is_immutable_dep_artifact(
            "build/serde/0123456789abcdef/out/libserde-0123456789abcdef.rmeta",
            &members
        ));
        assert!(is_immutable_dep_artifact(
            "build/serde/0123456789abcdef/out/libserde.rlib",
            &members
        ));
        assert!(!is_immutable_dep_artifact("deps/libserde.rlib", &members));
        assert!(!is_immutable_dep_artifact(
            "build/my-app/0123456789abcdef/out/libmy_app.rlib",
            &members
        ));
        assert!(!is_immutable_dep_artifact(
            "deps/libmy_app-0123456789abcdef.rlib",
            &members
        ));
        assert!(!is_immutable_dep_artifact(
            "build/my-app/0123456789abcdef/out/libmy_app-0123456789abcdef.rlib",
            &members
        ));
        assert!(!is_immutable_dep_artifact(
            "deps/serde-0123456789abcdef.d",
            &members
        ));
        assert!(!is_immutable_dep_artifact(
            "incremental/serde-0123456789abcdef/state.bin",
            &members
        ));
    }

    #[test]
    fn hot_restore_checks_mtime_and_object_integrity_and_enforces_budget() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let objects = temp.path().join("objects");
        let hot = temp.path().join("hot");
        let src = temp.path().join("src.rlib");
        fs::create_dir(&objects)?;
        fs::create_dir(&hot)?;
        let data = vec![0x33u8; 128 * 1024];
        fs::write(&src, &data)?;
        let mtime = Duration::from_secs(1_700_000_000);
        let stamp = UNIX_EPOCH + mtime;
        fs::File::options()
            .write(true)
            .open(&src)?
            .set_modified(stamp)?;
        let hash = blob::store(&objects, &src)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(&src)?.permissions().mode() & 0o777
        };
        promote_to_hot(
            &hot,
            &hash,
            &src,
            os_compress::CompressionBackend::None,
            true,
        );

        let dst_ok = temp.path().join("dst_ok.rlib");
        assert!(try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot,
            objects_dir: &objects,
            hash: &hash,
            size: data.len() as u64,
            mtime,
            #[cfg(unix)]
            mode,
            dest: &dst_ok,
            allow_hardlink: true,
        })?);
        assert_eq!(fs::read(&dst_ok)?, data);

        let dst_mismatch = temp.path().join("dst_mismatch.rlib");
        let hit = try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot,
            objects_dir: &objects,
            hash: &hash,
            size: data.len() as u64,
            mtime: mtime + Duration::from_secs(5),
            #[cfg(unix)]
            mode,
            dest: &dst_mismatch,
            allow_hardlink: true,
        })?;
        #[cfg(windows)]
        assert!(!hit);
        #[cfg(not(windows))]
        if hit {
            assert_eq!(
                fs::metadata(&dst_mismatch)?.modified()?,
                stamp + Duration::from_secs(5)
            );
        }

        fs::write(objects.join(&hash), b"corrupt!!")?;
        let dst_corrupt = temp.path().join("dst_corrupt.rlib");
        assert!(!try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot,
            objects_dir: &objects,
            hash: &hash,
            size: data.len() as u64,
            mtime,
            #[cfg(unix)]
            mode,
            dest: &dst_corrupt,
            allow_hardlink: true,
        })?);

        let mut plans = Vec::new();
        let reclaimed = enforce_budget(&hot, &HashSet::new(), 1024 * 1024, true, None, &mut plans)?;
        assert!(reclaimed > 0);
        assert!(!hot.join(&hash).exists());
        Ok(())
    }

    #[test]
    fn try_restore_from_hot_rejects_overflow_mtime_before_restore() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let objects = temp.path().join("objects");
        let hot = temp.path().join("hot");
        let src = temp.path().join("src.rlib");
        fs::create_dir(&objects)?;
        fs::create_dir(&hot)?;
        let data = vec![0x44u8; 128 * 1024];
        fs::write(&src, &data)?;
        let hash = blob::store(&objects, &src)?;
        promote_to_hot(
            &hot,
            &hash,
            &src,
            os_compress::CompressionBackend::None,
            true,
        );
        let dest = temp.path().join("dest.rlib");
        let hit = try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot,
            objects_dir: &objects,
            hash: &hash,
            size: data.len() as u64,
            mtime: Duration::MAX,
            #[cfg(unix)]
            mode: 0o644,
            dest: &dest,
            allow_hardlink: true,
        })?;
        assert!(!hit);
        assert!(!dest.exists());
        Ok(())
    }

    #[test]
    fn cleanup_temps_removes_hot_and_apfs_temp_files_only() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let hot = temp.path().join("hot");
        fs::create_dir(&hot)?;
        let hot_tmp = hot.join(".dyrust-hot-456-0");
        let hot_owner = hot.join(".dyrust-hot-456-0.owner");
        let apfs_tmp = hot.join(".dyrust-apfs-abcdefghij");
        let keep = hot.join("a".repeat(64));
        fs::write(&hot_tmp, b"owned-tmp")?;
        fs::write(&hot_owner, b"owner")?;
        fs::write(&apfs_tmp, b"apfs-owned")?;
        fs::write(&keep, b"live")?;

        cleanup_temps(&hot)?;
        assert!(!hot_tmp.exists());
        assert!(!hot_owner.exists());
        assert!(!apfs_tmp.exists());
        assert!(keep.exists());
        Ok(())
    }

    #[test]
    fn compress_idle_entries_skips_shared_and_temps_and_preserves_mtime() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let hot = temp.path().join("hot");
        let objects = temp.path().join("objects");
        fs::create_dir(&hot)?;
        fs::create_dir(&objects)?;
        let lock = temp.path().join(".dyrust-hot.lock");
        let store_lock = temp.path().join(".dyrust-storage.lock");
        let payload = vec![0x5Au8; 256 * 1024];
        let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        let idle_key = "1".repeat(64);
        let shared_key = "2".repeat(64);
        let orphan_key = "3".repeat(64);
        let temp_name = ".dyrust-hot-cmp-temp123";
        let idle_path = hot.join(&idle_key);
        let shared_path = hot.join(&shared_key);
        let orphan_path = hot.join(&orphan_key);
        let outside = temp.path().join("live.rlib");
        fs::write(objects.join(&idle_key), b"obj")?;
        fs::write(objects.join(&shared_key), b"obj")?;
        fs::write(&idle_path, &payload)?;
        fs::File::options()
            .write(true)
            .open(&idle_path)?
            .set_modified(old_time)?;
        fs::write(&shared_path, &payload)?;
        fs::hard_link(&shared_path, &outside)?;
        fs::write(&orphan_path, &payload)?;
        fs::write(hot.join(temp_name), &payload)?;

        let backend = os_compress::detect_backend(&hot);
        let st = compress_idle_entries(&hot, &objects, &lock, &store_lock, backend)?;
        #[cfg(any(windows, target_os = "macos"))]
        {
            assert_eq!(st.files_scanned, 3);
            assert_eq!(st.files_compressed, 1);
            assert!(st.after_disk_bytes < st.before_disk_bytes);
            assert_eq!(idle_path.symlink_metadata()?.modified()?, old_time);
            assert_eq!(fs::read(&idle_path)?, payload);
            assert!(!os_compress::is_already_compressed(
                &shared_path,
                &shared_path.symlink_metadata()?,
                backend
            ));
            assert!(!os_compress::is_already_compressed(
                &orphan_path,
                &orphan_path.symlink_metadata()?,
                backend
            ));
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let _ = st;
        }
        assert!(hot.join(temp_name).exists());
        Ok(())
    }

    #[test]
    fn dedup_live_slots_dedups_external_rlibs_skips_members_and_locked_and_is_idempotent()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let hot_lock = temp.path().join(".dyrust-hot.lock");
        let payload = vec![0x42u8; 128 * 1024];
        let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        let make_slot = |name: &str, mtime: SystemTime| -> Result<PathBuf> {
            let slot = temp.path().join(name);
            let deps = slot.join("target/debug/deps");
            fs::create_dir_all(&deps)?;
            let ext = deps.join("libext_dep-0123456789abcdef.rlib");
            let ws_member = deps.join("libapp-1111111111111111.rlib");
            fs::write(&ext, &payload)?;
            fs::write(&ws_member, &payload)?;
            fs::File::options()
                .write(true)
                .open(&ext)?
                .set_modified(mtime)?;
            fs::File::options()
                .write(true)
                .open(&ws_member)?
                .set_modified(mtime)?;
            let mut meta = crate::store::Meta::new(
                temp.path().join(format!("proj_{name}")),
                temp.path()
                    .join(format!("out_{name}"))
                    .to_string_lossy()
                    .into_owned(),
                "default".to_owned(),
            );
            meta.workspace_members = vec!["app".to_owned()];
            crate::fs_util::write_json(&slot.join("meta.json"), &meta)?;
            Ok(slot)
        };

        let slot_a = make_slot("slot_a", old_time)?;
        let slot_b = make_slot("slot_b", old_time)?;
        let slot_locked = make_slot("slot_locked", old_time)?;
        let _locked = crate::fs_util::open_lock(&slot_locked.join("lease.lock"))?;

        let (stats, _touched) = dedup_live_slots(
            &[slot_a.clone(), slot_b.clone(), slot_locked.clone()],
            &hot_lock,
        )?;
        assert_eq!(stats.files_deduplicated, 1);
        assert_eq!(stats.reflinked + stats.hardlinked, 1);
        assert!(stats.saved_bytes > 0);

        let ext_a = slot_a.join("target/debug/deps/libext_dep-0123456789abcdef.rlib");
        let ext_b = slot_b.join("target/debug/deps/libext_dep-0123456789abcdef.rlib");
        let ext_locked = slot_locked.join("target/debug/deps/libext_dep-0123456789abcdef.rlib");
        let ws_a = slot_a.join("target/debug/deps/libapp-1111111111111111.rlib");
        let ws_b = slot_b.join("target/debug/deps/libapp-1111111111111111.rlib");

        assert_eq!(fs::read(&ext_a)?, payload);
        assert_eq!(fs::read(&ext_b)?, payload);
        assert_eq!(ext_a.symlink_metadata()?.modified()?, old_time);
        assert_ne!(
            scan::identity(&ws_a, &ws_a.symlink_metadata()?)?,
            scan::identity(&ws_b, &ws_b.symlink_metadata()?)?
        );
        assert_ne!(
            scan::identity(&ext_a, &ext_a.symlink_metadata()?)?,
            scan::identity(&ext_locked, &ext_locked.symlink_metadata()?)?
        );
        if stats.hardlinked == 1 {
            assert_eq!(
                scan::identity(&ext_a, &ext_a.symlink_metadata()?)?,
                scan::identity(&ext_b, &ext_b.symlink_metadata()?)?
            );
            assert_eq!(ext_b.symlink_metadata()?.modified()?, old_time);
        }

        let (second, _) = dedup_live_slots(&[slot_a, slot_b], &hot_lock)?;
        assert_eq!(second.files_deduplicated, 0);
        assert_eq!(second.saved_bytes, 0);
        Ok(())
    }

    #[test]
    fn try_restore_from_hot_rejects_tampered_same_size_file_and_removes_it() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let objects = temp.path().join("objects");
        let hot = temp.path().join("hot");
        fs::create_dir_all(&objects)?;
        fs::create_dir_all(&hot)?;
        let len = usize::try_from(HOT_MIN_FILE_BYTES)?;
        let good = vec![0x33u8; len];
        let tampered = vec![0x44u8; len];
        let src = temp.path().join("src.rlib");
        fs::write(&src, &good)?;
        let hash = blob::store(&objects, &src)?;
        let hot_file = hot.join(&hash);
        fs::write(&hot_file, &tampered)?;
        let dest = temp.path().join("out.rlib");

        let restored = try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot,
            objects_dir: &objects,
            hash: &hash,
            size: good.len() as u64,
            mtime: Duration::from_secs(1_700_000_000),
            #[cfg(unix)]
            mode: 0o644,
            dest: &dest,
            allow_hardlink: true,
        })?;
        assert!(!restored);
        assert!(!dest.exists());
        assert!(!hot_file.exists());
        Ok(())
    }

    #[test]
    fn dedup_live_slots_skips_custom_lib_name_preserves_mtime_and_checks_external_links()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let hot_lock = temp.path().join(".dyrust-hot.lock");
        let payload = vec![0x77u8; 128 * 1024];
        let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let new_time = UNIX_EPOCH + Duration::from_secs(1_700_000_200);

        let make_slot = |name: &str, mtime: SystemTime| -> Result<PathBuf> {
            let slot = temp.path().join(name);
            let deps = slot.join("target/debug/deps");
            fs::create_dir_all(&deps)?;
            let ext = deps.join("libext_dep-0123456789abcdef.rlib");
            let custom = deps.join("libcustom_ws_lib-2222222222222222.rlib");
            fs::write(&ext, &payload)?;
            fs::write(&custom, &payload)?;
            fs::File::options()
                .write(true)
                .open(&ext)?
                .set_modified(mtime)?;
            fs::File::options()
                .write(true)
                .open(&custom)?
                .set_modified(mtime)?;
            let mut meta = crate::store::Meta::new(
                temp.path().join(format!("proj_{name}")),
                temp.path()
                    .join(format!("out_{name}"))
                    .to_string_lossy()
                    .into_owned(),
                "default".to_owned(),
            );
            meta.workspace_members = vec!["my-pkg".to_owned(), "custom_ws_lib".to_owned()];
            crate::fs_util::write_json(&slot.join("meta.json"), &meta)?;
            Ok(slot)
        };

        let slot_a = make_slot("slot_a", old_time)?;
        let slot_b = make_slot("slot_b", new_time)?;
        let ext_b = slot_b.join("target/debug/deps/libext_dep-0123456789abcdef.rlib");
        let external_link = temp.path().join("external_keep.rlib");
        fs::hard_link(&ext_b, &external_link)?;

        let (stats, _) = dedup_live_slots(&[slot_a.clone(), slot_b.clone()], &hot_lock)?;
        let custom_a = slot_a.join("target/debug/deps/libcustom_ws_lib-2222222222222222.rlib");
        let custom_b = slot_b.join("target/debug/deps/libcustom_ws_lib-2222222222222222.rlib");
        assert_ne!(
            scan::identity(&custom_a, &custom_a.symlink_metadata()?)?,
            scan::identity(&custom_b, &custom_b.symlink_metadata()?)?
        );
        assert_eq!(ext_b.symlink_metadata()?.modified()?, new_time);
        assert_eq!(stats.hardlinked, 0);
        if stats.reflinked == 1 {
            assert_eq!(stats.saved_bytes, 0);
        }
        Ok(())
    }
}

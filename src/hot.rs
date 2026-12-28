use crate::{
    blob,
    fs_util::{
        ensure_dir_create, file_disk_bytes, file_link_count, is_plain_path, open_regular_read,
        open_regular_read_and_meta, set_file_metadata_no_write, try_open_lock_exclusive,
        try_reflink_with_id, valid_key,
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
const HOT_TEMP_OWNER_SUFFIX: &str = ".owner";
const HOT_TEMP_OWNER_MAGIC: &str = "dyrust-hot-temp-v1";
const DEDUP_TEMP: &str = ".dyrust-dedup-";
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(serde::Serialize, serde::Deserialize)]
struct HotTempOwnerMarker {
    owner: String,
    name: String,
    id: String,
}

struct HotTempOwnerGuard(Option<(PathBuf, scan::Id, PathBuf, scan::Id)>);

impl Drop for HotTempOwnerGuard {
    fn drop(&mut self) {
        if let Some((owner_path, expected_receipt_id, tmp_path, expected_tmp_id)) = self.0.take() {
            let tmp_clear = match tmp_path.symlink_metadata() {
                Err(err) if err.kind() == io::ErrorKind::NotFound => true,
                Ok(_) => open_regular_read(&tmp_path)
                    .ok()
                    .and_then(|f| scan::identity_from_file(&tmp_path, &f).ok())
                    .is_some_and(|id| id != expected_tmp_id),
                Err(_) => false,
            };
            if tmp_clear
                && open_regular_read(&owner_path)
                    .ok()
                    .and_then(|f| scan::identity_from_file(&owner_path, &f).ok())
                    .as_ref()
                    == Some(&expected_receipt_id)
            {
                let _ = fs::remove_file(owner_path);
            }
        }
    }
}

fn write_hot_temp_owner(hot_dir: &Path, name: &str, id: &scan::Id) -> Result<(PathBuf, scan::Id)> {
    use std::io::Write as _;
    let owner_path = hot_dir.join(format!("{name}{HOT_TEMP_OWNER_SUFFIX}"));
    let mut owner_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&owner_path)?;
    let receipt_id = scan::identity_from_file(&owner_path, &owner_file)?;
    let mut partial_guard = TempFileGuard(Some((owner_path.clone(), Some(receipt_id))));
    let marker = HotTempOwnerMarker {
        owner: HOT_TEMP_OWNER_MAGIC.to_owned(),
        name: name.to_owned(),
        id: crate::fs_util::format_scan_id(id),
    };
    owner_file.write_all(&serde_json::to_vec(&marker)?)?;
    owner_file.sync_all()?;
    partial_guard.0 = None;
    Ok((owner_path, receipt_id))
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LiveDedupStats {
    pub files_scanned: usize,
    pub files_deduplicated: usize,
    pub saved_bytes: u64,
    pub reflinked: usize,
    pub hardlinked: usize,
}

struct TempFileGuard(Option<(PathBuf, Option<scan::Id>)>);

impl TempFileGuard {
    fn cleanup(&mut self) {
        if let Some((path, expected_id)) = self.0.take()
            && let Some(want) = expected_id
            && open_regular_read(&path)
                .ok()
                .and_then(|f| scan::identity_from_file(&path, &f).ok())
                .as_ref()
                == Some(&want)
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

#[cfg(test)]
type DedupReplaceHook = Box<dyn FnOnce(&Path, &Path)>;

#[cfg(test)]
std::thread_local! {
    static BEFORE_DEDUP_REPLACE_HOOK: std::cell::RefCell<Option<(PathBuf, DedupReplaceHook)>> = const { std::cell::RefCell::new(None) };
    static FAIL_HOT_TEMP_OWNER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_HOT_TEMP_COMPRESS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn take_fail_hot_temp_owner(_path: &Path) -> bool {
    FAIL_HOT_TEMP_OWNER.with(|f| f.replace(false))
}

#[cfg(test)]
fn take_fail_hot_temp_compress(_path: &Path) -> bool {
    FAIL_HOT_TEMP_COMPRESS.with(|f| f.replace(false))
}

#[cfg(test)]
fn before_dedup_replace_hook(canonical: &Path, other: &Path) {
    let hook = BEFORE_DEDUP_REPLACE_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == other);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(canonical, other);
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
    let mut sorted = slot_paths.to_vec();
    sorted.sort();
    sorted.dedup();
    if sorted.len() < 2 {
        return Ok((LiveDedupStats::default(), HashSet::new(), false));
    }
    let mut locked_slots = Vec::new();
    let mut _lease_guards = Vec::new();
    for slot_path in sorted {
        if should_stop(&slot_path) {
            return Ok((LiveDedupStats::default(), HashSet::new(), true));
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
        _lease_guards.push(guard);
    }
    if locked_slots.len() < 2 {
        return Ok((LiveDedupStats::default(), HashSet::new(), false));
    }
    let any_stop = || locked_slots.iter().any(|(p, _, _)| should_stop(p));
    let mut candidates = Vec::new();
    for (slot_idx, (slot_path, target, norm_members)) in locked_slots.iter().enumerate() {
        if any_stop() {
            return Ok((LiveDedupStats::default(), HashSet::new(), true));
        }
        let backend = os_compress::detect_backend(target);
        let Ok(buckets) = pack::discover_live_buckets(target) else {
            continue;
        };
        for (bucket, root, files_only) in buckets {
            if any_stop() {
                return Ok((LiveDedupStats::default(), HashSet::new(), true));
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
                if walk_dedup_candidates(&root, sub, &ctx, &any_stop, &mut candidates) {
                    return Ok((LiveDedupStats::default(), HashSet::new(), true));
                }
            }
        }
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
    let record_replaced =
        |id: &scan::Id,
         initial_nlink: Option<u64>,
         disk_bytes: u64,
         stats: &mut LiveDedupStats,
         map: &mut HashMap<scan::Id, (Option<u64>, usize, u64)>| {
            let entry = map
                .entry(copy_id(id))
                .or_insert((initial_nlink, 0, disk_bytes));
            entry.1 = entry.1.saturating_add(1);
            if let Some(nlink) = entry.0
                && u64::try_from(entry.1).ok() == Some(nlink)
            {
                stats.saved_bytes = stats.saved_bytes.saturating_add(entry.2);
            }
        };
    let hash_file_handle = |file: &mut fs::File, expected_len: u64| -> Option<[u8; 32]> {
        use sha2::Digest as _;
        use std::io::{Read as _, Seek as _, SeekFrom};
        file.seek(SeekFrom::Start(0)).ok()?;
        if file.metadata().ok()?.len() != expected_len {
            return None;
        }
        let mut hasher = sha2::Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf).ok()?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(u64::try_from(n).ok()?);
            if total > expected_len {
                return None;
            }
            hasher.update(&buf[..n]);
        }
        if total != expected_len {
            return None;
        }
        Some(hasher.finalize().into())
    };
    let revalidate = |cand: &DedupCandidate, expected_digest: [u8; 32]| -> Option<Option<u64>> {
        let meta = cand.path.symlink_metadata().ok()?;
        if !is_plain_path(&cand.path, &meta) || !meta.is_file() || meta.len() != cand.size {
            return None;
        }
        let mut file = open_regular_read(&cand.path).ok()?;
        let pre_meta = file.metadata().ok()?;
        let pre_id = scan::identity_from_file(&cand.path, &file).ok()?;
        if pre_id != cand.id
            || pre_meta.len() != cand.size
            || pre_meta.modified().ok()? != cand.mtime
        {
            return None;
        }
        #[cfg(unix)]
        let pre_ctime = {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if pre_meta.permissions().mode() & 0o777 != cand.mode {
                return None;
            }
            (pre_meta.ctime(), pre_meta.ctime_nsec())
        };
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;
            if pre_meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0 {
                return None;
            }
        }
        if hash_file_handle(&mut file, cand.size) != Some(expected_digest) {
            return None;
        }
        let post_meta = file.metadata().ok()?;
        let post_id = scan::identity_from_file(&cand.path, &file).ok()?;
        if post_id != cand.id
            || post_meta.len() != cand.size
            || post_meta.modified().ok()? != cand.mtime
        {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if post_meta.permissions().mode() & 0o777 != cand.mode
                || (post_meta.ctime(), post_meta.ctime_nsec()) != pre_ctime
            {
                return None;
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_READONLY;
            if post_meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0 {
                return None;
            }
        }
        let nlink = file_link_count(&file).ok();
        drop(file);
        let recheck_meta = cand.path.symlink_metadata().ok()?;
        if !is_plain_path(&cand.path, &recheck_meta) || !recheck_meta.is_file() {
            return None;
        }
        let recheck_file = open_regular_read(&cand.path).ok()?;
        let recheck_fmeta = recheck_file.metadata().ok()?;
        let recheck_id = scan::identity_from_file(&cand.path, &recheck_file).ok()?;
        if recheck_id != cand.id
            || recheck_fmeta.len() != cand.size
            || recheck_fmeta.modified().ok()? != cand.mtime
        {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            if recheck_fmeta.permissions().mode() & 0o777 != cand.mode
                || (recheck_fmeta.ctime(), recheck_fmeta.ctime_nsec()) != pre_ctime
            {
                return None;
            }
        }
        Some(nlink)
    };
    for ((_, expected_digest), mut indices) in by_content {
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
            if other.id == canonical.id || other.readonly {
                continue;
            }
            let Some(_) = revalidate(canonical, expected_digest) else {
                continue;
            };
            let Some(other_nlink) = revalidate(other, expected_digest) else {
                continue;
            };
            let Some(parent) = other.path.parent() else {
                continue;
            };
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
                guard.0 = Some((tmp.clone(), Some(copy_id(&canonical.id))));
                let verify_tmp_link = || {
                    let Ok(mut f) = open_regular_read(&tmp) else {
                        return false;
                    };
                    let Ok(pre_meta) = f.metadata() else {
                        return false;
                    };
                    if scan::identity_from_file(&tmp, &f).ok().as_ref() != Some(&canonical.id)
                        || pre_meta.len() != canonical.size
                        || pre_meta.modified().ok() != Some(canonical.mtime)
                    {
                        return false;
                    }
                    #[cfg(unix)]
                    let pre_ctime = {
                        use std::os::unix::fs::{MetadataExt, PermissionsExt};
                        if pre_meta.permissions().mode() & 0o777 != canonical.mode {
                            return false;
                        }
                        (pre_meta.ctime(), pre_meta.ctime_nsec())
                    };
                    if hash_file_handle(&mut f, canonical.size) != Some(expected_digest) {
                        return false;
                    }
                    let Ok(post_meta) = f.metadata() else {
                        return false;
                    };
                    if scan::identity_from_file(&tmp, &f).ok().as_ref() != Some(&canonical.id)
                        || post_meta.len() != canonical.size
                        || post_meta.modified().ok() != Some(canonical.mtime)
                    {
                        return false;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::{MetadataExt, PermissionsExt};
                        if post_meta.permissions().mode() & 0o777 != canonical.mode
                            || (post_meta.ctime(), post_meta.ctime_nsec()) != pre_ctime
                        {
                            return false;
                        }
                    }
                    drop(f);
                    open_regular_read(&tmp)
                        .ok()
                        .and_then(|rf| scan::identity_from_file(&tmp, &rf).ok())
                        .as_ref()
                        == Some(&canonical.id)
                };
                #[cfg(test)]
                before_dedup_replace_hook(&canonical.path, &other.path);
                if verify_tmp_link()
                    && revalidate(canonical, expected_digest).is_some()
                    && revalidate(other, expected_digest).is_some()
                    && crate::fs_util::replace_file_with_retry_checked(&tmp, &other.path, || {
                        verify_tmp_link()
                            && revalidate(canonical, expected_digest).is_some()
                            && revalidate(other, expected_digest).is_some()
                    })
                    .is_ok()
                {
                    guard.0 = None;
                    stats.files_deduplicated += 1;
                    stats.hardlinked += 1;
                    touched_slots.insert(canonical.slot_path.clone());
                    touched_slots.insert(other.slot_path.clone());
                    record_replaced(
                        &other.id,
                        other_nlink,
                        other.disk_bytes,
                        &mut stats,
                        &mut replaced_ids,
                    );
                    continue;
                }
                guard.cleanup();
            }
            if let Ok(Some(created_id)) = try_reflink_with_id(&canonical.path, &tmp) {
                guard.0 = Some((tmp.clone(), Some(copy_id(&created_id))));
                let verified_handle = open_regular_read_and_meta(&tmp).ok().and_then(|mut f| {
                    if scan::identity_from_file(&tmp, &f).ok().as_ref() != Some(&created_id) {
                        return None;
                    }
                    if hash_file_handle(&mut f, canonical.size) != Some(expected_digest) {
                        return None;
                    }
                    if f.set_modified(other.mtime).is_err() {
                        return None;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if f.set_permissions(fs::Permissions::from_mode(other.mode & 0o777))
                            .is_err()
                        {
                            return None;
                        }
                    }
                    (scan::identity_from_file(&tmp, &f).ok().as_ref() == Some(&created_id))
                        .then_some(f)
                });
                let verify_tmp_clone = || {
                    let Ok(mut f) = open_regular_read(&tmp) else {
                        return false;
                    };
                    let Ok(pre_meta) = f.metadata() else {
                        return false;
                    };
                    if pre_meta.len() != canonical.size
                        || pre_meta.modified().ok() != Some(other.mtime)
                        || scan::identity_from_file(&tmp, &f).ok().as_ref() != Some(&created_id)
                    {
                        return false;
                    }
                    #[cfg(unix)]
                    let pre_ctime = {
                        use std::os::unix::fs::{MetadataExt, PermissionsExt};
                        if pre_meta.permissions().mode() & 0o777 != other.mode & 0o777 {
                            return false;
                        }
                        (pre_meta.ctime(), pre_meta.ctime_nsec())
                    };
                    if hash_file_handle(&mut f, canonical.size) != Some(expected_digest) {
                        return false;
                    }
                    let Ok(post_meta) = f.metadata() else {
                        return false;
                    };
                    if post_meta.len() != canonical.size
                        || post_meta.modified().ok() != Some(other.mtime)
                        || scan::identity_from_file(&tmp, &f).ok().as_ref() != Some(&created_id)
                    {
                        return false;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::{MetadataExt, PermissionsExt};
                        if post_meta.permissions().mode() & 0o777 != other.mode & 0o777
                            || (post_meta.ctime(), post_meta.ctime_nsec()) != pre_ctime
                        {
                            return false;
                        }
                    }
                    drop(f);
                    open_regular_read(&tmp)
                        .ok()
                        .and_then(|rf| scan::identity_from_file(&tmp, &rf).ok())
                        .as_ref()
                        == Some(&created_id)
                };
                #[cfg(test)]
                before_dedup_replace_hook(&canonical.path, &other.path);
                if verified_handle.is_some()
                    && verify_tmp_clone()
                    && revalidate(canonical, expected_digest).is_some()
                    && revalidate(other, expected_digest).is_some()
                    && crate::fs_util::replace_file_with_retry_checked(&tmp, &other.path, || {
                        verify_tmp_clone()
                            && revalidate(canonical, expected_digest).is_some()
                            && revalidate(other, expected_digest).is_some()
                    })
                    .is_ok()
                {
                    drop(verified_handle);
                    guard.0 = None;
                    stats.files_deduplicated += 1;
                    stats.reflinked += 1;
                    record_replaced(
                        &other.id,
                        other_nlink,
                        other.disk_bytes,
                        &mut stats,
                        &mut replaced_ids,
                    );
                } else {
                    drop(verified_handle);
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
    let (pkg, file) = match parts.as_slice() {
        ["deps", file] => (crate_stem(file), *file),
        ["build", pkg, hash, "out", file] if layout::is_unit_hash(hash) => (*pkg, *file),
        _ => return false,
    };
    if !is_immutable_artifact_ext(file) || layout::file_hash(file).is_none() {
        return false;
    }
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
        let Some(stem) = name_str.strip_suffix(HOT_TEMP_OWNER_SUFFIX) else {
            continue;
        };
        if !(stem.starts_with(HOT_TEMP) || stem.starts_with(APFS_TEMP)) {
            continue;
        }
        let owner_path = entry.path();
        let Ok((bytes, receipt_fp)) =
            crate::fs_util::read_and_hash_stable_regular_file(&owner_path, 4096)
        else {
            continue;
        };
        let receipt_id = receipt_fp.0;
        let Ok(marker) = serde_json::from_slice::<HotTempOwnerMarker>(&bytes) else {
            continue;
        };
        if marker.owner != HOT_TEMP_OWNER_MAGIC || marker.name != stem {
            continue;
        }
        let target_path = hot_dir.join(&marker.name);
        let remove_owner = match target_path.symlink_metadata() {
            Err(err) if err.kind() == io::ErrorKind::NotFound => true,
            Ok(_) => {
                let target_matches = open_regular_read(&target_path)
                    .ok()
                    .and_then(|f| scan::identity_from_file(&target_path, &f).ok())
                    .as_ref()
                    .is_some_and(|id| crate::fs_util::format_scan_id(id) == marker.id);
                if target_matches {
                    match fs::remove_file(&target_path) {
                        Ok(()) => true,
                        Err(err) if err.kind() == io::ErrorKind::NotFound => true,
                        Err(_) => false,
                    }
                } else {
                    open_regular_read(&target_path)
                        .ok()
                        .and_then(|f| scan::identity_from_file(&target_path, &f).ok())
                        .is_some_and(|id| crate::fs_util::format_scan_id(&id) != marker.id)
                }
            }
            Err(_) => false,
        };
        if remove_owner
            && open_regular_read(&owner_path)
                .ok()
                .and_then(|f| scan::identity_from_file(&owner_path, &f).ok())
                .as_ref()
                == Some(&receipt_id)
        {
            let _ = fs::remove_file(&owner_path);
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

#[cfg(test)]
type HotRestoreHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
std::thread_local! {
    static AFTER_HOT_RESTORE_HOOK: std::cell::RefCell<Option<(PathBuf, HotRestoreHook)>> = const { std::cell::RefCell::new(None) };
    static BEFORE_HOT_CORRUPT_REMOVE_HOOK: std::cell::RefCell<Option<(PathBuf, HotRestoreHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn after_hot_restore_hook(dest: &Path) {
    let hook = AFTER_HOT_RESTORE_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == dest);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(dest);
    }
}

#[cfg(test)]
fn before_hot_corrupt_remove_hook(hot_path: &Path) {
    let hook = BEFORE_HOT_CORRUPT_REMOVE_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == hot_path);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(hot_path);
    }
}

fn hash_file_handle_hex(file: &mut fs::File, expected_len: u64) -> Option<String> {
    let mut h = Sha256::new();
    let mut b = [0u8; 64 * 1024];
    let mut len = 0u64;
    loop {
        let n = file.read(&mut b).ok()?;
        if n == 0 {
            break;
        }
        len = len.saturating_add(u64::try_from(n).ok()?);
        if len > expected_len {
            return None;
        }
        h.update(&b[..n]);
    }
    (len == expected_len).then(|| hex::encode(h.finalize()))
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
    let Ok(initial_id) = scan::identity_from_file(&hot_path, &hot_file) else {
        return Ok(false);
    };
    let remove_hot_if_initial_id = || {
        #[cfg(test)]
        before_hot_corrupt_remove_hook(&hot_path);
        if open_regular_read(&hot_path)
            .ok()
            .and_then(|f| scan::identity_from_file(&hot_path, &f).ok())
            .as_ref()
            == Some(&initial_id)
        {
            let _ = fs::remove_file(&hot_path);
        }
    };
    let Ok(meta) = hot_file.metadata() else {
        return Ok(false);
    };
    if !meta.is_file() || meta.len() != size {
        drop(hot_file);
        remove_hot_if_initial_id();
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
            remove_hot_if_initial_id();
            return Ok(false);
        }
        hasher.update(&buf[..n]);
    }
    drop(hot_file);
    if actual_len != size || hex::encode(hasher.finalize()) != hash {
        remove_hot_if_initial_id();
        return Ok(false);
    }
    let verify_dest_final = |expected_id: &scan::Id| -> bool {
        let Ok(mut f) = open_regular_read(dest) else {
            return false;
        };
        let meta_stamp = |file: &fs::File| -> Option<(u64, SystemTime, u32, (i64, i64))> {
            let m = file.metadata().ok()?;
            if m.len() != size {
                return None;
            }
            let mt = m.modified().ok()?;
            if mt != target_mtime {
                return None;
            }
            #[cfg(unix)]
            let perm = {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let p = m.permissions().mode() & 0o777;
                if p != mode & 0o777 {
                    return None;
                }
                let ct = (m.ctime(), m.ctime_nsec());
                let _ = p;
                (p, ct)
            };
            #[cfg(not(unix))]
            let perm = (0u32, (0i64, 0i64));
            Some((m.len(), mt, perm.0, perm.1))
        };
        if scan::identity_from_file(dest, &f).ok().as_ref() != Some(expected_id) {
            return false;
        }
        let Some(before) = meta_stamp(&f) else {
            return false;
        };
        if hash_file_handle_hex(&mut f, size).as_deref() != Some(hash) {
            return false;
        }
        if scan::identity_from_file(dest, &f).ok().as_ref() != Some(expected_id) {
            return false;
        }
        let Some(after) = meta_stamp(&f) else {
            return false;
        };
        if before != after {
            return false;
        }
        open_regular_read(dest).ok().is_some_and(|reopen| {
            scan::identity_from_file(dest, &reopen).ok().as_ref() == Some(expected_id)
                && meta_stamp(&reopen) == Some(after)
        })
    };
    let hot_unchanged = || -> bool {
        let Ok(cur_file) = open_regular_read(&hot_path) else {
            return false;
        };
        let Ok(cur) = cur_file.metadata() else {
            return false;
        };
        if !cur.is_file() || cur.len() != size {
            return false;
        }
        if scan::identity_from_file(&hot_path, &cur_file).ok().as_ref() != Some(&initial_id) {
            return false;
        }
        if cur.modified().ok() != Some(initial_mtime) {
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if cur.permissions().mode() & 0o777 != initial_mode {
                return false;
            }
        }
        true
    };
    if !hot_unchanged() {
        return Ok(false);
    }
    match try_reflink_with_id(&hot_path, dest) {
        Ok(Some(created_id)) => {
            let Ok(mut dest_file) = open_regular_read_and_meta(dest) else {
                return Ok(false);
            };
            if scan::identity_from_file(dest, &dest_file).ok().as_ref() != Some(&created_id) {
                return Ok(false);
            }
            let content_ok = hash_file_handle_hex(&mut dest_file, size).as_deref() == Some(hash);
            let meta_ok = content_ok && dest_file.set_modified(target_mtime).is_ok();
            #[cfg(unix)]
            let meta_ok = meta_ok && {
                use std::os::unix::fs::PermissionsExt;
                dest_file
                    .set_permissions(fs::Permissions::from_mode(mode & 0o777))
                    .is_ok()
            };
            let still_same_handle = meta_ok
                && scan::identity_from_file(dest, &dest_file).ok().as_ref() == Some(&created_id);
            if !still_same_handle {
                drop(dest_file);
                if open_regular_read(dest)
                    .ok()
                    .and_then(|f| scan::identity_from_file(dest, &f).ok())
                    .as_ref()
                    == Some(&created_id)
                {
                    let _ = fs::remove_file(dest);
                }
                return Ok(false);
            }
            #[cfg(test)]
            after_hot_restore_hook(dest);
            let path_ok = verify_dest_final(&created_id);
            drop(dest_file);
            if !path_ok
                && open_regular_read(dest)
                    .ok()
                    .and_then(|f| scan::identity_from_file(dest, &f).ok())
                    .as_ref()
                    == Some(&created_id)
            {
                let _ = fs::remove_file(dest);
            }
            return Ok(path_ok);
        }
        Ok(None) => {}
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists) =>
        {
            return Err(err);
        }
        Err(_) => return Ok(false),
    }
    if !allow_hardlink {
        return Ok(false);
    }
    if initial_mtime != target_mtime {
        return Ok(false);
    }
    #[cfg(unix)]
    if initial_mode != mode & 0o777 {
        return Ok(false);
    }
    match fs::hard_link(&hot_path, dest) {
        Ok(()) => {
            #[cfg(test)]
            after_hot_restore_hook(dest);
            let dest_matches = open_regular_read(dest)
                .ok()
                .and_then(|f| scan::identity_from_file(dest, &f).ok())
                .as_ref()
                == Some(&initial_id);
            if !dest_matches {
                return Ok(false);
            }
            if !verify_dest_final(&initial_id) || !hot_unchanged() {
                if open_regular_read(dest)
                    .ok()
                    .and_then(|f| scan::identity_from_file(dest, &f).ok())
                    .as_ref()
                    == Some(&initial_id)
                {
                    let _ = fs::remove_file(dest);
                }
                return Ok(false);
            }
            Ok(true)
        }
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
    if !valid_key(hash) {
        return;
    }
    if ensure_dir_create(hot_dir).is_err() {
        return;
    }
    let dest = hot_dir.join(hash);
    if dest.symlink_metadata().is_ok() {
        return;
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!("{HOT_TEMP}{}-{seq}", std::process::id());
    let tmp = hot_dir.join(&tmp_name);
    let mut owner_guard = HotTempOwnerGuard(None);
    let mut tmp_guard = TempFileGuard(None);
    let tmp_id = match try_reflink_with_id(src, &tmp) {
        Ok(Some(mut id)) => {
            tmp_guard.0 = Some((tmp.clone(), Some(id)));
            #[cfg(test)]
            if take_fail_hot_temp_owner(&tmp) {
                return;
            }
            let Ok((owner_path, receipt_id)) = write_hot_temp_owner(hot_dir, &tmp_name, &id) else {
                return;
            };
            owner_guard.0 = Some((owner_path.clone(), receipt_id, tmp.clone(), id));
            if backend.is_supported() {
                #[cfg(test)]
                if take_fail_hot_temp_compress(&tmp) {
                    return;
                }
                let Ok((compressed, new_id)) =
                    os_compress::compress_file_in_place_with_id(&tmp, Some(&id), backend)
                else {
                    return;
                };
                if compressed {
                    let Some(nid) = new_id else {
                        return;
                    };
                    tmp_guard.0 = Some((tmp.clone(), Some(nid)));
                    if let Some(slot) = owner_guard.0.as_mut() {
                        slot.3 = nid;
                    }
                    if let Ok(prev_fp) = crate::fs_util::hash_stable_regular_file(&owner_path)
                        && prev_fp.0 == receipt_id
                    {
                        let updated = HotTempOwnerMarker {
                            owner: HOT_TEMP_OWNER_MAGIC.to_owned(),
                            name: tmp_name.clone(),
                            id: crate::fs_util::format_scan_id(&nid),
                        };
                        if let Ok(new_fp) = crate::fs_util::write_json_replacing_checked(
                            &owner_path,
                            &updated,
                            &prev_fp,
                        ) {
                            owner_guard.0 = Some((owner_path.clone(), new_fp.0, tmp.clone(), nid));
                        }
                    }
                    id = nid;
                }
            }
            id
        }
        Ok(None) | Err(_) => {
            if !allow_hardlink {
                return;
            }
            let Ok(src_id) =
                open_regular_read(src).and_then(|f| Ok(scan::identity_from_file(src, &f)?))
            else {
                return;
            };
            if fs::hard_link(src, &tmp).is_err() {
                return;
            }
            tmp_guard.0 = Some((tmp.clone(), Some(src_id)));
            #[cfg(test)]
            if take_fail_hot_temp_owner(&tmp) {
                return;
            }
            let Ok((owner_path, receipt_id)) = write_hot_temp_owner(hot_dir, &tmp_name, &src_id)
            else {
                return;
            };
            owner_guard.0 = Some((owner_path, receipt_id, tmp.clone(), src_id));
            src_id
        }
    };
    if open_regular_read(&tmp)
        .ok()
        .and_then(|f| scan::identity_from_file(&tmp, &f).ok())
        .as_ref()
        == Some(&tmp_id)
    {
        let _ = fs::hard_link(&tmp, &dest);
    }
    drop(tmp_guard);
    drop(owner_guard);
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
        let id = match scan::identity(path, &opened_meta) {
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
        let unmarked = hot.join(".dyrust-hot-123-0");
        let keep = hot.join("a".repeat(64));
        fs::write(&unmarked, b"unmarked")?;
        fs::write(&keep, b"live")?;

        let owned_name = ".dyrust-hot-456-0";
        let owned = hot.join(owned_name);
        fs::write(&owned, b"owned-tmp")?;
        let owned_id =
            open_regular_read(&owned).and_then(|f| Ok(scan::identity_from_file(&owned, &f)?))?;
        let _ = write_hot_temp_owner(&hot, owned_name, &owned_id)?;

        let apfs_name = ".dyrust-apfs-abcdefghij";
        let apfs_tmp = hot.join(apfs_name);
        fs::write(&apfs_tmp, b"apfs-owned")?;
        let apfs_id = open_regular_read(&apfs_tmp)
            .and_then(|f| Ok(scan::identity_from_file(&apfs_tmp, &f)?))?;
        let _ = write_hot_temp_owner(&hot, apfs_name, &apfs_id)?;

        let swapped_name = ".dyrust-hot-789-0";
        let swapped = hot.join(swapped_name);
        fs::write(&swapped, b"orig")?;
        let orig_id = open_regular_read(&swapped)
            .and_then(|f| Ok(scan::identity_from_file(&swapped, &f)?))?;
        let _ = write_hot_temp_owner(&hot, swapped_name, &orig_id)?;
        let replacement = temp.path().join("replacement");
        fs::write(&replacement, b"keep-swapped")?;
        fs::rename(&replacement, &swapped)?;

        cleanup_temps(&hot)?;
        assert_eq!(fs::read(&unmarked)?, b"unmarked");
        assert!(!owned.exists());
        assert!(!apfs_tmp.exists());
        assert_eq!(fs::read(&swapped)?, b"keep-swapped");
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

    #[test]
    fn temp_file_guard_preserves_substituted_file_on_cleanup() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let tmp = temp.path().join("tmp");
        let replacement = temp.path().join("replacement");
        fs::write(&tmp, b"orig-tmp")?;
        fs::write(&replacement, b"swapped")?;
        let orig_id = scan::identity_from_file(&tmp, &open_regular_read(&tmp)?)?;
        let mut guard = TempFileGuard(Some((tmp.clone(), Some(orig_id))));
        fs::rename(&replacement, &tmp)?;
        guard.cleanup();
        assert_eq!(fs::read(&tmp)?, b"swapped");

        let tmp2 = temp.path().join("tmp2");
        fs::write(&tmp2, b"matching-tmp")?;
        let match_id = scan::identity_from_file(&tmp2, &open_regular_read(&tmp2)?)?;
        let mut guard2 = TempFileGuard(Some((tmp2.clone(), Some(match_id))));
        guard2.cleanup();
        assert!(!tmp2.exists());
        Ok(())
    }

    #[test]
    fn try_restore_from_hot_preserves_substituted_dest_on_hardlink_mismatch() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let objects = temp.path().join("objects");
        let hot_dir = temp.path().join("hot");
        fs::create_dir_all(&objects)?;
        fs::create_dir_all(&hot_dir)?;
        let len = usize::try_from(HOT_MIN_FILE_BYTES)?;
        let payload = vec![0x55u8; len];
        let src = temp.path().join("src.rlib");
        fs::write(&src, &payload)?;
        let hash = blob::store(&objects, &src)?;
        let hot_file = hot_dir.join(&hash);
        fs::write(&hot_file, &payload)?;
        let hot_mtime = hot_file.symlink_metadata()?.modified()?;
        let mtime_dur = hot_mtime.duration_since(UNIX_EPOCH)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            hot_file.symlink_metadata()?.permissions().mode() & 0o777
        };
        let dest = temp.path().join("dest");
        let alt = temp.path().join("alt");
        let alt_bytes = b"foreign-replacement";
        let alt_mtime = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        fs::write(&alt, alt_bytes)?;
        fs::File::options()
            .write(true)
            .open(&alt)?
            .set_modified(alt_mtime)?;
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        AFTER_HOT_RESTORE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                dest.clone(),
                Box::new(move |d: &Path| {
                    hooked_copy.set(true);
                    let _ = fs::rename(&alt, d);
                }),
            ));
        });
        let restored = try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot_dir,
            objects_dir: &objects,
            hash: &hash,
            size: payload.len() as u64,
            mtime: mtime_dur,
            #[cfg(unix)]
            mode,
            dest: &dest,
            allow_hardlink: true,
        })?;
        assert!(hooked.get());
        assert!(!restored);
        assert_eq!(fs::read(&dest)?, alt_bytes);
        assert_eq!(dest.symlink_metadata()?.modified()?, alt_mtime);
        Ok(())
    }

    #[test]
    fn try_restore_from_hot_rejects_same_inode_tampering_with_preserved_mtime() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let objects = temp.path().join("objects");
        let hot_dir = temp.path().join("hot");
        fs::create_dir_all(&objects)?;
        fs::create_dir_all(&hot_dir)?;
        let len = usize::try_from(HOT_MIN_FILE_BYTES)?;
        let payload = vec![0x55u8; len];
        let tampered = vec![0x99u8; len];
        let src = temp.path().join("src.rlib");
        fs::write(&src, &payload)?;
        let hash = blob::store(&objects, &src)?;
        let hot_file = hot_dir.join(&hash);
        fs::write(&hot_file, &payload)?;
        let hot_mtime = hot_file.symlink_metadata()?.modified()?;
        let mtime_dur = hot_mtime.duration_since(UNIX_EPOCH)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            hot_file.symlink_metadata()?.permissions().mode() & 0o777
        };
        let dest = temp.path().join("dest");
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        AFTER_HOT_RESTORE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                dest.clone(),
                Box::new(move |d: &Path| {
                    hooked_copy.set(true);
                    if let Ok(mut f) = fs::OpenOptions::new().write(true).open(d) {
                        use std::io::Write as _;
                        let _ = f.write_all(&tampered);
                        let _ = f.set_modified(hot_mtime);
                    }
                }),
            ));
        });
        let restored = try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot_dir,
            objects_dir: &objects,
            hash: &hash,
            size: payload.len() as u64,
            mtime: mtime_dur,
            #[cfg(unix)]
            mode,
            dest: &dest,
            allow_hardlink: true,
        })?;
        assert!(hooked.get());
        assert!(!restored);
        Ok(())
    }

    #[test]
    fn try_restore_from_hot_preserves_substituted_hot_entry_on_corruption() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let objects = temp.path().join("objects");
        let hot_dir = temp.path().join("hot");
        fs::create_dir_all(&objects)?;
        fs::create_dir_all(&hot_dir)?;
        let len = usize::try_from(HOT_MIN_FILE_BYTES)?;
        let good = vec![0x33u8; len];
        let corrupt = vec![0x44u8; len];
        let replacement = b"preserve-me-hot-entry";
        let src = temp.path().join("src.rlib");
        fs::write(&src, &good)?;
        let hash = blob::store(&objects, &src)?;
        let hot_file = hot_dir.join(&hash);
        fs::write(&hot_file, &corrupt)?;
        let alt = temp.path().join("alt-hot");
        fs::write(&alt, replacement)?;
        let dest = temp.path().join("dest");
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        BEFORE_HOT_CORRUPT_REMOVE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                hot_file.clone(),
                Box::new(move |hp: &Path| {
                    hooked_copy.set(true);
                    let _ = fs::rename(&alt, hp);
                }),
            ));
        });
        let restored = try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot_dir,
            objects_dir: &objects,
            hash: &hash,
            size: good.len() as u64,
            mtime: Duration::from_secs(1_700_000_000),
            #[cfg(unix)]
            mode: 0o644,
            dest: &dest,
            allow_hardlink: true,
        })?;
        assert!(hooked.get());
        assert!(!restored);
        assert_eq!(fs::read(&hot_file)?, replacement);
        Ok(())
    }

    #[test]
    fn dedup_live_slots_skips_when_other_modified_in_place_with_preserved_mtime() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let hot_lock = temp.path().join(".dyrust-hot.lock");
        let len = 128 * 1024;
        let orig = vec![0x42u8; len];
        let modified = vec![0x99u8; len];
        let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let make_slot = |name: &str| -> Result<(PathBuf, PathBuf)> {
            let slot = temp.path().join(name);
            let deps = slot.join("target/debug/deps");
            fs::create_dir_all(&deps)?;
            let ext = deps.join("libext_dep-0123456789abcdef.rlib");
            fs::write(&ext, &orig)?;
            fs::File::options()
                .write(true)
                .open(&ext)?
                .set_modified(old_time)?;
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
            Ok((slot, ext))
        };
        let (slot_a, ext_a) = make_slot("slot_a")?;
        let (slot_b, ext_b) = make_slot("slot_b")?;
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        let mod_copy = modified.clone();
        BEFORE_DEDUP_REPLACE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                ext_b.clone(),
                Box::new(move |_: &Path, other: &Path| {
                    hooked_copy.set(true);
                    if let Ok(mut f) = fs::OpenOptions::new().write(true).open(other) {
                        use std::io::Write as _;
                        let _ = f.write_all(&mod_copy);
                        let _ = f.set_modified(old_time);
                    }
                }),
            ));
        });
        let (stats, _) = dedup_live_slots(&[slot_a, slot_b], &hot_lock)?;
        let _ = ext_a;
        assert!(hooked.get());
        assert_eq!(stats.files_deduplicated, 0);
        assert_eq!(fs::read(&ext_b)?, modified);
        Ok(())
    }

    #[test]
    fn dedup_live_slots_skips_when_canonical_modified_in_place_with_preserved_mtime() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let hot_lock = temp.path().join(".dyrust-hot.lock");
        let len = 128 * 1024;
        let orig = vec![0x42u8; len];
        let modified = vec![0x77u8; len];
        let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let make_slot = |name: &str| -> Result<(PathBuf, PathBuf)> {
            let slot = temp.path().join(name);
            let deps = slot.join("target/debug/deps");
            fs::create_dir_all(&deps)?;
            let ext = deps.join("libext_dep-0123456789abcdef.rlib");
            fs::write(&ext, &orig)?;
            fs::File::options()
                .write(true)
                .open(&ext)?
                .set_modified(old_time)?;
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
            Ok((slot, ext))
        };
        let (slot_a, ext_a) = make_slot("slot_a")?;
        let (slot_b, ext_b) = make_slot("slot_b")?;
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        let mod_copy = modified.clone();
        BEFORE_DEDUP_REPLACE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                ext_b.clone(),
                Box::new(move |canonical: &Path, _: &Path| {
                    hooked_copy.set(true);
                    if let Ok(mut f) = fs::OpenOptions::new().write(true).open(canonical) {
                        use std::io::Write as _;
                        let _ = f.write_all(&mod_copy);
                        let _ = f.set_modified(old_time);
                    }
                }),
            ));
        });
        let (stats, _) = dedup_live_slots(&[slot_a, slot_b], &hot_lock)?;
        assert!(hooked.get());
        assert_eq!(stats.files_deduplicated, 0);
        assert_eq!(fs::read(&ext_b)?, orig);
        assert_eq!(fs::read(&ext_a)?, modified);
        Ok(())
    }

    #[test]
    fn promote_to_hot_cleans_temp_on_receipt_and_compress_failures() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let hot_dir = temp.path().join("hot");
        fs::create_dir_all(&hot_dir)?;
        let src = temp.path().join("src.rlib");
        fs::write(&src, vec![0x31u8; 64 * 1024])?;
        let key1 = "1".repeat(64);
        FAIL_HOT_TEMP_OWNER.with(|f| f.set(true));
        promote_to_hot(
            &hot_dir,
            &key1,
            &src,
            os_compress::CompressionBackend::None,
            true,
        );
        assert_eq!(fs::read_dir(&hot_dir)?.count(), 0);
        let key2 = "2".repeat(64);
        let backend = os_compress::detect_backend(&hot_dir);
        if backend.is_supported() {
            let probe = temp.path().join("reflink-probe");
            let reflink_supported = matches!(try_reflink_with_id(&src, &probe), Ok(Some(_)));
            let _ = fs::remove_file(&probe);
            FAIL_HOT_TEMP_COMPRESS.with(|f| f.set(true));
            promote_to_hot(&hot_dir, &key2, &src, backend, true);
            if reflink_supported {
                assert!(!FAIL_HOT_TEMP_COMPRESS.with(|f| f.replace(false)));
                assert_eq!(fs::read_dir(&hot_dir)?.count(), 0);
            } else {
                let _ = FAIL_HOT_TEMP_COMPRESS.with(|f| f.replace(false));
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn cleanup_temps_retains_receipt_when_temp_removal_fails() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        let temp = tempfile::tempdir()?;
        let hot_dir = temp.path().join("hot");
        fs::create_dir_all(&hot_dir)?;
        let tmp_name = format!("{HOT_TEMP}99999-1");
        let tmp_path = hot_dir.join(&tmp_name);
        fs::write(&tmp_path, b"locked-temp")?;
        let id = open_regular_read(&tmp_path)
            .and_then(|f| Ok(scan::identity_from_file(&tmp_path, &f)?))?;
        let (owner_path, _) = write_hot_temp_owner(&hot_dir, &tmp_name, &id)?;
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(&tmp_path)?;
        cleanup_temps(&hot_dir)?;
        assert!(tmp_path.is_file());
        assert!(owner_path.is_file());
        drop(held);
        cleanup_temps(&hot_dir)?;
        assert!(!tmp_path.exists());
        assert!(!owner_path.exists());
        Ok(())
    }
}

use crate::{
    blob,
    fs_util::{
        available_space, ensure_dir, ensure_dir_create, ensure_regular, file_disk_bytes, is_plain,
        is_plain_dir, is_plain_path, read_json, valid_key, write_json_atomic,
    },
    hot, layout, os_compress, scan,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs, io,
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

mod manifest;
mod thaw;
mod walk;
pub(crate) use manifest::*;
pub(crate) use thaw::*;
pub(crate) use walk::*;

fn is_windows_reserved_name(segment: &str) -> bool {
    let stem = segment
        .split('.')
        .next()
        .unwrap_or(segment)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM0"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT0"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub(crate) fn relative(name: &str) -> Result<&Path> {
    let p = Path::new(name);
    ensure!(
        !name.is_empty()
            && !name.contains([':', '\\', '\0'])
            && name.split('/').all(|s| !s.is_empty()
                && s != "."
                && s != ".."
                && !s.ends_with([' ', '.'])
                && !is_windows_reserved_name(s))
            && p.components().all(|c| matches!(c, Component::Normal(_))),
        "unsafe archive path"
    );
    Ok(p)
}

pub(crate) fn parallel_with_init<T: Send, S>(
    items: &mut [T],
    jobs: usize,
    init: impl Fn() -> Result<S> + Sync,
    f: impl Fn(&mut S, &mut T) -> Result<()> + Sync,
) -> Result<()> {
    if jobs <= 1 || items.len() < 2 {
        let mut state = init()?;
        return items.iter_mut().try_for_each(|item| f(&mut state, item));
    }
    let count = jobs.min(items.len());
    let iter = std::sync::Mutex::new(items.iter_mut());
    let failed = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let mut workers = Vec::with_capacity(count);
        let init = &init;
        let f = &f;
        let iter = &iter;
        let failed = &failed;
        for _ in 0..count {
            workers.push(std::thread::Builder::new().spawn_scoped(
                scope,
                move || -> Result<()> {
                    let mut state = init()?;
                    loop {
                        if failed.load(std::sync::atomic::Ordering::Acquire) {
                            return Ok(());
                        }
                        let next_item = {
                            let Ok(mut guard) = iter.lock() else {
                                return Ok(());
                            };
                            guard.next()
                        };
                        let Some(item) = next_item else {
                            return Ok(());
                        };
                        if let Err(err) = f(&mut state, item) {
                            failed.store(true, std::sync::atomic::Ordering::Release);
                            return Err(err);
                        }
                    }
                },
            )?);
        }
        for worker in workers {
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("archive worker panicked"))??;
        }
        Ok(())
    })
}

pub(crate) fn parallel<T: Send>(
    items: &mut [T],
    jobs: usize,
    f: impl Fn(&mut T) -> Result<()> + Sync,
) -> Result<()> {
    parallel_with_init(items, jobs, || Ok(()), |(), item| f(item))
}

pub(crate) fn jobs() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(16))
}

fn is_triple_container(
    dir: &Path,
    name: &str,
    known_buckets: Option<&BTreeMap<String, BucketManifest>>,
) -> Result<bool> {
    if layout::is_profile_name(name) || layout::has_cargo_marker(dir) {
        return Ok(false);
    }
    let prefix = format!("{name}/");
    let known_prefix = known_buckets.is_some_and(|map| map.keys().any(|k| k.starts_with(&prefix)));
    let mut has_child_profile = false;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.path().symlink_metadata()?;
        ensure!(
            is_plain_path(&entry.path(), &meta),
            "link or special file in managed target: {}",
            entry.path().display()
        );
        if meta.is_file() {
            return Ok(false);
        }
        if meta.is_dir()
            && (entry
                .file_name()
                .to_str()
                .is_some_and(layout::is_standard_profile)
                || layout::has_cargo_marker(&entry.path()))
        {
            has_child_profile = true;
        }
    }
    Ok(has_child_profile || known_prefix)
}

pub(crate) fn discover_live_buckets(target: &Path) -> Result<Vec<(String, PathBuf, bool)>> {
    discover_live_buckets_with_known(target, None)
}

fn discover_live_buckets_with_known(
    target: &Path,
    known_buckets: Option<&BTreeMap<String, BucketManifest>>,
) -> Result<Vec<(String, PathBuf, bool)>> {
    if !target.try_exists()? {
        return Ok(Vec::new());
    }
    ensure_dir(target)?;
    let mut has_root_file = false;
    let mut buckets = Vec::new();
    let mut seen = HashSet::new();
    for entry in fs::read_dir(target)? {
        let entry = entry?;
        let path = entry.path();
        let meta = path.symlink_metadata()?;
        ensure!(
            is_plain_path(&path, &meta),
            "link or special file in managed target: {}",
            path.display()
        );
        if meta.is_file() {
            has_root_file = true;
            continue;
        }
        if !meta.is_dir() {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("non-UTF8 artifact directory"))?;
        if name.starts_with(".dyrust-adopt-trash-") {
            continue;
        }
        ensure!(
            !is_reserved_bucket_segment(&name),
            "reserved profile directory name `{name}` in managed target"
        );
        relative(&name)?;
        if is_triple_container(&path, &name, known_buckets)? {
            for child in fs::read_dir(&path)? {
                let child = child?;
                let child_path = child.path();
                let child_meta = child_path.symlink_metadata()?;
                ensure!(
                    is_plain(&child_meta) && child_meta.is_dir(),
                    "unexpected entry in target triple directory: {}",
                    child_path.display()
                );
                let child_name = child
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("non-UTF8 profile directory"))?;
                ensure!(
                    !is_reserved_bucket_segment(&child_name),
                    "reserved profile directory name `{child_name}` in managed target"
                );
                let bucket = format!("{name}/{child_name}");
                relative(&bucket)?;
                ensure!(
                    seen.insert(bucket.clone()),
                    "duplicate discovered bucket key: {bucket}"
                );
                buckets.push((bucket, child_path, false));
            }
        } else {
            ensure!(
                seen.insert(name.clone()),
                "duplicate discovered bucket key: {name}"
            );
            buckets.push((name, path, false));
        }
    }
    if has_root_file {
        ensure!(
            seen.insert(ROOT_BUCKET.to_owned()),
            "duplicate discovered bucket key: {ROOT_BUCKET}"
        );
        buckets.push((ROOT_BUCKET.to_owned(), target.to_owned(), true));
    }
    buckets.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(buckets)
}

fn discover_pack_buckets(
    target: &Path,
    known_buckets: Option<&BTreeMap<String, BucketManifest>>,
) -> Result<Vec<(String, PathBuf, bool)>> {
    let live = discover_live_buckets_with_known(target, known_buckets)?;
    let mut out = Vec::with_capacity(live.len());
    let mut seen = HashSet::new();
    for (bucket, root, files_only) in live {
        if !files_only && bucket != ROOT_BUCKET && bucket != "doc" && !bucket.ends_with("/doc") {
            let inc = root.join("incremental");
            if let Ok(meta) = inc.symlink_metadata() {
                ensure!(
                    is_plain_path(&inc, &meta),
                    "link or special file in managed target: {}",
                    inc.display()
                );
                if meta.is_dir() {
                    let inc_bucket = format!("{bucket}{INCREMENTAL_SUFFIX}");
                    ensure!(
                        seen.insert(inc_bucket.clone()),
                        "duplicate discovered pack bucket key: {inc_bucket}"
                    );
                    out.push((inc_bucket, inc, false));
                }
            }
        }
        ensure!(
            seen.insert(bucket.clone()),
            "duplicate discovered pack bucket key: {bucket}"
        );
        out.push((bucket, root, files_only));
    }
    out.sort_by(|a, b| {
        (!is_incremental_bucket(&a.0), &a.0).cmp(&(!is_incremental_bucket(&b.0), &b.0))
    });
    Ok(out)
}

pub(crate) fn unpacked_profiles(target: &Path) -> Result<Vec<String>> {
    Ok(discover_live_buckets(target)?
        .into_iter()
        .map(|(name, _, _)| name)
        .filter(|name| name != ROOT_BUCKET)
        .collect())
}

type SnapshotResult = (Archive, u64, BTreeMap<String, scan::Id>);

#[derive(Default)]
struct SnapshotBuilder {
    entries: Archive,
    file_ids: BTreeMap<String, scan::Id>,
    #[cfg(any(windows, unix))]
    identities: BTreeMap<scan::Id, Vec<String>>,
    logical: u64,
    seen_ids: HashSet<scan::Id>,
}

impl SnapshotBuilder {
    fn record_entry(&mut self, name: String, path: &Path, meta: &fs::Metadata) -> Result<()> {
        relative(&name)?;
        let mtime = meta
            .modified()?
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let entry = Entry {
            link: None,
            hash: if meta.is_dir() {
                String::new()
            } else {
                "pending".into()
            },
            size: if meta.is_dir() { 0 } else { meta.len() },
            mtime,
            #[cfg(unix)]
            mode: std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777,
        };
        if meta.is_file() {
            let id = scan::identity(path, meta)?;
            if self.seen_ids.insert(id) {
                self.logical = self
                    .logical
                    .checked_add(meta.len())
                    .context("size overflow")?;
            }
            self.file_ids.insert(name.clone(), id);
            #[cfg(any(windows, unix))]
            self.identities.entry(id).or_default().push(name.clone());
        }
        self.entries.insert(name, entry);
        Ok(())
    }

    fn finish(mut self) -> SnapshotResult {
        #[cfg(any(windows, unix))]
        for mut aliases in self.identities.into_values() {
            if aliases.len() > 1 {
                aliases.sort();
                let primary = aliases[0].clone();
                for name in &aliases[1..] {
                    if let Some(entry) = self.entries.get_mut(name) {
                        entry.link = Some(primary.clone());
                    }
                }
            }
        }
        (self.entries, self.logical, self.file_ids)
    }
}

fn rel_path_name(root: &Path, path: &Path) -> Result<String> {
    Ok(path
        .strip_prefix(root)?
        .iter()
        .map(|s| s.to_str().context("non-UTF8 artifact path"))
        .collect::<Result<Vec<_>>>()?
        .join("/"))
}

fn snapshot_dir_interruptible(
    root: &Path,
    files_only: bool,
    should_stop: &impl Fn() -> bool,
) -> Result<Option<SnapshotResult>> {
    if should_stop() {
        return Ok(None);
    }
    let mut builder = SnapshotBuilder::default();
    if files_only {
        ensure_dir(root)?;
        for entry in fs::read_dir(root)? {
            if should_stop() {
                return Ok(None);
            }
            let path = entry?.path();
            let meta = path.symlink_metadata()?;
            ensure!(
                is_plain_path(&path, &meta),
                "link or special file in managed target: {}",
                path.display()
            );
            if meta.is_file() {
                let name = rel_path_name(root, &path)?;
                builder.record_entry(name, &path, &meta)?;
            }
        }
    } else {
        let (_, yielded) = walk_interruptible(root, should_stop, |path, meta| {
            let name = rel_path_name(root, path)?;
            builder.record_entry(name, path, meta)
        })?;
        if yielded {
            return Ok(None);
        }
    }
    Ok(Some(builder.finish()))
}

fn verify_unchanged(
    before: &Archive,
    before_ids: &BTreeMap<String, scan::Id>,
    after: &Archive,
    after_ids: &BTreeMap<String, scan::Id>,
) -> Result<()> {
    ensure!(after.len() == before.len(), "target changed while packing");
    for (name, e) in before {
        let current = after.get(name).context("target changed while packing")?;
        ensure!(
            current.hash.is_empty() == e.hash.is_empty()
                && current.size == e.size
                && current.mtime == e.mtime
                && current.link == e.link,
            "file changed while packing: {name}"
        );
        if !e.hash.is_empty() {
            ensure!(
                before_ids.get(name) == after_ids.get(name),
                "file identity changed while packing: {name}"
            );
        }
        #[cfg(unix)]
        ensure!(
            current.mode == e.mode,
            "permissions changed while packing: {name}"
        );
    }
    Ok(())
}

struct PackCtx<'a> {
    objects: &'a Path,
    index: &'a HashIndex,
    jobs: usize,
    force_verify_existing: bool,
}

type PackEntriesResult = (Archive, usize, usize, bool);

fn pack_entries(
    bucket: &str,
    root: &Path,
    mut entries: Archive,
    ctx: &PackCtx<'_>,
    should_stop: &(impl Fn() -> bool + Sync),
) -> Result<PackEntriesResult> {
    let objects = ctx.objects;
    let index = ctx.index;
    let jobs = ctx.jobs;
    let mut primaries: Vec<_> = entries
        .iter_mut()
        .filter(|(_, e)| !e.hash.is_empty() && e.link.is_none())
        .collect();
    primaries.sort_unstable_by_key(|(_, e)| std::cmp::Reverse(e.size));
    let verify_pack = std::env::var_os("DYRUST_VERIFY_PACK").is_some_and(|v| v == "1");
    let full_verify = verify_pack || ctx.force_verify_existing;
    let hit_flags = std::sync::atomic::AtomicUsize::new(0);
    let hash_flags = std::sync::atomic::AtomicUsize::new(0);
    let yielded = std::sync::atomic::AtomicBool::new(false);
    parallel_with_init(
        &mut primaries,
        jobs,
        blob::PackScratch::new,
        |scratch, (name, e)| {
            if yielded.load(std::sync::atomic::Ordering::Relaxed) || should_stop() {
                yielded.store(true, std::sync::atomic::Ordering::Relaxed);
                return Ok(());
            }
            let src_path = root.join(*name);
            if !full_verify {
                let cached = index.matches(bucket, name, e).or_else(|| {
                    is_debuginfo_rel_path(name)
                        .then(|| index.matches(&format!("{bucket}{DEBUGINFO_SUFFIX}"), name, e))
                        .flatten()
                });
                if let Some(cached_hash) = cached
                    && objects.join(cached_hash).try_exists()?
                    && blob::verify_existing_blob(objects, cached_hash, e.size, false).is_ok()
                {
                    let live_hash = blob::digest(&src_path, e.size)?;
                    if live_hash == cached_hash {
                        e.hash = cached_hash.to_owned();
                        hit_flags.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        return Ok(());
                    }
                }
            }
            e.hash =
                blob::publish_file_with_scratch(objects, &src_path, e.size, scratch, full_verify)?;
            hash_flags.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        },
    )?;
    if yielded.into_inner() {
        return Ok((
            entries,
            hit_flags.into_inner(),
            hash_flags.into_inner(),
            true,
        ));
    }
    let hits = hit_flags.into_inner();
    let hashed = hash_flags.into_inner();
    let link_targets: Vec<_> = entries
        .iter()
        .filter_map(|(name, e)| {
            e.link
                .as_ref()
                .map(|alias| (name.clone(), alias.clone(), e.size))
        })
        .collect();
    for (name, alias, size) in link_targets {
        let (hash, primary_size) = {
            let primary = entries.get(&alias).context("missing hard link source")?;
            ensure!(primary.link.is_none(), "chained hard link in archive");
            (primary.hash.clone(), primary.size)
        };
        ensure!(primary_size == size, "inconsistent hard link size: {name}");
        if let Some(entry) = entries.get_mut(&name) {
            entry.hash = hash;
        }
    }
    Ok((entries, hits, hashed, false))
}

#[cfg(test)]
pub(crate) fn freeze(slot: &Path, objects: &Path) -> Result<()> {
    freeze_slot(slot, objects).map(|_| ())
}

#[cfg(test)]
std::thread_local! {
    static FAIL_AFTER_FREEZE_ARCHIVE_BEFORE_MOVE_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_AFTER_FREEZE_MOVE_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn rollback_archive(
    archive_path: &Path,
    slot_archive: &mut SlotArchive,
    bucket: &str,
    prev_bucket: Option<BucketManifest>,
) -> Result<()> {
    match prev_bucket {
        Some(old) => {
            slot_archive.buckets.insert(bucket.to_owned(), old);
        }
        None => {
            slot_archive.buckets.remove(bucket);
        }
    }
    if slot_archive.buckets.is_empty() {
        if archive_path.try_exists()? {
            fs::remove_file(archive_path)?;
            if let Some(parent) = archive_path.parent() {
                crate::fs_util::sync_dir_strict(parent)?;
            }
        }
    } else {
        write_json_atomic(archive_path, slot_archive, true)?;
    }
    Ok(())
}

pub(crate) fn preserve_staging(_slot: &Path, dir: OwnedRestoreStaging) -> PathBuf {
    let dir_id = dir.dir_id();
    let path = dir.keep();
    preserve_path_in_place_checked(&path, &dir_id)
}

fn bucket_publish_order(bucket: &str) -> u8 {
    if is_debuginfo_bucket(bucket) {
        2
    } else if is_incremental_bucket(bucket) {
        1
    } else {
        0
    }
}

fn split_debuginfo_entries(packed: Archive) -> (Archive, Archive, u64, u64) {
    let mut is_dbg: HashSet<String> = packed
        .keys()
        .filter(|name| is_debuginfo_rel_path(name))
        .cloned()
        .collect();
    if is_dbg.is_empty() {
        let bytes = packed
            .values()
            .filter(|e| e.link.is_none())
            .fold(0u64, |s, e| s.saturating_add(e.size));
        return (packed, Archive::new(), bytes, 0);
    }
    loop {
        let mut moved = Vec::new();
        for (name, e) in &packed {
            if !is_dbg.contains(name)
                && let Some(alias) = &e.link
                && is_dbg.contains(alias)
            {
                moved.push(alias.clone());
            }
        }
        if moved.is_empty() {
            break;
        }
        for alias in moved {
            is_dbg.remove(&alias);
        }
    }
    let mut regular = Archive::new();
    let mut debuginfo = Archive::new();
    let mut reg_bytes = 0u64;
    let mut dbg_bytes = 0u64;
    for (name, mut e) in packed {
        if is_dbg.contains(&name) {
            if let Some(alias) = &e.link
                && !is_dbg.contains(alias)
            {
                e.link = None;
            }
            if e.link.is_none() {
                dbg_bytes = dbg_bytes.saturating_add(e.size);
            }
            debuginfo.insert(name, e);
        } else {
            if e.link.is_none() {
                reg_bytes = reg_bytes.saturating_add(e.size);
            }
            regular.insert(name, e);
        }
    }
    (regular, debuginfo, reg_bytes, dbg_bytes)
}

fn unit_hash_for_rel(rel: &str) -> Option<&str> {
    let parts: Vec<&str> = rel.split('/').collect();
    match parts.as_slice() {
        ["build", _, hash, ..] if layout::is_unit_hash(hash) => Some(hash),
        [".fingerprint", dir, ..] => layout::split_pkg_hash(dir).map(|(_, h)| h),
        ["deps", first, ..] | ["examples", first, ..] => {
            if let Some(stem) = first.strip_suffix(".dSYM") {
                layout::split_pkg_hash(stem).map(|(_, h)| h)
            } else {
                layout::file_hash(first)
            }
        }
        _ => None,
    }
}

fn unhashed_stem_key(rel: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = rel.split('/').collect();
    if let Some(pos) = parts.iter().position(|p| p.ends_with(".dSYM")) {
        let parent = parts[..pos].join("/");
        let stem = parts[pos].strip_suffix(".dSYM")?;
        let stem = stem.strip_prefix("lib").unwrap_or(stem);
        return Some((parent, stem.replace('-', "_")));
    }
    let (parent, file) = rel.rsplit_once('/').unwrap_or(("", rel));
    let stem = file.split('.').next().unwrap_or(file);
    let stem = stem.strip_prefix("lib").unwrap_or(stem);
    Some((parent.to_owned(), stem.replace('-', "_")))
}

fn is_debuginfo_invalidating_artifact(rel: &str) -> bool {
    if rel.starts_with(".fingerprint/") {
        return false;
    }
    let parts: Vec<&str> = rel.split('/').collect();
    if matches!(
        parts.as_slice(),
        ["build", _, hash, "fingerprint", ..] if layout::is_unit_hash(hash)
    ) {
        return false;
    }
    !rel.ends_with(".d") && !rel.ends_with(".rmeta")
}

fn merge_retained_debuginfo(
    regular: &Archive,
    mut fresh_dbg: Archive,
    prev_dbg: Option<&BucketManifest>,
) -> (Archive, u64) {
    if let Some(prev) = prev_dbg {
        let mut reg_hashes: HashSet<&str> = HashSet::new();
        let mut reg_hash_artifact_mtime: BTreeMap<&str, Duration> = BTreeMap::new();
        let mut reg_stem_max_mtime: BTreeMap<(String, String), Duration> = BTreeMap::new();
        for (name, e) in regular {
            if e.hash.is_empty() {
                continue;
            }
            let invalidates = is_debuginfo_invalidating_artifact(name);
            if let Some(hash) = unit_hash_for_rel(name) {
                reg_hashes.insert(hash);
                if invalidates {
                    reg_hash_artifact_mtime
                        .entry(hash)
                        .and_modify(|m| *m = (*m).max(e.mtime))
                        .or_insert(e.mtime);
                }
            } else if invalidates && let Some(key) = unhashed_stem_key(name) {
                reg_stem_max_mtime
                    .entry(key)
                    .and_modify(|m| *m = (*m).max(e.mtime))
                    .or_insert(e.mtime);
            }
        }
        let mut retained_files = Vec::new();
        for (name, e) in &prev.entries {
            if e.hash.is_empty() || fresh_dbg.contains_key(name) {
                continue;
            }
            let keep = if let Some(hash) = unit_hash_for_rel(name) {
                reg_hashes.contains(hash)
                    && reg_hash_artifact_mtime
                        .get(hash)
                        .is_none_or(|&max_mtime| max_mtime <= e.mtime)
            } else if let Some(key) = unhashed_stem_key(name) {
                reg_stem_max_mtime
                    .get(&key)
                    .is_some_and(|&max_mtime| max_mtime <= e.mtime)
            } else {
                false
            };
            if keep {
                fresh_dbg.insert(name.clone(), e.clone());
                retained_files.push(name.clone());
            }
        }
        for name in retained_files {
            let detach = match fresh_dbg.get(&name).and_then(|e| e.link.as_deref()) {
                Some(alias) => {
                    let e = &fresh_dbg[&name];
                    !fresh_dbg.get(alias).is_some_and(|t| {
                        t.link.is_none()
                            && !e.hash.is_empty()
                            && t.hash == e.hash
                            && t.size == e.size
                            && t.mtime == e.mtime
                            && {
                                #[cfg(unix)]
                                {
                                    t.mode == e.mode
                                }
                                #[cfg(not(unix))]
                                {
                                    true
                                }
                            }
                    })
                }
                None => false,
            };
            if detach && let Some(entry) = fresh_dbg.get_mut(&name) {
                entry.link = None;
            }
        }
        let file_keys: Vec<String> = fresh_dbg
            .iter()
            .filter(|(_, e)| !e.hash.is_empty())
            .map(|(k, _)| k.clone())
            .collect();
        for (name, e) in &prev.entries {
            if !e.hash.is_empty() || fresh_dbg.contains_key(name) {
                continue;
            }
            let prefix = format!("{name}/");
            if file_keys.iter().any(|fk| fk.starts_with(&prefix)) {
                fresh_dbg.insert(name.clone(), e.clone());
            }
        }
    }
    let dbg_bytes = fresh_dbg
        .values()
        .filter(|e| e.link.is_none() && !e.hash.is_empty())
        .fold(0u64, |sum, e| sum.saturating_add(e.size));
    (fresh_dbg, dbg_bytes)
}

fn merge_retained_root(mut fresh: Archive, prev: &BucketManifest) -> (Archive, u64) {
    let mut retained = Vec::new();
    for (name, e) in &prev.entries {
        if fresh.contains_key(name) {
            continue;
        }
        fresh.insert(name.clone(), e.clone());
        retained.push(name.clone());
    }
    for name in retained {
        let detach = match fresh.get(&name).and_then(|e| e.link.as_deref()) {
            Some(alias) => {
                let e = &fresh[&name];
                !fresh.get(alias).is_some_and(|t| {
                    t.link.is_none()
                        && !e.hash.is_empty()
                        && t.hash == e.hash
                        && t.size == e.size
                        && t.mtime == e.mtime
                        && {
                            #[cfg(unix)]
                            {
                                t.mode == e.mode
                            }
                            #[cfg(not(unix))]
                            {
                                true
                            }
                        }
                })
            }
            None => false,
        };
        if detach && let Some(entry) = fresh.get_mut(&name) {
            entry.link = None;
        }
    }
    let bytes = fresh
        .values()
        .filter(|e| e.link.is_none() && !e.hash.is_empty())
        .fold(0u64, |sum, e| sum.saturating_add(e.size));
    (fresh, bytes)
}

fn is_cargo_root_meta_file(name: &str) -> bool {
    layout::CARGO_LOCK_FILES.contains(&name) || matches!(name, "CACHEDIR.TAG" | ".rustc_info.json")
}

#[cfg(test)]
pub(crate) fn freeze_slot(slot: &Path, objects: &Path) -> Result<PackStats> {
    freeze_slot_filtered(slot, objects, false)
}

pub(crate) fn freeze_slot_filtered(
    slot: &Path,
    objects: &Path,
    cold_only: bool,
) -> Result<PackStats> {
    freeze_slot_filtered_interruptible(slot, objects, cold_only, &|| false)
}

struct FrozenBucketCommit<'a> {
    slot: &'a Path,
    target: &'a Path,
    archive_path: &'a Path,
    bucket: &'a str,
    root: &'a Path,
    regular_entries: &'a Archive,
    debug_bucket_name: Option<&'a str>,
    debug_entries: &'a Archive,
    prev_bucket: Option<BucketManifest>,
    prev_debug_bucket: Option<BucketManifest>,
    old_hashes: HashSet<String>,
}

fn rollback_frozen_archive(
    archive_path: &Path,
    slot_archive: &mut SlotArchive,
    bucket: &str,
    prev_bucket: Option<BucketManifest>,
    debug_bucket_name: Option<&str>,
    prev_debug_bucket: Option<BucketManifest>,
) -> Option<anyhow::Error> {
    if let Some(dbg_name) = debug_bucket_name {
        match prev_debug_bucket {
            Some(old) => {
                slot_archive.buckets.insert(dbg_name.to_owned(), old);
            }
            None => {
                slot_archive.buckets.remove(dbg_name);
            }
        }
    }
    match prev_bucket {
        Some(old) => {
            slot_archive.buckets.insert(bucket.to_owned(), old);
        }
        None => {
            slot_archive.buckets.remove(bucket);
        }
    }
    let res = if slot_archive.buckets.is_empty() {
        archive_path
            .try_exists()
            .map_err(anyhow::Error::from)
            .and_then(|exists| {
                if exists {
                    fs::remove_file(archive_path)?;
                    if let Some(parent) = archive_path.parent() {
                        crate::fs_util::sync_dir_strict(parent)?;
                    }
                }
                Ok(())
            })
    } else {
        write_json_atomic(archive_path, slot_archive, true)
    };
    res.err()
}

fn commit_frozen_directory_bucket(
    commit: FrozenBucketCommit<'_>,
    root_id: &crate::scan::Id,
    slot_archive: &mut SlotArchive,
    index: &mut HashIndex,
    stats: &mut PackStats,
) -> Result<()> {
    let t = match backup_staging_dir(commit.slot) {
        Ok(t) => t,
        Err(err) => {
            if let Some(rb_err) = rollback_frozen_archive(
                commit.archive_path,
                slot_archive,
                commit.bucket,
                commit.prev_bucket,
                commit.debug_bucket_name,
                commit.prev_debug_bucket,
            ) {
                return Err(err).with_context(|| {
                    format!(
                        "stage packed bucket {} (archive rollback failed: {rb_err:#})",
                        commit.bucket
                    )
                });
            }
            return Err(err).with_context(|| format!("stage packed bucket {}", commit.bucket));
        }
    };
    let moved = t.path().join("bucket");
    match publish_directory_checked_outcome(commit.root, &moved, root_id) {
        Ok(()) => {
            #[cfg(test)]
            if FAIL_AFTER_FREEZE_MOVE_ONCE.with(|c| c.replace(false)) {
                let _ = t.keep_abandoned();
                anyhow::bail!("injected interruption after moving live bucket");
            }
            if !commit.regular_entries.is_empty() {
                index.record_bucket(commit.bucket, commit.regular_entries);
            }
            if let Some(dbg_name) = commit.debug_bucket_name {
                if !commit.debug_entries.is_empty() {
                    index.record_bucket(dbg_name, commit.debug_entries);
                } else if commit.prev_debug_bucket.is_some() {
                    index.remove_bucket(dbg_name);
                }
            }
            index.saved_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            index.save(commit.slot);
            stats.replaced_hashes.extend(commit.old_hashes);
            let backup_path = t.path().to_owned();
            if let Err(err) = t.commit_and_remove_backup(&moved, root_id) {
                eprintln!(
                    "dyrust: deferred cleanup of {}: {err}",
                    backup_path.display()
                );
            }
            if let Some(parent) = commit.root.parent()
                && parent != commit.target
                && parent.try_exists()?
                && fs::read_dir(parent)?.next().is_none()
            {
                let _ = fs::remove_dir(parent);
            }
            Ok(())
        }
        Err(CheckedMoveError::MovedVerifyFailed(err)) => {
            let kept = preserve_staging(commit.slot, t);
            Err(err).with_context(|| {
                format!(
                    "verify moved bucket {} (archive retained; moved bucket preserved at {})",
                    commit.bucket,
                    kept.join("bucket").display()
                )
            })
        }
        Err(CheckedMoveError::NotMoved(err)) => {
            if let Some(rb_err) = rollback_frozen_archive(
                commit.archive_path,
                slot_archive,
                commit.bucket,
                commit.prev_bucket,
                commit.debug_bucket_name,
                commit.prev_debug_bucket,
            ) {
                return Err(err).with_context(|| {
                    format!(
                        "move packed bucket {} (archive rollback failed: {rb_err:#})",
                        commit.bucket
                    )
                });
            }
            Err(err).with_context(|| format!("move packed bucket {}", commit.bucket))
        }
    }
}

fn commit_frozen_root_bucket(
    commit: FrozenBucketCommit<'_>,
    live_keys: &[String],
    slot_archive: &mut SlotArchive,
    index: &mut HashIndex,
    stats: &mut PackStats,
) -> Result<()> {
    let t = match backup_staging_dir(commit.slot) {
        Ok(t) => t,
        Err(err) => {
            if let Err(rb_err) = rollback_archive(
                commit.archive_path,
                slot_archive,
                commit.bucket,
                commit.prev_bucket,
            ) {
                return Err(err).with_context(|| {
                    format!(
                        "stage packed bucket {} (archive rollback failed: {rb_err:#})",
                        commit.bucket
                    )
                });
            }
            return Err(err).with_context(|| format!("stage packed bucket {}", commit.bucket));
        }
    };
    let mut moved: Vec<(PathBuf, PathBuf, crate::scan::Id)> = Vec::new();
    let move_res = (|| -> Result<()> {
        for name in live_keys {
            let src = commit.root.join(relative(name)?);
            if !src.try_exists()? {
                continue;
            }
            let file = crate::fs_util::open_regular_read(&src)?;
            let id = crate::scan::identity_from_file(&src, &file)?;
            drop(file);
            let dst = t.path().join(relative(name)?);
            publish_directory(&src, &dst)?;
            moved.push((src, dst, id));
        }
        Ok(())
    })();
    match move_res {
        Ok(()) => {
            index.record_bucket(commit.bucket, commit.regular_entries);
            index.saved_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default();
            index.save(commit.slot);
            stats.replaced_hashes.extend(commit.old_hashes);
            let path = t.path().to_owned();
            if let Err(err) = t.commit_and_remove_backup_root() {
                eprintln!("dyrust: deferred cleanup of {}: {err}", path.display());
            }
            Ok(())
        }
        Err(err) => {
            let mut rb_failed = false;
            for (orig, tmp_dst, id) in moved.into_iter().rev() {
                if publish_entry_noclobber_outcome(&tmp_dst, &orig, &id, false, false).is_err() {
                    rb_failed = true;
                }
            }
            if rb_failed {
                let kept = preserve_staging(commit.slot, t);
                return Err(err).with_context(|| {
                    format!(
                        "stage root bucket files (rollback incomplete; preserved at {})",
                        kept.display()
                    )
                });
            }
            if let Err(rb_err) = rollback_archive(
                commit.archive_path,
                slot_archive,
                commit.bucket,
                commit.prev_bucket,
            ) {
                return Err(err).with_context(|| {
                    format!(
                        "move packed bucket {} (archive rollback failed: {rb_err:#})",
                        commit.bucket
                    )
                });
            }
            Err(err).with_context(|| format!("move packed bucket {}", commit.bucket))
        }
    }
}

pub(crate) fn freeze_slot_filtered_interruptible(
    slot: &Path,
    objects: &Path,
    cold_only: bool,
    should_stop: &(impl Fn() -> bool + Sync),
) -> Result<PackStats> {
    let target = slot.join("target");
    let archive_path = slot.join("archive.json");
    let mut slot_archive = if archive_path.try_exists()? {
        SlotArchive::read(slot)?
    } else {
        SlotArchive::empty()
    };
    let mut index = HashIndex::load(slot);
    let live: Vec<_> = discover_pack_buckets(&target, Some(&slot_archive.buckets))?
        .into_iter()
        .filter(|(bucket, _, _)| !cold_only || is_cold_bucket(bucket))
        .collect();
    if live.is_empty() {
        return Ok(PackStats::default());
    }
    let jobs = jobs();
    let mut stats = PackStats::default();
    for (bucket, root, files_only) in live {
        if should_stop() {
            stats.yielded = true;
            return Ok(stats);
        }
        if !root.try_exists()? {
            continue;
        }
        let root_id = if !files_only {
            Some(crate::fs_util::dir_identity(&root)?)
        } else {
            None
        };
        let Some((entries, logical_bytes, before_ids)) =
            snapshot_dir_interruptible(&root, files_only, should_stop)?
        else {
            stats.yielded = true;
            return Ok(stats);
        };
        if entries.values().all(|e| e.hash.is_empty()) {
            if !files_only && let Some(rid) = root_id {
                let mut empty_dirs: Vec<PathBuf> = entries
                    .keys()
                    .filter_map(|rel| relative(rel).ok().map(|p| root.join(p)))
                    .collect();
                empty_dirs.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
                for dir in empty_dirs {
                    if let Ok(did) = crate::fs_util::dir_identity(&dir) {
                        let _ = crate::fs_util::remove_empty_dir_checked(&dir, &did);
                    }
                }
                crate::fs_util::remove_empty_dir_checked(&root, &rid)?;
                if let Some(parent) = root.parent()
                    && parent != target
                    && let Ok(pid) = crate::fs_util::dir_identity(parent)
                {
                    let _ = crate::fs_util::remove_empty_dir_checked(parent, &pid);
                }
            }
            continue;
        }
        ensure!(
            bucket == ROOT_BUCKET
                || is_incremental_bucket(&bucket)
                || is_debuginfo_bucket(&bucket)
                || !slot_archive.buckets.contains_key(&bucket),
            "bucket already archived: {bucket}"
        );
        if bucket == ROOT_BUCKET
            && let Some(prev) = slot_archive.buckets.get(&bucket)
        {
            let safe_merge = entries
                .keys()
                .all(|name| !prev.entries.contains_key(name) || is_cargo_root_meta_file(name));
            ensure!(safe_merge, "bucket already archived: {bucket}");
        }
        let pack_ctx = PackCtx {
            objects,
            index: &index,
            jobs,
            force_verify_existing: false,
        };
        let (packed, hits, hashed, yielded) =
            pack_entries(&bucket, &root, entries, &pack_ctx, should_stop)?;
        if yielded {
            stats.yielded = true;
            return Ok(stats);
        }
        let Some((after, _, after_ids)) =
            snapshot_dir_interruptible(&root, files_only, should_stop)?
        else {
            stats.yielded = true;
            return Ok(stats);
        };
        verify_unchanged(&packed, &before_ids, &after, &after_ids)?;
        if let Some(rid) = root_id {
            ensure!(
                crate::fs_util::dir_identity(&root)? == rid,
                "bucket root directory changed while packing: {}",
                root.display()
            );
        }
        let prev_bucket = slot_archive.buckets.get(&bucket).cloned();
        let mut old_hashes: HashSet<String> = prev_bucket
            .iter()
            .flat_map(|old| old.entries.values())
            .filter(|e| !e.hash.is_empty())
            .map(|e| e.hash.clone())
            .collect();
        let split_debug = !cold_only
            && !files_only
            && bucket != ROOT_BUCKET
            && !is_incremental_bucket(&bucket)
            && !is_debuginfo_bucket(&bucket);
        let (mut regular_entries, raw_debug_entries, mut regular_bytes, raw_debug_bytes) =
            if split_debug {
                split_debuginfo_entries(packed)
            } else {
                (packed, Archive::new(), logical_bytes, 0)
            };
        let live_keys: Vec<String> = regular_entries.keys().cloned().collect();
        if bucket == ROOT_BUCKET
            && let Some(prev) = &prev_bucket
        {
            let (merged, merged_bytes) = merge_retained_root(regular_entries, prev);
            regular_entries = merged;
            regular_bytes = merged_bytes;
        }
        let debug_bucket_name = split_debug.then(|| format!("{bucket}{DEBUGINFO_SUFFIX}"));
        let prev_debug_bucket = debug_bucket_name
            .as_ref()
            .and_then(|name| slot_archive.buckets.get(name).cloned());
        let (debug_entries, debug_bytes) = if split_debug {
            merge_retained_debuginfo(
                &regular_entries,
                raw_debug_entries,
                prev_debug_bucket.as_ref(),
            )
        } else {
            (raw_debug_entries, raw_debug_bytes)
        };
        if std::env::var_os("DYRUST_VERIFY_PACK").is_some_and(|v| v == "1") {
            let fresh_keys: HashSet<&str> = live_keys.iter().map(String::as_str).collect();
            for (name, e) in regular_entries.iter().chain(debug_entries.iter()) {
                if !e.hash.is_empty() && e.link.is_none() && !fresh_keys.contains(name.as_str()) {
                    ensure!(
                        matches!(
                            blob::verify_detailed(objects, &e.hash, e.size),
                            blob::BlobCheck::Ok
                        ),
                        "corrupt retained blob for {name}: {}",
                        e.hash
                    );
                }
            }
        }
        if let Some(old_dbg) = &prev_debug_bucket {
            old_hashes.extend(
                old_dbg
                    .entries
                    .values()
                    .filter(|e| !e.hash.is_empty())
                    .map(|e| e.hash.clone()),
            );
        }
        if !regular_entries.is_empty() {
            slot_archive.buckets.insert(
                bucket.clone(),
                BucketManifest {
                    logical_bytes: regular_bytes,
                    entries: regular_entries.clone(),
                },
            );
        }
        if let Some(dbg_name) = &debug_bucket_name {
            if !debug_entries.is_empty() {
                slot_archive.buckets.insert(
                    dbg_name.clone(),
                    BucketManifest {
                        logical_bytes: debug_bytes,
                        entries: debug_entries.clone(),
                    },
                );
            } else if prev_debug_bucket.is_some() {
                slot_archive.buckets.remove(dbg_name);
            }
        }
        if should_stop() {
            stats.yielded = true;
            return Ok(stats);
        }
        if hashed > 0 {
            crate::fs_util::sync_dir(objects)?;
        }
        write_json_atomic(&archive_path, &slot_archive, true)?;
        #[cfg(test)]
        if FAIL_AFTER_FREEZE_ARCHIVE_BEFORE_MOVE_ONCE.with(|c| c.replace(false)) {
            anyhow::bail!("injected interruption after archive publish before move");
        }
        let commit = FrozenBucketCommit {
            slot,
            target: &target,
            archive_path: &archive_path,
            bucket: &bucket,
            root: &root,
            regular_entries: &regular_entries,
            debug_bucket_name: debug_bucket_name.as_deref(),
            debug_entries: &debug_entries,
            prev_bucket,
            prev_debug_bucket,
            old_hashes,
        };
        if let Some(rid) = root_id {
            commit_frozen_directory_bucket(
                commit,
                &rid,
                &mut slot_archive,
                &mut index,
                &mut stats,
            )?;
        } else {
            commit_frozen_root_bucket(
                commit,
                &live_keys,
                &mut slot_archive,
                &mut index,
                &mut stats,
            )?;
        }
        stats.buckets_packed += 1;
        stats.logical_bytes = stats.logical_bytes.saturating_add(logical_bytes);
        stats.index_hits += hits;
        stats.hashed_files += hashed;
    }
    if target.try_exists()? && fs::read_dir(&target)?.next().is_none() {
        let _ = fs::remove_dir(&target);
    }
    Ok(stats)
}

pub(crate) struct ExternalPackBucket {
    pub(crate) bucket: String,
    pub(crate) root: PathBuf,
    pub(crate) subdirs: Vec<String>,
    pub(crate) v2_units: Option<BTreeSet<(String, String)>>,
}

pub(crate) fn freeze_external_buckets(
    slot: &Path,
    objects: &Path,
    buckets: Vec<ExternalPackBucket>,
) -> Result<PackStats> {
    let archive_path = slot.join("archive.json");
    let index_path = slot.join("index.json");
    ensure!(
        matches!(archive_path.symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound),
        "slot already archived"
    );
    ensure!(
        matches!(index_path.symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound),
        "slot staging already contains index.json"
    );
    let mut seen_buckets = HashSet::new();
    for item in &buckets {
        validate_archive_bucket_name(&item.bucket)?;
        ensure!(
            seen_buckets.insert(item.bucket.clone()),
            "duplicate external bucket key: {}",
            item.bucket
        );
    }
    let mut slot_archive = SlotArchive::empty();
    let mut index = HashIndex::default();
    let jobs = jobs();
    let mut stats = PackStats::default();
    for item in buckets {
        let (entries, logical_bytes, before_ids) =
            snapshot_selected(&item.root, &item.subdirs, item.v2_units.as_ref())?;
        if entries.is_empty() {
            continue;
        }
        let pack_ctx = PackCtx {
            objects,
            index: &index,
            jobs,
            force_verify_existing: true,
        };
        let (packed, hits, hashed, _) =
            pack_entries(&item.bucket, &item.root, entries, &pack_ctx, &|| false)?;
        let (after, _, after_ids) =
            snapshot_selected(&item.root, &item.subdirs, item.v2_units.as_ref())?;
        verify_unchanged(&packed, &before_ids, &after, &after_ids)?;
        index.record_bucket(&item.bucket, &packed);
        slot_archive.buckets.insert(
            item.bucket,
            BucketManifest {
                logical_bytes,
                entries: packed,
            },
        );
        stats.buckets_packed += 1;
        stats.logical_bytes = stats.logical_bytes.saturating_add(logical_bytes);
        stats.index_hits += hits;
        stats.hashed_files += hashed;
    }
    ensure!(!slot_archive.buckets.is_empty(), "no adoptable artifacts");
    if stats.hashed_files > 0 {
        crate::fs_util::sync_dir_strict(objects)?;
    }
    index.saved_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    crate::fs_util::write_json_noclobber(&archive_path, &slot_archive, true)?;
    index.save_noclobber(slot)?;
    crate::fs_util::sync_dir_strict(slot)?;
    Ok(stats)
}

fn snapshot_selected(
    root: &Path,
    subdirs: &[String],
    expected_v2_units: Option<&BTreeSet<(String, String)>>,
) -> Result<SnapshotResult> {
    let mut builder = SnapshotBuilder::default();
    ensure_dir(root)?;
    for sub in subdirs {
        let base = if sub.is_empty() {
            root.to_owned()
        } else {
            root.join(sub)
        };
        ensure_dir(&base)?;
        if sub == "build" {
            let discovered: BTreeSet<(String, String)> = layout::v2_packable_units_strict(root)?
                .into_iter()
                .collect();
            if let Some(expected) = expected_v2_units {
                ensure!(
                    discovered == *expected,
                    "selected v2 build units changed while packing"
                );
            }
            ensure!(
                !discovered.is_empty(),
                "selected build directory lost v2 units"
            );
            let base_meta = base.symlink_metadata()?;
            builder.record_entry(sub.clone(), &base, &base_meta)?;
            let mut seen_pkgs = HashSet::new();
            for (pkg, hash) in discovered {
                let pkg_dir = base.join(&pkg);
                ensure_dir(&pkg_dir)?;
                if seen_pkgs.insert(pkg.clone()) {
                    let pkg_meta = pkg_dir.symlink_metadata()?;
                    builder.record_entry(format!("build/{pkg}"), &pkg_dir, &pkg_meta)?;
                }
                let unit_dir = pkg_dir.join(&hash);
                ensure_dir(&unit_dir)?;
                let unit_meta = unit_dir.symlink_metadata()?;
                builder.record_entry(format!("build/{pkg}/{hash}"), &unit_dir, &unit_meta)?;
                walk(&unit_dir, |path, meta| {
                    if meta.is_file()
                        && path.parent() == Some(unit_dir.as_path())
                        && path.file_name().and_then(|s| s.to_str()) == Some(".lock")
                    {
                        return Ok(());
                    }
                    let name = rel_path_name(root, path)?;
                    builder.record_entry(name, path, meta)
                })?;
            }
            continue;
        }
        if !sub.is_empty() {
            let meta = base.symlink_metadata()?;
            builder.record_entry(sub.clone(), &base, &meta)?;
        }
        walk(&base, |path, meta| {
            if sub == ".fingerprint"
                && meta.is_file()
                && path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(layout::is_run_build_script_fingerprint)
            {
                return Ok(());
            }
            let name = rel_path_name(root, path)?;
            builder.record_entry(name, path, meta)
        })?;
    }
    Ok(builder.finish())
}

#[cfg(test)]
mod tests;

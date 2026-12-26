use crate::{
    blob,
    fs_util::{
        available_space, ensure_dir, ensure_dir_create, ensure_regular, file_disk_bytes, is_plain,
        is_plain_dir, is_plain_path, read_json, remove_dir_all_safe, valid_key, write_json_atomic,
    },
    hot, layout, os_compress, scan,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Component, Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) const STAGING: &str = ".dyrust-restore-";
pub(crate) const ROOT_BUCKET: &str = "_root";
pub(crate) const INCREMENTAL_SUFFIX: &str = "@incremental";
pub(crate) const DEBUGINFO_SUFFIX: &str = "@debuginfo";
const ARCHIVE_VERSION: u32 = 2;
const RACY_MARGIN: Duration = Duration::from_secs(2);

pub(crate) fn is_incremental_bucket(bucket: &str) -> bool {
    bucket.ends_with(INCREMENTAL_SUFFIX)
}

pub(crate) fn is_debuginfo_bucket(bucket: &str) -> bool {
    bucket.ends_with(DEBUGINFO_SUFFIX)
}

pub(crate) fn is_cold_bucket(bucket: &str) -> bool {
    is_incremental_bucket(bucket) || bucket == "doc" || bucket.ends_with("/doc")
}

pub(crate) fn is_debuginfo_rel_path(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    if let Some(dsym) = parts.iter().find(|p| p.ends_with(".dSYM")) {
        return !layout::is_build_script_output(dsym);
    }
    let file = match parts.as_slice() {
        ["deps", file] | ["examples", file] => *file,
        ["build", _, hash, "out", file] if layout::is_unit_hash(hash) => *file,
        _ => return false,
    };
    if layout::is_build_script_output(file) {
        return false;
    }
    let lower = file.to_ascii_lowercase();
    lower.ends_with(".pdb") || lower.ends_with(".dwp") || lower.ends_with(".dwo")
}

pub(crate) fn bucket_target_path(target: &Path, bucket: &str) -> Result<PathBuf> {
    if bucket == ROOT_BUCKET {
        return Ok(target.to_owned());
    }
    if let Some(base) = bucket.strip_suffix(INCREMENTAL_SUFFIX) {
        return Ok(target.join(relative(base)?).join("incremental"));
    }
    if let Some(base) = bucket.strip_suffix(DEBUGINFO_SUFFIX) {
        return Ok(target.join(relative(base)?));
    }
    Ok(target.join(relative(bucket)?))
}

pub(crate) fn staging_dir(parent: &Path) -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .prefix(STAGING)
        .rand_bytes(12)
        .tempdir_in(parent)?)
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Entry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    pub hash: String,
    pub size: u64,
    pub mtime: Duration,
    #[cfg(unix)]
    pub mode: u32,
}

pub(crate) type Archive = BTreeMap<String, Entry>;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct BucketManifest {
    pub logical_bytes: u64,
    pub entries: Archive,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct SlotArchive {
    pub version: u32,
    pub buckets: BTreeMap<String, BucketManifest>,
}

impl SlotArchive {
    pub(crate) fn empty() -> Self {
        Self {
            version: ARCHIVE_VERSION,
            buckets: BTreeMap::new(),
        }
    }

    pub(crate) fn read(slot: &Path) -> Result<Self> {
        let archive: Self = read_json(&slot.join("archive.json"))?;
        ensure!(
            archive.version == ARCHIVE_VERSION,
            "unsupported archive version {}",
            archive.version
        );
        for (bucket, manifest) in &archive.buckets {
            if bucket != ROOT_BUCKET {
                let base = bucket
                    .strip_suffix(INCREMENTAL_SUFFIX)
                    .or_else(|| bucket.strip_suffix(DEBUGINFO_SUFFIX))
                    .unwrap_or(bucket);
                relative(base)?;
            }
            for (name, e) in &manifest.entries {
                relative(name)?;
                ensure!(
                    valid_key(&e.hash) || (e.hash.is_empty() && e.size == 0),
                    "invalid object key"
                );
            }
        }
        Ok(archive)
    }

    pub(crate) fn logical_bytes(&self) -> u64 {
        self.buckets
            .values()
            .fold(0u64, |sum, b| sum.saturating_add(b.logical_bytes))
    }

    pub(crate) fn all_hashes(&self) -> HashSet<String> {
        let mut set = HashSet::new();
        for manifest in self.buckets.values() {
            for e in manifest.entries.values() {
                if !e.hash.is_empty() {
                    set.insert(e.hash.clone());
                }
            }
        }
        set
    }

    pub(crate) fn profile_names(&self) -> Vec<String> {
        self.buckets
            .keys()
            .filter(|k| {
                if k.as_str() == ROOT_BUCKET {
                    return false;
                }
                if let Some(base) = k
                    .strip_suffix(INCREMENTAL_SUFFIX)
                    .or_else(|| k.strip_suffix(DEBUGINFO_SUFFIX))
                {
                    return !self.buckets.contains_key(base);
                }
                true
            })
            .cloned()
            .collect()
    }
}

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct HashIndex {
    pub saved_at: Duration,
    pub buckets: BTreeMap<String, BTreeMap<String, IndexedFile>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct IndexedFile {
    pub hash: String,
    pub size: u64,
    pub mtime: Duration,
    #[cfg(unix)]
    pub mode: u32,
}

impl HashIndex {
    fn load(slot: &Path) -> Self {
        read_json(&slot.join("index.json")).unwrap_or_default()
    }

    fn save(&self, slot: &Path) {
        let _ = write_json_atomic(&slot.join("index.json"), self, false);
    }

    fn matches(&self, bucket: &str, name: &str, entry: &Entry) -> Option<&str> {
        let cached = self.buckets.get(bucket)?.get(name)?;
        if cached.size != entry.size || cached.mtime != entry.mtime {
            return None;
        }
        #[cfg(unix)]
        if cached.mode != entry.mode {
            return None;
        }
        if entry.mtime.saturating_add(RACY_MARGIN) > self.saved_at || !valid_key(&cached.hash) {
            return None;
        }
        Some(&cached.hash)
    }

    fn record_bucket(&mut self, bucket: &str, entries: &Archive) {
        let mut map = BTreeMap::new();
        for (name, e) in entries {
            if !e.hash.is_empty() {
                map.insert(
                    name.clone(),
                    IndexedFile {
                        hash: e.hash.clone(),
                        size: e.size,
                        mtime: e.mtime,
                        #[cfg(unix)]
                        mode: e.mode,
                    },
                );
            }
        }
        self.buckets.insert(bucket.to_owned(), map);
    }
    fn remove_bucket(&mut self, bucket: &str) {
        self.buckets.remove(bucket);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RestoreFilter {
    All,
    Profiles {
        profile: Option<String>,
        target_triples: Vec<String>,
        include_doc: bool,
        include_incremental: bool,
        include_debuginfo: bool,
        include_host_for_targets: bool,
    },
}

fn matches_profile_bucket(
    bucket: &str,
    profile: Option<&String>,
    target_triples: &[String],
    include_doc: bool,
    include_host_for_targets: bool,
) -> bool {
    match (profile, target_triples.is_empty()) {
        (Some(p), false) => {
            (include_host_for_targets && bucket == p)
                || target_triples
                    .iter()
                    .any(|t| bucket == format!("{t}/{p}") || bucket == t)
        }
        (Some(p), true) => bucket == p || bucket.ends_with(&format!("/{p}")),
        (None, false) if !include_doc => target_triples
            .iter()
            .any(|t| bucket == t || bucket.starts_with(&format!("{t}/"))),
        _ => false,
    }
}

impl RestoreFilter {
    pub(crate) fn matches(&self, bucket: &str) -> bool {
        match self {
            Self::All => true,
            Self::Profiles {
                profile,
                target_triples,
                include_doc,
                include_incremental,
                include_debuginfo,
                include_host_for_targets,
            } => {
                if bucket == ROOT_BUCKET {
                    return true;
                }
                if let Some(base) = bucket.strip_suffix(INCREMENTAL_SUFFIX) {
                    return *include_incremental
                        && matches_profile_bucket(
                            base,
                            profile.as_ref(),
                            target_triples,
                            *include_doc,
                            *include_host_for_targets,
                        );
                }
                if let Some(base) = bucket.strip_suffix(DEBUGINFO_SUFFIX) {
                    return *include_debuginfo
                        && matches_profile_bucket(
                            base,
                            profile.as_ref(),
                            target_triples,
                            *include_doc,
                            *include_host_for_targets,
                        );
                }
                if *include_doc {
                    if !target_triples.is_empty() {
                        if (*include_host_for_targets && bucket == "doc")
                            || target_triples.iter().any(|t| bucket == format!("{t}/doc"))
                        {
                            return true;
                        }
                    } else if bucket == "doc" || bucket.ends_with("/doc") {
                        return true;
                    }
                }
                matches_profile_bucket(
                    bucket,
                    profile.as_ref(),
                    target_triples,
                    *include_doc,
                    *include_host_for_targets,
                )
            }
        }
    }
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(crate) struct PackStats {
    pub buckets_packed: usize,
    pub logical_bytes: u64,
    pub index_hits: usize,
    pub hashed_files: usize,
    pub replaced_hashes: HashSet<String>,
}

pub(crate) fn walk(
    root: &Path,
    mut visit: impl FnMut(&Path, &fs::Metadata) -> Result<()>,
) -> Result<u64> {
    ensure_dir(root)?;
    let mut pending = vec![root.to_owned()];
    let mut total = 0u64;
    while let Some(base) = pending.pop() {
        ensure_dir(&base)?;
        for entry in fs::read_dir(base)? {
            let path = entry?.path();
            let meta = path.symlink_metadata()?;
            ensure!(
                is_plain_path(&path, &meta),
                "link or special file in managed target: {}",
                path.display()
            );
            if meta.is_dir() {
                visit(&path, &meta)?;
                pending.push(path);
            } else {
                total = total.checked_add(meta.len()).context("size overflow")?;
                visit(&path, &meta)?;
            }
        }
    }
    Ok(total)
}

pub(crate) fn size(root: &Path) -> Result<u64> {
    Ok(size_pair(root)?.0)
}

pub(crate) struct SlotSizeReport {
    pub slot_logical: u64,
    pub slot_disk: u64,
    pub add_logical: u64,
    pub add_disk: u64,
    pub inodes: Vec<(scan::Id, u64)>,
}

pub(crate) fn size_pair_with_inodes(
    root: &Path,
    global_seen: &mut HashSet<scan::Id>,
) -> Result<SlotSizeReport> {
    if !root.try_exists()? {
        return Ok(SlotSizeReport {
            slot_logical: 0,
            slot_disk: 0,
            add_logical: 0,
            add_disk: 0,
            inodes: Vec::new(),
        });
    }
    let mut slot_seen = HashSet::new();
    let mut inodes = Vec::new();
    let (mut slot_logical, mut slot_disk) = (0u64, 0u64);
    let (mut add_logical, mut add_disk) = (0u64, 0u64);
    walk(root, |path, meta| {
        if meta.is_file() {
            let id = scan::identity(path, meta)?;
            #[cfg(not(any(unix, windows)))]
            let is_slot_new = slot_seen.insert(id.clone());
            #[cfg(any(unix, windows))]
            let is_slot_new = slot_seen.insert(id);
            #[cfg(not(any(unix, windows)))]
            let is_global_new = global_seen.insert(id.clone());
            #[cfg(any(unix, windows))]
            let is_global_new = global_seen.insert(id);
            if is_slot_new || is_global_new {
                let len = meta.len();
                let disk = file_disk_bytes(path, meta);
                if is_slot_new {
                    slot_logical = slot_logical.checked_add(len).context("size overflow")?;
                    slot_disk = slot_disk.checked_add(disk).context("size overflow")?;
                    inodes.push((id, len));
                }
                if is_global_new {
                    add_logical = add_logical.checked_add(len).context("size overflow")?;
                    add_disk = add_disk.checked_add(disk).context("size overflow")?;
                }
            }
        }
        Ok(())
    })?;
    Ok(SlotSizeReport {
        slot_logical,
        slot_disk,
        add_logical,
        add_disk,
        inodes,
    })
}

pub(crate) fn size_pair(root: &Path) -> Result<(u64, u64)> {
    let mut seen = HashSet::new();
    let report = size_pair_with_inodes(root, &mut seen)?;
    Ok((report.slot_logical, report.slot_disk))
}

pub(crate) fn cold_size(
    target: &Path,
    known_buckets: Option<&BTreeMap<String, BucketManifest>>,
) -> Result<u64> {
    if !target.try_exists()? {
        return Ok(0);
    }
    let mut total = 0u64;
    for (bucket, root, _) in discover_pack_buckets(target, known_buckets)? {
        if is_cold_bucket(&bucket) {
            total = total.saturating_add(size(&root)?);
        }
    }
    Ok(total)
}

pub(crate) fn relative(name: &str) -> Result<&Path> {
    let p = Path::new(name);
    ensure!(
        !name.is_empty()
            && !name.contains([':', '\\', '\0'])
            && name
                .split('/')
                .all(|s| !s.is_empty() && s != "." && s != ".." && !s.ends_with([' ', '.']))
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
                let bucket = format!("{name}/{child_name}");
                relative(&bucket)?;
                buckets.push((bucket, child_path, false));
            }
        } else {
            buckets.push((name, path, false));
        }
    }
    if has_root_file {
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
                    out.push((format!("{bucket}{INCREMENTAL_SUFFIX}"), inc, false));
                }
            }
        }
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

#[derive(Default)]
struct SnapshotBuilder {
    entries: Archive,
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
            #[cfg(any(windows, unix))]
            self.identities.entry(id).or_default().push(name.clone());
        }
        self.entries.insert(name, entry);
        Ok(())
    }

    fn finish(mut self) -> (Archive, u64) {
        #[cfg(any(windows, unix))]
        for mut aliases in self.identities.into_values() {
            if aliases.len() > 1 {
                aliases.sort();
                let primary = aliases[0].clone();
                for name in &aliases[1..] {
                    self.entries.get_mut(name).unwrap().link = Some(primary.clone());
                }
            }
        }
        (self.entries, self.logical)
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

fn snapshot_dir(root: &Path, files_only: bool) -> Result<(Archive, u64)> {
    let mut builder = SnapshotBuilder::default();
    if files_only {
        ensure_dir(root)?;
        for entry in fs::read_dir(root)? {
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
        walk(root, |path, meta| {
            let name = rel_path_name(root, path)?;
            builder.record_entry(name, path, meta)
        })?;
    }
    Ok(builder.finish())
}

fn verify_unchanged(before: &Archive, after: &Archive) -> Result<()> {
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
        #[cfg(unix)]
        ensure!(
            current.mode == e.mode,
            "permissions changed while packing: {name}"
        );
    }
    Ok(())
}

fn pack_entries(
    bucket: &str,
    root: &Path,
    mut entries: Archive,
    objects: &Path,
    index: &HashIndex,
    jobs: usize,
) -> Result<(Archive, usize, usize)> {
    let mut primaries: Vec<_> = entries
        .iter_mut()
        .filter(|(_, e)| !e.hash.is_empty() && e.link.is_none())
        .collect();
    primaries.sort_unstable_by_key(|(_, e)| std::cmp::Reverse(e.size));
    let hit_flags = std::sync::atomic::AtomicUsize::new(0);
    let hash_flags = std::sync::atomic::AtomicUsize::new(0);
    parallel_with_init(
        &mut primaries,
        jobs,
        blob::PackScratch::new,
        |scratch, (name, e)| {
            let cached = index.matches(bucket, name, e).or_else(|| {
                is_debuginfo_rel_path(name)
                    .then(|| index.matches(&format!("{bucket}{DEBUGINFO_SUFFIX}"), name, e))
                    .flatten()
            });
            if let Some(cached_hash) = cached
                && objects.join(cached_hash).try_exists()?
                && blob::verify_existing_blob(objects, cached_hash, e.size, false).is_ok()
            {
                e.hash = cached_hash.to_owned();
                hit_flags.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Ok(());
            }
            e.hash = blob::publish_file_with_scratch(
                objects,
                &root.join(*name),
                e.size,
                scratch,
                false,
            )?;
            hash_flags.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        },
    )?;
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
        entries.get_mut(&name).unwrap().hash = hash;
    }
    Ok((entries, hits, hashed))
}

#[cfg(test)]
pub(crate) fn freeze(slot: &Path, objects: &Path) -> Result<()> {
    freeze_slot(slot, objects).map(|_| ())
}

fn remove_bucket_files(
    target: &Path,
    path: &Path,
    files_only: bool,
    entries: &Archive,
) -> Result<()> {
    if files_only {
        for name in entries.keys() {
            let f = path.join(relative(name)?);
            if f.try_exists()? {
                ensure_regular(&f)?;
                fs::remove_file(f)?;
            }
        }
    } else if path.try_exists()? {
        remove_dir_all_safe(path)?;
        if let Some(parent) = path.parent()
            && parent != target
            && parent.try_exists()?
            && fs::read_dir(parent)?.next().is_none()
        {
            let _ = fs::remove_dir(parent);
        }
    }
    Ok(())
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
        }
    } else {
        write_json_atomic(archive_path, slot_archive, true)?;
    }
    Ok(())
}

fn preserve_staging(slot: &Path, dir: tempfile::TempDir) -> PathBuf {
    let path = dir.keep();
    if let Some(suffix) = path
        .file_name()
        .and_then(|s| s.to_str())
        .and_then(|s| s.strip_prefix(STAGING))
    {
        let preserved = slot.join(format!(".dyrust-preserved-{suffix}"));
        if publish_directory(&path, &preserved).is_ok() {
            return preserved;
        }
    }
    path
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
                    .is_none_or(|&max_mtime| max_mtime <= e.mtime)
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
            if detach {
                fresh_dbg.get_mut(&name).unwrap().link = None;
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
        if detach {
            fresh.get_mut(&name).unwrap().link = None;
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

#[derive(Clone, Copy)]
pub(crate) struct HotRestoreCtx<'a> {
    pub hot_dir: &'a Path,
    pub workspace_members: &'a HashSet<String>,
    pub backend: os_compress::CompressionBackend,
    pub allow_promote: bool,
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
        if !root.try_exists()? {
            continue;
        }
        ensure!(
            bucket == ROOT_BUCKET
                || is_incremental_bucket(&bucket)
                || is_debuginfo_bucket(&bucket)
                || !slot_archive.buckets.contains_key(&bucket),
            "bucket already archived: {bucket}"
        );
        let (entries, logical_bytes) = snapshot_dir(&root, files_only)?;
        if entries.is_empty() {
            remove_bucket_files(&target, &root, files_only, &entries)?;
            continue;
        }
        if bucket == ROOT_BUCKET
            && let Some(prev) = slot_archive.buckets.get(&bucket)
        {
            let safe_merge = entries
                .keys()
                .all(|name| !prev.entries.contains_key(name) || is_cargo_root_meta_file(name));
            ensure!(safe_merge, "bucket already archived: {bucket}");
        }
        let (packed, hits, hashed) = pack_entries(&bucket, &root, entries, objects, &index, jobs)?;
        let (after, _) = snapshot_dir(&root, files_only)?;
        verify_unchanged(&packed, &after)?;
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
        write_json_atomic(&archive_path, &slot_archive, true)?;
        if !files_only {
            let moved_res = (|| -> Result<(tempfile::TempDir, PathBuf)> {
                let t = staging_dir(slot)?;
                let moved = t.path().join("bucket");
                publish_directory(&root, &moved)?;
                Ok((t, moved))
            })();
            match moved_res {
                Ok((t, moved)) => {
                    if !regular_entries.is_empty() {
                        index.record_bucket(&bucket, &regular_entries);
                    }
                    if let Some(dbg_name) = &debug_bucket_name {
                        if !debug_entries.is_empty() {
                            index.record_bucket(dbg_name, &debug_entries);
                        } else if prev_debug_bucket.is_some() {
                            index.remove_bucket(dbg_name);
                        }
                    }
                    index.saved_at = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default();
                    index.save(slot);
                    stats.replaced_hashes.extend(old_hashes);
                    if let Err(err) = remove_dir_all_safe(&moved) {
                        eprintln!("dyrust: deferred cleanup of {}: {err}", moved.display());
                        let _ = t.keep();
                    }
                    if let Some(parent) = root.parent()
                        && parent != target
                        && parent.try_exists()?
                        && fs::read_dir(parent)?.next().is_none()
                    {
                        let _ = fs::remove_dir(parent);
                    }
                }
                Err(err) => {
                    let mut rb_err = None;
                    if let Some(dbg_name) = &debug_bucket_name
                        && let Err(e) = rollback_archive(
                            &archive_path,
                            &mut slot_archive,
                            dbg_name,
                            prev_debug_bucket,
                        )
                    {
                        rb_err = Some(e);
                    }
                    if let Err(e) =
                        rollback_archive(&archive_path, &mut slot_archive, &bucket, prev_bucket)
                    {
                        rb_err = Some(e);
                    }
                    if let Some(rb_err) = rb_err {
                        return Err(err).with_context(|| {
                            format!(
                                "move packed bucket {bucket} (archive rollback failed: {rb_err:#})"
                            )
                        });
                    }
                    return Err(err).with_context(|| format!("move packed bucket {bucket}"));
                }
            }
        } else {
            let t = match staging_dir(slot) {
                Ok(t) => t,
                Err(err) => {
                    if let Err(rb_err) =
                        rollback_archive(&archive_path, &mut slot_archive, &bucket, prev_bucket)
                    {
                        return Err(err).with_context(|| {
                            format!(
                                "stage packed bucket {bucket} (archive rollback failed: {rb_err:#})"
                            )
                        });
                    }
                    return Err(err).with_context(|| format!("stage packed bucket {bucket}"));
                }
            };
            let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
            let move_res = (|| -> Result<()> {
                for name in &live_keys {
                    let src = root.join(relative(name)?);
                    if !src.try_exists()? {
                        continue;
                    }
                    ensure_regular(&src)?;
                    let dst = t.path().join(relative(name)?);
                    publish_directory(&src, &dst)?;
                    moved.push((src, dst));
                }
                Ok(())
            })();
            match move_res {
                Ok(()) => {
                    index.record_bucket(&bucket, &regular_entries);
                    index.saved_at = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default();
                    index.save(slot);
                    stats.replaced_hashes.extend(old_hashes);
                    let path = t.path().to_owned();
                    if let Err(err) = remove_dir_all_safe(&path) {
                        eprintln!("dyrust: deferred cleanup of {}: {err}", path.display());
                        let _ = t.keep();
                    }
                }
                Err(err) => {
                    let mut rb_failed = false;
                    for (orig, tmp_dst) in moved.into_iter().rev() {
                        if publish_directory(&tmp_dst, &orig).is_err() {
                            rb_failed = true;
                        }
                    }
                    if rb_failed {
                        let kept = preserve_staging(slot, t);
                        return Err(err).with_context(|| {
                            format!(
                                "stage root bucket files (rollback incomplete; preserved at {})",
                                kept.display()
                            )
                        });
                    }
                    if let Err(rb_err) =
                        rollback_archive(&archive_path, &mut slot_archive, &bucket, prev_bucket)
                    {
                        return Err(err).with_context(|| {
                            format!(
                                "move packed bucket {bucket} (archive rollback failed: {rb_err:#})"
                            )
                        });
                    }
                    return Err(err).with_context(|| format!("move packed bucket {bucket}"));
                }
            }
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

pub(crate) fn freeze_external_buckets(
    slot: &Path,
    objects: &Path,
    buckets: Vec<(String, PathBuf, Vec<String>)>,
) -> Result<PackStats> {
    let archive_path = slot.join("archive.json");
    ensure!(!archive_path.try_exists()?, "slot already archived");
    let mut slot_archive = SlotArchive::empty();
    let mut index = HashIndex::load(slot);
    let jobs = jobs();
    let mut stats = PackStats::default();
    for (bucket, root, subdirs) in buckets {
        let (entries, logical_bytes) = snapshot_selected(&root, &subdirs)?;
        if entries.is_empty() {
            continue;
        }
        let (packed, hits, hashed) = pack_entries(&bucket, &root, entries, objects, &index, jobs)?;
        let (after, _) = snapshot_selected(&root, &subdirs)?;
        verify_unchanged(&packed, &after)?;
        index.record_bucket(&bucket, &packed);
        slot_archive.buckets.insert(
            bucket,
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
    index.saved_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    write_json_atomic(&archive_path, &slot_archive, true)?;
    index.save(slot);
    Ok(stats)
}

fn snapshot_selected(root: &Path, subdirs: &[String]) -> Result<(Archive, u64)> {
    let mut builder = SnapshotBuilder::default();
    ensure_dir(root)?;
    for sub in subdirs {
        let base = if sub.is_empty() {
            root.to_owned()
        } else {
            root.join(sub)
        };
        if !base.try_exists()? {
            continue;
        }
        ensure_dir(&base)?;
        if sub == "build" {
            let mut units: Vec<_> = layout::v2_packable_units(root).into_iter().collect();
            if units.is_empty() {
                continue;
            }
            units.sort();
            let base_meta = base.symlink_metadata()?;
            builder.record_entry(sub.clone(), &base, &base_meta)?;
            let mut seen_pkgs = HashSet::new();
            for (pkg, hash) in units {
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

pub(crate) fn cleanup_restore(slot: &Path) -> Result<()> {
    ensure_dir(slot)?;
    for item in fs::read_dir(slot)? {
        let item = item?;
        if item
            .file_name()
            .to_str()
            .and_then(|s| s.strip_prefix(STAGING))
            .is_some_and(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            walk(&item.path(), |_, _| Ok(()))?;
            remove_dir_all_safe(&item.path())?;
        }
    }
    Ok(())
}

fn ensure_safe_ancestors(target: &Path, dest: &Path) -> Result<()> {
    let Some(parent) = dest.parent() else {
        return Ok(());
    };
    let rel = parent.strip_prefix(target).unwrap_or(parent);
    let mut cur = target.to_owned();
    if !cur.try_exists()? {
        fs::create_dir(&cur)?;
    }
    ensure_dir(&cur)?;
    for comp in rel.components() {
        cur.push(comp);
        if cur.symlink_metadata().is_err() {
            match fs::create_dir(&cur) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err.into()),
            }
        }
        ensure_dir(&cur)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn thaw(slot: &Path, objects: &Path) -> Result<()> {
    thaw_slot(slot, objects, &RestoreFilter::All).map(|_| ())
}

#[cfg(test)]
pub(crate) fn thaw_slot(
    slot: &Path,
    objects: &Path,
    filter: &RestoreFilter,
) -> Result<Vec<String>> {
    thaw_slot_with_hot(slot, objects, filter, None)
}

pub(crate) fn thaw_slot_with_hot(
    slot: &Path,
    objects: &Path,
    filter: &RestoreFilter,
    hot: Option<HotRestoreCtx<'_>>,
) -> Result<Vec<String>> {
    let archive_path = slot.join("archive.json");
    if !archive_path.try_exists()? {
        return Ok(Vec::new());
    }
    let mut slot_archive = SlotArchive::read(slot)?;
    let mut selected: Vec<String> = slot_archive
        .buckets
        .keys()
        .filter(|name| filter.matches(name))
        .cloned()
        .collect();
    if selected.is_empty() {
        return Ok(Vec::new());
    }
    selected.sort_by(|a, b| (bucket_publish_order(a), a).cmp(&(bucket_publish_order(b), b)));
    cleanup_restore(slot)?;
    let needed = selected
        .iter()
        .try_fold(0u64, |sum, name| {
            slot_archive.buckets[name]
                .entries
                .values()
                .filter(|e| e.link.is_none())
                .try_fold(sum, |n, e| n.checked_add(e.size))
        })
        .context("size overflow")?;
    ensure!(
        needed <= available_space(slot)?,
        "not enough space to restore {needed} bytes"
    );
    let target = slot.join("target");
    let mut staged = Vec::with_capacity(selected.len());
    for bucket in &selected {
        let tmp = staging_dir(slot)?;
        staged.push((bucket.clone(), tmp));
    }
    let batch: Vec<(&Path, &Archive)> = staged
        .iter()
        .map(|(bucket, tmp)| (tmp.path(), &slot_archive.buckets[bucket].entries))
        .collect();
    restore_staged_buckets_with_hot(&batch, objects, hot, false)?;
    let mut index = HashIndex::load(slot);
    let selected_set: HashSet<&str> = selected.iter().map(String::as_str).collect();
    let mut restored_names = Vec::new();
    let publish_res = (|| -> Result<()> {
        for (bucket, tmp) in staged {
            let manifest = slot_archive.buckets.get(&bucket).unwrap();
            if bucket == ROOT_BUCKET || is_debuginfo_bucket(&bucket) {
                let dest = bucket_target_path(&target, &bucket)?;
                if bucket == ROOT_BUCKET {
                    if !target.try_exists()? {
                        fs::create_dir(&target)?;
                    }
                    ensure_dir(&target)?;
                } else {
                    ensure_safe_ancestors(&target, &dest)?;
                    if !dest.try_exists()? {
                        fs::create_dir(&dest)?;
                    }
                    ensure_dir(&dest)?;
                }
                let backup = staging_dir(slot)?;
                let mut backed_up = Vec::new();
                let mut replaced = Vec::new();
                let merge_res = (|| -> Result<()> {
                    if is_debuginfo_bucket(&bucket) {
                        let mut dirs: Vec<PathBuf> = Vec::new();
                        for (name, e) in &manifest.entries {
                            let rel = relative(name)?;
                            if e.hash.is_empty() {
                                dirs.push(dest.join(rel));
                            } else if let Some(parent) = dest.join(rel).parent()
                                && parent != dest
                            {
                                dirs.push(parent.to_owned());
                            }
                        }
                        dirs.sort_by(|a, b| {
                            a.components()
                                .count()
                                .cmp(&b.components().count())
                                .then(a.cmp(b))
                        });
                        dirs.dedup();
                        for dir in dirs {
                            ensure_safe_ancestors(&dest, &dir)?;
                            ensure_dir_create(&dir)?;
                        }
                    }
                    for (idx, (name, e)) in manifest.entries.iter().enumerate() {
                        if e.hash.is_empty() {
                            continue;
                        }
                        let src = tmp.path().join(relative(name)?);
                        let dst = dest.join(relative(name)?);
                        match dst.symlink_metadata() {
                            Ok(meta) => {
                                ensure!(
                                    is_plain_path(&dst, &meta) && meta.is_file(),
                                    "unsafe file in managed target: {}",
                                    dst.display()
                                );
                                if is_debuginfo_bucket(&bucket) {
                                    continue;
                                }
                                let saved = backup.path().join(format!("orig-{idx}"));
                                publish_directory(&dst, &saved)?;
                                backed_up.push((saved, dst.clone()));
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(err) => return Err(err.into()),
                        }
                        publish_directory(&src, &dst)
                            .with_context(|| format!("publish restored file {}", dst.display()))?;
                        replaced.push((dst, src));
                    }
                    Ok(())
                })();
                if let Err(err) = merge_res {
                    let mut restore_failed = false;
                    for (dst, src) in replaced.into_iter().rev() {
                        if publish_directory(&dst, &src).is_err() {
                            restore_failed = true;
                        }
                    }
                    for (saved, dst) in backed_up.into_iter().rev() {
                        if publish_directory(&saved, &dst).is_err() {
                            restore_failed = true;
                        }
                    }
                    if restore_failed {
                        let kept = preserve_staging(slot, backup);
                        return Err(err).with_context(|| {
                            format!(
                                "restore {bucket} bucket (rollback incomplete; backups preserved at {})",
                                kept.display()
                            )
                        });
                    }
                    return Err(err);
                }
            } else {
                let dest = bucket_target_path(&target, &bucket)?;
                ensure_safe_ancestors(&target, &dest)?;
                let mut backup_guard: Option<(tempfile::TempDir, PathBuf)> = None;
                let mut moved_live_inc = false;
                let staged_inc = tmp.path().join("incremental");
                if let Ok(meta) = dest.symlink_metadata() {
                    ensure!(
                        is_plain(&meta) && meta.is_dir(),
                        "unsafe directory in managed target: {}",
                        dest.display()
                    );
                    walk(&dest, |_, _| Ok(()))?;
                    let backup = staging_dir(slot)?;
                    let backup_dest = backup.path().join("old");
                    publish_directory(&dest, &backup_dest)?;
                    let preserve_inc = !is_incremental_bucket(&bucket)
                        && !selected_set.contains(format!("{bucket}{INCREMENTAL_SUFFIX}").as_str());
                    let old_inc = backup_dest.join("incremental");
                    if preserve_inc
                        && is_plain_dir(&old_inc)
                        && staged_inc.symlink_metadata().is_err()
                    {
                        match publish_directory(&old_inc, &staged_inc) {
                            Ok(()) => moved_live_inc = true,
                            Err(err) => {
                                if publish_directory(&backup_dest, &dest).is_err() {
                                    let kept = preserve_staging(slot, backup);
                                    return Err(err).with_context(|| {
                                        format!(
                                            "preserve live incremental for {} (original bucket preserved at {})",
                                            dest.display(),
                                            kept.join("old").display()
                                        )
                                    });
                                }
                                return Err(err.into());
                            }
                        }
                    }
                    backup_guard = Some((backup, backup_dest));
                }
                if let Err(err) = publish_directory(tmp.path(), &dest) {
                    if let Some((backup, backup_dest)) = backup_guard {
                        let inc_restore_failed = moved_live_inc
                            && publish_directory(&staged_inc, &backup_dest.join("incremental"))
                                .is_err();
                        let dir_restore_failed = publish_directory(&backup_dest, &dest).is_err();
                        if inc_restore_failed || dir_restore_failed {
                            let mut notes = Vec::new();
                            if inc_restore_failed {
                                let kept_tmp = preserve_staging(slot, tmp);
                                notes.push(format!(
                                    "live incremental at {}",
                                    kept_tmp.join("incremental").display()
                                ));
                            }
                            if dir_restore_failed {
                                let kept_backup = preserve_staging(slot, backup);
                                notes.push(format!(
                                    "original bucket at {}",
                                    kept_backup.join("old").display()
                                ));
                            }
                            return Err(err).with_context(|| {
                                format!(
                                    "publish restored bucket {} (rollback incomplete; preserved {})",
                                    dest.display(),
                                    notes.join(", ")
                                )
                            });
                        }
                    }
                    return Err(err)
                        .with_context(|| format!("publish restored bucket {}", dest.display()));
                }
                let _ = tmp.keep();
                if let Some((backup, backup_dest)) = backup_guard
                    && let Err(err) = remove_dir_all_safe(&backup_dest)
                {
                    eprintln!(
                        "dyrust: deferred cleanup of {}: {err}",
                        backup_dest.display()
                    );
                    let _ = backup.keep();
                }
            }
            index.record_bucket(&bucket, &manifest.entries);
            restored_names.push(bucket);
        }
        Ok(())
    })();
    if !restored_names.is_empty() {
        index.saved_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        index.save(slot);
        for bucket in &restored_names {
            slot_archive.buckets.remove(bucket);
        }
        if slot_archive.buckets.is_empty() {
            fs::remove_file(archive_path)?;
        } else {
            write_json_atomic(&archive_path, &slot_archive, true)?;
        }
    }
    publish_res?;
    Ok(restored_names)
}

pub(crate) fn restore_staged_buckets_with_hot(
    buckets: &[(&Path, &Archive)],
    objects: &Path,
    hot: Option<HotRestoreCtx<'_>>,
    verify_sha256: bool,
) -> Result<()> {
    let mut links = Vec::new();
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for (root, entries) in buckets {
        for (name, e) in *entries {
            if let Some(alias) = &e.link {
                let original = entries.get(alias).context("missing hard link source")?;
                ensure!(
                    original.link.is_none()
                        && !e.hash.is_empty()
                        && original.hash == e.hash
                        && original.size == e.size
                        && original.mtime == e.mtime,
                    "invalid archive hard link"
                );
                #[cfg(unix)]
                ensure!(
                    original.mode == e.mode,
                    "inconsistent hard link permissions"
                );
                links.push((root.join(relative(alias)?), root.join(relative(name)?)));
            }
        }
        for (name, e) in *entries {
            if e.link.is_some() {
                continue;
            }
            let dest = root.join(relative(name)?);
            if e.hash.is_empty() {
                dirs.push(dest);
                continue;
            }
            if let Some(parent) = dest.parent()
                && parent != *root
            {
                dirs.push(parent.to_owned());
            }
            files.push((dest, name.as_str(), e));
        }
    }
    dirs.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then(a.cmp(b))
    });
    dirs.dedup();
    for dir in dirs {
        if !dir.try_exists()? {
            fs::create_dir_all(dir)?;
        }
    }
    files.sort_unstable_by_key(|(_, _, e)| std::cmp::Reverse(e.size));
    let force_verify =
        verify_sha256 || std::env::var_os("DYRUST_VERIFY_RESTORE").is_some_and(|v| v == "1");
    parallel_with_init(
        &mut files,
        jobs(),
        blob::RestoreScratch::new,
        |scratch, (dest, rel, e)| {
            let eligible_hot = hot.is_some_and(|ctx| {
                e.size >= hot::HOT_MIN_FILE_BYTES
                    && hot::is_immutable_dep_artifact(rel, ctx.workspace_members)
            });
            let allow_hardlink =
                hot.is_some_and(|ctx| hot::is_hardlink_safe_artifact(rel, ctx.workspace_members));
            if !force_verify
                && eligible_hot
                && let Some(ctx) = hot
                && hot::try_restore_from_hot(hot::HotRestoreReq {
                    hot_dir: ctx.hot_dir,
                    objects_dir: objects,
                    hash: &e.hash,
                    size: e.size,
                    mtime: e.mtime,
                    #[cfg(unix)]
                    mode: e.mode,
                    dest,
                    allow_hardlink,
                })?
            {
                return Ok(());
            }
            let handle =
                blob::restore_with_scratch(objects, &e.hash, e.size, dest, scratch, verify_sha256)?;
            handle.set_modified(UNIX_EPOCH.checked_add(e.mtime).context("invalid time")?)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                handle.set_permissions(fs::Permissions::from_mode(e.mode & 0o777))?;
            }
            drop(handle);
            if eligible_hot
                && let Some(ctx) = hot
                && ctx.allow_promote
            {
                hot::promote_to_hot(ctx.hot_dir, &e.hash, dest, ctx.backend, allow_hardlink);
            }
            Ok(())
        },
    )?;
    for (original, alias) in links {
        fs::hard_link(original, alias)?;
    }
    Ok(())
}

pub(crate) fn restore_files_with_hot(
    root: &Path,
    objects: &Path,
    entries: Archive,
    hot: Option<HotRestoreCtx<'_>>,
) -> Result<()> {
    restore_staged_buckets_with_hot(&[(root, &entries)], objects, hot, false)
}

pub(crate) fn remove_index_buckets(slot: &Path, buckets: &[String]) {
    let index_path = slot.join("index.json");
    if ensure_regular(&index_path).is_err() {
        return;
    }
    let mut index = HashIndex::load(slot);
    for bucket in buckets {
        index.remove_bucket(bucket);
    }
    if index.buckets.is_empty() {
        if ensure_regular(&index_path).is_ok() {
            let _ = fs::remove_file(&index_path);
        }
    } else {
        index.save(slot);
    }
}

pub(crate) fn publish_directory(staging: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    for delay in [2, 8, 32, 128] {
        match fs::rename(staging, target) {
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) && !target.try_exists()? => {
                std::thread::sleep(Duration::from_millis(delay));
            }
            result => return result,
        }
    }
    fs::rename(staging, target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_internal_hard_links_survive_restore() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path();
        let objects = slot.join("objects");
        let target = slot.join("target");
        fs::create_dir(&objects)?;
        fs::create_dir(&target)?;
        let a = target.join("a");
        let b = target.join("b");
        let c = target.join("c");
        let independent = target.join("same");
        let outside = slot.join("external");
        fs::write(&a, b"old")?;
        fs::write(&independent, b"old")?;
        fs::hard_link(&a, &b)?;
        fs::hard_link(&a, &c)?;
        fs::hard_link(&a, &outside)?;
        freeze(slot, &objects)?;
        let archived = SlotArchive::read(slot)?;
        let entries = &archived.buckets[ROOT_BUCKET].entries;
        assert_eq!(entries["b"].hash, entries["a"].hash);
        assert_eq!(entries["c"].hash, entries["a"].hash);
        assert_eq!(entries["b"].link.as_deref(), Some("a"));
        assert_eq!(entries["c"].link.as_deref(), Some("a"));
        thaw(slot, &objects)?;
        fs::write(&a, b"new")?;
        assert_eq!(fs::read(b)?, b"new");
        assert_eq!(fs::read(c)?, b"new");
        assert_eq!(fs::read(independent)?, b"old");
        assert_eq!(fs::read(outside)?, b"old");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn restored_files_stay_uncompressed_until_in_place_wof() -> Result<()> {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_COMPRESSED;
        let temp = tempfile::tempdir()?;
        let slot = temp.path();
        let objects = slot.join("objects");
        let target = slot.join("target");
        fs::create_dir(&objects)?;
        fs::create_dir(&target)?;
        fs::create_dir_all(target.join("debug/deps"))?;
        let file = target.join("debug/deps/test.rlib");
        let bytes = vec![11; 256 * 1024];
        fs::write(&file, &bytes)?;
        freeze(slot, &objects)?;
        thaw(slot, &objects)?;
        let flags = fs::metadata(&file)?.file_attributes() & FILE_ATTRIBUTE_COMPRESSED;
        assert_eq!(flags, 0);
        assert_eq!(fs::read(&file)?, bytes);
        let backend = os_compress::detect_backend(&target);
        assert!(os_compress::compress_file_in_place(&file, backend)?);
        let (logical, disk) = size_pair(&target)?;
        assert_eq!(logical, bytes.len() as u64);
        assert!(disk < logical, "logical={logical} disk={disk}");
        Ok(())
    }

    #[test]
    fn interrupted_restore_preserves_manifest_and_retries_after_repair() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path();
        let store = slot.join("objects");
        let target = slot.join("target");
        fs::create_dir(&store)?;
        fs::create_dir(&target)?;
        for file in ["a", "b"] {
            fs::write(target.join(file), b"duplicate")?;
        }
        freeze(slot, &store)?;
        assert_eq!(fs::read_dir(&store)?.count(), 1);
        let archive = slot.join("archive.json");
        let manifest = fs::read(&archive)?;
        let parsed = SlotArchive::read(slot)?;
        let object = store.join(&parsed.buckets[ROOT_BUCKET].entries["a"].hash);
        let original = fs::read(&object)?;
        fs::create_dir(&target)?;
        fs::write(target.join("a"), b"duplicate")?;
        let partial = slot.join(format!("{STAGING}123456789abc"));
        fs::create_dir(&partial)?;
        fs::write(partial.join("b"), b"partial")?;
        assert!(freeze(slot, &store).is_err());
        fs::write(&object, b"corrupt")?;
        assert!(thaw(slot, &store).is_err());
        assert!(!partial.exists());
        assert_eq!(fs::read(&archive)?, manifest);
        assert_eq!(fs::read(target.join("a"))?, b"duplicate");
        assert!(!target.join("b").exists());
        fs::write(object, original)?;
        thaw(slot, &store)?;
        assert!(!archive.exists());
        fs::write(target.join("a"), b"changed")?;
        assert_eq!(fs::read(target.join("b"))?, b"duplicate");
        Ok(())
    }

    #[test]
    fn corrupt_existing_object_prevents_freeze_commit() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path();
        let store = slot.join("objects");
        fs::create_dir(&store)?;
        fs::create_dir(slot.join("target"))?;
        let source = slot.join("target/file");
        fs::write(&source, b"data")?;
        fs::write(store.join(blob::digest(&source, 4)?), b"broken")?;
        assert!(freeze(slot, &store).is_err());
        assert!(!slot.join("archive.json").exists());
        assert_eq!(fs::read(source)?, b"data");
        Ok(())
    }

    #[test]
    fn reject_non_local_archive_paths() {
        for name in [
            "", "../bad", "/root", "a/../bad", "a//b", "x:y", "a\\b", "a/.. ",
        ] {
            assert!(relative(name).is_err());
        }
    }

    #[test]
    fn round_trip_keeps_time_and_isolates_writes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = root.path().join("objects");
        fs::create_dir(&store)?;
        let mut slots = vec![];
        for n in ["a", "b"] {
            let slot = root.path().join(n);
            fs::create_dir_all(slot.join("target/debug/empty"))?;
            let data = slot.join("target/debug/file");
            fs::write(&data, vec![7; 65536])?;
            let time = data.metadata()?.modified()?;
            freeze(&slot, &store)?;
            assert!(!data.exists());
            slots.push((slot, data, time));
        }
        assert_eq!(fs::read_dir(&store)?.count(), 1);
        for (slot, data, time) in slots {
            thaw(&slot, &store)?;
            assert!(slot.join("target/debug/empty").is_dir());
            assert_eq!(data.metadata()?.modified()?, time);
            assert_eq!(fs::read(&data)?, vec![7; 65536]);
            fs::write(data, "modified")?;
        }
        Ok(())
    }

    #[test]
    fn profile_partitioned_thaw_keeps_other_profiles_packed() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::create_dir_all(slot.join("target/release/deps"))?;
        fs::create_dir_all(slot.join("target/doc"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
        fs::write(slot.join("target/release/deps/b.rlib"), vec![2u8; 4096])?;
        fs::write(slot.join("target/doc/index.html"), b"docs")?;

        let stats = freeze_slot(&slot, &objects)?;
        assert_eq!(stats.buckets_packed, 3);
        assert!(!slot.join("target").exists());

        let filter = RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: true,
            include_debuginfo: true,
            include_host_for_targets: true,
        };
        let restored = thaw_slot(&slot, &objects, &filter)?;
        assert_eq!(restored, vec!["debug"]);
        assert!(slot.join("target/debug/deps/a.rlib").is_file());
        assert!(!slot.join("target/release").exists());
        assert!(!slot.join("target/doc").exists());

        let remaining = SlotArchive::read(&slot)?;
        assert_eq!(remaining.profile_names(), vec!["doc", "release"]);
        Ok(())
    }

    #[test]
    fn differential_repack_uses_index_for_unchanged_objects() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        let unchanged = slot.join("target/debug/deps/a.rlib");
        let modified = slot.join("target/debug/deps/b.rlib");
        fs::write(&unchanged, vec![3u8; 4096])?;
        fs::write(&modified, vec![4u8; 4096])?;
        let old_time = SystemTime::now() - Duration::from_secs(10);
        fs::File::options()
            .write(true)
            .open(&unchanged)?
            .set_modified(old_time)?;
        fs::File::options()
            .write(true)
            .open(&modified)?
            .set_modified(old_time)?;

        let first = freeze_slot(&slot, &objects)?;
        assert_eq!(first.index_hits, 0);
        assert_eq!(first.hashed_files, 2);

        thaw_slot(&slot, &objects, &RestoreFilter::All)?;
        let mut index = HashIndex::load(&slot);
        index.saved_at = SystemTime::now().duration_since(UNIX_EPOCH)?;
        index.save(&slot);

        let second = freeze_slot(&slot, &objects)?;
        assert_eq!(second.index_hits, 2);
        assert_eq!(second.hashed_files, 0);

        thaw_slot(&slot, &objects, &RestoreFilter::All)?;
        fs::write(&modified, vec![5u8; 4096])?;
        let third = freeze_slot(&slot, &objects)?;
        assert_eq!(third.index_hits, 1);
        assert_eq!(third.hashed_files, 1);
        Ok(())
    }

    #[test]
    fn thaw_slot_failure_in_second_bucket_leaves_target_untouched() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::create_dir_all(slot.join("target/release/deps"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
        fs::write(slot.join("target/release/deps/b.rlib"), vec![2u8; 4096])?;
        freeze_slot(&slot, &objects)?;

        let manifest = SlotArchive::read(&slot)?;
        let release_hash = manifest.buckets["release"].entries["deps/b.rlib"]
            .hash
            .clone();
        fs::write(objects.join(release_hash), b"corrupt")?;
        let archive_before = fs::read(slot.join("archive.json"))?;

        assert!(thaw_slot(&slot, &objects, &RestoreFilter::All).is_err());
        assert!(!slot.join("target/debug").exists());
        assert!(!slot.join("target/release").exists());
        assert_eq!(fs::read(slot.join("archive.json"))?, archive_before);
        Ok(())
    }

    #[test]
    fn cold_only_pack_splits_incremental_and_keeps_deps_hot() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::create_dir_all(slot.join("target/debug/incremental"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
        fs::write(slot.join("target/debug/incremental/state"), vec![2u8; 4096])?;

        let stats = freeze_slot_filtered(&slot, &objects, true)?;
        assert_eq!(stats.buckets_packed, 1);
        assert!(slot.join("target/debug/deps/a.rlib").is_file());
        assert!(!slot.join("target/debug/incremental").exists());
        let archive = SlotArchive::read(&slot)?;
        assert_eq!(archive.profile_names(), vec!["debug@incremental"]);
        Ok(())
    }

    #[test]
    fn thaw_slot_publishes_parent_profile_before_incremental_bucket() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::create_dir_all(slot.join("target/debug/incremental"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![3u8; 4096])?;
        fs::write(slot.join("target/debug/incremental/state"), vec![4u8; 4096])?;

        freeze_slot_filtered(&slot, &objects, false)?;
        let archive = SlotArchive::read(&slot)?;
        assert_eq!(archive.profile_names(), vec!["debug"]);
        assert!(archive.buckets.contains_key("debug@incremental"));
        assert!(archive.buckets.contains_key("debug"));

        let filter = RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: true,
            include_debuginfo: true,
            include_host_for_targets: true,
        };
        let restored = thaw_slot(&slot, &objects, &filter)?;
        assert_eq!(restored, vec!["debug", "debug@incremental"]);
        assert!(slot.join("target/debug/deps/a.rlib").is_file());
        assert!(slot.join("target/debug/incremental/state").is_file());
        Ok(())
    }

    #[test]
    fn cold_size_counts_only_incremental_and_doc_buckets() -> Result<()> {
        let root = tempfile::tempdir()?;
        let target = root.path().join("target");
        assert_eq!(cold_size(&target, None)?, 0);
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::create_dir_all(target.join("debug/incremental"))?;
        fs::create_dir_all(target.join("doc"))?;
        fs::write(target.join("debug/deps/a.rlib"), vec![1u8; 4096])?;
        fs::write(target.join("debug/incremental/state"), vec![2u8; 1024])?;
        fs::write(target.join("doc/index.html"), vec![3u8; 512])?;
        assert_eq!(cold_size(&target, None)?, 1536);

        let triple_inc = target.join("custom-triple/custom/incremental");
        fs::create_dir_all(&triple_inc)?;
        fs::write(triple_inc.join("s"), vec![4u8; 256])?;
        let mut known = BTreeMap::new();
        known.insert(
            "custom-triple/custom".to_owned(),
            BucketManifest {
                logical_bytes: 0,
                entries: Archive::new(),
            },
        );
        assert_eq!(cold_size(&target, Some(&known))?, 1792);
        Ok(())
    }

    #[test]
    fn freeze_slot_replaces_existing_archived_bucket_and_reports_old_hashes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::create_dir_all(slot.join("target/debug/incremental"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
        fs::write(slot.join("target/debug/incremental/state"), vec![2u8; 4096])?;
        freeze_slot_filtered(&slot, &objects, false)?;

        let old_hash = SlotArchive::read(&slot)?.buckets["debug@incremental"].entries["state"]
            .hash
            .clone();
        fs::create_dir_all(slot.join("target/debug/incremental"))?;
        fs::write(slot.join("target/debug/incremental/state"), vec![9u8; 4096])?;

        let stats = freeze_slot_filtered(&slot, &objects, false)?;
        assert!(stats.replaced_hashes.contains(&old_hash));
        let updated = SlotArchive::read(&slot)?;
        assert_ne!(
            updated.buckets["debug@incremental"].entries["state"].hash,
            old_hash
        );

        let debug_before = updated.buckets["debug"].entries["deps/a.rlib"].hash.clone();
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::write(slot.join("target/debug/deps/partial.rlib"), vec![3u8; 1024])?;
        assert!(freeze_slot_filtered(&slot, &objects, false).is_err());
        assert_eq!(
            SlotArchive::read(&slot)?.buckets["debug"].entries["deps/a.rlib"].hash,
            debug_before
        );
        Ok(())
    }

    #[test]
    fn discover_live_buckets_recognizes_triple_doc_and_custom_profiles() -> Result<()> {
        let root = tempfile::tempdir()?;
        let target = root.path().join("target");
        fs::create_dir_all(target.join("x86_64-unknown-linux-gnu/doc"))?;
        fs::create_dir_all(target.join("custom-prof/deps"))?;
        let buckets = discover_live_buckets(&target)?;
        let names: Vec<&str> = buckets.iter().map(|(n, _, _)| n.as_str()).collect();
        assert_eq!(names, vec!["custom-prof", "x86_64-unknown-linux-gnu/doc"]);
        Ok(())
    }

    #[test]
    fn thaw_slot_preserves_live_incremental_when_restoring_parent_bucket() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![5u8; 2048])?;
        freeze_slot_filtered(&slot, &objects, false)?;

        fs::create_dir_all(slot.join("target/debug/incremental"))?;
        fs::write(slot.join("target/debug/incremental/keep"), b"live")?;
        let filter = RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: true,
            include_debuginfo: true,
            include_host_for_targets: true,
        };
        thaw_slot(&slot, &objects, &filter)?;
        assert!(slot.join("target/debug/deps/a.rlib").is_file());
        assert_eq!(
            fs::read(slot.join("target/debug/incremental/keep"))?,
            b"live"
        );
        Ok(())
    }

    #[test]
    fn freeze_and_thaw_round_trip_unknown_layout_opaquely() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        let debug_rel = "v3-units/pkg/blob.bin";
        let release_rel = "v3-units/pkg/blob.bin";
        let debug_bytes: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        let release_bytes: Vec<u8> = (0..3072).map(|i| ((i * 7 + 3) % 251) as u8).collect();

        let debug_file = slot.join("target/debug").join(debug_rel);
        let release_file = slot
            .join("target/x86_64-unknown-linux-gnu/release")
            .join(release_rel);
        fs::create_dir_all(debug_file.parent().unwrap())?;
        fs::create_dir_all(release_file.parent().unwrap())?;
        fs::write(&debug_file, &debug_bytes)?;
        fs::write(&release_file, &release_bytes)?;

        let stats = freeze_slot_filtered(&slot, &objects, false)?;
        assert_eq!(stats.buckets_packed, 2);
        assert!(!debug_file.exists());
        assert!(!release_file.exists());

        let release_filter = RestoreFilter::Profiles {
            profile: Some("release".to_owned()),
            target_triples: vec!["x86_64-unknown-linux-gnu".to_owned()],
            include_doc: false,
            include_incremental: false,
            include_debuginfo: true,
            include_host_for_targets: true,
        };
        thaw_slot(&slot, &objects, &release_filter)?;
        assert_eq!(fs::read(&release_file)?, release_bytes);
        assert!(!debug_file.exists());

        let debug_filter = RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: false,
            include_debuginfo: true,
            include_host_for_targets: true,
        };
        thaw_slot(&slot, &objects, &debug_filter)?;
        assert_eq!(fs::read(&debug_file)?, debug_bytes);
        Ok(())
    }

    #[test]
    fn thaw_slot_restores_multiple_buckets_in_one_batch() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        let dep_file = slot.join("target/debug/deps/libdemo.rlib");
        let inc_file = slot.join("target/debug/incremental/demo/s-1.bin");
        fs::create_dir_all(dep_file.parent().unwrap())?;
        fs::create_dir_all(inc_file.parent().unwrap())?;
        let dep_bytes = vec![7u8; 4096];
        let inc_bytes = vec![3u8; 2048];
        fs::write(&dep_file, &dep_bytes)?;
        fs::write(&inc_file, &inc_bytes)?;

        freeze_slot_filtered(&slot, &objects, false)?;
        assert!(!dep_file.exists());
        assert!(!inc_file.exists());

        let filter = RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: true,
            include_debuginfo: true,
            include_host_for_targets: true,
        };
        let restored = thaw_slot(&slot, &objects, &filter)?;
        assert_eq!(restored, vec!["debug", "debug@incremental"]);
        assert_eq!(fs::read(&dep_file)?, dep_bytes);
        assert_eq!(fs::read(&inc_file)?, inc_bytes);

        let (logical, disk) = size_pair(&slot.join("target"))?;
        assert_eq!(logical, (dep_bytes.len() + inc_bytes.len()) as u64);
        assert!(disk <= logical);
        Ok(())
    }

    #[test]
    fn debuginfo_bucket_splits_skips_on_check_and_merges_on_build() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        let dep_file = slot.join("target/debug/deps/libdemo.rlib");
        let pdb_file = slot.join("target/debug/deps/demo.pdb");
        let dsym_file = slot.join("target/debug/deps/demo.dSYM/Contents/Info.plist");
        fs::create_dir_all(dep_file.parent().unwrap())?;
        fs::create_dir_all(dsym_file.parent().unwrap())?;
        let dep_bytes = vec![1u8; 4096];
        let pdb_bytes = vec![2u8; 4096];
        let dsym_bytes = b"plist".to_vec();
        fs::write(&dep_file, &dep_bytes)?;
        fs::write(&pdb_file, &pdb_bytes)?;
        fs::write(&dsym_file, &dsym_bytes)?;

        freeze_slot_filtered(&slot, &objects, false)?;
        let archive = SlotArchive::read(&slot)?;
        assert!(archive.buckets.contains_key("debug"));
        assert!(archive.buckets.contains_key("debug@debuginfo"));
        assert_eq!(archive.profile_names(), vec!["debug"]);
        assert!(!dep_file.exists());
        assert!(!pdb_file.exists());
        assert!(!dsym_file.exists());

        let check_filter = RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: true,
            include_debuginfo: false,
            include_host_for_targets: true,
        };
        let restored_check = thaw_slot(&slot, &objects, &check_filter)?;
        assert_eq!(restored_check, vec!["debug"]);
        assert_eq!(fs::read(&dep_file)?, dep_bytes);
        assert!(!pdb_file.exists());
        assert!(!dsym_file.exists());
        assert_eq!(
            SlotArchive::read(&slot)?.profile_names(),
            vec!["debug@debuginfo"]
        );

        let build_filter = RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: true,
            include_debuginfo: true,
            include_host_for_targets: true,
        };
        let restored_build = thaw_slot(&slot, &objects, &build_filter)?;
        assert_eq!(restored_build, vec!["debug@debuginfo"]);
        assert_eq!(fs::read(&dep_file)?, dep_bytes);
        assert_eq!(fs::read(&pdb_file)?, pdb_bytes);
        assert_eq!(fs::read(&dsym_file)?, dsym_bytes);
        assert!(!slot.join("archive.json").exists());

        let old_pdb_hash = archive.buckets["debug@debuginfo"].entries["deps/demo.pdb"]
            .hash
            .clone();
        fs::write(&pdb_file, vec![9u8; 4096])?;
        freeze_slot_filtered(&slot, &objects, false)?;
        let repacked = SlotArchive::read(&slot)?;
        assert_ne!(
            repacked.buckets["debug@debuginfo"].entries["deps/demo.pdb"].hash,
            old_pdb_hash
        );
        assert!(!is_debuginfo_rel_path(
            "build/demo/0123456789abcdef/out/build_script_build-0123456789abcdef.pdb"
        ));
        assert!(!is_debuginfo_rel_path(
            "build/demo/0123456789abcdef/out/build-script-build.dSYM/Contents/Info.plist"
        ));
        assert!(is_debuginfo_rel_path(
            "build/demo/0123456789abcdef/out/demo.pdb"
        ));
        Ok(())
    }

    #[test]
    fn debuginfo_repack_preserves_untouched_drops_rebuilt_and_thaw_keeps_live_pdb() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let new_time = UNIX_EPOCH + Duration::from_secs(1_700_000_100);

        let keep_rlib = slot.join("target/debug/deps/libkeep-1111111111111111.rlib");
        let keep_pdb = slot.join("target/debug/deps/keep-1111111111111111.pdb");
        let rebuilt_rlib = slot.join("target/debug/deps/librebuilt-2222222222222222.rlib");
        let rebuilt_pdb = slot.join("target/debug/deps/rebuilt-2222222222222222.pdb");
        fs::create_dir_all(keep_rlib.parent().unwrap())?;
        for (p, data) in [
            (&keep_rlib, b"keep-rlib".as_slice()),
            (&keep_pdb, b"keep-pdb".as_slice()),
            (&rebuilt_rlib, b"rebuilt-rlib-v1".as_slice()),
            (&rebuilt_pdb, b"rebuilt-pdb-v1".as_slice()),
        ] {
            fs::write(p, data)?;
            fs::File::options()
                .write(true)
                .open(p)?
                .set_modified(old_time)?;
        }

        freeze_slot_filtered(&slot, &objects, false)?;
        let check_filter = RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: true,
            include_debuginfo: false,
            include_host_for_targets: true,
        };
        thaw_slot(&slot, &objects, &check_filter)?;
        fs::write(&rebuilt_rlib, b"rebuilt-rlib-v2")?;
        fs::File::options()
            .write(true)
            .open(&rebuilt_rlib)?
            .set_modified(new_time)?;

        freeze_slot_filtered(&slot, &objects, false)?;
        let repacked = SlotArchive::read(&slot)?;
        let dbg_entries = &repacked.buckets["debug@debuginfo"].entries;
        assert!(dbg_entries.contains_key("deps/keep-1111111111111111.pdb"));
        assert!(!dbg_entries.contains_key("deps/rebuilt-2222222222222222.pdb"));

        thaw_slot(&slot, &objects, &check_filter)?;
        fs::write(&keep_pdb, b"fresh-live-pdb")?;
        thaw_slot(&slot, &objects, &RestoreFilter::All)?;
        assert_eq!(fs::read(&keep_pdb)?, b"fresh-live-pdb");
        Ok(())
    }

    #[test]
    fn parallel_with_init_handles_zero_jobs_and_fails_fast() -> Result<()> {
        let mut items = vec![1, 2, 3, 4];
        parallel_with_init(
            &mut items,
            0,
            || Ok(10),
            |bias, x| {
                *x += *bias;
                Ok(())
            },
        )?;
        assert_eq!(items, vec![11, 12, 13, 14]);

        let mut fail_items: Vec<i32> = (0..16).collect();
        let res = parallel_with_init(
            &mut fail_items,
            4,
            || Ok(()),
            |(), x| {
                if *x == 0 {
                    anyhow::bail!("boom");
                }
                Ok(())
            },
        );
        assert!(res.is_err());
        Ok(())
    }

    #[test]
    fn debuginfo_repack_keeps_pdb_when_only_fingerprint_or_rmeta_is_newer() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let new_time = UNIX_EPOCH + Duration::from_secs(1_700_000_100);

        let rlib = slot.join("target/debug/deps/libkeep-1111111111111111.rlib");
        let rmeta = slot.join("target/debug/deps/libkeep-1111111111111111.rmeta");
        let fp = slot.join("target/debug/.fingerprint/keep-1111111111111111/lib-keep");
        let pdb = slot.join("target/debug/deps/keep-1111111111111111.pdb");
        fs::create_dir_all(rlib.parent().unwrap())?;
        fs::create_dir_all(fp.parent().unwrap())?;
        for (p, data) in [
            (&rlib, b"keep-rlib".as_slice()),
            (&rmeta, b"keep-rmeta".as_slice()),
            (&fp, b"fp-v1".as_slice()),
            (&pdb, b"keep-pdb".as_slice()),
        ] {
            fs::write(p, data)?;
            fs::File::options()
                .write(true)
                .open(p)?
                .set_modified(old_time)?;
        }

        freeze_slot_filtered(&slot, &objects, false)?;
        let check_filter = RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: true,
            include_debuginfo: false,
            include_host_for_targets: true,
        };
        thaw_slot(&slot, &objects, &check_filter)?;
        fs::File::options()
            .write(true)
            .open(&rmeta)?
            .set_modified(new_time)?;
        fs::File::options()
            .write(true)
            .open(&fp)?
            .set_modified(new_time)?;

        freeze_slot_filtered(&slot, &objects, false)?;
        let repacked = SlotArchive::read(&slot)?;
        assert!(
            repacked.buckets["debug@debuginfo"]
                .entries
                .contains_key("deps/keep-1111111111111111.pdb")
        );

        thaw_slot(&slot, &objects, &RestoreFilter::All)?;
        let mut index = HashIndex::load(&slot);
        index.saved_at = SystemTime::now().duration_since(UNIX_EPOCH)?;
        index.save(&slot);
        let stats = freeze_slot_filtered(&slot, &objects, false)?;
        assert_eq!(stats.index_hits, 4);
        assert_eq!(stats.hashed_files, 0);
        Ok(())
    }

    #[test]
    fn root_bucket_repack_merges_retained_entries_and_restores_all() -> Result<()> {
        let root = tempfile::tempdir()?;
        let slot = root.path().join("slot");
        let objects = root.path().join("objects");
        fs::create_dir_all(&objects)?;
        let rustc_info = slot.join("target/.rustc_info.json");
        let cache_tag = slot.join("target/CACHEDIR.TAG");
        let custom_file = slot.join("target/custom.txt");
        let dep_file = slot.join("target/debug/deps/libdemo.rlib");
        fs::create_dir_all(dep_file.parent().unwrap())?;
        fs::write(&rustc_info, br#"{"rustc_fingerprint":1}"#)?;
        fs::write(&cache_tag, b"tag-v1")?;
        fs::write(&custom_file, b"custom")?;
        fs::write(&dep_file, vec![7u8; 4096])?;

        freeze_slot_filtered(&slot, &objects, false)?;
        assert!(!rustc_info.exists());
        assert!(!cache_tag.exists());
        assert!(!custom_file.exists());
        assert!(!dep_file.exists());
        let before = SlotArchive::read(&slot)?;
        assert!(before.buckets.contains_key(ROOT_BUCKET));

        let deferred_trash = slot.join(format!("{STAGING}abcdef123456"));
        fs::create_dir(&deferred_trash)?;
        let cargo_lock = slot.join("target/.cargo-lock");
        fs::create_dir_all(slot.join("target"))?;
        fs::write(&cache_tag, b"tag-v2")?;
        fs::write(&cargo_lock, b"lock")?;

        freeze_slot_filtered(&slot, &objects, false)?;
        assert!(!cache_tag.exists());
        assert!(!cargo_lock.exists());
        assert!(deferred_trash.is_dir());
        let after = SlotArchive::read(&slot)?;
        let root_entries = &after.buckets[ROOT_BUCKET].entries;
        assert!(root_entries.contains_key(".rustc_info.json"));
        assert!(root_entries.contains_key("CACHEDIR.TAG"));
        assert!(root_entries.contains_key("custom.txt"));
        assert!(root_entries.contains_key(".cargo-lock"));

        fs::create_dir_all(slot.join("target"))?;
        fs::write(&custom_file, b"conflict")?;
        assert!(freeze_slot_filtered(&slot, &objects, false).is_err());
        fs::remove_file(&custom_file)?;

        thaw(&slot, &objects)?;
        assert_eq!(fs::read(&rustc_info)?, br#"{"rustc_fingerprint":1}"#);
        assert_eq!(fs::read(&cache_tag)?, b"tag-v2");
        assert_eq!(fs::read(&cargo_lock)?, b"lock");
        assert_eq!(fs::read(&custom_file)?, b"custom");
        assert_eq!(fs::read(&dep_file)?, vec![7u8; 4096]);
        Ok(())
    }
}

use crate::{
    CommandKind, adopt, auto, blob, cargo_home,
    display::{self, ReportKind},
    fs_util::{
        available_space, ensure_dir, ensure_dir_create, ensure_regular, is_lock_held, is_plain,
        is_plain_dir, is_plain_path, now_secs, open_lock, open_lock_existing, open_lock_shared,
        project_missing, read_json, remove_dir_all_safe, spawn_detached, try_open_lock_exclusive,
        valid_key, write_json, write_json_atomic,
    },
    hot, layout, lockfile, os_compress,
    pack::{self, RestoreFilter, SlotArchive},
    policy::{BackgroundPackMode, Policy, apply_policy_limits},
    pool::PoolIndex,
    scan, settings,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File},
    io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const SLOT_STAGING: &str = ".dyrust-slot-";

#[derive(Debug)]
pub(crate) struct Reserve(pub(crate) &'static str);

impl std::fmt::Display for Reserve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} volume below configured reserve", self.0)
    }
}

impl std::error::Error for Reserve {}

#[derive(Serialize, Deserialize)]
pub(crate) struct Meta {
    pub project: PathBuf,
    pub target_dir: String,
    pub slot: String,
    pub last_used: u64,
    pub builds: u64,
    pub cost_ms: u64,
    #[serde(default)]
    pub bytes: u64,
    pub running: bool,
    #[serde(default)]
    pub recoverable: bool,
    #[serde(default)]
    pub lock_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lock_packages: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspace_members: Vec<String>,
    #[serde(default)]
    pub seeded_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_lineage: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workspace_member_info: Vec<crate::metadata::WorkspaceMemberInfo>,
}

impl Meta {
    pub(crate) fn new(project: PathBuf, target_dir: String, slot: String) -> Self {
        Self {
            project,
            target_dir,
            slot,
            last_used: now_secs(),
            builds: 0,
            cost_ms: 0,
            bytes: 0,
            running: false,
            recoverable: true,
            lock_hash: None,
            lock_packages: Vec::new(),
            workspace_members: Vec::new(),
            seeded_bytes: 0,
            toolchain_key: None,
            repo_lineage: None,
            workspace_member_info: Vec::new(),
        }
    }

    pub(crate) fn id(&self) -> Result<String> {
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(&(
            &self.project,
            &self.target_dir,
            &self.slot,
        ))?)))
    }

    pub(crate) fn recover(&mut self, slot: &Path) -> Result<()> {
        if !self.running || !self.recoverable {
            return Ok(());
        }
        let guard = match open_lock_existing(&slot.join("lease.lock")) {
            Ok(file) => file,
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        if fs2::FileExt::try_lock_exclusive(&guard).is_err() {
            return Ok(());
        }
        let child = slot.join("child.json");
        match child.symlink_metadata() {
            Ok(_) => {
                let Ok(pid) = read_json::<u32>(&child) else {
                    return Ok(());
                };
                if pid == 0 || !auto::process_gone(pid) {
                    return Ok(());
                }
                let target = slot.join("target");
                if is_plain_dir(&target) && crate::adopt::target_is_locked(&target).unwrap_or(true)
                {
                    return Ok(());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let target = slot.join("target");
                if is_plain_dir(&target) && crate::adopt::target_is_locked(&target).unwrap_or(true)
                {
                    return Ok(());
                }
            }
            Err(_) => return Ok(()),
        }
        self.running = false;
        self.bytes = pack::size(&slot.join("target")).unwrap_or(0);
        self.last_used = now_secs();
        write_json(&slot.join("meta.json"), self)?;
        if ensure_regular(&child).is_ok() {
            let _ = fs::remove_file(child);
        }
        Ok(())
    }

    fn retention(&self) -> u128 {
        let age = now_secs().saturating_sub(self.last_used) / 3600;
        u128::from(self.cost_ms.clamp(1, 3_600_000)) * u128::from(self.builds.clamp(1, 16))
            / u128::from(age.saturating_add(1))
    }

    pub(crate) fn expired(&self, days: Option<u64>) -> bool {
        days.is_some_and(|d| now_secs().saturating_sub(self.last_used) >= d.saturating_mul(86_400))
    }
}

#[derive(Default)]
pub(crate) struct CollectOpts<'a> {
    pub apply: bool,
    pub pack_days: Option<u64>,
    pub cold_only: bool,
    pub in_place: bool,
    pub in_place_fast: bool,
    pub include_target: bool,
    pub include_cargo_home: bool,
    pub only_slot: Option<&'a str>,
    pub prune: bool,
    pub clear_pool: bool,
    pub gc_exclusive: bool,
    pub protected: Option<&'a Path>,
}

struct EvictState<'a> {
    apply: bool,
    apply_objects: bool,
    refs: &'a mut BTreeMap<String, usize>,
    live_inode_refs: &'a mut HashMap<scan::Id, (u64, usize)>,
    plans: &'a mut Vec<Value>,
}

struct IdleSlot<'a> {
    path: &'a Path,
    meta: &'a Meta,
    size: u64,
    archived: bool,
    orphaned: bool,
    archive: Option<SlotArchive>,
    inodes: Vec<(scan::Id, u64)>,
}

pub(crate) struct Store {
    pub configured: bool,
    pub root: PathBuf,
    pub slots: PathBuf,
    pub objects: PathBuf,
    pub hot: PathBuf,
    pub gc_lock: PathBuf,
    pub store_lock: PathBuf,
    pub policy: Policy,
    _guard: File,
}

static STORAGE_DIR_OVERRIDE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub(crate) fn storage_base() -> Result<PathBuf> {
    if let Some(path) = STORAGE_DIR_OVERRIDE.get() {
        ensure!(path.is_absolute(), "DYRUST_STORAGE_DIR must be absolute");
        return Ok(path.clone());
    }
    if let Some(path) = std::env::var_os("DYRUST_STORAGE_DIR") {
        let path = PathBuf::from(path);
        ensure!(path.is_absolute(), "DYRUST_STORAGE_DIR must be absolute");
        return Ok(path);
    }
    Ok(std::env::home_dir()
        .context("missing home directory")?
        .join(".dyrust/storage"))
}

pub(crate) fn free_space_for(path: &Path) -> Option<u64> {
    path.ancestors()
        .find(|p| p.exists())
        .and_then(|p| available_space(p).ok())
}

fn uninitialized_root() -> Result<Option<PathBuf>> {
    let base = storage_base()?;
    match base.symlink_metadata() {
        Ok(m) => ensure!(is_plain(&m) && m.is_dir(), "unsafe storage base"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Some(base.join("managed-v1"))),
        Err(e) => return Err(e.into()),
    }
    let root = base.join("managed-v1");
    match root.symlink_metadata() {
        Ok(m) => {
            ensure!(is_plain(&m) && m.is_dir(), "unsafe managed directory");
            Ok(None)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Some(root)),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn inspect_readonly(settings: &settings::Settings) -> Result<Value> {
    if let Some(root) = uninitialized_root()? {
        let policy = Policy::built_in_defaults();
        return Ok(json!({
            "exists": false,
            "root": root,
            "policy": policy,
            "settings": settings.report(policy.enabled),
            "free_before_bytes": free_space_for(&root),
            "total_logical_bytes": 0,
            "before_disk_bytes": 0,
            "hot_bytes": 0,
            "hot_disk_bytes": 0,
            "disk_saved_bytes": 0,
            "in_place_backend": os_compress::detect_backend(&root).as_str(),
            "archive_objects_bytes": 0,
            "pool_objects_bytes": 0,
            "pool_only_objects_bytes": 0,
            "saved_bytes": 0,
            "saved_percent": 0.0,
            "pool_crates": 0,
            "pool_logical_bytes": 0,
            "slots": [],
            "actions": [],
        }));
    }
    let mut store = Store::open()?;
    store.apply_default_policy();
    let mut info = store.collect(CollectOpts::default())?;
    info["exists"] = json!(true);
    info["settings"] = settings.report(store.policy.enabled);
    Ok(info)
}

pub(crate) fn slot_staging_dir(slots: &Path) -> Result<tempfile::TempDir> {
    Ok(tempfile::Builder::new()
        .prefix(SLOT_STAGING)
        .rand_bytes(12)
        .tempdir_in(slots)?)
}

pub(crate) fn is_policy_disabled_readonly() -> Result<bool> {
    let Ok(base) = storage_base() else {
        return Ok(false);
    };
    let managed = base.join("managed-v1");
    if !is_plain_dir(&base) || !is_plain_dir(&managed) {
        return Ok(false);
    }
    let path = managed.join("policy.json");
    match path.symlink_metadata() {
        Ok(m) if is_plain_path(&path, &m) && m.is_file() => {
            Ok(!read_json::<Policy>(&path)?.enabled)
        }
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn has_slot_readonly(project: &Path, target_dir: &str, slot: &str) -> Result<bool> {
    let Ok(base) = storage_base() else {
        return Ok(false);
    };
    let managed = base.join("managed-v1");
    let slots = managed.join("slots");
    if !is_plain_dir(&base) || !is_plain_dir(&managed) || !is_plain_dir(&slots) {
        return Ok(false);
    }
    let meta = Meta::new(project.to_owned(), target_dir.to_owned(), slot.to_owned());
    Ok(slots.join(meta.id()?).try_exists()?)
}

fn refresh_slot_bytes(slot_path: &Path) {
    let meta_path = slot_path.join("meta.json");
    if let Ok(mut updated) = read_json::<Meta>(&meta_path)
        && let Ok(bytes) = pack::size(&slot_path.join("target"))
    {
        updated.bytes = bytes;
        let _ = write_json(&meta_path, &updated);
    }
}

fn cleanup_slot_temps(slots: &Path) -> Result<()> {
    ensure_dir(slots)?;
    for item in fs::read_dir(slots)? {
        let item = item?;
        if item
            .file_name()
            .to_str()
            .and_then(|s| s.strip_prefix(SLOT_STAGING))
            .is_some_and(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            let p = item.path();
            pack::walk(&p, |_, _| Ok(()))?;
            if let Err(err) = remove_dir_all_safe(&p) {
                eprintln!("dyrust: deferred cleanup of {}: {err}", p.display());
            }
        }
    }
    Ok(())
}

impl Store {
    #[cfg(test)]
    pub(crate) fn temp_at(root: PathBuf) -> Result<Self> {
        let slots = root.join("slots");
        let objects = root.join("objects");
        let hot = root.join("hot");
        if !slots.exists() {
            fs::create_dir(&slots)?;
        }
        if !objects.exists() {
            fs::create_dir(&objects)?;
        }
        if !hot.exists() {
            fs::create_dir(&hot)?;
        }
        let store_lock = root.join("lock");
        let guard = open_lock(&store_lock)?;
        let gc_lock = root.join("gc.lock");
        Ok(Self {
            configured: false,
            root,
            slots,
            objects,
            hot,
            gc_lock,
            store_lock,
            policy: Policy::built_in_defaults(),
            _guard: guard,
        })
    }

    pub(crate) fn open() -> Result<Self> {
        let base = storage_base()?;
        match base.symlink_metadata() {
            Ok(m) => ensure!(is_plain(&m) && m.is_dir(), "unsafe storage base"),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(&base)?;
                ensure_dir(&base)?;
            }
            Err(e) => return Err(e.into()),
        }
        let store_lock = base.join(".dyrust-storage.lock");
        let guard = open_lock(&store_lock)?;
        let gc_lock = base.join(".dyrust-gc.lock");
        let root = base.join("managed-v1");
        let marker = root.join("owner");
        if !root.try_exists()? {
            fs::create_dir(&root)?;
            if let Err(err) = write_json(&marker, &"dyrust-managed-v1") {
                let _ = fs::remove_dir(&root);
                return Err(err);
            }
        }
        ensure_dir(&root)?;
        ensure!(
            read_json::<String>(&marker)? == "dyrust-managed-v1",
            "unrecognized managed directory"
        );
        let slots = root.join("slots");
        let objects = root.join("objects");
        let hot = root.join("hot");
        ensure_dir_create(&slots)?;
        cleanup_slot_temps(&slots)?;
        ensure_dir_create(&objects)?;
        ensure_dir_create(&hot)?;
        if let Ok(Some(_hot_guard)) = try_open_lock_exclusive(&root.join(".dyrust-hot.lock")) {
            hot::cleanup_temps(&hot)?;
        }
        let config = root.join("policy.json");
        let configured = config.try_exists()?;
        let policy = if configured {
            read_json(&config)?
        } else {
            Policy::default()
        };
        Ok(Self {
            configured,
            root,
            slots,
            objects,
            hot,
            gc_lock,
            store_lock,
            policy,
            _guard: guard,
        })
    }

    pub(crate) fn apply_default_policy(&mut self) {
        if !self.configured {
            self.policy = Policy::built_in_defaults();
        }
    }

    pub(crate) fn recent(&self) -> bool {
        read_json::<u64>(&self.root.join("last-auto.json"))
            .is_ok_and(|t| now_secs().checked_sub(t).is_some_and(|age| age < 3600))
    }

    pub(crate) fn needs_maintenance(&self, measured: Option<u64>) -> bool {
        if !self.recent() || self.low_free_space() {
            return true;
        }
        if hot::size_pair(&self.hot)
            .is_ok_and(|(_, disk)| disk > self.policy.effective_hot_max_size())
        {
            return true;
        }
        if let Some(max) = self.policy.max_size {
            if measured.is_some_and(|bytes| bytes >= max) {
                return true;
            }
            if let Ok(slots) = self.inventories() {
                let live_total = slots
                    .iter()
                    .fold(0u64, |acc, (_, m)| acc.saturating_add(m.bytes));
                let cas_total = pack::size(&self.objects).unwrap_or(0);
                if live_total.saturating_add(cas_total) >= max {
                    return true;
                }
            }
        }
        false
    }

    pub(crate) fn inventories(&self) -> Result<Vec<(PathBuf, Meta)>> {
        self.inventory_except(None)
    }

    pub(crate) fn inventory_except(&self, skip: Option<&Path>) -> Result<Vec<(PathBuf, Meta)>> {
        let mut rows = Vec::new();
        for item in fs::read_dir(&self.slots)? {
            let item = item?;
            let id = item.file_name();
            if !id.to_str().is_some_and(valid_key) {
                continue;
            }
            let slot = item.path();
            if Some(slot.as_path()) == skip {
                continue;
            }
            ensure_dir(&slot)?;
            let mut meta: Meta = read_json(&slot.join("meta.json"))?;
            ensure!(
                id.to_str() == Some(&meta.id()?),
                "managed slot identity mismatch"
            );
            meta.recover(&slot)?;
            rows.push((slot, meta));
        }
        rows.sort_by_key(|(_, m)| (m.retention(), m.last_used));
        Ok(rows)
    }

    fn slot_count(&self) -> Result<usize> {
        let mut count = 0usize;
        for item in fs::read_dir(&self.slots)? {
            let item = item?;
            let path = item.path();
            if item.file_name().to_str().is_some_and(valid_key)
                && is_plain_dir(&path)
                && read_json::<Meta>(&path.join("meta.json"))
                    .is_ok_and(|m| !project_missing(&m.project))
            {
                count = count.saturating_add(1);
            }
        }
        Ok(count)
    }

    pub(crate) fn allow_hot_promote(&self) -> Result<bool> {
        Ok(self.policy.effective_hot_max_size() > 0
            && (self.policy.hot_max_size.is_some() || self.slot_count()? >= 2))
    }

    fn external_object_refs(&self, skip: Option<&Path>) -> Result<HashSet<String>> {
        let mut used = HashSet::new();
        for (other, _) in self.inventory_except(skip)? {
            if other.join("archive.json").try_exists()? {
                for hash in SlotArchive::read(&other)?.all_hashes() {
                    used.insert(hash);
                }
            }
        }
        let pool = PoolIndex::load(&self.root)?;
        used.extend(pool.all_hashes());
        Ok(used)
    }

    pub(crate) fn harvest_archive_to_pool(
        &self,
        archive: &SlotArchive,
        meta: &Meta,
    ) -> Result<bool> {
        let max_bytes = self.policy.effective_pool_max_size();
        if max_bytes == 0 || meta.workspace_members.is_empty() {
            return Ok(false);
        }
        let Some(expected_hash) = meta.lock_hash.as_deref() else {
            return Ok(false);
        };
        let Some(lock_map) =
            lockfile::verified_lock_package_map(&meta.project.join("Cargo.lock"), expected_hash)?
        else {
            return Ok(false);
        };
        if lock_map.is_empty() {
            return Ok(false);
        }
        let members: HashSet<String> = meta.workspace_members.iter().cloned().collect();
        let mut pool = PoolIndex::load(&self.root)?;
        let changed = pool.harvest_archive(
            archive,
            &lock_map,
            &members,
            meta.toolchain_key.as_deref(),
            &self.objects,
        )?;
        let before_crates = pool.crate_count();
        let mut refs = BTreeMap::new();
        let mut plans = Vec::new();
        if max_bytes > 0 {
            let _ = pool.evict_to_budget(max_bytes, &self.objects, &mut refs, &mut plans)?;
        }
        let evicted = pool.crate_count() < before_crates;
        if changed || evicted {
            pool.save(&self.root)?;
        }
        Ok(changed)
    }

    pub(crate) fn harvest_slot_to_pool(&self, slot: &Path, meta: &Meta) -> Result<bool> {
        if self.policy.effective_pool_max_size() == 0 || meta.workspace_members.is_empty() {
            return Ok(false);
        }
        let archive_path = slot.join("archive.json");
        if !archive_path.try_exists()? {
            return Ok(false);
        }
        let archive = SlotArchive::read(slot)?;
        self.harvest_archive_to_pool(&archive, meta)
    }

    fn prune_unreferenced_objects(
        &self,
        slot: &Path,
        mut candidates: HashSet<String>,
        archive_path: &Path,
        gc_exclusive: bool,
    ) -> Result<()> {
        if candidates.is_empty() {
            return Ok(());
        }
        let _gc = if gc_exclusive {
            None
        } else {
            let Some(guard) = try_open_lock_exclusive(&self.gc_lock)? else {
                return Ok(());
            };
            Some(guard)
        };
        if archive_path.try_exists()? {
            for hash in SlotArchive::read(slot)?.all_hashes() {
                candidates.remove(&hash);
            }
        }
        for used in self.external_object_refs(Some(slot))? {
            candidates.remove(&used);
        }
        let mut to_remove: Vec<PathBuf> = candidates
            .into_iter()
            .map(|hash| self.objects.join(hash))
            .collect();
        let _ = pack::parallel(&mut to_remove, pack::jobs(), |path| {
            if ensure_regular(path).is_ok() {
                let _ = fs::remove_file(path);
            }
            Ok(())
        });
        Ok(())
    }

    pub(crate) fn drop_archived_buckets(&self, slot: &Path, filter: &RestoreFilter) -> Result<()> {
        let archive_path = slot.join("archive.json");
        if !archive_path.try_exists()? {
            return Ok(());
        }
        let mut archive = SlotArchive::read(slot)?;
        let dropped: Vec<String> = archive
            .buckets
            .keys()
            .filter(|k| k.as_str() != pack::ROOT_BUCKET && filter.matches(k))
            .cloned()
            .collect();
        if dropped.is_empty() {
            return Ok(());
        }
        let mut candidates = HashSet::new();
        for name in &dropped {
            if let Some(manifest) = archive.buckets.remove(name) {
                for e in manifest.entries.values() {
                    if !e.hash.is_empty() {
                        candidates.insert(e.hash.clone());
                    }
                }
            }
        }
        pack::remove_index_buckets(slot, &dropped);
        if archive.buckets.is_empty() {
            fs::remove_file(&archive_path)?;
        } else {
            write_json_atomic(&archive_path, &archive, true)?;
        }
        self.prune_unreferenced_objects(slot, candidates, &archive_path, false)
    }

    pub(crate) fn clear_archived_buckets(&self, slot: &Path) -> Result<()> {
        let archive_path = slot.join("archive.json");
        if !archive_path.try_exists()? {
            return Ok(());
        }
        let candidates = SlotArchive::read(slot)?.all_hashes();
        fs::remove_file(&archive_path)?;
        let index = slot.join("index.json");
        if index.try_exists()? {
            ensure_regular(&index)?;
            let _ = fs::remove_file(index);
        }
        self.prune_unreferenced_objects(slot, candidates, &archive_path, false)
    }

    #[cfg(test)]
    pub(crate) fn restore(&self, slot: &Path, filter: &RestoreFilter) -> Result<()> {
        let candidates = self.restore_inner(slot, filter, None)?;
        self.prune_unreferenced_objects(slot, candidates, &slot.join("archive.json"), false)
    }

    pub(crate) fn restore_defer_gc(
        &self,
        slot: &Path,
        filter: &RestoreFilter,
        workspace_members: &[String],
    ) -> Result<HashSet<String>> {
        self.restore_inner(slot, filter, Some(workspace_members))
    }

    fn restore_inner(
        &self,
        slot: &Path,
        filter: &RestoreFilter,
        workspace_members: Option<&[String]>,
    ) -> Result<HashSet<String>> {
        let archive_path = slot.join("archive.json");
        if !archive_path.try_exists()? {
            return Ok(HashSet::new());
        }
        let mut archive = SlotArchive::read(slot)?;
        let mut candidates = HashSet::new();
        if let Ok(meta) = read_json::<Meta>(&slot.join("meta.json"))
            && meta.expired(self.policy.incremental_days)
        {
            let expired_inc: Vec<String> = archive
                .buckets
                .keys()
                .filter(|k| pack::is_incremental_bucket(k))
                .cloned()
                .collect();
            if !expired_inc.is_empty() {
                let mut expired_candidates = HashSet::new();
                for b in &expired_inc {
                    if let Some(manifest) = archive.buckets.remove(b) {
                        for e in manifest.entries.values() {
                            if !e.hash.is_empty() {
                                expired_candidates.insert(e.hash.clone());
                            }
                        }
                    }
                }
                pack::remove_index_buckets(slot, &expired_inc);
                if archive.buckets.is_empty() {
                    fs::remove_file(&archive_path)?;
                    self.prune_unreferenced_objects(
                        slot,
                        expired_candidates,
                        &archive_path,
                        false,
                    )?;
                    return Ok(HashSet::new());
                }
                write_json_atomic(&archive_path, &archive, true)?;
                candidates.extend(expired_candidates);
            }
        }
        let selected: Vec<String> = archive
            .buckets
            .keys()
            .filter(|name| filter.matches(name))
            .cloned()
            .collect();
        if selected.is_empty() {
            return Ok(candidates);
        }
        for bucket in &selected {
            for e in archive.buckets[bucket].entries.values() {
                if !e.hash.is_empty() {
                    candidates.insert(e.hash.clone());
                }
            }
        }
        let norm_members = workspace_members
            .map(|members| hot::normalized_members(&members.iter().cloned().collect()));
        let backend = os_compress::detect_backend(&self.hot);
        let allow_promote = self.allow_hot_promote()?;
        let hot_ctx = norm_members.as_ref().map(|members| pack::HotRestoreCtx {
            hot_dir: &self.hot,
            workspace_members: members,
            backend,
            allow_promote,
        });

        if let Err(err) = pack::thaw_slot_with_hot(slot, &self.objects, filter, hot_ctx) {
            let mut damaged_buckets = Vec::new();
            let mut corrupt_hashes = HashSet::new();
            for bucket in &selected {
                let manifest = &archive.buckets[bucket];
                let mut bucket_damaged = false;
                for entry in manifest.entries.values().filter(|e| !e.hash.is_empty()) {
                    match blob::verify_detailed(&self.objects, &entry.hash, entry.size) {
                        blob::BlobCheck::Ok => {}
                        blob::BlobCheck::Missing | blob::BlobCheck::SizeMismatch => {
                            bucket_damaged = true;
                        }
                        blob::BlobCheck::Corrupt => {
                            bucket_damaged = true;
                            corrupt_hashes.insert(entry.hash.clone());
                        }
                        blob::BlobCheck::TransientIo(io_err) => {
                            return Err(err.context(format!(
                                "transient I/O reading blob {}: {io_err}",
                                entry.hash
                            )));
                        }
                    }
                }
                if bucket_damaged {
                    damaged_buckets.push(bucket.clone());
                }
            }
            if !corrupt_hashes.is_empty() {
                for hash in &corrupt_hashes {
                    let hot_file = self.hot.join(hash);
                    if ensure_regular(&hot_file).is_ok() {
                        let _ = fs::remove_file(&hot_file);
                    }
                }
                if let Ok(Some(_gc)) = try_open_lock_exclusive(&self.gc_lock) {
                    let quarantine = self.root.join("quarantine");
                    ensure_dir_create(&quarantine)?;
                    let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
                    for hash in corrupt_hashes {
                        let file = self.objects.join(&hash);
                        if ensure_regular(&file).is_ok() {
                            let dest = (0u32..1024)
                                .map(|seq| quarantine.join(format!("{hash}-{ts}-{seq}")))
                                .find(|cand| matches!(cand.try_exists(), Ok(false)))
                                .context("quarantine collision")?;
                            fs::rename(file, dest)?;
                        }
                    }
                }
            }
            if damaged_buckets.is_empty() {
                return Err(err);
            }
            if !archive_path.try_exists()? {
                return Err(err);
            }
            let mut latest_archive = SlotArchive::read(slot)?;
            let mut to_remove = damaged_buckets;
            let parents: Vec<String> = to_remove
                .iter()
                .filter(|b| {
                    b.as_str() != pack::ROOT_BUCKET
                        && !pack::is_incremental_bucket(b)
                        && !pack::is_debuginfo_bucket(b)
                })
                .cloned()
                .collect();
            for parent in parents {
                for suffix in [pack::INCREMENTAL_SUFFIX, pack::DEBUGINFO_SUFFIX] {
                    let sub = format!("{parent}{suffix}");
                    if let Some(sub_manifest) = latest_archive.buckets.get(&sub) {
                        for e in sub_manifest.entries.values() {
                            if !e.hash.is_empty() {
                                candidates.insert(e.hash.clone());
                            }
                        }
                        if !to_remove.contains(&sub) {
                            to_remove.push(sub);
                        }
                    }
                }
            }
            let mut removed_any = false;
            for bucket in &to_remove {
                if latest_archive.buckets.remove(bucket).is_some() {
                    eprintln!("dyrust: damaged archive bucket `{bucket}` quarantined; rebuilding");
                    removed_any = true;
                }
            }
            if !removed_any {
                return Err(err);
            }
            pack::remove_index_buckets(slot, &to_remove);
            if latest_archive.buckets.is_empty() {
                fs::remove_file(&archive_path)?;
            } else {
                write_json_atomic(&archive_path, &latest_archive, true)?;
                if selected
                    .iter()
                    .any(|b| latest_archive.buckets.contains_key(b))
                {
                    pack::thaw_slot_with_hot(slot, &self.objects, filter, hot_ctx)?;
                }
            }
        }
        Ok(candidates)
    }

    fn prune_archived_incrementals(
        &self,
        slot: &mut IdleSlot<'_>,
        apply: bool,
        apply_objects: bool,
        refs: &mut BTreeMap<String, usize>,
        plans: &mut Vec<Value>,
    ) -> Result<u64> {
        let Some(archive) = &mut slot.archive else {
            return Ok(0);
        };
        let inc_buckets: Vec<String> = archive
            .buckets
            .keys()
            .filter(|k| pack::is_incremental_bucket(k))
            .cloned()
            .collect();
        if inc_buckets.is_empty() {
            return Ok(0);
        }
        let mut reclaimed = 0u64;
        let mut orphans = Vec::new();
        for b in &inc_buckets {
            if let Some(manifest) = archive.buckets.remove(b) {
                plans.push(json!({
                    "action": "incremental_archive",
                    "path": format!("{}/{b}", slot.path.display()),
                    "bytes": manifest.logical_bytes
                }));
                for e in manifest.entries.values().filter(|e| !e.hash.is_empty()) {
                    if let Some(count) = refs.get_mut(&e.hash)
                        && *count > 0
                    {
                        *count -= 1;
                        if *count == 0 {
                            orphans.push(e.hash.clone());
                        }
                    }
                }
            }
        }
        if apply {
            let archive_path = slot.path.join("archive.json");
            pack::remove_index_buckets(slot.path, &inc_buckets);
            if archive.buckets.is_empty() {
                fs::remove_file(archive_path)?;
            } else {
                write_json_atomic(&archive_path, archive, true)?;
            }
        }
        for hash in orphans {
            reclaimed = reclaimed.saturating_add(remove_orphan_object(
                &self.objects.join(&hash),
                apply_objects,
                plans,
            )?);
        }
        Ok(reclaimed)
    }

    fn evict_slot(
        &self,
        slot: &IdleSlot<'_>,
        action: &str,
        state: &mut EvictState<'_>,
    ) -> Result<u64> {
        state
            .plans
            .push(json!({"action": action, "path": slot.path, "bytes": slot.size}));
        if state.apply {
            remove_slot(slot.path)?;
        }
        let mut reclaimed = 0u64;
        for (id, _) in &slot.inodes {
            if let Some((len, count)) = state.live_inode_refs.get_mut(id)
                && *count > 0
            {
                *count -= 1;
                if *count == 0 {
                    reclaimed = reclaimed.saturating_add(*len);
                }
            }
        }
        if let Some(archive) = &slot.archive {
            for entry in archive
                .buckets
                .values()
                .flat_map(|b| b.entries.values())
                .filter(|e| !e.hash.is_empty())
            {
                let count = state
                    .refs
                    .get_mut(&entry.hash)
                    .context("missing reference")?;
                *count -= 1;
                if *count == 0 {
                    reclaimed = reclaimed.saturating_add(remove_orphan_object(
                        &self.objects.join(&entry.hash),
                        state.apply_objects,
                        state.plans,
                    )?);
                }
            }
        }
        Ok(reclaimed)
    }

    pub(crate) fn collect(&self, opts: CollectOpts<'_>) -> Result<Value> {
        let _gc_guard = if opts.prune && opts.apply && !opts.gc_exclusive {
            try_open_lock_exclusive(&self.gc_lock)?
        } else {
            None
        };
        let gc_held_exclusive = opts.gc_exclusive || _gc_guard.is_some();
        let apply_objects = opts.apply && gc_held_exclusive;
        let slots = self.inventories()?;
        let mut plans = vec![];
        let mut summary = vec![];
        let (stored, stored_disk) = pack::size_pair(&self.objects)?;
        let (quarantined, quarantined_disk) = pack::size_pair(&self.root.join("quarantine"))?;
        let mut usage = stored.saturating_add(quarantined);
        let mut usage_disk = stored_disk.saturating_add(quarantined_disk);
        let mut total_logical = 0u64;
        let mut refs = BTreeMap::<String, usize>::new();
        let mut pool_hashes = HashSet::<String>::new();
        let mut archive_hashes = HashSet::<String>::new();
        let mut pool = if opts.prune || opts.apply {
            PoolIndex::load(&self.root)?
        } else {
            PoolIndex::load(&self.root).unwrap_or_default()
        };
        for item in pool.profiles.values().flat_map(BTreeMap::values) {
            for e in item.entries.values().filter(|e| !e.hash.is_empty()) {
                *refs.entry(e.hash.clone()).or_default() += 1;
                pool_hashes.insert(e.hash.clone());
            }
        }
        let mut idle: Vec<IdleSlot<'_>> = vec![];
        let mut busy = 0usize;
        let mut live_ids = HashSet::<scan::Id>::new();
        let mut live_inode_refs = HashMap::<scan::Id, (u64, usize)>::new();
        for (path, meta) in &slots {
            let has_archive = path.join("archive.json").try_exists()?;
            let archive = if has_archive {
                Some(SlotArchive::read(path)?)
            } else {
                None
            };
            for item in archive
                .iter()
                .flat_map(|a| a.buckets.values())
                .flat_map(|b| b.entries.values())
                .filter(|e| !e.hash.is_empty())
            {
                *refs.entry(item.hash.clone()).or_default() += 1;
                archive_hashes.insert(item.hash.clone());
            }
            let is_protected = Some(path.as_path()) == opts.protected;
            let slot_busy =
                meta.running || (!is_protected && is_lock_held(&path.join("lease.lock")));
            let active = slot_busy || is_protected;
            let size_report = if slot_busy {
                busy += 1;
                pack::size_pair_with_inodes(&path.join("target"), &mut live_ids).unwrap_or(
                    pack::SlotSizeReport {
                        slot_logical: meta.bytes,
                        slot_disk: meta.bytes,
                        add_logical: meta.bytes,
                        add_disk: meta.bytes,
                        inodes: Vec::new(),
                    },
                )
            } else {
                pack::size_pair_with_inodes(&path.join("target"), &mut live_ids)?
            };
            for (id, len) in &size_report.inodes {
                #[cfg(not(any(unix, windows)))]
                let key = id.clone();
                #[cfg(any(unix, windows))]
                let key = *id;
                let entry = live_inode_refs.entry(key).or_insert((*len, 0));
                entry.1 += 1;
            }
            let unpacked_bytes = size_report.slot_logical;
            let unpacked_disk_bytes = size_report.slot_disk;
            let packed_logical_bytes = archive.as_ref().map_or(0, SlotArchive::logical_bytes);
            let logical_bytes = unpacked_bytes.saturating_add(packed_logical_bytes);
            let archived = has_archive && unpacked_bytes == 0;
            let packed_profiles = archive
                .as_ref()
                .map(SlotArchive::profile_names)
                .unwrap_or_default();
            let unpacked_profiles = if slot_busy {
                Vec::new()
            } else {
                pack::unpacked_profiles(&path.join("target")).unwrap_or_default()
            };
            let orphaned = project_missing(&meta.project);
            usage = usage.saturating_add(size_report.add_logical);
            usage_disk = usage_disk.saturating_add(size_report.add_disk);
            total_logical = total_logical.saturating_add(logical_bytes);
            summary.push(json!({
                "project": meta.project,
                "target_dir": meta.target_dir,
                "slot": meta.slot,
                "active": active,
                "archived": archived,
                "orphaned": orphaned,
                "packed_profiles": packed_profiles,
                "unpacked_profiles": unpacked_profiles,
                "bytes": unpacked_bytes,
                "disk_bytes": unpacked_disk_bytes,
                "logical_bytes": logical_bytes,
                "seeded_bytes": meta.seeded_bytes,
                "last_used": meta.last_used,
                "builds": meta.builds,
                "rebuild_ms": meta.cost_ms,
            }));
            if !active {
                idle.push(IdleSlot {
                    path,
                    meta,
                    size: unpacked_bytes,
                    archived,
                    orphaned,
                    archive,
                    inodes: size_report.inodes,
                });
            }
        }
        let (mut hot_bytes, mut hot_disk_bytes) = (0u64, 0u64);
        if self.hot.try_exists()? {
            let mut extra_hot = 0u64;
            let mut extra_hot_disk = 0u64;
            for entry in fs::read_dir(&self.hot)? {
                let entry = entry?;
                if !entry.file_name().to_str().is_some_and(valid_key) {
                    continue;
                }
                let path = entry.path();
                let Ok(meta) = path.symlink_metadata() else {
                    continue;
                };
                if !is_plain_path(&path, &meta) || !meta.is_file() {
                    continue;
                }
                let len = meta.len();
                let disk = crate::fs_util::file_disk_bytes(&path, &meta);
                hot_bytes = hot_bytes.saturating_add(len);
                hot_disk_bytes = hot_disk_bytes.saturating_add(disk);
                if let Ok(id) = scan::identity(&path, &meta) {
                    #[cfg(not(any(unix, windows)))]
                    let is_unique = live_ids.insert(id.clone());
                    #[cfg(any(unix, windows))]
                    let is_unique = live_ids.insert(id);
                    let entry = live_inode_refs.entry(id).or_insert((len, 0));
                    entry.1 += 1;
                    if is_unique {
                        extra_hot = extra_hot.saturating_add(len);
                        extra_hot_disk = extra_hot_disk.saturating_add(disk);
                    }
                }
            }
            usage = usage.saturating_add(extra_hot);
            usage_disk = usage_disk.saturating_add(extra_hot_disk);
        }
        let in_place_backend =
            os_compress::detect_backend_with_mode(&self.root, opts.in_place_fast);
        let saved_bytes = total_logical.saturating_sub(usage);
        let disk_saved_bytes = total_logical.saturating_sub(usage_disk);
        let saved_percent = if total_logical == 0 {
            0.0
        } else {
            ((saved_bytes as f64 / total_logical as f64) * 1000.0).round() / 10.0
        };
        let free = available_space(&self.root)?;
        let host_free = self
            .policy
            .host_volume
            .as_ref()
            .map(available_space)
            .transpose()?;
        let floor = self.policy.min_free_space.unwrap_or_default();
        let free_deficit = floor
            .saturating_sub(free)
            .max(host_free.map_or(0, |hf| floor.saturating_sub(hf)));
        let needed = usage
            .saturating_sub(self.policy.max_size.unwrap_or(u64::MAX))
            .max(free_deficit);
        let mut reclaimed = 0u64;
        let mut removed = HashSet::new();
        let pool_crates_before = pool.crate_count();
        let pool_logical_before = pool.total_logical_bytes();
        let gc_deferred = opts.apply && opts.prune && !gc_held_exclusive;
        if opts.prune && (!opts.apply || gc_held_exclusive) {
            for slot in &idle {
                if !slot.orphaned {
                    continue;
                }
                let mut state = EvictState {
                    apply: opts.apply,
                    apply_objects,
                    refs: &mut refs,
                    live_inode_refs: &mut live_inode_refs,
                    plans: &mut plans,
                };
                reclaimed =
                    reclaimed.saturating_add(self.evict_slot(slot, "evict_orphan", &mut state)?);
                removed.insert(slot.path);
            }
            for slot in &mut idle {
                if removed.contains(slot.path)
                    || !(slot.meta.expired(self.policy.incremental_days) || reclaimed < needed)
                {
                    continue;
                }
                if !slot.archived {
                    let target = slot.path.join("target");
                    let mut removed_inc = false;
                    let mut removed_ids = HashSet::new();
                    for path in incremental(&target)? {
                        let mut inc_seen = HashSet::new();
                        let inc_report = pack::size_pair_with_inodes(&path, &mut inc_seen)?;
                        let bytes = inc_report.slot_logical;
                        if bytes == 0 {
                            continue;
                        }
                        plans.push(json!({"action": "incremental", "path": path, "bytes": bytes}));
                        if opts.apply {
                            remove_dir_all_safe(&path)?;
                            removed_inc = true;
                        }
                        slot.size = slot.size.saturating_sub(bytes);
                        for (id, _) in inc_report.inodes {
                            if let Some((len, count)) = live_inode_refs.get_mut(&id)
                                && *count > 0
                            {
                                *count -= 1;
                                if *count == 0 {
                                    reclaimed = reclaimed.saturating_add(*len);
                                }
                            }
                            removed_ids.insert(id);
                        }
                    }
                    if !removed_ids.is_empty() {
                        slot.inodes.retain(|(id, _)| !removed_ids.contains(id));
                    }
                    if removed_inc {
                        refresh_slot_bytes(slot.path);
                    }
                }
                reclaimed = reclaimed.saturating_add(self.prune_archived_incrementals(
                    slot,
                    opts.apply,
                    apply_objects,
                    &mut refs,
                    &mut plans,
                )?);
            }
            if !opts.apply || apply_objects {
                for item in fs::read_dir(&self.objects)? {
                    let path = item?.path();
                    if let Some(k) = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .filter(|s| valid_key(s))
                        && !refs.contains_key(k)
                    {
                        reclaimed = reclaimed.saturating_add(remove_orphan_object(
                            &path,
                            apply_objects,
                            &mut plans,
                        )?);
                    }
                }
            }
            for slot in &idle {
                if removed.contains(slot.path)
                    || (!slot.meta.expired(self.policy.inactive_days) && reclaimed >= needed)
                {
                    continue;
                }
                let mut state = EvictState {
                    apply: opts.apply,
                    apply_objects,
                    refs: &mut refs,
                    live_inode_refs: &mut live_inode_refs,
                    plans: &mut plans,
                };
                reclaimed = reclaimed.saturating_add(self.evict_slot(slot, "evict", &mut state)?);
                removed.insert(slot.path);
            }
            let pool_budget = if opts.clear_pool || reclaimed < needed {
                0
            } else {
                self.policy.effective_pool_max_size()
            };
            let orphan_pool_hashes =
                pool.evict_to_budget(pool_budget, &self.objects, &mut refs, &mut plans)?;
            if opts.apply && pool.crate_count() != pool_crates_before {
                pool.save(&self.root)?;
            }
            for hash in orphan_pool_hashes {
                reclaimed = reclaimed.saturating_add(remove_orphan_object(
                    &self.objects.join(&hash),
                    apply_objects,
                    &mut plans,
                )?);
            }
            if opts.apply && opts.clear_pool {
                crate::metadata::clear_cache(&self.root);
            }
            let live_refs: HashSet<String> = refs
                .iter()
                .filter(|(_, count)| **count > 0)
                .map(|(k, _)| k.clone())
                .collect();
            let hot_budget = if opts.clear_pool || reclaimed < needed {
                0
            } else {
                self.policy.effective_hot_max_size()
            };
            let prev_plan_len = plans.len();
            let hot_reclaimed = hot::enforce_budget(
                &self.hot,
                &live_refs,
                hot_budget,
                opts.apply,
                Some(&mut live_inode_refs),
                &mut plans,
            )?;
            reclaimed = reclaimed.saturating_add(hot_reclaimed);
            if opts.apply && plans.len() > prev_plan_len {
                let (hb, hd) = hot::size_pair(&self.hot).unwrap_or((0, 0));
                hot_bytes = hb;
                hot_disk_bytes = hd;
            }
        } else if gc_deferred {
            for slot in &mut idle {
                if removed.contains(slot.path)
                    || slot.archived
                    || !(slot.meta.expired(self.policy.incremental_days) || reclaimed < needed)
                {
                    continue;
                }
                let Ok(Some(_slot_lock)) = try_open_lock_exclusive(&slot.path.join("lease.lock"))
                else {
                    continue;
                };
                let target = slot.path.join("target");
                let mut removed_inc = false;
                for path in incremental(&target)? {
                    let bytes = pack::size(&path)?;
                    if bytes == 0 {
                        continue;
                    }
                    plans.push(json!({"action": "incremental", "path": path, "bytes": bytes}));
                    remove_dir_all_safe(&path)?;
                    removed_inc = true;
                    slot.size = slot.size.saturating_sub(bytes);
                    reclaimed = reclaimed.saturating_add(bytes);
                }
                if removed_inc {
                    refresh_slot_bytes(slot.path);
                }
            }
        }
        let (mut report_pool_crates, mut report_pool_logical) = if opts.apply {
            (pool.crate_count(), pool.total_logical_bytes())
        } else {
            (pool_crates_before, pool_logical_before)
        };
        let mut harvested = false;
        if opts.pack_days.is_some() {
            let mut shared_primary_slots = HashSet::<PathBuf>::new();
            for slot in &idle {
                if let Some(only) = opts.only_slot
                    && slot.path.file_name().and_then(|s| s.to_str()) != Some(only)
                {
                    continue;
                }
                if removed.contains(slot.path) || !slot.meta.expired(opts.pack_days) {
                    continue;
                }
                let target_bytes = if opts.in_place {
                    slot.size
                } else if opts.cold_only {
                    pack::cold_size(
                        &slot.path.join("target"),
                        slot.archive.as_ref().map(|a| &a.buckets),
                    )?
                } else {
                    slot.size
                };
                if target_bytes == 0 {
                    continue;
                }
                if opts.in_place {
                    if !in_place_backend.is_supported() {
                        plans.push(json!({
                            "action": "skip_unsupported_in_place",
                            "path": slot.path,
                            "bytes": target_bytes,
                        }));
                    } else if opts.apply {
                        let Ok(Some(_slot_lock)) =
                            try_open_lock_exclusive(&slot.path.join("lease.lock"))
                        else {
                            continue;
                        };
                        let Ok(current_meta) = read_json::<Meta>(&slot.path.join("meta.json"))
                        else {
                            continue;
                        };
                        if current_meta.running || !current_meta.expired(opts.pack_days) {
                            continue;
                        }
                        let actual_bytes = pack::size(&slot.path.join("target"))?;
                        if actual_bytes == 0 {
                            continue;
                        }
                        let st = os_compress::compress_tree_in_place(
                            &slot.path.join("target"),
                            in_place_backend,
                        )?;
                        if st.skipped_external_links > 0 {
                            shared_primary_slots.insert(slot.path.to_owned());
                        }
                        plans.push(json!({
                            "action": "compress_in_place",
                            "path": slot.path,
                            "bytes": actual_bytes,
                            "disk_before_bytes": st.before_disk_bytes,
                            "disk_after_bytes": st.after_disk_bytes,
                            "files_compressed": st.files_compressed,
                        }));
                    } else {
                        plans.push(json!({
                            "action": "compress_in_place",
                            "path": slot.path,
                            "bytes": target_bytes,
                        }));
                    }
                    continue;
                }
                if !self.can_pack(target_bytes)? {
                    plans.push(json!({"action": "skip_low_space", "path": slot.path}));
                    continue;
                }
                if opts.apply {
                    let Ok(Some(_slot_lock)) =
                        try_open_lock_exclusive(&slot.path.join("lease.lock"))
                    else {
                        continue;
                    };
                    let meta_path = slot.path.join("meta.json");
                    let Ok(mut current_meta) = read_json::<Meta>(&meta_path) else {
                        continue;
                    };
                    if current_meta.running || !current_meta.expired(opts.pack_days) {
                        continue;
                    }
                    let actual_bytes = if opts.cold_only {
                        let archive_ref = if slot.path.join("archive.json").try_exists()? {
                            SlotArchive::read(slot.path).ok()
                        } else {
                            None
                        };
                        pack::cold_size(
                            &slot.path.join("target"),
                            archive_ref.as_ref().map(|a| &a.buckets),
                        )?
                    } else {
                        pack::size(&slot.path.join("target"))?
                    };
                    if actual_bytes == 0 {
                        continue;
                    }
                    if !self.can_pack(actual_bytes)? {
                        plans.push(json!({"action": "skip_low_space", "path": slot.path}));
                        continue;
                    }
                    plans.push(json!({"action": "pack", "path": slot.path, "bytes": actual_bytes}));
                    let stats =
                        pack::freeze_slot_filtered(slot.path, &self.objects, opts.cold_only)?;
                    if !stats.replaced_hashes.is_empty() {
                        self.prune_unreferenced_objects(
                            slot.path,
                            stats.replaced_hashes,
                            &slot.path.join("archive.json"),
                            gc_held_exclusive,
                        )?;
                    }
                    if !opts.cold_only
                        && matches!(self.harvest_slot_to_pool(slot.path, slot.meta), Ok(true))
                    {
                        harvested = true;
                    }
                    current_meta.bytes = pack::size(&slot.path.join("target")).unwrap_or(0);
                    let _ = write_json(&meta_path, &current_meta);
                } else {
                    plans.push(json!({"action": "pack", "path": slot.path, "bytes": target_bytes}));
                }
            }
            if opts.apply
                && opts.in_place
                && in_place_backend.is_supported()
                && !shared_primary_slots.is_empty()
            {
                let candidate_slots: Vec<PathBuf> = idle
                    .iter()
                    .filter(|s| !removed.contains(s.path))
                    .map(|s| s.path.to_owned())
                    .collect();
                if let Some(action) = compress_shared_slots_in_place(
                    &self.root,
                    &candidate_slots,
                    &shared_primary_slots,
                    in_place_backend,
                )? {
                    plans.push(action);
                }
            }
            if opts.in_place && opts.include_target {
                let min_age_days = opts.pack_days.unwrap_or(0);
                let excluded_targets: HashSet<PathBuf> = slots
                    .iter()
                    .filter(|(p, m)| {
                        m.running
                            || is_lock_held(&p.join("lease.lock"))
                            || Some(p.as_path()) == opts.protected
                            || (min_age_days > 0
                                && !project_missing(&m.project)
                                && !m.expired(Some(min_age_days)))
                    })
                    .filter_map(|(_, m)| canonical_target_if_plain(&m.target_dir))
                    .collect();
                let targets = collect_safe_final_target_dirs(
                    &self.root,
                    idle.iter().map(|s| (s.path, s.meta, s.orphaned)),
                    &excluded_targets,
                    min_age_days,
                    opts.only_slot,
                );
                for td in targets {
                    if opts.apply {
                        if let Some(action) = lock_and_compress_final_target(
                            FinalTargetCompressCtx {
                                td: &td,
                                in_place_fast: opts.in_place_fast,
                                min_age_days,
                                protected: opts.protected,
                                skip_slot: None,
                            },
                            || Ok(self.inventories().ok()),
                        )? {
                            plans.push(action);
                        }
                    } else {
                        let td_backend =
                            os_compress::detect_backend_with_mode(&td, opts.in_place_fast);
                        let bytes = os_compress::tree_logical_bytes(&td);
                        if bytes == 0 {
                            continue;
                        }
                        if !td_backend.is_supported() {
                            plans.push(json!({
                                "action": "skip_unsupported_in_place",
                                "scope": "target",
                                "path": td,
                                "bytes": bytes,
                            }));
                        } else {
                            plans.push(json!({
                                "action": "compress_in_place",
                                "scope": "target",
                                "path": td,
                                "bytes": bytes,
                            }));
                        }
                    }
                }
            }
            if opts.in_place
                && opts.include_cargo_home
                && opts.only_slot.is_none()
                && let Some(action) = cargo_home::compress_cache(opts.apply, opts.in_place_fast)?
            {
                plans.push(action);
            }
        }
        if harvested && let Ok(updated_pool) = PoolIndex::load(&self.root) {
            report_pool_crates = updated_pool.crate_count();
            report_pool_logical = updated_pool.total_logical_bytes();
        }
        let mut archive_objects_bytes = 0u64;
        let mut pool_objects_bytes = 0u64;
        let mut pool_only_objects_bytes = 0u64;
        for hash in archive_hashes.union(&pool_hashes) {
            if !valid_key(hash) {
                continue;
            }
            let obj_path = self.objects.join(hash);
            let Ok(meta) = obj_path.symlink_metadata() else {
                continue;
            };
            if !is_plain_path(&obj_path, &meta) || !meta.is_file() {
                continue;
            }
            let len = meta.len();
            let in_archive = archive_hashes.contains(hash);
            let in_pool = pool_hashes.contains(hash);
            if in_archive {
                archive_objects_bytes = archive_objects_bytes.saturating_add(len);
            }
            if in_pool {
                pool_objects_bytes = pool_objects_bytes.saturating_add(len);
                if !in_archive {
                    pool_only_objects_bytes = pool_only_objects_bytes.saturating_add(len);
                }
            }
        }
        Ok(json!({
            "root": self.root,
            "policy": self.policy,
            "slots": summary,
            "active_excluded": busy,
            "quarantine_bytes": quarantined,
            "before_bytes": usage,
            "before_disk_bytes": usage_disk,
            "hot_bytes": hot_bytes,
            "hot_disk_bytes": hot_disk_bytes,
            "disk_saved_bytes": disk_saved_bytes,
            "in_place_backend": in_place_backend.as_str(),
            "in_place_supported": in_place_backend.is_supported(),
            "total_logical_bytes": total_logical,
            "saved_bytes": saved_bytes,
            "saved_percent": saved_percent,
            "objects_bytes": stored,
            "archive_objects_bytes": archive_objects_bytes,
            "pool_objects_bytes": pool_objects_bytes,
            "pool_only_objects_bytes": pool_only_objects_bytes,
            "pool_crates": report_pool_crates,
            "pool_logical_bytes": report_pool_logical,
            "free_before_bytes": free,
            "host_free_bytes": host_free,
            "requested_bytes": needed,
            "planned_removal_bytes": reclaimed,
            "free_after_bytes": available_space(&self.root)?,
            "applied": opts.apply,
            "gc_deferred": gc_deferred,
            "actions": plans
        }))
    }

    pub(crate) fn can_pack(&self, size: u64) -> Result<bool> {
        can_pack_at(&self.root, self.policy.host_volume.as_deref(), size)
    }

    pub(crate) fn pack_test(&self, slot: &Path, meta: &Meta, size: u64) -> Result<()> {
        if size > 0
            && self.can_pack(size)?
            && !self
                .inventory_except(Some(slot))?
                .iter()
                .any(|(_, m)| m.running)
        {
            let stats = pack::freeze_slot_filtered(slot, &self.objects, false)?;
            if !stats.replaced_hashes.is_empty() {
                self.prune_unreferenced_objects(
                    slot,
                    stats.replaced_hashes,
                    &slot.join("archive.json"),
                    false,
                )?;
            }
            let _ = self.harvest_slot_to_pool(slot, meta);
        }
        Ok(())
    }

    pub(crate) fn low_free_space(&self) -> bool {
        let Some(min) = self.policy.min_free_space else {
            return false;
        };
        let free = available_space(&self.root).ok();
        let host = self
            .policy
            .host_volume
            .as_ref()
            .and_then(|p| available_space(p).ok());
        free.is_some_and(|f| f < min) || host.is_some_and(|f| f < min)
    }

    pub(crate) fn maintain(&self, protected: Option<&Path>, completed: bool) -> Result<()> {
        if !self.policy.enabled {
            return Ok(());
        }
        let result = self.collect(CollectOpts {
            apply: true,
            pack_days: self.policy.cold_days,
            prune: true,
            protected,
            ..Default::default()
        })?;
        let mut remaining = result["requested_bytes"]
            .as_u64()
            .unwrap_or_default()
            .saturating_sub(result["planned_removal_bytes"].as_u64().unwrap_or_default());
        if completed
            && remaining > 0
            && let Some(path) = protected
            && is_plain_dir(path)
            && let Ok(Some(_slot_lock)) = try_open_lock_exclusive(&path.join("lease.lock"))
            && read_json::<Meta>(&path.join("meta.json")).is_ok_and(|m| !m.running)
        {
            let mut removed_inc = false;
            for inc in incremental(&path.join("target"))? {
                let bytes = pack::size(&inc)?;
                remove_dir_all_safe(&inc)?;
                removed_inc = true;
                remaining = remaining.saturating_sub(bytes);
                if remaining == 0 {
                    break;
                }
            }
            if removed_inc {
                refresh_slot_bytes(path);
            }
        }
        if remaining > 0 {
            eprintln!("dyrust: budget cannot be met with idle targets alone");
        }
        let gc_deferred = result["gc_deferred"] == true;
        if let Ok(rows) = self.inventories() {
            let idle_slots: Vec<PathBuf> = rows
                .into_iter()
                .filter(|(p, m)| !m.running && Some(p.as_path()) != protected)
                .map(|(p, _)| p)
                .collect();
            if idle_slots.len() >= 2 {
                let _ = hot::dedup_live_slots(&idle_slots, &self.root.join(".dyrust-hot.lock"));
            }
        }
        if completed && !(gc_deferred && remaining > 0) {
            write_json(&self.root.join("last-auto.json"), &now_secs())?;
        }
        Ok(())
    }
}

pub(crate) fn incremental(target: &Path) -> Result<Vec<PathBuf>> {
    let mut dirs = Vec::new();
    for (bucket, root, files_only) in pack::discover_live_buckets(target)? {
        if files_only || bucket == pack::ROOT_BUCKET || bucket == "doc" || bucket.ends_with("/doc")
        {
            continue;
        }
        let candidate = root.join("incremental");
        if is_plain_dir(&candidate) {
            dirs.push(candidate);
        }
    }
    Ok(dirs)
}

pub(crate) fn remove_orphan_object(
    path: &Path,
    apply: bool,
    plans: &mut Vec<Value>,
) -> Result<u64> {
    if !path.try_exists()? {
        return Ok(0);
    }
    let bytes = ensure_regular(path)?.len();
    if apply {
        fs::remove_file(path)?;
    }
    plans.push(json!({"action": "orphan", "path": path, "bytes": bytes}));
    Ok(bytes)
}

pub(crate) fn remove_slot(slot: &Path) -> Result<()> {
    ensure_dir(slot)?;
    pack::walk(slot, |_, _| Ok(()))?;
    let parent = slot.parent().context("missing slots parent")?;
    let trash = slot_staging_dir(parent)?;
    let moved = trash.path().join("slot");
    pack::publish_directory(slot, &moved)?;
    remove_dir_all_safe(&moved)?;
    Ok(())
}

fn spawn_self_detached(args: &[&str]) -> Result<u32> {
    let exe = std::env::current_exe()?;
    ensure_regular(&exe)?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args);
    spawn_detached(&mut cmd)
}

pub(crate) fn prune_candidates_detached(
    root: &Path,
    objects: &Path,
    gc_lock: &Path,
    store_lock: &Path,
    slot: &Path,
    mut candidates: HashSet<String>,
) {
    if candidates.is_empty() {
        return;
    }
    let Ok(Some(_gc)) = try_open_lock_exclusive(gc_lock) else {
        return;
    };
    let Ok(Some(_store)) = try_open_lock_exclusive(store_lock) else {
        return;
    };
    let archive_path = slot.join("archive.json");
    match archive_path.try_exists() {
        Ok(true) => {
            let Ok(archive) = SlotArchive::read(slot) else {
                return;
            };
            for hash in archive.all_hashes() {
                candidates.remove(&hash);
            }
        }
        Ok(false) => {}
        Err(_) => return,
    }
    let slots_dir = root.join("slots");
    let Ok(entries) = fs::read_dir(&slots_dir) else {
        return;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return;
        };
        let other = entry.path();
        if other == slot {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return;
        };
        if !valid_key(name_str) && !name_str.starts_with(SLOT_STAGING) {
            continue;
        }
        let other_archive = other.join("archive.json");
        match other_archive.try_exists() {
            Ok(true) => {
                let Ok(archive) = SlotArchive::read(&other) else {
                    return;
                };
                for hash in archive.all_hashes() {
                    candidates.remove(&hash);
                }
            }
            Ok(false) => {}
            Err(_) => return,
        }
    }
    let Ok(pool) = PoolIndex::load(root) else {
        return;
    };
    for hash in pool.all_hashes() {
        candidates.remove(&hash);
    }
    let mut to_remove: Vec<PathBuf> = candidates
        .into_iter()
        .filter(|hash| valid_key(hash))
        .map(|hash| objects.join(hash))
        .collect();
    let _ = pack::parallel(&mut to_remove, pack::jobs(), |path| {
        if ensure_regular(path).is_ok() {
            let _ = fs::remove_file(path);
        }
        Ok(())
    });
}

fn canonical_target_if_plain(raw: &str) -> Option<PathBuf> {
    let path = PathBuf::from(raw);
    if !path.is_absolute() || !is_plain_dir(&path) {
        return None;
    }
    path.canonicalize().ok()
}

fn collect_safe_final_target_dirs<'a>(
    store_root: &Path,
    candidates: impl IntoIterator<Item = (&'a Path, &'a Meta, bool)>,
    busy_targets: &HashSet<PathBuf>,
    min_age_days: u64,
    only_slot: Option<&str>,
) -> Vec<PathBuf> {
    let store_canon = store_root
        .canonicalize()
        .unwrap_or_else(|_| store_root.to_owned());
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (slot_path, meta, orphaned) in candidates {
        if orphaned {
            continue;
        }
        if let Some(only) = only_slot
            && slot_path.file_name().and_then(|s| s.to_str()) != Some(only)
        {
            continue;
        }
        if !meta.expired(Some(min_age_days)) {
            continue;
        }
        let Some(td_canon) = canonical_target_if_plain(&meta.target_dir) else {
            continue;
        };
        if td_canon.starts_with(&store_canon)
            || store_canon.starts_with(&td_canon)
            || busy_targets.contains(&td_canon)
            || !layout::is_cargo_target_dir(&td_canon)
            || adopt::target_is_locked_tolerant(&td_canon).unwrap_or(true)
        {
            continue;
        }
        if seen.insert(td_canon.clone()) {
            out.push(PathBuf::from(&meta.target_dir));
        }
    }
    out
}

pub(crate) fn spawn_background_slot_pack(slot_id: &str, in_place: bool) -> Result<u32> {
    let mut args = vec!["pack", "--apply", "--if-enabled", "--min-age-days", "0"];
    if in_place {
        args.push("--in-place");
        args.push("--include-target");
    } else {
        args.push("--archive");
    }
    args.push("--slot-id");
    args.push(slot_id);
    spawn_self_detached(&args)
}

pub(crate) fn spawn_background_maintain(protect_slot: Option<&str>) -> Result<u32> {
    let mut args = vec!["prune", "--apply", "--if-enabled"];
    if let Some(id) = protect_slot {
        args.push("--protect-slot");
        args.push(id);
    }
    spawn_self_detached(&args)
}

fn can_pack_at(root: &Path, host_volume: Option<&Path>, size: u64) -> Result<bool> {
    let host = host_volume
        .map(available_space)
        .transpose()?
        .unwrap_or(u64::MAX);
    Ok(available_space(root)?.min(host) >= estimated_pack_bytes(size))
}

struct PackUnlockedOpts<'a> {
    gc_lock_path: &'a Path,
    min_age_days: u64,
    cold_only: bool,
    in_place: bool,
    in_place_fast: bool,
    include_target: bool,
    include_cargo_home: bool,
    only_slot: Option<&'a str>,
    skip_slot: Option<&'a str>,
    host_volume_override: Option<PathBuf>,
    pool_max_size_override: Option<u64>,
    require_enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ResolvedPackMode {
    cold_only: bool,
    in_place: bool,
    in_place_fast: bool,
    include_target: bool,
    include_cargo_home: bool,
}

fn resolve_pack_mode(
    root: &Path,
    archive: bool,
    cold_only: bool,
    in_place: bool,
    in_place_fast: bool,
    include_target: bool,
) -> ResolvedPackMode {
    if archive {
        ResolvedPackMode {
            cold_only: false,
            in_place: false,
            in_place_fast: false,
            include_target: false,
            include_cargo_home: false,
        }
    } else if cold_only {
        ResolvedPackMode {
            cold_only: true,
            in_place: false,
            in_place_fast: false,
            include_target: false,
            include_cargo_home: false,
        }
    } else if in_place {
        ResolvedPackMode {
            cold_only: false,
            in_place: true,
            in_place_fast,
            include_target,
            include_cargo_home: false,
        }
    } else if os_compress::detect_backend(root).is_supported() {
        ResolvedPackMode {
            cold_only: false,
            in_place: true,
            in_place_fast: false,
            include_target: true,
            include_cargo_home: true,
        }
    } else {
        ResolvedPackMode {
            cold_only: false,
            in_place: false,
            in_place_fast: false,
            include_target: false,
            include_cargo_home: false,
        }
    }
}

struct PackApplyOpts<'a> {
    min_age_days: u64,
    archive: bool,
    cold_only: bool,
    in_place: bool,
    in_place_fast: bool,
    include_target: bool,
    only_slot: Option<&'a str>,
    require_enabled: bool,
}

struct FinalTargetCompressCtx<'a> {
    td: &'a Path,
    in_place_fast: bool,
    min_age_days: u64,
    protected: Option<&'a Path>,
    skip_slot: Option<&'a str>,
}

fn lock_and_compress_final_target(
    ctx: FinalTargetCompressCtx<'_>,
    fetch_inventories: impl FnOnce() -> Result<Option<Vec<(PathBuf, Meta)>>>,
) -> Result<Option<Value>> {
    if !is_plain_dir(ctx.td) {
        return Ok(None);
    }
    let Some(_cargo_locks) = adopt::lock_target_for_in_place(ctx.td)? else {
        return Ok(None);
    };
    let Some(td_canon) = canonical_target_if_plain(&ctx.td.to_string_lossy()) else {
        return Ok(None);
    };
    let Some(latest) = fetch_inventories()? else {
        return Ok(None);
    };
    let mut matching_slots = Vec::new();
    for (p, m) in latest {
        if canonical_target_if_plain(&m.target_dir).as_ref() != Some(&td_canon) {
            continue;
        }
        let slot_name = p.file_name().and_then(|s| s.to_str());
        if m.running
            || is_lock_held(&p.join("lease.lock"))
            || Some(p.as_path()) == ctx.protected
            || (ctx.skip_slot.is_some() && slot_name == ctx.skip_slot)
            || (ctx.min_age_days > 0
                && !project_missing(&m.project)
                && !m.expired(Some(ctx.min_age_days)))
        {
            return Ok(None);
        }
        matching_slots.push(p);
    }
    let mut lease_guards = Vec::with_capacity(matching_slots.len());
    let mut extra_targets = Vec::new();
    for slot_path in matching_slots {
        let guard = match try_open_lock_exclusive(&slot_path.join("lease.lock")) {
            Ok(Some(g)) => g,
            Ok(None) => return Ok(None),
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        };
        let Ok(cur) = read_json::<Meta>(&slot_path.join("meta.json")) else {
            return Ok(None);
        };
        let age_ok = ctx.min_age_days == 0
            || project_missing(&cur.project)
            || cur.expired(Some(ctx.min_age_days));
        if cur.running
            || canonical_target_if_plain(&cur.target_dir).as_ref() != Some(&td_canon)
            || !age_ok
        {
            return Ok(None);
        }
        let slot_target = slot_path.join("target");
        if is_plain_dir(&slot_target) {
            extra_targets.push(slot_target);
        }
        lease_guards.push(guard);
    }
    let td_backend = os_compress::detect_backend_with_mode(ctx.td, ctx.in_place_fast);
    let bytes = os_compress::tree_logical_bytes(ctx.td);
    if bytes == 0 {
        return Ok(None);
    }
    if !td_backend.is_supported() {
        return Ok(Some(json!({
            "action": "skip_unsupported_in_place",
            "scope": "target",
            "path": ctx.td,
            "bytes": bytes,
        })));
    }
    let extra_refs: Vec<&Path> = extra_targets.iter().map(PathBuf::as_path).collect();
    let st = os_compress::compress_tree_in_place_with_extra_roots(ctx.td, &extra_refs, td_backend)?;
    drop(lease_guards);
    drop(_cargo_locks);
    Ok(Some(json!({
        "action": "compress_in_place",
        "scope": "target",
        "path": ctx.td,
        "bytes": bytes,
        "disk_before_bytes": st.before_disk_bytes,
        "disk_after_bytes": st.after_disk_bytes,
        "files_compressed": st.files_compressed,
    })))
}

fn compress_shared_slots_in_place(
    root: &Path,
    candidate_slots: &[PathBuf],
    primary_slots: &HashSet<PathBuf>,
    backend: os_compress::CompressionBackend,
) -> Result<Option<Value>> {
    if !backend.is_supported() || primary_slots.is_empty() || candidate_slots.len() < 2 {
        return Ok(None);
    }
    let mut lease_guards = Vec::with_capacity(candidate_slots.len());
    let mut primary_roots = Vec::new();
    let mut witness_roots = Vec::new();
    for slot_path in candidate_slots {
        if !is_plain_dir(slot_path) {
            continue;
        }
        let guard = match try_open_lock_exclusive(&slot_path.join("lease.lock")) {
            Ok(Some(g)) => g,
            Ok(None) => continue,
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        };
        let Ok(cur) = read_json::<Meta>(&slot_path.join("meta.json")) else {
            continue;
        };
        if cur.running {
            continue;
        }
        let target = slot_path.join("target");
        if !is_plain_dir(&target) {
            continue;
        }
        if primary_slots.contains(slot_path) {
            primary_roots.push(target);
        } else {
            witness_roots.push(target);
        }
        lease_guards.push(guard);
    }
    if primary_roots.is_empty() || primary_roots.len() + witness_roots.len() < 2 {
        return Ok(None);
    }
    let primary_refs: Vec<&Path> = primary_roots.iter().map(PathBuf::as_path).collect();
    let witness_refs: Vec<&Path> = witness_roots.iter().map(PathBuf::as_path).collect();
    let st = os_compress::compress_shared_trees_in_place(&primary_refs, &witness_refs, backend)?;
    drop(lease_guards);
    if st.files_compressed == 0 {
        return Ok(None);
    }
    Ok(Some(json!({
        "action": "compress_in_place",
        "scope": "shared",
        "path": root.join("slots"),
        "bytes": st.before_disk_bytes,
        "disk_before_bytes": st.before_disk_bytes,
        "disk_after_bytes": st.after_disk_bytes,
        "files_compressed": st.files_compressed,
    })))
}

struct PackUnlockedOutcome {
    plans: Vec<Value>,
    harvested: bool,
}

fn pack_slots_unlocked(opts: PackUnlockedOpts<'_>) -> Result<PackUnlockedOutcome> {
    let gc_shared = open_lock_shared(opts.gc_lock_path)?;
    let mut store = Store::open()?;
    store.apply_default_policy();
    if opts.require_enabled && !store.policy.enabled {
        return Ok(PackUnlockedOutcome {
            plans: Vec::new(),
            harvested: false,
        });
    }
    let root = store.root.clone();
    let objects = store.objects.clone();
    let store_lock = store.store_lock.clone();
    let host_volume = opts
        .host_volume_override
        .or_else(|| store.policy.host_volume.clone());
    let mut plans = Vec::new();
    let mut candidates = Vec::new();
    let rows = store.inventories()?;
    let excluded_targets: HashSet<PathBuf> = rows
        .iter()
        .filter(|(p, m)| {
            let slot_name = p.file_name().and_then(|s| s.to_str());
            m.running
                || is_lock_held(&p.join("lease.lock"))
                || (opts.skip_slot.is_some() && slot_name == opts.skip_slot)
                || (opts.min_age_days > 0
                    && !project_missing(&m.project)
                    && !m.expired(Some(opts.min_age_days)))
        })
        .filter_map(|(_, m)| canonical_target_if_plain(&m.target_dir))
        .collect();
    let final_targets = if opts.in_place && opts.include_target {
        collect_safe_final_target_dirs(
            &root,
            rows.iter()
                .filter(|(p, m)| !m.running && !is_lock_held(&p.join("lease.lock")))
                .map(|(p, m)| (p.as_path(), m, project_missing(&m.project))),
            &excluded_targets,
            opts.min_age_days,
            opts.only_slot,
        )
    } else {
        Vec::new()
    };
    let in_place_backend = os_compress::detect_backend_with_mode(&root, opts.in_place_fast);
    for (slot_path, meta) in rows {
        let slot_name = slot_path.file_name().and_then(|s| s.to_str());
        if let Some(only) = opts.only_slot
            && slot_name != Some(only)
        {
            continue;
        }
        if let Some(skip) = opts.skip_slot
            && slot_name == Some(skip)
        {
            continue;
        }
        if meta.running
            || is_lock_held(&slot_path.join("lease.lock"))
            || !meta.expired(Some(opts.min_age_days))
        {
            continue;
        }
        let archive = if slot_path.join("archive.json").try_exists()? {
            SlotArchive::read(&slot_path).ok()
        } else {
            None
        };
        let target_bytes = if opts.in_place {
            pack::size(&slot_path.join("target"))?
        } else if opts.cold_only {
            pack::cold_size(
                &slot_path.join("target"),
                archive.as_ref().map(|a| &a.buckets),
            )?
        } else {
            pack::size(&slot_path.join("target"))?
        };
        if target_bytes == 0 {
            continue;
        }
        if opts.in_place {
            if !in_place_backend.is_supported() {
                plans.push(json!({
                    "action": "skip_unsupported_in_place",
                    "path": slot_path,
                    "bytes": target_bytes,
                }));
                continue;
            }
            candidates.push(slot_path);
            continue;
        }
        if !can_pack_at(&root, host_volume.as_deref(), target_bytes)? {
            plans.push(json!({"action": "skip_low_space", "path": slot_path}));
            continue;
        }
        candidates.push(slot_path);
    }
    drop(store);

    let mut replaced_by_slot: Vec<(PathBuf, HashSet<String>)> = Vec::new();
    let mut shared_primary_slots = HashSet::<PathBuf>::new();
    let mut harvested = false;
    for slot_path in candidates {
        if !is_plain_dir(&slot_path) {
            continue;
        }
        let lease_lock = match try_open_lock_exclusive(&slot_path.join("lease.lock")) {
            Ok(Some(guard)) => guard,
            Ok(None) => continue,
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        };
        let meta_path = slot_path.join("meta.json");
        let Ok(mut current_meta) = read_json::<Meta>(&meta_path) else {
            continue;
        };
        if current_meta.running || !current_meta.expired(Some(opts.min_age_days)) {
            continue;
        }
        let existing_archive = if slot_path.join("archive.json").try_exists()? {
            SlotArchive::read(&slot_path).ok()
        } else {
            None
        };
        let actual_bytes = if opts.in_place {
            pack::size(&slot_path.join("target"))?
        } else if opts.cold_only {
            pack::cold_size(
                &slot_path.join("target"),
                existing_archive.as_ref().map(|a| &a.buckets),
            )?
        } else {
            pack::size(&slot_path.join("target"))?
        };
        if actual_bytes == 0 {
            continue;
        }
        if opts.in_place {
            let st =
                os_compress::compress_tree_in_place(&slot_path.join("target"), in_place_backend)?;
            drop(lease_lock);
            if st.skipped_external_links > 0 {
                shared_primary_slots.insert(slot_path.clone());
            }
            plans.push(json!({
                "action": "compress_in_place",
                "path": slot_path,
                "bytes": actual_bytes,
                "disk_before_bytes": st.before_disk_bytes,
                "disk_after_bytes": st.after_disk_bytes,
                "files_compressed": st.files_compressed,
            }));
            continue;
        }
        if !can_pack_at(&root, host_volume.as_deref(), actual_bytes)? {
            plans.push(json!({"action": "skip_low_space", "path": slot_path}));
            continue;
        }
        let stats = pack::freeze_slot_filtered(&slot_path, &objects, opts.cold_only)?;
        let remaining_bytes = pack::size(&slot_path.join("target")).unwrap_or(0);
        if opts.cold_only
            && in_place_backend.is_supported()
            && remaining_bytes > 0
            && let Ok(st) =
                os_compress::compress_tree_in_place(&slot_path.join("target"), in_place_backend)
            && st.files_compressed > 0
        {
            plans.push(json!({
                "action": "compress_in_place",
                "path": slot_path,
                "bytes": remaining_bytes,
                "disk_before_bytes": st.before_disk_bytes,
                "disk_after_bytes": st.after_disk_bytes,
                "files_compressed": st.files_compressed,
            }));
        }
        current_meta.bytes = remaining_bytes;
        let _ = write_json(&meta_path, &current_meta);
        let archive_for_pool = if !opts.cold_only
            && !current_meta.workspace_members.is_empty()
            && slot_path.join("archive.json").try_exists()?
        {
            SlotArchive::read(&slot_path).ok()
        } else {
            None
        };
        drop(lease_lock);

        plans.push(json!({"action": "pack", "path": slot_path, "bytes": actual_bytes}));
        if !stats.replaced_hashes.is_empty() {
            replaced_by_slot.push((slot_path.clone(), stats.replaced_hashes));
        }
        if let Some(archive) = archive_for_pool {
            let mut store = Store::open()?;
            store.apply_default_policy();
            if opts.require_enabled && !store.policy.enabled {
                break;
            }
            if let Some(cap) = opts.pool_max_size_override {
                store.policy.pool_max_size = Some(cap);
            }
            if matches!(
                store.harvest_archive_to_pool(&archive, &current_meta),
                Ok(true)
            ) {
                harvested = true;
            }
        }
    }
    let should_dedup_live =
        opts.only_slot.is_none() && (opts.in_place || opts.cold_only || opts.min_age_days > 0);
    if should_dedup_live
        && !(opts.require_enabled && is_policy_disabled_readonly().unwrap_or(false))
    {
        let idle_slots: Vec<PathBuf> = Store::open()
            .ok()
            .and_then(|mut s| {
                s.apply_default_policy();
                if opts.require_enabled && !s.policy.enabled {
                    return None;
                }
                s.inventories().ok().map(|list| {
                    list.into_iter()
                        .filter(|(p, m)| {
                            let slot_name = p.file_name().and_then(|n| n.to_str());
                            !m.running && opts.skip_slot.is_none_or(|s| slot_name != Some(s))
                        })
                        .map(|(p, _)| p)
                        .collect()
                })
            })
            .unwrap_or_default();
        if idle_slots.len() >= 2
            && let Ok((dedup_stats, touched_slots)) =
                hot::dedup_live_slots(&idle_slots, &root.join(".dyrust-hot.lock"))
        {
            if dedup_stats.files_deduplicated > 0 {
                plans.push(json!({
                    "action": "dedup_live",
                    "path": root.join("slots"),
                    "files_deduplicated": dedup_stats.files_deduplicated,
                    "reflinked": dedup_stats.reflinked,
                    "hardlinked": dedup_stats.hardlinked,
                    "bytes": dedup_stats.saved_bytes,
                }));
            }
            if opts.in_place && in_place_backend.is_supported() && dedup_stats.hardlinked > 0 {
                shared_primary_slots.extend(touched_slots);
            }
        }
    }
    if opts.in_place
        && in_place_backend.is_supported()
        && !shared_primary_slots.is_empty()
        && !(opts.require_enabled && is_policy_disabled_readonly().unwrap_or(false))
    {
        let idle_slots: Vec<PathBuf> = Store::open()
            .ok()
            .and_then(|mut s| {
                s.apply_default_policy();
                if opts.require_enabled && !s.policy.enabled {
                    return None;
                }
                s.inventories().ok().map(|list| {
                    list.into_iter()
                        .filter(|(p, m)| {
                            let slot_name = p.file_name().and_then(|n| n.to_str());
                            !m.running && opts.skip_slot.is_none_or(|s| slot_name != Some(s))
                        })
                        .map(|(p, _)| p)
                        .collect()
                })
            })
            .unwrap_or_default();
        if let Some(action) = compress_shared_slots_in_place(
            &root,
            &idle_slots,
            &shared_primary_slots,
            in_place_backend,
        )? {
            plans.push(action);
        }
    }
    let hot_dir = root.join("hot");
    if hot_dir.try_exists()?
        && !(opts.require_enabled && is_policy_disabled_readonly().unwrap_or(false))
    {
        let hot_backend = os_compress::detect_backend_with_mode(&hot_dir, opts.in_place_fast);
        if hot_backend.is_supported()
            && let Ok(st) = hot::compress_idle_entries(
                &hot_dir,
                &objects,
                &root.join(".dyrust-hot.lock"),
                &store_lock,
                hot_backend,
            )
            && st.files_compressed > 0
        {
            plans.push(json!({
                "action": "compress_in_place",
                "scope": "hot",
                "path": hot_dir,
                "bytes": st.before_disk_bytes,
                "disk_before_bytes": st.before_disk_bytes,
                "disk_after_bytes": st.after_disk_bytes,
                "files_compressed": st.files_compressed,
            }));
        }
    }
    for td in final_targets {
        if let Some(action) = lock_and_compress_final_target(
            FinalTargetCompressCtx {
                td: &td,
                in_place_fast: opts.in_place_fast,
                min_age_days: opts.min_age_days,
                protected: None,
                skip_slot: opts.skip_slot,
            },
            || {
                let Ok(mut s) = Store::open() else {
                    return Ok(None);
                };
                s.apply_default_policy();
                if opts.require_enabled && !s.policy.enabled {
                    return Ok(None);
                }
                Ok(s.inventories().ok())
            },
        )? {
            plans.push(action);
        }
    }
    if opts.in_place
        && opts.include_cargo_home
        && opts.only_slot.is_none()
        && !(opts.require_enabled && is_policy_disabled_readonly().unwrap_or(false))
        && let Some(action) = cargo_home::compress_cache(true, opts.in_place_fast)?
    {
        plans.push(action);
    }
    drop(gc_shared);

    if !replaced_by_slot.is_empty() {
        let store = Store::open()?;
        for (slot_path, hashes) in replaced_by_slot {
            let _ = store.prune_unreferenced_objects(
                &slot_path,
                hashes,
                &slot_path.join("archive.json"),
                false,
            );
        }
    }
    Ok(PackUnlockedOutcome { plans, harvested })
}

fn execute_pack_apply(opts: PackApplyOpts<'_>) -> Result<(PathBuf, Value)> {
    let init = Store::open()?;
    let gc_lock_path = init.gc_lock.clone();
    let root = init.root.clone();
    drop(init);

    let mode = resolve_pack_mode(
        &root,
        opts.archive,
        opts.cold_only,
        opts.in_place,
        opts.in_place_fast,
        opts.include_target,
    );
    let outcome = pack_slots_unlocked(PackUnlockedOpts {
        gc_lock_path: &gc_lock_path,
        min_age_days: opts.min_age_days,
        cold_only: mode.cold_only,
        in_place: mode.in_place,
        in_place_fast: mode.in_place_fast,
        include_target: mode.include_target,
        include_cargo_home: mode.include_cargo_home,
        only_slot: opts.only_slot,
        skip_slot: None,
        host_volume_override: None,
        pool_max_size_override: None,
        require_enabled: opts.require_enabled,
    })?;
    let mut after = Store::open()?;
    after.apply_default_policy();
    let mut report = after.collect(CollectOpts {
        in_place_fast: mode.in_place_fast,
        ..Default::default()
    })?;
    report["applied"] = json!(true);
    report["actions"] = json!(outcome.plans);
    Ok((root, report))
}

fn merge_cargo_cache_report(report: &mut Value, cache: Value) {
    let extra = cache["planned_removal_bytes"].as_u64().unwrap_or(0);
    report["planned_removal_bytes"] = json!(
        report["planned_removal_bytes"]
            .as_u64()
            .unwrap_or(0)
            .saturating_add(extra)
    );
    if let (Some(actions), Some(cache_actions)) = (
        report["actions"].as_array_mut(),
        cache["actions"].as_array(),
    ) {
        actions.extend(cache_actions.iter().cloned());
    }
    report["cargo_cache"] = cache;
}

pub(crate) fn reclaim_orphans_and_expired_incrementals() -> Result<Vec<Value>> {
    if uninitialized_root()?.is_some() {
        return Ok(Vec::new());
    }
    let init = Store::open()?;
    let gc_path = init.gc_lock.clone();
    drop(init);
    let _gc_guard = open_lock(&gc_path)?;
    let mut store = Store::open()?;
    store.apply_default_policy();

    let slots = store.inventories()?;
    let mut refs = BTreeMap::<String, usize>::new();
    let pool = PoolIndex::load(&store.root).unwrap_or_default();
    for item in pool.profiles.values().flat_map(BTreeMap::values) {
        for e in item.entries.values().filter(|e| !e.hash.is_empty()) {
            *refs.entry(e.hash.clone()).or_default() += 1;
        }
    }
    let mut live_ids = HashSet::<scan::Id>::new();
    let mut live_inode_refs = HashMap::<scan::Id, (u64, usize)>::new();
    let mut idle: Vec<IdleSlot<'_>> = Vec::new();
    for (path, meta) in &slots {
        let has_archive = path.join("archive.json").try_exists()?;
        let archive = if has_archive {
            Some(SlotArchive::read(path)?)
        } else {
            None
        };
        for item in archive
            .iter()
            .flat_map(|a| a.buckets.values())
            .flat_map(|b| b.entries.values())
            .filter(|e| !e.hash.is_empty())
        {
            *refs.entry(item.hash.clone()).or_default() += 1;
        }
        let slot_busy = meta.running || is_lock_held(&path.join("lease.lock"));
        if slot_busy {
            continue;
        }
        let size_report = pack::size_pair_with_inodes(&path.join("target"), &mut live_ids)?;
        for (id, len) in &size_report.inodes {
            #[cfg(not(any(unix, windows)))]
            let key = id.clone();
            #[cfg(any(unix, windows))]
            let key = *id;
            let entry = live_inode_refs.entry(key).or_insert((*len, 0));
            entry.1 += 1;
        }
        let unpacked_bytes = size_report.slot_logical;
        let archived = has_archive && unpacked_bytes == 0;
        let orphaned = project_missing(&meta.project);
        idle.push(IdleSlot {
            path,
            meta,
            size: unpacked_bytes,
            archived,
            orphaned,
            archive,
            inodes: size_report.inodes,
        });
    }

    let mut plans = Vec::new();
    let mut removed = HashSet::new();
    for slot in &idle {
        if !slot.orphaned {
            continue;
        }
        let mut state = EvictState {
            apply: true,
            apply_objects: true,
            refs: &mut refs,
            live_inode_refs: &mut live_inode_refs,
            plans: &mut plans,
        };
        let _ = store.evict_slot(slot, "evict_orphan", &mut state)?;
        removed.insert(slot.path);
    }
    for slot in &mut idle {
        if removed.contains(slot.path) || !slot.meta.expired(store.policy.incremental_days) {
            continue;
        }
        if !slot.archived {
            let target = slot.path.join("target");
            let mut removed_inc = false;
            for path in incremental(&target)? {
                let mut inc_seen = HashSet::new();
                let inc_report = pack::size_pair_with_inodes(&path, &mut inc_seen)?;
                if inc_report.slot_logical == 0 {
                    continue;
                }
                plans.push(json!({
                    "action": "incremental",
                    "path": path,
                    "bytes": inc_report.slot_logical,
                }));
                remove_dir_all_safe(&path)?;
                removed_inc = true;
            }
            if removed_inc {
                refresh_slot_bytes(slot.path);
            }
        }
        let _ = store.prune_archived_incrementals(slot, true, true, &mut refs, &mut plans)?;
    }
    for item in fs::read_dir(&store.objects)? {
        let path = item?.path();
        if let Some(k) = path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| valid_key(s))
            && !refs.contains_key(k)
        {
            let _ = remove_orphan_object(&path, true, &mut plans)?;
        }
    }
    Ok(plans)
}

pub(crate) fn apply_doctor_optimizations() -> Result<Vec<Value>> {
    let mut actions = Vec::new();
    let disabled = is_policy_disabled_readonly()?;
    if !disabled {
        let mut store = Store::open()?;
        store.apply_default_policy();
        if !store.policy.background_pack && !store.policy.background_pack_in_place {
            let empty_limits = crate::Limits {
                max_size: None,
                min_free_space: None,
                inactive_days: None,
                incremental_days: None,
                cold_days: None,
                host_volume: None,
                pool_max_size: None,
                hot_max_size: None,
            };
            apply_policy_limits(
                &mut store.policy,
                store.configured,
                empty_limits,
                Some(BackgroundPackMode::InPlace),
            )?;
            write_json_atomic(&store.root.join("policy.json"), &store.policy, true)?;
            actions.push(json!({
                "action": "enable_background_policy",
                "mode": "in_place",
                "path": store.root.join("policy.json"),
            }));
        }
    }
    actions.extend(reclaim_orphans_and_expired_incrementals()?);
    if uninitialized_root()?.is_none() {
        let init = Store::open()?;
        let root = init.root.clone();
        let gc_lock_path = init.gc_lock.clone();
        let backend = os_compress::detect_backend(&root);
        if backend.is_supported() {
            drop(init);
            let outcome = pack_slots_unlocked(PackUnlockedOpts {
                gc_lock_path: &gc_lock_path,
                min_age_days: 0,
                cold_only: false,
                in_place: true,
                in_place_fast: false,
                include_target: true,
                include_cargo_home: true,
                only_slot: None,
                skip_slot: None,
                host_volume_override: None,
                pool_max_size_override: None,
                require_enabled: true,
            })?;
            actions.extend(outcome.plans);
        } else if !disabled {
            let idle_slots: Vec<PathBuf> = init
                .inventories()?
                .into_iter()
                .filter(|(_, m)| !m.running)
                .map(|(p, _)| p)
                .collect();
            drop(init);
            if idle_slots.len() >= 2
                && let Ok((dedup_stats, _)) =
                    hot::dedup_live_slots(&idle_slots, &root.join(".dyrust-hot.lock"))
                && dedup_stats.files_deduplicated > 0
            {
                actions.push(json!({
                    "action": "dedup_live",
                    "path": root.join("slots"),
                    "files_deduplicated": dedup_stats.files_deduplicated,
                    "reflinked": dedup_stats.reflinked,
                    "hardlinked": dedup_stats.hardlinked,
                    "bytes": dedup_stats.saved_bytes,
                }));
            }
        }
    } else if let Some(home) = cargo_home::cargo_home_dir()
        && os_compress::detect_backend(&home).is_supported()
        && let Some(action) = cargo_home::compress_cache(true, false)?
    {
        actions.push(action);
    }
    Ok(actions)
}

pub(crate) fn execute(command: CommandKind) -> Result<i32> {
    if let CommandKind::Prune {
        storage_dir: Some(dir),
        ..
    } = &command
    {
        ensure!(dir.is_absolute(), "DYRUST_STORAGE_DIR must be absolute");
        let _ = STORAGE_DIR_OVERRIDE.set(dir.clone());
    }
    if let CommandKind::Pack {
        if_enabled: true,
        json,
        ..
    } = &command
        && (!settings::Settings::load()?.enabled
            || uninitialized_root()?.is_some()
            || is_policy_disabled_readonly()?)
    {
        if *json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"skipped": true}))?
            );
        }
        return Ok(0);
    }
    if let CommandKind::Pack {
        apply: true,
        min_age_days,
        archive,
        cold_only,
        in_place,
        in_place_fast,
        include_target,
        background: true,
        slot_id,
        if_enabled,
        json,
        ..
    } = &command
    {
        let root = storage_base()?.join("managed-v1");
        let mode = resolve_pack_mode(
            &root,
            *archive,
            *cold_only,
            *in_place,
            *in_place_fast,
            *include_target,
        );
        let age = min_age_days.to_string();
        let mut args = vec!["pack", "--apply", "--min-age-days", &age];
        if *if_enabled {
            args.push("--if-enabled");
        }
        if *archive {
            args.push("--archive");
        }
        if *cold_only {
            args.push("--cold-only");
        }
        if *in_place {
            args.push("--in-place");
        }
        if *in_place_fast {
            args.push("--in-place-fast");
        }
        if *include_target {
            args.push("--include-target");
        }
        if let Some(id) = slot_id {
            args.push("--slot-id");
            args.push(id);
        }
        let pid = spawn_self_detached(&args)?;
        if *json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "background": true,
                    "pid": pid,
                    "applied": false,
                    "archive": archive,
                    "cold_only": mode.cold_only,
                    "in_place": mode.in_place,
                    "in_place_fast": mode.in_place_fast,
                    "include_target": mode.include_target,
                    "slot_id": slot_id,
                }))?
            );
        } else {
            println!("Started background pack (pid {pid})");
        }
        return Ok(0);
    }
    if let CommandKind::Prune {
        if_enabled: true,
        json,
        ..
    } = &command
        && (!settings::Settings::load()?.enabled
            || uninitialized_root()?.is_some()
            || is_policy_disabled_readonly()?)
    {
        if *json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"skipped": true}))?
            );
        }
        return Ok(0);
    }
    if let CommandKind::Prune {
        limits,
        cargo_cache: true,
        all: false,
        if_enabled: false,
        apply,
        json,
        ..
    } = &command
        && !limits.any_limit_set()
    {
        let cache = cargo_home::prune_cache(*apply)?;
        if *json {
            println!("{}", serde_json::to_string_pretty(&cache)?);
        } else {
            print!("{}", display::render_cargo_cache_prune(&cache));
        }
        return Ok(0);
    }
    if let CommandKind::Policy {
        limits,
        background: false,
        sync: false,
        background_pack: false,
        background_pack_in_place: false,
        disable: false,
        reset: false,
        json,
    } = &command
        && !limits.any_limit_set()
        && let Some(root) = uninitialized_root()?
    {
        let policy = Policy::built_in_defaults();
        let report = json!({ "root": root, "policy": policy, "exists": false });
        if *json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print!("{}", display::render(ReportKind::Policy, &root, &report));
        }
        return Ok(0);
    }
    if let CommandKind::Pack {
        apply: true,
        min_age_days,
        archive,
        cold_only,
        in_place,
        in_place_fast,
        include_target,
        background: false,
        slot_id,
        if_enabled,
        json,
        ..
    } = &command
    {
        let (root, report) = execute_pack_apply(PackApplyOpts {
            min_age_days: *min_age_days,
            archive: *archive,
            cold_only: *cold_only,
            in_place: *in_place,
            in_place_fast: *in_place_fast,
            include_target: *include_target,
            only_slot: slot_id.as_deref(),
            require_enabled: *if_enabled,
        })?;
        if *json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print!("{}", display::render(ReportKind::Pack, &root, &report));
        }
        return Ok(0);
    }
    if let CommandKind::Prune {
        apply: true,
        if_enabled: true,
        json,
        ..
    } = &command
    {
        let mut check = Store::open()?;
        check.apply_default_policy();
        if !check.policy.enabled {
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"skipped": true}))?
                );
            }
            return Ok(0);
        }
    }
    let _gc_ex = if matches!(command, CommandKind::Prune { apply: true, .. }) {
        let init = Store::open()?;
        let gc_path = init.gc_lock.clone();
        drop(init);
        Some(open_lock(&gc_path)?)
    } else {
        None
    };
    let mut store = Store::open()?;
    if let CommandKind::Prune {
        if_enabled: true,
        json,
        ..
    } = &command
    {
        store.apply_default_policy();
        if !store.policy.enabled {
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"skipped": true}))?
                );
            }
            return Ok(0);
        }
    }
    let (kind, report, json) = match command {
        CommandKind::Pack {
            apply,
            min_age_days,
            archive,
            cold_only,
            in_place,
            in_place_fast,
            include_target,
            slot_id,
            if_enabled,
            json,
            ..
        } => {
            store.apply_default_policy();
            if if_enabled && !store.policy.enabled {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({"skipped": true}))?
                    );
                }
                return Ok(0);
            }
            let mode = resolve_pack_mode(
                &store.root,
                archive,
                cold_only,
                in_place,
                in_place_fast,
                include_target,
            );
            (
                ReportKind::Pack,
                store.collect(CollectOpts {
                    apply,
                    pack_days: Some(min_age_days),
                    cold_only: mode.cold_only,
                    in_place: mode.in_place,
                    in_place_fast: mode.in_place_fast,
                    include_target: mode.include_target,
                    include_cargo_home: mode.include_cargo_home,
                    only_slot: slot_id.as_deref(),
                    ..Default::default()
                })?,
                json,
            )
        }
        CommandKind::Prune {
            apply,
            limits,
            cargo_cache,
            all,
            if_enabled,
            protect_slot,
            json,
            ..
        } => {
            if let Some(ref id) = protect_slot {
                ensure!(valid_key(id), "invalid slot id");
            }
            let protected_path = protect_slot.as_deref().map(|id| store.slots.join(id));
            if all {
                store.policy = Policy {
                    enabled: true,
                    inactive_days: Some(0),
                    ..Policy::default()
                };
            } else if limits.any_retention_limit_set()
                || limits.pool_max_size.is_some()
                || limits.hot_max_size.is_some()
            {
                store.policy = Policy::default();
                store.policy.merge(limits.into_limits())?;
            } else if limits.host_volume.is_some() {
                store.apply_default_policy();
                store.policy.merge(limits.into_limits())?;
            } else {
                store.apply_default_policy();
            }
            if apply {
                let mut report = store.collect(CollectOpts {
                    apply: true,
                    pack_days: None,
                    prune: true,
                    clear_pool: all,
                    gc_exclusive: true,
                    protected: protected_path.as_deref(),
                    ..Default::default()
                })?;
                let pack_days = if all { None } else { store.policy.cold_days };
                let host_volume = store.policy.host_volume.clone();
                let pool_max_size = store.policy.effective_pool_max_size();
                let root = store.root.clone();
                let gc_path = store.gc_lock.clone();
                let initial_last_auto = if if_enabled {
                    read_json::<u64>(&store.root.join("last-auto.json")).ok()
                } else {
                    None
                };
                drop(store);
                drop(_gc_ex);
                if let Some(days) = pack_days {
                    let outcome = pack_slots_unlocked(PackUnlockedOpts {
                        gc_lock_path: &gc_path,
                        min_age_days: days,
                        cold_only: false,
                        in_place: false,
                        in_place_fast: false,
                        include_target: false,
                        include_cargo_home: false,
                        only_slot: None,
                        skip_slot: protect_slot.as_deref(),
                        host_volume_override: host_volume,
                        pool_max_size_override: Some(pool_max_size),
                        require_enabled: if_enabled,
                    })?;
                    if let Some(actions) = report["actions"].as_array_mut() {
                        actions.extend(outcome.plans);
                    }
                    if outcome.harvested
                        && let Ok(updated_pool) = PoolIndex::load(&root)
                    {
                        report["pool_crates"] = json!(updated_pool.crate_count());
                        report["pool_logical_bytes"] = json!(updated_pool.total_logical_bytes());
                    }
                    report["free_after_bytes"] = json!(available_space(&root)?);
                }
                if if_enabled && let Ok(mut after) = Store::open() {
                    after.apply_default_policy();
                    if after.policy.enabled
                        && read_json::<u64>(&after.root.join("last-auto.json")).ok()
                            == initial_last_auto
                    {
                        let _ = write_json(&after.root.join("last-auto.json"), &now_secs());
                    }
                }
                if cargo_cache {
                    merge_cargo_cache_report(&mut report, cargo_home::prune_cache(true)?);
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print!("{}", display::render(ReportKind::Prune, &root, &report));
                }
                return Ok(0);
            }
            let mut report = store.collect(CollectOpts {
                apply: false,
                pack_days: store.policy.cold_days,
                prune: true,
                clear_pool: all,
                protected: protected_path.as_deref(),
                ..Default::default()
            })?;
            if cargo_cache {
                merge_cargo_cache_report(&mut report, cargo_home::prune_cache(false)?);
            }
            (ReportKind::Prune, report, json)
        }
        CommandKind::Policy {
            limits,
            background,
            sync,
            background_pack,
            background_pack_in_place,
            disable,
            reset,
            json,
        } => {
            let bg_mode = if background || background_pack_in_place {
                Some(BackgroundPackMode::InPlace)
            } else if background_pack {
                Some(BackgroundPackMode::Pack)
            } else if sync {
                Some(BackgroundPackMode::Sync)
            } else {
                None
            };
            if disable {
                store.apply_default_policy();
                store.policy.enabled = false;
                write_json(&store.root.join("policy.json"), &store.policy)?;
            } else if reset {
                let config = store.root.join("policy.json");
                if config.try_exists()? {
                    ensure_regular(&config)?;
                    fs::remove_file(config)?;
                }
                store.configured = false;
                store.policy = Policy::built_in_defaults();
            } else if limits.any_limit_set() || bg_mode.is_some() {
                apply_policy_limits(
                    &mut store.policy,
                    store.configured,
                    limits.into_limits(),
                    bg_mode,
                )?;
                write_json(&store.root.join("last-auto.json"), &0_u64)?;
                write_json(&store.root.join("policy.json"), &store.policy)?;
            } else {
                store.apply_default_policy();
            }
            (
                ReportKind::Policy,
                json!({"root": store.root, "policy": store.policy}),
                json,
            )
        }
        _ => unreachable!(),
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", display::render(kind, &store.root, &report));
    }
    Ok(0)
}

fn estimated_pack_bytes(size: u64) -> u64 {
    if size <= (4 << 20) {
        size.saturating_add(1 << 20)
    } else {
        (size / 2).saturating_add(16 << 20)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_pack_estimates_scratch_without_blocking_on_min_free_space() -> Result<()> {
        assert_eq!(estimated_pack_bytes(1024), 1024 + (1 << 20));
        assert_eq!(estimated_pack_bytes(4 << 20), 5 << 20);
        assert_eq!(estimated_pack_bytes(100 << 20), 66 << 20);

        let temp = tempfile::tempdir()?;
        let root = temp.path().to_owned();
        let slots = root.join("slots");
        let objects = root.join("objects");
        let hot = root.join("hot");
        fs::create_dir(&slots)?;
        fs::create_dir(&objects)?;
        fs::create_dir(&hot)?;
        let store_lock = root.join("lock");
        let guard = open_lock(&store_lock)?;
        let gc_lock = root.join("gc.lock");
        let store = Store {
            configured: true,
            root,
            slots,
            objects,
            hot,
            gc_lock,
            store_lock,
            policy: Policy {
                enabled: true,
                min_free_space: Some(u64::MAX),
                ..Policy::default()
            },
            _guard: guard,
        };
        assert!(store.can_pack(1024)?);
        assert!(!store.can_pack(u64::MAX)?);
        Ok(())
    }

    fn temp_store() -> Result<(tempfile::TempDir, Store)> {
        let temp = tempfile::tempdir()?;
        let store = Store::temp_at(temp.path().to_owned())?;
        Ok((temp, store))
    }

    #[test]
    fn needs_maintenance_checks_combined_max_size_even_when_unconfigured() -> Result<()> {
        let (_temp, mut store) = temp_store()?;
        write_json(&store.root.join("last-auto.json"), &now_secs())?;
        store.policy.min_free_space = None;
        store.policy.max_size = Some(1000);
        for (name, bytes) in [("p1", 600u64), ("p2", 600u64)] {
            let mut meta = Meta::new(
                store.root.join(name),
                store.root.join(name).to_string_lossy().into_owned(),
                "default".into(),
            );
            meta.bytes = bytes;
            let slot = store.slots.join(meta.id()?);
            fs::create_dir(&slot)?;
            write_json(&slot.join("meta.json"), &meta)?;
        }
        assert!(!store.configured);
        assert!(store.needs_maintenance(Some(600)));
        store.policy.max_size = Some(1500);
        assert!(!store.needs_maintenance(Some(600)));
        Ok(())
    }

    #[test]
    fn incremental_discovers_custom_profiles_under_triples() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target = temp.path().join("target");
        let plain_inc = target.join("debug/incremental");
        let triple_inc = target.join("x86_64-unknown-linux-gnu/custom/incremental");
        fs::create_dir_all(&plain_inc)?;
        fs::create_dir_all(target.join("x86_64-unknown-linux-gnu/custom/deps"))?;
        fs::create_dir_all(&triple_inc)?;
        fs::create_dir_all(target.join("doc/incremental"))?;
        let found = incremental(&target)?;
        assert_eq!(found, vec![plain_inc, triple_inc]);
        Ok(())
    }

    #[test]
    fn restore_drops_expired_incremental_bucket_without_decompressing() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let mut meta = Meta::new(
            store.root.join("proj"),
            store
                .root
                .join("proj/target")
                .to_string_lossy()
                .into_owned(),
            "default".to_owned(),
        );
        meta.last_used = now_secs().saturating_sub(10 * 86_400);
        let slot = store.slots.join(meta.id()?);
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::create_dir_all(slot.join("target/debug/incremental"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
        fs::write(slot.join("target/debug/incremental/old"), vec![2u8; 4096])?;
        write_json(&slot.join("meta.json"), &meta)?;
        pack::freeze_slot_filtered(&slot, &store.objects, false)?;

        let filter = RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: true,
            include_debuginfo: true,
            include_host_for_targets: true,
        };
        store.restore(&slot, &filter)?;
        assert!(slot.join("target/debug/deps/a.rlib").is_file());
        assert!(!slot.join("target/debug/incremental").exists());
        assert!(!slot.join("archive.json").exists());
        Ok(())
    }

    #[test]
    fn cleanup_slot_temps_and_remove_slot_leave_no_residues() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let stale = store.slots.join(format!("{SLOT_STAGING}123456789abc"));
        let keep = store.slots.join("other-dir");
        fs::create_dir_all(stale.join("target"))?;
        fs::write(stale.join("meta.json"), b"{}")?;
        fs::create_dir(&keep)?;
        cleanup_slot_temps(&store.slots)?;
        assert!(!stale.exists());
        assert!(keep.is_dir());

        let meta = Meta::new(
            store.root.join("p"),
            store.root.join("p/target").to_string_lossy().into_owned(),
            "default".into(),
        );
        let slot = store.slots.join(meta.id()?);
        fs::create_dir_all(slot.join("target/debug"))?;
        fs::write(slot.join("target/debug/a"), b"x")?;
        fs::write(slot.join(".tmpabcdef"), b"partial")?;
        write_json(&slot.join("meta.json"), &meta)?;
        remove_slot(&slot)?;
        assert!(!slot.exists());
        assert!(store.inventories()?.is_empty());
        assert!(
            fs::read_dir(&store.slots)?
                .filter_map(Result::ok)
                .all(|e| e.file_name() == "other-dir")
        );
        Ok(())
    }

    #[test]
    fn drop_archived_buckets_removes_only_matching_buckets_and_unreferenced_blobs() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let meta = Meta::new(
            store.root.join("p"),
            store.root.join("p/target").to_string_lossy().into_owned(),
            "default".into(),
        );
        let slot = store.slots.join(meta.id()?);
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::create_dir_all(slot.join("target/release/deps"))?;
        fs::write(
            slot.join("target/CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55",
        )?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
        fs::write(slot.join("target/release/deps/b.rlib"), vec![2u8; 4096])?;
        write_json(&slot.join("meta.json"), &meta)?;
        pack::freeze_slot_filtered(&slot, &store.objects, false)?;

        let before = SlotArchive::read(&slot)?;
        let release_hash = before.buckets["release"].entries["deps/b.rlib"]
            .hash
            .clone();
        let debug_hash = before.buckets["debug"].entries["deps/a.rlib"].hash.clone();

        let filter = RestoreFilter::Profiles {
            profile: Some("release".into()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: true,
            include_debuginfo: true,
            include_host_for_targets: true,
        };
        store.drop_archived_buckets(&slot, &filter)?;

        let after = SlotArchive::read(&slot)?;
        assert!(!after.buckets.contains_key("release"));
        assert!(after.buckets.contains_key("debug"));
        assert!(after.buckets.contains_key(pack::ROOT_BUCKET));
        assert!(!store.objects.join(release_hash).exists());
        assert!(store.objects.join(debug_hash).exists());
        Ok(())
    }

    #[test]
    fn shared_gc_and_lease_locks_do_not_block_status_or_skip_unsafe_gc() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let meta = Meta::new(
            store.root.join("p"),
            store.root.join("p/target").to_string_lossy().into_owned(),
            "default".into(),
        );
        let slot = store.slots.join(meta.id()?);
        fs::create_dir_all(slot.join("target"))?;
        write_json(&slot.join("meta.json"), &meta)?;

        let blob_hash = "a".repeat(64);
        let blob_path = store.objects.join(&blob_hash);
        fs::write(&blob_path, b"keep")?;

        let _gc_sh = open_lock_shared(&store.gc_lock)?;
        let _lease_ex = open_lock(&slot.join("lease.lock"))?;

        let report = store.collect(CollectOpts::default())?;
        assert_eq!(report["slots"][0]["active"], true);
        let candidates: HashSet<String> = [blob_hash.clone()].into_iter().collect();
        store.prune_unreferenced_objects(
            &slot,
            candidates.clone(),
            &slot.join("archive.json"),
            false,
        )?;
        assert!(blob_path.exists());
        store.prune_unreferenced_objects(&slot, candidates, &slot.join("archive.json"), true)?;
        assert!(!blob_path.exists());
        Ok(())
    }

    #[test]
    fn recover_clears_running_slot_when_child_json_missing_and_lock_free() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let mut meta = Meta::new(
            store.root.join("p"),
            store.root.join("p/target").to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.running = true;
        meta.recoverable = true;
        let slot = store.slots.join(meta.id()?);
        fs::create_dir_all(slot.join("target"))?;
        fs::write(slot.join("lease.lock"), b"")?;
        write_json(&slot.join("meta.json"), &meta)?;

        meta.recover(&slot)?;
        assert!(!meta.running);
        Ok(())
    }

    #[test]
    fn recover_protects_running_slot_when_child_json_missing_and_target_locked() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let mut meta = Meta::new(
            store.root.join("p"),
            store.root.join("p/target").to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.running = true;
        meta.recoverable = true;
        let slot = store.slots.join(meta.id()?);
        let debug_dir = slot.join("target/debug");
        fs::create_dir_all(&debug_dir)?;
        fs::write(slot.join("lease.lock"), b"")?;
        write_json(&slot.join("meta.json"), &meta)?;
        let _cargo_lock = open_lock(&debug_dir.join(".cargo-lock"))?;

        meta.recover(&slot)?;
        assert!(meta.running);
        Ok(())
    }

    #[test]
    fn restore_size_mismatch_does_not_quarantine_healthy_shared_blob() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let meta = Meta::new(
            store.root.join("p"),
            store.root.join("p/target").to_string_lossy().into_owned(),
            "default".into(),
        );
        let slot = store.slots.join(meta.id()?);
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![3u8; 64])?;
        write_json(&slot.join("meta.json"), &meta)?;
        pack::freeze_slot_filtered(&slot, &store.objects, false)?;

        let meta2 = Meta::new(
            store.root.join("p2"),
            store.root.join("p2/target").to_string_lossy().into_owned(),
            "default".into(),
        );
        let slot2 = store.slots.join(meta2.id()?);
        fs::create_dir_all(slot2.join("target/debug/deps"))?;
        fs::write(slot2.join("target/debug/deps/a.rlib"), vec![3u8; 64])?;
        write_json(&slot2.join("meta.json"), &meta2)?;
        pack::freeze_slot_filtered(&slot2, &store.objects, false)?;

        let mut archive = SlotArchive::read(&slot)?;
        let hash = archive.buckets["debug"].entries["deps/a.rlib"].hash.clone();
        archive
            .buckets
            .get_mut("debug")
            .unwrap()
            .entries
            .get_mut("deps/a.rlib")
            .unwrap()
            .size = 128;
        write_json(&slot.join("archive.json"), &archive)?;

        store.restore(&slot, &RestoreFilter::All)?;
        assert!(store.objects.join(&hash).exists());
        assert!(!store.root.join("quarantine").exists());
        assert!(!slot.join("archive.json").exists());
        store.restore(&slot2, &RestoreFilter::All)?;
        assert!(slot2.join("target/debug/deps/a.rlib").is_file());
        Ok(())
    }

    #[test]
    fn collect_defers_eviction_and_pool_gc_when_gc_shared_lock_is_held() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let mut meta = Meta::new(
            store.root.join("missing-proj"),
            store
                .root
                .join("missing-proj/target")
                .to_string_lossy()
                .into_owned(),
            "default".into(),
        );
        meta.last_used = 0;
        let slot = store.slots.join(meta.id()?);
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 1024])?;
        write_json(&slot.join("meta.json"), &meta)?;

        let _gc_sh = open_lock_shared(&store.gc_lock)?;
        let report = store.collect(CollectOpts {
            apply: true,
            prune: true,
            ..Default::default()
        })?;
        assert_eq!(report["gc_deferred"], true);
        assert_eq!(report["planned_removal_bytes"], 0);
        assert!(slot.exists());
        Ok(())
    }

    #[test]
    fn harvest_archive_to_pool_enforces_pool_max_size_budget() -> Result<()> {
        let (_temp, mut store) = temp_store()?;
        store.policy.pool_max_size = Some(100);
        let proj = store.root.join("proj");
        fs::create_dir_all(&proj)?;
        let lock_text = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"dep_a\"\nversion = \"1.0.0\"\nchecksum = \"1111111111111111\"\n\n[[package]]\nname = \"dep_b\"\nversion = \"1.0.0\"\nchecksum = \"2222222222222222\"\n";
        let lock_path = proj.join("Cargo.lock");
        fs::write(&lock_path, lock_text)?;
        let lock_hash = crate::fs_util::sha256_file(&lock_path, 1 << 20)?.unwrap();

        let src_a = store.root.join("a.rlib");
        let src_b = store.root.join("b.rlib");
        let data_a: Vec<u8> = (0..180).map(|i| ((i * 37) % 251) as u8).collect();
        let data_b: Vec<u8> = (0..180).map(|i| ((i * 53 + 7) % 251) as u8).collect();
        fs::write(&src_a, &data_a)?;
        fs::write(&src_b, &data_b)?;
        let ha = blob::publish_file(&store.objects, &src_a, data_a.len() as u64)?;
        let hb = blob::publish_file(&store.objects, &src_b, data_b.len() as u64)?;
        let size_a = fs::metadata(store.objects.join(&ha))?.len();
        let size_b = fs::metadata(store.objects.join(&hb))?.len();
        assert!(size_a > 100 && size_b > 100);

        let mut archive = SlotArchive::empty();
        let mut entries = std::collections::BTreeMap::new();
        for (pkg, h, key, len) in [
            ("dep_a", "0123456789abcdef", ha, data_a.len() as u64),
            ("dep_b", "fedcba9876543210", hb, data_b.len() as u64),
        ] {
            entries.insert(
                format!(".fingerprint/{pkg}-{h}/lib-{pkg}"),
                pack::Entry {
                    link: None,
                    hash: key.clone(),
                    size: len,
                    mtime: std::time::Duration::from_secs(1),
                    #[cfg(unix)]
                    mode: 0o644,
                },
            );
            entries.insert(
                format!("deps/lib{pkg}-{h}.rlib"),
                pack::Entry {
                    link: None,
                    hash: key,
                    size: len,
                    mtime: std::time::Duration::from_secs(1),
                    #[cfg(unix)]
                    mode: 0o644,
                },
            );
        }
        archive.buckets.insert(
            "debug".into(),
            pack::BucketManifest {
                logical_bytes: 360,
                entries,
            },
        );
        let mut meta = Meta::new(
            proj.clone(),
            proj.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.workspace_members = vec!["app".into()];
        meta.lock_hash = Some(lock_hash);
        meta.toolchain_key = Some("0123456789abcdef".into());

        let _ = store.harvest_archive_to_pool(&archive, &meta)?;
        let pool = PoolIndex::load(&store.root)?;
        assert_eq!(pool.crate_count(), 0);
        Ok(())
    }

    #[test]
    fn collect_refreshes_meta_bytes_after_removing_live_incremental() -> Result<()> {
        let (_temp, mut store) = temp_store()?;
        store.policy.incremental_days = Some(0);
        let proj = store.root.join("app");
        fs::create_dir_all(&proj)?;
        let mut meta = Meta::new(
            proj.clone(),
            proj.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.last_used = now_secs().saturating_sub(5 * 86_400);
        meta.bytes = 2048;
        let slot = store.slots.join(meta.id()?);
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::create_dir_all(slot.join("target/debug/incremental"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 512])?;
        fs::write(slot.join("target/debug/incremental/state"), vec![2u8; 1536])?;
        write_json(&slot.join("meta.json"), &meta)?;

        let _ = store.collect(CollectOpts {
            apply: true,
            prune: true,
            ..Default::default()
        })?;
        let updated: Meta = read_json(&slot.join("meta.json"))?;
        assert_eq!(updated.bytes, 512);
        Ok(())
    }

    #[test]
    fn collect_reports_pool_only_objects_and_disk_bytes() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let proj = store.root.join("app");
        fs::create_dir_all(&proj)?;
        let lock_path = proj.join("Cargo.lock");
        fs::write(
            &lock_path,
            "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nchecksum = \"1111111111111111\"\n",
        )?;
        let lock_hash = crate::fs_util::sha256_file(&lock_path, 1 << 20)?.unwrap();

        let src = proj.join("libfoo.rlib");
        let payload = vec![42u8; 4096];
        fs::write(&src, &payload)?;
        let key = blob::publish_file(&store.objects, &src, payload.len() as u64)?;
        let obj_len = fs::metadata(store.objects.join(&key))?.len();

        let mut entries = BTreeMap::new();
        let fp = "0123456789abcdef";
        entries.insert(
            format!(".fingerprint/foo-{fp}/lib-foo"),
            pack::Entry {
                link: None,
                hash: key.clone(),
                size: payload.len() as u64,
                mtime: std::time::Duration::from_secs(1),
                #[cfg(unix)]
                mode: 0o644,
            },
        );
        entries.insert(
            format!("deps/libfoo-{fp}.rlib"),
            pack::Entry {
                link: None,
                hash: key,
                size: payload.len() as u64,
                mtime: std::time::Duration::from_secs(1),
                #[cfg(unix)]
                mode: 0o644,
            },
        );
        let mut archive = SlotArchive::empty();
        archive.buckets.insert(
            "debug".into(),
            pack::BucketManifest {
                logical_bytes: (payload.len() * 2) as u64,
                entries,
            },
        );
        let mut meta = Meta::new(
            proj.clone(),
            proj.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.workspace_members = vec!["app".into()];
        meta.lock_hash = Some(lock_hash);
        meta.toolchain_key = Some("0123456789abcdef".into());
        assert!(store.harvest_archive_to_pool(&archive, &meta)?);

        let report = store.collect(CollectOpts::default())?;
        assert_eq!(report["archive_objects_bytes"], 0);
        assert_eq!(report["pool_objects_bytes"], obj_len);
        assert_eq!(report["pool_only_objects_bytes"], obj_len);
        let before = report["before_bytes"].as_u64().unwrap();
        let disk = report["before_disk_bytes"].as_u64().unwrap();
        assert!(disk <= before);
        Ok(())
    }

    #[test]
    fn prune_candidates_detached_skips_when_store_lock_held_or_archive_unreadable() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let slot_a = store.slots.join("a".repeat(64));
        let slot_b = store.slots.join("b".repeat(64));
        fs::create_dir_all(&slot_a)?;
        fs::create_dir_all(&slot_b)?;
        let hash = "c".repeat(64);
        let obj = store.objects.join(&hash);
        fs::write(&obj, b"keep-me")?;
        let candidates: HashSet<String> = [hash.clone()].into_iter().collect();

        prune_candidates_detached(
            &store.root,
            &store.objects,
            &store.gc_lock,
            &store.store_lock,
            &slot_a,
            candidates.clone(),
        );
        assert!(obj.exists());

        let Store {
            root,
            objects,
            gc_lock,
            store_lock,
            _guard,
            ..
        } = store;
        drop(_guard);

        fs::write(slot_b.join("archive.json"), b"{corrupt")?;
        prune_candidates_detached(
            &root,
            &objects,
            &gc_lock,
            &store_lock,
            &slot_a,
            candidates.clone(),
        );
        assert!(obj.exists());

        fs::remove_file(slot_b.join("archive.json"))?;
        prune_candidates_detached(&root, &objects, &gc_lock, &store_lock, &slot_a, candidates);
        assert!(!obj.exists());
        Ok(())
    }

    #[test]
    fn restore_quarantines_dependent_sub_buckets_when_parent_corrupt() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let meta = Meta::new(
            store.root.join("p"),
            store.root.join("p/target").to_string_lossy().into_owned(),
            "default".into(),
        );
        let slot = store.slots.join(meta.id()?);
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::create_dir_all(slot.join("target/debug/incremental"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
        fs::write(slot.join("target/debug/deps/a.pdb"), vec![2u8; 4096])?;
        fs::write(slot.join("target/debug/incremental/state"), vec![3u8; 4096])?;
        write_json(&slot.join("meta.json"), &meta)?;
        pack::freeze_slot_filtered(&slot, &store.objects, false)?;

        let archive = SlotArchive::read(&slot)?;
        let parent_hash = archive.buckets["debug"].entries["deps/a.rlib"].hash.clone();
        fs::write(store.objects.join(&parent_hash), b"corrupt")?;

        store.restore(&slot, &RestoreFilter::All)?;
        assert!(!slot.join("archive.json").exists());
        assert!(!slot.join("target/debug/deps/a.pdb").exists());
        assert!(!slot.join("target/debug/incremental/state").exists());
        Ok(())
    }

    #[test]
    fn collect_evicts_zero_ref_hot_entries_and_preserves_per_slot_bytes() -> Result<()> {
        let (_temp, mut store) = temp_store()?;
        store.policy.inactive_days = Some(0);
        let proj_a = store.root.join("proj_a");
        let proj_b = store.root.join("proj_b");
        fs::create_dir_all(&proj_a)?;
        fs::create_dir_all(&proj_b)?;
        let meta_a = Meta::new(
            proj_a.clone(),
            proj_a.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        let meta_b = Meta::new(
            proj_b.clone(),
            proj_b.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        let slot_a = store.slots.join(meta_a.id()?);
        let slot_b = store.slots.join(meta_b.id()?);
        fs::create_dir_all(slot_a.join("target/debug/deps"))?;
        fs::create_dir_all(slot_b.join("target/debug/deps"))?;
        let file_a = slot_a.join("target/debug/deps/shared.rlib");
        let file_b = slot_b.join("target/debug/deps/shared.rlib");
        fs::write(&file_a, vec![7u8; 4096])?;
        fs::hard_link(&file_a, &file_b)?;
        write_json(&slot_a.join("meta.json"), &meta_a)?;
        write_json(&slot_b.join("meta.json"), &meta_b)?;

        let status = store.collect(CollectOpts::default())?;
        assert_eq!(status["slots"][0]["bytes"], 4096);
        assert_eq!(status["slots"][1]["bytes"], 4096);
        assert_eq!(status["before_bytes"], 4096);

        let src = store.root.join("evict.rlib");
        fs::write(&src, vec![9u8; 128 * 1024])?;
        let key = blob::publish_file(&store.objects, &src, 128 * 1024)?;
        let hot_file = store.hot.join(&key);
        fs::copy(&src, &hot_file)?;
        let mut archive = SlotArchive::empty();
        let mut entries = BTreeMap::new();
        entries.insert(
            "deps/libevict-0123456789abcdef.rlib".into(),
            pack::Entry {
                link: None,
                hash: key.clone(),
                size: 128 * 1024,
                mtime: std::time::Duration::from_secs(1),
                #[cfg(unix)]
                mode: 0o644,
            },
        );
        archive.buckets.insert(
            "debug".into(),
            pack::BucketManifest {
                logical_bytes: 128 * 1024,
                entries,
            },
        );
        let mut meta_c = Meta::new(
            store.root.join("proj_c"),
            store
                .root
                .join("proj_c/target")
                .to_string_lossy()
                .into_owned(),
            "default".into(),
        );
        meta_c.last_used = 0;
        let slot_c = store.slots.join(meta_c.id()?);
        fs::create_dir_all(&slot_c)?;
        write_json(&slot_c.join("meta.json"), &meta_c)?;
        write_json(&slot_c.join("archive.json"), &archive)?;

        let _ = store.collect(CollectOpts {
            apply: true,
            prune: true,
            gc_exclusive: true,
            ..Default::default()
        })?;
        assert!(!hot_file.exists());
        Ok(())
    }

    #[test]
    fn collect_evicts_all_hardlinked_slots_and_hot_when_over_max_size() -> Result<()> {
        let (_temp, mut store) = temp_store()?;
        store.policy.max_size = Some(1024);
        store.policy.min_free_space = None;
        store.policy.inactive_days = None;
        store.policy.incremental_days = None;

        let proj_a = store.root.join("proj_a");
        let proj_b = store.root.join("proj_b");
        fs::create_dir_all(&proj_a)?;
        fs::create_dir_all(&proj_b)?;
        let meta_a = Meta::new(
            proj_a.clone(),
            proj_a.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        let meta_b = Meta::new(
            proj_b.clone(),
            proj_b.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        let slot_a = store.slots.join(meta_a.id()?);
        let slot_b = store.slots.join(meta_b.id()?);
        fs::create_dir_all(slot_a.join("target/debug/deps"))?;
        fs::create_dir_all(slot_b.join("target/debug/deps"))?;

        let file_a = slot_a.join("target/debug/deps/shared.rlib");
        let file_b = slot_b.join("target/debug/deps/shared.rlib");
        let hot_file = store.hot.join("e".repeat(64));
        fs::write(&file_a, vec![0x7Au8; 128 * 1024])?;
        fs::hard_link(&file_a, &file_b)?;
        fs::hard_link(&file_a, &hot_file)?;
        write_json(&slot_a.join("meta.json"), &meta_a)?;
        write_json(&slot_b.join("meta.json"), &meta_b)?;

        let report = store.collect(CollectOpts {
            apply: true,
            prune: true,
            gc_exclusive: true,
            ..Default::default()
        })?;
        assert!(!slot_a.exists());
        assert!(!slot_b.exists());
        assert!(!hot_file.exists());
        assert_eq!(report["planned_removal_bytes"], 128 * 1024);
        assert_eq!(report["hot_bytes"], 0);
        Ok(())
    }

    #[test]
    fn restore_removes_hot_copy_even_when_gc_lock_is_shared() -> Result<()> {
        let (_temp, store) = temp_store()?;
        let meta = Meta::new(
            store.root.join("p"),
            store.root.join("p/target").to_string_lossy().into_owned(),
            "default".into(),
        );
        let slot = store.slots.join(meta.id()?);
        fs::create_dir_all(slot.join("target/debug/deps"))?;
        fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
        write_json(&slot.join("meta.json"), &meta)?;
        pack::freeze_slot_filtered(&slot, &store.objects, false)?;

        let archive = SlotArchive::read(&slot)?;
        let parent_hash = archive.buckets["debug"].entries["deps/a.rlib"].hash.clone();
        let hot_copy = store.hot.join(&parent_hash);
        fs::write(&hot_copy, vec![1u8; 4096])?;
        fs::write(store.objects.join(&parent_hash), b"corrupt")?;

        let _gc_shared = open_lock_shared(&store.gc_lock)?;
        store.restore(&slot, &RestoreFilter::All)?;
        assert!(!hot_copy.exists());
        assert!(!slot.join("archive.json").exists());
        Ok(())
    }
}

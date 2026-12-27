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

type SlotRow = (PathBuf, Meta);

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

    fn lock_recoverable_stale(&self, slot: &Path) -> Result<Option<File>> {
        if !self.running || !self.recoverable {
            return Ok(None);
        }
        let guard = match open_lock_existing(&slot.join("lease.lock")) {
            Ok(file) => file,
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        if fs2::FileExt::try_lock_exclusive(&guard).is_err() {
            return Ok(None);
        }
        let child = slot.join("child.json");
        match child.symlink_metadata() {
            Ok(_) => {
                let Ok(pid) = read_json::<u32>(&child) else {
                    return Ok(None);
                };
                if pid == 0 || !auto::process_gone(pid) {
                    return Ok(None);
                }
                let target = slot.join("target");
                if is_plain_dir(&target) && crate::adopt::target_is_locked(&target).unwrap_or(true)
                {
                    return Ok(None);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let target = slot.join("target");
                if is_plain_dir(&target) && crate::adopt::target_is_locked(&target).unwrap_or(true)
                {
                    return Ok(None);
                }
            }
            Err(_) => return Ok(None),
        }
        Ok(Some(guard))
    }

    fn is_stale_running(&self, slot: &Path) -> bool {
        self.lock_recoverable_stale(slot).ok().flatten().is_some()
    }

    pub(crate) fn recover(&mut self, slot: &Path) -> Result<()> {
        let Some(_guard) = self.lock_recoverable_stale(slot)? else {
            return Ok(());
        };
        let child = slot.join("child.json");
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
    read_only: bool,
    _guard: Option<File>,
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
            "incompatible_slots": [],
            "actions": [],
        }));
    }
    let mut store = Store::open_readonly()?;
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
            read_only: false,
            _guard: Some(guard),
        })
    }

    pub(crate) fn open_readonly() -> Result<Self> {
        let base = storage_base()?;
        let base_meta = base.symlink_metadata()?;
        ensure!(
            is_plain(&base_meta) && base_meta.is_dir(),
            "unsafe storage base"
        );
        let root = base.join("managed-v1");
        let root_meta = root.symlink_metadata()?;
        ensure!(
            is_plain(&root_meta) && root_meta.is_dir(),
            "unsafe managed directory"
        );
        let marker = root.join("owner");
        ensure!(
            read_json::<String>(&marker)? == "dyrust-managed-v1",
            "unrecognized managed directory"
        );
        let config = root.join("policy.json");
        let (configured, policy) = match config.symlink_metadata() {
            Ok(m) if is_plain_path(&config, &m) && m.is_file() => {
                (true, read_json::<Policy>(&config)?)
            }
            Ok(_) => (false, Policy::built_in_defaults()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (false, Policy::built_in_defaults()),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            configured,
            slots: root.join("slots"),
            objects: root.join("objects"),
            hot: root.join("hot"),
            gc_lock: base.join(".dyrust-gc.lock"),
            store_lock: base.join(".dyrust-storage.lock"),
            root,
            policy,
            read_only: true,
            _guard: None,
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
            read_only: false,
            _guard: Some(guard),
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

    pub(crate) fn inventories_readonly(&self) -> Result<(Vec<SlotRow>, Vec<Value>)> {
        if !is_plain_dir(&self.slots) {
            return Ok((Vec::new(), Vec::new()));
        }
        let mut rows = Vec::new();
        let mut incompatible = Vec::new();
        let entries = match fs::read_dir(&self.slots) {
            Ok(e) => e,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok((Vec::new(), Vec::new()));
            }
            Err(err) => return Err(err.into()),
        };
        for item in entries {
            let item = match item {
                Ok(i) => i,
                Err(_) => continue,
            };
            let id = item.file_name();
            let Some(id_str) = id.to_str().filter(|s| valid_key(s)) else {
                continue;
            };
            let slot = item.path();
            if !is_plain_dir(&slot) {
                incompatible.push(json!({
                    "slot": id_str,
                    "path": slot,
                    "reason": "not a plain directory",
                }));
                continue;
            }
            let mut meta = match read_json::<Meta>(&slot.join("meta.json")) {
                Ok(m) => m,
                Err(err) => {
                    incompatible.push(json!({
                        "slot": id_str,
                        "path": slot,
                        "reason": err.to_string(),
                    }));
                    continue;
                }
            };
            match meta.id() {
                Ok(computed) if computed == id_str => {
                    if meta.is_stale_running(&slot) {
                        meta.running = false;
                    }
                    rows.push((slot, meta));
                }
                Ok(_) => incompatible.push(json!({
                    "slot": id_str,
                    "path": slot,
                    "reason": "managed slot identity mismatch",
                })),
                Err(err) => incompatible.push(json!({
                    "slot": id_str,
                    "path": slot,
                    "reason": err.to_string(),
                })),
            }
        }
        rows.sort_by_key(|(_, m)| (m.retention(), m.last_used));
        Ok((rows, incompatible))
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
        ensure!(
            !self.read_only || (!opts.apply && !opts.prune),
            "read-only store cannot mutate"
        );
        let _gc_guard = if opts.prune && opts.apply && !opts.gc_exclusive {
            try_open_lock_exclusive(&self.gc_lock)?
        } else {
            None
        };
        let gc_held_exclusive = opts.gc_exclusive || _gc_guard.is_some();
        let apply_objects = opts.apply && gc_held_exclusive;
        let tolerant_read = self.read_only || (!opts.apply && !opts.prune);
        let (slots, incompatible_slots) = if self.read_only {
            self.inventories_readonly()?
        } else {
            (self.inventories()?, Vec::new())
        };
        let mut plans = vec![];
        let mut summary = vec![];
        let (stored, stored_disk) = pack::size_pair_tolerant(&self.objects)?;
        let (quarantined, quarantined_disk) =
            pack::size_pair_tolerant(&self.root.join("quarantine"))?;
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
                if tolerant_read {
                    SlotArchive::read(path).ok()
                } else {
                    Some(SlotArchive::read(path)?)
                }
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
            let size_report =
                if slot_busy {
                    busy += 1;
                    pack::size_pair_with_inodes_tolerant(&path.join("target"), &mut live_ids)
                        .unwrap_or(pack::SlotSizeReport {
                            slot_logical: meta.bytes,
                            slot_disk: meta.bytes,
                            add_logical: meta.bytes,
                            add_disk: meta.bytes,
                            inodes: Vec::new(),
                        })
                } else if tolerant_read {
                    pack::size_pair_with_inodes_tolerant(&path.join("target"), &mut live_ids)
                        .unwrap_or(pack::SlotSizeReport {
                            slot_logical: meta.bytes,
                            slot_disk: meta.bytes,
                            add_logical: meta.bytes,
                            add_disk: meta.bytes,
                            inodes: Vec::new(),
                        })
                } else {
                    pack::size_pair_with_inodes_tolerant(&path.join("target"), &mut live_ids)?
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
            let hot_entries = match fs::read_dir(&self.hot) {
                Ok(e) => Some(e),
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) => return Err(err.into()),
            };
            for entry in hot_entries.into_iter().flatten() {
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
            "incompatible_slots": incompatible_slots,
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

mod cli;
mod pack_ops;

pub(crate) use cli::{apply_doctor_optimizations, execute};
use pack_ops::{
    FinalTargetCompressCtx, PackApplyOpts, PackUnlockedOpts, can_pack_at,
    canonical_target_if_plain, collect_safe_final_target_dirs, compress_shared_slots_in_place,
    execute_pack_apply, lock_and_compress_final_target, pack_slots_unlocked, resolve_pack_mode,
    spawn_self_detached,
};
pub(crate) use pack_ops::{
    prune_candidates_detached, spawn_background_maintain, spawn_background_slot_pack,
};

#[cfg(test)]
use pack_ops::estimated_pack_bytes;
#[cfg(test)]
mod tests;

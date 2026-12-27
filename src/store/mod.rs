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

const BG_STATUS_FILE: &str = "bg-status.json";
const QUARANTINE_RETENTION_SECS: u64 = 7 * 86_400;

fn quarantine_timestamp_secs(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    let mut parts = name.rsplitn(3, '-');
    let _seq = parts.next()?.parse::<u32>().ok()?;
    let ts_nanos = parts.next()?.parse::<u128>().ok()?;
    let hash = parts.next()?;
    if !valid_key(hash) {
        return None;
    }
    u64::try_from(ts_nanos / 1_000_000_000).ok()
}

pub(super) fn record_background_status_at(
    base: &Path,
    command: &str,
    ok: bool,
    error: Option<&str>,
) {
    let root = base.join("managed-v1");
    if !is_plain_dir(base)
        || !is_plain_dir(&root)
        || !read_json::<String>(&root.join("owner")).is_ok_and(|m| m == "dyrust-managed-v1")
    {
        return;
    }
    let _guard = match open_lock(&base.join(".dyrust-bg-status.lock")) {
        Ok(g) => g,
        Err(err) => {
            eprintln!("dyrust: cannot lock background status file: {err:#}");
            return;
        }
    };
    let mut map = serde_json::Map::new();
    if let Some(Value::Object(existing)) = read_background_status(&root) {
        if existing.get("ok").and_then(Value::as_bool).is_some()
            && let Some(prev_cmd) = existing.get("command").and_then(Value::as_str)
        {
            map.insert(prev_cmd.to_owned(), Value::Object(existing));
        } else {
            for (k, v) in existing {
                if v.is_object() {
                    map.insert(k, v);
                }
            }
        }
    }
    map.insert(
        command.to_owned(),
        json!({
            "command": command,
            "ok": ok,
            "timestamp": now_secs(),
            "error": error,
        }),
    );
    let _ = write_json_atomic(&root.join(BG_STATUS_FILE), &Value::Object(map), false);
}

pub(crate) fn record_background_status(command: &str, ok: bool, error: Option<&str>) {
    if let Ok(base) = storage_base() {
        record_background_status_at(&base, command, ok, error);
    }
}

pub(crate) fn read_background_status(root: &Path) -> Option<Value> {
    let path = root.join(BG_STATUS_FILE);
    let meta = path.symlink_metadata().ok()?;
    if !is_plain_path(&path, &meta) || !meta.is_file() {
        return None;
    }
    read_json::<Value>(&path).ok()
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
        let free = free_space_for(&root);
        let backend = os_compress::detect_backend(&root);
        return Ok(json!({
            "exists": false,
            "root": root,
            "policy": policy,
            "settings": settings.report(policy.enabled),
            "slots": [],
            "incompatible_slots": [],
            "active_excluded": 0,
            "quarantine_bytes": 0,
            "before_bytes": 0,
            "before_disk_bytes": 0,
            "hot_bytes": 0,
            "hot_disk_bytes": 0,
            "disk_saved_bytes": 0,
            "in_place_backend": backend.as_str(),
            "in_place_supported": backend.is_supported(),
            "total_logical_bytes": 0,
            "saved_bytes": 0,
            "saved_percent": 0.0,
            "objects_bytes": 0,
            "archive_objects_bytes": 0,
            "pool_objects_bytes": 0,
            "pool_only_objects_bytes": 0,
            "pool_crates": 0,
            "pool_logical_bytes": 0,
            "free_before_bytes": free,
            "host_free_bytes": Value::Null,
            "requested_bytes": 0,
            "planned_removal_bytes": 0,
            "free_after_bytes": free,
            "applied": false,
            "gc_deferred": false,
            "background_status": Value::Null,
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

fn object_dir_size_pair(root: &Path) -> Result<(u64, u64)> {
    match root.symlink_metadata() {
        Ok(meta) => ensure!(
            is_plain(&meta) && meta.is_dir(),
            "unsafe directory: {}",
            root.display()
        ),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(err) => return Err(err.into()),
    }
    let entries = match fs::read_dir(root) {
        Ok(it) => it,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(err) => return Err(err.into()),
    };
    let mut seen = HashSet::new();
    let mut logical = 0u64;
    let mut disk = 0u64;
    for item in entries {
        let item = match item {
            Ok(i) => i,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        let path = item.path();
        let meta = match path.symlink_metadata() {
            Ok(m) => m,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if !is_plain_path(&path, &meta) || !meta.is_file() {
            continue;
        }
        let id = match scan::identity(&path, &meta) {
            Ok(id) => id,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if seen.insert(id) {
            logical = logical.saturating_add(meta.len());
            disk = disk.saturating_add(crate::fs_util::file_disk_bytes(&path, &meta));
        }
    }
    Ok((logical, disk))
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
            let meta: Meta = read_json(&slot.join("meta.json"))?;
            ensure!(
                id.to_str() == Some(&meta.id()?),
                "managed slot identity mismatch"
            );
            rows.push((slot, meta));
        }
        for (slot, meta) in &mut rows {
            meta.recover(slot)?;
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

    pub(crate) fn collect(&self, opts: CollectOpts<'_>) -> Result<Value> {
        Ok(self.collect_inner(opts)?.0)
    }

    fn collect_inner(&self, opts: CollectOpts<'_>) -> Result<(Value, u64)> {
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
        let (stored, stored_disk) = object_dir_size_pair(&self.objects)?;
        let (quarantined, quarantined_disk) = object_dir_size_pair(&self.root.join("quarantine"))?;
        let mut remaining_quarantined = quarantined;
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
        let pool_pruned =
            opts.prune && (!opts.apply || apply_objects) && pool.prune_missing_blobs(&self.objects);
        if pool_pruned && opts.apply && apply_objects {
            pool.save(&self.root)?;
        }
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
        let max_size_deficit = usage.saturating_sub(self.policy.max_size.unwrap_or(u64::MAX));
        let needed = max_size_deficit.max(free_deficit);
        let budget_unsatisfied = |managed_reduced: u64, reclaimed: u64| {
            managed_reduced < max_size_deficit || reclaimed < free_deficit
        };
        let mut managed_reduced = 0u64;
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
                let delta = self.evict_slot(slot, "evict_orphan", &mut state)?;
                reclaimed = reclaimed.saturating_add(delta);
                managed_reduced = managed_reduced.saturating_add(delta);
                removed.insert(slot.path);
            }
            for slot in &mut idle {
                if removed.contains(slot.path)
                    || !(slot.meta.expired(self.policy.incremental_days)
                        || budget_unsatisfied(managed_reduced, reclaimed))
                {
                    continue;
                }
                if !slot.archived {
                    let target = slot.path.join("target");
                    let mut removed_inc = false;
                    let mut removed_ids = HashSet::new();
                    for path in incremental(&target)? {
                        let mut inc_seen = HashSet::new();
                        let inc_report =
                            pack::size_pair_with_inodes_tolerant(&path, &mut inc_seen)?;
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
                                    managed_reduced = managed_reduced.saturating_add(*len);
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
                let inc_delta = self.prune_archived_incrementals(
                    slot,
                    opts.apply,
                    apply_objects,
                    &mut refs,
                    &mut plans,
                )?;
                reclaimed = reclaimed.saturating_add(inc_delta);
                managed_reduced = managed_reduced.saturating_add(inc_delta);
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
                        let orphan_delta = remove_orphan_object(&path, apply_objects, &mut plans)?;
                        reclaimed = reclaimed.saturating_add(orphan_delta);
                        managed_reduced = managed_reduced.saturating_add(orphan_delta);
                    }
                }
                let quarantine_dir = self.root.join("quarantine");
                if is_plain_dir(&quarantine_dir) {
                    let now = now_secs();
                    let q_entries = match fs::read_dir(&quarantine_dir) {
                        Ok(it) => Some(it),
                        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                        Err(err) => return Err(err.into()),
                    };
                    let mut remaining = 0usize;
                    let mut q_files = Vec::new();
                    let mut q_inode_refs: HashMap<scan::Id, (usize, usize, Option<u64>)> =
                        HashMap::new();
                    for item in q_entries.into_iter().flatten() {
                        let item = item?;
                        let path = item.path();
                        let meta = match path.symlink_metadata() {
                            Ok(m) => m,
                            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                            Err(err) => return Err(err.into()),
                        };
                        if !is_plain_path(&path, &meta) || !meta.is_file() {
                            remaining += 1;
                            continue;
                        }
                        let id = match scan::identity(&path, &meta) {
                            Ok(id) => id,
                            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                            Err(err) => return Err(err.into()),
                        };
                        let links = crate::fs_util::path_link_count(&path, &meta);
                        #[cfg(not(any(unix, windows)))]
                        let count_key = id.clone();
                        #[cfg(any(unix, windows))]
                        let count_key = id;
                        let entry = q_inode_refs.entry(count_key).or_insert((0, 0, Some(0)));
                        entry.0 += 1;
                        entry.1 += 1;
                        entry.2 = match (entry.2, links) {
                            (Some(cur), Some(l)) => Some(cur.max(l)),
                            _ => None,
                        };
                        q_files.push((path, meta, id));
                    }
                    for (path, meta, id) in q_files {
                        let quarantined_at = quarantine_timestamp_secs(&path).or_else(|| {
                            meta.modified()
                                .ok()
                                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                .map(|d| d.as_secs())
                        });
                        let old_enough = quarantined_at
                            .is_some_and(|ts| now.saturating_sub(ts) >= QUARANTINE_RETENTION_SECS);
                        let should_remove = opts.clear_pool
                            || !opts.keep_recent_quarantine
                            || old_enough
                            || budget_unsatisfied(managed_reduced, reclaimed);
                        if !should_remove {
                            remaining += 1;
                            continue;
                        }
                        if opts.apply {
                            if ensure_regular(&path).is_err() {
                                remaining += 1;
                                continue;
                            }
                            fs::remove_file(&path)?;
                        }
                        let mut freed_bytes = 0u64;
                        let mut removed_usage = 0u64;
                        if let Some((q_left, q_initial, total_links)) = q_inode_refs.get_mut(&id) {
                            *q_left = q_left.saturating_sub(1);
                            if *q_left == 0 {
                                removed_usage = meta.len();
                                if total_links.is_some_and(|n| {
                                    n <= u64::try_from(*q_initial).unwrap_or(u64::MAX)
                                }) {
                                    freed_bytes = meta.len();
                                }
                            }
                        }
                        if opts.apply {
                            remaining_quarantined =
                                remaining_quarantined.saturating_sub(removed_usage);
                        }
                        plans.push(
                            json!({"action": "quarantine", "path": path, "bytes": freed_bytes}),
                        );
                        managed_reduced = managed_reduced.saturating_add(removed_usage);
                        reclaimed = reclaimed.saturating_add(freed_bytes);
                    }
                    if apply_objects && remaining == 0 {
                        let _ = fs::remove_dir(&quarantine_dir);
                    }
                }
            }
            for slot in &idle {
                if removed.contains(slot.path)
                    || (!slot.meta.expired(self.policy.inactive_days)
                        && !budget_unsatisfied(managed_reduced, reclaimed))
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
                let evict_delta = self.evict_slot(slot, "evict", &mut state)?;
                reclaimed = reclaimed.saturating_add(evict_delta);
                managed_reduced = managed_reduced.saturating_add(evict_delta);
                removed.insert(slot.path);
            }
            let pool_budget = if opts.clear_pool || budget_unsatisfied(managed_reduced, reclaimed) {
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
                let orphan_delta =
                    remove_orphan_object(&self.objects.join(&hash), apply_objects, &mut plans)?;
                reclaimed = reclaimed.saturating_add(orphan_delta);
                managed_reduced = managed_reduced.saturating_add(orphan_delta);
            }
            if opts.apply && opts.clear_pool {
                crate::metadata::clear_cache(&self.root);
            }
            let live_refs: HashSet<String> = refs
                .iter()
                .filter(|(_, count)| **count > 0)
                .map(|(k, _)| k.clone())
                .collect();
            let hot_budget = if opts.clear_pool || budget_unsatisfied(managed_reduced, reclaimed) {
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
            managed_reduced = managed_reduced.saturating_add(hot_reclaimed);
            if opts.apply && plans.len() > prev_plan_len {
                let (hb, hd) = hot::size_pair(&self.hot).unwrap_or((0, 0));
                hot_bytes = hb;
                hot_disk_bytes = hd;
            }
        } else if gc_deferred {
            for slot in &mut idle {
                if removed.contains(slot.path)
                    || slot.archived
                    || !(slot.meta.expired(self.policy.incremental_days)
                        || budget_unsatisfied(managed_reduced, reclaimed))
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
                    managed_reduced = managed_reduced.saturating_add(bytes);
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
                    false,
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
                                yield_on_demand: false,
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
        let remaining_deficit = max_size_deficit
            .saturating_sub(managed_reduced)
            .max(free_deficit.saturating_sub(reclaimed));
        Ok((
            json!({
                "root": self.root,
                "policy": self.policy,
                "slots": summary,
                "incompatible_slots": incompatible_slots,
                "active_excluded": busy,
                "quarantine_bytes": if opts.apply && apply_objects {
                    remaining_quarantined
                } else {
                    quarantined
                },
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
                "background_status": read_background_status(&self.root),
                "actions": plans
            }),
            remaining_deficit,
        ))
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
        let (result, mut remaining) = self.collect_inner(CollectOpts {
            apply: true,
            pack_days: self.policy.cold_days,
            prune: true,
            keep_recent_quarantine: true,
            protected,
            ..Default::default()
        })?;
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

mod meta;
mod restore;
pub(crate) use meta::{
    CollectOpts, Meta, Reserve, clear_slot_yield, incremental, remove_orphan_object, remove_slot,
    request_slot_yield, slot_yield_requested,
};
use meta::{EvictState, IdleSlot, SLOT_STAGING, SlotRow, cleanup_slot_temps, refresh_slot_bytes};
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

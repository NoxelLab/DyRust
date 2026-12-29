use crate::{
    CommandKind, adopt, auto, blob, cargo_home,
    display::{self, ReportKind},
    fs_util::{
        LockGuard, available_space, ensure_dir, ensure_dir_create, ensure_regular, is_lock_held,
        is_plain, is_plain_dir, is_plain_path, now_secs, open_lock, open_lock_shared,
        project_missing, read_json, remove_dir_all_safe, spawn_detached, try_open_lock_exclusive,
        try_open_lock_existing_exclusive, valid_key, write_json, write_json_atomic,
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
    fs, io,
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
    _guard: Option<LockGuard>,
}

static STORAGE_DIR_OVERRIDE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub(crate) const SEED_PENDING_FILE: &str = "seed-pending.json";
pub(crate) const RESTORE_PENDING_FILE: &str = "restore-pending.json";

pub(crate) fn is_slot_quarantined(slot: &Path) -> bool {
    [SEED_PENDING_FILE, RESTORE_PENDING_FILE]
        .iter()
        .any(|name| {
            !matches!(
                slot.join(name).symlink_metadata(),
                Err(err) if err.kind() == io::ErrorKind::NotFound
            )
        })
}

#[cfg(test)]
std::thread_local! {
    static FAIL_CREATE_RESTORE_PENDING_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn set_fail_create_restore_pending_once(val: bool) -> bool {
    FAIL_CREATE_RESTORE_PENDING_ONCE.with(|c| c.replace(val))
}

pub(crate) fn create_restore_pending_marker(slot: &Path) -> Result<()> {
    #[cfg(test)]
    if FAIL_CREATE_RESTORE_PENDING_ONCE.with(|c| c.replace(false)) {
        anyhow::bail!("injected restore-pending marker write failure");
    }
    let marker_path = slot.join(RESTORE_PENDING_FILE);
    crate::fs_util::write_json_noclobber(&marker_path, &json!({ "ts": now_secs() }), true)?;
    crate::fs_util::sync_dir_strict(slot)
}

#[cfg(test)]
pub(crate) fn write_restore_quarantine(slot: &Path, reason: &str) -> Result<()> {
    write_json_atomic(
        &slot.join(RESTORE_PENDING_FILE),
        &json!({ "reason": reason, "ts": now_secs() }),
        true,
    )?;
    crate::fs_util::sync_dir_strict(slot)
}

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
        .join(".dyrust")
        .join("storage"))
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

pub(crate) fn uninitialized_managed_report(root: &Path) -> Value {
    let policy = Policy::built_in_defaults();
    let free = free_space_for(root);
    let backend = os_compress::detect_backend(root);
    let root_buf = root.to_owned();
    let report = model::ManagedReport::uninitialized(
        &root_buf,
        &policy,
        backend.as_str(),
        backend.is_supported(),
        free,
    );
    serde_json::to_value(report)
        .unwrap_or_else(|_| json!({ "root": root.to_string_lossy(), "applied": false }))
}

pub(crate) fn inspect_readonly(settings: &settings::Settings) -> Result<Value> {
    if let Some(root) = uninitialized_root()? {
        let mut info = uninitialized_managed_report(&root);
        let policy_enabled = Policy::built_in_defaults().enabled;
        info["exists"] = json!(false);
        info["settings"] = settings.report(policy_enabled);
        return Ok(info);
    }
    let mut store = Store::open_readonly()?;
    store.apply_default_policy();
    let mut info = store.collect(CollectOpts::default())?;
    info["exists"] = json!(true);
    info["settings"] = settings.report(store.policy.enabled);
    Ok(info)
}

pub(crate) struct OwnedSlotStaging {
    path: PathBuf,
    dir_id: scan::Id,
    armed: bool,
}

impl OwnedSlotStaging {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn dir_id(&self) -> scan::Id {
        self.dir_id
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for OwnedSlotStaging {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let _ = crate::fs_util::remove_dir_all_checked(&self.path, &self.dir_id);
    }
}

pub(crate) fn slot_staging_dir(slots: &Path) -> Result<OwnedSlotStaging> {
    let dir = tempfile::Builder::new()
        .prefix(SLOT_STAGING)
        .rand_bytes(12)
        .tempdir_in(slots)?;
    let name = dir
        .path()
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid slot staging dir name")?
        .to_owned();
    let id = crate::fs_util::dir_identity(dir.path())
        .with_context(|| format!("inspect slot staging dir {}", dir.path().display()))?;
    let path = dir.keep();
    let marker = meta::StagingOwnerMarker {
        owner: meta::SLOT_STAGING_OWNER_MAGIC.to_owned(),
        name,
        id: crate::fs_util::format_scan_id(&id),
    };
    let marker_path = path.join(SLOT_STAGING_OWNER_FILE);
    crate::fs_util::write_json_noclobber(&marker_path, &marker, true)?;
    Ok(OwnedSlotStaging {
        path,
        dir_id: id,
        armed: true,
    })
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

fn scan_incompatible_slot_report(
    slot: &Path,
    seen: &mut HashSet<scan::Id>,
) -> pack::SlotSizeReport {
    if !is_plain_dir(slot) {
        return pack::SlotSizeReport {
            slot_logical: 0,
            slot_disk: 0,
            add_logical: 0,
            add_disk: 0,
            inodes: Vec::new(),
        };
    }
    pack::size_pair_with_inodes_tolerant(slot, seen).unwrap_or(pack::SlotSizeReport {
        slot_logical: 0,
        slot_disk: 0,
        add_logical: 0,
        add_disk: 0,
        inodes: Vec::new(),
    })
}

fn scan_legacy_probes(root: &Path) -> Vec<(PathBuf, u64, u64)> {
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in entries.flatten() {
        let name = item.file_name();
        if !name
            .to_str()
            .is_some_and(|s| s.starts_with("probe-") && s.ends_with(".json"))
        {
            continue;
        }
        let path = item.path();
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if !is_plain_path(&path, &meta) || !meta.is_file() {
            continue;
        }
        let disk = crate::fs_util::file_disk_bytes(&path, &meta);
        out.push((path, meta.len(), disk));
    }
    out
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
        Self::open_impl(None)
    }

    pub(crate) fn open_with_deadline(deadline: std::time::Instant) -> Result<Self> {
        Self::open_impl(Some(deadline))
    }

    fn acquire_store_lock(
        store_lock: &Path,
        deadline: Option<std::time::Instant>,
    ) -> Result<LockGuard> {
        if let Some(deadline) = deadline {
            loop {
                if let Some(g) = try_open_lock_exclusive(store_lock)? {
                    return Ok(g);
                }
                if std::time::Instant::now() >= deadline {
                    return Err(auto::Busy.into());
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        } else {
            open_lock(store_lock)
        }
    }

    fn open_impl(deadline: Option<std::time::Instant>) -> Result<Self> {
        Self::open_at_base_impl(storage_base()?, deadline)
    }

    #[cfg(test)]
    pub(crate) fn open_at_base(base: PathBuf) -> Result<Self> {
        Self::open_at_base_impl(base, None)
    }

    fn open_at_base_impl(base: PathBuf, deadline: Option<std::time::Instant>) -> Result<Self> {
        match base.symlink_metadata() {
            Ok(m) => ensure!(is_plain(&m) && m.is_dir(), "unsafe storage base"),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                crate::fs_util::create_dir_all_synced(&base)?;
            }
            Err(e) => return Err(e.into()),
        }
        let store_lock = base.join(".dyrust-storage.lock");
        let guard = Self::acquire_store_lock(&store_lock, deadline)?;
        let gc_lock = base.join(".dyrust-gc.lock");
        let root = base.join("managed-v1");
        let marker = root.join("owner");
        if !root.try_exists()? {
            fs::create_dir(&root)?;
            let root_id = crate::fs_util::dir_identity(&root)?;
            let mut root_guard = crate::fs_util::EmptyDirRemoveOnDrop::new(root.clone(), root_id);
            let init_res = (|| -> Result<()> {
                let marker_id =
                    crate::fs_util::write_json_durable_no_dir_sync(&marker, &"dyrust-managed-v1")?;
                #[cfg(test)]
                after_store_init_marker_hook(&root, &marker);
                let sync_res = crate::fs_util::sync_dir_strict(&root)
                    .and_then(|()| crate::fs_util::sync_dir_strict(&base));
                if let Err(err) = sync_res {
                    if crate::fs_util::dir_identity(&root).ok().as_ref() == Some(&root_id)
                        && let Ok(mf) = crate::fs_util::open_regular_read(&marker)
                        && crate::scan::identity_from_file(&marker, &mf).ok().as_ref()
                            == Some(&marker_id)
                        && crate::fs_util::single_link(&mf).unwrap_or(false)
                    {
                        drop(mf);
                        let _ = fs::remove_file(&marker);
                    }
                    return Err(err);
                }
                Ok(())
            })();
            if let Err(err) = init_res {
                drop(root_guard);
                return Err(err);
            }
            root_guard.disarm();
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

    fn scan_slot_entries(&self, recover: bool) -> Result<(Vec<SlotRow>, Vec<Value>)> {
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
        let mut incompat_seen = HashSet::new();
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
                    "path": slot.to_string_lossy(),
                    "reason": "not a plain directory",
                    "bytes": 0u64,
                    "disk_bytes": 0u64,
                }));
                continue;
            }
            let mut meta = match read_json::<Meta>(&slot.join("meta.json")) {
                Ok(m) => m,
                Err(err) => {
                    let report = scan_incompatible_slot_report(&slot, &mut incompat_seen);
                    incompatible.push(json!({
                        "slot": id_str,
                        "path": slot.to_string_lossy(),
                        "reason": err.to_string(),
                        "bytes": report.slot_logical,
                        "disk_bytes": report.slot_disk,
                    }));
                    continue;
                }
            };
            match meta.id() {
                Ok(computed) if computed == id_str => {
                    if recover {
                        meta.recover(&slot)?;
                    } else if meta.is_stale_running(&slot) {
                        meta.running = false;
                    }
                    rows.push((slot, meta));
                }
                Ok(_) => {
                    let report = scan_incompatible_slot_report(&slot, &mut incompat_seen);
                    incompatible.push(json!({
                        "slot": id_str,
                        "path": slot.to_string_lossy(),
                        "reason": "managed slot identity mismatch",
                        "bytes": report.slot_logical,
                        "disk_bytes": report.slot_disk,
                    }));
                }
                Err(err) => {
                    let report = scan_incompatible_slot_report(&slot, &mut incompat_seen);
                    incompatible.push(json!({
                        "slot": id_str,
                        "path": slot.to_string_lossy(),
                        "reason": err.to_string(),
                        "bytes": report.slot_logical,
                        "disk_bytes": report.slot_disk,
                    }));
                }
            }
        }
        rows.sort_by_key(|(_, m)| (m.retention(), m.last_used));
        Ok((rows, incompatible))
    }

    pub(crate) fn inventories_readonly(&self) -> Result<(Vec<SlotRow>, Vec<Value>)> {
        self.scan_slot_entries(false)
    }

    fn inventories_with_incompatible(&self) -> Result<(Vec<SlotRow>, Vec<Value>)> {
        self.scan_slot_entries(true)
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

    fn scan_slots_and_refs<'a>(
        &self,
        slots: &'a [SlotRow],
        opts: ScanSlotsOpts<'_>,
        incompatible_slots: &mut Vec<Value>,
    ) -> Result<SlotScanState<'a>> {
        let ScanSlotsOpts {
            tolerant_read,
            recover_corrupt,
            protected,
            prune_pool,
            save_pruned_pool,
        } = opts;
        let mut refs = BTreeMap::<String, usize>::new();
        let mut pool_hashes = HashSet::<String>::new();
        let mut archive_hashes = HashSet::<String>::new();
        let mut corrupt_pool = false;
        let mut pool = match PoolIndex::load(&self.root) {
            Ok(p) => p,
            Err(_) if tolerant_read => PoolIndex::default(),
            Err(_) if recover_corrupt => {
                corrupt_pool = true;
                PoolIndex::default()
            }
            Err(err) => return Err(err),
        };
        if prune_pool && pool.prune_missing_blobs(&self.objects) && save_pruned_pool {
            pool.save(&self.root)?;
        }
        for item in pool.profiles.values().flat_map(BTreeMap::values) {
            for e in item.entries.values().filter(|e| !e.hash.is_empty()) {
                *refs.entry(e.hash.clone()).or_default() += 1;
                pool_hashes.insert(e.hash.clone());
            }
        }
        let mut live_ids = HashSet::<scan::Id>::new();
        let mut live_inode_refs = HashMap::<scan::Id, (u64, usize)>::new();
        let mut idle = Vec::new();
        let mut summary = Vec::new();
        let mut busy = 0usize;
        let mut add_logical = 0u64;
        let mut add_disk = 0u64;
        let mut total_logical = 0u64;
        for (path, meta) in slots {
            let has_archive = path.join("archive.json").try_exists()?;
            let archive = if has_archive {
                match SlotArchive::read(path) {
                    Ok(a) => Some(a),
                    Err(_) if tolerant_read => None,
                    Err(err) if recover_corrupt => {
                        if let Some(id_str) = path.file_name().and_then(|s| s.to_str()) {
                            incompatible_slots.push(json!({
                                "slot": id_str,
                                "path": path.to_string_lossy(),
                                "reason": format!("corrupt archive.json: {err}"),
                                "bytes": 0u64,
                                "disk_bytes": 0u64,
                            }));
                        }
                        continue;
                    }
                    Err(err) => return Err(err),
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
            let is_protected = Some(path.as_path()) == protected;
            let slot_busy =
                meta.running || (!is_protected && is_lock_held(&path.join("lease.lock")));
            let active = slot_busy || is_protected;
            let fallback_report = pack::SlotSizeReport {
                slot_logical: meta.bytes,
                slot_disk: meta.bytes,
                add_logical: meta.bytes,
                add_disk: meta.bytes,
                inodes: Vec::new(),
            };
            let size_report = if slot_busy {
                busy += 1;
                pack::size_pair_with_inodes_tolerant(&path.join("target"), &mut live_ids)
                    .unwrap_or(fallback_report)
            } else if tolerant_read {
                pack::size_pair_with_inodes_tolerant(&path.join("target"), &mut live_ids)
                    .unwrap_or(fallback_report)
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
            add_logical = add_logical.saturating_add(size_report.add_logical);
            add_disk = add_disk.saturating_add(size_report.add_disk);
            total_logical = total_logical.saturating_add(logical_bytes);
            summary.push(model::SlotSummary {
                project: meta.project.clone(),
                target_dir: meta.target_dir.clone(),
                slot: meta.slot.clone(),
                active,
                archived,
                orphaned,
                packed_profiles,
                unpacked_profiles,
                bytes: unpacked_bytes,
                disk_bytes: unpacked_disk_bytes,
                logical_bytes,
                seeded_bytes: meta.seeded_bytes,
                last_used: meta.last_used,
                builds: meta.builds,
                rebuild_ms: meta.cost_ms,
            });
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
        Ok(SlotScanState {
            pool,
            corrupt_pool,
            refs,
            pool_hashes,
            archive_hashes,
            live_ids,
            live_inode_refs,
            idle,
            summary,
            busy,
            add_logical,
            add_disk,
            total_logical,
        })
    }

    fn scan_hot_usage(
        &self,
        live_ids: &mut HashSet<scan::Id>,
        live_inode_refs: &mut HashMap<scan::Id, (u64, usize)>,
    ) -> Result<(u64, u64, u64, u64)> {
        let (mut hot_bytes, mut hot_disk_bytes, mut extra_hot, mut extra_hot_disk) =
            (0u64, 0u64, 0u64, 0u64);
        if !self.hot.try_exists()? {
            return Ok((0, 0, 0, 0));
        }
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
        Ok((hot_bytes, hot_disk_bytes, extra_hot, extra_hot_disk))
    }

    fn compute_object_breakdown(
        &self,
        archive_hashes: &HashSet<String>,
        pool_hashes: &HashSet<String>,
    ) -> model::ObjectUsageBreakdown {
        let mut out = model::ObjectUsageBreakdown::default();
        for hash in archive_hashes.union(pool_hashes) {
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
                out.archive_objects_bytes = out.archive_objects_bytes.saturating_add(len);
            }
            if in_pool {
                out.pool_objects_bytes = out.pool_objects_bytes.saturating_add(len);
                if !in_archive {
                    out.pool_only_objects_bytes = out.pool_only_objects_bytes.saturating_add(len);
                }
            }
        }
        out
    }

    fn prune_quarantine_dir(
        &self,
        opts: &CollectOpts<'_>,
        apply_objects: bool,
        state: &mut QuarantinePruneState<'_>,
    ) -> Result<()> {
        let quarantine_dir = self.root.join("quarantine");
        if !is_plain_dir(&quarantine_dir) {
            return Ok(());
        }
        let now = now_secs();
        let q_entries = match fs::read_dir(&quarantine_dir) {
            Ok(it) => Some(it),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(err.into()),
        };
        let mut remaining = 0usize;
        let mut q_files = Vec::new();
        let mut q_inode_refs: HashMap<scan::Id, (usize, usize, Option<u64>)> = HashMap::new();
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
                || *state.managed_reduced < state.max_size_deficit
                || *state.reclaimed < state.free_deficit;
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
                    if total_links
                        .is_some_and(|n| n <= u64::try_from(*q_initial).unwrap_or(u64::MAX))
                    {
                        freed_bytes = meta.len();
                    }
                }
            }
            if opts.apply {
                *state.remaining_quarantined =
                    state.remaining_quarantined.saturating_sub(removed_usage);
            }
            state
                .plans
                .push(json!({"action": "quarantine", "path": path.to_string_lossy(), "bytes": freed_bytes}));
            *state.managed_reduced = state.managed_reduced.saturating_add(removed_usage);
            *state.reclaimed = state.reclaimed.saturating_add(freed_bytes);
        }
        if apply_objects && remaining == 0 {
            let _ = fs::remove_dir(&quarantine_dir);
        }
        Ok(())
    }

    fn prune_slots_and_caches(&self, ctx: &mut PrunePassCtx<'_, '_>) -> Result<()> {
        let opts = ctx.opts;
        let apply_objects = ctx.apply_objects;
        let gc_held_exclusive = ctx.gc_held_exclusive;
        let gc_deferred = ctx.gc_deferred;
        let max_size_deficit = ctx.max_size_deficit;
        let free_deficit = ctx.free_deficit;
        let pool_crates_before = ctx.pool_crates_before;
        let budget_unsatisfied = |managed_reduced: u64, reclaimed: u64| {
            managed_reduced < max_size_deficit || reclaimed < free_deficit
        };
        let refs = &mut *ctx.refs;
        let live_inode_refs = &mut *ctx.live_inode_refs;
        let idle = &mut *ctx.idle;
        let pool = &mut *ctx.pool;
        let removed = &mut *ctx.removed;
        let mut remaining_quarantined = *ctx.remaining_quarantined;
        let mut managed_reduced = *ctx.managed_reduced;
        let mut reclaimed = *ctx.reclaimed;
        let mut hot_bytes = *ctx.hot_bytes;
        let mut hot_disk_bytes = *ctx.hot_disk_bytes;
        let plans = &mut *ctx.plans;
        if opts.prune && (!opts.apply || gc_held_exclusive) {
            for slot in idle.iter() {
                if !slot.orphaned || (!opts.include_quarantined && is_slot_quarantined(slot.path)) {
                    continue;
                }
                let mut state = EvictState {
                    apply: opts.apply,
                    apply_objects,
                    refs,
                    live_inode_refs,
                    plans,
                };
                let delta = self.evict_slot(slot, "evict_orphan", &mut state)?;
                reclaimed = reclaimed.saturating_add(delta);
                managed_reduced = managed_reduced.saturating_add(delta);
                removed.insert(slot.path);
            }
            for slot in idle.iter_mut() {
                if removed.contains(slot.path)
                    || (!opts.include_quarantined && is_slot_quarantined(slot.path))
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
                        plans.push(json!({"action": "incremental", "path": path.to_string_lossy(), "bytes": bytes}));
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
                let inc_delta =
                    self.prune_archived_incrementals(slot, opts.apply, apply_objects, refs, plans)?;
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
                        let orphan_delta = remove_orphan_object(&path, apply_objects, plans)?;
                        reclaimed = reclaimed.saturating_add(orphan_delta);
                        managed_reduced = managed_reduced.saturating_add(orphan_delta);
                    }
                }
                let mut q_state = QuarantinePruneState {
                    max_size_deficit,
                    free_deficit,
                    managed_reduced: &mut managed_reduced,
                    reclaimed: &mut reclaimed,
                    remaining_quarantined: &mut remaining_quarantined,
                    plans,
                };
                self.prune_quarantine_dir(opts, apply_objects, &mut q_state)?;
            }
            for slot in idle.iter() {
                if removed.contains(slot.path)
                    || (!opts.include_quarantined && is_slot_quarantined(slot.path))
                    || (!slot.meta.expired(self.policy.inactive_days)
                        && !budget_unsatisfied(managed_reduced, reclaimed))
                {
                    continue;
                }
                let mut state = EvictState {
                    apply: opts.apply,
                    apply_objects,
                    refs,
                    live_inode_refs,
                    plans,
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
                pool.evict_to_budget(pool_budget, &self.objects, refs, plans)?;
            if opts.apply && pool.crate_count() != pool_crates_before {
                pool.save(&self.root)?;
            }
            for hash in orphan_pool_hashes {
                let orphan_delta =
                    remove_orphan_object(&self.objects.join(&hash), apply_objects, plans)?;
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
                Some(live_inode_refs),
                plans,
            )?;
            reclaimed = reclaimed.saturating_add(hot_reclaimed);
            managed_reduced = managed_reduced.saturating_add(hot_reclaimed);
            if opts.apply && plans.len() > prev_plan_len {
                let (hb, hd) = hot::size_pair(&self.hot).unwrap_or((0, 0));
                hot_bytes = hb;
                hot_disk_bytes = hd;
            }
        } else if gc_deferred {
            for slot in idle.iter_mut() {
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
                    plans.push(json!({"action": "incremental", "path": path.to_string_lossy(), "bytes": bytes}));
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
        if opts.prune && opts.include_quarantined && (!opts.apply || gc_held_exclusive) {
            if ctx.corrupt_pool {
                let pool_dir = self.root.join("pool");
                let pool_index = pool_dir.join("index.json");
                let pool_meta = if is_plain_dir(&pool_dir) {
                    match pool_index.symlink_metadata() {
                        Ok(m) if is_plain_path(&pool_index, &m) && m.is_file() => Some(m),
                        _ => None,
                    }
                } else {
                    None
                };
                if let Some(m) = pool_meta {
                    let bytes = m.len();
                    let removed_ok = if opts.apply && apply_objects {
                        ensure_regular(&pool_index)?;
                        match fs::remove_file(&pool_index) {
                            Ok(()) => true,
                            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
                            Err(err) => return Err(err.into()),
                        }
                    } else {
                        true
                    };
                    if removed_ok {
                        plans.push(json!({
                            "action": "corrupt_pool",
                            "path": pool_index.to_string_lossy(),
                            "bytes": bytes,
                        }));
                        reclaimed = reclaimed.saturating_add(bytes);
                        managed_reduced = managed_reduced.saturating_add(bytes);
                    }
                }
            }
            let mut kept = Vec::with_capacity(ctx.incompatible_slots.len());
            for entry in ctx.incompatible_slots.drain(..) {
                let Some(slot_id) = entry["slot"]
                    .as_str()
                    .filter(|s| valid_key(s))
                    .map(str::to_owned)
                else {
                    kept.push(entry);
                    continue;
                };
                let slot_path = self.slots.join(&slot_id);
                if Some(slot_path.as_path()) == opts.protected
                    || slot_path.parent() != Some(self.slots.as_path())
                    || !is_plain_dir(&slot_path)
                {
                    kept.push(entry);
                    continue;
                }
                let Ok(Some(lock_guard)) =
                    try_open_lock_existing_exclusive(&slot_path.join("lease.lock"))
                else {
                    kept.push(entry);
                    continue;
                };
                if crate::adopt::target_is_locked_tolerant(&slot_path.join("target"))
                    .unwrap_or(true)
                {
                    kept.push(entry);
                    continue;
                }
                let bytes = entry["bytes"].as_u64().unwrap_or(0);
                if opts.apply {
                    #[cfg(windows)]
                    drop(lock_guard);
                    remove_slot(&slot_path)?;
                    #[cfg(not(windows))]
                    drop(lock_guard);
                } else {
                    drop(lock_guard);
                    kept.push(entry);
                }
                let mut evict_reclaimed = 0u64;
                if let Some(inodes) = ctx.incompatible_inodes.get(&slot_id) {
                    for (id, _) in inodes {
                        if let Some((len, count)) = live_inode_refs.get_mut(id)
                            && *count > 0
                        {
                            *count -= 1;
                            if *count == 0 {
                                evict_reclaimed = evict_reclaimed.saturating_add(*len);
                            }
                        }
                    }
                } else {
                    evict_reclaimed = bytes;
                }
                plans.push(json!({
                    "action": "evict_incompatible",
                    "path": slot_path.to_string_lossy(),
                    "bytes": evict_reclaimed,
                }));
                reclaimed = reclaimed.saturating_add(evict_reclaimed);
                managed_reduced = managed_reduced.saturating_add(evict_reclaimed);
            }
            *ctx.incompatible_slots = kept;
            for (probe_path, len, _) in ctx.legacy_probes {
                if opts.apply {
                    match probe_path.symlink_metadata() {
                        Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                        Err(err) => return Err(err.into()),
                        Ok(_) => {}
                    }
                    ensure_regular(probe_path)?;
                    match fs::remove_file(probe_path) {
                        Ok(()) => {}
                        Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                        Err(err) => return Err(err.into()),
                    }
                }
                plans.push(json!({
                    "action": "legacy_probe",
                    "path": probe_path.to_string_lossy(),
                    "bytes": *len,
                }));
                reclaimed = reclaimed.saturating_add(*len);
                managed_reduced = managed_reduced.saturating_add(*len);
            }
        }
        *ctx.remaining_quarantined = remaining_quarantined;
        *ctx.managed_reduced = managed_reduced;
        *ctx.reclaimed = reclaimed;
        *ctx.hot_bytes = hot_bytes;
        *ctx.hot_disk_bytes = hot_disk_bytes;
        Ok(())
    }

    fn pack_and_compress_slots(&self, ctx: &mut PackPassCtx<'_, '_>) -> Result<bool> {
        let opts = ctx.opts;
        let slots = ctx.slots;
        let idle = ctx.idle;
        let removed = ctx.removed;
        let gc_held_exclusive = ctx.gc_held_exclusive;
        let in_place_backend = ctx.in_place_backend;
        let plans = &mut *ctx.plans;
        let mut harvested = false;
        if opts.pack_days.is_some() {
            let mut shared_primary_slots = HashSet::<PathBuf>::new();
            for slot in idle.iter() {
                if let Some(only) = opts.only_slot
                    && slot.path.file_name().and_then(|s| s.to_str()) != Some(only)
                {
                    continue;
                }
                if removed.contains(slot.path)
                    || is_slot_quarantined(slot.path)
                    || !slot.meta.expired(opts.pack_days)
                {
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
                        plans.push(action_skip_unsupported(slot.path, target_bytes, None));
                    } else if opts.apply {
                        let Ok(Some(_slot_lock)) =
                            try_open_lock_exclusive(&slot.path.join("lease.lock"))
                        else {
                            continue;
                        };
                        if is_slot_quarantined(slot.path) {
                            continue;
                        }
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
                        plans.push(action_compress_in_place(slot.path, actual_bytes, &st, None));
                    } else {
                        plans.push(json!({
                            "action": "compress_in_place",
                            "path": slot.path.to_string_lossy(),
                            "bytes": target_bytes,
                        }));
                    }
                    continue;
                }
                if !self.can_pack(target_bytes)? {
                    plans.push(
                        json!({"action": "skip_low_space", "path": slot.path.to_string_lossy()}),
                    );
                    continue;
                }
                if opts.apply {
                    let Ok(Some(_slot_lock)) =
                        try_open_lock_exclusive(&slot.path.join("lease.lock"))
                    else {
                        continue;
                    };
                    if is_slot_quarantined(slot.path) {
                        continue;
                    }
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
                        plans.push(json!({"action": "skip_low_space", "path": slot.path.to_string_lossy()}));
                        continue;
                    }
                    plans.push(json!({"action": "pack", "path": slot.path.to_string_lossy(), "bytes": actual_bytes}));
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
                    plans.push(json!({"action": "pack", "path": slot.path.to_string_lossy(), "bytes": target_bytes}));
                }
            }
            if opts.apply
                && opts.in_place
                && in_place_backend.is_supported()
                && !shared_primary_slots.is_empty()
            {
                let candidate_slots: Vec<PathBuf> = idle
                    .iter()
                    .filter(|s| !removed.contains(s.path) && !is_slot_quarantined(s.path))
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
                let excluded_targets =
                    collect_excluded_targets(slots, min_age_days, opts.protected, None);
                let targets = collect_safe_final_target_dirs(
                    &self.root,
                    idle.iter()
                        .filter(|s| !is_slot_quarantined(s.path))
                        .map(|s| (s.path, s.meta, s.orphaned)),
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
                            plans.push(action_skip_unsupported(&td, bytes, Some("target")));
                        } else {
                            plans.push(json!({
                                "action": "compress_in_place",
                                "scope": "target",
                                "path": td.to_string_lossy(),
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
        Ok(harvested)
    }

    fn collect_inner(&self, opts: CollectOpts<'_>) -> Result<(Value, u64)> {
        ensure!(
            !self.read_only || !opts.apply,
            "read-only store cannot mutate"
        );
        let _gc_guard = if opts.prune && opts.apply && !opts.gc_exclusive {
            try_open_lock_exclusive(&self.gc_lock)?
        } else {
            None
        };
        let gc_held_exclusive = opts.gc_exclusive || _gc_guard.is_some();
        let apply_objects = opts.apply && gc_held_exclusive;
        let tolerant_read = self.read_only && !opts.prune;
        let (slots, mut incompatible_slots) = if self.read_only {
            self.inventories_readonly()?
        } else if opts.prune && opts.include_quarantined {
            self.inventories_with_incompatible()?
        } else {
            (self.inventories()?, Vec::new())
        };
        let legacy_probes = scan_legacy_probes(&self.root);
        let probe_bytes: u64 = legacy_probes
            .iter()
            .fold(0u64, |acc, (_, len, _)| acc.saturating_add(*len));
        let probe_disk_bytes: u64 = legacy_probes
            .iter()
            .fold(0u64, |acc, (_, _, disk)| acc.saturating_add(*disk));
        let mut plans = vec![];
        let (stored, stored_disk) = object_dir_size_pair(&self.objects)?;
        let (quarantined, quarantined_disk) = object_dir_size_pair(&self.root.join("quarantine"))?;
        let mut remaining_quarantined = quarantined;
        let recover_corrupt = opts.prune && opts.include_quarantined;
        let mut scan = self.scan_slots_and_refs(
            &slots,
            ScanSlotsOpts {
                tolerant_read,
                recover_corrupt,
                protected: opts.protected,
                prune_pool: opts.prune && (!opts.apply || apply_objects),
                save_pruned_pool: opts.apply && apply_objects,
            },
            &mut incompatible_slots,
        )?;
        let mut incompat_bytes = 0u64;
        let mut incompat_disk_bytes = 0u64;
        let mut incompatible_inodes = HashMap::<String, Vec<(scan::Id, u64)>>::new();
        for entry in &mut incompatible_slots {
            let Some(slot_id) = entry["slot"]
                .as_str()
                .filter(|s| valid_key(s))
                .map(str::to_owned)
            else {
                continue;
            };
            let slot_path = self.slots.join(&slot_id);
            let report = scan_incompatible_slot_report(&slot_path, &mut scan.live_ids);
            entry["bytes"] = json!(report.slot_logical);
            entry["disk_bytes"] = json!(report.slot_disk);
            incompat_bytes = incompat_bytes.saturating_add(report.add_logical);
            incompat_disk_bytes = incompat_disk_bytes.saturating_add(report.add_disk);
            for (id, len) in &report.inodes {
                #[cfg(not(any(unix, windows)))]
                let key = id.clone();
                #[cfg(any(unix, windows))]
                let key = *id;
                let count_entry = scan.live_inode_refs.entry(key).or_insert((*len, 0));
                count_entry.1 += 1;
            }
            incompatible_inodes.insert(slot_id, report.inodes);
        }
        let mut usage = stored
            .saturating_add(quarantined)
            .saturating_add(scan.add_logical)
            .saturating_add(incompat_bytes)
            .saturating_add(probe_bytes);
        let mut usage_disk = stored_disk
            .saturating_add(quarantined_disk)
            .saturating_add(scan.add_disk)
            .saturating_add(incompat_disk_bytes)
            .saturating_add(probe_disk_bytes);
        let (mut hot_bytes, mut hot_disk_bytes, extra_hot, extra_hot_disk) =
            self.scan_hot_usage(&mut scan.live_ids, &mut scan.live_inode_refs)?;
        usage = usage.saturating_add(extra_hot);
        usage_disk = usage_disk.saturating_add(extra_hot_disk);
        let in_place_backend =
            os_compress::detect_backend_with_mode(&self.root, opts.in_place_fast);
        let saved_bytes = scan.total_logical.saturating_sub(usage);
        let disk_saved_bytes = scan.total_logical.saturating_sub(usage_disk);
        let saved_percent = if scan.total_logical == 0 {
            0.0
        } else {
            ((saved_bytes as f64 / scan.total_logical as f64) * 1000.0).round() / 10.0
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
        let mut managed_reduced = 0u64;
        let mut reclaimed = 0u64;
        let mut removed = HashSet::new();
        let pool_crates_before = scan.pool.crate_count();
        let pool_logical_before = scan.pool.total_logical_bytes();
        let gc_deferred = opts.apply && opts.prune && !gc_held_exclusive;
        let mut refs = scan.refs;
        let mut live_inode_refs = scan.live_inode_refs;
        let mut idle = scan.idle;
        let mut pool = scan.pool;
        let mut prune_ctx = PrunePassCtx {
            opts: &opts,
            apply_objects,
            gc_held_exclusive,
            gc_deferred,
            max_size_deficit,
            free_deficit,
            pool_crates_before,
            refs: &mut refs,
            live_inode_refs: &mut live_inode_refs,
            idle: &mut idle,
            pool: &mut pool,
            removed: &mut removed,
            remaining_quarantined: &mut remaining_quarantined,
            managed_reduced: &mut managed_reduced,
            reclaimed: &mut reclaimed,
            hot_bytes: &mut hot_bytes,
            hot_disk_bytes: &mut hot_disk_bytes,
            corrupt_pool: scan.corrupt_pool,
            incompatible_slots: &mut incompatible_slots,
            incompatible_inodes: &incompatible_inodes,
            legacy_probes: &legacy_probes,
            plans: &mut plans,
        };
        self.prune_slots_and_caches(&mut prune_ctx)?;
        let (mut report_pool_crates, mut report_pool_logical) = if opts.apply {
            (pool.crate_count(), pool.total_logical_bytes())
        } else {
            (pool_crates_before, pool_logical_before)
        };
        let harvested = if opts.pack_days.is_some() {
            self.pack_and_compress_slots(&mut PackPassCtx {
                opts: &opts,
                slots: &slots,
                idle: &idle,
                removed: &removed,
                gc_held_exclusive,
                in_place_backend,
                plans: &mut plans,
            })?
        } else {
            false
        };
        if harvested && let Ok(updated_pool) = PoolIndex::load(&self.root) {
            report_pool_crates = updated_pool.crate_count();
            report_pool_logical = updated_pool.total_logical_bytes();
        }
        let breakdown = self.compute_object_breakdown(&scan.archive_hashes, &scan.pool_hashes);
        let remaining_deficit = max_size_deficit
            .saturating_sub(managed_reduced)
            .max(free_deficit.saturating_sub(reclaimed));
        let report = model::ManagedReport {
            root: &self.root,
            policy: &self.policy,
            slots: scan.summary,
            incompatible_slots,
            active_excluded: scan.busy,
            quarantine_bytes: if opts.apply && apply_objects {
                remaining_quarantined
            } else {
                quarantined
            },
            before_bytes: usage,
            before_disk_bytes: usage_disk,
            hot_bytes,
            hot_disk_bytes,
            disk_saved_bytes,
            in_place_backend: in_place_backend.as_str(),
            in_place_supported: in_place_backend.is_supported(),
            total_logical_bytes: scan.total_logical,
            saved_bytes,
            saved_percent,
            objects_bytes: stored,
            archive_objects_bytes: breakdown.archive_objects_bytes,
            pool_objects_bytes: breakdown.pool_objects_bytes,
            pool_only_objects_bytes: breakdown.pool_only_objects_bytes,
            pool_crates: report_pool_crates,
            pool_logical_bytes: report_pool_logical,
            free_before_bytes: Some(free),
            host_free_bytes: host_free,
            requested_bytes: needed,
            planned_removal_bytes: reclaimed,
            free_after_bytes: Some(available_space(&self.root)?),
            applied: opts.apply,
            gc_deferred,
            background_status: read_background_status(&self.root),
            actions: plans,
        };
        Ok((serde_json::to_value(report)?, remaining_deficit))
    }

    pub(crate) fn can_pack(&self, size: u64) -> Result<bool> {
        can_pack_at(&self.root, self.policy.host_volume.as_deref(), size)
    }

    pub(crate) fn pack_test(&self, slot: &Path, meta: &Meta, size: u64) -> Result<()> {
        if is_slot_quarantined(slot) {
            return Ok(());
        }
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
            && !is_slot_quarantined(path)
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
pub(crate) use meta::SLOT_STAGING_OWNER_FILE;
pub(crate) use meta::{
    CollectOpts, Meta, Reserve, clear_slot_yield, incremental, remove_orphan_object, remove_slot,
    request_slot_yield, slot_yield_requested,
};
use meta::{EvictState, IdleSlot, SLOT_STAGING, SlotRow, cleanup_slot_temps, refresh_slot_bytes};
pub(crate) use restore::{clear_archived_buckets_local, drop_archived_buckets_local};
struct PrunePassCtx<'a, 'b> {
    opts: &'a CollectOpts<'a>,
    apply_objects: bool,
    gc_held_exclusive: bool,
    gc_deferred: bool,
    max_size_deficit: u64,
    free_deficit: u64,
    pool_crates_before: usize,
    refs: &'a mut BTreeMap<String, usize>,
    live_inode_refs: &'a mut HashMap<scan::Id, (u64, usize)>,
    idle: &'a mut [meta::IdleSlot<'b>],
    pool: &'a mut PoolIndex,
    removed: &'a mut HashSet<&'b Path>,
    remaining_quarantined: &'a mut u64,
    managed_reduced: &'a mut u64,
    reclaimed: &'a mut u64,
    hot_bytes: &'a mut u64,
    hot_disk_bytes: &'a mut u64,
    corrupt_pool: bool,
    incompatible_slots: &'a mut Vec<Value>,
    incompatible_inodes: &'a HashMap<String, Vec<(scan::Id, u64)>>,
    legacy_probes: &'a [(PathBuf, u64, u64)],
    plans: &'a mut Vec<Value>,
}

struct PackPassCtx<'a, 'b> {
    opts: &'a CollectOpts<'a>,
    slots: &'b [meta::SlotRow],
    idle: &'a [meta::IdleSlot<'b>],
    removed: &'a HashSet<&'b Path>,
    gc_held_exclusive: bool,
    in_place_backend: os_compress::CompressionBackend,
    plans: &'a mut Vec<Value>,
}

struct QuarantinePruneState<'a> {
    max_size_deficit: u64,
    free_deficit: u64,
    managed_reduced: &'a mut u64,
    reclaimed: &'a mut u64,
    remaining_quarantined: &'a mut u64,
    plans: &'a mut Vec<Value>,
}

struct ScanSlotsOpts<'a> {
    tolerant_read: bool,
    recover_corrupt: bool,
    protected: Option<&'a Path>,
    prune_pool: bool,
    save_pruned_pool: bool,
}

struct SlotScanState<'a> {
    pool: PoolIndex,
    corrupt_pool: bool,
    refs: BTreeMap<String, usize>,
    pool_hashes: HashSet<String>,
    archive_hashes: HashSet<String>,
    live_ids: HashSet<scan::Id>,
    live_inode_refs: HashMap<scan::Id, (u64, usize)>,
    idle: Vec<IdleSlot<'a>>,
    summary: Vec<model::SlotSummary>,
    busy: usize,
    add_logical: u64,
    add_disk: u64,
    total_logical: u64,
}

mod cli;
mod model;
mod pack_ops;

pub(crate) use cli::{apply_doctor_optimizations, execute};
use pack_ops::{
    FinalTargetCompressCtx, PackApplyOpts, PackUnlockedOpts, action_compress_in_place,
    action_skip_unsupported, can_pack_at, collect_excluded_targets, collect_safe_final_target_dirs,
    compress_shared_slots_in_place, execute_pack_apply, lock_and_compress_final_target,
    pack_slots_unlocked, resolve_pack_mode, spawn_self_detached,
};
pub(crate) use pack_ops::{
    prune_candidates_detached, spawn_background_maintain, spawn_background_slot_pack,
};

#[cfg(test)]
use pack_ops::estimated_pack_bytes;
#[cfg(test)]
type StoreInitMarkerHook = Box<dyn FnOnce(&Path, &Path)>;

#[cfg(test)]
std::thread_local! {
    static AFTER_STORE_INIT_MARKER_HOOK: std::cell::RefCell<Option<(PathBuf, StoreInitMarkerHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn after_store_init_marker_hook(root: &Path, marker: &Path) {
    let hook = AFTER_STORE_INIT_MARKER_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == root);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(root, marker);
    }
}

#[cfg(test)]
mod tests;

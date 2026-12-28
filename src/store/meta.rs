use super::*;

pub(super) const SLOT_STAGING: &str = ".dyrust-slot-";
pub(crate) const SLOT_STAGING_OWNER_FILE: &str = ".dyrust-slot-staging-owner";
pub(super) const SLOT_STAGING_OWNER_MAGIC: &str = "dyrust-slot-staging-v1";
const YIELD_MARKER: &str = ".dyrust-yield";
const YIELD_TTL_SECS: u64 = 60;

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct StagingOwnerMarker {
    pub(super) owner: String,
    pub(super) name: String,
    pub(super) id: String,
}

pub(crate) fn request_slot_yield(slot: &Path) {
    if !is_plain_dir(slot) {
        return;
    }
    let marker = slot.join(YIELD_MARKER);
    if let Ok(meta) = marker.symlink_metadata()
        && (!is_plain_path(&marker, &meta) || !meta.is_file())
    {
        return;
    }
    let _ = write_json_atomic(&marker, &now_secs(), false);
}

pub(crate) fn clear_slot_yield(slot: &Path) {
    let marker = slot.join(YIELD_MARKER);
    if ensure_regular(&marker).is_ok() {
        let _ = fs::remove_file(marker);
    }
}

pub(crate) fn slot_yield_requested(slot: &Path) -> bool {
    let marker = slot.join(YIELD_MARKER);
    let Ok(meta) = marker.symlink_metadata() else {
        return false;
    };
    if !is_plain_path(&marker, &meta) || !meta.is_file() {
        return false;
    }
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    match SystemTime::now().duration_since(mtime) {
        Ok(age) => age.as_secs() <= YIELD_TTL_SECS,
        Err(ahead) => ahead.duration().as_secs() <= 1,
    }
}

#[derive(Debug)]
pub(crate) struct Reserve(pub(crate) &'static str);

impl std::fmt::Display for Reserve {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} volume below configured reserve", self.0)
    }
}

impl std::error::Error for Reserve {}

pub(super) type SlotRow = (PathBuf, Meta);

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Meta {
    pub project: PathBuf,
    pub target_dir: String,
    pub slot: String,
    pub last_used: u64,
    pub builds: u64,
    pub cost_ms: u64,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub recoverable: bool,
    #[serde(default)]
    pub generation: u64,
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
            generation: 0,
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

    fn recover_state_locked(&self, slot: &Path) -> Result<(Meta, bool)> {
        let current: Meta = read_json(&slot.join("meta.json"))?;
        ensure!(current.id()? == self.id()?, "wrong target owner");
        if !current.running || !current.recoverable || current.generation != self.generation {
            return Ok((current, false));
        }
        let child = slot.join("child.json");
        let can_recover = match child.symlink_metadata() {
            Ok(_) => {
                if let Ok(record) = auto::read_child_record(&child)
                    && auto::child_process_gone(record)
                {
                    let target = slot.join("target");
                    !(is_plain_dir(&target)
                        && crate::adopt::target_is_locked(&target).unwrap_or(true))
                } else {
                    false
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let target = slot.join("target");
                !(is_plain_dir(&target) && crate::adopt::target_is_locked(&target).unwrap_or(true))
            }
            Err(_) => false,
        };
        Ok((current, can_recover))
    }

    fn inspect_recoverable_stale(&self, slot: &Path) -> Result<Option<(LockGuard, Meta, bool)>> {
        if !self.running || !self.recoverable {
            return Ok(None);
        }
        let Some(Some(guard)) = try_open_lock_existing_exclusive(&slot.join("lease.lock"))? else {
            return Ok(None);
        };
        let (current, can_recover) = self.recover_state_locked(slot)?;
        Ok(Some((guard, current, can_recover)))
    }

    pub(super) fn is_stale_running(&self, slot: &Path) -> bool {
        self.inspect_recoverable_stale(slot)
            .ok()
            .flatten()
            .is_some_and(|(_, _, can_recover)| can_recover)
    }

    fn apply_recovery_locked(
        &mut self,
        slot: &Path,
        mut current: Meta,
        can_recover: bool,
    ) -> Result<()> {
        if !can_recover {
            *self = current;
            return Ok(());
        }
        let child = slot.join("child.json");
        current.running = false;
        current.recoverable = true;
        if !is_plain_dir(&slot.join("target")) {
            current.bytes = 0;
        }
        current.last_used = now_secs();
        write_json(&slot.join("meta.json"), &current)?;
        if ensure_regular(&child).is_ok() {
            let _ = fs::remove_file(child);
        }
        *self = current;
        Ok(())
    }

    pub(crate) fn recover_locked(&mut self, slot: &Path) -> Result<()> {
        if !self.running || !self.recoverable {
            return Ok(());
        }
        let (current, can_recover) = self.recover_state_locked(slot)?;
        self.apply_recovery_locked(slot, current, can_recover)
    }

    pub(crate) fn recover(&mut self, slot: &Path) -> Result<()> {
        let Some((_guard, current, can_recover)) = self.inspect_recoverable_stale(slot)? else {
            return Ok(());
        };
        self.apply_recovery_locked(slot, current, can_recover)
    }

    pub(super) fn retention(&self) -> u128 {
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
    pub keep_recent_quarantine: bool,
    pub include_quarantined: bool,
    pub gc_exclusive: bool,
    pub protected: Option<&'a Path>,
}

pub(super) struct EvictState<'a> {
    pub(super) apply: bool,
    pub(super) apply_objects: bool,
    pub(super) refs: &'a mut BTreeMap<String, usize>,
    pub(super) live_inode_refs: &'a mut HashMap<scan::Id, (u64, usize)>,
    pub(super) plans: &'a mut Vec<Value>,
}

pub(super) struct IdleSlot<'a> {
    pub(super) path: &'a Path,
    pub(super) meta: &'a Meta,
    pub(super) size: u64,
    pub(super) archived: bool,
    pub(super) orphaned: bool,
    pub(super) archive: Option<SlotArchive>,
    pub(super) inodes: Vec<(scan::Id, u64)>,
}

pub(super) fn refresh_slot_bytes(slot_path: &Path) {
    let meta_path = slot_path.join("meta.json");
    if let Ok(mut updated) = read_json::<Meta>(&meta_path)
        && let Ok(bytes) = pack::size(&slot_path.join("target"))
    {
        updated.bytes = bytes;
        let _ = write_json(&meta_path, &updated);
    }
}

pub(super) fn cleanup_slot_temps(slots: &Path) -> Result<()> {
    ensure_dir(slots)?;
    for item in fs::read_dir(slots)? {
        let item = item?;
        let fname = item.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !name_str
            .strip_prefix(SLOT_STAGING)
            .is_some_and(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            continue;
        }
        let p = item.path();
        let Ok(actual_id) = crate::fs_util::dir_identity(&p) else {
            continue;
        };
        let marker_path = p.join(SLOT_STAGING_OWNER_FILE);
        let Ok(marker_bytes) = crate::fs_util::read_bounded_regular_file(&marker_path, 1 << 20)
        else {
            continue;
        };
        let Ok(marker) = serde_json::from_slice::<StagingOwnerMarker>(&marker_bytes) else {
            continue;
        };
        let want_id = crate::fs_util::format_scan_id(&actual_id);
        if marker.owner != SLOT_STAGING_OWNER_MAGIC
            || marker.name != name_str
            || marker.id != want_id
        {
            continue;
        }
        if let Err(err) = crate::fs_util::remove_dir_all_checked(&p, &actual_id)
            && err
                .downcast_ref::<io::Error>()
                .is_none_or(|e| e.kind() != io::ErrorKind::NotFound)
        {
            eprintln!("dyrust: deferred cleanup of {}: {err}", p.display());
        }
    }
    Ok(())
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
    let meta = match path.symlink_metadata() {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err.into()),
    };
    if !is_plain_path(path, &meta) || !meta.is_file() {
        plans.push(
            json!({"action": "skip_unsafe_orphan", "path": path.to_string_lossy(), "bytes": 0}),
        );
        return Ok(0);
    }
    let bytes = meta.len();
    if apply {
        ensure_regular(path)?;
        fs::remove_file(path)?;
    }
    plans.push(json!({"action": "orphan", "path": path.to_string_lossy(), "bytes": bytes}));
    Ok(bytes)
}

pub(crate) fn remove_slot(slot: &Path) -> Result<()> {
    let slot_id = crate::fs_util::dir_identity(slot)?;
    let parent = slot.parent().context("missing slots parent")?;
    let trash = tempfile::Builder::new()
        .prefix(".dyrust-remove-")
        .rand_bytes(12)
        .tempdir_in(parent)?;
    let trash_id = crate::fs_util::dir_identity(trash.path())?;
    let trash_path = trash.keep();
    let _trash_guard = crate::fs_util::EmptyDirRemoveOnDrop::new(trash_path.clone(), trash_id);
    let moved = trash_path.join("slot");
    match pack::publish_directory_checked_outcome(slot, &moved, &slot_id) {
        Ok(()) => {}
        Err(pack::CheckedMoveError::MovedVerifyFailed(err)) => {
            return Err(err).with_context(|| {
                format!(
                    "moved slot verification failed; preserved at {}",
                    moved.display()
                )
            });
        }
        Err(pack::CheckedMoveError::NotMoved(err)) => return Err(err.into()),
    }
    crate::fs_util::remove_dir_all_checked(&moved, &slot_id)?;
    Ok(())
}

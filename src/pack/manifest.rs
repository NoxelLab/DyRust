use super::*;

pub(crate) const STAGING: &str = ".dyrust-restore-";
pub(super) const RESTORE_OWNER_SUFFIX: &str = ".owner";
pub(super) const RESTORE_OWNER_MAGIC: &str = "dyrust-restore-staging-v1";
pub(super) const PRESERVED_SENTINEL: &str = ".dyrust-keep";
pub(crate) const ROOT_BUCKET: &str = "_root";
pub(crate) const INCREMENTAL_SUFFIX: &str = "@incremental";
pub(crate) const DEBUGINFO_SUFFIX: &str = "@debuginfo";
pub(super) const ARCHIVE_VERSION: u32 = 2;
pub(super) const RACY_MARGIN: Duration = Duration::from_secs(2);

pub(crate) fn is_incremental_bucket(bucket: &str) -> bool {
    bucket.ends_with(INCREMENTAL_SUFFIX)
}

pub(crate) fn is_debuginfo_bucket(bucket: &str) -> bool {
    bucket.ends_with(DEBUGINFO_SUFFIX)
}

pub(crate) fn is_reserved_bucket_segment(name: &str) -> bool {
    name == ROOT_BUCKET || is_incremental_bucket(name) || is_debuginfo_bucket(name)
}

pub(crate) fn validate_archive_bucket_name(bucket: &str) -> Result<()> {
    if bucket == ROOT_BUCKET {
        return Ok(());
    }
    let base = bucket
        .strip_suffix(INCREMENTAL_SUFFIX)
        .or_else(|| bucket.strip_suffix(DEBUGINFO_SUFFIX))
        .unwrap_or(bucket);
    relative(base)?;
    ensure!(
        base.split('/').all(|seg| !is_reserved_bucket_segment(seg)),
        "reserved bucket segment in archive bucket name: {bucket}"
    );
    Ok(())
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

pub(super) const RESTORE_KIND_DISPOSABLE: &str = "disposable";
pub(super) const RESTORE_KIND_BACKUP: &str = "backup";

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct RestoreOwnerFile {
    pub(super) size: u64,
    pub(super) sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) id: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(super) struct RestoreStagingOwnerMarker {
    pub(super) owner: String,
    pub(super) kind: String,
    pub(super) name: String,
    pub(super) id: String,
    #[serde(default)]
    pub(super) allowed_dirs: BTreeSet<String>,
    #[serde(default)]
    pub(super) allowed_files: BTreeMap<String, RestoreOwnerFile>,
}

pub(crate) struct OwnedRestoreStaging {
    path: PathBuf,
    dir_id: crate::scan::Id,
    owner_path: PathBuf,
    receipt_id: crate::scan::Id,
    owned_inventory: crate::fs_util::OwnedTreeInventory,
    is_backup: bool,
    armed: bool,
}

impl OwnedRestoreStaging {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn dir_id(&self) -> crate::scan::Id {
        self.dir_id
    }

    pub(crate) fn set_owned_inventory(
        &mut self,
        inv: crate::fs_util::OwnedTreeInventory,
    ) -> Result<()> {
        ensure!(
            inv.root_id == self.dir_id,
            "staging inventory root identity mismatch for {}",
            self.path.display()
        );
        self.owned_inventory = inv;
        Ok(())
    }

    pub(crate) fn owned_inventory(&self) -> &crate::fs_util::OwnedTreeInventory {
        &self.owned_inventory
    }

    fn write_disposable_owner_marker(
        &mut self,
        allowed_dirs: BTreeSet<String>,
        allowed_files: BTreeMap<String, RestoreOwnerFile>,
    ) -> Result<()> {
        if self.is_backup {
            return Ok(());
        }
        let prev_fp = crate::fs_util::hash_stable_regular_file(&self.owner_path)?;
        ensure!(
            prev_fp.0 == self.receipt_id,
            "restore staging owner receipt changed at {}",
            self.owner_path.display()
        );
        let name = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid restore staging dir name")?
            .to_owned();
        let marker = RestoreStagingOwnerMarker {
            owner: RESTORE_OWNER_MAGIC.to_owned(),
            kind: RESTORE_KIND_DISPOSABLE.to_owned(),
            name,
            id: crate::fs_util::format_scan_id(&self.dir_id),
            allowed_dirs,
            allowed_files,
        };
        let new_fp =
            crate::fs_util::write_json_replacing_checked(&self.owner_path, &marker, &prev_fp)?;
        self.receipt_id = new_fp.0;
        Ok(())
    }

    pub(crate) fn persist_allowed_archive(&mut self, entries: &Archive) -> Result<()> {
        if self.is_backup {
            return Ok(());
        }
        let mut allowed_dirs = BTreeSet::new();
        let mut allowed_files = BTreeMap::new();
        for (name, e) in entries {
            let rel = relative(name)?;
            if e.hash.is_empty() {
                allowed_dirs.insert(name.clone());
                for anc in rel.ancestors().skip(1) {
                    if anc.as_os_str().is_empty() {
                        break;
                    }
                    if let Some(key) = archive_rel_key(anc) {
                        allowed_dirs.insert(key);
                    }
                }
            } else {
                for anc in rel.ancestors().skip(1) {
                    if anc.as_os_str().is_empty() {
                        break;
                    }
                    if let Some(key) = archive_rel_key(anc) {
                        allowed_dirs.insert(key);
                    }
                }
                allowed_files.insert(
                    name.clone(),
                    RestoreOwnerFile {
                        size: e.size,
                        sha256: e.hash.clone(),
                        id: None,
                    },
                );
            }
        }
        self.write_disposable_owner_marker(allowed_dirs, allowed_files)
    }

    pub(crate) fn persist_owned_inventory(&mut self) -> Result<()> {
        if self.is_backup {
            return Ok(());
        }
        let mut allowed_dirs = BTreeSet::new();
        let mut allowed_files = BTreeMap::new();
        for rel in self.owned_inventory.dirs.keys() {
            if let Some(key) = archive_rel_key(rel) {
                allowed_dirs.insert(key);
            }
        }
        for (rel, fp) in &self.owned_inventory.files {
            if let Some(key) = archive_rel_key(rel) {
                allowed_files.insert(
                    key,
                    RestoreOwnerFile {
                        size: fp.1,
                        sha256: fp.3.clone(),
                        id: Some(crate::fs_util::format_scan_id(&fp.0)),
                    },
                );
            }
        }
        self.write_disposable_owner_marker(allowed_dirs, allowed_files)
    }

    pub(crate) fn promote_to_backup(&mut self) -> Result<()> {
        if self.is_backup {
            return Ok(());
        }
        let prev_fp = crate::fs_util::hash_stable_regular_file(&self.owner_path)?;
        ensure!(
            prev_fp.0 == self.receipt_id,
            "restore staging owner receipt changed at {}",
            self.owner_path.display()
        );
        let name = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .context("invalid restore staging dir name")?
            .to_owned();
        let marker = RestoreStagingOwnerMarker {
            owner: RESTORE_OWNER_MAGIC.to_owned(),
            kind: RESTORE_KIND_BACKUP.to_owned(),
            name,
            id: crate::fs_util::format_scan_id(&self.dir_id),
            allowed_dirs: BTreeSet::new(),
            allowed_files: BTreeMap::new(),
        };
        let new_fp =
            crate::fs_util::write_json_replacing_checked(&self.owner_path, &marker, &prev_fp)?;
        if let Some(parent) = self.owner_path.parent() {
            crate::fs_util::sync_dir_strict(parent)?;
        }
        self.receipt_id = new_fp.0;
        self.is_backup = true;
        Ok(())
    }

    fn remove_owner_receipt(&self) {
        if crate::fs_util::open_regular_read(&self.owner_path)
            .ok()
            .and_then(|f| crate::scan::identity_from_file(&self.owner_path, &f).ok())
            .as_ref()
            == Some(&self.receipt_id)
        {
            let _ = fs::remove_file(&self.owner_path);
        }
    }

    pub(crate) fn commit_and_remove_backup(
        mut self,
        target_sub: &Path,
        inv: &crate::fs_util::OwnedTreeInventory,
    ) -> Result<()> {
        crate::fs_util::remove_owned_tree_checked(target_sub, inv)?;
        self.armed = false;
        if crate::fs_util::remove_empty_dir_checked(&self.path, &self.dir_id).is_ok() {
            self.remove_owner_receipt();
        }
        Ok(())
    }

    pub(crate) fn commit_and_remove_backup_root(
        mut self,
        inv: &crate::fs_util::OwnedTreeInventory,
    ) -> Result<()> {
        crate::fs_util::remove_owned_tree_checked(&self.path, inv)?;
        self.armed = false;
        self.remove_owner_receipt();
        Ok(())
    }

    pub(crate) fn keep(mut self) -> PathBuf {
        self.armed = false;
        self.remove_owner_receipt();
        self.path.clone()
    }

    #[cfg(test)]
    pub(crate) fn keep_abandoned(mut self) -> PathBuf {
        self.armed = false;
        self.path.clone()
    }
}

pub(crate) fn preserve_path_in_place_checked(
    path: &Path,
    expected_id: &crate::scan::Id,
) -> PathBuf {
    if crate::fs_util::dir_identity(path).ok().as_ref() != Some(expected_id) {
        return path.to_owned();
    }
    if let Ok(mut file) = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path.join(PRESERVED_SENTINEL))
    {
        use std::io::Write as _;
        let _ = file.write_all(b"preserved\n");
    }
    if let Some(parent) = path.parent()
        && let Some(suffix) = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix(STAGING))
    {
        let preserved = parent.join(format!(".dyrust-preserved-{suffix}"));
        if publish_directory_checked_outcome(path, &preserved, expected_id).is_ok() {
            return preserved;
        }
    }
    path.to_owned()
}

impl Drop for OwnedRestoreStaging {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if self.is_backup {
            if crate::fs_util::remove_empty_dir_checked(&self.path, &self.dir_id).is_ok() {
                self.remove_owner_receipt();
            }
            return;
        }
        if crate::fs_util::remove_owned_tree_checked(&self.path, &self.owned_inventory).is_ok() {
            self.remove_owner_receipt();
            return;
        }
        let _ = crate::fs_util::remove_owned_files_preserving_unknown(
            &self.path,
            &self.owned_inventory,
        );
        self.remove_owner_receipt();
        if !matches!(
            self.path.symlink_metadata(),
            Err(e) if e.kind() == io::ErrorKind::NotFound
        ) {
            let _ = preserve_path_in_place_checked(&self.path, &self.dir_id);
        }
    }
}

fn create_restore_staging(parent: &Path, is_backup: bool) -> Result<OwnedRestoreStaging> {
    use std::io::Write as _;
    let dir = tempfile::Builder::new()
        .prefix(STAGING)
        .rand_bytes(12)
        .tempdir_in(parent)?;
    let name = dir
        .path()
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid restore staging dir name")?
        .to_owned();
    let dir_id = crate::fs_util::dir_identity(dir.path())
        .with_context(|| format!("inspect restore staging dir {}", dir.path().display()))?;
    let owner_path = parent.join(format!("{name}{RESTORE_OWNER_SUFFIX}"));
    let mut owner_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&owner_path)?;
    let marker = RestoreStagingOwnerMarker {
        owner: RESTORE_OWNER_MAGIC.to_owned(),
        kind: if is_backup {
            RESTORE_KIND_BACKUP
        } else {
            RESTORE_KIND_DISPOSABLE
        }
        .to_owned(),
        name,
        id: crate::fs_util::format_scan_id(&dir_id),
        allowed_dirs: BTreeSet::new(),
        allowed_files: BTreeMap::new(),
    };
    owner_file.write_all(&serde_json::to_vec(&marker)?)?;
    owner_file.sync_all()?;
    let receipt_id = crate::scan::identity_from_file(&owner_path, &owner_file)
        .with_context(|| format!("inspect restore owner marker {}", owner_path.display()))?;
    drop(owner_file);
    let path = dir.keep();
    Ok(OwnedRestoreStaging {
        path,
        dir_id,
        owner_path,
        receipt_id,
        owned_inventory: crate::fs_util::OwnedTreeInventory {
            root_id: dir_id,
            dirs: BTreeMap::new(),
            files: BTreeMap::new(),
        },
        is_backup,
        armed: true,
    })
}

pub(crate) fn staging_dir(parent: &Path) -> Result<OwnedRestoreStaging> {
    create_restore_staging(parent, false)
}

pub(crate) fn backup_staging_dir(parent: &Path) -> Result<OwnedRestoreStaging> {
    create_restore_staging(parent, true)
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

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let archive: Self = serde_json::from_slice(bytes)?;
        ensure!(
            archive.version == ARCHIVE_VERSION,
            "unsupported archive version {}",
            archive.version
        );
        for (bucket, manifest) in &archive.buckets {
            validate_archive_bucket_name(bucket)?;
            for (name, e) in &manifest.entries {
                let rel = relative(name)?;
                if bucket == ROOT_BUCKET {
                    ensure!(
                        rel.components().count() == 1,
                        "nested entry not allowed in root bucket"
                    );
                    ensure!(
                        !e.hash.is_empty(),
                        "directory entry not allowed in root bucket"
                    );
                }
                ensure!(
                    valid_key(&e.hash) || (e.hash.is_empty() && e.size == 0),
                    "invalid object key"
                );
            }
        }
        Ok(archive)
    }

    pub(crate) fn read(slot: &Path) -> Result<Self> {
        let bytes =
            crate::fs_util::read_bounded_regular_file(&slot.join("archive.json"), 64 << 20)?;
        Self::from_bytes(&bytes)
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
    pub(super) fn load(slot: &Path) -> Self {
        read_json(&slot.join("index.json")).unwrap_or_default()
    }

    pub(super) fn save(&self, slot: &Path) {
        if let Err(err) = write_json_atomic(&slot.join("index.json"), self, false) {
            crate::fs_util::debug_log("pack", format!("failed to persist hash index: {err:#}"));
        }
    }

    pub(super) fn save_noclobber(&self, slot: &Path) -> Result<crate::scan::Id> {
        crate::fs_util::write_json_noclobber(&slot.join("index.json"), self, true)
    }

    pub(super) fn matches(&self, bucket: &str, name: &str, entry: &Entry) -> Option<&str> {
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

    pub(super) fn record_bucket(&mut self, bucket: &str, entries: &Archive) {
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
    pub(super) fn remove_bucket(&mut self, bucket: &str) {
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
    pub yielded: bool,
}

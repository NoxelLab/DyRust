use super::*;

pub(crate) const STAGING: &str = ".dyrust-restore-";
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
    pub(super) fn load(slot: &Path) -> Self {
        read_json(&slot.join("index.json")).unwrap_or_default()
    }

    pub(super) fn save(&self, slot: &Path) {
        let _ = write_json_atomic(&slot.join("index.json"), self, false);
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

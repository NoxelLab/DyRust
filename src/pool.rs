use crate::{
    fs_util::{
        ensure_dir_create, ensure_regular, is_plain_path, now_secs, read_json, valid_key,
        write_json_atomic,
    },
    pack, seed,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::Path,
};

const POOL_VERSION: u32 = 1;
pub(crate) const DEFAULT_POOL_MAX_BYTES: u64 = 2 << 30;
const MAX_POOL_CRATES: usize = 2048;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct PoolCrate {
    pub pkg: String,
    pub hash: String,
    pub lock_pkgs: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain_key: Option<String>,
    pub last_used: u64,
    pub logical_bytes: u64,
    pub entries: pack::Archive,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct PoolIndex {
    pub version: u32,
    pub profiles: BTreeMap<String, BTreeMap<String, PoolCrate>>,
}

impl Default for PoolIndex {
    fn default() -> Self {
        Self {
            version: POOL_VERSION,
            profiles: BTreeMap::new(),
        }
    }
}

fn entries_equal(a: &pack::Archive, b: &pack::Archive) -> bool {
    a.len() == b.len()
        && a.iter().all(|(k, va)| {
            b.get(k).is_some_and(|vb| {
                let basic = va.hash == vb.hash && va.size == vb.size && va.link == vb.link;
                #[cfg(unix)]
                let mode_eq = va.mode == vb.mode;
                #[cfg(not(unix))]
                let mode_eq = true;
                basic && mode_eq
            })
        })
}

impl PoolIndex {
    pub(crate) fn load(root: &Path) -> Result<Self> {
        let dir = root.join("pool");
        match dir.symlink_metadata() {
            Ok(meta) => ensure!(
                is_plain_path(&dir, &meta) && meta.is_dir(),
                "unsafe pool directory"
            ),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(err) => return Err(err.into()),
        }
        let path = dir.join("index.json");
        if !path.try_exists()? {
            return Ok(Self::default());
        }
        ensure_regular(&path)?;
        let pool: Self = read_json(&path)?;
        ensure!(
            pool.version == POOL_VERSION,
            "unsupported pool index version {}",
            pool.version
        );
        for (profile, crates) in &pool.profiles {
            pack::relative(profile)?;
            for (crate_dir, item) in crates {
                pack::relative(crate_dir)?;
                for (name, e) in &item.entries {
                    pack::relative(name)?;
                    ensure!(
                        valid_key(&e.hash) || (e.hash.is_empty() && e.size == 0),
                        "invalid pool object key"
                    );
                }
            }
        }
        Ok(pool)
    }

    pub(crate) fn save(&self, root: &Path) -> Result<()> {
        let dir = root.join("pool");
        if self.crate_count() == 0 {
            match dir.symlink_metadata() {
                Ok(meta) => ensure!(
                    is_plain_path(&dir, &meta) && meta.is_dir(),
                    "unsafe pool directory"
                ),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(err.into()),
            }
            let path = dir.join("index.json");
            if path.try_exists()? {
                ensure_regular(&path)?;
                fs::remove_file(&path)?;
            }
            if dir.try_exists()? && fs::read_dir(&dir)?.next().is_none() {
                let _ = fs::remove_dir(&dir);
            }
            return Ok(());
        }
        ensure_dir_create(&dir)?;
        write_json_atomic(&dir.join("index.json"), self, true)
    }

    pub(crate) fn prune_missing_blobs(&mut self, objects: &Path) -> bool {
        let mut changed = false;
        self.profiles.retain(|_, crates| {
            let before = crates.len();
            crates.retain(|_, item| {
                item.entries
                    .values()
                    .filter(|e| !e.hash.is_empty())
                    .all(|e| {
                        if !valid_key(&e.hash) {
                            return false;
                        }
                        let path = objects.join(&e.hash);
                        match path.symlink_metadata() {
                            Ok(meta) => is_plain_path(&path, &meta) && meta.is_file(),
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                            Err(_) => true,
                        }
                    })
            });
            if crates.len() != before {
                changed = true;
            }
            !crates.is_empty()
        });
        changed
    }

    pub(crate) fn all_hashes(&self) -> HashSet<String> {
        let mut set = HashSet::new();
        for crates in self.profiles.values() {
            for item in crates.values() {
                for e in item.entries.values() {
                    if !e.hash.is_empty() {
                        set.insert(e.hash.clone());
                    }
                }
            }
        }
        set
    }

    pub(crate) fn crate_count(&self) -> usize {
        self.profiles.values().map(BTreeMap::len).sum()
    }

    pub(crate) fn total_logical_bytes(&self) -> u64 {
        self.profiles
            .values()
            .flat_map(BTreeMap::values)
            .fold(0u64, |sum, item| sum.saturating_add(item.logical_bytes))
    }

    pub(crate) fn harvest_archive(
        &mut self,
        archive: &pack::SlotArchive,
        lock_map: &BTreeMap<String, Vec<u64>>,
        workspace_members: &HashSet<String>,
        toolchain_key: Option<&str>,
        objects: &Path,
    ) -> Result<bool> {
        let Some(tc) = toolchain_key else {
            return Ok(false);
        };
        if lock_map.is_empty() {
            return Ok(false);
        }
        let mut changed = false;
        let now = now_secs();
        for (bucket, manifest) in &archive.buckets {
            if bucket == pack::ROOT_BUCKET
                || bucket == "doc"
                || bucket.contains('/')
                || pack::is_incremental_bucket(bucket)
                || pack::is_debuginfo_bucket(bucket)
            {
                continue;
            }
            let safe_crates =
                seed::extract_safe_crates_from_entries(&manifest.entries, workspace_members);
            for (crate_dir, (pkg, hash, entries, logical_bytes)) in safe_crates {
                let Some(lock_pkgs) = lock_map
                    .get(&pkg)
                    .or_else(|| lock_map.get(&pkg.replace('-', "_")))
                else {
                    continue;
                };
                if lock_pkgs.is_empty() {
                    continue;
                }
                let mut all_present = true;
                for e in entries.values() {
                    if !e.hash.is_empty() && !objects.join(&e.hash).try_exists()? {
                        all_present = false;
                        break;
                    }
                }
                if !all_present {
                    continue;
                }
                let map = self.profiles.entry(bucket.clone()).or_default();
                if let Some(existing) = map.get_mut(&crate_dir) {
                    if existing.toolchain_key.as_deref() != Some(tc) {
                        existing.lock_pkgs = lock_pkgs.clone();
                        existing.last_used = now;
                        existing.logical_bytes = logical_bytes;
                        existing.entries = entries;
                        existing.toolchain_key = Some(tc.to_owned());
                        changed = true;
                    } else if !entries_equal(&existing.entries, &entries) {
                        existing.lock_pkgs = lock_pkgs.clone();
                        existing.last_used = now;
                        existing.logical_bytes = logical_bytes;
                        existing.entries = entries;
                        changed = true;
                    } else {
                        let prev_len = existing.lock_pkgs.len();
                        existing.lock_pkgs.extend(lock_pkgs.iter().copied());
                        existing.lock_pkgs.sort_unstable();
                        existing.lock_pkgs.dedup();
                        if existing.lock_pkgs.len() != prev_len
                            || existing.logical_bytes != logical_bytes
                        {
                            existing.last_used = now;
                            existing.logical_bytes = logical_bytes;
                            existing.entries = entries;
                            changed = true;
                        }
                    }
                } else {
                    map.insert(
                        crate_dir,
                        PoolCrate {
                            pkg,
                            hash,
                            lock_pkgs: lock_pkgs.clone(),
                            toolchain_key: Some(tc.to_owned()),
                            last_used: now,
                            logical_bytes,
                            entries,
                        },
                    );
                    changed = true;
                }
            }
        }
        let count = self.crate_count();
        if count > MAX_POOL_CRATES {
            let mut order: Vec<(u64, String, String)> = self
                .profiles
                .iter()
                .flat_map(|(profile, crates)| {
                    crates
                        .iter()
                        .map(move |(dir, item)| (item.last_used, profile.clone(), dir.clone()))
                })
                .collect();
            order.sort();
            let drop_count = count - MAX_POOL_CRATES;
            for (_, profile, dir) in order.into_iter().take(drop_count) {
                if let Some(map) = self.profiles.get_mut(&profile) {
                    map.remove(&dir);
                    if map.is_empty() {
                        self.profiles.remove(&profile);
                    }
                    changed = true;
                }
            }
        }
        Ok(changed)
    }

    pub(crate) fn matching_crates(
        &self,
        profile: &str,
        wanted_fps: &HashSet<u64>,
        wanted_toolchain: Option<&str>,
        excluded_dirs: &HashSet<String>,
        excluded_hashes: &HashSet<String>,
        excluded_members: &HashSet<String>,
    ) -> Vec<(String, &PoolCrate)> {
        let Some(crates) = self.profiles.get(profile) else {
            return Vec::new();
        };
        let norm_excluded: HashSet<String> = excluded_members
            .iter()
            .map(|m| m.replace('-', "_"))
            .collect();
        crates
            .iter()
            .filter(|(dir, item)| {
                let tc_match = matches!(
                    (item.toolchain_key.as_deref(), wanted_toolchain),
                    (Some(a), Some(b)) if a == b
                );
                tc_match
                    && !excluded_dirs.contains(*dir)
                    && !excluded_hashes.contains(&item.hash)
                    && !norm_excluded.contains(&item.pkg.replace('-', "_"))
                    && item.lock_pkgs.iter().any(|fp| wanted_fps.contains(fp))
            })
            .map(|(dir, item)| (dir.clone(), item))
            .collect()
    }

    pub(crate) fn touch(&mut self, profile: &str, crate_dirs: &[String]) {
        let Some(map) = self.profiles.get_mut(profile) else {
            return;
        };
        let now = now_secs();
        for dir in crate_dirs {
            if let Some(item) = map.get_mut(dir) {
                item.last_used = now;
            }
        }
    }

    pub(crate) fn remove_blobs(&mut self, hashes: &HashSet<String>) -> bool {
        if hashes.is_empty() {
            return false;
        }
        let mut changed = false;
        self.profiles.retain(|_, crates| {
            let before = crates.len();
            crates.retain(|_, item| {
                !item
                    .entries
                    .values()
                    .any(|e| !e.hash.is_empty() && hashes.contains(&e.hash))
            });
            if crates.len() != before {
                changed = true;
            }
            !crates.is_empty()
        });
        changed
    }

    pub(crate) fn evict_to_budget(
        &mut self,
        max_bytes: u64,
        objects: &Path,
        refs: &mut BTreeMap<String, usize>,
        plans: &mut Vec<Value>,
    ) -> Result<Vec<String>> {
        let mut pool_refs = BTreeMap::<String, usize>::new();
        let mut hash_sizes = BTreeMap::<String, u64>::new();
        for item in self.profiles.values().flat_map(BTreeMap::values) {
            for e in item.entries.values().filter(|e| !e.hash.is_empty()) {
                *pool_refs.entry(e.hash.clone()).or_default() += 1;
                hash_sizes.entry(e.hash.clone()).or_insert_with(|| {
                    fs::symlink_metadata(objects.join(&e.hash))
                        .map(|m| m.len())
                        .unwrap_or(0)
                });
            }
        }
        let mut current_bytes = hash_sizes
            .values()
            .fold(0u64, |sum, size| sum.saturating_add(*size));
        if max_bytes > 0 && current_bytes <= max_bytes {
            return Ok(Vec::new());
        }
        let mut order: Vec<(u64, String, String)> = self
            .profiles
            .iter()
            .flat_map(|(profile, crates)| {
                crates
                    .iter()
                    .map(move |(dir, item)| (item.last_used, profile.clone(), dir.clone()))
            })
            .collect();
        order.sort();

        let mut orphans = Vec::new();
        for (_, profile, crate_dir) in order {
            if max_bytes > 0 && current_bytes <= max_bytes {
                break;
            }
            let Some(item) = self
                .profiles
                .get_mut(&profile)
                .and_then(|map| map.remove(&crate_dir))
            else {
                continue;
            };
            if self.profiles.get(&profile).is_some_and(BTreeMap::is_empty) {
                self.profiles.remove(&profile);
            }
            plans.push(json!({
                "action": "evict_pool",
                "path": format!("pool/{profile}/{crate_dir}"),
                "bytes": item.logical_bytes
            }));
            for e in item.entries.values().filter(|e| !e.hash.is_empty()) {
                if let Some(pc) = pool_refs.get_mut(&e.hash) {
                    *pc = pc.saturating_sub(1);
                    if *pc == 0 {
                        let size = hash_sizes.get(&e.hash).copied().unwrap_or(0);
                        current_bytes = current_bytes.saturating_sub(size);
                    }
                }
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
        Ok(orphans)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn dummy_entry(hash: &str, size: u64) -> pack::Entry {
        pack::Entry {
            link: None,
            hash: hash.to_owned(),
            size,
            mtime: Duration::from_secs(0),
            #[cfg(unix)]
            mode: 0o644,
        }
    }

    #[test]
    fn harvest_matches_across_unrelated_projects_and_evicts_lru_over_budget() -> Result<()> {
        let root = tempfile::tempdir()?;
        let objects = root.path().join("objects");
        fs::create_dir(&objects)?;
        let h1 = "1".repeat(64);
        let h2 = "2".repeat(64);
        let h3 = "3".repeat(64);
        let h4 = "4".repeat(64);
        for h in [&h1, &h2, &h3, &h4] {
            fs::write(objects.join(h), vec![0u8; 100])?;
        }

        let mut entries = pack::Archive::new();
        entries.insert(
            ".fingerprint/dep_a-0123456789abcdef/lib-dep_a".into(),
            dummy_entry(&h1, 10),
        );
        entries.insert(
            "deps/libdep_a-0123456789abcdef.rmeta".into(),
            dummy_entry(&h2, 90),
        );
        entries.insert(
            ".fingerprint/dep_b-fedcba9876543210/lib-dep_b".into(),
            dummy_entry(&h3, 10),
        );
        entries.insert(
            "deps/libdep_b-fedcba9876543210.rmeta".into(),
            dummy_entry(&h4, 90),
        );
        let mut archive = pack::SlotArchive::empty();
        archive.buckets.insert(
            "debug".into(),
            pack::BucketManifest {
                logical_bytes: 200,
                entries,
            },
        );
        let mut lock_map = BTreeMap::new();
        lock_map.insert("dep_a".into(), vec![10u64]);
        lock_map.insert("dep_b".into(), vec![20u64]);

        let mut pool = PoolIndex::default();
        assert!(pool.harvest_archive(
            &archive,
            &lock_map,
            &HashSet::new(),
            Some("tc-1"),
            &objects
        )?);
        assert_eq!(pool.crate_count(), 2);
        pool.profiles
            .get_mut("debug")
            .unwrap()
            .get_mut("dep_a-0123456789abcdef")
            .unwrap()
            .last_used = 10;
        pool.profiles
            .get_mut("debug")
            .unwrap()
            .get_mut("dep_b-fedcba9876543210")
            .unwrap()
            .last_used = 20;

        let wanted: HashSet<u64> = [10u64].into_iter().collect();
        let matched = pool.matching_crates(
            "debug",
            &wanted,
            Some("tc-1"),
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].1.pkg, "dep_a");
        assert!(
            pool.matching_crates(
                "debug",
                &wanted,
                Some("tc-1"),
                &HashSet::new(),
                &HashSet::new(),
                &HashSet::from(["dep_a".to_owned()]),
            )
            .is_empty()
        );

        let mut refs = BTreeMap::from([
            (h1.clone(), 1usize),
            (h2.clone(), 1usize),
            (h3.clone(), 1usize),
            (h4.clone(), 1usize),
        ]);
        let mut plans = Vec::new();
        let orphans = pool.evict_to_budget(200, &objects, &mut refs, &mut plans)?;
        assert_eq!(orphans, vec![h1.clone(), h2.clone()]);
        assert!(objects.join(&h1).exists());
        assert!(objects.join(&h2).exists());
        assert!(objects.join(&h3).exists());
        assert!(objects.join(&h4).exists());
        assert_eq!(pool.crate_count(), 1);
        Ok(())
    }

    #[test]
    fn harvest_excludes_workspace_members_and_build_script_crates() -> Result<()> {
        let root = tempfile::tempdir()?;
        let objects = root.path().join("objects");
        fs::create_dir(&objects)?;
        let h1 = "a".repeat(64);
        fs::write(objects.join(&h1), vec![1u8; 32])?;

        let mut entries = pack::Archive::new();
        entries.insert(
            ".fingerprint/ws_app-0123456789abcdef/lib-ws_app".into(),
            dummy_entry(&h1, 16),
        );
        entries.insert(
            "deps/libws_app-0123456789abcdef.rmeta".into(),
            dummy_entry(&h1, 16),
        );
        entries.insert(
            ".fingerprint/serde-1111111111111111/lib-serde".into(),
            dummy_entry(&h1, 16),
        );
        entries.insert(
            "deps/libserde-1111111111111111.rmeta".into(),
            dummy_entry(&h1, 16),
        );
        entries.insert(
            ".fingerprint/serde-2222222222222222/build-script-build-script-build".into(),
            dummy_entry(&h1, 16),
        );
        let mut archive = pack::SlotArchive::empty();
        archive.buckets.insert(
            "debug".into(),
            pack::BucketManifest {
                logical_bytes: 80,
                entries,
            },
        );
        let mut lock_map = BTreeMap::new();
        lock_map.insert("ws_app".into(), vec![1u64]);
        lock_map.insert("serde".into(), vec![2u64]);
        let members: HashSet<String> = ["ws_app".to_owned()].into_iter().collect();

        let mut pool = PoolIndex::default();
        assert!(!pool.harvest_archive(&archive, &lock_map, &members, Some("tc-1"), &objects)?);
        assert_eq!(pool.crate_count(), 0);
        Ok(())
    }

    #[test]
    fn harvest_merges_lock_fingerprints_for_existing_crate() -> Result<()> {
        let root = tempfile::tempdir()?;
        let objects = root.path().join("objects");
        fs::create_dir(&objects)?;
        let h1 = "b".repeat(64);
        fs::write(objects.join(&h1), vec![1u8; 32])?;

        let mut entries = pack::Archive::new();
        entries.insert(
            ".fingerprint/dep_a-0123456789abcdef/lib-dep_a".into(),
            dummy_entry(&h1, 10),
        );
        entries.insert(
            "deps/libdep_a-0123456789abcdef.rmeta".into(),
            dummy_entry(&h1, 22),
        );
        let mut archive = pack::SlotArchive::empty();
        archive.buckets.insert(
            "debug".into(),
            pack::BucketManifest {
                logical_bytes: 32,
                entries,
            },
        );
        let mut pool = PoolIndex::default();
        let first = BTreeMap::from([("dep_a".into(), vec![10u64])]);
        let second = BTreeMap::from([("dep_a".into(), vec![20u64])]);
        assert!(!pool.harvest_archive(&archive, &first, &HashSet::new(), None, &objects)?);
        assert!(pool.harvest_archive(&archive, &first, &HashSet::new(), Some("tc-1"), &objects)?);
        assert!(!pool.harvest_archive(
            &archive,
            &first,
            &HashSet::new(),
            Some("tc-1"),
            &objects
        )?);
        assert!(pool.harvest_archive(
            &archive,
            &second,
            &HashSet::new(),
            Some("tc-1"),
            &objects
        )?);
        assert_eq!(
            pool.profiles["debug"]["dep_a-0123456789abcdef"].lock_pkgs,
            vec![10u64, 20u64]
        );
        let third = BTreeMap::from([("dep_a".into(), vec![30u64])]);
        assert!(pool.harvest_archive(&archive, &third, &HashSet::new(), Some("tc-2"), &objects)?);
        assert_eq!(
            pool.profiles["debug"]["dep_a-0123456789abcdef"].lock_pkgs,
            vec![30u64]
        );
        assert_eq!(
            pool.profiles["debug"]["dep_a-0123456789abcdef"]
                .toolchain_key
                .as_deref(),
            Some("tc-2")
        );
        let h2 = "d".repeat(64);
        fs::write(objects.join(&h2), vec![2u8; 32])?;
        let mut alt_entries = pack::Archive::new();
        alt_entries.insert(
            ".fingerprint/dep_a-0123456789abcdef/lib-dep_a".into(),
            dummy_entry(&h2, 10),
        );
        alt_entries.insert(
            "deps/libdep_a-0123456789abcdef.rmeta".into(),
            dummy_entry(&h2, 22),
        );
        let mut alt_archive = pack::SlotArchive::empty();
        alt_archive.buckets.insert(
            "debug".into(),
            pack::BucketManifest {
                logical_bytes: 32,
                entries: alt_entries,
            },
        );
        let fourth = BTreeMap::from([("dep_a".into(), vec![40u64])]);
        assert!(pool.harvest_archive(
            &alt_archive,
            &fourth,
            &HashSet::new(),
            Some("tc-2"),
            &objects
        )?);
        assert_eq!(
            pool.profiles["debug"]["dep_a-0123456789abcdef"].lock_pkgs,
            vec![40u64]
        );
        Ok(())
    }

    #[test]
    fn pool_matches_only_same_toolchain_key() -> Result<()> {
        let root = tempfile::tempdir()?;
        let objects = root.path().join("objects");
        fs::create_dir(&objects)?;
        let h1 = "c".repeat(64);
        fs::write(objects.join(&h1), vec![1u8; 32])?;
        let mut entries = pack::Archive::new();
        entries.insert(
            ".fingerprint/dep_a-0123456789abcdef/lib-dep_a".into(),
            dummy_entry(&h1, 10),
        );
        entries.insert(
            "deps/libdep_a-0123456789abcdef.rmeta".into(),
            dummy_entry(&h1, 22),
        );
        let mut archive = pack::SlotArchive::empty();
        archive.buckets.insert(
            "debug".into(),
            pack::BucketManifest {
                logical_bytes: 32,
                entries,
            },
        );
        let lock_map = BTreeMap::from([("dep_a".into(), vec![10u64])]);
        let wanted: HashSet<u64> = [10u64].into_iter().collect();
        let mut pool = PoolIndex::default();
        assert!(pool.harvest_archive(
            &archive,
            &lock_map,
            &HashSet::new(),
            Some("0123456789abcdef"),
            &objects
        )?);
        assert_eq!(
            pool.matching_crates(
                "debug",
                &wanted,
                Some("0123456789abcdef"),
                &HashSet::new(),
                &HashSet::new(),
                &HashSet::new()
            )
            .len(),
            1
        );
        assert!(
            pool.matching_crates(
                "debug",
                &wanted,
                Some("fedcba9876543210"),
                &HashSet::new(),
                &HashSet::new(),
                &HashSet::new()
            )
            .is_empty()
        );
        assert!(
            pool.matching_crates(
                "debug",
                &wanted,
                None,
                &HashSet::new(),
                &HashSet::new(),
                &HashSet::new()
            )
            .is_empty()
        );
        pool.profiles
            .get_mut("debug")
            .unwrap()
            .get_mut("dep_a-0123456789abcdef")
            .unwrap()
            .toolchain_key = None;
        assert!(
            pool.matching_crates(
                "debug",
                &wanted,
                None,
                &HashSet::new(),
                &HashSet::new(),
                &HashSet::new()
            )
            .is_empty()
        );
        Ok(())
    }

    #[test]
    fn remove_blobs_drops_only_matching_crates_and_empty_profiles() {
        let mut pool = PoolIndex::default();
        let bad_hash = "b".repeat(64);
        let good_hash = "a".repeat(64);
        let make_crate = |pkg: &str, hash: &str| PoolCrate {
            pkg: pkg.to_owned(),
            hash: hash.to_owned(),
            lock_pkgs: vec![1],
            toolchain_key: Some("tc".to_owned()),
            last_used: 1,
            logical_bytes: 100,
            entries: BTreeMap::from([(
                format!("deps/lib{pkg}.rlib"),
                pack::Entry {
                    link: None,
                    hash: hash.to_owned(),
                    size: 100,
                    mtime: std::time::Duration::from_secs(1),
                    #[cfg(unix)]
                    mode: 0o644,
                },
            )]),
        };
        pool.profiles.insert(
            "debug".to_owned(),
            BTreeMap::from([
                ("bad".to_owned(), make_crate("bad", &bad_hash)),
                ("good".to_owned(), make_crate("good", &good_hash)),
            ]),
        );
        pool.profiles.insert(
            "release".to_owned(),
            BTreeMap::from([("bad_rel".to_owned(), make_crate("bad_rel", &bad_hash))]),
        );

        let removed = HashSet::from([bad_hash]);
        assert!(pool.remove_blobs(&removed));
        assert!(!pool.profiles.contains_key("release"));
        assert_eq!(pool.profiles["debug"].len(), 1);
        assert!(pool.profiles["debug"].contains_key("good"));
        assert!(!pool.remove_blobs(&removed));
    }

    #[test]
    fn load_and_empty_save_reject_non_dir_or_symlink_pool() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&outside)?;
        let ext_index = outside.join("index.json");
        fs::write(&ext_index, "{}")?;

        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join("pool"))?;
        #[cfg(not(unix))]
        fs::write(root.join("pool"), "not-a-dir")?;

        assert!(PoolIndex::load(&root).is_err());
        assert!(PoolIndex::default().save(&root).is_err());
        assert_eq!(fs::read_to_string(&ext_index)?, "{}");
        Ok(())
    }

    #[test]
    fn prune_missing_blobs_drops_crates_referencing_missing_objects() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let objects = temp.path().join("objects");
        fs::create_dir_all(&objects)?;
        let present = "a".repeat(64);
        let missing = "b".repeat(64);
        fs::write(objects.join(&present), b"ok")?;

        let make_crate = |hash: &str| PoolCrate {
            pkg: "dep".to_owned(),
            hash: hash.to_owned(),
            lock_pkgs: vec![1],
            toolchain_key: Some("tc".to_owned()),
            last_used: 1,
            logical_bytes: 2,
            entries: BTreeMap::from([(
                "deps/libdep.rlib".to_owned(),
                pack::Entry {
                    link: None,
                    hash: hash.to_owned(),
                    size: 2,
                    mtime: std::time::Duration::from_secs(1),
                    #[cfg(unix)]
                    mode: 0o644,
                },
            )]),
        };
        let mut pool = PoolIndex::default();
        pool.profiles.insert(
            "debug".to_owned(),
            BTreeMap::from([
                ("good".to_owned(), make_crate(&present)),
                ("dead".to_owned(), make_crate(&missing)),
            ]),
        );
        assert!(pool.prune_missing_blobs(&objects));
        assert_eq!(pool.profiles["debug"].len(), 1);
        assert!(pool.profiles["debug"].contains_key("good"));
        assert!(!pool.prune_missing_blobs(&objects));

        let non_file_hash = "c".repeat(64);
        fs::create_dir(objects.join(&non_file_hash))?;
        pool.profiles
            .entry("debug".to_owned())
            .or_default()
            .insert("dir_blob".to_owned(), make_crate(&non_file_hash));
        assert!(pool.prune_missing_blobs(&objects));
        assert!(!pool.profiles["debug"].contains_key("dir_blob"));
        Ok(())
    }

    #[test]
    fn matching_crates_normalizes_hyphenated_excluded_members() {
        let mut pool = PoolIndex::default();
        pool.profiles.insert(
            "debug".to_owned(),
            BTreeMap::from([
                (
                    "my_app-1111111111111111".to_owned(),
                    PoolCrate {
                        pkg: "my_app".to_owned(),
                        hash: "1111111111111111".to_owned(),
                        lock_pkgs: vec![7],
                        toolchain_key: Some("tc".to_owned()),
                        last_used: 10,
                        logical_bytes: 32,
                        entries: BTreeMap::new(),
                    },
                ),
                (
                    "ext_lib-2222222222222222".to_owned(),
                    PoolCrate {
                        pkg: "ext_lib".to_owned(),
                        hash: "2222222222222222".to_owned(),
                        lock_pkgs: vec![7],
                        toolchain_key: Some("tc".to_owned()),
                        last_used: 10,
                        logical_bytes: 32,
                        entries: BTreeMap::new(),
                    },
                ),
            ]),
        );
        let wanted: HashSet<u64> = [7].into_iter().collect();
        let excluded_members: HashSet<String> = ["my-app".to_owned()].into_iter().collect();
        let matched = pool.matching_crates(
            "debug",
            &wanted,
            Some("tc"),
            &HashSet::new(),
            &HashSet::new(),
            &excluded_members,
        );
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].1.pkg, "ext_lib");
    }
}

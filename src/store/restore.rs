use super::*;

impl Store {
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
        if self.policy.effective_pool_max_size() == 0
            || meta.workspace_members.is_empty()
            || is_slot_quarantined(slot)
        {
            return Ok(false);
        }
        let archive_path = slot.join("archive.json");
        if !archive_path.try_exists()? {
            return Ok(false);
        }
        let archive = SlotArchive::read(slot)?;
        self.harvest_archive_to_pool(&archive, meta)
    }

    pub(crate) fn prune_unreferenced_objects(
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
        if let Err(err) = pack::parallel(&mut to_remove, pack::jobs(), |path| {
            match ensure_regular(path) {
                Ok(_) => {
                    if let Err(err) = fs::remove_file(&*path)
                        && err.kind() != io::ErrorKind::NotFound
                    {
                        crate::fs_util::debug_log(
                            "gc",
                            format!(
                                "failed to remove unreferenced object {}: {err}",
                                path.display()
                            ),
                        );
                    }
                }
                Err(err) => {
                    crate::fs_util::debug_log(
                        "gc",
                        format!(
                            "skipped unsafe unreferenced object {}: {err:#}",
                            path.display()
                        ),
                    );
                }
            }
            Ok(())
        }) {
            crate::fs_util::debug_log("gc", format!("parallel object cleanup failed: {err:#}"));
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn drop_archived_buckets(
        &self,
        slot: &Path,
        action: &auto::CleanAction,
    ) -> Result<()> {
        let candidates = drop_archived_buckets_local(slot, action)?;
        if candidates.is_empty() {
            return Ok(());
        }
        self.prune_unreferenced_objects(slot, candidates, &slot.join("archive.json"), false)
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
            if err.is::<pack::RestoreQuarantineError>()
                || err.is::<pack::RestorePublishError>()
                || is_slot_quarantined(slot)
                || !err.chain().any(|c| c.is::<blob::BlobDecodeError>())
            {
                return Err(err);
            }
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
                if let Ok(mut pool) = PoolIndex::load(&self.root)
                    && pool.remove_blobs(&corrupt_hashes)
                    && let Err(save_err) = pool.save(&self.root)
                {
                    eprintln!(
                        "dyrust: failed to update shared pool index after quarantine: {save_err:#}"
                    );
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
        ensure!(
            !is_slot_quarantined(slot),
            "restore left slot quarantined at {}",
            slot.display()
        );
        Ok(candidates)
    }

    pub(super) fn prune_archived_incrementals(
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

    pub(super) fn evict_slot(
        &self,
        slot: &IdleSlot<'_>,
        action: &str,
        state: &mut EvictState<'_>,
    ) -> Result<u64> {
        state.plans.push(
            json!({"action": action, "path": slot.path.to_string_lossy(), "bytes": slot.size}),
        );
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
}

pub(crate) fn drop_archived_buckets_local(
    slot: &Path,
    action: &auto::CleanAction,
) -> Result<HashSet<String>> {
    let archive_path = slot.join("archive.json");
    if !archive_path.try_exists()? {
        return Ok(HashSet::new());
    }
    let mut archive = SlotArchive::read(slot)?;
    let dropped: Vec<String> = archive
        .buckets
        .keys()
        .filter(|k| action.matches_bucket(k))
        .cloned()
        .collect();
    if dropped.is_empty() {
        return Ok(HashSet::new());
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
    Ok(candidates)
}

pub(crate) fn clear_archived_buckets_local(slot: &Path) -> Result<HashSet<String>> {
    let archive_path = slot.join("archive.json");
    if !archive_path.try_exists()? {
        return Ok(HashSet::new());
    }
    let candidates = SlotArchive::read(slot)?.all_hashes();
    fs::remove_file(&archive_path)?;
    let index = slot.join("index.json");
    if index.try_exists()? {
        ensure_regular(&index)?;
        let _ = fs::remove_file(index);
    }
    Ok(candidates)
}

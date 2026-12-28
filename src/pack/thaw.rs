use super::*;

#[derive(Clone, Copy)]
pub(crate) struct HotRestoreCtx<'a> {
    pub hot_dir: &'a Path,
    pub workspace_members: &'a HashSet<String>,
    pub backend: os_compress::CompressionBackend,
    pub allow_promote: bool,
}

pub(crate) fn cleanup_restore(slot: &Path) -> Result<()> {
    ensure_dir(slot)?;
    for item in fs::read_dir(slot)? {
        let item = item?;
        let fname = item.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        let Some(stem) = name_str.strip_suffix(RESTORE_OWNER_SUFFIX) else {
            continue;
        };
        if !stem
            .strip_prefix(STAGING)
            .is_some_and(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            continue;
        }
        let owner_path = item.path();
        let Ok((bytes, receipt_fp)) =
            crate::fs_util::read_and_hash_stable_regular_file(&owner_path, 64 << 20)
        else {
            continue;
        };
        let receipt_id = receipt_fp.0;
        let Ok(marker) = serde_json::from_slice::<RestoreStagingOwnerMarker>(&bytes) else {
            continue;
        };
        if marker.owner != RESTORE_OWNER_MAGIC
            || marker.kind != RESTORE_KIND_DISPOSABLE
            || marker.name != stem
        {
            continue;
        }
        let dir = slot.join(&marker.name);
        let remove_owner = match dir.symlink_metadata() {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Ok(meta) => {
                if !is_plain_path(&dir, &meta) || !meta.is_dir() {
                    true
                } else if dir.join(PRESERVED_SENTINEL).symlink_metadata().is_ok() {
                    false
                } else {
                    match crate::fs_util::dir_identity(&dir) {
                        Err(_) => false,
                        Ok(actual_id)
                            if crate::fs_util::format_scan_id(&actual_id) != marker.id =>
                        {
                            true
                        }
                        Ok(actual_id) => {
                            let mut inv = crate::fs_util::OwnedTreeInventory {
                                root_id: actual_id,
                                dirs: BTreeMap::new(),
                                files: BTreeMap::new(),
                            };
                            let mut has_unknown = false;
                            let mut root_read_ok = true;
                            let mut stack: Vec<(PathBuf, Option<(PathBuf, crate::scan::Id)>)> =
                                vec![(dir.clone(), None)];
                            while let Some((cur, pending_dir)) = stack.pop() {
                                let entries = match fs::read_dir(&cur) {
                                    Ok(it) => {
                                        if let Some((rel_dir, did)) = pending_dir {
                                            inv.dirs.insert(rel_dir, did);
                                        }
                                        it
                                    }
                                    Err(_) => {
                                        if cur == dir {
                                            root_read_ok = false;
                                        } else {
                                            has_unknown = true;
                                        }
                                        continue;
                                    }
                                };
                                for entry_res in entries {
                                    let Ok(entry) = entry_res else {
                                        has_unknown = true;
                                        continue;
                                    };
                                    let entry_path = entry.path();
                                    let Ok(rel) = entry_path.strip_prefix(&dir) else {
                                        has_unknown = true;
                                        continue;
                                    };
                                    let Some(rel_key) = archive_rel_key(rel) else {
                                        has_unknown = true;
                                        continue;
                                    };
                                    let Ok(entry_meta) = entry_path.symlink_metadata() else {
                                        has_unknown = true;
                                        continue;
                                    };
                                    if !is_plain_path(&entry_path, &entry_meta) {
                                        has_unknown = true;
                                        continue;
                                    }
                                    if entry_meta.is_dir() {
                                        if !marker.allowed_dirs.contains(&rel_key) {
                                            has_unknown = true;
                                            continue;
                                        }
                                        if let Ok(did) = crate::fs_util::dir_identity(&entry_path) {
                                            let rel_dir = rel.to_path_buf();
                                            stack.push((entry_path, Some((rel_dir, did))));
                                        } else {
                                            has_unknown = true;
                                        }
                                    } else if entry_meta.is_file() {
                                        let Some(rec) = marker.allowed_files.get(&rel_key) else {
                                            has_unknown = true;
                                            continue;
                                        };
                                        let Ok(fp) =
                                            crate::fs_util::hash_stable_regular_file(&entry_path)
                                        else {
                                            has_unknown = true;
                                            continue;
                                        };
                                        let id_ok = rec.id.as_deref().is_none_or(|want| {
                                            crate::fs_util::format_scan_id(&fp.0) == want
                                        });
                                        if fp.1 == rec.size && fp.3 == rec.sha256 && id_ok {
                                            inv.files.insert(rel.to_path_buf(), fp);
                                        } else {
                                            has_unknown = true;
                                        }
                                    } else {
                                        has_unknown = true;
                                    }
                                }
                            }
                            if !root_read_ok {
                                false
                            } else if !has_unknown {
                                if crate::fs_util::remove_owned_tree_checked(&dir, &inv).is_ok() {
                                    true
                                } else {
                                    let _ = crate::fs_util::remove_owned_files_preserving_unknown(
                                        &dir, &inv,
                                    );
                                    crate::fs_util::remove_empty_dir_checked(&dir, &actual_id)
                                        .is_ok()
                                }
                            } else {
                                let _ = crate::fs_util::remove_owned_files_preserving_unknown(
                                    &dir, &inv,
                                );
                                if crate::fs_util::remove_empty_dir_checked(&dir, &actual_id)
                                    .is_ok()
                                {
                                    true
                                } else {
                                    let _ = preserve_path_in_place_checked(&dir, &actual_id);
                                    true
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => false,
        };
        if remove_owner
            && crate::fs_util::open_regular_read(&owner_path)
                .ok()
                .and_then(|f| crate::scan::identity_from_file(&owner_path, &f).ok())
                .as_ref()
                == Some(&receipt_id)
        {
            let _ = fs::remove_file(&owner_path);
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

#[derive(Debug)]
pub(crate) struct RestoreQuarantineError(pub(crate) String);

impl std::fmt::Display for RestoreQuarantineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RestoreQuarantineError {}

#[derive(Debug)]
pub(crate) struct RestorePublishError(pub(crate) String);

impl std::fmt::Display for RestorePublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RestorePublishError {}

#[cfg(test)]
type RestorePublishHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
std::thread_local! {
    static FAIL_AFTER_RESTORE_INC_MOVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_RESTORE_REJECTED_ROLLBACK_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_AFTER_RESTORE_PUBLISH_BEFORE_CLEAR_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static BEFORE_RESTORE_PUBLISH_HOOK: std::cell::RefCell<Option<(String, RestorePublishHook)>> = const { std::cell::RefCell::new(None) };
    static BEFORE_MERGE_PUBLISH_FILE_HOOK: std::cell::RefCell<Option<(PathBuf, RestorePublishHook)>> = const { std::cell::RefCell::new(None) };
    static BEFORE_STAGED_VERIFY_HOOK: std::cell::RefCell<Option<(String, RestorePublishHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_fail_after_restore_inc_move(val: bool) -> bool {
    FAIL_AFTER_RESTORE_INC_MOVE.with(|c| c.replace(val))
}

#[cfg(test)]
pub(crate) fn set_fail_restore_rejected_rollback_once(val: bool) -> bool {
    FAIL_RESTORE_REJECTED_ROLLBACK_ONCE.with(|c| c.replace(val))
}

#[cfg(test)]
pub(super) fn set_fail_after_restore_publish_before_clear_once(val: bool) -> bool {
    FAIL_AFTER_RESTORE_PUBLISH_BEFORE_CLEAR_ONCE.with(|c| c.replace(val))
}

#[cfg(test)]
pub(crate) fn set_before_restore_publish_hook(bucket: String, hook: RestorePublishHook) {
    BEFORE_RESTORE_PUBLISH_HOOK.with(|cell| {
        *cell.borrow_mut() = Some((bucket, hook));
    });
}

#[cfg(test)]
pub(crate) fn set_before_merge_publish_file_hook(dst: PathBuf, hook: RestorePublishHook) {
    BEFORE_MERGE_PUBLISH_FILE_HOOK.with(|cell| {
        *cell.borrow_mut() = Some((dst, hook));
    });
}

#[cfg(test)]
fn before_merge_publish_file_hook(dst: &Path) {
    let hook = BEFORE_MERGE_PUBLISH_FILE_HOOK.with(|cell| {
        let mut cur = cell.borrow_mut();
        if cur.as_ref().is_some_and(|(want, _)| want == dst) {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(dst);
    }
}

#[cfg(test)]
pub(crate) fn set_before_staged_verify_hook(bucket: String, hook: RestorePublishHook) {
    BEFORE_STAGED_VERIFY_HOOK.with(|cell| {
        *cell.borrow_mut() = Some((bucket, hook));
    });
}

#[cfg(test)]
fn before_staged_verify_hook(bucket: &str, staging: &Path) {
    let hook = BEFORE_STAGED_VERIFY_HOOK.with(|cell| {
        let mut cur = cell.borrow_mut();
        if cur.as_ref().is_some_and(|(want, _)| want == bucket) {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(staging);
    }
}

#[cfg(test)]
fn before_restore_publish_hook(bucket: &str, staging: &Path) {
    let hook = BEFORE_RESTORE_PUBLISH_HOOK.with(|cell| {
        let mut cur = cell.borrow_mut();
        if cur.as_ref().is_some_and(|(want, _)| want == bucket) {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(staging);
    }
}

pub(crate) fn verify_staged_archive_against_entries(
    tmp: &mut OwnedRestoreStaging,
    entries: &Archive,
) -> Result<()> {
    let inv = crate::fs_util::snapshot_owned_tree(tmp.path())?;
    ensure!(
        inv.root_id == tmp.dir_id(),
        "staging root identity changed at {}",
        tmp.path().display()
    );
    let mut expected_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut expected_files = BTreeMap::new();
    for (name, e) in entries {
        let rel = relative(name)?;
        if e.hash.is_empty() {
            expected_dirs.insert(rel.to_path_buf());
        } else {
            expected_files.insert(name.clone(), e);
        }
        let mut cur = rel.parent();
        while let Some(p) = cur {
            if p.as_os_str().is_empty() {
                break;
            }
            expected_dirs.insert(p.to_path_buf());
            cur = p.parent();
        }
    }
    let observed_dirs: BTreeSet<PathBuf> = inv.dirs.keys().cloned().collect();
    ensure!(
        observed_dirs == expected_dirs,
        "staged restore directory set mismatch at {}",
        tmp.path().display()
    );
    ensure!(
        inv.files.len() == expected_files.len(),
        "staged restore file count mismatch at {}",
        tmp.path().display()
    );
    for (name, e) in &expected_files {
        let rel = relative(name)?;
        let fp = inv
            .files
            .get(rel)
            .with_context(|| format!("missing staged restore file: {name}"))?;
        ensure!(
            fp.1 == e.size && fp.3 == e.hash,
            "staged restore file content mismatch: {name}"
        );
    }
    for (name, e) in &expected_files {
        if let Some(alias) = &e.link {
            let fp = inv
                .files
                .get(relative(name)?)
                .with_context(|| format!("missing staged hard link: {name}"))?;
            let alias_fp = inv
                .files
                .get(relative(alias)?)
                .with_context(|| format!("missing staged hard link target: {alias}"))?;
            ensure!(
                fp.0 == alias_fp.0,
                "staged restore hard link mismatch: {name} -> {alias}"
            );
        }
    }
    tmp.set_owned_inventory(inv)
}

pub(super) fn verify_staged_bucket_against_manifest(
    tmp: &mut OwnedRestoreStaging,
    manifest: &BucketManifest,
) -> Result<()> {
    verify_staged_archive_against_entries(tmp, &manifest.entries)
}

pub(super) fn archive_rel_key(rel: &Path) -> Option<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        let std::path::Component::Normal(os) = comp else {
            return None;
        };
        let part = os.to_str()?;
        if part.is_empty() || part.contains(['/', '\\', ':', '\0']) {
            return None;
        }
        parts.push(part);
    }
    let name = parts.join("/");
    relative(&name).ok()?;
    Some(name)
}

fn live_tree_matches_archive(
    old_inv: &crate::fs_util::OwnedTreeInventory,
    manifest: &BucketManifest,
    ignored_incremental: bool,
) -> bool {
    for (rel, fp) in &old_inv.files {
        if ignored_incremental
            && matches!(
                rel.components().next(),
                Some(std::path::Component::Normal(c)) if c == "incremental"
            )
        {
            continue;
        }
        let Some(name) = archive_rel_key(rel) else {
            return false;
        };
        let Some(entry) = manifest.entries.get(&name) else {
            return false;
        };
        if entry.hash.is_empty() || entry.size != fp.1 || entry.hash != fp.3 {
            return false;
        }
    }
    true
}

fn verify_published_tree_matches_inventory(
    dest: &Path,
    expected_inv: &crate::fs_util::OwnedTreeInventory,
    preserved_inc: Option<&crate::fs_util::OwnedTreeInventory>,
) -> Result<()> {
    let actual = crate::fs_util::snapshot_owned_tree(dest)?;
    ensure!(
        actual.root_id == expected_inv.root_id,
        "published restored bucket identity mismatch at {}",
        dest.display()
    );
    let mut expected_dirs = expected_inv.dirs.clone();
    let mut expected_files = expected_inv.files.clone();
    if let Some(inc) = preserved_inc {
        expected_dirs.insert(PathBuf::from("incremental"), inc.root_id);
        for (d, id) in &inc.dirs {
            expected_dirs.insert(PathBuf::from("incremental").join(d), *id);
        }
        for (f, fp) in &inc.files {
            expected_files.insert(PathBuf::from("incremental").join(f), fp.clone());
        }
    }
    ensure!(
        actual.dirs == expected_dirs,
        "published restored bucket directory set mismatch at {}",
        dest.display()
    );
    ensure!(
        actual.files == expected_files,
        "published restored bucket file contents mismatch at {}",
        dest.display()
    );
    Ok(())
}

pub(crate) fn thaw_slot_with_hot(
    slot: &Path,
    objects: &Path,
    filter: &RestoreFilter,
    hot: Option<HotRestoreCtx<'_>>,
) -> Result<Vec<String>> {
    let archive_path = slot.join("archive.json");
    if !archive_path
        .try_exists()
        .map_err(|err| RestorePublishError(format!("{err:#}")))?
    {
        return Ok(Vec::new());
    }
    let mut slot_archive =
        SlotArchive::read(slot).map_err(|err| RestorePublishError(format!("{err:#}")))?;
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
    cleanup_restore(slot).map_err(|err| RestorePublishError(format!("{err:#}")))?;
    let needed = selected
        .iter()
        .try_fold(0u64, |sum, name| {
            slot_archive.buckets[name]
                .entries
                .values()
                .filter(|e| e.link.is_none())
                .try_fold(sum, |n, e| n.checked_add(e.size))
        })
        .context("size overflow")
        .map_err(|err| RestorePublishError(format!("{err:#}")))?;
    let avail = available_space(slot).map_err(|err| RestorePublishError(format!("{err:#}")))?;
    if needed > avail {
        return Err(
            RestorePublishError(format!("not enough space to restore {needed} bytes")).into(),
        );
    }
    let target = slot.join("target");
    let mut staged = Vec::with_capacity(selected.len());
    for bucket in &selected {
        let mut tmp = staging_dir(slot).map_err(|err| RestorePublishError(format!("{err:#}")))?;
        tmp.persist_allowed_archive(&slot_archive.buckets[bucket].entries)
            .map_err(|err| RestorePublishError(format!("{err:#}")))?;
        staged.push((bucket.clone(), tmp));
    }
    let mut tracked_per_bucket: Vec<TrackedBucketMaps> = (0..staged.len())
        .map(|_| (BTreeMap::new(), BTreeMap::new()))
        .collect();
    let batch: Vec<(&Path, &Archive)> = staged
        .iter()
        .map(|(bucket, tmp)| (tmp.path(), &slot_archive.buckets[bucket].entries))
        .collect();
    if let Err(err) = restore_staged_buckets_with_hot_tracked(
        &batch,
        objects,
        hot,
        false,
        Some(&mut tracked_per_bucket),
    ) {
        for ((_, mut tmp), (dirs, files)) in staged.into_iter().zip(tracked_per_bucket) {
            let _ = tmp.set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                root_id: tmp.dir_id(),
                dirs,
                files,
            });
            cleanup_owned_staging_preserving_unknown(slot, tmp);
        }
        return Err(err);
    }
    let mut verified = vec![false; staged.len()];
    let mut verify_err: Option<anyhow::Error> = None;
    for (i, (bucket, tmp)) in staged.iter_mut().enumerate() {
        #[cfg(test)]
        before_staged_verify_hook(bucket, tmp.path());
        match verify_staged_bucket_against_manifest(tmp, &slot_archive.buckets[bucket]) {
            Ok(()) => {
                if let Err(err) = tmp.persist_owned_inventory() {
                    verify_err = Some(RestorePublishError(format!("{err:#}")).into());
                    verified[i] = true;
                    break;
                }
                verified[i] = true;
            }
            Err(err) => {
                verify_err = Some(err);
                break;
            }
        }
    }
    if let Some(err) = verify_err {
        for (i, ((_, mut tmp), (dirs, files))) in
            staged.into_iter().zip(tracked_per_bucket).enumerate()
        {
            if !verified[i] {
                let _ = tmp.set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                    root_id: tmp.dir_id(),
                    dirs,
                    files,
                });
            }
            cleanup_owned_staging_preserving_unknown(slot, tmp);
        }
        return Err(err);
    }
    let (slot_dir_id, pending_fp) = crate::store::create_restore_pending_marker(slot)
        .map_err(|err| RestorePublishError(format!("{err:#}")))?;
    let safe_to_clear_pending = std::cell::Cell::new(true);
    let mut index = HashIndex::load(slot);
    let selected_set: HashSet<&str> = selected.iter().map(String::as_str).collect();
    let mut restored_names = Vec::new();
    let publish_res = (|| -> Result<()> {
        for (bucket, mut tmp) in staged {
            let manifest = slot_archive
                .buckets
                .get(&bucket)
                .with_context(|| format!("missing bucket manifest: {bucket}"))?;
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
                let backup = backup_staging_dir(slot)?;
                let mut backed_up: Vec<(
                    PathBuf,
                    PathBuf,
                    crate::fs_util::StableFileFingerprint,
                    bool,
                )> = Vec::new();
                let mut replaced: Vec<(PathBuf, PathBuf, crate::fs_util::StableFileFingerprint)> =
                    Vec::new();
                let merge_uncertain = std::cell::Cell::new(false);
                #[cfg(test)]
                before_restore_publish_hook(&bucket, tmp.path());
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
                        let rel = relative(name)?;
                        let src = tmp.path().join(rel);
                        let dst = dest.join(rel);
                        let expected_fp = tmp
                            .owned_inventory()
                            .files
                            .get(rel)
                            .with_context(|| format!("missing staged file fingerprint: {name}"))?
                            .clone();
                        let mut dst_existed = false;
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
                                ensure!(
                                    crate::fs_util::hash_stable_regular_file(&src)? == expected_fp,
                                    "staged restore file changed before publish: {name}"
                                );
                                let fp = crate::fs_util::hash_stable_regular_file(&dst)?;
                                let matches_archive =
                                    manifest.entries.get(name).is_some_and(|me| {
                                        !me.hash.is_empty() && me.size == fp.1 && me.hash == fp.3
                                    });
                                let saved = backup.path().join(format!("orig-{idx}"));
                                if let Err(move_err) = publish_entry_noclobber_outcome(
                                    &dst, &saved, &fp.0, false, false,
                                ) {
                                    if matches!(move_err, CheckedMoveError::MovedVerifyFailed(_)) {
                                        merge_uncertain.set(true);
                                    }
                                    return Err(move_err.into_io()).with_context(|| {
                                        format!("back up live file {}", dst.display())
                                    });
                                }
                                backed_up.push((saved, dst.clone(), fp, matches_archive));
                                dst_existed = true;
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                ensure!(
                                    crate::fs_util::hash_stable_regular_file(&src)? == expected_fp,
                                    "staged restore file changed before publish: {name}"
                                );
                            }
                            Err(err) => return Err(err.into()),
                        }
                        #[cfg(test)]
                        before_merge_publish_file_hook(&dst);
                        if let Err(move_err) = publish_entry_noclobber_outcome(
                            &src,
                            &dst,
                            &expected_fp.0,
                            false,
                            false,
                        ) {
                            let competing_dst = !dst_existed
                                && !matches!(
                                    dst.symlink_metadata(),
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                                );
                            if matches!(move_err, CheckedMoveError::MovedVerifyFailed(_))
                                || competing_dst
                            {
                                merge_uncertain.set(true);
                            }
                            return Err(move_err.into_io()).with_context(|| {
                                format!("publish restored file {}", dst.display())
                            });
                        }
                        replaced.push((dst.clone(), src, expected_fp.clone()));
                        ensure!(
                            crate::fs_util::hash_stable_regular_file(&dst)? == expected_fp,
                            "published restored file content mismatch: {name}"
                        );
                    }
                    for (dst, _, expected_fp) in &replaced {
                        ensure!(
                            crate::fs_util::hash_stable_regular_file(dst)? == *expected_fp,
                            "published restored file changed before commit at {}",
                            dst.display()
                        );
                    }
                    Ok(())
                })();
                if let Err(err) = merge_res {
                    let had_backup = !backed_up.is_empty();
                    let mut restore_failed = false;
                    for (dst, src, expected_fp) in replaced.into_iter().rev() {
                        if crate::fs_util::hash_stable_regular_file(&dst).ok().as_ref()
                            != Some(&expected_fp)
                            || publish_entry_noclobber_outcome(
                                &dst,
                                &src,
                                &expected_fp.0,
                                false,
                                false,
                            )
                            .is_err()
                        {
                            restore_failed = true;
                        }
                    }
                    for (saved, dst, fp, _) in backed_up.into_iter().rev() {
                        if crate::fs_util::hash_stable_regular_file(&saved)
                            .ok()
                            .as_ref()
                            != Some(&fp)
                            || publish_entry_noclobber_outcome(&saved, &dst, &fp.0, false, false)
                                .is_err()
                            || crate::fs_util::hash_stable_regular_file(&dst).ok().as_ref()
                                != Some(&fp)
                        {
                            restore_failed = true;
                        }
                    }
                    cleanup_owned_staging_preserving_unknown(slot, tmp);
                    if restore_failed || merge_uncertain.get() {
                        safe_to_clear_pending.set(false);
                        if restore_failed || had_backup {
                            let kept = preserve_staging(slot, backup);
                            return Err(RestoreQuarantineError(format!(
                                "restore {bucket} bucket failed (rollback incomplete; backups preserved at {}): {err:#}",
                                kept.display()
                            ))
                            .into());
                        }
                        return Err(RestoreQuarantineError(format!(
                            "restore {bucket} bucket failed (destination state uncertain): {err:#}"
                        ))
                        .into());
                    }
                    return Err(err);
                }
                let mut keep_backup = false;
                for (saved, _, fp, matches_archive) in backed_up {
                    if !matches_archive {
                        keep_backup = true;
                        continue;
                    }
                    if let Some(name) = saved.file_name()
                        && crate::fs_util::remove_owned_file_checked(
                            backup.path(),
                            &backup.dir_id(),
                            name,
                            &fp,
                        )
                        .is_err()
                    {
                        keep_backup = true;
                    }
                }
                if keep_backup {
                    let _ = preserve_staging(slot, backup);
                }
            } else {
                let dest = bucket_target_path(&target, &bucket)?;
                ensure_safe_ancestors(&target, &dest)?;
                let mut backup_guard: Option<(
                    OwnedRestoreStaging,
                    PathBuf,
                    crate::fs_util::OwnedTreeInventory,
                )> = None;
                let mut moved_live_inc = false;
                let mut inc_inv: Option<crate::fs_util::OwnedTreeInventory> = None;
                let staged_inc = tmp.path().join("incremental");
                match dest.symlink_metadata() {
                    Ok(meta) => {
                        ensure!(
                            is_plain(&meta) && meta.is_dir(),
                            "unsafe directory in managed target: {}",
                            dest.display()
                        );
                        let old_inv = crate::fs_util::snapshot_owned_tree(&dest)?;
                        let backup = backup_staging_dir(slot)?;
                        let backup_dest = backup.path().join("old");
                        publish_directory(&dest, &backup_dest)?;
                        let preserve_inc = !is_incremental_bucket(&bucket)
                            && !selected_set
                                .contains(format!("{bucket}{INCREMENTAL_SUFFIX}").as_str());
                        let old_inc = backup_dest.join("incremental");
                        if preserve_inc
                            && is_plain_dir(&old_inc)
                            && staged_inc.symlink_metadata().is_err()
                        {
                            let snapped_inc = match crate::fs_util::snapshot_owned_tree(&old_inc) {
                                Ok(inv) => inv,
                                Err(err) => {
                                    if publish_directory(&backup_dest, &dest).is_err()
                                        || verify_published_tree_matches_inventory(
                                            &dest, &old_inv, None,
                                        )
                                        .is_err()
                                    {
                                        safe_to_clear_pending.set(false);
                                        let kept = preserve_staging(slot, backup);
                                        return Err(RestoreQuarantineError(format!(
                                            "snapshot live incremental before moving (original bucket preserved at {}): {err:#}",
                                            kept.join("old").display()
                                        ))
                                        .into());
                                    }
                                    return Err(err);
                                }
                            };
                            if let Err(err) = tmp.promote_to_backup() {
                                if publish_directory(&backup_dest, &dest).is_err()
                                    || verify_published_tree_matches_inventory(
                                        &dest, &old_inv, None,
                                    )
                                    .is_err()
                                {
                                    safe_to_clear_pending.set(false);
                                    let kept = preserve_staging(slot, backup);
                                    return Err(RestoreQuarantineError(format!(
                                        "protect staging before moving live incremental (original bucket preserved at {}): {err:#}",
                                        kept.join("old").display()
                                    ))
                                    .into());
                                }
                                return Err(err);
                            }
                            match publish_directory(&old_inc, &staged_inc) {
                                Ok(()) => {
                                    moved_live_inc = true;
                                    inc_inv = Some(snapped_inc);
                                    #[cfg(test)]
                                    if FAIL_AFTER_RESTORE_INC_MOVE.with(|c| c.replace(false)) {
                                        safe_to_clear_pending.set(false);
                                        let kept_tmp = tmp.keep_abandoned();
                                        let _ = backup.keep_abandoned();
                                        return Err(RestoreQuarantineError(format!(
                                            "injected interruption after moving live incremental to {}",
                                            kept_tmp.display()
                                        ))
                                        .into());
                                    }
                                }
                                Err(err) => {
                                    if publish_directory(&backup_dest, &dest).is_err()
                                        || verify_published_tree_matches_inventory(
                                            &dest, &old_inv, None,
                                        )
                                        .is_err()
                                    {
                                        safe_to_clear_pending.set(false);
                                        let kept = preserve_staging(slot, backup);
                                        return Err(RestoreQuarantineError(format!(
                                            "preserve live incremental for {} (original bucket preserved at {}): {err:#}",
                                            dest.display(),
                                            kept.join("old").display()
                                        ))
                                        .into());
                                    }
                                    cleanup_owned_staging_preserving_unknown(slot, tmp);
                                    return Err(err.into());
                                }
                            }
                        }
                        backup_guard = Some((backup, backup_dest, old_inv));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(err.into()),
                }
                let expected_tmp_id = tmp.dir_id();
                #[cfg(test)]
                before_restore_publish_hook(&bucket, tmp.path());
                match publish_directory_checked_outcome(tmp.path(), &dest, &expected_tmp_id) {
                    Ok(()) => {
                        if let Err(err) = verify_published_tree_matches_inventory(
                            &dest,
                            tmp.owned_inventory(),
                            inc_inv.as_ref(),
                        ) {
                            let _ = tmp.keep();
                            #[cfg(test)]
                            let inject_rb_fail =
                                FAIL_RESTORE_REJECTED_ROLLBACK_ONCE.with(|c| c.replace(false));
                            #[cfg(not(test))]
                            let inject_rb_fail = false;
                            let mut rollback_ok = !inject_rb_fail;
                            let mut preserved_note = String::new();
                            if rollback_ok {
                                match backup_staging_dir(slot) {
                                    Ok(rejected_staging) => {
                                        let rejected_dest =
                                            rejected_staging.path().join("rejected");
                                        if publish_directory_checked_outcome(
                                            &dest,
                                            &rejected_dest,
                                            &expected_tmp_id,
                                        )
                                        .is_ok()
                                        {
                                            if let Some(ref snapped_inc) = inc_inv
                                                && let Some((_, ref backup_dest, _)) = backup_guard
                                                && publish_directory_checked_outcome(
                                                    &rejected_dest.join("incremental"),
                                                    &backup_dest.join("incremental"),
                                                    &snapped_inc.root_id,
                                                )
                                                .is_err()
                                            {
                                                rollback_ok = false;
                                            }
                                            let _ = preserve_staging(slot, rejected_staging);
                                        } else {
                                            rollback_ok = false;
                                        }
                                    }
                                    Err(_) => {
                                        rollback_ok = false;
                                    }
                                }
                            }
                            if rollback_ok {
                                if let Some((backup, backup_dest, old_inv)) = backup_guard.take() {
                                    if publish_directory_checked_outcome(
                                        &backup_dest,
                                        &dest,
                                        &old_inv.root_id,
                                    )
                                    .is_err()
                                        || verify_published_tree_matches_inventory(
                                            &dest, &old_inv, None,
                                        )
                                        .is_err()
                                    {
                                        rollback_ok = false;
                                        let kept = preserve_staging(slot, backup);
                                        preserved_note = format!(
                                            " (original preserved at {})",
                                            kept.join("old").display()
                                        );
                                    }
                                } else if !matches!(
                                    dest.symlink_metadata(),
                                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                                ) {
                                    rollback_ok = false;
                                }
                            }
                            if !rollback_ok {
                                safe_to_clear_pending.set(false);
                                if let Some((backup, _, _)) = backup_guard.take() {
                                    let kept = preserve_staging(slot, backup);
                                    preserved_note = format!(
                                        " (original preserved at {})",
                                        kept.join("old").display()
                                    );
                                }
                                return Err(RestoreQuarantineError(format!(
                                    "verify published bucket {}{preserved_note}: {err:#}",
                                    dest.display()
                                ))
                                .into());
                            }
                            return Err(err).with_context(|| {
                                format!(
                                    "verify published bucket {}{preserved_note}",
                                    dest.display()
                                )
                            });
                        }
                        let _ = tmp.keep();
                    }
                    Err(CheckedMoveError::MovedVerifyFailed(err)) => {
                        let _ = tmp.keep();
                        safe_to_clear_pending.set(false);
                        if let Some((backup, _, _)) = backup_guard {
                            let kept = preserve_staging(slot, backup);
                            return Err(RestoreQuarantineError(format!(
                                "verify published bucket {} (original preserved at {}): {err:#}",
                                dest.display(),
                                kept.join("old").display()
                            ))
                            .into());
                        }
                        return Err(RestoreQuarantineError(format!(
                            "verify published bucket {}: {err:#}",
                            dest.display()
                        ))
                        .into());
                    }
                    Err(CheckedMoveError::NotMoved(err)) => {
                        if let Some((backup, backup_dest, old_inv)) = backup_guard {
                            let inc_restore_failed = moved_live_inc
                                && publish_directory(&staged_inc, &backup_dest.join("incremental"))
                                    .is_err();
                            let dir_restore_failed = publish_directory(&backup_dest, &dest)
                                .is_err()
                                || verify_published_tree_matches_inventory(&dest, &old_inv, None)
                                    .is_err();
                            if inc_restore_failed || dir_restore_failed {
                                safe_to_clear_pending.set(false);
                                let mut notes = Vec::new();
                                if inc_restore_failed {
                                    let kept_tmp = preserve_staging(slot, tmp);
                                    notes.push(format!(
                                        "live incremental at {}",
                                        kept_tmp.join("incremental").display()
                                    ));
                                } else {
                                    cleanup_owned_staging_preserving_unknown(slot, tmp);
                                }
                                if dir_restore_failed {
                                    let kept_backup = preserve_staging(slot, backup);
                                    notes.push(format!(
                                        "original bucket at {}",
                                        kept_backup.join("old").display()
                                    ));
                                }
                                return Err(RestoreQuarantineError(format!(
                                    "publish restored bucket {} (rollback incomplete; preserved {}): {err:#}",
                                    dest.display(),
                                    notes.join(", ")
                                ))
                                .into());
                            }
                            cleanup_owned_staging_preserving_unknown(slot, tmp);
                        } else {
                            cleanup_owned_staging_preserving_unknown(slot, tmp);
                            if !matches!(
                                dest.symlink_metadata(),
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound
                            ) {
                                safe_to_clear_pending.set(false);
                                return Err(RestoreQuarantineError(format!(
                                    "competing destination appeared at {} while publishing restored bucket: {err:#}",
                                    dest.display()
                                ))
                                .into());
                            }
                        }
                        return Err(err).with_context(|| {
                            format!("publish restored bucket {}", dest.display())
                        });
                    }
                }
                if let Some((backup, backup_dest, old_inv)) = backup_guard {
                    if !live_tree_matches_archive(&old_inv, manifest, moved_live_inc) {
                        let _ = preserve_staging(slot, backup);
                    } else {
                        let backup_dir_path = backup.path().to_owned();
                        if let Err(err) = backup.commit_and_remove_backup(&backup_dest, &old_inv) {
                            eprintln!(
                                "dyrust: deferred cleanup of {}: {err}",
                                backup_dir_path.display()
                            );
                        }
                    }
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
        let archive_res = if slot_archive.buckets.is_empty() {
            fs::remove_file(archive_path).map_err(anyhow::Error::from)
        } else {
            write_json_atomic(&archive_path, &slot_archive, true)
        };
        if let Err(err) = archive_res {
            safe_to_clear_pending.set(false);
            return Err(RestoreQuarantineError(format!(
                "failed to update archive manifest after restore publish: {err:#}"
            ))
            .into());
        }
    }
    #[cfg(test)]
    if FAIL_AFTER_RESTORE_PUBLISH_BEFORE_CLEAR_ONCE.with(|c| c.replace(false)) {
        return Err(RestoreQuarantineError(
            "injected interruption after restore publish before clearing marker".to_owned(),
        )
        .into());
    }
    match publish_res {
        Ok(()) => {
            crate::fs_util::remove_owned_file_checked(
                slot,
                &slot_dir_id,
                std::ffi::OsStr::new(crate::store::RESTORE_PENDING_FILE),
                &pending_fp,
            )
            .map_err(|err| {
                RestoreQuarantineError(format!("failed to clear restore pending marker: {err:#}"))
            })?;
            Ok(restored_names)
        }
        Err(err) => {
            if err.is::<RestoreQuarantineError>() {
                return Err(err);
            }
            if !safe_to_clear_pending.get() || !restored_names.is_empty() {
                return Err(RestoreQuarantineError(format!(
                    "restore failed after partial publication: {err:#}"
                ))
                .into());
            }
            crate::fs_util::remove_owned_file_checked(
                slot,
                &slot_dir_id,
                std::ffi::OsStr::new(crate::store::RESTORE_PENDING_FILE),
                &pending_fp,
            )
            .map_err(|rm_err| {
                RestoreQuarantineError(format!(
                    "restore failed ({err:#}) and failed to clear marker: {rm_err:#}"
                ))
            })?;
            Err(RestorePublishError(format!("{err:#}")).into())
        }
    }
}

type TrackedBucketMaps = (
    BTreeMap<PathBuf, crate::scan::Id>,
    BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>,
);

fn restore_staged_buckets_with_hot_tracked(
    buckets: &[(&Path, &Archive)],
    objects: &Path,
    hot: Option<HotRestoreCtx<'_>>,
    verify_sha256: bool,
    tracked: Option<&mut Vec<TrackedBucketMaps>>,
) -> Result<()> {
    let mut links = Vec::new();
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let tracking_roots: Option<Vec<&Path>> = tracked
        .as_ref()
        .map(|_| buckets.iter().map(|(r, _)| *r).collect());
    for (bucket_idx, (root, entries)) in buckets.iter().enumerate() {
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
                links.push((
                    bucket_idx,
                    root.join(relative(alias)?),
                    root.join(relative(name)?),
                    e.size,
                    e.hash.as_str(),
                ));
            }
        }
        for (name, e) in *entries {
            if e.link.is_some() {
                continue;
            }
            let dest = root.join(relative(name)?);
            if e.hash.is_empty() {
                dirs.push((bucket_idx, dest));
                continue;
            }
            if let Some(parent) = dest.parent()
                && parent != *root
            {
                dirs.push((bucket_idx, parent.to_owned()));
            }
            files.push((bucket_idx, dest, name.as_str(), e));
        }
    }
    dirs.sort_by(|a, b| {
        a.1.components()
            .count()
            .cmp(&b.1.components().count())
            .then(a.1.cmp(&b.1))
            .then(a.0.cmp(&b.0))
    });
    dirs.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    let tracked_maps = std::sync::Mutex::new(
        (0..buckets.len())
            .map(|_| (BTreeMap::new(), BTreeMap::new()))
            .collect::<Vec<TrackedBucketMaps>>(),
    );
    let record_dir_chain = |bucket_idx: usize, dir: &Path| {
        let Some(roots) = tracking_roots.as_ref() else {
            return;
        };
        let Some(root) = roots.get(bucket_idx) else {
            return;
        };
        let Ok(rel) = dir.strip_prefix(root) else {
            return;
        };
        for anc in rel.ancestors() {
            if anc.as_os_str().is_empty() {
                break;
            }
            if let Ok(id) = crate::fs_util::dir_identity(&root.join(anc))
                && let Ok(mut guard) = tracked_maps.lock()
                && let Some((dirs_map, _)) = guard.get_mut(bucket_idx)
            {
                dirs_map.entry(anc.to_path_buf()).or_insert(id);
            }
        }
    };
    let record_verified_file =
        |bucket_idx: usize, dest: &Path, expected_size: u64, expected_hash: &str| {
            let Some(roots) = tracking_roots.as_ref() else {
                return;
            };
            let Some(root) = roots.get(bucket_idx) else {
                return;
            };
            let Ok(rel) = dest.strip_prefix(root) else {
                return;
            };
            if let Ok(fp) = crate::fs_util::hash_stable_regular_file(dest)
                && fp.1 == expected_size
                && fp.3 == expected_hash
                && let Ok(mut guard) = tracked_maps.lock()
                && let Some((_, files_map)) = guard.get_mut(bucket_idx)
            {
                files_map.insert(rel.to_path_buf(), fp);
            }
        };
    let work_res = (|| -> Result<()> {
        for (bucket_idx, dir) in dirs {
            if !dir.try_exists()? {
                fs::create_dir_all(&dir)?;
            }
            record_dir_chain(bucket_idx, &dir);
        }
        files.sort_unstable_by_key(|(_, _, _, e)| std::cmp::Reverse(e.size));
        let force_verify =
            verify_sha256 || std::env::var_os("DYRUST_VERIFY_RESTORE").is_some_and(|v| v == "1");
        parallel_with_init(
            &mut files,
            jobs(),
            blob::RestoreScratch::new,
            |scratch, (bucket_idx, dest, rel, e)| {
                let eligible_hot = hot.is_some_and(|ctx| {
                    e.size >= hot::HOT_MIN_FILE_BYTES
                        && hot::is_immutable_dep_artifact(rel, ctx.workspace_members)
                });
                let allow_hardlink = hot
                    .is_some_and(|ctx| hot::is_hardlink_safe_artifact(rel, ctx.workspace_members));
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
                    record_verified_file(*bucket_idx, dest, e.size, &e.hash);
                    return Ok(());
                }
                let handle = blob::restore_with_scratch(objects, &e.hash, e.size, dest, scratch)?;
                let created_id = crate::scan::identity_from_file(dest, &handle).ok();
                let meta_res = (|| -> Result<()> {
                    handle
                        .set_modified(UNIX_EPOCH.checked_add(e.mtime).context("invalid time")?)?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        handle.set_permissions(fs::Permissions::from_mode(e.mode & 0o777))?;
                    }
                    Ok(())
                })();
                drop(handle);
                if let Err(err) = meta_res {
                    if let Some(cid) = created_id
                        && crate::fs_util::open_regular_read(dest)
                            .ok()
                            .and_then(|f| crate::scan::identity_from_file(dest, &f).ok())
                            .as_ref()
                            == Some(&cid)
                    {
                        let _ = fs::remove_file(dest);
                    }
                    return Err(err);
                }
                record_verified_file(*bucket_idx, dest, e.size, &e.hash);
                if eligible_hot
                    && let Some(ctx) = hot
                    && ctx.allow_promote
                {
                    hot::promote_to_hot(ctx.hot_dir, &e.hash, dest, ctx.backend, allow_hardlink);
                }
                Ok(())
            },
        )?;
        for (bucket_idx, original, alias, size, hash) in links {
            fs::hard_link(original, &alias)?;
            record_verified_file(bucket_idx, &alias, size, hash);
        }
        Ok(())
    })();
    if let Some(tracked_out) = tracked
        && let Ok(mut guard) = tracked_maps.lock()
    {
        for (out_pair, src_pair) in tracked_out.iter_mut().zip(guard.iter_mut()) {
            out_pair.0.extend(std::mem::take(&mut src_pair.0));
            out_pair.1.extend(std::mem::take(&mut src_pair.1));
        }
    }
    work_res
}

pub(crate) fn restore_files_with_hot_tracked(
    root: &Path,
    objects: &Path,
    entries: Archive,
    hot: Option<HotRestoreCtx<'_>>,
    dirs_out: &mut BTreeMap<PathBuf, crate::scan::Id>,
    files_out: &mut BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>,
) -> Result<()> {
    let mut tracked = vec![(BTreeMap::new(), BTreeMap::new())];
    let res = restore_staged_buckets_with_hot_tracked(
        &[(root, &entries)],
        objects,
        hot,
        false,
        Some(&mut tracked),
    );
    if let Some((dirs, files)) = tracked.into_iter().next() {
        dirs_out.extend(dirs);
        files_out.extend(files);
    }
    res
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

#[derive(Debug)]
pub(crate) enum CheckedMoveError {
    NotMoved(std::io::Error),
    MovedVerifyFailed(std::io::Error),
}

impl CheckedMoveError {
    pub(crate) fn into_io(self) -> std::io::Error {
        match self {
            Self::NotMoved(e) | Self::MovedVerifyFailed(e) => e,
        }
    }
}

impl std::fmt::Display for CheckedMoveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotMoved(e) | Self::MovedVerifyFailed(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CheckedMoveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotMoved(e) | Self::MovedVerifyFailed(e) => Some(e),
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static FAIL_POST_MOVE_VERIFY_ON: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_fail_post_move_verify_on(dst: PathBuf) {
    FAIL_POST_MOVE_VERIFY_ON.with(|slot| {
        *slot.borrow_mut() = Some(dst);
    });
}

#[cfg(test)]
fn take_fail_post_move_verify(dst: &Path) -> bool {
    FAIL_POST_MOVE_VERIFY_ON.with(|slot| {
        let mut cur = slot.borrow_mut();
        if cur.as_deref() == Some(dst) {
            *cur = None;
            true
        } else {
            false
        }
    })
}

#[cfg(all(test, unix))]
std::thread_local! {
    static FAIL_FALLBACK_SRC_UNLINK_AND_DST_CLEANUP_ON: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    static FORCE_ATOMIC_RENAME_UNSUPPORTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, unix))]
pub(crate) fn set_fail_fallback_src_unlink_and_dst_cleanup_on(dst: PathBuf) {
    FAIL_FALLBACK_SRC_UNLINK_AND_DST_CLEANUP_ON.with(|slot| {
        *slot.borrow_mut() = Some(dst);
    });
}

#[cfg(all(test, unix))]
pub(crate) fn set_force_atomic_rename_unsupported(val: bool) -> bool {
    FORCE_ATOMIC_RENAME_UNSUPPORTED.with(|c| c.replace(val))
}

#[cfg(unix)]
fn is_atomic_rename_unsupported(err: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
        )
    }
    #[cfg(target_os = "macos")]
    {
        matches!(
            err.raw_os_error(),
            Some(libc::ENOTSUP | libc::EINVAL | libc::ENOSYS)
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = err;
        true
    }
}

#[cfg(unix)]
fn atomic_rename_noreplace_unix(
    src_fd: std::os::unix::io::RawFd,
    src_name: &std::ffi::CStr,
    dst_fd: std::os::unix::io::RawFd,
    dst_name: &std::ffi::CStr,
) -> std::io::Result<()> {
    #[cfg(all(test, unix))]
    if FORCE_ATOMIC_RENAME_UNSUPPORTED.with(std::cell::Cell::get) {
        #[cfg(target_os = "macos")]
        let code = libc::ENOTSUP;
        #[cfg(not(target_os = "macos"))]
        let code = libc::ENOSYS;
        return Err(std::io::Error::from_raw_os_error(code));
    }
    #[cfg(target_os = "linux")]
    let rc = {
        // SAFETY: src_fd and dst_fd are live directory descriptors and names are NUL-terminated components.
        unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                src_fd,
                src_name.as_ptr(),
                dst_fd,
                dst_name.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        }
    };
    #[cfg(target_os = "macos")]
    let rc = {
        // SAFETY: src_fd and dst_fd are live directory descriptors and names are NUL-terminated components.
        unsafe {
            libc::renameatx_np(
                src_fd,
                src_name.as_ptr(),
                dst_fd,
                dst_name.as_ptr(),
                libc::RENAME_EXCL,
            )
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (src_fd, src_name, dst_fd, dst_name);
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "atomic no-replace rename unavailable",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

#[cfg(unix)]
fn atomic_rename_noreplace_path_unix(src: &Path, dst: &Path) -> std::io::Result<()> {
    let c_src = crate::fs_util::path_to_cstring(src)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let c_dst = crate::fs_util::path_to_cstring(dst)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    atomic_rename_noreplace_unix(libc::AT_FDCWD, &c_src, libc::AT_FDCWD, &c_dst)
}

#[cfg(unix)]
#[derive(Clone, Copy)]
pub(crate) struct UnixDirEntry<'a> {
    pub(crate) parent: &'a std::fs::File,
    pub(crate) name: &'a std::ffi::CStr,
    pub(crate) display: &'a Path,
}

#[cfg(unix)]
pub(crate) fn publish_entry_noclobber_at_unix_outcome(
    src: UnixDirEntry<'_>,
    dst: UnixDirEntry<'_>,
    expected_id: &crate::scan::Id,
    is_dir: bool,
    require_single_link: bool,
) -> std::result::Result<(), CheckedMoveError> {
    let UnixDirEntry {
        parent: src_parent,
        name: src_name,
        display: src_display,
    } = src;
    let UnixDirEntry {
        parent: dst_parent,
        name: dst_name,
        display: dst_display,
    } = dst;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let check_at = |parent: &std::fs::File,
                    name: &std::ffi::CStr,
                    display: &Path,
                    check_single: bool|
     -> std::io::Result<()> {
        if is_dir {
            let _f = crate::fs_util::open_dir_fd_at(
                Some(parent.as_raw_fd()),
                name,
                expected_id,
                display,
            )
            .map_err(|e| std::io::Error::other(e.to_string()))?;
            return Ok(());
        }
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: parent is a live directory descriptor and name is a valid NUL-terminated component.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: fd was returned by openat and is owned exclusively by f.
        let f = unsafe { std::fs::File::from_raw_fd(fd) };
        let actual_id = crate::scan::identity_from_file(display, &f)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if &actual_id != expected_id {
            return Err(std::io::Error::other("entry identity changed"));
        }
        if check_single && !crate::fs_util::single_link(&f).unwrap_or(false) {
            return Err(std::io::Error::other("published file is hard-linked"));
        }
        Ok(())
    };
    let verify_moved = || -> std::result::Result<(), CheckedMoveError> {
        #[cfg(test)]
        if take_fail_post_move_verify(dst_display) {
            return Err(CheckedMoveError::MovedVerifyFailed(std::io::Error::other(
                "injected post-move verification failure",
            )));
        }
        check_at(dst_parent, dst_name, dst_display, require_single_link)
            .map_err(CheckedMoveError::MovedVerifyFailed)
    };
    check_at(src_parent, src_name, src_display, require_single_link)
        .map_err(CheckedMoveError::NotMoved)?;
    match atomic_rename_noreplace_unix(
        src_parent.as_raw_fd(),
        src_name,
        dst_parent.as_raw_fd(),
        dst_name,
    ) {
        Ok(()) => return verify_moved(),
        Err(err) => {
            if !is_atomic_rename_unsupported(&err) || is_dir {
                return Err(CheckedMoveError::NotMoved(err));
            }
        }
    }
    check_at(src_parent, src_name, src_display, require_single_link)
        .map_err(CheckedMoveError::NotMoved)?;
    // SAFETY: src_parent and dst_parent are live descriptors and names are valid NUL-terminated components.
    let link_rc = unsafe {
        libc::linkat(
            src_parent.as_raw_fd(),
            src_name.as_ptr(),
            dst_parent.as_raw_fd(),
            dst_name.as_ptr(),
            0,
        )
    };
    if link_rc != 0 {
        return Err(CheckedMoveError::NotMoved(std::io::Error::last_os_error()));
    }
    if check_at(src_parent, src_name, src_display, false).is_err() {
        return Err(CheckedMoveError::MovedVerifyFailed(std::io::Error::other(
            "source identity changed after link",
        )));
    }
    #[cfg(all(test, unix))]
    let injected_fail = FAIL_FALLBACK_SRC_UNLINK_AND_DST_CLEANUP_ON.with(|slot| {
        let mut cur = slot.borrow_mut();
        if cur.as_deref() == Some(dst_display) {
            *cur = None;
            true
        } else {
            false
        }
    });
    #[cfg(not(all(test, unix)))]
    let injected_fail = false;
    let unlink_err = if injected_fail {
        Some(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "injected source unlink failure",
        ))
    } else {
        // SAFETY: src_parent is live and src_name is a valid NUL-terminated component.
        let rc = unsafe { libc::unlinkat(src_parent.as_raw_fd(), src_name.as_ptr(), 0) };
        if rc == 0 {
            None
        } else {
            let err = std::io::Error::last_os_error();
            (err.kind() != std::io::ErrorKind::NotFound).then_some(err)
        }
    };
    if let Some(err) = unlink_err {
        let dst_removed = if injected_fail {
            false
        } else if check_at(dst_parent, dst_name, dst_display, false).is_ok() {
            // SAFETY: dst_parent is live and dst_name is a valid NUL-terminated component.
            let rc = unsafe { libc::unlinkat(dst_parent.as_raw_fd(), dst_name.as_ptr(), 0) };
            rc == 0 || std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound
        } else {
            false
        };
        if dst_removed {
            let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
            // SAFETY: dst_parent is live and dst_name is valid.
            let probe = unsafe { libc::openat(dst_parent.as_raw_fd(), dst_name.as_ptr(), flags) };
            if probe < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound {
                return Err(CheckedMoveError::NotMoved(err));
            }
            if probe >= 0 {
                // SAFETY: probe is a newly returned descriptor.
                let _ = unsafe { std::fs::File::from_raw_fd(probe) };
            }
        }
        return Err(CheckedMoveError::MovedVerifyFailed(err));
    }
    #[cfg(test)]
    if take_fail_post_move_verify(dst_display) {
        return Err(CheckedMoveError::MovedVerifyFailed(std::io::Error::other(
            "injected post-move verification failure",
        )));
    }
    check_at(dst_parent, dst_name, dst_display, require_single_link)
        .map_err(CheckedMoveError::MovedVerifyFailed)
}

pub(crate) fn publish_entry_noclobber_outcome(
    src: &Path,
    dst: &Path,
    expected_id: &crate::scan::Id,
    is_dir: bool,
    require_single_link: bool,
) -> std::result::Result<(), CheckedMoveError> {
    let check_id = |path: &Path| -> std::io::Result<()> {
        let actual = if is_dir {
            crate::fs_util::dir_identity(path).ok()
        } else {
            crate::fs_util::open_regular_read(path).ok().and_then(|f| {
                let id = crate::scan::identity_from_file(path, &f).ok()?;
                if require_single_link && !crate::fs_util::single_link(&f).unwrap_or(false) {
                    return None;
                }
                Some(id)
            })
        };
        if actual.as_ref() != Some(expected_id) {
            return Err(std::io::Error::other("entry identity changed"));
        }
        Ok(())
    };
    let verify_moved = |check_single: bool| -> std::result::Result<(), CheckedMoveError> {
        #[cfg(test)]
        if take_fail_post_move_verify(dst) {
            return Err(CheckedMoveError::MovedVerifyFailed(std::io::Error::other(
                "injected post-move verification failure",
            )));
        }
        if check_single && !is_dir {
            let live = crate::fs_util::open_regular_read(dst).map_err(|e| {
                CheckedMoveError::MovedVerifyFailed(std::io::Error::other(e.to_string()))
            })?;
            let live_id = crate::scan::identity_from_file(dst, &live).map_err(|e| {
                CheckedMoveError::MovedVerifyFailed(std::io::Error::other(e.to_string()))
            })?;
            if &live_id != expected_id || !crate::fs_util::single_link(&live).unwrap_or(false) {
                return Err(CheckedMoveError::MovedVerifyFailed(std::io::Error::other(
                    "published file identity or link count mismatch",
                )));
            }
            return Ok(());
        }
        check_id(dst).map_err(CheckedMoveError::MovedVerifyFailed)
    };
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
        let ensure_dst_absent = || -> std::io::Result<()> {
            match dst.symlink_metadata() {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Ok(_) => Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)),
                Err(err) => Err(err),
            }
        };
        let src_w: Vec<u16> = src.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst_w: Vec<u16> = dst.as_os_str().encode_wide().chain(Some(0)).collect();
        for delay in [0, 2, 8, 32, 128] {
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            check_id(src).map_err(CheckedMoveError::NotMoved)?;
            ensure_dst_absent().map_err(CheckedMoveError::NotMoved)?;
            // SAFETY: src_w and dst_w are valid NUL-terminated UTF-16 paths.
            let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
            if ok != 0 {
                return verify_moved(require_single_link);
            }
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(80 | 183)) {
                return Err(CheckedMoveError::NotMoved(std::io::Error::from(
                    std::io::ErrorKind::AlreadyExists,
                )));
            }
            if delay >= 128 || !matches!(err.raw_os_error(), Some(5 | 32)) {
                return Err(CheckedMoveError::NotMoved(err));
            }
            ensure_dst_absent().map_err(CheckedMoveError::NotMoved)?;
        }
        Err(CheckedMoveError::NotMoved(std::io::Error::last_os_error()))
    }
    #[cfg(unix)]
    {
        let _ = verify_moved;
        let Some(src_parent_path) = src.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Err(CheckedMoveError::NotMoved(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "missing src parent",
            )));
        };
        let Some(dst_parent_path) = dst.parent().filter(|p| !p.as_os_str().is_empty()) else {
            return Err(CheckedMoveError::NotMoved(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "missing dst parent",
            )));
        };
        let (Some(src_leaf), Some(dst_leaf)) = (src.file_name(), dst.file_name()) else {
            return Err(CheckedMoveError::NotMoved(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "missing leaf name",
            )));
        };
        let src_pid =
            crate::fs_util::dir_identity(src_parent_path).map_err(CheckedMoveError::NotMoved)?;
        let dst_pid =
            crate::fs_util::dir_identity(dst_parent_path).map_err(CheckedMoveError::NotMoved)?;
        let src_parent_c = crate::fs_util::path_to_cstring(src_parent_path)
            .map_err(|e| CheckedMoveError::NotMoved(std::io::Error::other(e.to_string())))?;
        let dst_parent_c = crate::fs_util::path_to_cstring(dst_parent_path)
            .map_err(|e| CheckedMoveError::NotMoved(std::io::Error::other(e.to_string())))?;
        let src_parent =
            crate::fs_util::open_dir_fd_at(None, &src_parent_c, &src_pid, src_parent_path)
                .map_err(|e| CheckedMoveError::NotMoved(std::io::Error::other(e.to_string())))?;
        let dst_parent =
            crate::fs_util::open_dir_fd_at(None, &dst_parent_c, &dst_pid, dst_parent_path)
                .map_err(|e| CheckedMoveError::NotMoved(std::io::Error::other(e.to_string())))?;
        let src_name_c = crate::fs_util::os_str_to_cstring(src_leaf)
            .map_err(|e| CheckedMoveError::NotMoved(std::io::Error::other(e.to_string())))?;
        let dst_name_c = crate::fs_util::os_str_to_cstring(dst_leaf)
            .map_err(|e| CheckedMoveError::NotMoved(std::io::Error::other(e.to_string())))?;
        publish_entry_noclobber_at_unix_outcome(
            UnixDirEntry {
                parent: &src_parent,
                name: &src_name_c,
                display: src,
            },
            UnixDirEntry {
                parent: &dst_parent,
                name: &dst_name_c,
                display: dst,
            },
            expected_id,
            is_dir,
            require_single_link,
        )
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (
            src,
            dst,
            expected_id,
            is_dir,
            verify_moved,
            require_single_link,
        );
        Err(CheckedMoveError::NotMoved(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "atomic no-replace rename unavailable",
        )))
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

pub(crate) fn publish_directory_checked_outcome(
    staging: &Path,
    target: &Path,
    expected_id: &crate::scan::Id,
) -> std::result::Result<(), CheckedMoveError> {
    let ensure_staging_id = || -> std::io::Result<()> {
        if crate::fs_util::dir_identity(staging).ok().as_ref() != Some(expected_id) {
            return Err(std::io::Error::other(
                "directory identity changed before move",
            ));
        }
        Ok(())
    };
    let ensure_target_id = || -> std::result::Result<(), CheckedMoveError> {
        #[cfg(test)]
        if take_fail_post_move_verify(target) {
            return Err(CheckedMoveError::MovedVerifyFailed(std::io::Error::other(
                "injected post-move verification failure",
            )));
        }
        if crate::fs_util::dir_identity(target).ok().as_ref() != Some(expected_id) {
            return Err(CheckedMoveError::MovedVerifyFailed(std::io::Error::other(
                "moved directory identity mismatch",
            )));
        }
        Ok(())
    };
    #[cfg(windows)]
    {
        for delay in [0, 2, 8, 32, 128] {
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            ensure_staging_id().map_err(CheckedMoveError::NotMoved)?;
            match fs::rename(staging, target) {
                Ok(()) => return ensure_target_id(),
                Err(e)
                    if delay < 128
                        && matches!(e.raw_os_error(), Some(5 | 32))
                        && !target.try_exists().map_err(CheckedMoveError::NotMoved)? => {}
                Err(e) => return Err(CheckedMoveError::NotMoved(e)),
            }
        }
        Err(CheckedMoveError::NotMoved(std::io::Error::last_os_error()))
    }
    #[cfg(unix)]
    {
        ensure_staging_id().map_err(CheckedMoveError::NotMoved)?;
        atomic_rename_noreplace_path_unix(staging, target).map_err(CheckedMoveError::NotMoved)?;
        ensure_target_id()
    }
    #[cfg(not(any(windows, unix)))]
    {
        ensure_staging_id().map_err(CheckedMoveError::NotMoved)?;
        publish_directory(staging, target).map_err(CheckedMoveError::NotMoved)?;
        ensure_target_id()
    }
}

pub(crate) fn publish_directory_checked(
    staging: &Path,
    target: &Path,
    expected_id: &crate::scan::Id,
) -> std::io::Result<()> {
    publish_directory_checked_outcome(staging, target, expected_id)
        .map_err(CheckedMoveError::into_io)
}

#[cfg(test)]
type PublishDirRetryHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
std::thread_local! {
    static FAIL_PUBLISH_DIR_ONCE: std::cell::RefCell<Option<(PathBuf, PublishDirRetryHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_publish_dir_retry_hook(target: PathBuf, hook: PublishDirRetryHook) {
    FAIL_PUBLISH_DIR_ONCE.with(|slot| {
        *slot.borrow_mut() = Some((target, hook));
    });
}

#[cfg(test)]
fn take_publish_dir_retry_hook(target: &Path, staging: &Path) -> bool {
    let hook = FAIL_PUBLISH_DIR_ONCE.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == target);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(staging);
        true
    } else {
        false
    }
}

pub(crate) fn publish_directory_durable(
    staging: &Path,
    target: &Path,
    expected_id: &crate::scan::Id,
) -> std::io::Result<()> {
    let ensure_staging_id = || -> std::io::Result<()> {
        if crate::fs_util::dir_identity(staging).ok().as_ref() != Some(expected_id) {
            return Err(std::io::Error::other(
                "staging directory identity changed before publication",
            ));
        }
        Ok(())
    };
    let ensure_target_id = || -> std::io::Result<()> {
        if crate::fs_util::dir_identity(target).ok().as_ref() != Some(expected_id) {
            return Err(std::io::Error::other(
                "published directory identity mismatch",
            ));
        }
        Ok(())
    };
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
        let src: Vec<u16> = staging.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        for delay in [0, 2, 8, 32, 128] {
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            ensure_staging_id()?;
            #[cfg(test)]
            if take_publish_dir_retry_hook(target, staging) {
                continue;
            }
            // SAFETY: src and dst are NUL-terminated UTF-16 paths valid for the call.
            let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), MOVEFILE_WRITE_THROUGH) };
            if ok != 0 {
                return ensure_target_id();
            }
            let err = std::io::Error::last_os_error();
            if !matches!(err.raw_os_error(), Some(5 | 32)) || target.try_exists()? {
                return Err(err);
            }
        }
        Err(std::io::Error::last_os_error())
    }
    #[cfg(unix)]
    {
        ensure_staging_id()?;
        #[cfg(test)]
        if take_publish_dir_retry_hook(target, staging) {
            ensure_staging_id()?;
        }
        atomic_rename_noreplace_path_unix(staging, target)?;
        ensure_target_id()
    }
    #[cfg(not(any(windows, unix)))]
    {
        ensure_staging_id()?;
        #[cfg(test)]
        if take_publish_dir_retry_hook(target, staging) {
            ensure_staging_id()?;
        }
        publish_directory(staging, target)?;
        ensure_target_id()
    }
}

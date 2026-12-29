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
        let Ok(bytes) = crate::fs_util::read_bounded_regular_file(&owner_path, 64 << 20) else {
            continue;
        };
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
                            crate::fs_util::remove_dir_all_checked(&dir, &actual_id).is_ok()
                        }
                    }
                }
            }
            Err(_) => false,
        };
        if remove_owner && ensure_regular(&owner_path).is_ok() {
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
std::thread_local! {
    static FAIL_AFTER_RESTORE_INC_MOVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_AFTER_RESTORE_PUBLISH_BEFORE_CLEAR_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn set_fail_after_restore_inc_move(val: bool) -> bool {
    FAIL_AFTER_RESTORE_INC_MOVE.with(|c| c.replace(val))
}

#[cfg(test)]
pub(super) fn set_fail_after_restore_publish_before_clear_once(val: bool) -> bool {
    FAIL_AFTER_RESTORE_PUBLISH_BEFORE_CLEAR_ONCE.with(|c| c.replace(val))
}

fn archive_rel_key(rel: &Path) -> Option<String> {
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
    dir: &Path,
    manifest: &BucketManifest,
    ignored_incremental: bool,
) -> bool {
    let mut matched = true;
    let res = walk(dir, |path, meta| {
        if !matched || !meta.is_file() {
            return Ok(());
        }
        let rel = path.strip_prefix(dir)?;
        if ignored_incremental
            && matches!(
                rel.components().next(),
                Some(std::path::Component::Normal(c)) if c == "incremental"
            )
        {
            return Ok(());
        }
        let Some(name) = archive_rel_key(rel) else {
            matched = false;
            return Ok(());
        };
        let Some(entry) = manifest.entries.get(&name) else {
            matched = false;
            return Ok(());
        };
        if entry.hash.is_empty() || entry.size != meta.len() {
            matched = false;
            return Ok(());
        }
        match crate::blob::digest(path, meta.len()) {
            Ok(sha) if sha == entry.hash => Ok(()),
            _ => {
                matched = false;
                Ok(())
            }
        }
    });
    res.is_ok() && matched
}

fn remove_restore_pending_marker(slot: &Path) -> Result<()> {
    let marker = slot.join(crate::store::RESTORE_PENDING_FILE);
    ensure_regular(&marker)?;
    fs::remove_file(&marker)?;
    Ok(())
}

fn publish_merged_bucket(
    slot: &Path,
    target: &Path,
    bucket: &str,
    tmp: OwnedRestoreStaging,
    manifest: &BucketManifest,
    safe_to_clear_pending: &std::cell::Cell<bool>,
) -> Result<()> {
    let dest = bucket_target_path(target, bucket)?;
    if bucket == ROOT_BUCKET {
        if !target.try_exists()? {
            fs::create_dir(target)?;
        }
        ensure_dir(target)?;
    } else {
        ensure_safe_ancestors(target, &dest)?;
        if !dest.try_exists()? {
            fs::create_dir(&dest)?;
        }
        ensure_dir(&dest)?;
    }
    let backup = backup_staging_dir(slot)?;
    let mut backed_up: Vec<(PathBuf, PathBuf, crate::scan::Id, bool)> = Vec::new();
    let mut replaced: Vec<(PathBuf, PathBuf, crate::scan::Id)> = Vec::new();
    let merge_uncertain = std::cell::Cell::new(false);
    let merge_res = (|| -> Result<()> {
        if is_debuginfo_bucket(bucket) {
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
            let src_file = crate::fs_util::open_regular_read(&src)?;
            let src_id = crate::scan::identity_from_file(&src, &src_file)?;
            drop(src_file);
            let mut dst_existed = false;
            match dst.symlink_metadata() {
                Ok(meta) => {
                    ensure!(
                        is_plain_path(&dst, &meta) && meta.is_file(),
                        "unsafe file in managed target: {}",
                        dst.display()
                    );
                    if is_debuginfo_bucket(bucket) {
                        continue;
                    }
                    let dst_file = crate::fs_util::open_regular_read(&dst)?;
                    let dst_id = crate::scan::identity_from_file(&dst, &dst_file)?;
                    let dst_len = dst_file.metadata()?.len();
                    drop(dst_file);
                    let matches_archive = manifest.entries.get(name).is_some_and(|me| {
                        !me.hash.is_empty()
                            && me.size == dst_len
                            && crate::blob::digest(&dst, dst_len).ok().as_deref()
                                == Some(me.hash.as_str())
                    });
                    let saved = backup.path().join(format!("orig-{idx}"));
                    if let Err(move_err) =
                        publish_entry_noclobber_outcome(&dst, &saved, &dst_id, false, false)
                    {
                        if matches!(move_err, CheckedMoveError::MovedVerifyFailed(_)) {
                            merge_uncertain.set(true);
                        }
                        return Err(move_err.into_io())
                            .with_context(|| format!("back up live file {}", dst.display()));
                    }
                    backed_up.push((saved, dst.clone(), dst_id, matches_archive));
                    dst_existed = true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
            if let Err(move_err) =
                publish_entry_noclobber_outcome(&src, &dst, &src_id, false, false)
            {
                let competing_dst = !dst_existed
                    && !matches!(
                        dst.symlink_metadata(),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    );
                if matches!(move_err, CheckedMoveError::MovedVerifyFailed(_)) || competing_dst {
                    merge_uncertain.set(true);
                }
                return Err(move_err.into_io())
                    .with_context(|| format!("publish restored file {}", dst.display()));
            }
            replaced.push((dst, src, src_id));
        }
        Ok(())
    })();
    if let Err(err) = merge_res {
        let had_backup = !backed_up.is_empty();
        let mut restore_failed = false;
        for (dst, src, src_id) in replaced.into_iter().rev() {
            if publish_entry_noclobber_outcome(&dst, &src, &src_id, false, false).is_err() {
                restore_failed = true;
            }
        }
        for (saved, dst, dst_id, _) in backed_up.into_iter().rev() {
            if publish_entry_noclobber_outcome(&saved, &dst, &dst_id, false, false).is_err() {
                restore_failed = true;
            }
        }
        drop(tmp);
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
    for (saved, _, _, matches_archive) in backed_up {
        if !matches_archive {
            keep_backup = true;
            continue;
        }
        if ensure_regular(&saved).is_err() || fs::remove_file(&saved).is_err() {
            keep_backup = true;
        }
    }
    if keep_backup {
        let _ = preserve_staging(slot, backup);
    }
    drop(tmp);
    Ok(())
}

fn publish_directory_bucket(
    slot: &Path,
    target: &Path,
    bucket: &str,
    mut tmp: OwnedRestoreStaging,
    manifest: &BucketManifest,
    selected_set: &HashSet<&str>,
    safe_to_clear_pending: &std::cell::Cell<bool>,
) -> Result<()> {
    let dest = bucket_target_path(target, bucket)?;
    ensure_safe_ancestors(target, &dest)?;
    let mut backup_guard: Option<(OwnedRestoreStaging, PathBuf, crate::scan::Id)> = None;
    let mut moved_live_inc = false;
    let staged_inc = tmp.path().join("incremental");
    match dest.symlink_metadata() {
        Ok(meta) => {
            ensure!(
                is_plain(&meta) && meta.is_dir(),
                "unsafe directory in managed target: {}",
                dest.display()
            );
            let old_id = crate::fs_util::dir_identity(&dest)?;
            let backup = backup_staging_dir(slot)?;
            let backup_dest = backup.path().join("old");
            publish_directory(&dest, &backup_dest)?;
            let preserve_inc = !is_incremental_bucket(bucket)
                && !selected_set.contains(format!("{bucket}{INCREMENTAL_SUFFIX}").as_str());
            let old_inc = backup_dest.join("incremental");
            if preserve_inc && is_plain_dir(&old_inc) && staged_inc.symlink_metadata().is_err() {
                if let Err(err) = tmp.promote_to_backup() {
                    if publish_directory(&backup_dest, &dest).is_err() {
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
                        if publish_directory(&backup_dest, &dest).is_err() {
                            safe_to_clear_pending.set(false);
                            let kept = preserve_staging(slot, backup);
                            return Err(RestoreQuarantineError(format!(
                                "preserve live incremental for {} (original bucket preserved at {}): {err:#}",
                                dest.display(),
                                kept.join("old").display()
                            ))
                            .into());
                        }
                        let _ = tmp.demote_to_staging();
                        return Err(err.into());
                    }
                }
            }
            backup_guard = Some((backup, backup_dest, old_id));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let expected_tmp_id = tmp.dir_id();
    match publish_directory_checked_outcome(tmp.path(), &dest, &expected_tmp_id) {
        Ok(()) => {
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
            if let Some((backup, backup_dest, _)) = backup_guard {
                let inc_restore_failed = moved_live_inc
                    && publish_directory(&staged_inc, &backup_dest.join("incremental")).is_err();
                let dir_restore_failed = publish_directory(&backup_dest, &dest).is_err();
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
                        if moved_live_inc {
                            let _ = tmp.demote_to_staging();
                        }
                        drop(tmp);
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
                if moved_live_inc {
                    let _ = tmp.demote_to_staging();
                }
                drop(tmp);
            } else {
                drop(tmp);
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
            return Err(err).with_context(|| format!("publish restored bucket {}", dest.display()));
        }
    }
    if let Some((backup, backup_dest, old_id)) = backup_guard {
        if !live_tree_matches_archive(&backup_dest, manifest, moved_live_inc) {
            let _ = preserve_staging(slot, backup);
        } else {
            let backup_dir_path = backup.path().to_owned();
            if let Err(err) = backup.commit_and_remove_backup(&backup_dest, &old_id) {
                eprintln!(
                    "dyrust: deferred cleanup of {}: {err}",
                    backup_dir_path.display()
                );
            }
        }
    }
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
        let tmp = staging_dir(slot).map_err(|err| RestorePublishError(format!("{err:#}")))?;
        staged.push((bucket.clone(), tmp));
    }
    let batch: Vec<(&Path, &Archive)> = staged
        .iter()
        .map(|(bucket, tmp)| (tmp.path(), &slot_archive.buckets[bucket].entries))
        .collect();
    if let Err(err) = restore_staged_buckets_with_hot(&batch, objects, hot, false) {
        drop(staged);
        return Err(err);
    }
    crate::store::create_restore_pending_marker(slot)
        .map_err(|err| RestorePublishError(format!("{err:#}")))?;
    let safe_to_clear_pending = std::cell::Cell::new(true);
    let mut index = HashIndex::load(slot);
    let selected_set: HashSet<&str> = selected.iter().map(String::as_str).collect();
    let mut restored_names = Vec::new();
    let publish_res = (|| -> Result<()> {
        for (bucket, tmp) in staged {
            let manifest = slot_archive
                .buckets
                .get(&bucket)
                .with_context(|| format!("missing bucket manifest: {bucket}"))?;
            if bucket == ROOT_BUCKET || is_debuginfo_bucket(&bucket) {
                publish_merged_bucket(
                    slot,
                    &target,
                    &bucket,
                    tmp,
                    manifest,
                    &safe_to_clear_pending,
                )?;
            } else {
                publish_directory_bucket(
                    slot,
                    &target,
                    &bucket,
                    tmp,
                    manifest,
                    &selected_set,
                    &safe_to_clear_pending,
                )?;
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
            fs::remove_file(archive_path)
                .map_err(anyhow::Error::from)
                .and_then(|()| crate::fs_util::sync_dir_strict(slot))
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
            remove_restore_pending_marker(slot).map_err(|err| {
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
            remove_restore_pending_marker(slot).map_err(|rm_err| {
                RestoreQuarantineError(format!(
                    "restore failed ({err:#}) and failed to clear marker: {rm_err:#}"
                ))
            })?;
            Err(RestorePublishError(format!("{err:#}")).into())
        }
    }
}

fn restore_staged_buckets_with_hot(
    buckets: &[(&Path, &Archive)],
    objects: &Path,
    hot: Option<HotRestoreCtx<'_>>,
    verify_sha256: bool,
) -> Result<()> {
    let mut links = Vec::new();
    let mut unsafe_alias_targets: HashSet<(usize, &str)> = HashSet::new();
    let mut dirs = Vec::new();
    let mut files = Vec::new();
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
                if hot
                    .is_some_and(|ctx| !hot::is_hardlink_safe_artifact(name, ctx.workspace_members))
                {
                    unsafe_alias_targets.insert((bucket_idx, alias.as_str()));
                }
                let alias_dest = root.join(relative(name)?);
                if let Some(parent) = alias_dest.parent()
                    && parent != *root
                {
                    dirs.push(parent.to_owned());
                }
                links.push((root.join(relative(alias)?), alias_dest));
            }
        }
        for (name, e) in *entries {
            if e.link.is_some() {
                continue;
            }
            let dest = root.join(relative(name)?);
            if e.hash.is_empty() {
                dirs.push(dest);
                continue;
            }
            if let Some(parent) = dest.parent()
                && parent != *root
            {
                dirs.push(parent.to_owned());
            }
            files.push((bucket_idx, dest, name.as_str(), e));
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
        if !dir.try_exists()? {
            fs::create_dir_all(&dir)?;
        }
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
            let allow_hardlink = !unsafe_alias_targets.contains(&(*bucket_idx, *rel))
                && hot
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
                return Ok(());
            }
            let handle = blob::restore_with_scratch(objects, &e.hash, e.size, dest, scratch)?;
            let created_id = crate::scan::identity_from_file(dest, &handle).ok();
            let meta_res = (|| -> Result<()> {
                handle.set_modified(UNIX_EPOCH.checked_add(e.mtime).context("invalid time")?)?;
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
            if eligible_hot
                && let Some(ctx) = hot
                && ctx.allow_promote
            {
                hot::promote_to_hot(ctx.hot_dir, &e.hash, dest, ctx.backend, allow_hardlink);
            }
            Ok(())
        },
    )?;
    for (original, alias) in links {
        fs::hard_link(original, alias)?;
    }
    Ok(())
}

pub(crate) fn restore_files_with_hot(
    root: &Path,
    objects: &Path,
    entries: Archive,
    hot: Option<HotRestoreCtx<'_>>,
) -> Result<()> {
    restore_staged_buckets_with_hot(&[(root, &entries)], objects, hot, false)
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

pub(crate) fn publish_entry_noclobber_outcome(
    src: &Path,
    dst: &Path,
    expected_id: &crate::scan::Id,
    is_dir: bool,
    require_single_link: bool,
) -> std::result::Result<(), CheckedMoveError> {
    let check_id = |path: &Path, check_single: bool| -> std::io::Result<()> {
        let actual = if is_dir {
            crate::fs_util::dir_identity(path).ok()
        } else {
            crate::fs_util::open_regular_read(path).ok().and_then(|f| {
                let id = crate::scan::identity_from_file(path, &f).ok()?;
                if check_single && !crate::fs_util::single_link(&f).unwrap_or(false) {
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
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
        let ensure_dst_absent = || -> std::io::Result<()> {
            match dst.symlink_metadata() {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Ok(_) => Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)),
                Err(err) => Err(err),
            }
        };
        let src_w = crate::fs_util::windows_wide_path(src).map_err(CheckedMoveError::NotMoved)?;
        let dst_w = crate::fs_util::windows_wide_path(dst).map_err(CheckedMoveError::NotMoved)?;
        for delay in [0, 2, 8, 32, 128] {
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            check_id(src, require_single_link).map_err(CheckedMoveError::NotMoved)?;
            ensure_dst_absent().map_err(CheckedMoveError::NotMoved)?;
            // SAFETY: src_w and dst_w are valid NUL-terminated UTF-16 paths.
            let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
            if ok != 0 {
                return check_id(dst, require_single_link)
                    .map_err(CheckedMoveError::MovedVerifyFailed);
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
        check_id(src, require_single_link).map_err(CheckedMoveError::NotMoved)?;
        match crate::fs_util::atomic_rename_noreplace_unix(src, dst) {
            Ok(()) => {
                return check_id(dst, require_single_link)
                    .map_err(CheckedMoveError::MovedVerifyFailed);
            }
            Err(err) if !crate::fs_util::is_atomic_rename_unsupported(&err) || is_dir => {
                return Err(CheckedMoveError::NotMoved(err));
            }
            Err(_) => {}
        }
        check_id(src, require_single_link).map_err(CheckedMoveError::NotMoved)?;
        fs::hard_link(src, dst).map_err(CheckedMoveError::NotMoved)?;
        if let Err(err) = fs::remove_file(src)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            if check_id(dst, false).is_ok() {
                let _ = fs::remove_file(dst);
                if matches!(
                    dst.symlink_metadata(),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                ) {
                    return Err(CheckedMoveError::NotMoved(err));
                }
            }
            return Err(CheckedMoveError::MovedVerifyFailed(err));
        }
        check_id(dst, require_single_link).map_err(CheckedMoveError::MovedVerifyFailed)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (src, dst, expected_id, is_dir, require_single_link);
        Err(CheckedMoveError::NotMoved(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "atomic no-replace rename unavailable",
        )))
    }
}

pub(crate) fn publish_directory(staging: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::MoveFileExW;
        let src = crate::fs_util::windows_wide_path(staging)?;
        let dst = crate::fs_util::windows_wide_path(target)?;
        for delay in [0, 2, 8, 32, 128] {
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            // SAFETY: src and dst are NUL-terminated UTF-16 paths valid for the call.
            let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), 0) };
            if ok != 0 {
                return Ok(());
            }
            let err = std::io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(80 | 183)) {
                return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
            }
            if delay >= 128 || !matches!(err.raw_os_error(), Some(5 | 32)) || target.try_exists()? {
                return Err(err);
            }
        }
        Err(std::io::Error::last_os_error())
    }
    #[cfg(unix)]
    {
        match crate::fs_util::atomic_rename_noreplace_unix(staging, target) {
            Ok(()) => Ok(()),
            Err(err) if crate::fs_util::is_atomic_rename_unsupported(&err) => {
                if target.symlink_metadata().is_ok() {
                    return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
                }
                fs::rename(staging, target)
            }
            Err(err) => Err(err),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        if target.symlink_metadata().is_ok() {
            return Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists));
        }
        fs::rename(staging, target)
    }
}

fn publish_directory_inner(
    staging: &Path,
    target: &Path,
    expected_id: &crate::scan::Id,
    durable: bool,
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
        if crate::fs_util::dir_identity(target).ok().as_ref() != Some(expected_id) {
            return Err(CheckedMoveError::MovedVerifyFailed(std::io::Error::other(
                "moved directory identity mismatch",
            )));
        }
        Ok(())
    };
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
        let src = crate::fs_util::windows_wide_path(staging).map_err(CheckedMoveError::NotMoved)?;
        let dst = crate::fs_util::windows_wide_path(target).map_err(CheckedMoveError::NotMoved)?;
        let flags = if durable { MOVEFILE_WRITE_THROUGH } else { 0 };
        for delay in [0, 2, 8, 32, 128] {
            if delay > 0 {
                std::thread::sleep(Duration::from_millis(delay));
            }
            ensure_staging_id().map_err(CheckedMoveError::NotMoved)?;
            // SAFETY: src and dst are NUL-terminated UTF-16 paths valid for the call.
            let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), flags) };
            if ok != 0 {
                return ensure_target_id();
            }
            let e = std::io::Error::last_os_error();
            if matches!(e.raw_os_error(), Some(80 | 183)) {
                return Err(CheckedMoveError::NotMoved(std::io::Error::from(
                    std::io::ErrorKind::AlreadyExists,
                )));
            }
            if delay >= 128
                || !matches!(e.raw_os_error(), Some(5 | 32))
                || target.try_exists().map_err(CheckedMoveError::NotMoved)?
            {
                return Err(CheckedMoveError::NotMoved(e));
            }
        }
        Err(CheckedMoveError::NotMoved(std::io::Error::last_os_error()))
    }
    #[cfg(unix)]
    {
        let _ = durable;
        ensure_staging_id().map_err(CheckedMoveError::NotMoved)?;
        crate::fs_util::atomic_rename_noreplace_unix(staging, target)
            .map_err(CheckedMoveError::NotMoved)?;
        ensure_target_id()
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = durable;
        ensure_staging_id().map_err(CheckedMoveError::NotMoved)?;
        publish_directory(staging, target).map_err(CheckedMoveError::NotMoved)?;
        ensure_target_id()
    }
}

pub(crate) fn publish_directory_checked_outcome(
    staging: &Path,
    target: &Path,
    expected_id: &crate::scan::Id,
) -> std::result::Result<(), CheckedMoveError> {
    publish_directory_inner(staging, target, expected_id, false)
}

pub(crate) fn publish_directory_checked(
    staging: &Path,
    target: &Path,
    expected_id: &crate::scan::Id,
) -> std::io::Result<()> {
    publish_directory_checked_outcome(staging, target, expected_id)
        .map_err(CheckedMoveError::into_io)
}

pub(crate) fn publish_directory_durable(
    staging: &Path,
    target: &Path,
    expected_id: &crate::scan::Id,
) -> std::io::Result<()> {
    publish_directory_inner(staging, target, expected_id, true).map_err(CheckedMoveError::into_io)
}

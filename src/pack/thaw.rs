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
        if item
            .file_name()
            .to_str()
            .and_then(|s| s.strip_prefix(STAGING))
            .is_some_and(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            walk(&item.path(), |_, _| Ok(()))?;
            remove_dir_all_safe(&item.path())?;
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

pub(crate) fn thaw_slot_with_hot(
    slot: &Path,
    objects: &Path,
    filter: &RestoreFilter,
    hot: Option<HotRestoreCtx<'_>>,
) -> Result<Vec<String>> {
    let archive_path = slot.join("archive.json");
    if !archive_path.try_exists()? {
        return Ok(Vec::new());
    }
    let mut slot_archive = SlotArchive::read(slot)?;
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
    cleanup_restore(slot)?;
    let needed = selected
        .iter()
        .try_fold(0u64, |sum, name| {
            slot_archive.buckets[name]
                .entries
                .values()
                .filter(|e| e.link.is_none())
                .try_fold(sum, |n, e| n.checked_add(e.size))
        })
        .context("size overflow")?;
    ensure!(
        needed <= available_space(slot)?,
        "not enough space to restore {needed} bytes"
    );
    let target = slot.join("target");
    let mut staged = Vec::with_capacity(selected.len());
    for bucket in &selected {
        let tmp = staging_dir(slot)?;
        staged.push((bucket.clone(), tmp));
    }
    let batch: Vec<(&Path, &Archive)> = staged
        .iter()
        .map(|(bucket, tmp)| (tmp.path(), &slot_archive.buckets[bucket].entries))
        .collect();
    restore_staged_buckets_with_hot(&batch, objects, hot, false)?;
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
                let backup = staging_dir(slot)?;
                let mut backed_up = Vec::new();
                let mut replaced = Vec::new();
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
                        let src = tmp.path().join(relative(name)?);
                        let dst = dest.join(relative(name)?);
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
                                let saved = backup.path().join(format!("orig-{idx}"));
                                publish_directory(&dst, &saved)?;
                                backed_up.push((saved, dst.clone()));
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                            Err(err) => return Err(err.into()),
                        }
                        publish_directory(&src, &dst)
                            .with_context(|| format!("publish restored file {}", dst.display()))?;
                        replaced.push((dst, src));
                    }
                    Ok(())
                })();
                if let Err(err) = merge_res {
                    let mut restore_failed = false;
                    for (dst, src) in replaced.into_iter().rev() {
                        if publish_directory(&dst, &src).is_err() {
                            restore_failed = true;
                        }
                    }
                    for (saved, dst) in backed_up.into_iter().rev() {
                        if publish_directory(&saved, &dst).is_err() {
                            restore_failed = true;
                        }
                    }
                    if restore_failed {
                        let kept = preserve_staging(slot, backup);
                        return Err(err).with_context(|| {
                            format!(
                                "restore {bucket} bucket (rollback incomplete; backups preserved at {})",
                                kept.display()
                            )
                        });
                    }
                    return Err(err);
                }
            } else {
                let dest = bucket_target_path(&target, &bucket)?;
                ensure_safe_ancestors(&target, &dest)?;
                let mut backup_guard: Option<(tempfile::TempDir, PathBuf)> = None;
                let mut moved_live_inc = false;
                let staged_inc = tmp.path().join("incremental");
                if let Ok(meta) = dest.symlink_metadata() {
                    ensure!(
                        is_plain(&meta) && meta.is_dir(),
                        "unsafe directory in managed target: {}",
                        dest.display()
                    );
                    walk(&dest, |_, _| Ok(()))?;
                    let backup = staging_dir(slot)?;
                    let backup_dest = backup.path().join("old");
                    publish_directory(&dest, &backup_dest)?;
                    let preserve_inc = !is_incremental_bucket(&bucket)
                        && !selected_set.contains(format!("{bucket}{INCREMENTAL_SUFFIX}").as_str());
                    let old_inc = backup_dest.join("incremental");
                    if preserve_inc
                        && is_plain_dir(&old_inc)
                        && staged_inc.symlink_metadata().is_err()
                    {
                        match publish_directory(&old_inc, &staged_inc) {
                            Ok(()) => moved_live_inc = true,
                            Err(err) => {
                                if publish_directory(&backup_dest, &dest).is_err() {
                                    let kept = preserve_staging(slot, backup);
                                    return Err(err).with_context(|| {
                                        format!(
                                            "preserve live incremental for {} (original bucket preserved at {})",
                                            dest.display(),
                                            kept.join("old").display()
                                        )
                                    });
                                }
                                return Err(err.into());
                            }
                        }
                    }
                    backup_guard = Some((backup, backup_dest));
                }
                if let Err(err) = publish_directory(tmp.path(), &dest) {
                    if let Some((backup, backup_dest)) = backup_guard {
                        let inc_restore_failed = moved_live_inc
                            && publish_directory(&staged_inc, &backup_dest.join("incremental"))
                                .is_err();
                        let dir_restore_failed = publish_directory(&backup_dest, &dest).is_err();
                        if inc_restore_failed || dir_restore_failed {
                            let mut notes = Vec::new();
                            if inc_restore_failed {
                                let kept_tmp = preserve_staging(slot, tmp);
                                notes.push(format!(
                                    "live incremental at {}",
                                    kept_tmp.join("incremental").display()
                                ));
                            }
                            if dir_restore_failed {
                                let kept_backup = preserve_staging(slot, backup);
                                notes.push(format!(
                                    "original bucket at {}",
                                    kept_backup.join("old").display()
                                ));
                            }
                            return Err(err).with_context(|| {
                                format!(
                                    "publish restored bucket {} (rollback incomplete; preserved {})",
                                    dest.display(),
                                    notes.join(", ")
                                )
                            });
                        }
                    }
                    return Err(err)
                        .with_context(|| format!("publish restored bucket {}", dest.display()));
                }
                let _ = tmp.keep();
                if let Some((backup, backup_dest)) = backup_guard
                    && let Err(err) = remove_dir_all_safe(&backup_dest)
                {
                    eprintln!(
                        "dyrust: deferred cleanup of {}: {err}",
                        backup_dest.display()
                    );
                    let _ = backup.keep();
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
        if slot_archive.buckets.is_empty() {
            fs::remove_file(archive_path)?;
        } else {
            write_json_atomic(&archive_path, &slot_archive, true)?;
        }
    }
    publish_res?;
    Ok(restored_names)
}

pub(crate) fn restore_staged_buckets_with_hot(
    buckets: &[(&Path, &Archive)],
    objects: &Path,
    hot: Option<HotRestoreCtx<'_>>,
    verify_sha256: bool,
) -> Result<()> {
    let mut links = Vec::new();
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for (root, entries) in buckets {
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
                links.push((root.join(relative(alias)?), root.join(relative(name)?)));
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
            files.push((dest, name.as_str(), e));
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
            fs::create_dir_all(dir)?;
        }
    }
    files.sort_unstable_by_key(|(_, _, e)| std::cmp::Reverse(e.size));
    let force_verify =
        verify_sha256 || std::env::var_os("DYRUST_VERIFY_RESTORE").is_some_and(|v| v == "1");
    parallel_with_init(
        &mut files,
        jobs(),
        blob::RestoreScratch::new,
        |scratch, (dest, rel, e)| {
            let eligible_hot = hot.is_some_and(|ctx| {
                e.size >= hot::HOT_MIN_FILE_BYTES
                    && hot::is_immutable_dep_artifact(rel, ctx.workspace_members)
            });
            let allow_hardlink =
                hot.is_some_and(|ctx| hot::is_hardlink_safe_artifact(rel, ctx.workspace_members));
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
            let handle =
                blob::restore_with_scratch(objects, &e.hash, e.size, dest, scratch, verify_sha256)?;
            handle.set_modified(UNIX_EPOCH.checked_add(e.mtime).context("invalid time")?)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                handle.set_permissions(fs::Permissions::from_mode(e.mode & 0o777))?;
            }
            drop(handle);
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

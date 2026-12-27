use super::*;

pub(crate) fn walk(
    root: &Path,
    mut visit: impl FnMut(&Path, &fs::Metadata) -> Result<()>,
) -> Result<u64> {
    ensure_dir(root)?;
    let mut pending = vec![root.to_owned()];
    let mut total = 0u64;
    while let Some(base) = pending.pop() {
        ensure_dir(&base)?;
        for entry in fs::read_dir(base)? {
            let path = entry?.path();
            let meta = path.symlink_metadata()?;
            ensure!(
                is_plain_path(&path, &meta),
                "link or special file in managed target: {}",
                path.display()
            );
            if meta.is_dir() {
                visit(&path, &meta)?;
                pending.push(path);
            } else {
                total = total.checked_add(meta.len()).context("size overflow")?;
                visit(&path, &meta)?;
            }
        }
    }
    Ok(total)
}

pub(crate) fn walk_tolerant(
    root: &Path,
    mut visit: impl FnMut(&Path, &fs::Metadata) -> Result<()>,
) -> Result<u64> {
    fn is_not_found(err: &io::Error) -> bool {
        err.kind() == io::ErrorKind::NotFound
    }
    fn err_is_not_found(err: &anyhow::Error) -> bool {
        err.downcast_ref::<io::Error>().is_some_and(is_not_found)
    }
    match ensure_dir(root) {
        Ok(()) => {}
        Err(err) if err_is_not_found(&err) => return Ok(0),
        Err(err) => return Err(err),
    }
    let mut pending = vec![root.to_owned()];
    let mut total = 0u64;
    while let Some(base) = pending.pop() {
        match ensure_dir(&base) {
            Ok(()) => {}
            Err(err) if err_is_not_found(&err) => continue,
            Err(err) => return Err(err),
        }
        let entries = match fs::read_dir(&base) {
            Ok(e) => e,
            Err(err) if is_not_found(&err) => continue,
            Err(err) => return Err(err.into()),
        };
        for entry in entries {
            let entry = match entry {
                Ok(e) => e,
                Err(err) if is_not_found(&err) => continue,
                Err(err) => return Err(err.into()),
            };
            let path = entry.path();
            let meta = match path.symlink_metadata() {
                Ok(m) => m,
                Err(err) if is_not_found(&err) => continue,
                Err(err) => return Err(err.into()),
            };
            ensure!(
                is_plain_path(&path, &meta),
                "link or special file in managed target: {}",
                path.display()
            );
            if meta.is_dir() {
                match visit(&path, &meta) {
                    Ok(()) => {}
                    Err(err) if err_is_not_found(&err) => continue,
                    Err(err) => return Err(err),
                }
                pending.push(path);
            } else {
                total = total.checked_add(meta.len()).context("size overflow")?;
                match visit(&path, &meta) {
                    Ok(()) => {}
                    Err(err) if err_is_not_found(&err) => continue,
                    Err(err) => return Err(err),
                }
            }
        }
    }
    Ok(total)
}

pub(crate) fn has_any_file(root: &Path) -> Result<bool> {
    if !root.try_exists()? {
        return Ok(false);
    }
    ensure_dir(root)?;
    let mut pending = vec![root.to_owned()];
    while let Some(base) = pending.pop() {
        ensure_dir(&base)?;
        for entry in fs::read_dir(base)? {
            let path = entry?.path();
            let meta = path.symlink_metadata()?;
            ensure!(
                is_plain_path(&path, &meta),
                "link or special file in managed target: {}",
                path.display()
            );
            if meta.is_dir() {
                pending.push(path);
            } else if meta.is_file() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

pub(crate) fn size(root: &Path) -> Result<u64> {
    Ok(size_pair(root)?.0)
}

pub(crate) struct SlotSizeReport {
    pub slot_logical: u64,
    pub slot_disk: u64,
    pub add_logical: u64,
    pub add_disk: u64,
    pub inodes: Vec<(scan::Id, u64)>,
}

pub(crate) fn size_pair_with_inodes(
    root: &Path,
    global_seen: &mut HashSet<scan::Id>,
) -> Result<SlotSizeReport> {
    if !root.try_exists()? {
        return Ok(SlotSizeReport {
            slot_logical: 0,
            slot_disk: 0,
            add_logical: 0,
            add_disk: 0,
            inodes: Vec::new(),
        });
    }
    let mut slot_seen = HashSet::new();
    let mut inodes = Vec::new();
    let (mut slot_logical, mut slot_disk) = (0u64, 0u64);
    let (mut add_logical, mut add_disk) = (0u64, 0u64);
    walk(root, |path, meta| {
        if meta.is_file() {
            let id = scan::identity(path, meta)?;
            #[cfg(not(any(unix, windows)))]
            let is_slot_new = slot_seen.insert(id.clone());
            #[cfg(any(unix, windows))]
            let is_slot_new = slot_seen.insert(id);
            #[cfg(not(any(unix, windows)))]
            let is_global_new = global_seen.insert(id.clone());
            #[cfg(any(unix, windows))]
            let is_global_new = global_seen.insert(id);
            if is_slot_new || is_global_new {
                let len = meta.len();
                let disk = file_disk_bytes(path, meta);
                if is_slot_new {
                    slot_logical = slot_logical.checked_add(len).context("size overflow")?;
                    slot_disk = slot_disk.checked_add(disk).context("size overflow")?;
                    inodes.push((id, len));
                }
                if is_global_new {
                    add_logical = add_logical.checked_add(len).context("size overflow")?;
                    add_disk = add_disk.checked_add(disk).context("size overflow")?;
                }
            }
        }
        Ok(())
    })?;
    Ok(SlotSizeReport {
        slot_logical,
        slot_disk,
        add_logical,
        add_disk,
        inodes,
    })
}

pub(crate) fn size_pair(root: &Path) -> Result<(u64, u64)> {
    let mut seen = HashSet::new();
    let report = size_pair_with_inodes(root, &mut seen)?;
    Ok((report.slot_logical, report.slot_disk))
}

pub(crate) fn size_pair_with_inodes_tolerant(
    root: &Path,
    global_seen: &mut HashSet<scan::Id>,
) -> Result<SlotSizeReport> {
    if !root.try_exists()? {
        return Ok(SlotSizeReport {
            slot_logical: 0,
            slot_disk: 0,
            add_logical: 0,
            add_disk: 0,
            inodes: Vec::new(),
        });
    }
    let mut slot_seen = HashSet::new();
    let mut inodes = Vec::new();
    let (mut slot_logical, mut slot_disk) = (0u64, 0u64);
    let (mut add_logical, mut add_disk) = (0u64, 0u64);
    walk_tolerant(root, |path, meta| {
        if meta.is_file() {
            let id = match scan::identity(path, meta) {
                Ok(id) => id,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(err.into()),
            };
            #[cfg(not(any(unix, windows)))]
            let is_slot_new = slot_seen.insert(id.clone());
            #[cfg(any(unix, windows))]
            let is_slot_new = slot_seen.insert(id);
            #[cfg(not(any(unix, windows)))]
            let is_global_new = global_seen.insert(id.clone());
            #[cfg(any(unix, windows))]
            let is_global_new = global_seen.insert(id);
            if is_slot_new || is_global_new {
                let len = meta.len();
                let disk = file_disk_bytes(path, meta);
                if is_slot_new {
                    slot_logical = slot_logical.checked_add(len).context("size overflow")?;
                    slot_disk = slot_disk.checked_add(disk).context("size overflow")?;
                    inodes.push((id, len));
                }
                if is_global_new {
                    add_logical = add_logical.checked_add(len).context("size overflow")?;
                    add_disk = add_disk.checked_add(disk).context("size overflow")?;
                }
            }
        }
        Ok(())
    })?;
    Ok(SlotSizeReport {
        slot_logical,
        slot_disk,
        add_logical,
        add_disk,
        inodes,
    })
}

pub(crate) fn size_pair_tolerant(root: &Path) -> Result<(u64, u64)> {
    let mut seen = HashSet::new();
    let report = size_pair_with_inodes_tolerant(root, &mut seen)?;
    Ok((report.slot_logical, report.slot_disk))
}

pub(crate) fn cold_size(
    target: &Path,
    known_buckets: Option<&BTreeMap<String, BucketManifest>>,
) -> Result<u64> {
    if !target.try_exists()? {
        return Ok(0);
    }
    let mut total = 0u64;
    for (bucket, root, _) in discover_pack_buckets(target, known_buckets)? {
        if is_cold_bucket(&bucket) {
            total = total.saturating_add(size(&root)?);
        }
    }
    Ok(total)
}

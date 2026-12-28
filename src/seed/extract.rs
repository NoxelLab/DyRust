use super::*;

pub(super) fn pkg_matches_wanted(
    map: &BTreeMap<String, Vec<u64>>,
    pkg: &str,
    wanted_fps: &HashSet<u64>,
) -> bool {
    map.get(pkg)
        .or_else(|| map.get(&pkg.replace('-', "_")))
        .is_some_and(|fps| fps.iter().any(|fp| wanted_fps.contains(fp)))
}

pub(super) fn insert_pkg_names(set: &mut HashSet<String>, pkg: &str) {
    set.insert(pkg.to_owned());
    set.insert(pkg.replace('-', "_"));
}

pub(super) fn normalized_members(members: &HashSet<String>) -> HashSet<String> {
    let mut set = HashSet::new();
    for m in members {
        insert_pkg_names(&mut set, m);
    }
    set
}

pub(super) fn detach_external_links(subset: &mut pack::Archive) -> u64 {
    let keys: HashSet<String> = subset.keys().cloned().collect();
    let mut logical = 0u64;
    for entry in subset.values_mut() {
        if let Some(target) = &entry.link
            && !keys.contains(target)
        {
            entry.link = None;
        }
        if entry.link.is_none() && !entry.hash.is_empty() {
            logical = logical.saturating_add(entry.size);
        }
    }
    logical
}

pub(super) fn extract_safe_hash_packages(
    entries: &pack::Archive,
    workspace_members: &HashSet<String>,
) -> BTreeMap<String, String> {
    let members = normalized_members(workspace_members);
    let mut candidates = Vec::new();
    let mut blocked_hashes = HashSet::new();
    let mut blocked_pkgs = HashSet::new();

    for (name, e) in entries {
        let mut parts = name.split('/');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some("build"), Some(pkg), Some(hash), Some(sub))
                if !pkg.is_empty()
                    && layout::is_unit_hash(hash)
                    && layout::is_v2_unit_subdir(sub) =>
            {
                if matches!(sub, "run" | "artifact") {
                    blocked_hashes.insert(hash.to_owned());
                    insert_pkg_names(&mut blocked_pkgs, pkg);
                } else if sub == "fingerprint"
                    && let Some(file) = parts.next()
                {
                    if !e.hash.is_empty() && layout::is_build_script_fingerprint(file) {
                        blocked_hashes.insert(hash.to_owned());
                        insert_pkg_names(&mut blocked_pkgs, pkg);
                    } else if members.contains(pkg) || members.contains(&pkg.replace('-', "_")) {
                        blocked_hashes.insert(hash.to_owned());
                    } else {
                        candidates.push((pkg.to_owned(), hash.to_owned()));
                    }
                }
            }
            (Some("build"), Some(dir), third, _) if !third.is_some_and(layout::is_unit_hash) => {
                if let Some((pkg, hash)) = layout::split_pkg_hash(dir) {
                    blocked_hashes.insert(hash.to_owned());
                    insert_pkg_names(&mut blocked_pkgs, pkg);
                }
            }
            (Some(".fingerprint"), Some(dir), Some(file), None) => {
                if let Some((pkg, hash)) = layout::split_pkg_hash(dir) {
                    if !e.hash.is_empty() && layout::is_build_script_fingerprint(file) {
                        blocked_hashes.insert(hash.to_owned());
                        insert_pkg_names(&mut blocked_pkgs, pkg);
                    } else if members.contains(pkg) || members.contains(&pkg.replace('-', "_")) {
                        blocked_hashes.insert(hash.to_owned());
                    } else {
                        candidates.push((pkg.to_owned(), hash.to_owned()));
                    }
                }
            }
            _ => {}
        }
    }
    candidates
        .into_iter()
        .filter(|(pkg, hash)| {
            !blocked_hashes.contains(hash)
                && !blocked_pkgs.contains(pkg)
                && !blocked_pkgs.contains(&pkg.replace('-', "_"))
        })
        .map(|(pkg, hash)| (hash, pkg))
        .collect()
}

pub(super) fn extract_safe_hashes_from_entries(
    entries: &pack::Archive,
    workspace_members: &HashSet<String>,
) -> HashSet<String> {
    extract_safe_hash_packages(entries, workspace_members)
        .into_keys()
        .collect()
}

pub(crate) fn extract_safe_crates_from_entries(
    entries: &pack::Archive,
    workspace_members: &HashSet<String>,
) -> BTreeMap<String, (String, String, pack::Archive, u64)> {
    let safe_hashes = extract_safe_hashes_from_entries(entries, workspace_members);
    if safe_hashes.is_empty() {
        return BTreeMap::new();
    }
    let mut hash_to_dir = BTreeMap::<String, String>::new();
    let mut out = BTreeMap::<String, (String, String, pack::Archive, u64)>::new();

    for (name, e) in entries {
        let mut parts = name.split('/');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(".fingerprint"), Some(dir), _, _) => {
                if let Some((pkg, hash)) = layout::split_pkg_hash(dir)
                    && safe_hashes.contains(hash)
                {
                    hash_to_dir
                        .entry(hash.to_owned())
                        .or_insert_with(|| dir.to_owned());
                    let slot = out.entry(dir.to_owned()).or_insert_with(|| {
                        (pkg.to_owned(), hash.to_owned(), pack::Archive::new(), 0)
                    });
                    slot.2.insert(name.clone(), e.clone());
                }
            }
            (Some("build"), Some(pkg), Some(hash), Some(sub))
                if !pkg.is_empty()
                    && layout::is_unit_hash(hash)
                    && layout::is_v2_packable_unit_subdir(sub)
                    && safe_hashes.contains(hash) =>
            {
                let key = format!("{pkg}/{hash}");
                let slot = out
                    .entry(key)
                    .or_insert_with(|| (pkg.to_owned(), hash.to_owned(), pack::Archive::new(), 0));
                slot.2.insert(name.clone(), e.clone());
            }
            _ => {}
        }
    }
    for (name, e) in entries {
        let mut parts = name.split('/');
        if let (Some("deps"), Some(file), None) = (parts.next(), parts.next(), parts.next())
            && let Some(hash) = layout::file_hash(file)
            && let Some(dir) = hash_to_dir.get(hash)
            && let Some(slot) = out.get_mut(dir)
        {
            slot.2.insert(name.clone(), e.clone());
        }
    }
    for slot in out.values_mut() {
        slot.3 = detach_external_links(&mut slot.2);
    }
    out.retain(|_, (_, _, items, bytes)| {
        *bytes > 0
            && (items.keys().any(|k| k.starts_with("deps/"))
                || (items.keys().any(|k| k.contains("/out/"))
                    && items.keys().any(|k| k.contains("/fingerprint/"))))
    });
    out
}

pub(super) fn extract_safe_live_crates(
    profile_dir: &Path,
    workspace_members: &HashSet<String>,
) -> Result<BTreeMap<String, String>> {
    let members = normalized_members(workspace_members);
    let mut candidates = Vec::new();
    let mut blocked_hashes = HashSet::new();
    let mut blocked_pkgs = HashSet::new();

    let build_dir = profile_dir.join("build");
    if build_dir.try_exists()? {
        ensure_dir(&build_dir)?;
        for entry in fs::read_dir(build_dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let mut saw_v2 = false;
            if is_plain_dir(&path) {
                for unit in fs::read_dir(&path)? {
                    let unit = unit?;
                    let unit_path = unit.path();
                    let Some(hash) = unit
                        .file_name()
                        .to_str()
                        .filter(|h| layout::is_unit_hash(h))
                        .map(str::to_owned)
                    else {
                        continue;
                    };
                    if !is_plain_dir(&unit_path) {
                        continue;
                    }
                    let fp_dir = unit_path.join("fingerprint");
                    let out_dir = unit_path.join("out");
                    let run_dir = unit_path.join("run");
                    let art_dir = unit_path.join("artifact");
                    let run_blocked = match run_dir.symlink_metadata() {
                        Ok(_) => true,
                        Err(err) if err.kind() != std::io::ErrorKind::NotFound => true,
                        Err(_) => false,
                    };
                    let art_blocked = match art_dir.symlink_metadata() {
                        Ok(_) => true,
                        Err(err) if err.kind() != std::io::ErrorKind::NotFound => true,
                        Err(_) => false,
                    };
                    if run_blocked || art_blocked {
                        saw_v2 = true;
                        blocked_hashes.insert(hash);
                        insert_pkg_names(&mut blocked_pkgs, &name);
                        continue;
                    }
                    if !is_plain_dir(&fp_dir) && !is_plain_dir(&out_dir) {
                        continue;
                    }
                    saw_v2 = true;
                    if members.contains(name.as_str()) || members.contains(&name.replace('-', "_"))
                    {
                        blocked_hashes.insert(hash);
                        continue;
                    }
                    let mut has_build_script = false;
                    let mut has_fp_file = false;
                    if is_plain_dir(&fp_dir) {
                        for inner in fs::read_dir(&fp_dir)? {
                            let inner = inner?;
                            if inner.path().symlink_metadata().is_ok_and(|m| m.is_file()) {
                                has_fp_file = true;
                            }
                            if inner
                                .file_name()
                                .to_str()
                                .is_some_and(layout::is_build_script_fingerprint)
                            {
                                has_build_script = true;
                                break;
                            }
                        }
                    }
                    if has_build_script {
                        blocked_hashes.insert(hash);
                        insert_pkg_names(&mut blocked_pkgs, &name);
                    } else if has_fp_file && is_plain_dir(&out_dir) {
                        candidates.push((name.clone(), hash));
                    }
                }
            }
            if !saw_v2 && let Some((pkg, hash)) = layout::split_pkg_hash(&name) {
                blocked_hashes.insert(hash.to_owned());
                insert_pkg_names(&mut blocked_pkgs, pkg);
            }
        }
    }

    let fp_dir = profile_dir.join(".fingerprint");
    if fp_dir.try_exists()? {
        ensure_dir(&fp_dir)?;
        for entry in fs::read_dir(fp_dir)? {
            let entry = entry?;
            let path = entry.path();
            let dir_name = entry.file_name();
            let Some((pkg, hash)) = dir_name.to_str().and_then(layout::split_pkg_hash) else {
                continue;
            };
            if members.contains(pkg) || members.contains(&pkg.replace('-', "_")) {
                blocked_hashes.insert(hash.to_owned());
                continue;
            }
            let mut has_build_script = false;
            if is_plain_dir(&path) {
                for inner in fs::read_dir(&path)? {
                    let inner = inner?;
                    if inner
                        .file_name()
                        .to_str()
                        .is_some_and(layout::is_build_script_fingerprint)
                    {
                        has_build_script = true;
                        break;
                    }
                }
            }
            if has_build_script {
                blocked_hashes.insert(hash.to_owned());
                insert_pkg_names(&mut blocked_pkgs, pkg);
            } else {
                candidates.push((pkg.to_owned(), hash.to_owned()));
            }
        }
    }

    Ok(candidates
        .into_iter()
        .filter(|(pkg, hash)| {
            !blocked_hashes.contains(hash)
                && !blocked_pkgs.contains(pkg)
                && !blocked_pkgs.contains(&pkg.replace('-', "_"))
        })
        .map(|(pkg, hash)| (hash, pkg))
        .collect())
}

pub(super) fn path_hash(rel: &str) -> Option<&str> {
    let mut parts = rel.split('/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(".fingerprint"), Some(dir), _, _) => layout::split_pkg_hash(dir).map(|(_, h)| h),
        (Some("deps"), Some(file), None, None) => layout::file_hash(file),
        (Some("build"), Some(pkg), Some(hash), Some(sub))
            if !pkg.is_empty()
                && layout::is_unit_hash(hash)
                && layout::is_v2_packable_unit_subdir(sub) =>
        {
            Some(hash)
        }
        _ => None,
    }
}

pub(super) fn should_seed_path(rel: &str, hashes: &HashSet<String>) -> bool {
    path_hash(rel).is_some_and(|h| hashes.contains(h))
}

pub(super) fn existing_fingerprint_dirs(dest_profile: &Path) -> (HashSet<String>, HashSet<String>) {
    let mut dirs = HashSet::new();
    let mut hashes = HashSet::new();
    let fp_dir = dest_profile.join(".fingerprint");
    if let Ok(entries) = fs::read_dir(fp_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && let Some((_, hash)) = layout::split_pkg_hash(name)
            {
                dirs.insert(name.to_owned());
                hashes.insert(hash.to_owned());
            }
        }
    }
    let deps_dir = dest_profile.join("deps");
    if let Ok(entries) = fs::read_dir(deps_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && let Some(hash) = layout::file_hash(name)
            {
                hashes.insert(hash.to_owned());
            }
        }
    }
    let build_dir = dest_profile.join("build");
    if let Ok(pkgs) = fs::read_dir(build_dir) {
        for pkg in pkgs.flatten() {
            let pkg_path = pkg.path();
            if !is_plain_dir(&pkg_path) {
                continue;
            }
            let Some(pkg_name) = pkg.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Ok(units) = fs::read_dir(&pkg_path) {
                for unit in units.flatten() {
                    let Some(hash) = unit
                        .file_name()
                        .to_str()
                        .filter(|h| layout::is_unit_hash(h))
                        .map(str::to_owned)
                    else {
                        continue;
                    };
                    if is_plain_dir(&unit.path()) {
                        dirs.insert(format!("{pkg_name}/{hash}"));
                        hashes.insert(hash);
                    }
                }
            }
        }
    }
    (dirs, hashes)
}

pub(super) struct SeedFile {
    pub(super) src: PathBuf,
    pub(super) rel: String,
    pub(super) len: u64,
    pub(super) hash: String,
}

pub(super) fn collect_live_files(
    src_profile: &Path,
    hashes: &HashSet<String>,
) -> Result<(Vec<SeedFile>, u64)> {
    let mut files = Vec::new();
    let mut needed = 0u64;
    for top in [".fingerprint", "deps", "build"] {
        let src_top = src_profile.join(top);
        if !src_top.try_exists()? {
            continue;
        }
        ensure_dir(&src_top)?;
        pack::walk(&src_top, |path, meta| {
            if !meta.is_file() {
                return Ok(());
            }
            let rel = path
                .strip_prefix(src_profile)?
                .iter()
                .map(|s| s.to_str().unwrap_or_default())
                .collect::<Vec<_>>()
                .join("/");
            if let Some(hash) = path_hash(&rel)
                && hashes.contains(hash)
            {
                let hash = hash.to_owned();
                needed = needed.saturating_add(meta.len());
                files.push(SeedFile {
                    src: path.to_owned(),
                    rel,
                    len: meta.len(),
                    hash,
                });
            }
            Ok(())
        })?;
    }
    Ok((files, needed))
}

pub(super) fn project_live_files(
    staging: &Path,
    files: &[SeedFile],
    workspace_members: &HashSet<String>,
    dirs_out: &mut BTreeMap<PathBuf, crate::scan::Id>,
    files_out: &mut BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>,
) -> Result<(usize, u64)> {
    let mut dirs = Vec::new();
    for file in files {
        let dest = staging.join(pack::relative(&file.rel)?);
        if let Some(parent) = dest.parent()
            && parent != staging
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
        if !dir.try_exists()? {
            fs::create_dir_all(&dir)?;
        }
        if let Ok(rel) = dir.strip_prefix(staging) {
            for anc in rel.ancestors() {
                if anc.as_os_str().is_empty() {
                    break;
                }
                if let Ok(id) = crate::fs_util::dir_identity(&staging.join(anc)) {
                    dirs_out.entry(anc.to_path_buf()).or_insert(id);
                }
            }
        }
    }
    let norm_members = hot::normalized_members(workspace_members);
    let mut items: Vec<&SeedFile> = files.iter().collect();
    let total = std::sync::atomic::AtomicU64::new(0);
    let count = std::sync::atomic::AtomicUsize::new(0);
    let projected = std::sync::Mutex::new(BTreeMap::new());
    let work_res = pack::parallel(&mut items, pack::jobs(), |file| {
        let rel = pack::relative(&file.rel)?;
        let src_fp = crate::fs_util::hash_stable_regular_file(&file.src)?;
        anyhow::ensure!(
            src_fp.1 == file.len,
            "live donor file size changed before projection: {}",
            file.src.display()
        );
        let dest = staging.join(rel);
        let placed = if file.len >= hot::HOT_MIN_FILE_BYTES
            && hot::is_immutable_dep_artifact(&file.rel, &norm_members)
        {
            let reflinked = match try_reflink(&file.src, &dest) {
                Ok(true) => {
                    let created_id = crate::fs_util::open_regular_read(&dest)
                        .ok()
                        .and_then(|f| crate::scan::identity_from_file(&dest, &f).ok());
                    let meta_ok = fs::symlink_metadata(&file.src)
                        .ok()
                        .and_then(|meta| {
                            let mtime = meta.modified().ok()?;
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                Some((mtime, meta.permissions().mode() & 0o777))
                            }
                            #[cfg(not(unix))]
                            {
                                Some(mtime)
                            }
                        })
                        .is_some_and(|stamp| {
                            #[cfg(unix)]
                            {
                                set_file_metadata_no_write(&dest, stamp.0, stamp.1).is_ok()
                            }
                            #[cfg(not(unix))]
                            {
                                set_file_metadata_no_write(&dest, stamp).is_ok()
                            }
                        });
                    if meta_ok {
                        true
                    } else {
                        if let Some(cid) = created_id
                            && crate::fs_util::open_regular_read(&dest)
                                .ok()
                                .and_then(|f| crate::scan::identity_from_file(&dest, &f).ok())
                                .as_ref()
                                == Some(&cid)
                        {
                            let _ = fs::remove_file(&dest);
                        }
                        false
                    }
                }
                Ok(false) | Err(_) => false,
            };
            if reflinked {
                true
            } else {
                hot::is_hardlink_safe_artifact(&file.rel, &norm_members)
                    && fs::hard_link(&file.src, &dest).is_ok()
            }
        } else {
            false
        };
        if !placed {
            clone_or_copy(&file.src, &dest)?;
        }
        let dst_fp = crate::fs_util::hash_stable_regular_file(&dest)?;
        anyhow::ensure!(
            dst_fp.1 == src_fp.1 && dst_fp.3 == src_fp.3,
            "projected live donor file content mismatch: {}",
            dest.display()
        );
        projected
            .lock()
            .map_err(|_| anyhow::anyhow!("projected fingerprint map poisoned"))?
            .insert(rel.to_path_buf(), dst_fp);
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        total.fetch_add(file.len, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    });
    if let Ok(mut guard) = projected.lock() {
        files_out.extend(std::mem::take(&mut *guard));
    }
    work_res?;
    Ok((count.into_inner(), total.into_inner()))
}

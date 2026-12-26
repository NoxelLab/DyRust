use crate::{
    fs_util::{
        available_space, clone_or_copy, ensure_dir, ensure_regular, is_lock_held, is_plain_dir,
        set_file_metadata_no_write, try_open_lock_exclusive, try_reflink,
    },
    hot, layout,
    lockfile::{lock_all_fingerprints, lock_overlap, verified_lock_package_map},
    pack::{self, SlotArchive},
    pool::PoolIndex,
    store::Store,
};
use anyhow::Result;
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Default)]
pub(crate) struct SeedReport {
    pub bytes: u64,
}

pub(crate) struct SeedRequest<'a> {
    pub store: &'a Store,
    pub dest_target: &'a Path,
    pub profile: &'a str,
    pub lock_path: &'a Path,
    pub lock_hash: &'a str,
    pub lock_packages: &'a [u64],
    pub preferred_slot: &'a str,
    pub workspace_members: &'a HashSet<String>,
    pub toolchain_key: Option<&'a str>,
    pub dest_project: &'a Path,
    pub dest_member_info: &'a [crate::metadata::WorkspaceMemberInfo],
    pub dest_lineage: Option<&'a str>,
}

struct SeedCtx<'a> {
    store: &'a Store,
    profile: &'a str,
    slot_dir: &'a Path,
    staging: &'a Path,
    min_free: u64,
    wanted_fps: &'a HashSet<u64>,
    workspace_members: &'a HashSet<String>,
    toolchain_key: Option<&'a str>,
    existing_dirs: &'a HashSet<String>,
    existing_hashes: &'a HashSet<String>,
    seeded_hashes: HashSet<String>,
}

fn pkg_matches_wanted(
    map: &BTreeMap<String, Vec<u64>>,
    pkg: &str,
    wanted_fps: &HashSet<u64>,
) -> bool {
    map.get(pkg)
        .or_else(|| map.get(&pkg.replace('-', "_")))
        .is_some_and(|fps| fps.iter().any(|fp| wanted_fps.contains(fp)))
}

fn insert_pkg_names(set: &mut HashSet<String>, pkg: &str) {
    set.insert(pkg.to_owned());
    set.insert(pkg.replace('-', "_"));
}

fn normalized_members(members: &HashSet<String>) -> HashSet<String> {
    let mut set = HashSet::new();
    for m in members {
        insert_pkg_names(&mut set, m);
    }
    set
}

fn detach_external_links(subset: &mut pack::Archive) -> u64 {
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

fn extract_safe_hash_packages(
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

fn extract_safe_hashes_from_entries(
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

fn extract_safe_live_crates(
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

fn path_hash(rel: &str) -> Option<&str> {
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

fn should_seed_path(rel: &str, hashes: &HashSet<String>) -> bool {
    path_hash(rel).is_some_and(|h| hashes.contains(h))
}

fn existing_fingerprint_dirs(dest_profile: &Path) -> (HashSet<String>, HashSet<String>) {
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

struct SeedFile {
    src: PathBuf,
    rel: String,
    len: u64,
    hash: String,
}

fn collect_live_files(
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

fn project_live_files(
    staging: &Path,
    files: &[SeedFile],
    workspace_members: &HashSet<String>,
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
            fs::create_dir_all(dir)?;
        }
    }
    let norm_members = hot::normalized_members(workspace_members);
    let mut items: Vec<&SeedFile> = files.iter().collect();
    let total = std::sync::atomic::AtomicU64::new(0);
    let count = std::sync::atomic::AtomicUsize::new(0);
    pack::parallel(&mut items, pack::jobs(), |file| {
        let dest = staging.join(pack::relative(&file.rel)?);
        let placed = if file.len >= hot::HOT_MIN_FILE_BYTES
            && hot::is_immutable_dep_artifact(&file.rel, &norm_members)
        {
            let reflinked = match try_reflink(&file.src, &dest) {
                Ok(true) => {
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
                        let _ = fs::remove_file(&dest);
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
        count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        total.fetch_add(file.len, std::sync::atomic::Ordering::Relaxed);
        Ok(())
    })?;
    Ok((count.into_inner(), total.into_inner()))
}

fn entry_size(path: &Path) -> u64 {
    let Ok(meta) = path.symlink_metadata() else {
        return 0;
    };
    if meta.is_file() {
        meta.len()
    } else if meta.is_dir() {
        pack::size(path).unwrap_or(0)
    } else {
        0
    }
}

pub(crate) fn publish_delta_files(staging: &Path, dest_profile: &Path) -> Result<u64> {
    let mut moved = Vec::new();
    let mut moved_bytes = 0u64;
    let dst_build = dest_profile.join("build");
    let res = (|| -> Result<()> {
        for sub in ["deps", ".fingerprint"] {
            let src_dir = staging.join(sub);
            if src_dir.try_exists()? {
                let dst_dir = dest_profile.join(sub);
                fs::create_dir_all(&dst_dir)?;
                ensure_dir(&dst_dir)?;
                for entry in fs::read_dir(&src_dir)? {
                    let entry = entry?;
                    let src = entry.path();
                    let dst = dst_dir.join(entry.file_name());
                    if !dst.try_exists()? {
                        let bytes = entry_size(&src);
                        pack::publish_directory(&src, &dst)?;
                        moved.push((src, dst));
                        moved_bytes = moved_bytes.saturating_add(bytes);
                    }
                }
            }
        }
        let src_build = staging.join("build");
        if src_build.try_exists()? {
            fs::create_dir_all(&dst_build)?;
            ensure_dir(&dst_build)?;
            for pkg_entry in fs::read_dir(&src_build)? {
                let pkg_entry = pkg_entry?;
                let pkg_src = pkg_entry.path();
                if !is_plain_dir(&pkg_src) {
                    continue;
                }
                let pkg_dst = dst_build.join(pkg_entry.file_name());
                fs::create_dir_all(&pkg_dst)?;
                ensure_dir(&pkg_dst)?;
                for unit_entry in fs::read_dir(&pkg_src)? {
                    let unit_entry = unit_entry?;
                    let src = unit_entry.path();
                    let dst = pkg_dst.join(unit_entry.file_name());
                    if !dst.try_exists()? {
                        let bytes = entry_size(&src);
                        pack::publish_directory(&src, &dst)?;
                        moved.push((src, dst));
                        moved_bytes = moved_bytes.saturating_add(bytes);
                    }
                }
            }
        }
        Ok(())
    })();
    if res.is_err() {
        for (src, dst) in moved.into_iter().rev() {
            if let Err(err) = pack::publish_directory(&dst, &src) {
                eprintln!("dyrust: seed rollback failed for {}: {err}", dst.display());
            } else if let Some(parent) = dst.parent()
                && parent != dest_profile
                && parent != dst_build
                && parent.try_exists().unwrap_or(false)
                && fs::read_dir(parent)
                    .ok()
                    .and_then(|mut it| it.next())
                    .is_none()
            {
                let _ = fs::remove_dir(parent);
            }
        }
    }
    res.map(|()| moved_bytes)
}

fn restore_subset_atomically(
    slot_dir: &Path,
    objects: &Path,
    staging: &Path,
    selected: pack::Archive,
    hot_ctx: Option<pack::HotRestoreCtx<'_>>,
) -> bool {
    let Ok(sub_staging) = pack::staging_dir(slot_dir) else {
        return false;
    };
    pack::restore_files_with_hot(sub_staging.path(), objects, selected, hot_ctx).is_ok()
        && publish_delta_files(sub_staging.path(), staging).is_ok()
}

fn combined_members(dest_members: &HashSet<String>, src_members: &[String]) -> HashSet<String> {
    let mut set = dest_members.clone();
    set.extend(src_members.iter().cloned());
    set
}

pub(crate) type CandidateSlot = (bool, usize, bool, u64, PathBuf, crate::store::Meta);

fn compare_candidates(a: &CandidateSlot, b: &CandidateSlot) -> std::cmp::Ordering {
    (
        std::cmp::Reverse(a.0),
        std::cmp::Reverse(a.1),
        std::cmp::Reverse(a.2),
        std::cmp::Reverse(a.3),
    )
        .cmp(&(
            std::cmp::Reverse(b.0),
            std::cmp::Reverse(b.1),
            std::cmp::Reverse(b.2),
            std::cmp::Reverse(b.3),
        ))
}

pub(crate) fn sibling_meta_matches(sibling: &Path, expected: &crate::store::Meta) -> bool {
    let Ok(current) = crate::fs_util::read_json::<crate::store::Meta>(&sibling.join("meta.json"))
    else {
        return false;
    };
    !current.running
        && current.builds == expected.builds
        && current.last_used == expected.last_used
        && current.lock_hash == expected.lock_hash
        && current.toolchain_key == expected.toolchain_key
        && current.workspace_members == expected.workspace_members
        && current.repo_lineage == expected.repo_lineage
        && current.workspace_member_info == expected.workspace_member_info
}

fn seed_from_live_slots(ctx: &mut SeedCtx<'_>, live_candidates: &[CandidateSlot]) -> u64 {
    let mut total_bytes = 0u64;
    for (exact_match, _, _, _, sibling, meta) in live_candidates {
        if !matches!(
            (ctx.toolchain_key, meta.toolchain_key.as_deref()),
            (Some(want), Some(have)) if want == have
        ) {
            continue;
        }
        let Ok(Some(_sib_lock)) = try_open_lock_exclusive(&sibling.join("lease.lock")) else {
            continue;
        };
        if !sibling_meta_matches(sibling, meta) {
            continue;
        }
        let src_lock_map = if *exact_match {
            None
        } else {
            let Some(expected) = meta.lock_hash.as_deref() else {
                continue;
            };
            let Ok(Some(map)) =
                verified_lock_package_map(&meta.project.join("Cargo.lock"), expected)
            else {
                continue;
            };
            if !map.values().flatten().any(|fp| ctx.wanted_fps.contains(fp)) {
                continue;
            }
            Some(map)
        };
        let src_profile = sibling.join("target").join(ctx.profile);
        let members = combined_members(ctx.workspace_members, &meta.workspace_members);
        let Ok(safe) = extract_safe_live_crates(&src_profile, &members) else {
            continue;
        };
        if safe.is_empty() {
            continue;
        }
        let wanted_hashes: HashSet<String> = safe
            .into_iter()
            .filter(|(hash, pkg)| {
                if ctx.existing_hashes.contains(hash) || ctx.seeded_hashes.contains(hash) {
                    return false;
                }
                match &src_lock_map {
                    None => true,
                    Some(map) => pkg_matches_wanted(map, pkg, ctx.wanted_fps),
                }
            })
            .map(|(hash, _)| hash)
            .collect();
        if wanted_hashes.is_empty() {
            continue;
        }
        let Ok((files, needed)) = collect_live_files(&src_profile, &wanted_hashes) else {
            continue;
        };
        let Ok(free) = available_space(ctx.slot_dir) else {
            continue;
        };
        if needed == 0 || free < ctx.min_free.saturating_add(needed).saturating_add(1 << 20) {
            continue;
        }
        let Ok(sub_staging) = pack::staging_dir(ctx.slot_dir) else {
            continue;
        };
        if let Ok((count, bytes)) = project_live_files(sub_staging.path(), &files, &members)
            && count > 0
            && publish_delta_files(sub_staging.path(), ctx.staging).is_ok()
        {
            for f in &files {
                ctx.seeded_hashes.insert(f.hash.clone());
            }
            total_bytes = total_bytes.saturating_add(bytes);
        }
    }
    total_bytes
}

fn seed_from_pool(ctx: &mut SeedCtx<'_>) -> u64 {
    if ctx.wanted_fps.is_empty() {
        return 0;
    }
    let Ok(mut pool) = PoolIndex::load(&ctx.store.root) else {
        return 0;
    };
    let mut excluded_hashes = ctx.existing_hashes.clone();
    excluded_hashes.extend(ctx.seeded_hashes.iter().cloned());
    let mut selected = pack::Archive::new();
    let mut needed = 0u64;
    let mut used_dirs = Vec::new();
    let mut used_hashes = Vec::new();
    for (crate_dir, item) in pool.matching_crates(
        ctx.profile,
        ctx.wanted_fps,
        ctx.toolchain_key,
        ctx.existing_dirs,
        &excluded_hashes,
    ) {
        if item.entries.values().any(|e| {
            !e.hash.is_empty() && ensure_regular(&ctx.store.objects.join(&e.hash)).is_err()
        }) {
            continue;
        }
        needed = needed.saturating_add(item.logical_bytes);
        for (name, e) in &item.entries {
            selected.insert(name.clone(), e.clone());
        }
        used_dirs.push(crate_dir);
        used_hashes.push(item.hash.clone());
    }
    let Ok(free) = available_space(ctx.slot_dir) else {
        return 0;
    };
    let norm_members = hot::normalized_members(ctx.workspace_members);
    let backend = crate::os_compress::detect_backend(&ctx.store.hot);
    let allow_promote = ctx.store.allow_hot_promote().unwrap_or(false);
    let hot_ctx = pack::HotRestoreCtx {
        hot_dir: &ctx.store.hot,
        workspace_members: &norm_members,
        backend,
        allow_promote,
    };
    if needed > 0
        && free >= ctx.min_free.saturating_add(needed).saturating_add(1 << 20)
        && restore_subset_atomically(
            ctx.slot_dir,
            &ctx.store.objects,
            ctx.staging,
            selected,
            Some(hot_ctx),
        )
    {
        pool.touch(ctx.profile, &used_dirs);
        let _ = pool.save(&ctx.store.root);
        ctx.seeded_hashes.extend(used_hashes);
        needed
    } else {
        0
    }
}

fn seed_from_packed_siblings(ctx: &mut SeedCtx<'_>, packed_candidates: Vec<CandidateSlot>) -> u64 {
    let mut total_bytes = 0u64;
    for (exact_match, _, _, _, sibling, meta) in packed_candidates {
        if !matches!(
            (ctx.toolchain_key, meta.toolchain_key.as_deref()),
            (Some(want), Some(have)) if want == have
        ) {
            continue;
        }
        let Ok(Some(_sib_lock)) = try_open_lock_exclusive(&sibling.join("lease.lock")) else {
            continue;
        };
        if !sibling_meta_matches(&sibling, &meta) {
            continue;
        }
        let src_lock_map = if exact_match {
            None
        } else {
            let Some(expected) = meta.lock_hash.as_deref() else {
                continue;
            };
            let Ok(Some(map)) =
                verified_lock_package_map(&meta.project.join("Cargo.lock"), expected)
            else {
                continue;
            };
            if !map.values().flatten().any(|fp| ctx.wanted_fps.contains(fp)) {
                continue;
            }
            Some(map)
        };
        let Ok(archive) = SlotArchive::read(&sibling) else {
            continue;
        };
        let Some(manifest) = archive.buckets.get(ctx.profile) else {
            continue;
        };
        let members = combined_members(ctx.workspace_members, &meta.workspace_members);
        let hashes: HashSet<String> = extract_safe_hash_packages(&manifest.entries, &members)
            .into_iter()
            .filter(|(hash, pkg)| {
                if ctx.existing_hashes.contains(hash) || ctx.seeded_hashes.contains(hash) {
                    return false;
                }
                match &src_lock_map {
                    None => true,
                    Some(map) => pkg_matches_wanted(map, pkg, ctx.wanted_fps),
                }
            })
            .map(|(hash, _)| hash)
            .collect();
        if hashes.is_empty() {
            continue;
        }
        let mut selected = pack::Archive::new();
        for (name, e) in &manifest.entries {
            if should_seed_path(name, &hashes) {
                selected.insert(name.clone(), e.clone());
            }
        }
        let needed = detach_external_links(&mut selected);
        let Ok(free) = available_space(ctx.slot_dir) else {
            continue;
        };
        if needed == 0 || free < ctx.min_free.saturating_add(needed).saturating_add(1 << 20) {
            continue;
        }
        let norm_members = hot::normalized_members(&members);
        let backend = crate::os_compress::detect_backend(&ctx.store.hot);
        let allow_promote = ctx.store.allow_hot_promote().unwrap_or(false);
        let hot_ctx = pack::HotRestoreCtx {
            hot_dir: &ctx.store.hot,
            workspace_members: &norm_members,
            backend,
            allow_promote,
        };
        if restore_subset_atomically(
            ctx.slot_dir,
            &ctx.store.objects,
            ctx.staging,
            selected,
            Some(hot_ctx),
        ) {
            ctx.seeded_hashes.extend(hashes);
            total_bytes = total_bytes.saturating_add(needed);
        }
    }
    total_bytes
}

fn try_seed(req: SeedRequest<'_>) -> Result<Option<SeedReport>> {
    let slot_dir = req
        .dest_target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing slot dir"))?;
    let dest_profile = req.dest_target.join(req.profile);
    let dest_exists = match dest_profile.symlink_metadata() {
        Ok(_) => {
            ensure_dir(&dest_profile)?;
            true
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(err.into()),
    };
    let (existing_dirs, existing_hashes) = if dest_exists {
        existing_fingerprint_dirs(&dest_profile)
    } else {
        (HashSet::new(), HashSet::new())
    };
    let wanted_fps = lock_all_fingerprints(req.lock_path)?;
    let min_free = req.store.policy.min_free_space.unwrap_or_default();
    let staging = pack::staging_dir(slot_dir)?;

    let mut live_candidates = Vec::new();
    let mut packed_candidates = Vec::new();
    for (slot_path, meta) in req.store.inventory_except(Some(slot_dir))? {
        if meta.running || is_lock_held(&slot_path.join("lease.lock")) {
            continue;
        }
        let exact_match = meta.lock_hash.as_deref() == Some(req.lock_hash);
        let overlap = if exact_match {
            req.lock_packages.len().max(meta.lock_packages.len())
        } else {
            lock_overlap(req.lock_packages, &meta.lock_packages)
        };
        let slot_match = meta.slot == req.preferred_slot;
        if is_plain_dir(&slot_path.join("target").join(req.profile)) {
            live_candidates.push((
                exact_match,
                overlap,
                slot_match,
                meta.last_used,
                slot_path,
                meta,
            ));
        } else if (exact_match || overlap > 0) && slot_path.join("archive.json").try_exists()? {
            packed_candidates.push((
                exact_match,
                overlap,
                slot_match,
                meta.last_used,
                slot_path,
                meta,
            ));
        }
    }
    live_candidates.sort_by(compare_candidates);
    packed_candidates.sort_by(compare_candidates);

    let mut ctx = SeedCtx {
        store: req.store,
        profile: req.profile,
        slot_dir,
        staging: staging.path(),
        min_free,
        wanted_fps: &wanted_fps,
        workspace_members: req.workspace_members,
        toolchain_key: req.toolchain_key,
        existing_dirs: &existing_dirs,
        existing_hashes: &existing_hashes,
        seeded_hashes: HashSet::new(),
    };
    let mut seeded_bytes = seed_from_live_slots(&mut ctx, &live_candidates);
    seeded_bytes = seeded_bytes.saturating_add(seed_from_pool(&mut ctx));
    seeded_bytes =
        seeded_bytes.saturating_add(seed_from_packed_siblings(&mut ctx, packed_candidates));
    seeded_bytes =
        seeded_bytes.saturating_add(crate::workspace_seed::seed_unchanged_workspace_crates(
            crate::workspace_seed::WorkspaceSeedRequest {
                profile: req.profile,
                slot_dir,
                staging: staging.path(),
                min_free,
                dest_project: req.dest_project,
                dest_lock_path: req.lock_path,
                dest_lock_hash: req.lock_hash,
                dest_member_info: req.dest_member_info,
                dest_lineage: req.dest_lineage,
                toolchain_key: req.toolchain_key,
                existing_hashes: &existing_hashes,
                seeded_hashes: &mut ctx.seeded_hashes,
            },
            &live_candidates,
        ));

    if seeded_bytes == 0 {
        return Ok(None);
    }

    let published_bytes = if !dest_exists {
        if !req.dest_target.try_exists()? {
            fs::create_dir(req.dest_target)?;
        }
        pack::publish_directory(staging.path(), &dest_profile)?;
        let _ = staging.keep();
        seeded_bytes
    } else {
        publish_delta_files(staging.path(), &dest_profile)?
    };
    if published_bytes == 0 {
        return Ok(None);
    }
    Ok(Some(SeedReport {
        bytes: published_bytes,
    }))
}

pub(crate) fn seed_slot(req: SeedRequest<'_>) -> Option<SeedReport> {
    try_seed(req).ok().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn dummy_entry(hash: &str, size: u64, link: Option<&str>) -> pack::Entry {
        pack::Entry {
            link: link.map(str::to_owned),
            hash: hash.to_owned(),
            size,
            mtime: Duration::from_secs(0),
            #[cfg(unix)]
            mode: 0o644,
        }
    }

    #[test]
    fn extracts_only_external_dependencies_without_build_scripts() {
        let mut entries = pack::Archive::new();
        entries.insert(
            ".fingerprint/ext_dep-0123456789abcdef/lib-ext_dep".into(),
            dummy_entry("a", 1, None),
        );
        entries.insert(
            ".fingerprint/ws-pkg-1111111111111111/lib-ws_pkg".into(),
            dummy_entry("b", 1, None),
        );
        entries.insert(
            ".fingerprint/has_build-2222222222222222/lib-has_build".into(),
            dummy_entry("c", 1, None),
        );
        entries.insert(
            "build/has_build-2222222222222222/out".into(),
            dummy_entry("", 0, None),
        );
        entries.insert(
            ".fingerprint/script_dep-3333333333333333/lib-script_dep".into(),
            dummy_entry("d", 1, None),
        );
        entries.insert(
            ".fingerprint/script_dep-3333333333333333/run-build-script-build".into(),
            dummy_entry("e", 1, None),
        );
        let mut members = HashSet::new();
        members.insert("ws-pkg".to_owned());

        let hashes = extract_safe_hashes_from_entries(&entries, &members);
        assert_eq!(hashes.len(), 1);
        assert!(hashes.contains("0123456789abcdef"));
        assert!(should_seed_path(
            "deps/libext_dep-0123456789abcdef.rmeta",
            &hashes
        ));
        assert!(!should_seed_path(
            "deps/libws_pkg-1111111111111111.rlib",
            &hashes
        ));
        assert!(!should_seed_path(
            "deps/libhas_build-2222222222222222.rlib",
            &hashes
        ));
        assert!(!should_seed_path(
            "deps/libscript_dep-3333333333333333.rlib",
            &hashes
        ));
    }

    #[test]
    fn extract_safe_hashes_blocks_library_crate_sharing_package_name_with_build_script() {
        let mut entries = pack::Archive::new();
        entries.insert(
            ".fingerprint/serde-1111111111111111/lib-serde".into(),
            dummy_entry("a", 1, None),
        );
        entries.insert(
            ".fingerprint/serde-2222222222222222/build-script-build-script-build".into(),
            dummy_entry("b", 1, None),
        );
        entries.insert(
            ".fingerprint/pure-dep-3333333333333333/lib-pure_dep".into(),
            dummy_entry("c", 1, None),
        );
        let hashes = extract_safe_hashes_from_entries(&entries, &HashSet::new());
        assert_eq!(hashes.len(), 1);
        assert!(hashes.contains("3333333333333333"));
        assert!(!hashes.contains("1111111111111111"));
        assert!(!hashes.contains("2222222222222222"));
    }

    #[test]
    fn extract_safe_crates_detaches_external_hardlinks_for_standalone_restore() {
        let mut entries = pack::Archive::new();
        entries.insert(
            ".fingerprint/ext_dep-0123456789abcdef/lib-ext_dep".into(),
            dummy_entry("a", 10, None),
        );
        entries.insert(
            "deps/libext_dep-0123456789abcdef.rlib".into(),
            dummy_entry("b", 100, Some("deps/other-9999999999999999.rlib")),
        );
        entries.insert(
            "deps/libext_dep-0123456789abcdef.rmeta".into(),
            dummy_entry("b", 100, Some("deps/libext_dep-0123456789abcdef.rlib")),
        );
        let crates = extract_safe_crates_from_entries(&entries, &HashSet::new());
        let (_, _, subset, logical) = &crates["ext_dep-0123456789abcdef"];
        assert!(
            subset["deps/libext_dep-0123456789abcdef.rlib"]
                .link
                .is_none()
        );
        assert_eq!(
            subset["deps/libext_dep-0123456789abcdef.rmeta"]
                .link
                .as_deref(),
            Some("deps/libext_dep-0123456789abcdef.rlib")
        );
        assert_eq!(*logical, 110);
    }

    #[test]
    fn failed_pool_restore_does_not_pollute_main_staging() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().to_owned();
        let objects = root.join("objects");
        fs::create_dir(&objects)?;
        let src_ok = root.join("ok.bin");
        fs::write(&src_ok, b"valid-data")?;
        let h_ok = crate::blob::publish_file(&objects, &src_ok, 10)?;
        let h_bad = "f".repeat(64);
        fs::write(objects.join(&h_bad), b"corrupt")?;

        let mut entries = pack::Archive::new();
        entries.insert(
            ".fingerprint/dep_a-0123456789abcdef/lib-dep_a".into(),
            dummy_entry(&h_ok, 10, None),
        );
        entries.insert(
            "deps/libdep_a-0123456789abcdef.rmeta".into(),
            dummy_entry(&h_bad, 10, None),
        );
        let mut archive = pack::SlotArchive::empty();
        archive.buckets.insert(
            "debug".into(),
            pack::BucketManifest {
                logical_bytes: 20,
                entries,
            },
        );
        let lock_map = BTreeMap::from([("dep_a".into(), vec![42u64])]);
        let mut pool = PoolIndex::default();
        assert!(pool.harvest_archive(
            &archive,
            &lock_map,
            &HashSet::new(),
            Some("tc-1"),
            &objects
        )?);
        pool.save(&root)?;

        let store = Store::temp_at(root.clone())?;
        let staging = pack::staging_dir(&root)?;
        fs::create_dir_all(staging.path().join("deps"))?;
        fs::write(staging.path().join("deps/sentinel"), b"keep")?;

        let wanted: HashSet<u64> = [42u64].into_iter().collect();
        let empty_dirs = HashSet::new();
        let empty_hashes = HashSet::new();
        let empty_members = HashSet::new();
        let mut ctx = SeedCtx {
            store: &store,
            profile: "debug",
            slot_dir: &root,
            staging: staging.path(),
            min_free: 0,
            wanted_fps: &wanted,
            workspace_members: &empty_members,
            toolchain_key: Some("tc-1"),
            existing_dirs: &empty_dirs,
            existing_hashes: &empty_hashes,
            seeded_hashes: HashSet::new(),
        };
        let bytes = seed_from_pool(&mut ctx);
        assert_eq!(bytes, 0);
        assert!(!staging.path().join(".fingerprint").exists());
        assert_eq!(fs::read(staging.path().join("deps/sentinel"))?, b"keep");
        Ok(())
    }

    #[test]
    fn packed_sibling_partial_match_filters_by_lockfile_and_accumulates() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().to_owned();
        let store = Store::temp_at(root.clone())?;
        let src_ok = root.join("ok.bin");
        fs::write(&src_ok, b"valid-data")?;
        let h_ok = crate::blob::publish_file(&store.objects, &src_ok, 10)?;

        let make_sibling =
            |name: &str, lock_toml: &str, crates: &[(&str, &str)]| -> Result<CandidateSlot> {
                let proj = root.join(name);
                fs::create_dir_all(&proj)?;
                fs::write(proj.join("Cargo.lock"), lock_toml)?;
                let mut entries = pack::Archive::new();
                for (pkg, hash) in crates {
                    entries.insert(
                        format!(".fingerprint/{pkg}-{hash}/lib-{pkg}"),
                        dummy_entry(&h_ok, 10, None),
                    );
                    entries.insert(
                        format!("deps/lib{pkg}-{hash}.rmeta"),
                        dummy_entry(&h_ok, 10, None),
                    );
                }
                let mut archive = pack::SlotArchive::empty();
                archive.buckets.insert(
                    "debug".into(),
                    pack::BucketManifest {
                        logical_bytes: (crates.len() * 20) as u64,
                        entries,
                    },
                );
                let slot_dir = root.join(format!("slot-{name}"));
                fs::create_dir_all(&slot_dir)?;
                crate::fs_util::write_json(&slot_dir.join("archive.json"), &archive)?;
                let mut meta = crate::store::Meta::new(
                    proj.clone(),
                    root.join(format!("target-{name}"))
                        .to_string_lossy()
                        .into_owned(),
                    "default".into(),
                );
                meta.lock_hash = crate::fs_util::sha256_file(&proj.join("Cargo.lock"), 1 << 20)?;
                meta.toolchain_key = Some("tc-1".into());
                crate::fs_util::write_json(&slot_dir.join("meta.json"), &meta)?;
                Ok((false, 1, false, 0, slot_dir, meta))
            };

        let lock_dest = root.join("dest-Cargo.lock");
        let lock_a = "version = 3\n\n[[package]]\nname = \"wanted_a\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"unwanted\"\nversion = \"2.0.0\"\n";
        let lock_b = "version = 3\n\n[[package]]\nname = \"wanted_b\"\nversion = \"1.0.0\"\n";
        let lock_c = "version = 3\n\n[[package]]\nname = \"from_none\"\nversion = \"1.0.0\"\n";
        let lock_d = "version = 3\n\n[[package]]\nname = \"wanted_a\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"wanted_b\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"from_none\"\nversion = \"1.0.0\"\n";
        fs::write(&lock_dest, lock_d)?;
        let wanted = lock_all_fingerprints(&lock_dest)?;

        let cand_a = make_sibling(
            "a",
            lock_a,
            &[
                ("wanted_a", "1111111111111111"),
                ("unwanted", "2222222222222222"),
            ],
        )?;
        let cand_b = make_sibling("b", lock_b, &[("wanted_b", "3333333333333333")])?;
        let mut cand_none = make_sibling("c", lock_c, &[("from_none", "4444444444444444")])?;
        cand_none.5.toolchain_key = None;

        let staging = pack::staging_dir(&root)?;
        let empty_dirs = HashSet::new();
        let empty_hashes = HashSet::new();
        let empty_members = HashSet::new();
        let mut ctx = SeedCtx {
            store: &store,
            profile: "debug",
            slot_dir: &root,
            staging: staging.path(),
            min_free: 0,
            wanted_fps: &wanted,
            workspace_members: &empty_members,
            toolchain_key: Some("tc-1"),
            existing_dirs: &empty_dirs,
            existing_hashes: &empty_hashes,
            seeded_hashes: HashSet::new(),
        };
        let bytes = seed_from_packed_siblings(&mut ctx, vec![cand_a, cand_b, cand_none]);
        assert_eq!(bytes, 40);
        assert!(
            staging
                .path()
                .join("deps/libwanted_a-1111111111111111.rmeta")
                .is_file()
        );
        assert!(
            staging
                .path()
                .join("deps/libwanted_b-3333333333333333.rmeta")
                .is_file()
        );
        assert!(
            !staging
                .path()
                .join("deps/libunwanted-2222222222222222.rmeta")
                .exists()
        );
        assert!(
            !staging
                .path()
                .join("deps/libfrom_none-4444444444444444.rmeta")
                .exists()
        );
        Ok(())
    }

    #[test]
    fn try_seed_skips_slot_with_held_lease_lock() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().to_owned();
        let store = Store::temp_at(root.clone())?;
        let proj_src = root.join("src_proj");
        let proj_dst = root.join("dst_proj");
        fs::create_dir_all(&proj_src)?;
        fs::create_dir_all(&proj_dst)?;
        let lock_text = "version = 3\n\n[[package]]\nname = \"dep_a\"\nversion = \"1.0.0\"\n";
        let lock_dst = proj_dst.join("Cargo.lock");
        fs::write(proj_src.join("Cargo.lock"), lock_text)?;
        fs::write(&lock_dst, lock_text)?;
        let lock_hash = crate::fs_util::sha256_file(&lock_dst, 16 << 20)?.unwrap_or_default();
        let lock_packages = crate::lockfile::lock_package_fingerprints(&lock_dst)?;

        let mut meta = crate::store::Meta::new(
            proj_src,
            root.join("src_target").to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.lock_hash = Some(lock_hash.clone());
        meta.lock_packages = lock_packages.clone();
        let sibling = store.slots.join(meta.id()?);
        fs::create_dir_all(sibling.join("target/debug/.fingerprint/dep_a-1111111111111111"))?;
        fs::create_dir_all(sibling.join("target/debug/deps"))?;
        fs::write(
            sibling.join("target/debug/.fingerprint/dep_a-1111111111111111/lib-dep_a"),
            b"fp",
        )?;
        fs::write(
            sibling.join("target/debug/deps/libdep_a-1111111111111111.rmeta"),
            b"rmeta",
        )?;
        crate::fs_util::write_json(&sibling.join("meta.json"), &meta)?;

        let dst_slot = store.slots.join("dst-slot");
        let dst_target = dst_slot.join("target");
        fs::create_dir_all(&dst_slot)?;

        let _held = crate::fs_util::open_lock(&sibling.join("lease.lock"))?;
        let members = HashSet::new();
        assert!(
            try_seed(SeedRequest {
                store: &store,
                dest_target: &dst_target,
                profile: "debug",
                lock_path: &lock_dst,
                lock_hash: &lock_hash,
                lock_packages: &lock_packages,
                preferred_slot: "default",
                workspace_members: &members,
                toolchain_key: None,
                dest_project: lock_dst.parent().unwrap(),
                dest_member_info: &[],
                dest_lineage: None,
            })?
            .is_none()
        );
        Ok(())
    }

    #[test]
    fn v2_layout_extract_filter_and_delta_publish() -> Result<()> {
        let mut entries = pack::Archive::new();
        entries.insert(
            "build/ext_dep/0123456789abcdef/fingerprint/lib-ext_dep".into(),
            dummy_entry("a", 10, None),
        );
        entries.insert(
            "build/ext_dep/0123456789abcdef/out/libext_dep-0123456789abcdef.rmeta".into(),
            dummy_entry("b", 120, None),
        );
        entries.insert(
            "build/script_dep/1111111111111111/run/stdout".into(),
            dummy_entry("c", 20, None),
        );
        entries.insert(
            "build/script_dep/2222222222222222/fingerprint/lib-script_dep".into(),
            dummy_entry("d", 10, None),
        );
        entries.insert(
            "build/script_dep/2222222222222222/out/libscript_dep-2222222222222222.rmeta".into(),
            dummy_entry("e", 50, None),
        );
        entries.insert(
            "build/ws_pkg/3333333333333333/fingerprint/lib-ws_pkg".into(),
            dummy_entry("f", 10, None),
        );
        entries.insert(
            "build/ws_pkg/3333333333333333/out/libws_pkg-3333333333333333.rmeta".into(),
            dummy_entry("g", 50, None),
        );
        entries.insert(
            "build/bs_dep/4444444444444444/fingerprint/build-script-build".into(),
            dummy_entry("h", 10, None),
        );
        entries.insert(
            "build/bs_dep/4444444444444444/out/build-script-build".into(),
            dummy_entry("i", 50, None),
        );
        let members = HashSet::from(["ws_pkg".to_owned()]);
        let safe = extract_safe_crates_from_entries(&entries, &members);
        assert_eq!(safe.len(), 1);
        assert!(safe.contains_key("ext_dep/0123456789abcdef"));
        assert_eq!(safe["ext_dep/0123456789abcdef"].3, 130);

        assert_eq!(path_hash("build/ext_dep/0123456789abcdef/.lock"), None);
        assert_eq!(path_hash("build/ext_dep/0123456789abcdef/run/stdout"), None);
        assert_eq!(
            path_hash("build/ext_dep/0123456789abcdef/out/libext.rmeta"),
            Some("0123456789abcdef")
        );

        let root = tempfile::tempdir()?;
        let src_profile = root.path().join("src/debug");
        fs::create_dir_all(src_profile.join("build/ext_dep/0123456789abcdef/fingerprint"))?;
        fs::create_dir_all(src_profile.join("build/ext_dep/0123456789abcdef/out"))?;
        fs::write(
            src_profile.join("build/ext_dep/0123456789abcdef/fingerprint/lib-ext_dep"),
            b"fp",
        )?;
        fs::write(
            src_profile.join("build/ext_dep/0123456789abcdef/out/libext.rmeta"),
            b"rmeta",
        )?;
        fs::write(
            src_profile.join("build/ext_dep/0123456789abcdef/.lock"),
            b"",
        )?;
        fs::create_dir_all(src_profile.join("build/script_dep/1111111111111111/run"))?;
        fs::write(
            src_profile.join("build/script_dep/1111111111111111/run/stdout"),
            b"ok",
        )?;
        fs::create_dir_all(src_profile.join("build/script_dep/2222222222222222/fingerprint"))?;
        fs::create_dir_all(src_profile.join("build/script_dep/2222222222222222/out"))?;
        fs::write(
            src_profile.join("build/script_dep/2222222222222222/fingerprint/lib-script_dep"),
            b"fp",
        )?;
        fs::write(
            src_profile.join("build/script_dep/2222222222222222/out/libscript_dep.rmeta"),
            b"rmeta",
        )?;
        let live = extract_safe_live_crates(&src_profile, &members)?;
        assert_eq!(live.len(), 1);
        assert_eq!(
            live.get("0123456789abcdef").map(String::as_str),
            Some("ext_dep")
        );

        let dest = root.path().join("dest/debug");
        fs::create_dir_all(dest.join("build/ext_dep/0123456789abcdef/fingerprint"))?;
        let (dirs, hashes) = existing_fingerprint_dirs(&dest);
        assert!(dirs.contains("ext_dep/0123456789abcdef"));
        assert!(hashes.contains("0123456789abcdef"));

        let staging = root.path().join("staging");
        fs::create_dir_all(staging.join("build/ext_dep/aaaaaaaaaaaaaaaa/fingerprint"))?;
        fs::write(
            staging.join("build/ext_dep/aaaaaaaaaaaaaaaa/fingerprint/lib-ext_dep"),
            b"new",
        )?;
        publish_delta_files(&staging, &dest)?;
        assert!(
            dest.join("build/ext_dep/0123456789abcdef/fingerprint")
                .is_dir()
        );
        assert!(
            dest.join("build/ext_dep/aaaaaaaaaaaaaaaa/fingerprint/lib-ext_dep")
                .is_file()
        );
        Ok(())
    }

    #[test]
    fn unknown_layout_is_safely_skipped_for_seeding() -> Result<()> {
        let root = tempfile::tempdir()?;
        let src_profile = root.path().join("src/debug");
        let unknown_file = src_profile.join("v3-units/pkg/0123456789abcdef/blob.bin");
        fs::create_dir_all(unknown_file.parent().unwrap())?;
        fs::write(&unknown_file, b"v3")?;

        let members = HashSet::new();
        assert!(extract_safe_live_crates(&src_profile, &members)?.is_empty());

        let mut entries = pack::Archive::new();
        entries.insert(
            "v3-units/pkg/0123456789abcdef/blob.bin".to_owned(),
            pack::Entry {
                link: None,
                hash: "a".repeat(64),
                size: 2,
                mtime: std::time::Duration::from_secs(1),
                #[cfg(unix)]
                mode: 0o644,
            },
        );
        assert!(extract_safe_hash_packages(&entries, &members).is_empty());
        assert!(extract_safe_crates_from_entries(&entries, &members).is_empty());
        Ok(())
    }

    #[test]
    fn existing_partial_units_are_excluded_and_delta_counts_only_moved_bytes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dest = root.path().join("dest/debug");
        fs::create_dir_all(dest.join("deps"))?;
        fs::write(dest.join("deps/liba-0123456789abcdef.rlib"), b"partial")?;
        fs::create_dir_all(dest.join("build/b/1111111111111111/out"))?;
        let (_, hashes) = existing_fingerprint_dirs(&dest);
        assert!(hashes.contains("0123456789abcdef"));
        assert!(hashes.contains("1111111111111111"));

        let staging = root.path().join("staging");
        fs::create_dir_all(staging.join("build/b/1111111111111111/fingerprint"))?;
        fs::write(
            staging.join("build/b/1111111111111111/fingerprint/lib-b"),
            b"skip",
        )?;
        fs::create_dir_all(staging.join("build/c/2222222222222222/out"))?;
        fs::write(
            staging.join("build/c/2222222222222222/out/libc.rlib"),
            b"12345",
        )?;
        let moved = publish_delta_files(&staging, &dest)?;
        assert_eq!(moved, 5);
        assert!(
            dest.join("build/c/2222222222222222/out/libc.rlib")
                .is_file()
        );
        assert!(!dest.join("build/b/1111111111111111/fingerprint").exists());

        let deps_staging = root.path().join("deps-staging");
        fs::create_dir_all(deps_staging.join("deps"))?;
        fs::write(
            deps_staging.join("deps/libnew-3333333333333333.rlib"),
            b"0123456789",
        )?;
        let moved_deps = publish_delta_files(&deps_staging, &dest)?;
        assert_eq!(moved_deps, 10);
        assert!(dest.join("deps/libnew-3333333333333333.rlib").is_file());
        Ok(())
    }
}

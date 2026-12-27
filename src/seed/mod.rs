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

mod extract;
pub(crate) use extract::extract_safe_crates_from_entries;
use extract::{
    collect_live_files, detach_external_links, entry_size, existing_fingerprint_dirs,
    extract_safe_hash_packages, extract_safe_live_crates, pkg_matches_wanted, project_live_files,
    should_seed_path,
};
#[cfg(test)]
use extract::{extract_safe_hashes_from_entries, path_hash};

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
        crate::fs_util::debug_log(
            "seed",
            format!("no matching artifacts for `{}`", req.profile),
        );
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
        crate::fs_util::debug_log("seed", "staged seed published 0 bytes");
        return Ok(None);
    }
    crate::fs_util::debug_log(
        "seed",
        format!("seeded {published_bytes} bytes into `{}`", req.profile),
    );
    Ok(Some(SeedReport {
        bytes: published_bytes,
    }))
}

pub(crate) fn seed_slot(req: SeedRequest<'_>) -> Option<SeedReport> {
    try_seed(req).ok().flatten()
}

#[cfg(test)]
mod tests;

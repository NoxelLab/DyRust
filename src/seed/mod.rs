use crate::{
    fs_util::{
        available_space, clone_or_copy, ensure_dir, ensure_regular, is_lock_held, is_plain_dir,
        set_file_metadata_no_write, try_open_lock_exclusive, try_reflink,
    },
    hot, layout,
    lockfile::{lock_overlap, verified_lock_package_map},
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

#[derive(Debug)]
struct SeedRollbackUnsafe(String);

impl std::fmt::Display for SeedRollbackUnsafe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SeedRollbackUnsafe {}

fn is_fingerprint_rel(rel: &Path) -> bool {
    matches!(
        rel.components().next(),
        Some(std::path::Component::Normal(name)) if name == ".fingerprint"
    )
}

fn is_v2_fingerprint_subpath(rel_parent: &Path, sub_rel: &Path) -> bool {
    matches!(
        rel_parent.components().next(),
        Some(std::path::Component::Normal(top)) if top == "build"
    ) && matches!(
        sub_rel.components().next(),
        Some(std::path::Component::Normal(c)) if c == "fingerprint"
    )
}

#[cfg(test)]
std::thread_local! {
    static FAIL_SEED_SLOT_UNSAFE_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn set_fail_seed_slot_unsafe_once(val: bool) -> bool {
    FAIL_SEED_SLOT_UNSAFE_ONCE.with(|c| c.replace(val))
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
    staging: &'a mut pack::OwnedRestoreStaging,
    min_free: u64,
    wanted_fps: &'a HashSet<u64>,
    dest_lock_map: &'a BTreeMap<String, Vec<u64>>,
    workspace_members: &'a HashSet<String>,
    toolchain_key: Option<&'a str>,
    existing_dirs: &'a HashSet<String>,
    existing_hashes: &'a HashSet<String>,
    seeded_hashes: HashSet<String>,
}

mod extract;
pub(crate) use extract::extract_safe_crates_from_entries;
use extract::{
    collect_live_files, detach_external_links, existing_fingerprint_dirs,
    extract_safe_hash_packages, extract_safe_live_crates, pkg_matches_wanted, project_live_files,
    should_seed_path,
};
#[cfg(test)]
use extract::{extract_safe_hashes_from_entries, path_hash};

fn ensure_dst_absent_symlink(dst: &Path) -> Result<()> {
    match dst.symlink_metadata() {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => anyhow::bail!("workspace seed destination collision at {}", dst.display()),
        Err(err) => Err(err.into()),
    }
}

enum PlannedEntryKind {
    File,
    Dir {
        owned_files: Vec<(PathBuf, bool)>,
        owned_dirs: Vec<PathBuf>,
    },
}

impl PlannedEntryKind {
    fn is_dir(&self) -> bool {
        matches!(self, Self::Dir { .. })
    }

    fn has_fingerprint(&self, dst_rel_parent: &Path) -> bool {
        if is_fingerprint_rel(dst_rel_parent) {
            return true;
        }
        match self {
            Self::Dir { owned_files, .. } => owned_files.iter().any(|(_, is_fp)| *is_fp),
            Self::File => false,
        }
    }
}

struct PlannedDeltaEntry {
    src: PathBuf,
    dst: PathBuf,
    dst_rel_parent: PathBuf,
    bytes: u64,
    expected_id: crate::scan::Id,
    kind: PlannedEntryKind,
}

struct DirManifest {
    bytes: u64,
    files: Vec<(PathBuf, bool)>,
    dirs: Vec<PathBuf>,
}

fn collect_dir_manifest(root: &Path, rel_parent: &Path) -> Result<DirManifest> {
    let mut bytes = 0u64;
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    pack::walk(root, |path, meta| {
        let rel = path.strip_prefix(root)?;
        if rel.as_os_str().is_empty() {
            return Ok(());
        }
        if meta.is_dir() {
            dirs.push(rel.to_path_buf());
        } else if meta.is_file() {
            bytes = bytes.saturating_add(meta.len());
            let is_fp =
                is_fingerprint_rel(rel_parent) || is_v2_fingerprint_subpath(rel_parent, rel);
            files.push((rel.to_path_buf(), is_fp));
        }
        Ok(())
    })?;
    dirs.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then(b.cmp(a))
    });
    Ok(DirManifest { bytes, files, dirs })
}

fn collect_planned_delta_dir(
    staging: &Path,
    dest_profile: &Path,
    rel_parent: &Path,
    planned: &mut Vec<PlannedDeltaEntry>,
) -> Result<()> {
    let src_dir = staging.join(rel_parent);
    match src_dir.symlink_metadata() {
        Ok(meta) => {
            anyhow::ensure!(
                crate::fs_util::is_plain_path(&src_dir, &meta) && meta.is_dir(),
                "staging directory is not plain: {}",
                src_dir.display()
            );
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    }
    let dst_dir = dest_profile.join(rel_parent);
    for entry in fs::read_dir(&src_dir)? {
        let entry = entry?;
        let leaf_name = entry.file_name();
        let src = src_dir.join(&leaf_name);
        let dst = dst_dir.join(&leaf_name);
        ensure_dst_absent_symlink(&dst)?;
        let meta = fs::symlink_metadata(&src)?;
        anyhow::ensure!(
            crate::fs_util::is_plain_path(&src, &meta),
            "workspace seed staging entry is not a plain path: {}",
            src.display()
        );
        if meta.is_dir() {
            let expected_id = crate::fs_util::dir_identity(&src)?;
            let manifest = collect_dir_manifest(&src, rel_parent)?;
            planned.push(PlannedDeltaEntry {
                src,
                dst,
                dst_rel_parent: rel_parent.to_path_buf(),
                bytes: manifest.bytes,
                expected_id,
                kind: PlannedEntryKind::Dir {
                    owned_files: manifest.files,
                    owned_dirs: manifest.dirs,
                },
            });
        } else if meta.is_file() {
            let file = crate::fs_util::open_regular_read(&src)?;
            let expected_id = crate::scan::identity_from_file(&src, &file)?;
            planned.push(PlannedDeltaEntry {
                src,
                dst,
                dst_rel_parent: rel_parent.to_path_buf(),
                bytes: meta.len(),
                expected_id,
                kind: PlannedEntryKind::File,
            });
        } else {
            anyhow::bail!(
                "workspace seed staging entry is neither file nor directory: {}",
                src.display()
            );
        }
    }
    Ok(())
}

fn ensure_safe_dst_ancestors(
    dest_profile: &Path,
    rel_parent: &Path,
    created_dirs: &mut Vec<PathBuf>,
) -> Result<()> {
    let mut prefix = PathBuf::new();
    for comp in rel_parent.components() {
        let std::path::Component::Normal(name) = comp else {
            anyhow::bail!("unsafe relative path component in {}", rel_parent.display());
        };
        prefix.push(name);
        let cur = dest_profile.join(&prefix);
        match cur.symlink_metadata() {
            Ok(meta) => {
                anyhow::ensure!(
                    crate::fs_util::is_plain_path(&cur, &meta) && meta.is_dir(),
                    "destination ancestor is not plain: {}",
                    cur.display()
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
                created_dirs.push(cur);
            }
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn remove_file_checked(path: &Path) -> bool {
    match path.symlink_metadata() {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
        Ok(meta) if crate::fs_util::is_plain_path(path, &meta) && meta.is_file() => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                use windows_sys::Win32::Storage::FileSystem::{
                    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, SetFileAttributesW,
                };
                if meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0
                    && let Ok(wide) = crate::fs_util::windows_wide_path(path)
                {
                    let cleared = meta.file_attributes() & !FILE_ATTRIBUTE_READONLY;
                    let attrs = if cleared == 0 {
                        FILE_ATTRIBUTE_NORMAL
                    } else {
                        cleared
                    };
                    // SAFETY: wide is a NUL-terminated UTF-16 path for a verified plain file.
                    unsafe {
                        SetFileAttributesW(wide.as_ptr(), attrs);
                    }
                }
                for delay in [2, 8, 32, 128] {
                    match fs::remove_file(path) {
                        Ok(()) => return true,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
                        Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) => {
                            if e.raw_os_error() == Some(5)
                                && let Ok(m) = path.symlink_metadata()
                                && crate::fs_util::is_plain_path(path, &m)
                                && m.is_file()
                                && m.file_attributes() & FILE_ATTRIBUTE_READONLY != 0
                                && let Ok(wide) = crate::fs_util::windows_wide_path(path)
                            {
                                let cleared = m.file_attributes() & !FILE_ATTRIBUTE_READONLY;
                                let attrs = if cleared == 0 {
                                    FILE_ATTRIBUTE_NORMAL
                                } else {
                                    cleared
                                };
                                // SAFETY: wide is a NUL-terminated UTF-16 path for a verified plain file.
                                unsafe {
                                    SetFileAttributesW(wide.as_ptr(), attrs);
                                }
                            }
                            std::thread::sleep(std::time::Duration::from_millis(delay));
                        }
                        Err(_) => return false,
                    }
                }
            }
            fs::remove_file(path)
                .map(|()| true)
                .unwrap_or_else(|e| e.kind() == std::io::ErrorKind::NotFound)
        }
        _ => false,
    }
}

fn rollback_moved_delta_entries(moved: Vec<PlannedDeltaEntry>, created_dirs: Vec<PathBuf>) -> bool {
    let mut fp_items = Vec::new();
    let mut other_items = Vec::new();
    for item in moved.into_iter().rev() {
        if item.kind.has_fingerprint(&item.dst_rel_parent) {
            fp_items.push(item);
        } else {
            other_items.push(item);
        }
    }
    let mut unsafe_fp_rollback = false;
    for item in fp_items.into_iter().chain(other_items) {
        let is_v1_fp = is_fingerprint_rel(&item.dst_rel_parent);
        match item.kind {
            PlannedEntryKind::Dir {
                owned_files,
                owned_dirs,
            } => {
                let (mut fp_files, mut other_files): (Vec<_>, Vec<_>) =
                    owned_files.into_iter().partition(|(_, is_fp)| *is_fp);
                fp_files.append(&mut other_files);
                for (sub_rel, is_fp) in fp_files {
                    let target = item.dst.join(sub_rel);
                    if !remove_file_checked(&target) && (is_fp || is_v1_fp) {
                        unsafe_fp_rollback = true;
                    }
                }
                for sub_dir in owned_dirs {
                    let _ = fs::remove_dir(item.dst.join(sub_dir));
                }
                let _ = fs::remove_dir(&item.dst);
            }
            PlannedEntryKind::File => {
                let is_fp = is_v1_fp;
                if !remove_file_checked(&item.dst) && is_fp {
                    unsafe_fp_rollback = true;
                }
            }
        }
    }
    for dir in created_dirs.into_iter().rev() {
        let _ = fs::remove_dir(&dir);
    }
    unsafe_fp_rollback
}

pub(crate) fn publish_delta_files_strict(staging: &Path, dest_profile: &Path) -> Result<u64> {
    publish_delta_files_strict_with_check(staging, dest_profile, None)
}

pub(crate) fn publish_delta_files_strict_with_check(
    staging: &Path,
    dest_profile: &Path,
    post_publish_check: Option<&dyn Fn() -> bool>,
) -> Result<u64> {
    let mut planned = Vec::new();
    collect_planned_delta_dir(staging, dest_profile, Path::new("deps"), &mut planned)?;
    collect_planned_delta_dir(
        staging,
        dest_profile,
        Path::new(".fingerprint"),
        &mut planned,
    )?;
    let src_build = staging.join("build");
    match src_build.symlink_metadata() {
        Ok(meta) => {
            anyhow::ensure!(
                crate::fs_util::is_plain_path(&src_build, &meta) && meta.is_dir(),
                "staging build directory is not plain: {}",
                src_build.display()
            );
            for pkg_entry in fs::read_dir(&src_build)? {
                let pkg_entry = pkg_entry?;
                let pkg_rel = Path::new("build").join(pkg_entry.file_name());
                let pkg_src = staging.join(&pkg_rel);
                let pkg_meta = pkg_src.symlink_metadata()?;
                anyhow::ensure!(
                    crate::fs_util::is_plain_path(&pkg_src, &pkg_meta) && pkg_meta.is_dir(),
                    "unexpected entry in staging build directory: {}",
                    pkg_src.display()
                );
                collect_planned_delta_dir(staging, dest_profile, &pkg_rel, &mut planned)?;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    planned.sort_by(|a, b| {
        a.kind
            .has_fingerprint(&a.dst_rel_parent)
            .cmp(&b.kind.has_fingerprint(&b.dst_rel_parent))
            .then_with(|| a.dst.cmp(&b.dst))
    });
    let mut created_dirs = Vec::new();
    let mut moved = Vec::new();
    let mut moved_bytes = 0u64;
    let res = (|| -> Result<()> {
        for item in planned {
            ensure_safe_dst_ancestors(dest_profile, &item.dst_rel_parent, &mut created_dirs)?;
            ensure_dst_absent_symlink(&item.dst)?;
            let is_dir = item.kind.is_dir();
            let outcome = pack::publish_entry_noclobber_outcome(
                &item.src,
                &item.dst,
                &item.expected_id,
                is_dir,
                false,
            );
            let bytes = item.bytes;
            match outcome {
                Ok(()) => {
                    moved.push(item);
                    moved_bytes = moved_bytes.saturating_add(bytes);
                }
                Err(pack::CheckedMoveError::MovedVerifyFailed(err)) => {
                    moved.push(item);
                    return Err(err.into());
                }
                Err(pack::CheckedMoveError::NotMoved(err)) => {
                    return Err(err.into());
                }
            }
        }
        if let Some(check) = post_publish_check {
            anyhow::ensure!(check(), "destination changed during workspace seed publish");
        }
        Ok(())
    })();
    if res.is_err() && rollback_moved_delta_entries(moved, created_dirs) {
        return Err(SeedRollbackUnsafe(format!(
            "failed to invalidate seeded Cargo fingerprints under {}",
            dest_profile.display()
        ))
        .into());
    }
    res.map(|()| moved_bytes)
}

fn external_unit_key(rel_parent: &Path, leaf_name: &std::ffi::OsStr) -> String {
    let name = leaf_name.to_string_lossy();
    let mut comps = rel_parent.components();
    match (comps.next(), comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(top)), None, None) if top == "deps" => {
            if let Some(hash) = layout::file_hash(&name) {
                return hash.to_owned();
            }
        }
        (Some(std::path::Component::Normal(top)), None, None) if top == ".fingerprint" => {
            if let Some((_, hash)) = layout::split_pkg_hash(&name) {
                return hash.to_owned();
            }
        }
        (
            Some(std::path::Component::Normal(top)),
            Some(std::path::Component::Normal(pkg)),
            None,
        ) if top == "build" => {
            if layout::is_unit_hash(&name) {
                return name.into_owned();
            }
            return format!("build/{}/{}", pkg.to_string_lossy(), name);
        }
        _ => {}
    }
    format!("{}/{}", rel_parent.display(), name)
}

pub(crate) fn publish_external_delta_units(staging: &Path, dest_profile: &Path) -> Result<u64> {
    let mut units: BTreeMap<String, Vec<(PathBuf, std::ffi::OsString)>> = BTreeMap::new();
    let mut collect_entries = |rel_parent: &Path| -> Result<()> {
        let src_dir = staging.join(rel_parent);
        match src_dir.symlink_metadata() {
            Ok(meta) => {
                anyhow::ensure!(
                    crate::fs_util::is_plain_path(&src_dir, &meta) && meta.is_dir(),
                    "external seed staging directory is not plain: {}",
                    src_dir.display()
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        }
        for entry in fs::read_dir(&src_dir)? {
            let entry = entry?;
            let leaf_name = entry.file_name();
            let key = external_unit_key(rel_parent, &leaf_name);
            units
                .entry(key)
                .or_default()
                .push((rel_parent.to_path_buf(), leaf_name));
        }
        Ok(())
    };
    collect_entries(Path::new("deps"))?;
    collect_entries(Path::new(".fingerprint"))?;
    let src_build = staging.join("build");
    match src_build.symlink_metadata() {
        Ok(meta) => {
            anyhow::ensure!(
                crate::fs_util::is_plain_path(&src_build, &meta) && meta.is_dir(),
                "external seed staging build directory is not plain: {}",
                src_build.display()
            );
            for pkg_entry in fs::read_dir(&src_build)? {
                let pkg_entry = pkg_entry?;
                let pkg_rel = Path::new("build").join(pkg_entry.file_name());
                collect_entries(&pkg_rel)?;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    if units.is_empty() {
        return Ok(0);
    }
    let temp_parent = staging
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent for seed staging dir"))?;
    let mut moved_bytes = 0u64;
    for (unit_key, items) in units {
        let unit_staging = pack::staging_dir(temp_parent)?;
        let move_items_res = (|| -> Result<()> {
            for (rel_parent, leaf_name) in items {
                let rel_item = rel_parent.join(&leaf_name);
                let src = staging.join(&rel_item);
                let dst_parent = unit_staging.path().join(&rel_parent);
                fs::create_dir_all(&dst_parent)?;
                pack::publish_directory(&src, &dst_parent.join(&leaf_name))?;
            }
            Ok(())
        })();
        if let Err(err) = move_items_res {
            drop(unit_staging);
            return Err(err);
        }
        let publish_res = publish_delta_files_strict(unit_staging.path(), dest_profile);
        drop(unit_staging);
        match publish_res {
            Ok(bytes) => moved_bytes = moved_bytes.saturating_add(bytes),
            Err(err) if err.is::<SeedRollbackUnsafe>() => return Err(err),
            Err(err) => {
                crate::fs_util::debug_log(
                    "seed",
                    format!("skipped external unit `{unit_key}`: {err:#}"),
                );
            }
        }
    }
    Ok(moved_bytes)
}

fn restore_subset_atomically(
    slot_dir: &Path,
    objects: &Path,
    staging: &mut pack::OwnedRestoreStaging,
    selected: pack::Archive,
    hot_ctx: Option<pack::HotRestoreCtx<'_>>,
) -> Result<bool> {
    let Ok(sub_staging) = pack::staging_dir(slot_dir) else {
        return Ok(false);
    };
    if pack::restore_files_with_hot(sub_staging.path(), objects, selected, hot_ctx).is_err() {
        drop(sub_staging);
        return Ok(false);
    }
    let merge_res = publish_delta_files_strict(sub_staging.path(), staging.path());
    drop(sub_staging);
    merge_res?;
    Ok(true)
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
    if crate::store::is_slot_quarantined(sibling) {
        return false;
    }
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

fn seed_from_live_slots(ctx: &mut SeedCtx<'_>, live_candidates: &[CandidateSlot]) -> Result<u64> {
    if ctx.workspace_members.is_empty() || ctx.wanted_fps.is_empty() {
        return Ok(0);
    }
    let mut total_bytes = 0u64;
    for (exact_match, _, _, _, sibling, meta) in live_candidates {
        if meta.workspace_members.is_empty() {
            continue;
        }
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
        let owned_lock_map = if *exact_match {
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
        let src_lock_map = owned_lock_map.as_ref().unwrap_or(ctx.dest_lock_map);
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
                !ctx.existing_hashes.contains(hash)
                    && !ctx.seeded_hashes.contains(hash)
                    && pkg_matches_wanted(src_lock_map, pkg, ctx.wanted_fps)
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
        {
            let merge_res = publish_delta_files_strict(sub_staging.path(), ctx.staging.path());
            drop(sub_staging);
            merge_res?;
            for f in &files {
                ctx.seeded_hashes.insert(f.hash.clone());
            }
            total_bytes = total_bytes.saturating_add(bytes);
        } else {
            drop(sub_staging);
        }
    }
    Ok(total_bytes)
}

fn seed_from_pool(ctx: &mut SeedCtx<'_>) -> Result<u64> {
    if ctx.workspace_members.is_empty() || ctx.wanted_fps.is_empty() {
        return Ok(0);
    }
    let Ok(mut pool) = PoolIndex::load(&ctx.store.root) else {
        return Ok(0);
    };
    let mut excluded_hashes = ctx.existing_hashes.clone();
    excluded_hashes.extend(ctx.seeded_hashes.iter().cloned());
    let mut selected = pack::Archive::new();
    let mut needed = 0u64;
    let mut used_dirs = Vec::new();
    let mut used_hashes = Vec::new();
    let norm_members = hot::normalized_members(ctx.workspace_members);
    for (crate_dir, item) in pool.matching_crates(
        ctx.profile,
        ctx.wanted_fps,
        ctx.toolchain_key,
        ctx.existing_dirs,
        &excluded_hashes,
        &norm_members,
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
        return Ok(0);
    };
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
        )?
    {
        pool.touch(ctx.profile, &used_dirs);
        let _ = pool.save(&ctx.store.root);
        ctx.seeded_hashes.extend(used_hashes);
        Ok(needed)
    } else {
        Ok(0)
    }
}

fn seed_from_packed_siblings(
    ctx: &mut SeedCtx<'_>,
    packed_candidates: Vec<CandidateSlot>,
) -> Result<u64> {
    if ctx.workspace_members.is_empty() || ctx.wanted_fps.is_empty() {
        return Ok(0);
    }
    let mut total_bytes = 0u64;
    for (exact_match, _, _, _, sibling, meta) in packed_candidates {
        if meta.workspace_members.is_empty() {
            continue;
        }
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
        let owned_lock_map = if exact_match {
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
        let src_lock_map = owned_lock_map.as_ref().unwrap_or(ctx.dest_lock_map);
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
                !ctx.existing_hashes.contains(hash)
                    && !ctx.seeded_hashes.contains(hash)
                    && pkg_matches_wanted(src_lock_map, pkg, ctx.wanted_fps)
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
        )? {
            ctx.seeded_hashes.extend(hashes);
            total_bytes = total_bytes.saturating_add(needed);
        }
    }
    Ok(total_bytes)
}

fn collect_seed_candidates(
    req: &SeedRequest<'_>,
    slot_dir: &Path,
) -> Result<(Vec<CandidateSlot>, Vec<CandidateSlot>)> {
    let mut live_candidates = Vec::new();
    let mut packed_candidates = Vec::new();
    for (slot_path, meta) in req.store.inventory_except(Some(slot_dir))? {
        if meta.running
            || crate::store::is_slot_quarantined(&slot_path)
            || is_lock_held(&slot_path.join("lease.lock"))
        {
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
    Ok((live_candidates, packed_candidates))
}

fn publish_new_profile_dir(
    staging: pack::OwnedRestoreStaging,
    dest_target: &Path,
    dest_profile: &Path,
    profile: &str,
    label: &str,
    post_check: Option<&dyn Fn() -> bool>,
) -> Result<bool> {
    if !dest_target.try_exists()? {
        fs::create_dir(dest_target)?;
    }
    ensure_dir(dest_target)?;
    let staging_id = staging.dir_id();
    match pack::publish_entry_noclobber_outcome(
        staging.path(),
        dest_profile,
        &staging_id,
        true,
        false,
    ) {
        Ok(()) => {
            let _ = staging.keep();
            if let Some(check) = post_check
                && !check()
            {
                if crate::fs_util::remove_dir_all_checked(dest_profile, &staging_id).is_err()
                    || !matches!(
                        dest_profile.symlink_metadata(),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    )
                {
                    return Err(SeedRollbackUnsafe(format!(
                        "failed to roll back {label} seed under {}",
                        dest_profile.display()
                    ))
                    .into());
                }
                return Ok(false);
            }
            Ok(true)
        }
        Err(pack::CheckedMoveError::MovedVerifyFailed(err)) => {
            let _ = staging.keep();
            if crate::fs_util::remove_dir_all_checked(dest_profile, &staging_id).is_err()
                || !matches!(
                    dest_profile.symlink_metadata(),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound
                )
            {
                return Err(SeedRollbackUnsafe(format!(
                    "failed to roll back {label} seed under {} after {err}",
                    dest_profile.display()
                ))
                .into());
            }
            crate::fs_util::debug_log(
                "seed",
                format!("skipped {label} seed for `{profile}`: {err}"),
            );
            Ok(false)
        }
        Err(pack::CheckedMoveError::NotMoved(err)) => {
            drop(staging);
            if !matches!(
                dest_profile.symlink_metadata(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound
            ) {
                return Err(SeedRollbackUnsafe(format!(
                    "competing destination appeared at {} while publishing {label} seed: {err}",
                    dest_profile.display()
                ))
                .into());
            }
            crate::fs_util::debug_log(
                "seed",
                format!("skipped {label} seed for `{profile}`: {err}"),
            );
            Ok(false)
        }
    }
}

fn publish_external_staging(
    staging: pack::OwnedRestoreStaging,
    dest_target: &Path,
    dest_profile: &Path,
    profile: &str,
    ext_bytes: u64,
    dest_exists: &mut bool,
) -> Result<u64> {
    if !*dest_exists {
        if publish_new_profile_dir(
            staging,
            dest_target,
            dest_profile,
            profile,
            "external",
            None,
        )? {
            *dest_exists = true;
            return Ok(ext_bytes);
        }
        return Ok(0);
    }
    let res = publish_external_delta_units(staging.path(), dest_profile);
    drop(staging);
    res
}

fn publish_workspace_staging(
    ws_staging: pack::OwnedRestoreStaging,
    ws: crate::workspace_seed::WorkspaceSeedVerification,
    req: &SeedRequest<'_>,
    dest_profile: &Path,
    dest_exists: bool,
) -> Result<u64> {
    #[cfg(test)]
    crate::workspace_seed::before_final_seed_publish_hook(req.dest_project);
    if !ws.revalidate_dest_only(req.dest_project, req.lock_path) {
        drop(ws_staging);
        crate::fs_util::debug_log(
            "seed",
            format!(
                "skipped workspace seed for `{}`: destination changed before publication",
                req.profile
            ),
        );
        return Ok(0);
    }
    let recheck = || ws.revalidate_dest_only(req.dest_project, req.lock_path);
    if !dest_exists {
        if publish_new_profile_dir(
            ws_staging,
            req.dest_target,
            dest_profile,
            req.profile,
            "workspace",
            Some(&recheck),
        )? {
            return Ok(ws.seeded_bytes);
        }
        return Ok(0);
    }
    let merge_res =
        publish_delta_files_strict_with_check(ws_staging.path(), dest_profile, Some(&recheck));
    drop(ws_staging);
    match merge_res {
        Ok(bytes) => Ok(bytes),
        Err(err) if err.is::<SeedRollbackUnsafe>() => Err(err),
        Err(err) => {
            crate::fs_util::debug_log(
                "seed",
                format!("skipped workspace seed for `{}`: {err:#}", req.profile),
            );
            Ok(0)
        }
    }
}

fn try_seed(req: SeedRequest<'_>) -> Result<Option<SeedReport>> {
    if !crate::auto::is_valid_profile_name(req.profile) {
        return Ok(None);
    }
    let slot_dir = req
        .dest_target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing slot dir"))?;
    let dest_profile = req.dest_target.join(req.profile);
    let mut dest_exists = match dest_profile.symlink_metadata() {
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
    let Some(dest_lock_map) = verified_lock_package_map(req.lock_path, req.lock_hash)? else {
        return Ok(None);
    };
    let wanted_fps: HashSet<u64> = dest_lock_map.values().flatten().copied().collect();
    let min_free = req.store.policy.min_free_space.unwrap_or_default();
    let mut staging = pack::staging_dir(slot_dir)?;
    let (live_candidates, packed_candidates) = collect_seed_candidates(&req, slot_dir)?;

    let (ext_res, mut seeded_hashes) = {
        let mut ctx = SeedCtx {
            store: req.store,
            profile: req.profile,
            slot_dir,
            staging: &mut staging,
            min_free,
            wanted_fps: &wanted_fps,
            dest_lock_map: &dest_lock_map,
            workspace_members: req.workspace_members,
            toolchain_key: req.toolchain_key,
            existing_dirs: &existing_dirs,
            existing_hashes: &existing_hashes,
            seeded_hashes: HashSet::new(),
        };
        #[cfg(test)]
        if FAIL_SEED_SLOT_UNSAFE_ONCE.with(|c| c.replace(false)) {
            return Err(SeedRollbackUnsafe("injected unsafe seed rollback".to_owned()).into());
        }
        let ext_res = (|| -> Result<u64> {
            let mut total = seed_from_live_slots(&mut ctx, &live_candidates)?;
            total = total.saturating_add(seed_from_pool(&mut ctx)?);
            total = total.saturating_add(seed_from_packed_siblings(&mut ctx, packed_candidates)?);
            Ok(total)
        })();
        (ext_res, ctx.seeded_hashes)
    };
    let mut staging = Some(staging);
    let ext_bytes = match ext_res {
        Ok(bytes) => bytes,
        Err(err) => {
            if let Some(st) = staging.take() {
                drop(st);
            }
            crate::fs_util::debug_log(
                "seed",
                format!("aborted external seed batch after staging merge error: {err:#}"),
            );
            0
        }
    };
    let ws_staging = pack::staging_dir(slot_dir)?;
    let ws_verification = crate::workspace_seed::seed_unchanged_workspace_crates_verified(
        crate::workspace_seed::WorkspaceSeedRequest {
            profile: req.profile,
            slot_dir,
            staging: ws_staging.path(),
            min_free,
            dest_project: req.dest_project,
            dest_lock_path: req.lock_path,
            dest_lock_hash: req.lock_hash,
            dest_member_info: req.dest_member_info,
            dest_lineage: req.dest_lineage,
            toolchain_key: req.toolchain_key,
            existing_hashes: &existing_hashes,
            seeded_hashes: &mut seeded_hashes,
        },
        &live_candidates,
    );
    if ext_bytes == 0 && ws_verification.is_none() {
        crate::fs_util::debug_log(
            "seed",
            format!("no matching artifacts for `{}`", req.profile),
        );
        return Ok(None);
    }
    let mut published_bytes = 0u64;
    if ext_bytes > 0
        && let Some(st) = staging.take()
    {
        published_bytes = published_bytes.saturating_add(publish_external_staging(
            st,
            req.dest_target,
            &dest_profile,
            req.profile,
            ext_bytes,
            &mut dest_exists,
        )?);
    }
    if let Some(ws) = ws_verification {
        published_bytes = published_bytes.saturating_add(publish_workspace_staging(
            ws_staging,
            ws,
            &req,
            &dest_profile,
            dest_exists,
        )?);
    }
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

pub(crate) fn seed_slot(req: SeedRequest<'_>) -> Result<Option<SeedReport>> {
    match try_seed(req) {
        Ok(report) => Ok(report),
        Err(err) if err.is::<SeedRollbackUnsafe>() => Err(err),
        Err(err) => {
            crate::fs_util::debug_log("seed", format!("seeding failed: {err:#}"));
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests;

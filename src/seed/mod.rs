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

fn entry_has_fingerprint(dst_rel_parent: &Path, kind: &PlannedEntryKind) -> bool {
    if is_fingerprint_rel(dst_rel_parent) {
        return true;
    }
    let is_v2_unit_parent = matches!(
        dst_rel_parent.components().next(),
        Some(std::path::Component::Normal(top)) if top == "build"
    );
    if !is_v2_unit_parent {
        return false;
    }
    match kind {
        PlannedEntryKind::Dir(inv) => {
            inv.dirs.contains_key(Path::new("fingerprint"))
                || inv.files.keys().any(|rel| {
                    matches!(
                        rel.components().next(),
                        Some(std::path::Component::Normal(c)) if c == "fingerprint"
                    )
                })
        }
        PlannedEntryKind::File(_) => false,
    }
}

#[cfg(test)]
type ExtFinalPublishHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
std::thread_local! {
    static FAIL_SEED_SLOT_UNSAFE_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static FAIL_NEXT_EXTERNAL_STAGING_MERGE_ON: std::cell::RefCell<Option<(PathBuf, usize)>> = const { std::cell::RefCell::new(None) };
    static BEFORE_EXT_FINAL_PUBLISH_HOOK: std::cell::RefCell<Option<(PathBuf, ExtFinalPublishHook)>> = const { std::cell::RefCell::new(None) };
    static BEFORE_EXT_UNIT_ENUM_HOOK: std::cell::RefCell<Option<(PathBuf, ExtFinalPublishHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn before_ext_unit_enum_hook(staging: &Path) {
    let hook = BEFORE_EXT_UNIT_ENUM_HOOK.with(|cell| {
        let mut cur = cell.borrow_mut();
        if cur
            .as_ref()
            .is_some_and(|(want, _)| staging.parent() == Some(want.as_path()) || want == staging)
        {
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
fn before_ext_final_publish_hook(slot_dir: &Path, staging: &Path) {
    let hook = BEFORE_EXT_FINAL_PUBLISH_HOOK.with(|cell| {
        let mut cur = cell.borrow_mut();
        if cur.as_ref().is_some_and(|(want, _)| want == slot_dir) {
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
pub(super) fn set_before_ext_final_publish_hook(slot_dir: PathBuf, hook: ExtFinalPublishHook) {
    BEFORE_EXT_FINAL_PUBLISH_HOOK.with(|cell| {
        *cell.borrow_mut() = Some((slot_dir, hook));
    });
}

#[cfg(test)]
pub(crate) fn set_fail_seed_slot_unsafe_once(val: bool) -> bool {
    FAIL_SEED_SLOT_UNSAFE_ONCE.with(|c| c.replace(val))
}

#[cfg(test)]
pub(crate) fn set_fail_external_staging_merge_after(slot_dir: PathBuf, skip_count: usize) {
    FAIL_NEXT_EXTERNAL_STAGING_MERGE_ON.with(|cell| {
        *cell.borrow_mut() = Some((slot_dir, skip_count));
    });
}

#[cfg(test)]
fn take_fail_external_staging_merge(slot_dir: &Path) -> bool {
    FAIL_NEXT_EXTERNAL_STAGING_MERGE_ON.with(|cell| {
        let mut cur = cell.borrow_mut();
        if let Some((want, skip)) = cur.as_mut()
            && want == slot_dir
        {
            if *skip > 0 {
                *skip -= 1;
                return false;
            }
            *cur = None;
            return true;
        }
        false
    })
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
    expected_ext_files: BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>,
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
    collect_live_files, detach_external_links, existing_fingerprint_dirs,
    extract_safe_hash_packages, extract_safe_live_crates, pkg_matches_wanted, project_live_files,
    should_seed_path,
};
#[cfg(test)]
use extract::{extract_safe_hashes_from_entries, path_hash};

#[cfg(test)]
type StrictDeltaPublishHook = Box<dyn FnOnce(&Path, &Path)>;

#[cfg(test)]
std::thread_local! {
    static BEFORE_STRICT_DELTA_PUBLISH_ENTRY_HOOK: std::cell::RefCell<Option<(PathBuf, StrictDeltaPublishHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_before_strict_delta_publish_entry_hook(
    dst: PathBuf,
    hook: StrictDeltaPublishHook,
) {
    BEFORE_STRICT_DELTA_PUBLISH_ENTRY_HOOK.with(|slot| {
        *slot.borrow_mut() = Some((dst, hook));
    });
}

#[cfg(test)]
fn before_strict_delta_publish_entry_hook(src: &Path, dst: &Path) {
    let hook = BEFORE_STRICT_DELTA_PUBLISH_ENTRY_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        if cur.as_ref().is_some_and(|(p, _)| p == dst) {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(src, dst);
    }
}

fn ensure_dst_absent_symlink(dst: &Path) -> Result<()> {
    match dst.symlink_metadata() {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => anyhow::bail!("workspace seed destination collision at {}", dst.display()),
        Err(err) => Err(err.into()),
    }
}

enum PlannedEntryKind {
    File(crate::fs_util::StableFileFingerprint),
    Dir(crate::fs_util::OwnedTreeInventory),
}

impl PlannedEntryKind {
    fn is_dir(&self) -> bool {
        matches!(self, Self::Dir(_))
    }

    fn verify_at(&self, path: &Path, require_single_link: bool) -> Result<()> {
        match self {
            Self::File(expected) => {
                let actual =
                    crate::fs_util::hash_stable_regular_file_checked(path, require_single_link)?;
                anyhow::ensure!(actual == *expected, "file changed at {}", path.display());
            }
            Self::Dir(expected_inv) => {
                let actual =
                    crate::fs_util::snapshot_owned_tree_checked(path, require_single_link)?;
                anyhow::ensure!(
                    actual.root_id == expected_inv.root_id
                        && actual.dirs == expected_inv.dirs
                        && actual.files == expected_inv.files,
                    "directory contents or identity changed at {}",
                    path.display()
                );
            }
        }
        Ok(())
    }
}

struct PlannedDeltaEntry {
    src: PathBuf,
    dst: PathBuf,
    src_rel_parent: PathBuf,
    dst_rel_parent: PathBuf,
    leaf_name: std::ffi::OsString,
    bytes: u64,
    expected_id: crate::scan::Id,
    kind: PlannedEntryKind,
}

fn verify_dir_chain(
    root: &Path,
    root_id: &crate::scan::Id,
    rel: &Path,
    known_ids: &mut BTreeMap<PathBuf, crate::scan::Id>,
) -> Result<crate::scan::Id> {
    let actual_root_id = crate::fs_util::dir_identity(root)?;
    anyhow::ensure!(
        actual_root_id == *root_id,
        "root directory identity changed at {}",
        root.display()
    );
    let mut prefix = PathBuf::new();
    let mut last_id = *root_id;
    for comp in rel.components() {
        let std::path::Component::Normal(name) = comp else {
            anyhow::bail!("unsafe relative path component in {}", rel.display());
        };
        prefix.push(name);
        let cur = root.join(&prefix);
        let actual_id = crate::fs_util::dir_identity(&cur)?;
        match known_ids.get(&prefix) {
            Some(expected) => anyhow::ensure!(
                actual_id == *expected,
                "directory identity changed at {}",
                cur.display()
            ),
            None => {
                known_ids.insert(prefix.clone(), actual_id);
            }
        }
        last_id = actual_id;
    }
    Ok(last_id)
}

fn verify_existing_dir_chain_if_present(
    root: &Path,
    root_id: &crate::scan::Id,
    rel: &Path,
    known_ids: &mut BTreeMap<PathBuf, crate::scan::Id>,
) -> Result<()> {
    let actual_root_id = crate::fs_util::dir_identity(root)?;
    anyhow::ensure!(
        actual_root_id == *root_id,
        "root directory identity changed at {}",
        root.display()
    );
    let mut prefix = PathBuf::new();
    for comp in rel.components() {
        let std::path::Component::Normal(name) = comp else {
            anyhow::bail!("unsafe relative path component in {}", rel.display());
        };
        prefix.push(name);
        let cur = root.join(&prefix);
        match cur.symlink_metadata() {
            Ok(meta) => {
                anyhow::ensure!(
                    crate::fs_util::is_plain_path(&cur, &meta) && meta.is_dir(),
                    "destination ancestor is not a plain directory at {}",
                    cur.display()
                );
                let actual_id = crate::fs_util::dir_identity(&cur)?;
                match known_ids.get(&prefix) {
                    Some(expected) => anyhow::ensure!(
                        actual_id == *expected,
                        "destination ancestor identity changed at {}",
                        cur.display()
                    ),
                    None => {
                        known_ids.insert(prefix.clone(), actual_id);
                    }
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn open_dir_chain_unix(
    root: &Path,
    root_id: &crate::scan::Id,
    rel: &Path,
    known_ids: &mut BTreeMap<PathBuf, crate::scan::Id>,
) -> Result<(fs::File, crate::scan::Id)> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let root_c = crate::fs_util::path_to_cstring(root)?;
    let mut cur_dir = crate::fs_util::open_dir_fd_at(None, &root_c, root_id, root)?;
    let mut last_id = *root_id;
    let mut prefix = PathBuf::new();
    for comp in rel.components() {
        let std::path::Component::Normal(name) = comp else {
            anyhow::bail!("unsafe relative path component in {}", rel.display());
        };
        prefix.push(name);
        let cur = root.join(&prefix);
        let comp_c = crate::fs_util::os_str_to_cstring(name)?;
        if let Some(expected) = known_ids.get(&prefix) {
            cur_dir =
                crate::fs_util::open_dir_fd_at(Some(cur_dir.as_raw_fd()), &comp_c, expected, &cur)?;
            last_id = *expected;
        } else {
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: cur_dir is a live open directory descriptor and comp_c is a valid NUL-terminated component.
            let fd = unsafe { libc::openat(cur_dir.as_raw_fd(), comp_c.as_ptr(), flags) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            // SAFETY: fd was just returned by openat and is owned exclusively by next.
            let next = unsafe { fs::File::from_raw_fd(fd) };
            let meta = next.metadata()?;
            anyhow::ensure!(
                crate::fs_util::is_plain(&meta) && meta.is_dir(),
                "directory type changed at {}",
                cur.display()
            );
            let actual_id = crate::scan::identity_from_file(&cur, &next)?;
            known_ids.insert(prefix.clone(), actual_id);
            cur_dir = next;
            last_id = actual_id;
        }
    }
    Ok((cur_dir, last_id))
}

#[cfg(windows)]
fn pin_dir_chain_windows(
    root: &Path,
    root_id: &crate::scan::Id,
    rel: &Path,
    known_ids: &mut BTreeMap<PathBuf, crate::scan::Id>,
) -> Result<(Vec<fs::File>, crate::scan::Id)> {
    let mut handles = Vec::new();
    handles.push(crate::fs_util::open_pinned_dir_windows(root, root_id)?);
    let mut last_id = *root_id;
    let mut prefix = PathBuf::new();
    for comp in rel.components() {
        let std::path::Component::Normal(name) = comp else {
            anyhow::bail!("unsafe relative path component in {}", rel.display());
        };
        prefix.push(name);
        let cur = root.join(&prefix);
        let meta = cur.symlink_metadata()?;
        anyhow::ensure!(
            crate::fs_util::is_plain_path(&cur, &meta) && meta.is_dir(),
            "directory type changed at {}",
            cur.display()
        );
        let expected_id = if let Some(expected) = known_ids.get(&prefix) {
            *expected
        } else {
            let id = crate::fs_util::dir_identity(&cur)?;
            known_ids.insert(prefix.clone(), id);
            id
        };
        handles.push(crate::fs_util::open_pinned_dir_windows(&cur, &expected_id)?);
        last_id = expected_id;
    }
    Ok((handles, last_id))
}

fn inspect_strict_delta_entry(
    src: &Path,
    rel_entry: &Path,
    observed_files: &mut BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>,
    require_single_link: bool,
) -> Result<(u64, crate::scan::Id, PlannedEntryKind)> {
    let meta = fs::symlink_metadata(src)?;
    anyhow::ensure!(
        crate::fs_util::is_plain_path(src, &meta),
        "workspace seed staging entry is not a plain path: {}",
        src.display()
    );
    if meta.is_dir() {
        let inv = crate::fs_util::snapshot_owned_tree_checked(src, require_single_link)?;
        let id = inv.root_id;
        let mut bytes = 0u64;
        for (sub_rel, fp) in &inv.files {
            bytes = bytes.saturating_add(fp.1);
            observed_files.insert(rel_entry.join(sub_rel), fp.clone());
        }
        Ok((bytes, id, PlannedEntryKind::Dir(inv)))
    } else if meta.is_file() {
        let fp = crate::fs_util::hash_stable_regular_file_checked(src, require_single_link)?;
        let id = fp.0;
        let bytes = fp.1;
        observed_files.insert(rel_entry.to_path_buf(), fp.clone());
        Ok((bytes, id, PlannedEntryKind::File(fp)))
    } else {
        anyhow::bail!(
            "workspace seed staging entry is neither file nor directory: {}",
            src.display()
        );
    }
}

#[cfg(test)]
pub(crate) fn publish_delta_files_strict(staging: &Path, dest_profile: &Path) -> Result<u64> {
    publish_delta_files_strict_verified(staging, dest_profile, None, None, true)
}

pub(crate) fn publish_delta_files_strict_verified(
    staging: &Path,
    dest_profile: &Path,
    expected_files: Option<&BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>>,
    post_publish_check: Option<&dyn Fn() -> bool>,
    require_single_link: bool,
) -> Result<u64> {
    let staging_id = crate::fs_util::dir_identity(staging)?;
    let dest_profile_id = crate::fs_util::dir_identity(dest_profile)?;
    let mut src_ancestors: BTreeMap<PathBuf, crate::scan::Id> = BTreeMap::new();
    let mut dest_ancestors: BTreeMap<PathBuf, crate::scan::Id> = BTreeMap::new();
    let mut observed_files: BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint> =
        BTreeMap::new();
    let mut planned: Vec<PlannedDeltaEntry> = Vec::new();
    let collect_dir = |rel_parent: &Path,
                       src_ancestors: &mut BTreeMap<PathBuf, crate::scan::Id>,
                       dest_ancestors: &mut BTreeMap<PathBuf, crate::scan::Id>,
                       observed_files: &mut BTreeMap<
        PathBuf,
        crate::fs_util::StableFileFingerprint,
    >,
                       planned: &mut Vec<PlannedDeltaEntry>|
     -> Result<()> {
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
        verify_dir_chain(staging, &staging_id, rel_parent, src_ancestors)?;
        verify_existing_dir_chain_if_present(
            dest_profile,
            &dest_profile_id,
            rel_parent,
            dest_ancestors,
        )?;
        let dst_dir = dest_profile.join(rel_parent);
        for entry in fs::read_dir(&src_dir)? {
            let entry = entry?;
            let leaf_name = entry.file_name();
            let rel_entry = rel_parent.join(&leaf_name);
            let src = staging.join(&rel_entry);
            let dst = dst_dir.join(&leaf_name);
            ensure_dst_absent_symlink(&dst)?;
            let (bytes, expected_id, kind) =
                inspect_strict_delta_entry(&src, &rel_entry, observed_files, require_single_link)?;
            planned.push(PlannedDeltaEntry {
                src,
                dst,
                src_rel_parent: rel_parent.to_path_buf(),
                dst_rel_parent: rel_parent.to_path_buf(),
                leaf_name,
                bytes,
                expected_id,
                kind,
            });
        }
        Ok(())
    };
    collect_dir(
        Path::new("deps"),
        &mut src_ancestors,
        &mut dest_ancestors,
        &mut observed_files,
        &mut planned,
    )?;
    collect_dir(
        Path::new(".fingerprint"),
        &mut src_ancestors,
        &mut dest_ancestors,
        &mut observed_files,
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
            verify_dir_chain(staging, &staging_id, Path::new("build"), &mut src_ancestors)?;
            verify_existing_dir_chain_if_present(
                dest_profile,
                &dest_profile_id,
                Path::new("build"),
                &mut dest_ancestors,
            )?;
            for pkg_entry in fs::read_dir(&src_build)? {
                let pkg_entry = pkg_entry?;
                let pkg_name = pkg_entry.file_name();
                let pkg_rel = Path::new("build").join(&pkg_name);
                let pkg_src = staging.join(&pkg_rel);
                let pkg_meta = pkg_src.symlink_metadata()?;
                anyhow::ensure!(
                    crate::fs_util::is_plain_path(&pkg_src, &pkg_meta) && pkg_meta.is_dir(),
                    "unexpected entry in staging build directory: {}",
                    pkg_src.display()
                );
                collect_dir(
                    &pkg_rel,
                    &mut src_ancestors,
                    &mut dest_ancestors,
                    &mut observed_files,
                    &mut planned,
                )?;
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    if let Some(expected_map) = expected_files {
        anyhow::ensure!(
            observed_files == *expected_map,
            "workspace seed staging contents changed before publish"
        );
    }
    planned.sort_by(|a, b| a.dst.cmp(&b.dst));
    let mut created_dirs: Vec<(PathBuf, PathBuf, crate::scan::Id)> = Vec::new();
    let mut moved: Vec<PlannedDeltaEntry> = Vec::new();
    let mut moved_bytes = 0u64;
    let res = (|| -> Result<()> {
        for item in planned {
            verify_dir_chain(
                staging,
                &staging_id,
                &item.src_rel_parent,
                &mut src_ancestors,
            )?;
            verify_existing_dir_chain_if_present(
                dest_profile,
                &dest_profile_id,
                &item.dst_rel_parent,
                &mut dest_ancestors,
            )?;
            let mut prefix = PathBuf::new();
            for comp in item.dst_rel_parent.components() {
                let std::path::Component::Normal(name) = comp else {
                    anyhow::bail!(
                        "unsafe relative path component in {}",
                        item.dst_rel_parent.display()
                    );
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
                        let actual_id = crate::fs_util::dir_identity(&cur)?;
                        match dest_ancestors.get(&prefix) {
                            Some(expected_id) => anyhow::ensure!(
                                actual_id == *expected_id,
                                "destination ancestor identity changed at {}",
                                cur.display()
                            ),
                            None => {
                                dest_ancestors.insert(prefix.clone(), actual_id);
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        match fs::create_dir(&cur) {
                            Ok(()) => {
                                let id = crate::fs_util::dir_identity(&cur)?;
                                dest_ancestors.insert(prefix.clone(), id);
                                created_dirs.push((cur, prefix.clone(), id));
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                let actual_id = crate::fs_util::dir_identity(&cur)?;
                                anyhow::bail!(
                                    "destination ancestor appeared concurrently at {} ({actual_id:?})",
                                    cur.display()
                                );
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            #[cfg(unix)]
            let (src_parent, _) = open_dir_chain_unix(
                staging,
                &staging_id,
                &item.src_rel_parent,
                &mut src_ancestors,
            )?;
            #[cfg(unix)]
            let (dst_parent, _) = open_dir_chain_unix(
                dest_profile,
                &dest_profile_id,
                &item.dst_rel_parent,
                &mut dest_ancestors,
            )?;
            #[cfg(unix)]
            let leaf_c = crate::fs_util::os_str_to_cstring(&item.leaf_name)?;
            #[cfg(windows)]
            let (_src_pins, _) = pin_dir_chain_windows(
                staging,
                &staging_id,
                &item.src_rel_parent,
                &mut src_ancestors,
            )?;
            #[cfg(windows)]
            let (_dst_pins, _) = pin_dir_chain_windows(
                dest_profile,
                &dest_profile_id,
                &item.dst_rel_parent,
                &mut dest_ancestors,
            )?;
            #[cfg(not(any(unix, windows)))]
            verify_dir_chain(
                dest_profile,
                &dest_profile_id,
                &item.dst_rel_parent,
                &mut dest_ancestors,
            )?;
            item.kind.verify_at(&item.src, require_single_link)?;
            ensure_dst_absent_symlink(&item.dst)?;
            #[cfg(test)]
            before_strict_delta_publish_entry_hook(&item.src, &item.dst);
            let is_dir = item.kind.is_dir();
            #[cfg(unix)]
            let outcome = pack::publish_entry_noclobber_at_unix_outcome(
                pack::UnixDirEntry {
                    parent: &src_parent,
                    name: &leaf_c,
                    display: &item.src,
                },
                pack::UnixDirEntry {
                    parent: &dst_parent,
                    name: &leaf_c,
                    display: &item.dst,
                },
                &item.expected_id,
                is_dir,
                require_single_link,
            );
            #[cfg(not(unix))]
            let outcome = pack::publish_entry_noclobber_outcome(
                &item.src,
                &item.dst,
                &item.expected_id,
                is_dir,
                require_single_link,
            );
            let bytes = item.bytes;
            match outcome {
                Ok(()) => {
                    moved.push(item);
                    if let Some(last) = moved.last() {
                        last.kind.verify_at(&last.dst, require_single_link)?;
                    }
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
        for item in &moved {
            verify_dir_chain(
                dest_profile,
                &dest_profile_id,
                &item.dst_rel_parent,
                &mut dest_ancestors,
            )?;
            item.kind.verify_at(&item.dst, require_single_link)?;
        }
        if let Some(check) = post_publish_check {
            anyhow::ensure!(check(), "destination changed during workspace seed publish");
        }
        Ok(())
    })();
    let mut unsafe_fp_rollback = false;
    if res.is_err() {
        let mut fp_items = Vec::new();
        let mut other_items = Vec::new();
        for item in moved.into_iter().rev() {
            if entry_has_fingerprint(&item.dst_rel_parent, &item.kind) {
                fp_items.push(item);
            } else {
                other_items.push(item);
            }
        }
        for item in fp_items.into_iter().chain(other_items) {
            let is_v1_fp = is_fingerprint_rel(&item.dst_rel_parent);
            let is_fp = entry_has_fingerprint(&item.dst_rel_parent, &item.kind);
            #[cfg(unix)]
            let parent_guard = open_dir_chain_unix(
                dest_profile,
                &dest_profile_id,
                &item.dst_rel_parent,
                &mut dest_ancestors,
            );
            #[cfg(windows)]
            let parent_guard = pin_dir_chain_windows(
                dest_profile,
                &dest_profile_id,
                &item.dst_rel_parent,
                &mut dest_ancestors,
            );
            #[cfg(not(any(unix, windows)))]
            let parent_guard = verify_dir_chain(
                dest_profile,
                &dest_profile_id,
                &item.dst_rel_parent,
                &mut dest_ancestors,
            )
            .map(|id| ((), id));
            let Ok((_held, parent_id)) = parent_guard else {
                if is_fp {
                    unsafe_fp_rollback = true;
                }
                continue;
            };
            let rb_ok = match item.kind {
                PlannedEntryKind::Dir(inv) => {
                    match crate::fs_util::remove_owned_files_preserving_unknown(&item.dst, &inv) {
                        Ok(outcome) => {
                            let ok = if is_v1_fp {
                                outcome.all_removed
                            } else if is_fp {
                                outcome.all_fingerprints_removed
                            } else {
                                outcome.all_removed
                            };
                            if !outcome.all_removed {
                                eprintln!(
                                    "dyrust: seed rollback left owned files under {}",
                                    item.dst.display()
                                );
                            }
                            ok
                        }
                        Err(err) => {
                            eprintln!(
                                "dyrust: seed rollback preserved {}: {err:#}",
                                item.dst.display()
                            );
                            false
                        }
                    }
                }
                PlannedEntryKind::File(fp) => {
                    match crate::fs_util::remove_owned_file_checked(
                        &dest_profile.join(&item.dst_rel_parent),
                        &parent_id,
                        &item.leaf_name,
                        &fp,
                    ) {
                        Ok(()) => true,
                        Err(err) => {
                            eprintln!(
                                "dyrust: seed rollback preserved {}: {err:#}",
                                item.dst.display()
                            );
                            false
                        }
                    }
                }
            };
            if !rb_ok && is_fp {
                unsafe_fp_rollback = true;
            }
        }
        for (dir, rel_dir, dir_id) in created_dirs.into_iter().rev() {
            let parent_rel = rel_dir.parent().unwrap_or_else(|| Path::new(""));
            if verify_dir_chain(
                dest_profile,
                &dest_profile_id,
                parent_rel,
                &mut dest_ancestors,
            )
            .is_ok()
            {
                let _ = crate::fs_util::remove_empty_dir_checked(&dir, &dir_id);
            }
        }
    }
    if unsafe_fp_rollback {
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

#[cfg(test)]
pub(crate) fn publish_external_delta_units(staging: &Path, dest_profile: &Path) -> Result<u64> {
    publish_external_delta_units_verified(staging, dest_profile, None)
}

fn expected_file_unit_key(rel: &Path) -> Option<String> {
    let mut comps = rel.components();
    let std::path::Component::Normal(top) = comps.next()? else {
        return None;
    };
    if top == "deps" || top == ".fingerprint" {
        let std::path::Component::Normal(leaf_name) = comps.next()? else {
            return None;
        };
        return Some(external_unit_key(Path::new(top), leaf_name));
    }
    if top == "build" {
        let std::path::Component::Normal(pkg_name) = comps.next()? else {
            return None;
        };
        let std::path::Component::Normal(leaf_name) = comps.next()? else {
            return None;
        };
        let rel_parent = Path::new("build").join(pkg_name);
        return Some(external_unit_key(&rel_parent, leaf_name));
    }
    None
}

fn publish_external_delta_units_verified(
    staging: &Path,
    dest_profile: &Path,
    expected_files: Option<&BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>>,
) -> Result<u64> {
    let expected_by_unit: Option<
        BTreeMap<String, BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>>,
    > = if let Some(all_expected) = expected_files {
        let mut grouped: BTreeMap<
            String,
            BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>,
        > = BTreeMap::new();
        for (rel, fp) in all_expected {
            let key = expected_file_unit_key(rel).ok_or_else(|| {
                anyhow::anyhow!("unexpected external seed path: {}", rel.display())
            })?;
            grouped
                .entry(key)
                .or_default()
                .insert(rel.clone(), fp.clone());
        }
        Some(grouped)
    } else {
        None
    };
    #[cfg(test)]
    before_ext_unit_enum_hook(staging);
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
    if let Some(ref expected_map) = expected_by_unit {
        let observed_keys: std::collections::BTreeSet<&String> = units.keys().collect();
        let expected_keys: std::collections::BTreeSet<&String> = expected_map.keys().collect();
        anyhow::ensure!(
            observed_keys == expected_keys,
            "external seed unit set changed before unit publication"
        );
    }
    if units.is_empty() {
        return Ok(0);
    }
    let temp_parent = staging
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent for seed staging dir"))?;
    let mut moved_bytes = 0u64;
    for (unit_key, items) in units {
        let mut unit_staging = pack::staging_dir(temp_parent)?;
        let move_items_res = (|| -> Result<()> {
            for (rel_parent, leaf_name) in items {
                let rel_item = rel_parent.join(&leaf_name);
                let src = staging.join(&rel_item);
                let dst_parent = unit_staging.path().join(&rel_parent);
                fs::create_dir_all(&dst_parent)?;
                let dst = dst_parent.join(&leaf_name);
                fs::rename(&src, &dst)?;
            }
            Ok(())
        })();
        if let Err(err) = move_items_res {
            pack::cleanup_owned_staging_preserving_unknown(temp_parent, unit_staging);
            return Err(err);
        }
        let unit_inv = match crate::fs_util::snapshot_owned_tree_checked(unit_staging.path(), false)
        {
            Ok(inv) => inv,
            Err(err) => {
                pack::cleanup_owned_staging_preserving_unknown(temp_parent, unit_staging);
                return Err(err);
            }
        };
        let unit_expected = match expected_by_unit
            .as_ref()
            .map(|map| {
                map.get(&unit_key)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("unexpected external seed unit `{unit_key}`"))
            })
            .transpose()
        {
            Ok(expected) => expected,
            Err(err) => {
                pack::cleanup_owned_staging_preserving_unknown(temp_parent, unit_staging);
                return Err(err);
            }
        };
        if let Some(ref expected_files_for_unit) = unit_expected
            && unit_inv.files != *expected_files_for_unit
        {
            let _ = unit_staging.set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                root_id: unit_inv.root_id,
                dirs: unit_inv.dirs,
                files: expected_files_for_unit.clone(),
            });
            pack::cleanup_owned_staging_preserving_unknown(temp_parent, unit_staging);
            anyhow::bail!("external seed unit `{unit_key}` contents changed before publish");
        }
        if let Err(err) = unit_staging.set_owned_inventory(unit_inv) {
            pack::cleanup_owned_staging_preserving_unknown(temp_parent, unit_staging);
            return Err(err);
        }
        let _ = unit_staging.persist_owned_inventory();
        let publish_res = publish_delta_files_strict_verified(
            unit_staging.path(),
            dest_profile,
            unit_expected.as_ref(),
            None,
            false,
        );
        pack::cleanup_owned_staging_preserving_unknown(temp_parent, unit_staging);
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
    expected_ext_files: &mut BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>,
    selected: pack::Archive,
    hot_ctx: Option<pack::HotRestoreCtx<'_>>,
) -> Result<bool> {
    let Ok(mut sub_staging) = pack::staging_dir(slot_dir) else {
        return Ok(false);
    };
    if sub_staging.persist_allowed_archive(&selected).is_err() {
        pack::cleanup_owned_staging_preserving_unknown(slot_dir, sub_staging);
        return Ok(false);
    }
    let selected_expected = selected.clone();
    let mut completed_dirs = BTreeMap::new();
    let mut completed_files = BTreeMap::new();
    if pack::restore_files_with_hot_tracked(
        sub_staging.path(),
        objects,
        selected,
        hot_ctx,
        &mut completed_dirs,
        &mut completed_files,
    )
    .is_err()
    {
        if sub_staging
            .set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                root_id: sub_staging.dir_id(),
                dirs: completed_dirs,
                files: completed_files,
            })
            .is_ok()
        {
            let _ = sub_staging.persist_owned_inventory();
        }
        pack::cleanup_owned_staging_preserving_unknown(slot_dir, sub_staging);
        return Ok(false);
    }
    if pack::verify_staged_archive_against_entries(&mut sub_staging, &selected_expected).is_err() {
        if sub_staging
            .set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                root_id: sub_staging.dir_id(),
                dirs: completed_dirs,
                files: completed_files,
            })
            .is_ok()
        {
            let _ = sub_staging.persist_owned_inventory();
        }
        pack::cleanup_owned_staging_preserving_unknown(slot_dir, sub_staging);
        return Ok(false);
    }
    let _ = sub_staging.persist_owned_inventory();
    let donor_expected = sub_staging.owned_inventory().files.clone();
    #[cfg(test)]
    if take_fail_external_staging_merge(slot_dir) {
        pack::cleanup_owned_staging_preserving_unknown(slot_dir, sub_staging);
        anyhow::bail!("injected external staging merge failure");
    }
    let merge_res = publish_delta_files_strict_verified(
        sub_staging.path(),
        staging.path(),
        Some(&donor_expected),
        None,
        false,
    );
    pack::cleanup_owned_staging_preserving_unknown(slot_dir, sub_staging);
    merge_res?;
    expected_ext_files.extend(donor_expected);
    let cur_inv = crate::fs_util::snapshot_owned_tree_checked(staging.path(), false)?;
    if cur_inv.files != *expected_ext_files {
        let _ = staging.set_owned_inventory(crate::fs_util::OwnedTreeInventory {
            root_id: cur_inv.root_id,
            dirs: cur_inv.dirs,
            files: expected_ext_files.clone(),
        });
        anyhow::bail!("external staging contents diverged after merge");
    }
    staging.set_owned_inventory(cur_inv)?;
    let _ = staging.persist_owned_inventory();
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
        let Ok(mut sub_staging) = pack::staging_dir(ctx.slot_dir) else {
            continue;
        };
        let mut completed_dirs = BTreeMap::new();
        let mut completed_files = BTreeMap::new();
        if let Ok((count, bytes)) = project_live_files(
            sub_staging.path(),
            &files,
            &members,
            &mut completed_dirs,
            &mut completed_files,
        ) && count > 0
        {
            let Ok(sub_inv) =
                crate::fs_util::snapshot_owned_tree_checked(sub_staging.path(), false)
            else {
                if sub_staging
                    .set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                        root_id: sub_staging.dir_id(),
                        dirs: completed_dirs,
                        files: completed_files,
                    })
                    .is_ok()
                {
                    let _ = sub_staging.persist_owned_inventory();
                }
                pack::cleanup_owned_staging_preserving_unknown(ctx.slot_dir, sub_staging);
                continue;
            };
            if sub_inv.files != completed_files || sub_staging.set_owned_inventory(sub_inv).is_err()
            {
                if sub_staging
                    .set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                        root_id: sub_staging.dir_id(),
                        dirs: completed_dirs,
                        files: completed_files,
                    })
                    .is_ok()
                {
                    let _ = sub_staging.persist_owned_inventory();
                }
                pack::cleanup_owned_staging_preserving_unknown(ctx.slot_dir, sub_staging);
                continue;
            }
            let _ = sub_staging.persist_owned_inventory();
            #[cfg(test)]
            if take_fail_external_staging_merge(ctx.slot_dir) {
                pack::cleanup_owned_staging_preserving_unknown(ctx.slot_dir, sub_staging);
                anyhow::bail!("injected external staging merge failure");
            }
            let merge_res = publish_delta_files_strict_verified(
                sub_staging.path(),
                ctx.staging.path(),
                Some(&completed_files),
                None,
                false,
            );
            pack::cleanup_owned_staging_preserving_unknown(ctx.slot_dir, sub_staging);
            merge_res?;
            ctx.expected_ext_files.extend(completed_files);
            let cur_inv = crate::fs_util::snapshot_owned_tree_checked(ctx.staging.path(), false)?;
            if cur_inv.files != ctx.expected_ext_files {
                let _ = ctx
                    .staging
                    .set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                        root_id: cur_inv.root_id,
                        dirs: cur_inv.dirs,
                        files: ctx.expected_ext_files.clone(),
                    });
                anyhow::bail!("external staging contents diverged after merge");
            }
            ctx.staging.set_owned_inventory(cur_inv)?;
            let _ = ctx.staging.persist_owned_inventory();
            for f in &files {
                ctx.seeded_hashes.insert(f.hash.clone());
            }
            total_bytes = total_bytes.saturating_add(bytes);
        } else {
            let _ = sub_staging.set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                root_id: sub_staging.dir_id(),
                dirs: completed_dirs,
                files: completed_files,
            });
            pack::cleanup_owned_staging_preserving_unknown(ctx.slot_dir, sub_staging);
        }
    }
    Ok(total_bytes)
}

fn seed_from_pool(ctx: &mut SeedCtx<'_>) -> Result<u64> {
    if ctx.wanted_fps.is_empty() {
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
        return Ok(0);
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
            &mut ctx.expected_ext_files,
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
            &mut ctx.expected_ext_files,
            selected,
            Some(hot_ctx),
        )? {
            ctx.seeded_hashes.extend(hashes);
            total_bytes = total_bytes.saturating_add(needed);
        }
    }
    Ok(total_bytes)
}

fn cleanup_ext_staging_preserving_unknown(slot_dir: &Path, staging: pack::OwnedRestoreStaging) {
    pack::cleanup_owned_staging_preserving_unknown(slot_dir, staging);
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
    let mut staging = pack::staging_dir(slot_dir)?;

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

    let (ext_res, expected_ext_files, mut seeded_hashes) = {
        let mut ctx = SeedCtx {
            store: req.store,
            profile: req.profile,
            slot_dir,
            staging: &mut staging,
            expected_ext_files: BTreeMap::new(),
            min_free,
            wanted_fps: &wanted_fps,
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
        (ext_res, ctx.expected_ext_files, ctx.seeded_hashes)
    };
    let mut staging = Some(staging);
    let mut ext_bytes = match ext_res {
        Ok(bytes) => bytes,
        Err(err) => {
            if let Some(st) = staging.take() {
                cleanup_ext_staging_preserving_unknown(slot_dir, st);
            }
            crate::fs_util::debug_log(
                "seed",
                format!("aborted external seed batch after staging merge error: {err:#}"),
            );
            0
        }
    };
    let mut ws_staging = pack::staging_dir(slot_dir)?;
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

    let mut dest_exists = dest_exists;
    let mut published_bytes = 0u64;
    if ext_bytes > 0
        && let Some(mut st) = staging.take()
    {
        #[cfg(test)]
        before_ext_final_publish_hook(slot_dir, st.path());
        let ext_inv = match crate::fs_util::snapshot_owned_tree_checked(st.path(), false) {
            Ok(inv) if inv.files == expected_ext_files => Some(inv),
            _ => None,
        };
        if let Some(ext_inv) = ext_inv {
            st.set_owned_inventory(ext_inv.clone())?;
            let _ = st.persist_owned_inventory();
            if !dest_exists {
                if !req.dest_target.try_exists()? {
                    fs::create_dir(req.dest_target)?;
                }
                ensure_dir(req.dest_target)?;
                match pack::publish_entry_noclobber_outcome(
                    st.path(),
                    &dest_profile,
                    &ext_inv.root_id,
                    true,
                    false,
                ) {
                    Ok(()) => {
                        let _ = st.keep();
                        let ok = crate::fs_util::snapshot_owned_tree_checked(&dest_profile, false)
                            .is_ok_and(|cur| {
                                cur.root_id == ext_inv.root_id
                                    && cur.dirs == ext_inv.dirs
                                    && cur.files == ext_inv.files
                            });
                        if ok {
                            dest_exists = true;
                            published_bytes = published_bytes.saturating_add(ext_bytes);
                        } else {
                            match crate::fs_util::remove_owned_files_preserving_unknown(
                                &dest_profile,
                                &ext_inv,
                            ) {
                                Ok(outcome)
                                    if outcome.all_removed
                                        && matches!(
                                            dest_profile.symlink_metadata(),
                                            Err(e) if e.kind() == std::io::ErrorKind::NotFound
                                        ) =>
                                {
                                    return Ok(None);
                                }
                                Ok(_) => {
                                    return Err(SeedRollbackUnsafe(format!(
                                        "failed to roll back external seed under {}",
                                        dest_profile.display()
                                    ))
                                    .into());
                                }
                                Err(err) => {
                                    return Err(SeedRollbackUnsafe(format!(
                                        "failed to roll back external seed under {}: {err:#}",
                                        dest_profile.display()
                                    ))
                                    .into());
                                }
                            }
                        }
                    }
                    Err(pack::CheckedMoveError::MovedVerifyFailed(err)) => {
                        let _ = st.keep();
                        match crate::fs_util::remove_owned_files_preserving_unknown(
                            &dest_profile,
                            &ext_inv,
                        ) {
                            Ok(outcome)
                                if outcome.all_removed
                                    && matches!(
                                        dest_profile.symlink_metadata(),
                                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                                    ) =>
                            {
                                crate::fs_util::debug_log(
                                    "seed",
                                    format!("skipped external seed for `{}`: {err}", req.profile),
                                );
                                return Ok(None);
                            }
                            Ok(_) => {
                                return Err(SeedRollbackUnsafe(format!(
                                    "failed to roll back external seed under {} after {err}",
                                    dest_profile.display()
                                ))
                                .into());
                            }
                            Err(rb_err) => {
                                return Err(SeedRollbackUnsafe(format!(
                                    "failed to roll back external seed under {} after {err}: {rb_err:#}",
                                    dest_profile.display()
                                ))
                                .into());
                            }
                        }
                    }
                    Err(pack::CheckedMoveError::NotMoved(err)) => {
                        cleanup_ext_staging_preserving_unknown(slot_dir, st);
                        if !matches!(
                            dest_profile.symlink_metadata(),
                            Err(e) if e.kind() == std::io::ErrorKind::NotFound
                        ) {
                            return Err(SeedRollbackUnsafe(format!(
                                "competing destination appeared at {} while publishing external seed: {err}",
                                dest_profile.display()
                            ))
                            .into());
                        }
                        crate::fs_util::debug_log(
                            "seed",
                            format!("skipped external seed for `{}`: {err}", req.profile),
                        );
                    }
                }
            } else {
                match publish_external_delta_units_verified(
                    st.path(),
                    &dest_profile,
                    Some(&expected_ext_files),
                ) {
                    Ok(bytes) => {
                        published_bytes = published_bytes.saturating_add(bytes);
                        cleanup_ext_staging_preserving_unknown(slot_dir, st);
                    }
                    Err(err) => {
                        cleanup_ext_staging_preserving_unknown(slot_dir, st);
                        return Err(err);
                    }
                }
            }
        } else {
            cleanup_ext_staging_preserving_unknown(slot_dir, st);
            crate::fs_util::debug_log(
                "seed",
                format!(
                    "skipped external seed for `{}`: staging contents changed before publish",
                    req.profile
                ),
            );
            ext_bytes = 0;
        }
    }
    if ext_bytes == 0 && ws_verification.is_none() {
        return Ok(None);
    }
    if let Some(ws) = ws_verification {
        #[cfg(test)]
        crate::workspace_seed::before_final_seed_publish_hook(req.dest_project);
        let expected_fps = ws.expected_file_fingerprints()?;
        if let Ok(ws_inv) = crate::fs_util::snapshot_owned_tree_checked(ws_staging.path(), true)
            && ws_inv.files == expected_fps
        {
            ws_staging.set_owned_inventory(ws_inv.clone())?;
            let _ = ws_staging.persist_owned_inventory();
            if ws.revalidate_dest_only(req.dest_project, req.lock_path) {
                let ws_staging_id = ws_staging.dir_id();
                if !dest_exists {
                    if !req.dest_target.try_exists()? {
                        fs::create_dir(req.dest_target)?;
                    }
                    ensure_dir(req.dest_target)?;
                    match pack::publish_entry_noclobber_outcome(
                        ws_staging.path(),
                        &dest_profile,
                        &ws_staging_id,
                        true,
                        true,
                    ) {
                        Ok(()) => {
                            let published_ok =
                                crate::fs_util::snapshot_owned_tree_checked(&dest_profile, true)
                                    .is_ok_and(|cur| {
                                        cur.root_id == ws_inv.root_id
                                            && cur.dirs == ws_inv.dirs
                                            && cur.files == ws_inv.files
                                    })
                                    && ws.revalidate_dest_only(req.dest_project, req.lock_path);
                            let _ = ws_staging.keep();
                            if published_ok {
                                published_bytes = published_bytes.saturating_add(ws.seeded_bytes);
                            } else {
                                match crate::fs_util::remove_owned_files_preserving_unknown(
                                    &dest_profile,
                                    &ws_inv,
                                ) {
                                    Ok(outcome)
                                        if outcome.all_removed
                                            && matches!(
                                                dest_profile.symlink_metadata(),
                                                Err(e) if e.kind() == std::io::ErrorKind::NotFound
                                            ) => {}
                                    Ok(_) => {
                                        return Err(SeedRollbackUnsafe(format!(
                                            "failed to invalidate workspace seed under {}",
                                            dest_profile.display()
                                        ))
                                        .into());
                                    }
                                    Err(rb_err) => {
                                        return Err(SeedRollbackUnsafe(format!(
                                            "failed to invalidate workspace seed under {}: {rb_err:#}",
                                            dest_profile.display()
                                        ))
                                        .into());
                                    }
                                }
                            }
                        }
                        Err(pack::CheckedMoveError::MovedVerifyFailed(err)) => {
                            let _ = ws_staging.keep();
                            match crate::fs_util::remove_owned_files_preserving_unknown(
                                &dest_profile,
                                &ws_inv,
                            ) {
                                Ok(outcome)
                                    if outcome.all_removed
                                        && matches!(
                                            dest_profile.symlink_metadata(),
                                            Err(e) if e.kind() == std::io::ErrorKind::NotFound
                                        ) =>
                                {
                                    crate::fs_util::debug_log(
                                        "seed",
                                        format!(
                                            "skipped workspace seed for `{}`: {err}",
                                            req.profile
                                        ),
                                    );
                                }
                                Ok(_) => {
                                    return Err(SeedRollbackUnsafe(format!(
                                        "failed to invalidate workspace seed under {} after {err}",
                                        dest_profile.display()
                                    ))
                                    .into());
                                }
                                Err(rb_err) => {
                                    return Err(SeedRollbackUnsafe(format!(
                                        "failed to invalidate workspace seed under {} after {err}: {rb_err:#}",
                                        dest_profile.display()
                                    ))
                                    .into());
                                }
                            }
                        }
                        Err(pack::CheckedMoveError::NotMoved(err)) => {
                            pack::cleanup_owned_staging_preserving_unknown(slot_dir, ws_staging);
                            if !matches!(
                                dest_profile.symlink_metadata(),
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound
                            ) {
                                return Err(SeedRollbackUnsafe(format!(
                                    "competing destination appeared at {} while publishing workspace seed: {err}",
                                    dest_profile.display()
                                ))
                                .into());
                            }
                            crate::fs_util::debug_log(
                                "seed",
                                format!("skipped workspace seed for `{}`: {err}", req.profile),
                            );
                        }
                    }
                } else {
                    let recheck = || ws.revalidate_dest_only(req.dest_project, req.lock_path);
                    let merge_res = publish_delta_files_strict_verified(
                        ws_staging.path(),
                        &dest_profile,
                        Some(&expected_fps),
                        Some(&recheck),
                        true,
                    );
                    pack::cleanup_owned_staging_preserving_unknown(slot_dir, ws_staging);
                    match merge_res {
                        Ok(bytes) => published_bytes = published_bytes.saturating_add(bytes),
                        Err(err) if err.is::<SeedRollbackUnsafe>() => return Err(err),
                        Err(err) => {
                            crate::fs_util::debug_log(
                                "seed",
                                format!("skipped workspace seed for `{}`: {err:#}", req.profile),
                            );
                        }
                    }
                }
            } else {
                pack::cleanup_owned_staging_preserving_unknown(slot_dir, ws_staging);
                crate::fs_util::debug_log(
                    "seed",
                    format!(
                        "skipped workspace seed for `{}`: destination changed before publication",
                        req.profile
                    ),
                );
            }
        } else {
            pack::cleanup_owned_staging_preserving_unknown(slot_dir, ws_staging);
            crate::fs_util::debug_log(
                "seed",
                format!(
                    "skipped workspace seed for `{}`: destination changed before publication",
                    req.profile
                ),
            );
        }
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

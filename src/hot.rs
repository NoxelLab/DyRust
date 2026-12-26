use crate::{
    blob,
    fs_util::{
        ensure_dir_create, file_disk_bytes, file_link_count, is_plain_path, open_regular_read,
        set_file_metadata_no_write, try_open_lock_exclusive, try_reflink, valid_key,
    },
    layout, os_compress, pack, scan,
};
use anyhow::Result;
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    fs, io,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(crate) const HOT_MIN_FILE_BYTES: u64 = 64 * 1024;
const HOT_TEMP: &str = ".dyrust-hot-";
const HOT_CMP_TEMP: &str = ".dyrust-hot-cmp-";
const APFS_TEMP: &str = ".dyrust-apfs-";
static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn is_immutable_artifact_ext(file: &str) -> bool {
    [".rlib", ".rmeta", ".so", ".dylib", ".dll", ".a", ".lib"]
        .iter()
        .any(|ext| file.ends_with(ext))
}

pub(crate) fn is_hardlink_safe_artifact(rel: &str, workspace_members: &HashSet<String>) -> bool {
    (rel.ends_with(".rlib") || rel.ends_with(".rmeta"))
        && is_immutable_dep_artifact(rel, workspace_members)
}

fn crate_stem(file: &str) -> &str {
    let stem = file.split('.').next().unwrap_or(file);
    let stem = if file.ends_with(".rlib")
        || file.ends_with(".rmeta")
        || file.ends_with(".so")
        || file.ends_with(".dylib")
        || file.ends_with(".a")
    {
        stem.strip_prefix("lib").unwrap_or(stem)
    } else {
        stem
    };
    layout::strip_hex_suffix(stem)
}

pub(crate) fn is_immutable_dep_artifact(rel: &str, workspace_members: &HashSet<String>) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let (pkg, file) = match parts.as_slice() {
        ["deps", file] => (crate_stem(file), *file),
        ["build", pkg, hash, "out", file] if layout::is_unit_hash(hash) => (*pkg, *file),
        _ => return false,
    };
    if !is_immutable_artifact_ext(file) || layout::file_hash(file).is_none() {
        return false;
    }
    let norm = pkg.replace('-', "_");
    !workspace_members.contains(&norm)
}

pub(crate) fn normalized_members(members: &HashSet<String>) -> HashSet<String> {
    members.iter().map(|m| m.replace('-', "_")).collect()
}

pub(crate) fn cleanup_temps(hot_dir: &Path) -> Result<()> {
    if !hot_dir.try_exists()? {
        return Ok(());
    }
    for entry in fs::read_dir(hot_dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(|s| s.starts_with(HOT_TEMP) || s.starts_with(APFS_TEMP))
        {
            let path = entry.path();
            if let Ok(meta) = path.symlink_metadata()
                && is_plain_path(&path, &meta)
                && meta.is_file()
            {
                let _ = fs::remove_file(path);
            }
        }
    }
    Ok(())
}

pub(crate) fn size_pair(hot_dir: &Path) -> Result<(u64, u64)> {
    if !hot_dir.try_exists()? {
        return Ok((0, 0));
    }
    let mut logical = 0u64;
    let mut disk = 0u64;
    for entry in fs::read_dir(hot_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(valid_key) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if !is_plain_path(&path, &meta) || !meta.is_file() {
            continue;
        }
        logical = logical.saturating_add(meta.len());
        disk = disk.saturating_add(file_disk_bytes(&path, &meta));
    }
    Ok((logical, disk))
}

pub(crate) struct HotRestoreReq<'a> {
    pub hot_dir: &'a Path,
    pub objects_dir: &'a Path,
    pub hash: &'a str,
    pub size: u64,
    pub mtime: Duration,
    #[cfg(unix)]
    pub mode: u32,
    pub dest: &'a Path,
    pub allow_hardlink: bool,
}

pub(crate) fn try_restore_from_hot(req: HotRestoreReq<'_>) -> Result<bool> {
    let HotRestoreReq {
        hot_dir,
        objects_dir,
        hash,
        size,
        mtime,
        #[cfg(unix)]
        mode,
        dest,
        allow_hardlink,
    } = req;
    if !valid_key(hash) || size < HOT_MIN_FILE_BYTES {
        return Ok(false);
    }
    let Some(target_mtime) = UNIX_EPOCH.checked_add(mtime) else {
        return Ok(false);
    };
    let hot_path = hot_dir.join(hash);
    let Ok(meta) = hot_path.symlink_metadata() else {
        return Ok(false);
    };
    if !is_plain_path(&hot_path, &meta) || !meta.is_file() || meta.len() != size {
        return Ok(false);
    }
    if blob::quick_verify_sized(objects_dir, hash, size).is_err() {
        return Ok(false);
    }
    match try_reflink(&hot_path, dest) {
        Ok(true) => {
            if set_file_metadata_no_write(
                dest,
                target_mtime,
                #[cfg(unix)]
                mode,
            )
            .is_err()
            {
                let _ = fs::remove_file(dest);
                return Ok(false);
            }
            return Ok(true);
        }
        Ok(false) => {}
        Err(err)
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists) =>
        {
            return Err(err);
        }
        Err(_) => return Ok(false),
    }
    if !allow_hardlink {
        return Ok(false);
    }
    let Ok(actual_mtime) = meta.modified() else {
        return Ok(false);
    };
    if actual_mtime != target_mtime {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o777 != mode & 0o777 {
            return Ok(false);
        }
    }
    match fs::hard_link(&hot_path, dest) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(e.into()),
        Err(_) => Ok(false),
    }
}

pub(crate) fn promote_to_hot(
    hot_dir: &Path,
    hash: &str,
    src: &Path,
    backend: os_compress::CompressionBackend,
    allow_hardlink: bool,
) {
    if !valid_key(hash) {
        return;
    }
    if ensure_dir_create(hot_dir).is_err() {
        return;
    }
    let dest = hot_dir.join(hash);
    if dest.symlink_metadata().is_ok() {
        return;
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = hot_dir.join(format!("{HOT_TEMP}{}-{seq}", std::process::id()));
    let cloned = try_reflink(src, &tmp).unwrap_or(false);
    if !cloned && (!allow_hardlink || fs::hard_link(src, &tmp).is_err()) {
        return;
    }
    if cloned && backend.is_supported() {
        let _ = os_compress::compress_file_in_place(&tmp, backend);
    }
    let _ = fs::hard_link(&tmp, &dest);
    let _ = fs::remove_file(&tmp);
}

fn is_transient_fs_err(err: &io::Error) -> bool {
    let by_kind = matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied | io::ErrorKind::StorageFull
    );
    #[cfg(windows)]
    {
        by_kind || matches!(err.raw_os_error(), Some(5 | 32 | 33 | 112))
    }
    #[cfg(unix)]
    {
        by_kind || matches!(err.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
    }
    #[cfg(not(any(windows, unix)))]
    {
        by_kind
    }
}

pub(crate) fn compress_idle_entries(
    hot_dir: &Path,
    objects_dir: &Path,
    lock_path: &Path,
    store_lock_path: &Path,
    backend: os_compress::CompressionBackend,
) -> Result<os_compress::InPlaceCompressStats> {
    if !backend.is_supported() || !hot_dir.try_exists()? {
        return Ok(os_compress::InPlaceCompressStats::default());
    }
    let Some(_guard) = try_open_lock_exclusive(lock_path)? else {
        return Ok(os_compress::InPlaceCompressStats::default());
    };
    let mut keys: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(hot_dir)? {
        let entry = entry?;
        if entry.file_name().to_str().is_some_and(valid_key) {
            keys.push(entry.path());
        }
    }
    let files_scanned = keys.len();
    let files_compressed = AtomicUsize::new(0);
    let before_disk_total = AtomicU64::new(0);
    let after_disk_total = AtomicU64::new(0);
    let jobs = pack::jobs().min(4);
    pack::parallel(&mut keys, jobs, |path| {
        let Some(key) = path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| valid_key(s))
        else {
            return Ok(());
        };
        if !objects_dir.join(key).try_exists().unwrap_or(false) {
            return Ok(());
        }
        let Ok(meta) = path.symlink_metadata() else {
            return Ok(());
        };
        if !is_plain_path(path, &meta) || !meta.is_file() || meta.len() < 4096 {
            return Ok(());
        }
        if os_compress::is_already_compressed(path, &meta, backend) {
            return Ok(());
        }
        let mut opened = match open_regular_read(path) {
            Ok(f) => f,
            Err(_) => return Ok(()),
        };
        if !file_link_count(&opened).is_ok_and(|n| n == 1) {
            return Ok(());
        }
        let opened_meta = match opened.metadata() {
            Ok(m) => m,
            Err(err) if is_transient_fs_err(&err) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let id = match scan::identity(path, &opened_meta) {
            Ok(id) => id,
            Err(err) if is_transient_fs_err(&err) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let need_space = opened_meta.len().saturating_mul(2).saturating_add(32 << 20);
        if crate::fs_util::available_space(hot_dir).is_ok_and(|free| free < need_space) {
            return Ok(());
        }
        let mtime = opened_meta.modified().ok();
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            opened_meta.permissions().mode() & 0o777
        };
        let before_disk = file_disk_bytes(path, &opened_meta);
        let mut tmp = match tempfile::Builder::new()
            .prefix(HOT_CMP_TEMP)
            .rand_bytes(10)
            .tempfile_in(hot_dir)
        {
            Ok(t) => t,
            Err(err) if is_transient_fs_err(&err) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        match io::copy(&mut opened, tmp.as_file_mut()) {
            Ok(_) => {}
            Err(err) if is_transient_fs_err(&err) => return Ok(()),
            Err(err) => return Err(err.into()),
        }
        drop(opened);
        let tmp_path = tmp.into_temp_path();
        if !os_compress::compress_file_in_place(&tmp_path, backend).unwrap_or(false) {
            return Ok(());
        }
        let Ok(after_meta) = tmp_path.symlink_metadata() else {
            return Ok(());
        };
        let after_disk = file_disk_bytes(&tmp_path, &after_meta);
        if after_disk >= before_disk {
            return Ok(());
        }
        if let Some(t) = mtime {
            if set_file_metadata_no_write(
                &tmp_path,
                t,
                #[cfg(unix)]
                mode,
            )
            .is_err()
            {
                return Ok(());
            }
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)).is_err() {
                    return Ok(());
                }
            }
        }
        let _store_guard = crate::fs_util::open_lock(store_lock_path)?;
        if !objects_dir.join(key).try_exists().unwrap_or(false) {
            return Ok(());
        }
        let cur_ok = match open_regular_read(path) {
            Ok(cur) => {
                cur.metadata()
                    .ok()
                    .and_then(|m| scan::identity(path, &m).ok())
                    .as_ref()
                    == Some(&id)
                    && file_link_count(&cur).is_ok_and(|n| n == 1)
            }
            Err(_) => false,
        };
        if !cur_ok {
            return Ok(());
        }
        match tmp_path.persist(path) {
            Ok(_) => {
                files_compressed.fetch_add(1, Ordering::Relaxed);
                before_disk_total.fetch_add(before_disk, Ordering::Relaxed);
                after_disk_total.fetch_add(after_disk, Ordering::Relaxed);
            }
            Err(err) if is_transient_fs_err(&err.error) => {}
            Err(err) => return Err(err.error.into()),
        }
        Ok(())
    })?;
    Ok(os_compress::InPlaceCompressStats {
        files_scanned,
        files_compressed: files_compressed.into_inner(),
        skipped_external_links: 0,
        before_disk_bytes: before_disk_total.into_inner(),
        after_disk_bytes: after_disk_total.into_inner(),
    })
}

pub(crate) fn enforce_budget(
    hot_dir: &Path,
    live_refs: &HashSet<String>,
    max_disk_bytes: u64,
    apply: bool,
    mut live_inode_refs: Option<&mut HashMap<crate::scan::Id, (u64, usize)>>,
    plans: &mut Vec<Value>,
) -> Result<u64> {
    if !hot_dir.try_exists()? {
        return Ok(0);
    }
    let mut reclaimed = 0u64;
    let mut retained: Vec<(SystemTime, (std::path::PathBuf, u64))> = Vec::new();
    let mut total_disk = 0u64;
    let mut account_evict = |path: &Path, meta: Option<&fs::Metadata>, disk: u64| {
        if let Some(inode_refs) = live_inode_refs.as_deref_mut() {
            if let Some(meta) = meta
                && let Ok(id) = crate::scan::identity(path, meta)
                && let Some((len, count)) = inode_refs.get_mut(&id)
                && *count > 0
            {
                *count -= 1;
                if *count == 0 {
                    reclaimed = reclaimed.saturating_add(*len);
                }
            }
        } else {
            reclaimed = reclaimed.saturating_add(disk);
        }
    };
    for entry in fs::read_dir(hot_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(key) = name.to_str() else {
            continue;
        };
        if !valid_key(key) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if !is_plain_path(&path, &meta) || !meta.is_file() {
            continue;
        }
        let disk = file_disk_bytes(&path, &meta);
        if max_disk_bytes == 0 || !live_refs.contains(key) {
            plans.push(json!({
                "action": "evict_hot",
                "path": path,
                "bytes": disk,
            }));
            account_evict(&path, Some(&meta), disk);
            if apply {
                let _ = fs::remove_file(&path);
            }
        } else {
            total_disk = total_disk.saturating_add(disk);
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            retained.push((mtime, (path, disk)));
        }
    }
    if max_disk_bytes > 0 && total_disk > max_disk_bytes {
        retained.sort_by_key(|(t, _)| *t);
        for (_, (path, disk)) in retained {
            if total_disk <= max_disk_bytes {
                break;
            }
            let meta = path.symlink_metadata().ok();
            plans.push(json!({
                "action": "evict_hot",
                "path": path,
                "bytes": disk,
            }));
            account_evict(&path, meta.as_ref(), disk);
            if apply {
                let _ = fs::remove_file(&path);
            }
            total_disk = total_disk.saturating_sub(disk);
        }
    }
    Ok(reclaimed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn immutable_dep_filter_skips_workspace_members_and_non_artifacts() {
        let members = normalized_members(&["my-app".to_owned()].into_iter().collect());
        assert!(is_immutable_dep_artifact(
            "deps/libserde-0123456789abcdef.rlib",
            &members
        ));
        assert!(is_immutable_dep_artifact(
            "build/serde/0123456789abcdef/out/libserde-0123456789abcdef.rmeta",
            &members
        ));
        assert!(!is_immutable_dep_artifact(
            "deps/libmy_app-0123456789abcdef.rlib",
            &members
        ));
        assert!(!is_immutable_dep_artifact(
            "build/my-app/0123456789abcdef/out/libmy_app-0123456789abcdef.rlib",
            &members
        ));
        assert!(!is_immutable_dep_artifact(
            "deps/serde-0123456789abcdef.d",
            &members
        ));
        assert!(!is_immutable_dep_artifact(
            "incremental/serde-0123456789abcdef/state.bin",
            &members
        ));
    }

    #[test]
    fn hot_restore_checks_mtime_and_object_integrity_and_enforces_budget() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let objects = temp.path().join("objects");
        let hot = temp.path().join("hot");
        let src = temp.path().join("src.rlib");
        fs::create_dir(&objects)?;
        fs::create_dir(&hot)?;
        let data = vec![0x33u8; 128 * 1024];
        fs::write(&src, &data)?;
        let mtime = Duration::from_secs(1_700_000_000);
        let stamp = UNIX_EPOCH + mtime;
        fs::File::options()
            .write(true)
            .open(&src)?
            .set_modified(stamp)?;
        let hash = blob::store(&objects, &src)?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(&src)?.permissions().mode() & 0o777
        };
        promote_to_hot(
            &hot,
            &hash,
            &src,
            os_compress::CompressionBackend::None,
            true,
        );

        let dst_ok = temp.path().join("dst_ok.rlib");
        assert!(try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot,
            objects_dir: &objects,
            hash: &hash,
            size: data.len() as u64,
            mtime,
            #[cfg(unix)]
            mode,
            dest: &dst_ok,
            allow_hardlink: true,
        })?);
        assert_eq!(fs::read(&dst_ok)?, data);

        let dst_mismatch = temp.path().join("dst_mismatch.rlib");
        let hit = try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot,
            objects_dir: &objects,
            hash: &hash,
            size: data.len() as u64,
            mtime: mtime + Duration::from_secs(5),
            #[cfg(unix)]
            mode,
            dest: &dst_mismatch,
            allow_hardlink: true,
        })?;
        #[cfg(windows)]
        assert!(!hit);
        #[cfg(not(windows))]
        if hit {
            assert_eq!(
                fs::metadata(&dst_mismatch)?.modified()?,
                stamp + Duration::from_secs(5)
            );
        }

        fs::write(objects.join(&hash), b"corrupt!!")?;
        let dst_corrupt = temp.path().join("dst_corrupt.rlib");
        assert!(!try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot,
            objects_dir: &objects,
            hash: &hash,
            size: data.len() as u64,
            mtime,
            #[cfg(unix)]
            mode,
            dest: &dst_corrupt,
            allow_hardlink: true,
        })?);

        let mut plans = Vec::new();
        let reclaimed = enforce_budget(&hot, &HashSet::new(), 1024 * 1024, true, None, &mut plans)?;
        assert!(reclaimed > 0);
        assert!(!hot.join(&hash).exists());
        Ok(())
    }

    #[test]
    fn try_restore_from_hot_rejects_overflow_mtime_before_restore() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let objects = temp.path().join("objects");
        let hot = temp.path().join("hot");
        let src = temp.path().join("src.rlib");
        fs::create_dir(&objects)?;
        fs::create_dir(&hot)?;
        let data = vec![0x44u8; 128 * 1024];
        fs::write(&src, &data)?;
        let hash = blob::store(&objects, &src)?;
        promote_to_hot(
            &hot,
            &hash,
            &src,
            os_compress::CompressionBackend::None,
            true,
        );
        let dest = temp.path().join("dest.rlib");
        let hit = try_restore_from_hot(HotRestoreReq {
            hot_dir: &hot,
            objects_dir: &objects,
            hash: &hash,
            size: data.len() as u64,
            mtime: Duration::MAX,
            #[cfg(unix)]
            mode: 0o644,
            dest: &dest,
            allow_hardlink: true,
        })?;
        assert!(!hit);
        assert!(!dest.exists());
        Ok(())
    }

    #[test]
    fn cleanup_temps_removes_hot_and_apfs_temp_files_only() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let hot = temp.path().join("hot");
        fs::create_dir(&hot)?;
        let hot_tmp = hot.join(".dyrust-hot-123-0");
        let apfs_tmp = hot.join(".dyrust-apfs-abcdefghij");
        let keep = hot.join("a".repeat(64));
        fs::write(&hot_tmp, b"tmp1")?;
        fs::write(&apfs_tmp, b"tmp2")?;
        fs::write(&keep, b"live")?;

        cleanup_temps(&hot)?;
        assert!(!hot_tmp.exists());
        assert!(!apfs_tmp.exists());
        assert!(keep.exists());
        Ok(())
    }

    #[test]
    fn compress_idle_entries_skips_shared_and_temps_and_preserves_mtime() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let hot = temp.path().join("hot");
        let objects = temp.path().join("objects");
        fs::create_dir(&hot)?;
        fs::create_dir(&objects)?;
        let lock = temp.path().join(".dyrust-hot.lock");
        let store_lock = temp.path().join(".dyrust-storage.lock");
        let payload = vec![0x5Au8; 256 * 1024];
        let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);

        let idle_key = "1".repeat(64);
        let shared_key = "2".repeat(64);
        let orphan_key = "3".repeat(64);
        let temp_name = ".dyrust-hot-cmp-temp123";
        let idle_path = hot.join(&idle_key);
        let shared_path = hot.join(&shared_key);
        let orphan_path = hot.join(&orphan_key);
        let outside = temp.path().join("live.rlib");
        fs::write(objects.join(&idle_key), b"obj")?;
        fs::write(objects.join(&shared_key), b"obj")?;
        fs::write(&idle_path, &payload)?;
        fs::File::options()
            .write(true)
            .open(&idle_path)?
            .set_modified(old_time)?;
        fs::write(&shared_path, &payload)?;
        fs::hard_link(&shared_path, &outside)?;
        fs::write(&orphan_path, &payload)?;
        fs::write(hot.join(temp_name), &payload)?;

        let backend = os_compress::detect_backend(&hot);
        let st = compress_idle_entries(&hot, &objects, &lock, &store_lock, backend)?;
        #[cfg(any(windows, target_os = "macos"))]
        {
            assert_eq!(st.files_scanned, 3);
            assert_eq!(st.files_compressed, 1);
            assert!(st.after_disk_bytes < st.before_disk_bytes);
            assert_eq!(idle_path.symlink_metadata()?.modified()?, old_time);
            assert_eq!(fs::read(&idle_path)?, payload);
            assert!(!os_compress::is_already_compressed(
                &shared_path,
                &shared_path.symlink_metadata()?,
                backend
            ));
            assert!(!os_compress::is_already_compressed(
                &orphan_path,
                &orphan_path.symlink_metadata()?,
                backend
            ));
        }
        #[cfg(not(any(windows, target_os = "macos")))]
        {
            let _ = st;
        }
        assert!(hot.join(temp_name).exists());
        Ok(())
    }
}

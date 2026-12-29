use super::*;

#[cfg(test)]
std::thread_local! {
    static FAIL_SYNC_DIR: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct SyncDirFailGuard(Option<PathBuf>);

#[cfg(test)]
impl Drop for SyncDirFailGuard {
    fn drop(&mut self) {
        FAIL_SYNC_DIR.with(|slot| {
            *slot.borrow_mut() = self.0.take();
        });
    }
}

#[cfg(test)]
pub(crate) fn fail_sync_dir_on(dir: PathBuf) -> SyncDirFailGuard {
    let prev = FAIL_SYNC_DIR.with(|slot| slot.borrow_mut().replace(dir));
    SyncDirFailGuard(prev)
}

#[cfg(test)]
fn sync_dir_fail_injected(dir: &Path) -> bool {
    FAIL_SYNC_DIR.with(|slot| {
        let borrow = slot.borrow();
        let Some(want) = borrow.as_deref() else {
            return false;
        };
        if want == dir {
            return true;
        }
        match (want.canonicalize(), dir.canonicalize()) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        }
    })
}

pub(crate) fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(test)]
    if sync_dir_fail_injected(dir) {
        anyhow::bail!("injected sync_dir failure for {}", dir.display());
    }
    #[cfg(unix)]
    {
        let file = File::open(dir)?;
        if let Err(err) = file.sync_all() {
            let unsupported = matches!(
                err.raw_os_error(),
                Some(libc::EINVAL | libc::EBADF | libc::EROFS | libc::EOPNOTSUPP)
            );
            if !unsupported {
                return Err(err.into());
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

pub(crate) fn sync_dir_strict(dir: &Path) -> Result<()> {
    #[cfg(test)]
    if sync_dir_fail_injected(dir) {
        anyhow::bail!("injected sync_dir failure for {}", dir.display());
    }
    #[cfg(unix)]
    {
        let file = File::open(dir)?;
        file.sync_all()?;
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        ensure_dir(dir)?;
        let opened = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir);
        let file = match opened {
            Ok(f) => f,
            Err(err) if matches!(err.raw_os_error(), Some(1 | 5 | 50)) => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        if let Err(err) = file.sync_all() {
            if matches!(err.raw_os_error(), Some(1 | 5 | 50)) {
                return Ok(());
            }
            return Err(err.into());
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        anyhow::bail!("directory synchronization is unsupported on this platform");
    }
}

pub(crate) fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent()
        && let Err(err) = sync_dir(parent)
    {
        debug_log(
            "fs",
            format!("directory sync failed for {parent:?}: {err:#}"),
        );
    }
}

#[cfg(any(unix, windows))]
struct RemoveOnDrop(Option<(PathBuf, crate::scan::Id)>);

#[cfg(any(unix, windows))]
impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some((path, expected_id)) = self.0.take()
            && open_regular_read(&path)
                .ok()
                .and_then(|f| crate::scan::identity_from_file(&path, &f).ok())
                .as_ref()
                == Some(&expected_id)
        {
            let _ = fs::remove_file(path);
        }
    }
}

pub(crate) fn format_scan_id(id: &crate::scan::Id) -> String {
    #[cfg(any(unix, windows))]
    {
        format!("{}:{}", id.0, id.1)
    }
    #[cfg(not(any(unix, windows)))]
    {
        id.to_string_lossy().into_owned()
    }
}

pub(crate) fn dir_identity(path: &Path) -> io::Result<crate::scan::Id> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        let file = fs::File::options()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let meta = file.metadata()?;
        if !meta.is_dir() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(io::Error::other("not a plain directory"));
        }
        handle_file_id(&file)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let meta = file.metadata()?;
        if !is_plain(&meta) || !meta.is_dir() {
            return Err(io::Error::other("not a plain directory"));
        }
        crate::scan::identity_from_file(path, &file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let meta = fs::symlink_metadata(path)?;
        if !is_plain_path(path, &meta) || !meta.is_dir() {
            return Err(io::Error::other("not a plain directory"));
        }
        Ok(path.to_owned())
    }
}

#[cfg(windows)]
fn clear_temporary_attribute_on_handle(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_TEMPORARY, FILE_BASIC_INFO, FileBasicInfo,
        GetFileInformationByHandleEx, SetFileInformationByHandle,
    };
    let handle = file.as_raw_handle();
    let size = u32::try_from(std::mem::size_of::<FILE_BASIC_INFO>())
        .map_err(|_| io::Error::other("FILE_BASIC_INFO size overflow"))?;
    let mut info = FILE_BASIC_INFO::default();
    // SAFETY: handle is a live open file handle and info is a valid writable FILE_BASIC_INFO buffer of size bytes.
    let got = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    };
    if got == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.FileAttributes & FILE_ATTRIBUTE_TEMPORARY == 0 {
        return Ok(());
    }
    let cleared = info.FileAttributes & !FILE_ATTRIBUTE_TEMPORARY;
    let update = FILE_BASIC_INFO {
        FileAttributes: if cleared == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            cleared
        },
        ..FILE_BASIC_INFO::default()
    };
    // SAFETY: handle is a live open file handle and update is a valid FILE_BASIC_INFO buffer of size bytes.
    let set = unsafe {
        SetFileInformationByHandle(
            handle,
            FileBasicInfo,
            std::ptr::from_ref(&update).cast(),
            size,
        )
    };
    if set == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn prepare_temp_for_move(
    tmp: tempfile::NamedTempFile,
    path: &Path,
    durable: bool,
) -> Result<(PathBuf, crate::scan::Id, RemoveOnDrop)> {
    let (file, mut temp_path) = tmp.into_parts();
    temp_path.disable_cleanup(true);
    let src_path = temp_path.to_path_buf();
    drop(temp_path);
    let expected_id = crate::scan::identity_from_file(&src_path, &file)
        .with_context(|| format!("read temp identity before persisting {path:?}"))?;
    let guard = RemoveOnDrop(Some((src_path.clone(), expected_id)));
    clear_temporary_attribute_on_handle(&file)
        .with_context(|| format!("clear temporary attribute before persisting {path:?}"))?;
    if durable {
        file.sync_all()
            .with_context(|| format!("sync temp file before persisting {path:?}"))?;
    }
    drop(file);
    Ok((src_path, expected_id, guard))
}

#[cfg(windows)]
fn prepare_durable_temp(
    tmp: tempfile::NamedTempFile,
    path: &Path,
) -> Result<(PathBuf, crate::scan::Id, RemoveOnDrop)> {
    prepare_temp_for_move(tmp, path, true)
}

#[cfg(unix)]
pub(crate) fn path_to_cstring(path: &Path) -> Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("invalid path bytes in {}", path.display()))
}

#[cfg(windows)]
fn normalize_windows_segments(units: &[u16], min_keep: usize) -> Vec<Vec<u16>> {
    let backslash = u16::from(b'\\');
    let dot = u16::from(b'.');
    let mut parts: Vec<Vec<u16>> = Vec::new();
    for seg in units.split(|&u| u == backslash) {
        if seg.is_empty() || seg == [dot] {
            continue;
        }
        if seg == [dot, dot] {
            if parts.len() > min_keep {
                parts.pop();
            }
            continue;
        }
        parts.push(seg.to_vec());
    }
    parts
}

#[cfg(windows)]
fn starts_with_ascii_ci(units: &[u16], prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    units.len() >= bytes.len()
        && units
            .iter()
            .zip(bytes.iter())
            .all(|(&u, &b)| u8::try_from(u).is_ok_and(|c| c.eq_ignore_ascii_case(&b)))
}

#[cfg(windows)]
pub(crate) fn windows_wide_path(path: &Path) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let initial: Vec<u16> = path.as_os_str().encode_wide().collect();
    if initial.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows path contains embedded NUL",
        ));
    }
    let abs = std::path::absolute(path)?;
    let mut raw: Vec<u16> = abs.as_os_str().encode_wide().collect();
    if raw.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Windows path contains embedded NUL",
        ));
    }
    let slash = u16::from(b'/');
    let backslash = u16::from(b'\\');
    for u in &mut raw {
        if *u == slash {
            *u = backslash;
        }
    }
    let mut out = Vec::with_capacity(raw.len() + 9);
    if starts_with_ascii_ci(&raw, r"\\.\") {
        let rest = &raw[4..];
        let parts = normalize_windows_segments(rest, 1);
        if parts.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty Windows device path",
            ));
        }
        out.extend(r"\\.\".encode_utf16());
        for (idx, seg) in parts.iter().enumerate() {
            if idx > 0 {
                out.push(backslash);
            }
            out.extend_from_slice(seg);
        }
        out.push(0);
        return Ok(out);
    }
    let (is_unc, body) = if starts_with_ascii_ci(&raw, r"\\?\UNC\") {
        (true, &raw[8..])
    } else if starts_with_ascii_ci(&raw, r"\\?\") {
        (false, &raw[4..])
    } else if raw.len() >= 2 && raw[0] == backslash && raw[1] == backslash {
        (true, &raw[2..])
    } else {
        (false, raw.as_slice())
    };
    if is_unc {
        let parts = normalize_windows_segments(body, 2);
        if parts.len() < 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "incomplete Windows UNC path",
            ));
        }
        out.extend(r"\\?\UNC\".encode_utf16());
        for (idx, seg) in parts.iter().enumerate() {
            if idx > 0 {
                out.push(backslash);
            }
            out.extend_from_slice(seg);
        }
        if parts.len() == 2 {
            out.push(backslash);
        }
        out.push(0);
        return Ok(out);
    }
    let parts = normalize_windows_segments(body, 1);
    if parts.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty Windows path",
        ));
    }
    out.extend(r"\\?\".encode_utf16());
    for (idx, seg) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(backslash);
        }
        out.extend_from_slice(seg);
    }
    if parts.len() == 1 {
        out.push(backslash);
    }
    out.push(0);
    Ok(out)
}

fn persist_with_retry_durable(
    tmp: tempfile::NamedTempFile,
    path: &Path,
    durable: bool,
) -> Result<()> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        };
        let (src_path, expected_id, mut guard) = prepare_temp_for_move(tmp, path, durable)?;
        let src = windows_wide_path(&src_path)?;
        let dst = windows_wide_path(path)?;
        let flags = if durable {
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
        } else {
            MOVEFILE_REPLACE_EXISTING
        };
        for attempt in 0u64..10 {
            let id_ok = open_regular_read(&src_path)
                .ok()
                .and_then(|f| crate::scan::identity_from_file(&src_path, &f).ok())
                .as_ref()
                == Some(&expected_id);
            if !id_ok {
                guard.0 = None;
                anyhow::bail!("temporary file identity changed before persisting {path:?}");
            }
            // SAFETY: src and dst are NUL-terminated UTF-16 paths valid for the call.
            let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), flags) };
            if ok != 0 {
                guard.0 = None;
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if attempt < 9
                && (err.kind() == io::ErrorKind::PermissionDenied
                    || matches!(err.raw_os_error(), Some(5 | 32)))
            {
                std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 5));
                continue;
            }
            return Err(err.into());
        }
        Err(io::Error::last_os_error().into())
    }
    #[cfg(not(windows))]
    {
        let _ = durable;
        tmp.persist(path)?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
std::thread_local! {
    static FORCE_UNIX_NOCLOBBER_FALLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, unix))]
pub(crate) fn set_force_unix_noclobber_fallback(force: bool) -> bool {
    FORCE_UNIX_NOCLOBBER_FALLBACK.with(|flag| flag.replace(force))
}

#[cfg(unix)]
pub(crate) fn is_atomic_rename_unsupported(err: &io::Error) -> bool {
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
pub(crate) fn atomic_rename_noreplace_unix(src: &Path, dst: &Path) -> io::Result<()> {
    let c_src = path_to_cstring(src).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let c_dst = path_to_cstring(dst).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    #[cfg(target_os = "linux")]
    let rc = {
        // SAFETY: c_src and c_dst are valid NUL-terminated paths for AT_FDCWD.
        unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                c_src.as_ptr(),
                libc::AT_FDCWD,
                c_dst.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        }
    };
    #[cfg(target_os = "macos")]
    let rc = {
        // SAFETY: c_src and c_dst are valid NUL-terminated paths for AT_FDCWD.
        unsafe {
            libc::renameatx_np(
                libc::AT_FDCWD,
                c_src.as_ptr(),
                libc::AT_FDCWD,
                c_dst.as_ptr(),
                libc::RENAME_EXCL,
            )
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (c_src, c_dst);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "atomic no-replace rename unavailable",
        ));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

pub(crate) fn persist_noclobber_with_retry(
    tmp: tempfile::NamedTempFile,
    path: &Path,
) -> Result<bool> {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
        let (src_path, expected_id, mut guard) = prepare_durable_temp(tmp, path)?;
        let src = windows_wide_path(&src_path)?;
        let dst = windows_wide_path(path)?;
        for attempt in 0u64..10 {
            let id_ok = open_regular_read(&src_path)
                .ok()
                .and_then(|f| crate::scan::identity_from_file(&src_path, &f).ok())
                .as_ref()
                == Some(&expected_id);
            if !id_ok {
                guard.0 = None;
                anyhow::bail!("temporary file identity changed before persisting {path:?}");
            }
            // SAFETY: src and dst are NUL-terminated UTF-16 paths valid for the call.
            let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), MOVEFILE_WRITE_THROUGH) };
            if ok != 0 {
                guard.0 = None;
                let pub_ok = open_regular_read(path)
                    .ok()
                    .and_then(|f| crate::scan::identity_from_file(path, &f).ok())
                    .as_ref()
                    == Some(&expected_id);
                if !pub_ok {
                    anyhow::bail!("published file identity mismatch at {path:?}");
                }
                return Ok(true);
            }
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(80 | 183)) {
                return Ok(false);
            }
            if attempt < 9
                && (err.kind() == io::ErrorKind::PermissionDenied
                    || matches!(err.raw_os_error(), Some(5 | 32)))
            {
                std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 5));
                continue;
            }
            return Err(err.into());
        }
        Err(io::Error::last_os_error().into())
    }
    #[cfg(unix)]
    {
        let (file, mut temp_path) = tmp.into_parts();
        temp_path.disable_cleanup(true);
        let src_path = temp_path.to_path_buf();
        drop(temp_path);
        let expected_id = crate::scan::identity_from_file(&src_path, &file)
            .with_context(|| format!("read temp identity before persisting {path:?}"))?;
        let mut guard = RemoveOnDrop(Some((src_path.clone(), expected_id)));
        let src_matches = open_regular_read(&src_path)
            .ok()
            .and_then(|f| crate::scan::identity_from_file(&src_path, &f).ok())
            .as_ref()
            == Some(&expected_id);
        if !src_matches {
            guard.0 = None;
            anyhow::bail!("temporary file identity changed before persisting {path:?}");
        }
        #[cfg(all(test, unix))]
        let try_atomic = !FORCE_UNIX_NOCLOBBER_FALLBACK.with(std::cell::Cell::get);
        #[cfg(not(all(test, unix)))]
        let try_atomic = true;
        if try_atomic {
            match atomic_rename_noreplace_unix(&src_path, path) {
                Ok(()) => {
                    guard.0 = None;
                    let pub_file = open_regular_read(path)
                        .with_context(|| format!("verify published blob at {path:?}"))?;
                    ensure!(
                        crate::scan::identity_from_file(path, &pub_file)
                            .ok()
                            .as_ref()
                            == Some(&expected_id),
                        "published file identity mismatch at {path:?}"
                    );
                    ensure!(
                        single_link(&pub_file)?,
                        "published blob is unexpectedly hard-linked at {path:?}"
                    );
                    drop(file);
                    return Ok(true);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    drop(guard);
                    drop(file);
                    return Ok(false);
                }
                Err(err) if !is_atomic_rename_unsupported(&err) => {
                    drop(guard);
                    drop(file);
                    return Err(err.into());
                }
                Err(_) => {}
            }
        }
        match fs::hard_link(&src_path, path) {
            Ok(()) => {
                let pub_id = open_regular_read(path)
                    .ok()
                    .and_then(|f| crate::scan::identity_from_file(path, &f).ok());
                if pub_id.as_ref() != Some(&expected_id) {
                    drop(guard);
                    drop(file);
                    anyhow::bail!("published file identity mismatch at {path:?}");
                }
                guard.0 = None;
                let src_still_expected = open_regular_read(&src_path)
                    .ok()
                    .and_then(|f| crate::scan::identity_from_file(&src_path, &f).ok())
                    .as_ref()
                    == Some(&expected_id);
                if src_still_expected {
                    let unlink_res = { fs::remove_file(&src_path) };
                    if let Err(err) = unlink_res
                        && err.kind() != io::ErrorKind::NotFound
                    {
                        if let Ok(live_pub) = open_regular_read(path)
                            && !single_link(&live_pub).unwrap_or(false)
                            && crate::scan::identity_from_file(path, &live_pub)
                                .ok()
                                .as_ref()
                                == Some(&expected_id)
                        {
                            let _ = fs::remove_file(path);
                        }
                        drop(file);
                        return Err(err).with_context(|| {
                            format!("remove temp link {src_path:?} after publishing {path:?}")
                        });
                    }
                } else if src_path.symlink_metadata().is_ok() {
                    drop(file);
                    anyhow::bail!("temporary file identity changed after publishing {path:?}");
                }
                let live_pub = open_regular_read(path)
                    .with_context(|| format!("verify published blob at {path:?}"))?;
                ensure!(
                    crate::scan::identity_from_file(path, &live_pub)
                        .ok()
                        .as_ref()
                        == Some(&expected_id),
                    "published file identity mismatch at {path:?}"
                );
                ensure!(
                    single_link(&live_pub)?,
                    "published blob remained hard-linked at {path:?}"
                );
                drop(file);
                Ok(true)
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                drop(guard);
                drop(file);
                Ok(false)
            }
            Err(err) => {
                drop(guard);
                drop(file);
                Err(err.into())
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        match tmp.persist_noclobber(path) {
            Ok(_) => Ok(true),
            Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(err) => Err(err.error.into()),
        }
    }
}

pub(crate) fn replace_file_with_retry(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        let mut attempt = 0u64;
        loop {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err)
                    if attempt < 9
                        && (err.kind() == io::ErrorKind::PermissionDenied
                            || matches!(err.raw_os_error(), Some(5 | 32))) =>
                {
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(attempt * 5));
                }
                Err(err) => return Err(err),
            }
        }
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

fn write_json_temp(
    parent: &Path,
    value: &impl Serialize,
    durable: bool,
) -> Result<tempfile::NamedTempFile> {
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    {
        let mut buf = BufWriter::new(&mut tmp);
        serde_json::to_writer(&mut buf, value)?;
        buf.flush()?;
    }
    ensure!(
        tmp.as_file().metadata()?.len() <= 64 << 20,
        "oversize metadata"
    );
    if durable {
        tmp.as_file().sync_all()?;
    }
    Ok(tmp)
}

pub(crate) fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write_json_atomic(path, value, true)
}

pub(crate) fn write_json_noclobber(
    path: &Path,
    value: &impl Serialize,
    durable: bool,
) -> Result<()> {
    let parent = path.parent().context("missing parent")?;
    let tmp = write_json_temp(parent, value, durable)?;
    if !persist_noclobber_with_retry(tmp, path)? {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
    }
    if durable {
        sync_dir(parent)?;
    }
    Ok(())
}

pub(crate) fn write_json_durable_no_dir_sync(
    path: &Path,
    value: &impl Serialize,
) -> Result<crate::scan::Id> {
    let parent = path.parent().context("missing parent")?;
    let tmp = write_json_temp(parent, value, true)?;
    let expected_id = crate::scan::identity_from_file(tmp.path(), tmp.as_file())?;
    persist_with_retry_durable(tmp, path, true)?;
    Ok(expected_id)
}

pub(crate) fn write_json_atomic(path: &Path, value: &impl Serialize, durable: bool) -> Result<()> {
    let parent = path.parent().context("missing parent")?;
    let tmp = write_json_temp(parent, value, durable)?;
    persist_with_retry_durable(tmp, path, durable)?;
    if durable {
        sync_dir(parent)?;
    }
    Ok(())
}

pub(crate) fn write_bytes_atomic(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path.parent().context("missing parent")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(content)?;
    tmp.as_file().sync_all()?;
    persist_with_retry_durable(tmp, path, true)?;
    sync_parent_dir(path);
    Ok(())
}

pub(crate) fn write_text_atomic(path: &Path, content: &str) -> Result<()> {
    write_bytes_atomic(path, content.as_bytes())
}

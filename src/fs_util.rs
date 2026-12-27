use anyhow::{Context, Result, ensure};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, BufWriter, Read, Write},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn valid_key(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn format_bytes(n: u64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let (factor, unit) = if n >= 1_u64 << 40 {
        (1_u64 << 40, "TiB")
    } else if n >= 1_u64 << 30 {
        (1_u64 << 30, "GiB")
    } else if n >= 1_u64 << 20 {
        (1_u64 << 20, "MiB")
    } else {
        (1024, "KiB")
    };
    format!("{:.2} {unit}", n as f64 / factor as f64)
}

#[cfg(windows)]
fn is_wof_file_handle(file: &File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Storage::FileSystem::{
            FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_TAG_INFO, FileAttributeTagInfo,
            GetFileInformationByHandleEx,
        },
        System::SystemServices::IO_REPARSE_TAG_WOF,
    };
    let mut info = std::mem::MaybeUninit::<FILE_ATTRIBUTE_TAG_INFO>::uninit();
    let Ok(info_size) = u32::try_from(std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>()) else {
        return false;
    };
    // SAFETY: file owns a live handle and info is writable for the entire call.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileAttributeTagInfo,
            info.as_mut_ptr().cast(),
            info_size,
        )
    } == 0
    {
        return false;
    }
    // SAFETY: the call succeeded and initialized info.
    let info = unsafe { info.assume_init() };
    info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 && info.ReparseTag == IO_REPARSE_TAG_WOF
}

#[cfg(windows)]
fn is_wof_file_path(path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
    let Ok(file) = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    else {
        return false;
    };
    is_wof_file_handle(&file)
}

#[cfg(windows)]
pub(crate) fn handle_file_id(file: &File) -> io::Result<(u64, u128)> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandle,
        GetFileInformationByHandleEx,
    };
    let mut fid = std::mem::MaybeUninit::<FILE_ID_INFO>::uninit();
    let info_size = u32::try_from(std::mem::size_of::<FILE_ID_INFO>())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "struct size overflow"))?;
    // SAFETY: file owns a live handle and fid is writable for the entire call.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            fid.as_mut_ptr().cast(),
            info_size,
        )
    } != 0
    {
        // SAFETY: the successful call initialized fid.
        let fid = unsafe { fid.assume_init() };
        return Ok((
            fid.VolumeSerialNumber,
            u128::from_le_bytes(fid.FileId.Identifier),
        ));
    }
    let err = io::Error::last_os_error();
    if !matches!(err.raw_os_error(), Some(1 | 50 | 87 | 120)) {
        return Err(err);
    }
    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // SAFETY: file owns a live handle and info is writable for the entire call.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call initialized info.
    let info = unsafe { info.assume_init() };
    let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    Ok((u64::from(info.dwVolumeSerialNumber), u128::from(index)))
}

#[cfg(windows)]
fn windows_volume_serial(path: &Path) -> Option<u64> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
    for anc in path.ancestors() {
        if let Ok(file) = OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(anc)
        {
            return handle_file_id(&file).ok().map(|(vol, _)| vol);
        }
    }
    None
}

pub(crate) fn same_volume(a: &Path, b: &Path) -> Option<bool> {
    #[cfg(windows)]
    {
        if let (Some(va), Some(vb)) = (windows_volume_serial(a), windows_volume_serial(b)) {
            return Some(va == vb);
        }
        let da = crate::display::windows_drive_letter(a)?;
        let db = crate::display::windows_drive_letter(b)?;
        Some(da.eq_ignore_ascii_case(&db))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let dev_a = a.ancestors().find_map(|p| p.symlink_metadata().ok())?.dev();
        let dev_b = b.ancestors().find_map(|p| p.symlink_metadata().ok())?.dev();
        Some(dev_a == dev_b)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (a, b);
        None
    }
}

pub(crate) fn is_plain(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    meta.is_dir() || meta.is_file()
}

pub(crate) fn is_plain_path(path: &Path, meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return meta.is_file() && is_wof_file_path(path);
        }
    }
    #[cfg(not(windows))]
    let _ = path;
    meta.is_dir() || meta.is_file()
}

pub(crate) fn strip_trailing_sep(path: &Path) -> PathBuf {
    path.components().collect()
}

pub(crate) fn is_plain_dir(path: &Path) -> bool {
    let clean = strip_trailing_sep(path);
    clean
        .symlink_metadata()
        .is_ok_and(|m| is_plain(&m) && m.is_dir())
}

pub(crate) fn entry_metadata_no_follow(entry: &fs::DirEntry, path: &Path) -> Option<Metadata> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        let _ = path;
        let ft = entry.file_type().ok()?;
        if ft.is_symlink() || ft.is_symlink_dir() || ft.is_symlink_file() {
            return None;
        }
        entry.metadata().ok()
    }
    #[cfg(not(windows))]
    {
        let _ = entry;
        fs::symlink_metadata(path).ok()
    }
}

pub(crate) fn parallel_walk_dirs<T, F>(root: &Path, visit_dir: F) -> Vec<T>
where
    T: Send + Default,
    F: Fn(&Path, &mut T, &mut Vec<PathBuf>) + Sync,
{
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(16));
    let state = std::sync::Mutex::new((vec![root.to_owned()], 0usize));
    let cvar = std::sync::Condvar::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut local = T::default();
                    let mut new_dirs = Vec::new();
                    loop {
                        let dir = {
                            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                if let Some(d) = guard.0.pop() {
                                    guard.1 += 1;
                                    break Some(d);
                                }
                                if guard.1 == 0 {
                                    break None;
                                }
                                guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
                            }
                        };
                        let Some(dir) = dir else {
                            break;
                        };
                        new_dirs.clear();
                        visit_dir(&dir, &mut local, &mut new_dirs);
                        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                        guard.1 -= 1;
                        let pushed = !new_dirs.is_empty();
                        guard.0.append(&mut new_dirs);
                        let done = guard.0.is_empty() && guard.1 == 0;
                        drop(guard);
                        if pushed || done {
                            cvar.notify_all();
                        }
                    }
                    local
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    })
}

pub(crate) fn file_disk_bytes(path: &Path, meta: &fs::Metadata) -> u64 {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::{
            Foundation::{GetLastError, NO_ERROR},
            Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE},
        };
        if meta.len() == 0 {
            return 0;
        }
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut high = 0u32;
        // SAFETY: wide is a valid NUL-terminated UTF-16 path and high is a writable u32.
        let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &mut high) };
        // SAFETY: GetLastError has no preconditions and is read immediately after the API call.
        if low == INVALID_FILE_SIZE && unsafe { GetLastError() } != NO_ERROR {
            return meta.len();
        }
        (u64::from(high) << 32) | u64::from(low)
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as _;
        let _ = path;
        const UF_COMPRESSED: u32 = 0x20;
        let allocated = meta.st_blocks().saturating_mul(512);
        if meta.st_flags() & UF_COMPRESSED != 0 {
            allocated.min(meta.len())
        } else if allocated > 0 && allocated < meta.len() {
            allocated
        } else {
            meta.len()
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        let allocated = meta.blocks().saturating_mul(512);
        if allocated > 0 && allocated < meta.len() {
            allocated
        } else {
            meta.len()
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = path;
        meta.len()
    }
}

pub(crate) fn preallocate_file(file: &File, size: u64) {
    #[cfg(windows)]
    {
        if size < 64 * 1024 {
            return;
        }
        let Ok(alloc) = i64::try_from(size) else {
            return;
        };
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ALLOCATION_INFO, FileAllocationInfo, SetFileInformationByHandle,
        };
        let info = FILE_ALLOCATION_INFO {
            AllocationSize: alloc,
        };
        let Ok(info_size) = u32::try_from(std::mem::size_of::<FILE_ALLOCATION_INFO>()) else {
            return;
        };
        // SAFETY: file owns a live handle and info lives for the duration of the synchronous call.
        unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileAllocationInfo,
                std::ptr::from_ref(&info).cast(),
                info_size,
            );
        }
    }
    #[cfg(not(windows))]
    let _ = (file, size);
}

pub(crate) fn ensure_dir(path: &Path) -> Result<()> {
    let clean = strip_trailing_sep(path);
    let meta = clean.symlink_metadata()?;
    ensure!(
        is_plain(&meta) && meta.is_dir(),
        "unsafe directory: {}",
        path.display()
    );
    Ok(())
}

pub(crate) fn ensure_dir_create(path: &Path) -> Result<()> {
    let clean = strip_trailing_sep(path);
    match clean.symlink_metadata() {
        Ok(m) => {
            ensure!(
                is_plain(&m) && m.is_dir(),
                "unsafe directory: {}",
                path.display()
            );
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::create_dir(&clean) {
            Ok(()) => ensure_dir(&clean),
            Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => ensure_dir(&clean),
            Err(ce) => Err(ce.into()),
        },
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn ensure_regular(path: &Path) -> Result<Metadata> {
    let meta = path.symlink_metadata()?;
    ensure!(
        is_plain_path(path, &meta) && meta.is_file(),
        "unsafe file: {}",
        path.display()
    );
    Ok(meta)
}

pub(crate) fn open_regular_read(path: &Path) -> Result<File> {
    ensure_regular(path).with_context(|| format!("inspect {path:?}"))?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
        };
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let file = opts.open(path).with_context(|| format!("open {path:?}"))?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "expected regular file {path:?}");
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            ensure!(is_wof_file_handle(&file), "expected regular file {path:?}");
            let expected_id = handle_file_id(&file)?;
            drop(file);
            let reopened = OpenOptions::new()
                .read(true)
                .open(path)
                .with_context(|| format!("open {path:?}"))?;
            let reopened_meta = reopened.metadata()?;
            ensure!(reopened_meta.is_file(), "expected regular file {path:?}");
            let actual_id = handle_file_id(&reopened)?;
            ensure!(
                actual_id == expected_id && is_wof_file_handle(&reopened),
                "file changed while opening {path:?}"
            );
            return Ok(reopened);
        }
        Ok(file)
    }
    #[cfg(not(windows))]
    {
        let file = opts.open(path).with_context(|| format!("open {path:?}"))?;
        let meta = file.metadata()?;
        ensure!(
            is_plain(&meta) && meta.is_file(),
            "expected regular file {path:?}"
        );
        Ok(file)
    }
}

pub(crate) fn open_blob_read(path: &Path) -> Result<(File, u64)> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let file = opts.open(path).with_context(|| format!("open {path:?}"))?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "expected regular file {path:?}");
        ensure!(meta.nlink() == 1, "hard-linked blob {path:?}");
        Ok((file, meta.len()))
    }
    #[cfg(windows)]
    {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_SEQUENTIAL_SCAN, GetFileInformationByHandle,
        };
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN);
        let file = opts.open(path).with_context(|| format!("open {path:?}"))?;
        let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
        // SAFETY: file owns a live handle and info is writable for the entire call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
            return Err(io::Error::last_os_error()).with_context(|| format!("inspect {path:?}"));
        }
        // SAFETY: the call succeeded and initialized info.
        let info = unsafe { info.assume_init() };
        ensure!(
            info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0,
            "expected regular file {path:?}"
        );
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            ensure!(is_wof_file_handle(&file), "expected regular file {path:?}");
            ensure!(info.nNumberOfLinks == 1, "hard-linked blob {path:?}");
            let expected_id = handle_file_id(&file)?;
            drop(file);
            let reopened = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN)
                .open(path)
                .with_context(|| format!("open {path:?}"))?;
            let reopened_meta = reopened.metadata()?;
            ensure!(reopened_meta.is_file(), "expected regular file {path:?}");
            ensure!(
                handle_file_id(&reopened)? == expected_id && is_wof_file_handle(&reopened),
                "file changed while opening {path:?}"
            );
            ensure!(
                file_link_count(&reopened)? == 1,
                "hard-linked blob {path:?}"
            );
            return Ok((reopened, reopened_meta.len()));
        }
        ensure!(info.nNumberOfLinks == 1, "hard-linked blob {path:?}");
        let size = (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow);
        Ok((file, size))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let file = open_regular_read(path)?;
        ensure!(single_link(&file)?, "hard-linked blob {path:?}");
        Ok((file, file.metadata()?.len()))
    }
}

fn open_lock_file(path: &Path, create: bool) -> Result<File> {
    match path.symlink_metadata() {
        Ok(m) => ensure!(
            is_plain(&m) && m.is_file(),
            "unsafe lock: {}",
            path.display()
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound && create => {}
        Err(e) => return Err(e.into()),
    }
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(create).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    ensure!(
        is_plain(&meta) && meta.is_file(),
        "unsafe lock: {}",
        path.display()
    );
    Ok(file)
}

fn is_lock_contended(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::WouldBlock
        || (err.raw_os_error().is_some()
            && err.raw_os_error() == fs2::lock_contended_error().raw_os_error())
}

pub(crate) fn open_lock(path: &Path) -> Result<File> {
    let file = open_lock_file(path, true)?;
    fs2::FileExt::lock_exclusive(&file)?;
    Ok(file)
}

pub(crate) fn try_open_lock_exclusive(path: &Path) -> Result<Option<File>> {
    let file = open_lock_file(path, true)?;
    match fs2::FileExt::try_lock_exclusive(&file) {
        Ok(()) => Ok(Some(file)),
        Err(e) if is_lock_contended(&e) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(crate) fn open_lock_shared(path: &Path) -> Result<File> {
    let file = open_lock_file(path, true)?;
    fs2::FileExt::lock_shared(&file)?;
    Ok(file)
}

pub(crate) fn is_lock_held(path: &Path) -> bool {
    let file = match open_lock_existing(path) {
        Ok(file) => file,
        Err(err) => {
            return err
                .downcast_ref::<io::Error>()
                .is_none_or(|e| e.kind() != io::ErrorKind::NotFound);
        }
    };
    fs2::FileExt::try_lock_exclusive(&file).is_err()
}

pub(crate) fn open_lock_existing(path: &Path) -> Result<File> {
    open_lock_file(path, false)
}

pub(crate) fn try_reflink(src: &Path, dst: &Path) -> Result<bool> {
    let input = open_regular_read(src)?;
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::io::AsRawFd;
        unsafe extern "C" {
            fn fclonefileat(
                srcfd: libc::c_int,
                dst_dirfd: libc::c_int,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }
        if let Ok(c_dst) = CString::new(dst.as_os_str().as_bytes()) {
            // SAFETY: input is an open regular file descriptor and c_dst is a valid NUL-terminated string.
            let rc = unsafe { fclonefileat(input.as_raw_fd(), libc::AT_FDCWD, c_dst.as_ptr(), 0) };
            if rc == 0 {
                return Ok(true);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::AlreadyExists {
                return Err(err.into());
            }
        }
        Ok(false)
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let out = File::create_new(dst)?;
        #[cfg(any(
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))]
        const FICLONE: libc::Ioctl = 0x8004_9409 as libc::Ioctl;
        #[cfg(not(any(
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        )))]
        const FICLONE: libc::Ioctl = 0x4004_9409 as libc::Ioctl;
        // SAFETY: both file descriptors are open regular files for the duration of the ioctl.
        let cloned = unsafe { libc::ioctl(out.as_raw_fd(), FICLONE, input.as_raw_fd()) } == 0;
        if cloned {
            return Ok(true);
        }
        drop(out);
        let _ = fs::remove_file(dst);
        Ok(false)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (input, dst);
        Ok(false)
    }
}

pub(crate) fn clone_or_copy(src: &Path, dst: &Path) -> Result<bool> {
    let mut input = open_regular_read(src)?;
    let meta = input.metadata()?;
    #[cfg(target_os = "macos")]
    {
        if try_reflink(src, dst)? {
            return Ok(true);
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;
        let mut out = File::create_new(dst)?;
        #[cfg(any(
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))]
        const FICLONE: libc::Ioctl = 0x8004_9409 as libc::Ioctl;
        #[cfg(not(any(
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        )))]
        const FICLONE: libc::Ioctl = 0x4004_9409 as libc::Ioctl;
        // SAFETY: both file descriptors are open regular files for the duration of the ioctl.
        let cloned = unsafe { libc::ioctl(out.as_raw_fd(), FICLONE, input.as_raw_fd()) } == 0;
        if !cloned && let Err(err) = io::copy(&mut input, &mut out) {
            drop(out);
            let _ = fs::remove_file(dst);
            return Err(err.into());
        }
        if let Ok(mtime) = meta.modified() {
            let _ = out.set_modified(mtime);
        }
        let _ = out.set_permissions(fs::Permissions::from_mode(
            meta.permissions().mode() & 0o777,
        ));
        Ok(cloned)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut out = File::create_new(dst)?;
        preallocate_file(&out, meta.len());
        if let Err(err) = io::copy(&mut input, &mut out) {
            drop(out);
            let _ = fs::remove_file(dst);
            return Err(err.into());
        }
        if let Ok(mtime) = meta.modified() {
            let _ = out.set_modified(mtime);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = out.set_permissions(fs::Permissions::from_mode(
                meta.permissions().mode() & 0o777,
            ));
        }
        Ok(false)
    }
}

pub(crate) fn spawn_detached(cmd: &mut std::process::Command) -> Result<u32> {
    use std::process::Stdio;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const BELOW_NORMAL_PRIORITY_CLASS: u32 = 0x0000_4000;
        cmd.creation_flags(
            CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | BELOW_NORMAL_PRIORITY_CLASS,
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: setsid and nice are async-signal-safe and touch no Rust allocations.
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                libc::nice(10);
                Ok(())
            });
        }
    }
    Ok(cmd.spawn()?.id())
}

#[cfg(windows)]
pub(crate) fn set_file_metadata_no_write(path: &Path, mtime: SystemTime) -> Result<()> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_WRITE_ATTRIBUTES,
    };
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .with_context(|| format!("open attributes {path:?}"))?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "expected regular file {path:?}");
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        ensure!(is_wof_file_handle(&file), "expected regular file {path:?}");
    }
    file.set_modified(mtime)?;
    Ok(())
}

#[cfg(unix)]
pub(crate) fn set_file_metadata_no_write(path: &Path, mtime: SystemTime, mode: u32) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open metadata {path:?}"))?;
    let meta = file.metadata()?;
    ensure!(
        is_plain(&meta) && meta.is_file(),
        "expected regular file {path:?}"
    );
    file.set_modified(mtime)?;
    file.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
    Ok(())
}

#[cfg(not(any(windows, unix)))]
pub(crate) fn set_file_metadata_no_write(path: &Path, mtime: SystemTime) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("open metadata {path:?}"))?;
    file.set_modified(mtime)?;
    Ok(())
}

pub(crate) fn file_link_count(file: &File) -> io::Result<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ok(file.metadata()?.nlink())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
        // SAFETY: file owns a live handle and info is writable for the entire call.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call succeeded and initialized the structure.
        Ok(u64::from(unsafe { info.assume_init() }.nNumberOfLinks))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        Ok(1)
    }
}

pub(crate) fn path_link_count(path: &Path, meta: &Metadata) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = path;
        Some(meta.nlink())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        let _ = meta;
        OpenOptions::new()
            .access_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .and_then(|f| file_link_count(&f))
            .ok()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, meta);
        None
    }
}

pub(crate) fn single_link(file: &File) -> Result<bool> {
    #[cfg(any(unix, windows))]
    {
        Ok(file_link_count(file)? == 1)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = file;
        anyhow::bail!("cannot check link count on this platform")
    }
}

#[cfg(not(windows))]
pub(crate) fn available_space(path: impl AsRef<Path>) -> io::Result<u64> {
    fs2::available_space(path)
}

#[cfg(windows)]
pub(crate) fn available_space(path: impl AsRef<Path>) -> io::Result<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let mut name: Vec<_> = path.as_ref().as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    name.push(0);
    let mut available = 0;
    // SAFETY: terminated directory name, writable caller quota, optional outputs omitted.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            name.as_ptr(),
            &mut available,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(available)
    }
}

pub(crate) fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let file = open_regular_read(path)?;
    let meta = file.metadata()?;
    ensure!(meta.len() <= 64 << 20, "invalid metadata");
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take((64 << 20) + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 64 << 20, "oversize metadata");
    Ok(serde_json::from_slice(&bytes)?)
}

pub(crate) fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn persist_with_retry(tmp: tempfile::NamedTempFile, path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        let mut tmp = tmp;
        for attempt in 0..10u64 {
            match tmp.persist(path) {
                Ok(_) => return Ok(()),
                Err(err)
                    if attempt < 9
                        && (err.error.kind() == io::ErrorKind::PermissionDenied
                            || matches!(err.error.raw_os_error(), Some(5 | 32))) =>
                {
                    tmp = err.file;
                    std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 5));
                }
                Err(err) => return Err(err.error.into()),
            }
        }
        unreachable!()
    }
    #[cfg(not(windows))]
    {
        tmp.persist(path)?;
        Ok(())
    }
}

pub(crate) fn persist_noclobber_with_retry(
    tmp: tempfile::NamedTempFile,
    path: &Path,
) -> Result<bool> {
    #[cfg(windows)]
    {
        let mut tmp = tmp;
        for attempt in 0..10u64 {
            match tmp.persist_noclobber(path) {
                Ok(_) => return Ok(true),
                Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
                Err(err)
                    if attempt < 9
                        && (err.error.kind() == io::ErrorKind::PermissionDenied
                            || matches!(err.error.raw_os_error(), Some(5 | 32))) =>
                {
                    tmp = err.file;
                    std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 5));
                }
                Err(err) => return Err(err.error.into()),
            }
        }
        unreachable!()
    }
    #[cfg(not(windows))]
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
        for attempt in 0..10u64 {
            match fs::rename(src, dst) {
                Ok(()) => return Ok(()),
                Err(err)
                    if attempt < 9
                        && (err.kind() == io::ErrorKind::PermissionDenied
                            || matches!(err.raw_os_error(), Some(5 | 32))) =>
                {
                    std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 5));
                }
                Err(err) => return Err(err),
            }
        }
        unreachable!()
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)
    }
}

#[cfg(windows)]
fn clear_readonly_tree(root: &Path) {
    use std::os::windows::{ffi::OsStrExt, fs::MetadataExt};
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_READONLY, SetFileAttributesW};
    let mut stack = vec![root.to_owned()];
    while let Some(path) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !is_plain_path(&path, &meta) {
            continue;
        }
        let attrs = meta.file_attributes();
        if attrs & FILE_ATTRIBUTE_READONLY != 0 {
            let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let cleared = attrs & !FILE_ATTRIBUTE_READONLY;
            // SAFETY: wide is a valid NUL-terminated UTF-16 path string.
            unsafe {
                SetFileAttributesW(wide.as_ptr(), cleared);
            }
        }
        if meta.is_dir()
            && let Ok(entries) = fs::read_dir(&path)
        {
            for entry in entries.flatten() {
                stack.push(entry.path());
            }
        }
    }
}

pub(crate) fn remove_dir_all_safe(path: &Path) -> Result<()> {
    let clean = strip_trailing_sep(path);
    match clean.symlink_metadata() {
        Ok(m) => ensure!(
            is_plain(&m) && m.is_dir(),
            "unsafe directory: {}",
            path.display()
        ),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    }
    #[cfg(windows)]
    {
        let mut last_err = None;
        for attempt in 0..6u64 {
            match fs::remove_dir_all(&clean) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(err)
                    if attempt < 5
                        && (err.kind() == io::ErrorKind::PermissionDenied
                            || matches!(err.raw_os_error(), Some(5 | 32))) =>
                {
                    if attempt == 0 {
                        clear_readonly_tree(&clean);
                    }
                    last_err = Some(err);
                    std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 10));
                }
                Err(err) => return Err(err.into()),
            }
        }
        match last_err {
            Some(err) => Err(err.into()),
            None => Ok(()),
        }
    }
    #[cfg(not(windows))]
    {
        match fs::remove_dir_all(&clean) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

pub(crate) fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write_json_atomic(path, value, true)
}

pub(crate) fn write_json_atomic(path: &Path, value: &impl Serialize, durable: bool) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().context("missing parent")?)?;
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
    persist_with_retry(tmp, path)?;
    if durable {
        sync_parent_dir(path);
    }
    Ok(())
}

pub(crate) fn write_bytes_atomic(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path.parent().context("missing parent")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(content)?;
    tmp.as_file().sync_all()?;
    persist_with_retry(tmp, path)?;
    sync_parent_dir(path);
    Ok(())
}

pub(crate) fn write_text_atomic(path: &Path, content: &str) -> Result<()> {
    write_bytes_atomic(path, content.as_bytes())
}

#[cfg(unix)]
fn is_unmounted_posix_mount(project: &Path) -> bool {
    use std::ffi::OsStr;
    let comps: Vec<&OsStr> = project.components().map(|c| c.as_os_str()).collect();
    let mount_depth = match comps.as_slice() {
        [root, top, _, ..]
            if *root == OsStr::new("/")
                && (*top == OsStr::new("mnt") || *top == OsStr::new("Volumes")) =>
        {
            Some(3)
        }
        [root, top, _, _, ..] if *root == OsStr::new("/") && *top == OsStr::new("media") => Some(4),
        [root, run, media, _, _, ..]
            if *root == OsStr::new("/")
                && *run == OsStr::new("run")
                && *media == OsStr::new("media") =>
        {
            Some(5)
        }
        _ => None,
    };
    let Some(depth) = mount_depth else {
        return false;
    };
    let mount_point: PathBuf = comps[..depth].iter().collect();
    match fs::read_dir(&mount_point) {
        Ok(mut entries) => entries.next().is_none(),
        Err(_) => true,
    }
}

pub(crate) fn project_missing(project: &Path) -> bool {
    let Some(root) = project.ancestors().last() else {
        return false;
    };
    if !root.exists() {
        return false;
    }
    #[cfg(unix)]
    if is_unmounted_posix_mount(project) {
        return false;
    }
    matches!(
        fs::symlink_metadata(project),
        Err(e) if e.kind() == io::ErrorKind::NotFound
    )
}

pub(crate) fn canonical_path_string(path: &Path) -> Result<String> {
    if path.try_exists()? {
        return Ok(path.canonicalize()?.to_string_lossy().into_owned());
    }
    let abs = std::path::absolute(path)?;
    let mut cur = PathBuf::new();
    let mut rest = Vec::new();
    let mut missing = false;
    for comp in abs.components() {
        if !missing {
            match comp {
                Component::Prefix(p) => cur.push(p.as_os_str()),
                Component::RootDir => cur.push(comp.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    if cur.try_exists()? {
                        cur = cur.canonicalize()?;
                    }
                    cur.pop();
                }
                Component::Normal(c) => {
                    let next = cur.join(c);
                    if next.try_exists()? {
                        cur = next;
                    } else {
                        missing = true;
                        rest.push(comp);
                    }
                }
            }
        } else {
            rest.push(comp);
        }
    }
    let mut base = if cur.try_exists()? {
        cur.canonicalize()?
    } else {
        cur
    };
    for comp in rest {
        match comp {
            Component::Normal(c) => base.push(c),
            Component::ParentDir => {
                base.pop();
            }
            _ => {}
        }
        if base.try_exists().unwrap_or(false)
            && let Ok(canon) = base.canonicalize()
        {
            base = canon;
        }
    }
    Ok(base.to_string_lossy().into_owned())
}

pub(crate) fn sha256_file(path: &Path, max_bytes: u64) -> Result<Option<String>> {
    match path.symlink_metadata() {
        Ok(m) => ensure!(
            is_plain_path(path, &m) && m.is_file(),
            "unsafe file: {}",
            path.display()
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let file = open_regular_read(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.len() <= max_bytes,
        "file too large: {}",
        path.display()
    );
    let mut reader = file.take(max_bytes.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        ensure!(total <= max_bytes, "file too large: {}", path.display());
        hasher.update(&buf[..n]);
    }
    Ok(Some(hex::encode(hasher.finalize())))
}

pub(crate) fn env_cargo_target_dir_with_source() -> Option<(PathBuf, &'static str)> {
    for key in ["CARGO_TARGET_DIR", "CARGO_BUILD_TARGET_DIR"] {
        if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            return Some((PathBuf::from(val), key));
        }
    }
    None
}

pub(crate) fn env_cargo_target_dir() -> Option<PathBuf> {
    env_cargo_target_dir_with_source().map(|(path, _)| path)
}

pub(crate) fn debug_enabled() -> bool {
    std::env::var_os("DYRUST_DEBUG").is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

pub(crate) fn debug_log(area: &str, msg: impl std::fmt::Display) {
    if debug_enabled() {
        eprintln!("dyrust[debug][{area}]: {msg}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes_across_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(2048), "2.00 KiB");
        assert_eq!(format_bytes(3 << 20), "3.00 MiB");
        assert_eq!(format_bytes(4 << 30), "4.00 GiB");
        assert_eq!(format_bytes(5 << 40), "5.00 TiB");
    }

    #[test]
    fn canonical_path_string_matches_before_and_after_creation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let nested = temp.path().join("a/b/c");
        let before = canonical_path_string(&nested)?;
        fs::create_dir_all(&nested)?;
        let after = canonical_path_string(&nested)?;
        assert_eq!(before, after);

        let dotdot = temp.path().join("missing/../target");
        let before_dd = canonical_path_string(&dotdot)?;
        fs::create_dir_all(temp.path().join("target"))?;
        let after_dd = canonical_path_string(&temp.path().join("target"))?;
        assert_eq!(before_dd, after_dd);
        Ok(())
    }

    #[test]
    fn remove_dir_all_safe_clears_readonly_files_and_sha256_enforces_limit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("ro");
        fs::create_dir_all(&dir)?;
        let file = dir.join("pack.idx");
        fs::write(&file, b"readonly-data")?;
        let mut perms = fs::metadata(&file)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(&file, perms)?;

        assert!(sha256_file(&file, 4).is_err());
        assert!(sha256_file(&file, 64)?.is_some());
        assert!(remove_dir_all_safe(&file).is_err());

        remove_dir_all_safe(&dir)?;
        assert!(!dir.exists());
        remove_dir_all_safe(&dir)?;
        Ok(())
    }

    #[test]
    fn project_missing_distinguishes_existing_and_deleted_dirs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let ws = temp.path().join("ws");
        fs::create_dir(&ws)?;
        assert!(!project_missing(&ws));
        fs::remove_dir(&ws)?;
        assert!(project_missing(&ws));
        Ok(())
    }

    #[test]
    fn clone_or_copy_preserves_contents_and_rejects_existing_dest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src = temp.path().join("src");
        let dst = temp.path().join("dst");
        let payload = vec![5u8; 4096];
        fs::write(&src, &payload)?;
        let _ = clone_or_copy(&src, &dst)?;
        assert_eq!(fs::read(&dst)?, payload);
        assert!(clone_or_copy(&src, &dst).is_err());
        Ok(())
    }

    #[test]
    fn strip_trailing_sep_removes_trailing_separators() {
        assert_eq!(strip_trailing_sep(Path::new("a/b/")), PathBuf::from("a/b"));
        assert_eq!(
            strip_trailing_sep(Path::new("a/b///")),
            PathBuf::from("a/b")
        );
        assert_eq!(strip_trailing_sep(Path::new("/")), PathBuf::from("/"));
        #[cfg(windows)]
        assert_eq!(
            strip_trailing_sep(Path::new(r"C:\foo\bar\")),
            PathBuf::from(r"C:\foo\bar")
        );
    }

    #[test]
    fn shared_and_nonblocking_exclusive_locks_behave_as_expected() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let lock = temp.path().join("gc.lock");
        assert!(!is_lock_held(&lock));

        let sh1 = open_lock_shared(&lock)?;
        let sh2 = open_lock_shared(&lock)?;
        assert!(is_lock_held(&lock));
        assert!(try_open_lock_exclusive(&lock)?.is_none());
        drop(sh1);
        drop(sh2);
        assert!(!is_lock_held(&lock));

        let ex = try_open_lock_exclusive(&lock)?.unwrap();
        assert!(is_lock_held(&lock));
        assert!(try_open_lock_exclusive(&lock)?.is_none());
        drop(ex);
        assert!(!is_lock_held(&lock));
        Ok(())
    }

    #[test]
    fn open_blob_read_validates_single_link_and_size() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("blob");
        let payload = vec![0x42u8; 4096];
        fs::write(&file, &payload)?;
        let (mut handle, size) = open_blob_read(&file)?;
        assert_eq!(size, payload.len() as u64);
        let mut out = Vec::new();
        handle.read_to_end(&mut out)?;
        assert_eq!(out, payload);
        drop(handle);

        let alias = temp.path().join("alias");
        fs::hard_link(&file, &alias)?;
        assert!(open_blob_read(&file).is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn open_blob_read_supports_wof_compressed_blobs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let objects = temp.path().join("objects");
        fs::create_dir(&objects)?;
        let dest = temp.path().join("restored.rlib");
        let payload = vec![0x5Au8; 128 * 1024];
        let key = hex::encode(Sha256::digest(&payload));
        let blob_path = objects.join(&key);
        let mut raw_blob = Vec::with_capacity(8 + payload.len());
        raw_blob.extend_from_slice(b"DyRaw01\0");
        raw_blob.extend_from_slice(&payload);
        fs::write(&blob_path, &raw_blob)?;
        crate::blob::verify(&objects, &key, payload.len() as u64)?;
        let compressed = crate::os_compress::compress_file_in_place(
            &blob_path,
            crate::os_compress::CompressionBackend::WindowsWofLzx,
        )?;
        assert!(compressed);
        let meta = blob_path.symlink_metadata()?;
        assert!(file_disk_bytes(&blob_path, &meta) < meta.len());
        assert!(!crate::os_compress::compress_file_in_place(
            &blob_path,
            crate::os_compress::CompressionBackend::WindowsWofLzx,
        )?);

        let (mut handle, size) = open_blob_read(&blob_path)?;
        assert_eq!(size, meta.len());
        let mut raw = Vec::new();
        handle.read_to_end(&mut raw)?;
        assert_eq!(raw, raw_blob);
        drop(handle);

        crate::blob::restore(&objects, &key, payload.len() as u64, &dest)?;
        assert_eq!(fs::read(&dest)?, payload);

        let alias = temp.path().join("alias");
        fs::hard_link(&blob_path, &alias)?;
        assert!(open_blob_read(&blob_path).is_err());
        Ok(())
    }

    #[test]
    fn same_volume_handles_nested_nonexistent_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let a = temp.path().join("nested/dir/a");
        let b = temp.path().join("other/b");
        assert_eq!(same_volume(&a, &b), Some(true));
        Ok(())
    }
}

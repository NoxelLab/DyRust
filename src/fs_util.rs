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

pub(crate) fn create_dir_all_synced(path: &Path) -> Result<()> {
    let clean = strip_trailing_sep(path);
    let mut missing = Vec::new();
    let mut cur = clean.as_path();
    loop {
        match cur.symlink_metadata() {
            Ok(m) => {
                #[cfg(target_os = "macos")]
                let macos_sys_link = cur != clean.as_path()
                    && matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc"))
                    && m.file_type().is_symlink()
                    && fs::metadata(cur).is_ok_and(|target| target.is_dir());
                #[cfg(not(target_os = "macos"))]
                let macos_sys_link = false;
                ensure!(
                    macos_sys_link || (is_plain(&m) && m.is_dir()),
                    "unsafe directory: {}",
                    cur.display()
                );
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                missing.push(cur.to_owned());
                let Some(parent) = cur.parent() else {
                    return Err(e.into());
                };
                if parent.as_os_str().is_empty() {
                    break;
                }
                cur = parent;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let mut created = Vec::new();
    let res = (|| -> Result<()> {
        for dir in missing.into_iter().rev() {
            match fs::create_dir(&dir) {
                Ok(()) => {
                    created.push(dir.clone());
                    ensure_dir(&dir)?;
                    if let Some(parent) = dir.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        sync_dir_strict(parent)?;
                    }
                }
                Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => ensure_dir(&dir)?,
                Err(ce) => return Err(ce.into()),
            }
        }
        Ok(())
    })();
    if let Err(err) = res {
        for dir in created.into_iter().rev() {
            let _ = fs::remove_dir(&dir);
        }
        return Err(err);
    }
    Ok(())
}

pub(crate) fn sync_dir_ancestors_strict(dir: &Path) -> Result<()> {
    sync_dir_strict(dir)?;
    let canon = fs::canonicalize(dir)?;
    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        canon.symlink_metadata()?.dev()
    };
    for anc in canon.ancestors().skip(1) {
        if anc.as_os_str().is_empty() {
            break;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = anc.symlink_metadata()?;
            if meta.dev() != root_dev {
                break;
            }
        }
        sync_dir_strict(anc)?;
    }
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
            Ok(()) => {
                ensure_dir(&clean)?;
                if let Some(parent) = clean.parent() {
                    sync_dir(parent)?;
                }
                Ok(())
            }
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

#[cfg(all(test, target_os = "linux"))]
type ReflinkFailHook = Box<dyn FnOnce(&Path)>;

#[cfg(all(test, target_os = "linux"))]
std::thread_local! {
    static AFTER_REFLINK_FAIL_HOOK: std::cell::RefCell<Option<(PathBuf, ReflinkFailHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, target_os = "linux"))]
fn after_reflink_fail_hook(dst: &Path) {
    let hook = AFTER_REFLINK_FAIL_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == dst);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(dst);
    }
}

pub(crate) fn try_reflink(src: &Path, dst: &Path) -> Result<bool> {
    Ok(try_reflink_with_id(src, dst)?.is_some())
}

#[cfg(target_os = "macos")]
struct MacosReflinkStageGuard {
    parent_fd: std::os::fd::OwnedFd,
    stage_name: std::ffi::CString,
    stage_dir_fd: std::os::fd::OwnedFd,
    stage_dev: libc::dev_t,
    stage_ino: libc::ino_t,
    out_expected: Option<(libc::dev_t, libc::ino_t)>,
    euid: libc::uid_t,
}

#[cfg(target_os = "macos")]
impl Drop for MacosReflinkStageGuard {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: parent_fd is live, stage_name is NUL-terminated, and st is writable.
        if unsafe {
            libc::fstatat(
                self.parent_fd.as_raw_fd(),
                self.stage_name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return;
        }
        // SAFETY: fstatat succeeded and initialized st.
        let st = unsafe { st.assume_init() };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || st.st_dev != self.stage_dev
            || st.st_ino != self.stage_ino
            || st.st_uid != self.euid
            || (st.st_mode & 0o777) != 0o700
        {
            return;
        }
        if let Some((ed, ei)) = self.out_expected.take() {
            let mut out_st = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: stage_dir_fd is live, c"out" is NUL-terminated, and out_st is writable.
            if unsafe {
                libc::fstatat(
                    self.stage_dir_fd.as_raw_fd(),
                    c"out".as_ptr(),
                    out_st.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == 0
            {
                // SAFETY: fstatat succeeded and initialized out_st.
                let out_st = unsafe { out_st.assume_init() };
                if (out_st.st_mode & libc::S_IFMT) == libc::S_IFREG
                    && out_st.st_dev == ed
                    && out_st.st_ino == ei
                {
                    // SAFETY: stage_dir_fd is live and c"out" is NUL-terminated.
                    unsafe {
                        libc::unlinkat(self.stage_dir_fd.as_raw_fd(), c"out".as_ptr(), 0);
                    }
                }
            }
        }
        // SAFETY: parent_fd is live and stage_name is NUL-terminated.
        unsafe {
            libc::unlinkat(
                self.parent_fd.as_raw_fd(),
                self.stage_name.as_ptr(),
                libc::AT_REMOVEDIR,
            );
        }
    }
}

pub(crate) fn try_reflink_with_id(src: &Path, dst: &Path) -> Result<Option<crate::scan::Id>> {
    let input = open_regular_read(src)?;
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        unsafe extern "C" {
            fn fclonefileat(
                srcfd: libc::c_int,
                dst_dirfd: libc::c_int,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }
        let src_meta = input.metadata()?;
        let src_len = src_meta.len();
        let src_dev = src_meta.dev();
        let src_ino = src_meta.ino();
        let Some(dst_parent) = dst.parent() else {
            return Ok(None);
        };
        let dst_parent = if dst_parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dst_parent
        };
        let Some(dst_fname) = dst.file_name() else {
            return Ok(None);
        };
        let Ok(c_parent) = CString::new(dst_parent.as_os_str().as_bytes()) else {
            return Ok(None);
        };
        let Ok(c_dst_name) = CString::new(dst_fname.as_bytes()) else {
            return Ok(None);
        };
        // SAFETY: c_parent is NUL-terminated.
        let raw_parent_fd = unsafe {
            libc::open(
                c_parent.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_parent_fd < 0 {
            return Ok(None);
        }
        // SAFETY: open succeeded and returned a unique owned file descriptor.
        let parent_fd = unsafe { OwnedFd::from_raw_fd(raw_parent_fd) };
        let mut parent_st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: parent_fd is live and parent_st is writable.
        if unsafe { libc::fstat(parent_fd.as_raw_fd(), parent_st.as_mut_ptr()) } != 0 {
            return Ok(None);
        }
        // SAFETY: fstat succeeded and initialized parent_st.
        let parent_st = unsafe { parent_st.assume_init() };
        if (parent_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Ok(None);
        }
        let parent_dev = parent_st.st_dev;
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        let stage_dir = tempfile::Builder::new()
            .prefix(".dyrust-reflink-stage-")
            .rand_bytes(10)
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(dst_parent)?;
        let stage_path = stage_dir.keep();
        let Some(stage_fname) = stage_path.file_name() else {
            return Ok(None);
        };
        let Ok(stage_name) = CString::new(stage_fname.as_bytes()) else {
            return Ok(None);
        };
        // SAFETY: parent_fd is live and stage_name is NUL-terminated.
        let raw_stage_fd = unsafe {
            libc::openat(
                parent_fd.as_raw_fd(),
                stage_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_stage_fd < 0 {
            return Ok(None);
        }
        // SAFETY: openat succeeded and returned a unique owned file descriptor.
        let stage_dir_fd = unsafe { OwnedFd::from_raw_fd(raw_stage_fd) };
        let mut stage_st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: stage_dir_fd is live and stage_st is writable.
        if unsafe { libc::fstat(stage_dir_fd.as_raw_fd(), stage_st.as_mut_ptr()) } != 0 {
            return Ok(None);
        }
        // SAFETY: fstat succeeded and initialized stage_st.
        let stage_st = unsafe { stage_st.assume_init() };
        if (stage_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || stage_st.st_dev != parent_dev
            || stage_st.st_uid != euid
            || (stage_st.st_mode & 0o777) != 0o700
        {
            return Ok(None);
        }
        let mut stage_guard = MacosReflinkStageGuard {
            parent_fd,
            stage_name,
            stage_dir_fd,
            stage_dev: stage_st.st_dev,
            stage_ino: stage_st.st_ino,
            out_expected: None,
            euid,
        };
        // SAFETY: input and stage_dir_fd are live fds and c"out" is NUL-terminated.
        let rc = unsafe {
            fclonefileat(
                input.as_raw_fd(),
                stage_guard.stage_dir_fd.as_raw_fd(),
                c"out".as_ptr(),
                0,
            )
        };
        if rc != 0 {
            return Ok(None);
        }
        // SAFETY: stage_dir_fd is live and c"out" is NUL-terminated.
        let raw_cloned = unsafe {
            libc::openat(
                stage_guard.stage_dir_fd.as_raw_fd(),
                c"out".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_cloned < 0 {
            return Ok(None);
        }
        // SAFETY: openat succeeded and returned a unique owned file descriptor.
        let cloned_file = unsafe { File::from_raw_fd(raw_cloned) };
        let mut cloned_st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: cloned_file is live and cloned_st is writable.
        if unsafe { libc::fstat(cloned_file.as_raw_fd(), cloned_st.as_mut_ptr()) } != 0 {
            return Ok(None);
        }
        // SAFETY: fstat succeeded and initialized cloned_st.
        let cloned_st = unsafe { cloned_st.assume_init() };
        let Ok(cloned_len) = u64::try_from(cloned_st.st_size) else {
            return Ok(None);
        };
        let cloned_meta = cloned_file.metadata()?;
        if (cloned_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || cloned_st.st_uid != euid
            || u64::from(cloned_st.st_nlink) != 1
            || cloned_st.st_dev != parent_dev
            || cloned_len != src_len
            || (cloned_meta.dev(), cloned_meta.ino()) == (src_dev, src_ino)
        {
            return Ok(None);
        }
        let created_id = crate::scan::identity_from_file(dst, &cloned_file)?;
        stage_guard.out_expected = Some((cloned_st.st_dev, cloned_st.st_ino));
        // SAFETY: dir_fds are live and CStrings are NUL-terminated.
        let linked = unsafe {
            libc::linkat(
                stage_guard.stage_dir_fd.as_raw_fd(),
                c"out".as_ptr(),
                stage_guard.parent_fd.as_raw_fd(),
                c_dst_name.as_ptr(),
                0,
            )
        };
        if linked != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::AlreadyExists {
                return Err(err.into());
            }
            return Ok(None);
        }
        drop(stage_guard);
        let dst_ok = open_regular_read(dst)
            .ok()
            .and_then(|f| crate::scan::identity_from_file(dst, &f).ok())
            .as_ref()
            == Some(&created_id);
        drop(cloned_file);
        Ok(dst_ok.then_some(created_id))
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let out = File::create_new(dst)?;
        let created_id = crate::scan::identity_from_file(dst, &out)?;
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
            return Ok(Some(created_id));
        }
        #[cfg(all(test, target_os = "linux"))]
        after_reflink_fail_hook(dst);
        let still_ours = open_regular_read(dst)
            .ok()
            .and_then(|f| crate::scan::identity_from_file(dst, &f).ok())
            .as_ref()
            == Some(&created_id);
        if still_ours {
            let _ = fs::remove_file(dst);
        }
        drop(out);
        Ok(None)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (input, dst);
        Ok(None)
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

pub(crate) fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = open_regular_read(path)?;
    let meta = file.metadata()?;
    ensure!(meta.len() <= max_bytes, "invalid metadata");
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    let limit = max_bytes.checked_add(1).context("metadata size overflow")?;
    file.take(limit).read_to_end(&mut bytes)?;
    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    ensure!(bytes.len() <= max_usize, "oversize metadata");
    Ok(bytes)
}

pub(crate) fn serialize_path_lossy<S: serde::Serializer>(
    path: &Path,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_str(&path.to_string_lossy())
}

pub(crate) fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = read_bounded_regular_file(path, 64 << 20)?;
    Ok(serde_json::from_slice(&bytes)?)
}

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

#[cfg(all(test, unix))]
type UnixPersistHook = Box<dyn FnOnce(&Path)>;

#[cfg(all(test, unix))]
std::thread_local! {
    static FAIL_UNIX_PERSIST_NOCLOBBER_ONCE: std::cell::RefCell<Option<(PathBuf, UnixPersistHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
fn take_unix_persist_noclobber_hook(dst: &Path, src: &Path) {
    let hook = FAIL_UNIX_PERSIST_NOCLOBBER_ONCE.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == dst);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(src);
    }
}

#[cfg(all(test, windows))]
type PersistRetryHook = Box<dyn FnOnce(&Path)>;

#[cfg(all(test, windows))]
std::thread_local! {
    static FAIL_DURABLE_PERSIST_ONCE: std::cell::RefCell<Option<(PathBuf, PersistRetryHook)>> = const { std::cell::RefCell::new(None) };
    static AFTER_WINDOWS_PREV_RENAME_HOOK: std::cell::RefCell<Option<(PathBuf, PersistRetryHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, windows))]
fn take_after_windows_prev_rename_hook(dst: &Path) {
    let hook = AFTER_WINDOWS_PREV_RENAME_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == dst);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(dst);
    }
}

#[cfg(all(test, windows))]
fn take_durable_persist_hook(dst: &Path, src: &Path) -> bool {
    let hook = FAIL_DURABLE_PERSIST_ONCE.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == dst);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(src);
        true
    } else {
        false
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

pub(crate) fn open_regular_read_and_meta(path: &Path) -> Result<File> {
    #[cfg(unix)]
    {
        open_regular_read(path)
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            FILE_READ_DATA, FILE_WRITE_ATTRIBUTES,
        };
        let file = OpenOptions::new()
            .access_mode(FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .with_context(|| format!("open regular file {path:?}"))?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "expected regular file {path:?}");
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            ensure!(is_wof_file_handle(&file), "expected regular file {path:?}");
        }
        Ok(file)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let meta = fs::symlink_metadata(path)?;
        ensure!(
            is_plain_path(path, &meta) && meta.is_file(),
            "expected regular file {path:?}"
        );
        Ok(OpenOptions::new().read(true).write(true).open(path)?)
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

#[cfg(test)]
pub(crate) struct DirRemoveOnDrop(Option<(PathBuf, crate::scan::Id)>);

#[cfg(test)]
impl DirRemoveOnDrop {
    pub(crate) fn new(path: PathBuf, expected_id: crate::scan::Id) -> Self {
        Self(Some((path, expected_id)))
    }
}

#[cfg(test)]
impl Drop for DirRemoveOnDrop {
    fn drop(&mut self) {
        if let Some((path, expected_id)) = self.0.take() {
            let _ = remove_dir_all_checked(&path, &expected_id);
        }
    }
}

pub(crate) fn remove_empty_dir_checked(
    path: &Path,
    expected_id: &crate::scan::Id,
) -> io::Result<()> {
    if dir_identity(path).ok().as_ref() != Some(expected_id) {
        return Err(io::Error::other("directory identity changed before remove"));
    }
    fs::remove_dir(path)
}

pub(crate) struct EmptyDirRemoveOnDrop(Option<(PathBuf, crate::scan::Id)>);

impl EmptyDirRemoveOnDrop {
    pub(crate) fn new(path: PathBuf, expected_id: crate::scan::Id) -> Self {
        Self(Some((path, expected_id)))
    }

    pub(crate) fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for EmptyDirRemoveOnDrop {
    fn drop(&mut self) {
        if let Some((path, expected_id)) = self.0.take()
            && dir_identity(&path).ok().as_ref() == Some(&expected_id)
        {
            let _ = fs::remove_dir(&path);
        }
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
fn rename_handle_in_dir_windows(
    file: &File,
    parent: &Path,
    new_name: &std::ffi::OsStr,
) -> io::Result<()> {
    use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_RENAME_INFO, FileRenameInfo, SetFileInformationByHandle,
    };
    let dest = parent.join(new_name);
    let name_w: Vec<u16> = dest.as_os_str().encode_wide().chain(Some(0)).collect();
    if name_w.len() <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty rename target name",
        ));
    }
    let header = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
    let name_bytes = (name_w.len() - 1)
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or_else(|| io::Error::other("rename filename length overflow"))?;
    let copy_bytes = name_w
        .len()
        .checked_mul(std::mem::size_of::<u16>())
        .ok_or_else(|| io::Error::other("rename filename length overflow"))?;
    let total = header
        .checked_add(copy_bytes)
        .ok_or_else(|| io::Error::other("FILE_RENAME_INFO size overflow"))?;
    let alloc_len = total.max(std::mem::size_of::<FILE_RENAME_INFO>());
    let name_len_u32 =
        u32::try_from(name_bytes).map_err(|_| io::Error::other("rename filename too long"))?;
    let total_u32 =
        u32::try_from(total).map_err(|_| io::Error::other("FILE_RENAME_INFO size overflow"))?;
    let mut buf = vec![0u64; alloc_len.div_ceil(std::mem::size_of::<u64>())];
    // SAFETY: buf is 8-byte aligned and sized for at least FILE_RENAME_INFO and header + copy_bytes.
    unsafe {
        let ptr = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        (*ptr).Anonymous.ReplaceIfExists = false;
        (*ptr).RootDirectory = std::ptr::null_mut();
        (*ptr).FileNameLength = name_len_u32;
        std::ptr::copy_nonoverlapping(
            name_w.as_ptr().cast::<u8>(),
            buf.as_mut_ptr().cast::<u8>().add(header),
            copy_bytes,
        );
    }
    // SAFETY: file is live with DELETE access, buf holds a valid FILE_RENAME_INFO of total_u32 bytes.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileRenameInfo,
            buf.as_ptr().cast(),
            total_u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn set_delete_on_close_windows(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
    };
    let disp = FILE_DISPOSITION_INFO { DeleteFile: true };
    let size = u32::try_from(std::mem::size_of::<FILE_DISPOSITION_INFO>())
        .map_err(|_| io::Error::other("FILE_DISPOSITION_INFO size overflow"))?;
    // SAFETY: file is a live handle opened with DELETE and disp is valid for size bytes.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            std::ptr::from_ref(&disp).cast(),
            size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(windows)]
fn prepare_durable_temp(
    tmp: tempfile::NamedTempFile,
    path: &Path,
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
    file.sync_all()
        .with_context(|| format!("sync temp file before persisting {path:?}"))?;
    drop(file);
    Ok((src_path, expected_id, guard))
}

fn persist_with_retry_durable(
    tmp: tempfile::NamedTempFile,
    path: &Path,
    durable: bool,
) -> Result<()> {
    persist_with_retry_durable_checked(tmp, path, durable, None)
}

fn persist_with_retry_durable_checked(
    tmp: tempfile::NamedTempFile,
    path: &Path,
    durable: bool,
    expected_prev: Option<&StableFileFingerprint>,
) -> Result<()> {
    #[cfg(windows)]
    {
        if durable {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::{
                MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
            };
            let (src_path, expected_id, mut guard) = prepare_durable_temp(tmp, path)?;
            let src: Vec<u16> = src_path.as_os_str().encode_wide().chain(Some(0)).collect();
            let dst: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            let parent = path.parent().context("missing parent")?;
            let parent_id = expected_prev.map(|_| dir_identity(parent)).transpose()?;
            let orig_name = expected_prev
                .map(|_| path.file_name().context("missing target file name"))
                .transpose()?;
            for attempt in 0u64..10 {
                let pinned_parent = parent_id
                    .as_ref()
                    .map(|pid| open_pinned_dir_windows(parent, pid))
                    .transpose()?;
                let id_ok = open_regular_read(&src_path)
                    .ok()
                    .and_then(|f| crate::scan::identity_from_file(&src_path, &f).ok())
                    .as_ref()
                    == Some(&expected_id);
                if !id_ok {
                    guard.0 = None;
                    anyhow::bail!("temporary file identity changed before persisting {path:?}");
                }
                if let Some(prev) = expected_prev {
                    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
                    use windows_sys::Win32::Storage::FileSystem::{
                        DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
                        FILE_READ_ATTRIBUTES, FILE_READ_DATA,
                    };
                    #[cfg(all(test, windows))]
                    if take_durable_persist_hook(path, &src_path) {
                        std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 5));
                        continue;
                    }
                    let mut prev_file = match OpenOptions::new()
                        .access_mode(FILE_READ_DATA | FILE_READ_ATTRIBUTES | DELETE)
                        .share_mode(1)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                        .open(path)
                    {
                        Ok(f) => f,
                        Err(err)
                            if attempt < 9
                                && (err.kind() == io::ErrorKind::PermissionDenied
                                    || matches!(err.raw_os_error(), Some(5 | 32))) =>
                        {
                            std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 5));
                            continue;
                        }
                        Err(err) => return Err(err.into()),
                    };
                    let meta = prev_file.metadata()?;
                    ensure!(
                        meta.is_file()
                            && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
                        "existing metadata file type changed at {}",
                        path.display()
                    );
                    let actual_prev = hash_stable_open_file(&mut prev_file, path)?;
                    ensure!(
                        actual_prev == *prev,
                        "existing metadata file changed before replace at {}",
                        path.display()
                    );
                    let (Some(_pinned), Some(orig_leaf)) = (pinned_parent.as_ref(), orig_name)
                    else {
                        anyhow::bail!("missing pinned parent for {}", path.display());
                    };
                    let nonce = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos();
                    let backup_name = std::ffi::OsString::from(format!(
                        ".dyrust-prev-{}-{attempt}-{nonce:x}",
                        std::process::id()
                    ));
                    rename_handle_in_dir_windows(&prev_file, parent, &backup_name)?;
                    #[cfg(all(test, windows))]
                    take_after_windows_prev_rename_hook(path);
                    // SAFETY: src and dst are NUL-terminated UTF-16 paths valid for the call.
                    let ok =
                        unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), MOVEFILE_WRITE_THROUGH) };
                    if ok != 0 {
                        guard.0 = None;
                        let _ = set_delete_on_close_windows(&prev_file);
                        return Ok(());
                    }
                    let err = io::Error::last_os_error();
                    if let Err(restore_err) =
                        rename_handle_in_dir_windows(&prev_file, parent, orig_leaf)
                    {
                        let backup_path = parent.join(&backup_name);
                        return Err(err).with_context(|| {
                            format!(
                                "replace failed and restore failed ({restore_err}); previous file preserved at {}",
                                backup_path.display()
                            )
                        });
                    }
                    if matches!(err.raw_os_error(), Some(80 | 183)) {
                        return Err(err.into());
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
                #[cfg(all(test, windows))]
                if take_durable_persist_hook(path, &src_path) {
                    std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 5));
                    continue;
                }
                // SAFETY: src and dst are NUL-terminated UTF-16 paths valid for the call.
                let ok = unsafe {
                    MoveFileExW(
                        src.as_ptr(),
                        dst.as_ptr(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                    )
                };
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
            return Err(io::Error::last_os_error().into());
        }
        let mut tmp = tmp;
        let mut attempt = 0u64;
        loop {
            if let Some(prev) = expected_prev {
                ensure!(
                    hash_stable_regular_file(path).ok().as_ref() == Some(prev),
                    "existing metadata file changed before replace at {}",
                    path.display()
                );
            }
            match tmp.persist(path) {
                Ok(_) => return Ok(()),
                Err(err)
                    if attempt < 9
                        && (err.error.kind() == io::ErrorKind::PermissionDenied
                            || matches!(err.error.raw_os_error(), Some(5 | 32))) =>
                {
                    tmp = err.file;
                    attempt += 1;
                    std::thread::sleep(std::time::Duration::from_millis(attempt * 5));
                }
                Err(err) => return Err(err.error.into()),
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = durable;
        if let Some(prev) = expected_prev {
            ensure!(
                hash_stable_regular_file(path).ok().as_ref() == Some(prev),
                "existing metadata file changed before replace at {}",
                path.display()
            );
        }
        tmp.persist(path)?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
type UnixFallbackHardlinkHook = Box<dyn FnOnce(&Path, &Path)>;

#[cfg(all(test, unix))]
std::thread_local! {
    static FORCE_UNIX_NOCLOBBER_FALLBACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static AFTER_UNIX_FALLBACK_HARDLINK_HOOK: std::cell::RefCell<Option<(PathBuf, UnixFallbackHardlinkHook)>> = const { std::cell::RefCell::new(None) };
    static FAIL_UNIX_FALLBACK_UNLINK_ON: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
pub(crate) fn set_force_unix_noclobber_fallback(force: bool) -> bool {
    FORCE_UNIX_NOCLOBBER_FALLBACK.with(|flag| flag.replace(force))
}

#[cfg(all(test, unix))]
fn take_unix_fallback_hardlink_hook(dst: &Path, src: &Path) {
    let hook = AFTER_UNIX_FALLBACK_HARDLINK_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == dst);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(dst, src);
    }
}

pub(crate) fn persist_noclobber_with_retry(
    tmp: tempfile::NamedTempFile,
    path: &Path,
) -> Result<bool> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
        let (src_path, expected_id, mut guard) = prepare_durable_temp(tmp, path)?;
        let src: Vec<u16> = src_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let dst: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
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
            #[cfg(all(test, windows))]
            if take_durable_persist_hook(path, &src_path) {
                std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 5));
                continue;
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
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let (file, mut temp_path) = tmp.into_parts();
        temp_path.disable_cleanup(true);
        let src_path = temp_path.to_path_buf();
        drop(temp_path);
        let expected_id = crate::scan::identity_from_file(&src_path, &file)
            .with_context(|| format!("read temp identity before persisting {path:?}"))?;
        let mut guard = RemoveOnDrop(Some((src_path.clone(), expected_id)));
        #[cfg(all(test, unix))]
        take_unix_persist_noclobber_hook(path, &src_path);
        let src_matches = open_regular_read(&src_path)
            .ok()
            .and_then(|f| crate::scan::identity_from_file(&src_path, &f).ok())
            .as_ref()
            == Some(&expected_id);
        if !src_matches {
            guard.0 = None;
            anyhow::bail!("temporary file identity changed before persisting {path:?}");
        }
        let c_src = CString::new(src_path.as_os_str().as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid temp path {src_path:?}"))?;
        let c_dst = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid destination path {path:?}"))?;
        #[cfg(all(test, unix))]
        let try_atomic = !FORCE_UNIX_NOCLOBBER_FALLBACK.with(std::cell::Cell::get);
        #[cfg(not(all(test, unix)))]
        let try_atomic = true;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if try_atomic {
            #[cfg(target_os = "linux")]
            let atomic_rc = {
                // SAFETY: c_src and c_dst are valid NUL-terminated paths for renameat2(RENAME_NOREPLACE).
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
            let atomic_rc = {
                // SAFETY: c_src and c_dst are valid NUL-terminated paths for renamex_np(RENAME_EXCL).
                unsafe { libc::renamex_np(c_src.as_ptr(), c_dst.as_ptr(), libc::RENAME_EXCL) }
            };
            if atomic_rc == 0 {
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
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::AlreadyExists {
                drop(guard);
                drop(file);
                return Ok(false);
            }
            #[cfg(target_os = "linux")]
            let unsupported = matches!(
                err.raw_os_error(),
                Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
            );
            #[cfg(target_os = "macos")]
            let unsupported = matches!(err.raw_os_error(), Some(libc::ENOTSUP | libc::EINVAL));
            if !unsupported {
                drop(guard);
                drop(file);
                return Err(err.into());
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = (c_src, c_dst, try_atomic);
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
                #[cfg(all(test, unix))]
                take_unix_fallback_hardlink_hook(path, &src_path);
                let src_still_expected = open_regular_read(&src_path)
                    .ok()
                    .and_then(|f| crate::scan::identity_from_file(&src_path, &f).ok())
                    .as_ref()
                    == Some(&expected_id);
                if src_still_expected {
                    let unlink_res = {
                        #[cfg(all(test, unix))]
                        let injected = FAIL_UNIX_FALLBACK_UNLINK_ON.with(|slot| {
                            let mut cur = slot.borrow_mut();
                            if cur.as_deref() == Some(src_path.as_path()) {
                                *cur = None;
                                true
                            } else {
                                false
                            }
                        });
                        #[cfg(not(all(test, unix)))]
                        let injected = false;
                        if injected {
                            Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                "injected temp unlink error",
                            ))
                        } else {
                            fs::remove_file(&src_path)
                        }
                    };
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

#[cfg(test)]
std::thread_local! {
    static FAIL_REPLACE_ONCE_ON: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
struct ReplaceFailGuard(Option<PathBuf>);

#[cfg(test)]
impl Drop for ReplaceFailGuard {
    fn drop(&mut self) {
        FAIL_REPLACE_ONCE_ON.with(|slot| {
            *slot.borrow_mut() = self.0.take();
        });
    }
}

#[cfg(test)]
fn fail_replace_once_on(dst: PathBuf) -> ReplaceFailGuard {
    let prev = FAIL_REPLACE_ONCE_ON.with(|slot| slot.borrow_mut().replace(dst));
    ReplaceFailGuard(prev)
}

pub(crate) fn replace_file_with_retry_checked(
    src: &Path,
    dst: &Path,
    mut before_attempt: impl FnMut() -> bool,
) -> io::Result<()> {
    #[cfg(any(windows, test))]
    {
        let mut attempt = 0u64;
        loop {
            if !before_attempt() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "source or destination identity changed before replace",
                ));
            }
            #[cfg(test)]
            let injected = FAIL_REPLACE_ONCE_ON.with(|slot| {
                let mut cur = slot.borrow_mut();
                if cur.as_deref() == Some(dst) {
                    *cur = None;
                    true
                } else {
                    false
                }
            });
            #[cfg(not(test))]
            let injected = false;
            let res = if injected {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected replace retry error",
                ))
            } else {
                fs::rename(src, dst)
            };
            match res {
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
    #[cfg(not(any(windows, test)))]
    {
        if !before_attempt() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "source or destination identity changed before replace",
            ));
        }
        fs::rename(src, dst)
    }
}

#[cfg(test)]
type RemoveDirHook = Box<dyn FnOnce(&Path)>;

#[cfg(all(test, windows))]
std::thread_local! {
    static BEFORE_CLEAR_READONLY_HOOK: std::cell::RefCell<Option<(PathBuf, RemoveDirHook)>> = const { std::cell::RefCell::new(None) };
    static BEFORE_REMOVE_DIR_RETRY_HOOK: std::cell::RefCell<Option<(PathBuf, RemoveDirHook)>> = const { std::cell::RefCell::new(None) };
    static FAIL_REMOVE_DIR_ONCE_ON: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, windows))]
fn take_windows_remove_dir_hook(
    slot: &'static std::thread::LocalKey<std::cell::RefCell<Option<(PathBuf, RemoveDirHook)>>>,
    path: &Path,
) {
    let hook = slot.with(|cell| {
        let mut cur = cell.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == path);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(path);
    }
}

#[cfg(windows)]
fn clear_readonly_tree_checked(root: &Path, expected_id: &crate::scan::Id) -> Result<()> {
    use std::os::windows::{ffi::OsStrExt, fs::MetadataExt};
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_READONLY, SetFileAttributesW};
    let ensure_root = || -> Result<()> {
        match dir_identity(root) {
            Ok(id) if id == *expected_id => Ok(()),
            Ok(_) => anyhow::bail!("directory identity changed at {}", root.display()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    };
    let mut stack = vec![root.to_owned()];
    while let Some(path) = stack.pop() {
        ensure_root()?;
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !is_plain_path(&path, &meta) {
            continue;
        }
        let attrs = meta.file_attributes();
        if attrs & FILE_ATTRIBUTE_READONLY != 0 {
            let can_clear = if meta.is_dir() {
                true
            } else {
                open_regular_read(&path)
                    .ok()
                    .and_then(|file| file_link_count(&file).ok())
                    .is_some_and(|nlink| nlink == 1)
            };
            if can_clear {
                ensure_root()?;
                let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
                let cleared = attrs & !FILE_ATTRIBUTE_READONLY;
                // SAFETY: wide is a valid NUL-terminated UTF-16 path string.
                unsafe {
                    SetFileAttributesW(wide.as_ptr(), cleared);
                }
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
    Ok(())
}

pub(crate) fn remove_dir_all_checked(path: &Path, expected_id: &crate::scan::Id) -> Result<()> {
    let clean = strip_trailing_sep(path);
    let check_id = || -> Result<bool> {
        match dir_identity(&clean) {
            Ok(id) if id == *expected_id => Ok(true),
            Ok(_) => anyhow::bail!("directory identity changed at {}", path.display()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    };
    if !check_id()? {
        return Ok(());
    }
    #[cfg(windows)]
    {
        let mut last_err = None;
        for attempt in 0..6u64 {
            if attempt > 0 {
                #[cfg(all(test, windows))]
                take_windows_remove_dir_hook(&BEFORE_REMOVE_DIR_RETRY_HOOK, &clean);
            }
            if !check_id()? {
                return Ok(());
            }
            #[cfg(all(test, windows))]
            let injected = FAIL_REMOVE_DIR_ONCE_ON.with(|slot| {
                let mut cur = slot.borrow_mut();
                if cur.as_deref() == Some(clean.as_path()) {
                    *cur = None;
                    true
                } else {
                    false
                }
            });
            #[cfg(not(all(test, windows)))]
            let injected = false;
            let res = if injected {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "injected remove_dir_all error",
                ))
            } else {
                fs::remove_dir_all(&clean)
            };
            match res {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(err)
                    if attempt < 5
                        && (err.kind() == io::ErrorKind::PermissionDenied
                            || matches!(err.raw_os_error(), Some(5 | 32))) =>
                {
                    if attempt == 0 {
                        #[cfg(all(test, windows))]
                        take_windows_remove_dir_hook(&BEFORE_CLEAR_READONLY_HOOK, &clean);
                        clear_readonly_tree_checked(&clean, expected_id)?;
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
    let id = dir_identity(&clean)?;
    remove_dir_all_checked(&clean, &id)
}

pub(crate) fn hash_stable_regular_file_checked(
    path: &Path,
    require_single_link: bool,
) -> Result<StableFileFingerprint> {
    let mut file = open_regular_read(path)?;
    if require_single_link {
        ensure!(
            single_link(&file)?,
            "file is hard-linked at {}",
            path.display()
        );
    }
    let pre_meta = file.metadata()?;
    let pre_len = pre_meta.len();
    let pre_mtime = pre_meta.modified()?;
    let pre_id = crate::scan::identity_from_file(path, &file)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n)?);
        ensure!(
            total <= pre_len,
            "file grew while hashing {}",
            path.display()
        );
        hasher.update(&buf[..n]);
    }
    ensure!(
        total == pre_len,
        "file shrank while hashing {}",
        path.display()
    );
    let post_meta = file.metadata()?;
    let post_id = crate::scan::identity_from_file(path, &file)?;
    ensure!(
        post_id == pre_id && post_meta.len() == pre_len && post_meta.modified()? == pre_mtime,
        "file changed while hashing {}",
        path.display()
    );
    if require_single_link {
        ensure!(
            single_link(&file)?,
            "file became hard-linked while hashing {}",
            path.display()
        );
    }
    drop(file);
    let recheck = open_regular_read(path)?;
    let recheck_meta = recheck.metadata()?;
    let recheck_id = crate::scan::identity_from_file(path, &recheck)?;
    ensure!(
        recheck_id == pre_id
            && recheck_meta.len() == pre_len
            && recheck_meta.modified()? == pre_mtime,
        "file changed after hashing {}",
        path.display()
    );
    if require_single_link {
        ensure!(
            single_link(&recheck)?,
            "file became hard-linked after hashing {}",
            path.display()
        );
    }
    Ok((pre_id, pre_len, pre_mtime, hex::encode(hasher.finalize())))
}

pub(crate) fn hash_stable_regular_file(path: &Path) -> Result<StableFileFingerprint> {
    hash_stable_regular_file_checked(path, false)
}

pub(crate) type StableFileFingerprint = (crate::scan::Id, u64, SystemTime, String);

pub(crate) fn read_and_hash_stable_regular_file(
    path: &Path,
    max_bytes: u64,
) -> Result<(Vec<u8>, StableFileFingerprint)> {
    let mut file = open_regular_read(path)?;
    let pre_meta = file.metadata()?;
    let pre_len = pre_meta.len();
    ensure!(
        pre_len <= max_bytes,
        "file exceeds limit while reading {}",
        path.display()
    );
    let pre_mtime = pre_meta.modified()?;
    let pre_id = crate::scan::identity_from_file(path, &file)?;
    let mut bytes = Vec::with_capacity(usize::try_from(pre_len).unwrap_or(0));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n)?);
        ensure!(
            total <= pre_len,
            "file grew while reading {}",
            path.display()
        );
        hasher.update(&buf[..n]);
        bytes.extend_from_slice(&buf[..n]);
    }
    ensure!(
        total == pre_len,
        "file shrank while reading {}",
        path.display()
    );
    let post_meta = file.metadata()?;
    let post_id = crate::scan::identity_from_file(path, &file)?;
    ensure!(
        post_id == pre_id && post_meta.len() == pre_len && post_meta.modified()? == pre_mtime,
        "file changed while reading {}",
        path.display()
    );
    drop(file);
    let recheck = open_regular_read(path)?;
    let recheck_meta = recheck.metadata()?;
    let recheck_id = crate::scan::identity_from_file(path, &recheck)?;
    ensure!(
        recheck_id == pre_id
            && recheck_meta.len() == pre_len
            && recheck_meta.modified()? == pre_mtime,
        "file changed after reading {}",
        path.display()
    );
    Ok((
        bytes,
        (pre_id, pre_len, pre_mtime, hex::encode(hasher.finalize())),
    ))
}

pub(crate) fn validate_native_rel_path(root: &Path, path: &Path) -> Result<PathBuf> {
    let rel = path
        .strip_prefix(root)
        .with_context(|| format!("strip prefix {} from {}", root.display(), path.display()))?;
    let mut comps = rel.components();
    let first = comps
        .next()
        .with_context(|| format!("empty relative path under {}", root.display()))?;
    ensure!(
        matches!(first, Component::Normal(_)),
        "unsafe relative path component in {}",
        rel.display()
    );
    for comp in comps {
        ensure!(
            matches!(comp, Component::Normal(_)),
            "unsafe relative path component in {}",
            rel.display()
        );
    }
    Ok(rel.to_path_buf())
}

pub(crate) fn hash_stable_open_file(file: &mut File, path: &Path) -> Result<StableFileFingerprint> {
    let pre_meta = file.metadata()?;
    ensure!(
        is_plain(&pre_meta) && pre_meta.is_file(),
        "expected regular file {}",
        path.display()
    );
    let pre_len = pre_meta.len();
    let pre_mtime = pre_meta.modified()?;
    let pre_id = crate::scan::identity_from_file(path, file)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n)?);
        ensure!(
            total <= pre_len,
            "file grew while hashing {}",
            path.display()
        );
        hasher.update(&buf[..n]);
    }
    ensure!(
        total == pre_len,
        "file shrank while hashing {}",
        path.display()
    );
    let post_meta = file.metadata()?;
    let post_id = crate::scan::identity_from_file(path, file)?;
    ensure!(
        post_id == pre_id && post_meta.len() == pre_len && post_meta.modified()? == pre_mtime,
        "file changed while hashing {}",
        path.display()
    );
    Ok((pre_id, pre_len, pre_mtime, hex::encode(hasher.finalize())))
}

pub(crate) fn snapshot_owned_tree_checked(
    root: &Path,
    require_single_link: bool,
) -> Result<OwnedTreeInventory> {
    let root_id = dir_identity(root)?;
    let mut dirs = std::collections::BTreeMap::new();
    let mut files = std::collections::BTreeMap::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        for entry_res in fs::read_dir(&dir)? {
            let entry = entry_res?;
            let path = entry.path();
            let rel = validate_native_rel_path(root, &path)?;
            let meta = path.symlink_metadata()?;
            ensure!(
                is_plain_path(&path, &meta),
                "unexpected non-plain entry at {}",
                path.display()
            );
            if meta.is_dir() {
                let id = dir_identity(&path)?;
                dirs.insert(rel, id);
                stack.push(path);
            } else if meta.is_file() {
                let fp = hash_stable_regular_file_checked(&path, require_single_link)?;
                files.insert(rel, fp);
            } else {
                anyhow::bail!("unexpected entry type at {}", path.display());
            }
        }
    }
    ensure!(
        dir_identity(root).ok().as_ref() == Some(&root_id),
        "directory identity changed while snapshotting {}",
        root.display()
    );
    Ok(OwnedTreeInventory {
        root_id,
        dirs,
        files,
    })
}

pub(crate) fn snapshot_owned_tree(root: &Path) -> Result<OwnedTreeInventory> {
    snapshot_owned_tree_checked(root, false)
}

#[cfg(test)]
std::thread_local! {
    static BEFORE_OWNED_TREE_UNLINK_HOOK: std::cell::RefCell<Option<(PathBuf, RemoveDirHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn take_owned_tree_unlink_hook(clean: &Path) {
    let hook = BEFORE_OWNED_TREE_UNLINK_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| {
            want == clean
                || matches!(
                    (want.canonicalize(), clean.canonicalize()),
                    (Ok(a), Ok(b)) if a == b
                )
        });
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(clean);
    }
}

#[cfg(unix)]
pub(crate) fn open_dir_fd_at(
    parent_fd: Option<std::os::unix::io::RawFd>,
    name: &std::ffi::CStr,
    expected_id: &crate::scan::Id,
    display: &Path,
) -> Result<File> {
    use std::os::unix::io::FromRawFd;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = match parent_fd {
        None => {
            // SAFETY: name is a valid NUL-terminated path and flags open a directory without following symlinks.
            unsafe { libc::open(name.as_ptr(), flags) }
        }
        Some(pfd) => {
            // SAFETY: pfd is a live open directory descriptor and name is a valid NUL-terminated component.
            unsafe { libc::openat(pfd, name.as_ptr(), flags) }
        }
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: fd was just returned by open/openat and is owned exclusively by this File.
    let file = unsafe { File::from_raw_fd(fd) };
    let meta = file.metadata()?;
    ensure!(
        is_plain(&meta) && meta.is_dir(),
        "directory type changed at {}",
        display.display()
    );
    let actual_id = crate::scan::identity_from_file(display, &file)?;
    ensure!(
        actual_id == *expected_id,
        "directory identity changed at {}",
        display.display()
    );
    Ok(file)
}

#[cfg(unix)]
pub(crate) fn path_to_cstring(path: &Path) -> Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("invalid path bytes in {}", path.display()))
}

#[cfg(unix)]
pub(crate) fn os_str_to_cstring(name: &std::ffi::OsStr) -> Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(name.as_bytes()).context("invalid path component bytes")
}

#[cfg(unix)]
fn resolve_verified_parent_unix(
    clean: &Path,
    rel: &Path,
    inventory: &OwnedTreeInventory,
) -> Result<(File, std::ffi::CString)> {
    let root_c = path_to_cstring(clean)?;
    let mut cur_dir = open_dir_fd_at(None, &root_c, &inventory.root_id, clean)?;
    let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
    let mut prefix = PathBuf::new();
    for comp in parent_rel.components() {
        let Component::Normal(name) = comp else {
            anyhow::bail!("unsafe relative path component in {}", rel.display());
        };
        prefix.push(name);
        let expected_id = inventory
            .dirs
            .get(&prefix)
            .with_context(|| format!("missing expected dir entry for {}", prefix.display()))?;
        let comp_c = os_str_to_cstring(name)?;
        let display = clean.join(&prefix);
        cur_dir = open_dir_fd_at(
            Some(std::os::unix::io::AsRawFd::as_raw_fd(&cur_dir)),
            &comp_c,
            expected_id,
            &display,
        )?;
    }
    let leaf = rel
        .file_name()
        .with_context(|| format!("missing leaf name in {}", rel.display()))?;
    Ok((cur_dir, os_str_to_cstring(leaf)?))
}

#[cfg(unix)]
fn open_leaf_file_at_unix(
    parent: &File,
    leaf_c: &std::ffi::CStr,
) -> std::result::Result<File, io::Error> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: parent is a live open directory descriptor and leaf_c is a valid NUL-terminated single path component.
    let fd = unsafe { libc::openat(parent.as_raw_fd(), leaf_c.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd was just returned by openat and is owned exclusively by this File.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(windows)]
pub(crate) fn open_pinned_dir_windows(path: &Path, expected_id: &crate::scan::Id) -> Result<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    };
    let file = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
        .share_mode(3)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_dir() && (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0,
        "directory type changed at {}",
        path.display()
    );
    let actual_id = handle_file_id(&file)?;
    ensure!(
        actual_id == *expected_id,
        "directory identity changed at {}",
        path.display()
    );
    Ok(file)
}

#[cfg(windows)]
fn delete_verified_file_windows(path: &Path, expected: &StableFileFingerprint) -> Result<()> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
        FILE_READ_DATA,
    };
    let mut file = OpenOptions::new()
        .access_mode(FILE_READ_DATA | FILE_READ_ATTRIBUTES | DELETE)
        .share_mode(1)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "expected regular file {}", path.display());
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        ensure!(
            is_wof_file_handle(&file),
            "expected regular file {}",
            path.display()
        );
        let pinned_id = handle_file_id(&file)?;
        ensure!(
            pinned_id == expected.0,
            "file changed before removal at {}",
            path.display()
        );
        let mut logical_file = OpenOptions::new()
            .access_mode(FILE_READ_DATA | FILE_READ_ATTRIBUTES)
            .share_mode(1 | 4)
            .open(path)?;
        ensure!(
            handle_file_id(&logical_file)? == pinned_id,
            "file changed before removal at {}",
            path.display()
        );
        let actual = hash_stable_open_file(&mut logical_file, path)?;
        ensure!(
            actual == *expected,
            "file changed before removal at {}",
            path.display()
        );
        drop(logical_file);
        set_delete_on_close_windows(&file)?;
        return Ok(());
    }
    let actual = hash_stable_open_file(&mut file, path)?;
    ensure!(
        actual == *expected,
        "file changed before removal at {}",
        path.display()
    );
    set_delete_on_close_windows(&file)?;
    Ok(())
}

#[cfg(windows)]
fn clear_readonly_verified_file_windows(
    path: &Path,
    expected: &StableFileFingerprint,
) -> Result<()> {
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_BASIC_INFO, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
        FILE_WRITE_ATTRIBUTES, FileBasicInfo, GetFileInformationByHandleEx,
        SetFileInformationByHandle,
    };
    let mut file = OpenOptions::new()
        .access_mode(FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES)
        .share_mode(1)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "entry type changed at {}", path.display());
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        ensure!(
            is_wof_file_handle(&file),
            "entry type changed at {}",
            path.display()
        );
        ensure!(
            file_link_count(&file)? == 1,
            "refusing to clear readonly on hard-linked file {}",
            path.display()
        );
        let pinned_id = handle_file_id(&file)?;
        ensure!(
            pinned_id == expected.0,
            "file changed before clearing readonly at {}",
            path.display()
        );
        let mut logical_file = OpenOptions::new()
            .access_mode(FILE_READ_DATA | FILE_READ_ATTRIBUTES)
            .share_mode(1 | 2)
            .open(path)?;
        ensure!(
            handle_file_id(&logical_file)? == pinned_id,
            "file changed before clearing readonly at {}",
            path.display()
        );
        let actual = hash_stable_open_file(&mut logical_file, path)?;
        ensure!(
            actual == *expected,
            "file changed before clearing readonly at {}",
            path.display()
        );
        drop(logical_file);
    } else {
        ensure!(
            file_link_count(&file)? == 1,
            "refusing to clear readonly on hard-linked file {}",
            path.display()
        );
        let actual = hash_stable_open_file(&mut file, path)?;
        ensure!(
            actual == *expected,
            "file changed before clearing readonly at {}",
            path.display()
        );
    }
    let size = u32::try_from(std::mem::size_of::<FILE_BASIC_INFO>())
        .map_err(|_| io::Error::other("FILE_BASIC_INFO size overflow"))?;
    let mut info = FILE_BASIC_INFO::default();
    // SAFETY: file is a live handle and info is writable for size bytes.
    let got = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileBasicInfo,
            std::ptr::from_mut(&mut info).cast(),
            size,
        )
    };
    if got == 0 {
        return Err(io::Error::last_os_error().into());
    }
    if info.FileAttributes & FILE_ATTRIBUTE_READONLY == 0 {
        return Ok(());
    }
    let cleared = info.FileAttributes & !FILE_ATTRIBUTE_READONLY;
    let update = FILE_BASIC_INFO {
        FileAttributes: if cleared == 0 {
            FILE_ATTRIBUTE_NORMAL
        } else {
            cleared
        },
        ..FILE_BASIC_INFO::default()
    };
    // SAFETY: file is a live handle opened with FILE_WRITE_ATTRIBUTES and update is valid for size bytes.
    let ok = unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileBasicInfo,
            std::ptr::from_ref(&update).cast(),
            size,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OwnedRemovalOutcome {
    pub(crate) all_removed: bool,
    pub(crate) all_fingerprints_removed: bool,
}

fn is_fp_rel(rel: &Path) -> bool {
    rel.components().any(|c| {
        matches!(
            c,
            Component::Normal(name) if name == ".fingerprint" || name == "fingerprint"
        )
    })
}

pub(crate) fn remove_owned_files_preserving_unknown(
    path: &Path,
    inventory: &OwnedTreeInventory,
) -> Result<OwnedRemovalOutcome> {
    let clean = strip_trailing_sep(path);
    let mut all_removed = true;
    let mut all_fingerprints_removed = true;
    let mut ordered_files: Vec<(&PathBuf, &StableFileFingerprint)> =
        inventory.files.iter().collect();
    ordered_files.sort_by_key(|(rel, _)| (!is_fp_rel(rel), *rel));
    #[cfg(windows)]
    {
        for (rel, expected) in ordered_files {
            let is_fp = is_fp_rel(rel);
            let _pinned = match pin_verified_ancestors_windows(&clean, rel, inventory) {
                Ok(p) => p,
                Err(err)
                    if err
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(_) => {
                    all_removed = false;
                    if is_fp {
                        all_fingerprints_removed = false;
                    }
                    continue;
                }
            };
            let file_path = clean.join(rel);
            let mut res = delete_verified_file_windows(&file_path, expected);
            if let Err(ref err) = res
                && err.downcast_ref::<io::Error>().is_some_and(|e| {
                    e.kind() == io::ErrorKind::PermissionDenied
                        || matches!(e.raw_os_error(), Some(5))
                })
                && clear_readonly_verified_file_windows(&file_path, expected).is_ok()
            {
                res = delete_verified_file_windows(&file_path, expected);
            }
            match res {
                Ok(()) => {}
                Err(err)
                    if err
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) => {}
                Err(_) => {
                    all_removed = false;
                    if is_fp {
                        all_fingerprints_removed = false;
                    }
                }
            }
        }
        let mut dirs: Vec<&PathBuf> = inventory.dirs.keys().collect();
        dirs.sort_by_key(|r| std::cmp::Reverse(r.components().count()));
        for rel in dirs {
            let Ok(_pinned) = pin_verified_ancestors_windows(&clean, rel, inventory) else {
                continue;
            };
            let Some(expected_id) = inventory.dirs.get(rel) else {
                continue;
            };
            let dir_path = clean.join(rel);
            if dir_identity(&dir_path).ok().as_ref() != Some(expected_id) {
                continue;
            }
            let _ = fs::remove_dir(&dir_path);
        }
        if dir_identity(&clean).ok().as_ref() == Some(&inventory.root_id) {
            let _ = fs::remove_dir(&clean);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::{AsRawFd, FromRawFd};
        for (rel, expected) in ordered_files {
            let is_fp = is_fp_rel(rel);
            let (parent_file, leaf_c) = match resolve_verified_parent_unix(&clean, rel, inventory) {
                Ok(pair) => pair,
                Err(err)
                    if err
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(_) => {
                    all_removed = false;
                    if is_fp {
                        all_fingerprints_removed = false;
                    }
                    continue;
                }
            };
            let file_path = clean.join(rel);
            let mut leaf = match open_leaf_file_at_unix(&parent_file, &leaf_c) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    all_removed = false;
                    if is_fp {
                        all_fingerprints_removed = false;
                    }
                    continue;
                }
            };
            if hash_stable_open_file(&mut leaf, &file_path).ok().as_ref() != Some(expected) {
                all_removed = false;
                if is_fp {
                    all_fingerprints_removed = false;
                }
                continue;
            }
            drop(leaf);
            let Ok(recheck) = open_leaf_file_at_unix(&parent_file, &leaf_c) else {
                all_removed = false;
                if is_fp {
                    all_fingerprints_removed = false;
                }
                continue;
            };
            if crate::scan::identity_from_file(&file_path, &recheck)
                .ok()
                .as_ref()
                != Some(&expected.0)
            {
                all_removed = false;
                if is_fp {
                    all_fingerprints_removed = false;
                }
                continue;
            }
            drop(recheck);
            // SAFETY: parent_file is a live verified directory descriptor and leaf_c is a valid NUL-terminated component.
            let rc = unsafe { libc::unlinkat(parent_file.as_raw_fd(), leaf_c.as_ptr(), 0) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::NotFound {
                    all_removed = false;
                    if is_fp {
                        all_fingerprints_removed = false;
                    }
                }
            }
        }
        let mut dirs: Vec<&PathBuf> = inventory.dirs.keys().collect();
        dirs.sort_by_key(|r| std::cmp::Reverse(r.components().count()));
        for rel in dirs {
            let Ok((parent_file, leaf_c)) = resolve_verified_parent_unix(&clean, rel, inventory)
            else {
                continue;
            };
            let Some(expected_id) = inventory.dirs.get(rel) else {
                continue;
            };
            let dir_path = clean.join(rel);
            if let Ok(dir_fd) = open_dir_fd_at(
                Some(parent_file.as_raw_fd()),
                &leaf_c,
                expected_id,
                &dir_path,
            ) {
                drop(dir_fd);
                // SAFETY: parent_file is a live verified directory descriptor and leaf_c is a valid NUL-terminated component.
                let _ = unsafe {
                    libc::unlinkat(parent_file.as_raw_fd(), leaf_c.as_ptr(), libc::AT_REMOVEDIR)
                };
            }
        }
        let parent_path = clean
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Some(root_name) = clean.file_name()
            && let (Ok(parent_c), Ok(root_c)) =
                (path_to_cstring(parent_path), os_str_to_cstring(root_name))
        {
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            // SAFETY: parent_c is a valid NUL-terminated path.
            let pfd = unsafe { libc::open(parent_c.as_ptr(), flags) };
            if pfd >= 0 {
                // SAFETY: pfd was returned by open and is owned by parent_file.
                let parent_file = unsafe { File::from_raw_fd(pfd) };
                if let Ok(root_fd) = open_dir_fd_at(
                    Some(parent_file.as_raw_fd()),
                    &root_c,
                    &inventory.root_id,
                    &clean,
                ) {
                    drop(root_fd);
                    // SAFETY: parent_file is live and root_c is a valid NUL-terminated component.
                    let _ = unsafe {
                        libc::unlinkat(parent_file.as_raw_fd(), root_c.as_ptr(), libc::AT_REMOVEDIR)
                    };
                }
            }
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        for (rel, expected) in ordered_files {
            let is_fp = is_fp_rel(rel);
            let file_path = clean.join(rel);
            if hash_stable_regular_file(&file_path).ok().as_ref() != Some(expected) {
                if file_path.symlink_metadata().is_ok() {
                    all_removed = false;
                    if is_fp {
                        all_fingerprints_removed = false;
                    }
                }
                continue;
            }
            if let Err(err) = fs::remove_file(&file_path)
                && err.kind() != io::ErrorKind::NotFound
            {
                all_removed = false;
                if is_fp {
                    all_fingerprints_removed = false;
                }
            }
        }
    }
    Ok(OwnedRemovalOutcome {
        all_removed,
        all_fingerprints_removed,
    })
}

#[cfg(windows)]
fn pin_verified_ancestors_windows(
    clean: &Path,
    rel: &Path,
    inventory: &OwnedTreeInventory,
) -> Result<Vec<File>> {
    let mut pinned = Vec::new();
    pinned.push(open_pinned_dir_windows(clean, &inventory.root_id)?);
    let parent_rel = rel.parent().unwrap_or_else(|| Path::new(""));
    let mut prefix = PathBuf::new();
    for comp in parent_rel.components() {
        let Component::Normal(name) = comp else {
            anyhow::bail!("unsafe relative path component in {}", rel.display());
        };
        prefix.push(name);
        let expected_id = inventory
            .dirs
            .get(&prefix)
            .with_context(|| format!("missing expected dir entry for {}", prefix.display()))?;
        pinned.push(open_pinned_dir_windows(&clean.join(&prefix), expected_id)?);
    }
    Ok(pinned)
}

pub(crate) fn remove_owned_file_checked(
    parent: &Path,
    expected_parent_id: &crate::scan::Id,
    file_name: &std::ffi::OsStr,
    expected: &StableFileFingerprint,
) -> Result<()> {
    let file_path = parent.join(file_name);
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let parent_c = path_to_cstring(parent)?;
        let parent_file = open_dir_fd_at(None, &parent_c, expected_parent_id, parent)?;
        let leaf_c = os_str_to_cstring(file_name)?;
        let mut leaf = match open_leaf_file_at_unix(&parent_file, &leaf_c) {
            Ok(f) => f,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        };
        let fp = hash_stable_open_file(&mut leaf, &file_path)?;
        ensure!(
            fp == *expected,
            "file changed before removal at {}",
            file_path.display()
        );
        drop(leaf);
        let recheck = open_leaf_file_at_unix(&parent_file, &leaf_c)?;
        let recheck_id = crate::scan::identity_from_file(&file_path, &recheck)?;
        ensure!(
            recheck_id == expected.0,
            "file changed before removal at {}",
            file_path.display()
        );
        drop(recheck);
        let parent_after = crate::scan::identity_from_file(parent, &parent_file)?;
        ensure!(
            parent_after == *expected_parent_id,
            "parent directory changed before removal at {}",
            parent.display()
        );
        // SAFETY: parent_file is a live verified directory descriptor and leaf_c is a valid NUL-terminated component.
        let rc = unsafe { libc::unlinkat(parent_file.as_raw_fd(), leaf_c.as_ptr(), 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(err.into());
            }
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let _pinned = open_pinned_dir_windows(parent, expected_parent_id)?;
        let mut res = delete_verified_file_windows(&file_path, expected);
        if let Err(ref err) = res
            && err.downcast_ref::<io::Error>().is_some_and(|e| {
                e.kind() == io::ErrorKind::PermissionDenied || matches!(e.raw_os_error(), Some(5))
            })
            && clear_readonly_verified_file_windows(&file_path, expected).is_ok()
        {
            res = delete_verified_file_windows(&file_path, expected);
        }
        match res {
            Ok(()) => Ok(()),
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                Ok(())
            }
            Err(err) => Err(err),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = expected_parent_id;
        match hash_stable_regular_file(&file_path) {
            Ok(actual) if actual == *expected => {}
            Ok(_) => anyhow::bail!("file changed before removal at {}", file_path.display()),
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                return Ok(());
            }
            Err(err) => return Err(err),
        }
        match fs::remove_file(&file_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

#[derive(Clone)]
pub(crate) struct OwnedTreeInventory {
    pub(crate) root_id: crate::scan::Id,
    pub(crate) dirs: std::collections::BTreeMap<PathBuf, crate::scan::Id>,
    pub(crate) files:
        std::collections::BTreeMap<PathBuf, (crate::scan::Id, u64, SystemTime, String)>,
}

#[cfg(all(test, windows))]
std::thread_local! {
    static BEFORE_OWNED_TREE_CLEAR_READONLY_HOOK: std::cell::RefCell<Option<(PathBuf, RemoveDirHook)>> = const { std::cell::RefCell::new(None) };
    static BEFORE_OWNED_TREE_RETRY_HOOK: std::cell::RefCell<Option<(PathBuf, RemoveDirHook)>> = const { std::cell::RefCell::new(None) };
    static FAIL_OWNED_TREE_REMOVE_ONCE_ON: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(windows)]
fn clear_readonly_single_entry(path: &Path, is_dir: bool) -> Result<()> {
    use std::os::windows::{ffi::OsStrExt, fs::MetadataExt};
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_READONLY, SetFileAttributesW};
    let meta = fs::symlink_metadata(path)?;
    if !is_plain_path(path, &meta) || meta.is_dir() != is_dir {
        anyhow::bail!("entry type changed at {}", path.display());
    }
    let attrs = meta.file_attributes();
    if attrs & FILE_ATTRIBUTE_READONLY == 0 {
        return Ok(());
    }
    if !is_dir {
        let file = open_regular_read(path)?;
        ensure!(
            file_link_count(&file)? == 1,
            "refusing to clear readonly on hard-linked file {}",
            path.display()
        );
    }
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let cleared = attrs & !FILE_ATTRIBUTE_READONLY;
    // SAFETY: wide is a valid NUL-terminated UTF-16 path string.
    let ok = unsafe { SetFileAttributesW(wide.as_ptr(), cleared) };
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn verify_owned_tree_remaining(
    root: &Path,
    inventory: &OwnedTreeInventory,
) -> Result<Option<(Vec<PathBuf>, Vec<PathBuf>)>> {
    match dir_identity(root) {
        Ok(id) if id == inventory.root_id => {}
        Ok(_) => anyhow::bail!("directory identity changed at {}", root.display()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let mut rem_dirs = Vec::new();
    let mut rem_files = Vec::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(it) => it,
            Err(err) if err.kind() == io::ErrorKind::NotFound && dir == root => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        for entry_res in entries {
            let entry = entry_res?;
            let path = entry.path();
            let rel = validate_native_rel_path(root, &path)?;
            let meta = path.symlink_metadata()?;
            ensure!(
                is_plain_path(&path, &meta),
                "unexpected non-plain entry at {}",
                path.display()
            );
            if meta.is_dir() {
                let expected_id = inventory
                    .dirs
                    .get(&rel)
                    .with_context(|| format!("unexpected directory at {}", path.display()))?;
                let actual_id = dir_identity(&path)?;
                ensure!(
                    actual_id == *expected_id,
                    "directory identity changed at {}",
                    path.display()
                );
                rem_dirs.push(rel);
                stack.push(path);
            } else if meta.is_file() {
                let expected = inventory
                    .files
                    .get(&rel)
                    .with_context(|| format!("unexpected file at {}", path.display()))?;
                let actual = hash_stable_regular_file(&path)?;
                ensure!(
                    actual == *expected,
                    "file contents or identity changed at {}",
                    path.display()
                );
                rem_files.push(rel);
            } else {
                anyhow::bail!("unexpected entry type at {}", path.display());
            }
        }
    }
    rem_dirs.sort_by_key(|r| std::cmp::Reverse(r.components().count()));
    rem_files.sort();
    Ok(Some((rem_files, rem_dirs)))
}

pub(crate) fn remove_owned_tree_checked(path: &Path, inventory: &OwnedTreeInventory) -> Result<()> {
    let clean = strip_trailing_sep(path);
    #[cfg(windows)]
    {
        let ensure_root = || -> Result<bool> {
            match dir_identity(&clean) {
                Ok(id) if id == inventory.root_id => Ok(true),
                Ok(_) => anyhow::bail!("directory identity changed at {}", path.display()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(err) => Err(err.into()),
            }
        };
        let mut last_err = None;
        let mut cleared_readonly: std::collections::HashSet<PathBuf> =
            std::collections::HashSet::new();
        for attempt in 0..6u64 {
            if attempt > 0 {
                #[cfg(all(test, windows))]
                take_windows_remove_dir_hook(&BEFORE_OWNED_TREE_RETRY_HOOK, &clean);
            }
            let Some((rem_files, rem_dirs)) = verify_owned_tree_remaining(&clean, inventory)?
            else {
                return Ok(());
            };
            #[cfg(test)]
            take_owned_tree_unlink_hook(&clean);
            let mut retry_needed = None;
            for rel in rem_files {
                let _pinned = match pin_verified_ancestors_windows(&clean, &rel, inventory) {
                    Ok(p) => p,
                    Err(err)
                        if err
                            .downcast_ref::<io::Error>()
                            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
                    {
                        continue;
                    }
                    Err(err) => return Err(err),
                };
                let file_path = clean.join(&rel);
                let Some(expected) = inventory.files.get(&rel) else {
                    anyhow::bail!(
                        "missing expected file inventory entry for {}",
                        rel.display()
                    );
                };
                match hash_stable_regular_file(&file_path) {
                    Ok(actual) if actual == *expected => {}
                    Ok(_) => {
                        anyhow::bail!("file changed before removal at {}", file_path.display());
                    }
                    Err(err)
                        if err
                            .downcast_ref::<io::Error>()
                            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
                    {
                        continue;
                    }
                    Err(err) => return Err(err),
                }
                #[cfg(all(test, windows))]
                let injected = FAIL_OWNED_TREE_REMOVE_ONCE_ON.with(|slot| {
                    let mut cur = slot.borrow_mut();
                    if cur.as_deref() == Some(file_path.as_path()) {
                        *cur = None;
                        true
                    } else {
                        false
                    }
                });
                #[cfg(not(all(test, windows)))]
                let injected = false;
                let mut res = if injected {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "injected owned file remove error",
                    ))
                } else {
                    match delete_verified_file_windows(&file_path, expected) {
                        Ok(()) => Ok(()),
                        Err(err) => match err.downcast::<io::Error>() {
                            Ok(io_err) => Err(io_err),
                            Err(other) => return Err(other),
                        },
                    }
                };
                if let Err(ref err) = res
                    && (err.kind() == io::ErrorKind::PermissionDenied
                        || matches!(err.raw_os_error(), Some(5)))
                    && cleared_readonly.insert(file_path.clone())
                {
                    #[cfg(all(test, windows))]
                    take_windows_remove_dir_hook(&BEFORE_OWNED_TREE_CLEAR_READONLY_HOOK, &clean);
                    if verify_owned_tree_remaining(&clean, inventory)?.is_none() {
                        return Ok(());
                    }
                    if clear_readonly_verified_file_windows(&file_path, expected).is_ok() {
                        match delete_verified_file_windows(&file_path, expected) {
                            Ok(()) => res = Ok(()),
                            Err(err) => match err.downcast::<io::Error>() {
                                Ok(io_err) => res = Err(io_err),
                                Err(other) => return Err(other),
                            },
                        }
                    }
                }
                match res {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err)
                        if attempt < 5
                            && (err.kind() == io::ErrorKind::PermissionDenied
                                || matches!(err.raw_os_error(), Some(5 | 32))) =>
                    {
                        retry_needed = Some(err);
                        break;
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            if let Some(err) = retry_needed {
                last_err = Some(err);
                std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 10));
                continue;
            }
            for rel in rem_dirs {
                let _pinned = match pin_verified_ancestors_windows(&clean, &rel, inventory) {
                    Ok(p) => p,
                    Err(err)
                        if err
                            .downcast_ref::<io::Error>()
                            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
                    {
                        continue;
                    }
                    Err(err) => return Err(err),
                };
                let dir_path = clean.join(&rel);
                let Some(expected_id) = inventory.dirs.get(&rel) else {
                    anyhow::bail!(
                        "missing expected directory inventory entry for {}",
                        rel.display()
                    );
                };
                match dir_identity(&dir_path) {
                    Ok(id) if id == *expected_id => {}
                    Ok(_) => {
                        anyhow::bail!("directory identity changed at {}", dir_path.display());
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => return Err(err.into()),
                }
                let mut res = fs::remove_dir(&dir_path);
                if let Err(ref err) = res
                    && (err.kind() == io::ErrorKind::PermissionDenied
                        || matches!(err.raw_os_error(), Some(5)))
                    && cleared_readonly.insert(dir_path.clone())
                {
                    if verify_owned_tree_remaining(&clean, inventory)?.is_none() {
                        return Ok(());
                    }
                    if dir_identity(&dir_path).ok().as_ref() == Some(expected_id) {
                        let _ = clear_readonly_single_entry(&dir_path, true);
                        if !ensure_root()? {
                            return Ok(());
                        }
                        if dir_identity(&dir_path).ok().as_ref() == Some(expected_id) {
                            res = fs::remove_dir(&dir_path);
                        }
                    }
                }
                match res {
                    Ok(()) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err)
                        if attempt < 5
                            && (err.kind() == io::ErrorKind::PermissionDenied
                                || matches!(err.raw_os_error(), Some(5 | 32))) =>
                    {
                        retry_needed = Some(err);
                        break;
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            if let Some(err) = retry_needed {
                last_err = Some(err);
                std::thread::sleep(std::time::Duration::from_millis((attempt + 1) * 10));
                continue;
            }
            if !ensure_root()? {
                return Ok(());
            }
            let mut res = fs::remove_dir(&clean);
            if let Err(ref err) = res
                && (err.kind() == io::ErrorKind::PermissionDenied
                    || matches!(err.raw_os_error(), Some(5)))
                && cleared_readonly.insert(clean.clone())
            {
                if verify_owned_tree_remaining(&clean, inventory)?.is_none() {
                    return Ok(());
                }
                let _ = clear_readonly_single_entry(&clean, true);
                if !ensure_root()? {
                    return Ok(());
                }
                res = fs::remove_dir(&clean);
            }
            match res {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(err)
                    if attempt < 5
                        && (err.kind() == io::ErrorKind::PermissionDenied
                            || matches!(err.raw_os_error(), Some(5 | 32))) =>
                {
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
    #[cfg(unix)]
    {
        use std::os::unix::io::{AsRawFd, FromRawFd};
        let Some((rem_files, rem_dirs)) = verify_owned_tree_remaining(&clean, inventory)? else {
            return Ok(());
        };
        #[cfg(test)]
        take_owned_tree_unlink_hook(&clean);
        for rel in rem_files {
            let (parent_file, leaf_c) = match resolve_verified_parent_unix(&clean, &rel, inventory)
            {
                Ok(pair) => pair,
                Err(err)
                    if err
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            };
            let file_path = clean.join(&rel);
            let Some(expected) = inventory.files.get(&rel) else {
                anyhow::bail!(
                    "missing expected file inventory entry for {}",
                    rel.display()
                );
            };
            let mut leaf = match open_leaf_file_at_unix(&parent_file, &leaf_c) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            };
            let actual = hash_stable_open_file(&mut leaf, &file_path)?;
            ensure!(
                actual == *expected,
                "file changed before removal at {}",
                file_path.display()
            );
            drop(leaf);
            let recheck = open_leaf_file_at_unix(&parent_file, &leaf_c)?;
            let recheck_id = crate::scan::identity_from_file(&file_path, &recheck)?;
            ensure!(
                recheck_id == expected.0,
                "file changed before removal at {}",
                file_path.display()
            );
            drop(recheck);
            // SAFETY: parent_file is a live verified directory descriptor and leaf_c is a valid NUL-terminated component.
            let rc = unsafe { libc::unlinkat(parent_file.as_raw_fd(), leaf_c.as_ptr(), 0) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(err.into());
                }
            }
        }
        for rel in rem_dirs {
            let (parent_file, leaf_c) = match resolve_verified_parent_unix(&clean, &rel, inventory)
            {
                Ok(pair) => pair,
                Err(err)
                    if err
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            };
            let dir_path = clean.join(&rel);
            let Some(expected_id) = inventory.dirs.get(&rel) else {
                anyhow::bail!(
                    "missing expected directory inventory entry for {}",
                    rel.display()
                );
            };
            let dir_fd = match open_dir_fd_at(
                Some(parent_file.as_raw_fd()),
                &leaf_c,
                expected_id,
                &dir_path,
            ) {
                Ok(f) => f,
                Err(err)
                    if err
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            };
            drop(dir_fd);
            // SAFETY: parent_file is a live verified directory descriptor and leaf_c is a valid NUL-terminated component.
            let rc = unsafe {
                libc::unlinkat(parent_file.as_raw_fd(), leaf_c.as_ptr(), libc::AT_REMOVEDIR)
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(err.into());
                }
            }
        }
        let parent_path = clean
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let root_name = clean
            .file_name()
            .with_context(|| format!("missing root dir name in {}", clean.display()))?;
        let parent_c = path_to_cstring(parent_path)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: parent_c is a valid NUL-terminated path for opening the parent directory without following symlinks.
        let pfd = unsafe { libc::open(parent_c.as_ptr(), flags) };
        if pfd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(err.into());
        }
        // SAFETY: pfd was just returned by open and is owned exclusively by parent_file.
        let parent_file = unsafe { File::from_raw_fd(pfd) };
        let root_c = os_str_to_cstring(root_name)?;
        let root_fd = match open_dir_fd_at(
            Some(parent_file.as_raw_fd()),
            &root_c,
            &inventory.root_id,
            &clean,
        ) {
            Ok(f) => f,
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        drop(root_fd);
        // SAFETY: parent_file is a live directory descriptor and root_c is a valid NUL-terminated component.
        let rc =
            unsafe { libc::unlinkat(parent_file.as_raw_fd(), root_c.as_ptr(), libc::AT_REMOVEDIR) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(err.into());
            }
        }
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let ensure_root = || -> Result<bool> {
            match dir_identity(&clean) {
                Ok(id) if id == inventory.root_id => Ok(true),
                Ok(_) => anyhow::bail!("directory identity changed at {}", path.display()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(err) => Err(err.into()),
            }
        };
        let Some((rem_files, rem_dirs)) = verify_owned_tree_remaining(&clean, inventory)? else {
            return Ok(());
        };
        for rel in rem_files {
            if !ensure_root()? {
                return Ok(());
            }
            let file_path = clean.join(&rel);
            let Some(expected) = inventory.files.get(&rel) else {
                anyhow::bail!(
                    "missing expected file inventory entry for {}",
                    rel.display()
                );
            };
            match hash_stable_regular_file(&file_path) {
                Ok(actual) if actual == *expected => {}
                Ok(_) => anyhow::bail!("file changed before removal at {}", file_path.display()),
                Err(err)
                    if err
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
            match fs::remove_file(&file_path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        for rel in rem_dirs {
            if !ensure_root()? {
                return Ok(());
            }
            let dir_path = clean.join(&rel);
            let Some(expected_id) = inventory.dirs.get(&rel) else {
                anyhow::bail!(
                    "missing expected directory inventory entry for {}",
                    rel.display()
                );
            };
            match dir_identity(&dir_path) {
                Ok(id) if id == *expected_id => {}
                Ok(_) => {
                    anyhow::bail!("directory identity changed at {}", dir_path.display());
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            }
            match fs::remove_dir(&dir_path) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }
        if !ensure_root()? {
            return Ok(());
        }
        match fs::remove_dir(&clean) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    }
}

pub(crate) fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    write_json_atomic(path, value, true)
}

pub(crate) fn write_json_noclobber(
    path: &Path,
    value: &impl Serialize,
    durable: bool,
) -> Result<crate::scan::Id> {
    let parent = path.parent().context("missing parent")?;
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
    let expected_id = crate::scan::identity_from_file(tmp.path(), tmp.as_file())?;
    let published = persist_noclobber_with_retry(tmp, path)?;
    if !published {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists).into());
    }
    if durable {
        sync_dir(parent)?;
    }
    Ok(expected_id)
}

pub(crate) fn write_json_replacing_checked(
    path: &Path,
    value: &impl Serialize,
    expected_prev: &StableFileFingerprint,
) -> Result<StableFileFingerprint> {
    ensure!(
        hash_stable_regular_file(path).ok().as_ref() == Some(expected_prev),
        "existing metadata file changed before update at {}",
        path.display()
    );
    let parent = path.parent().context("missing parent")?;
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
    tmp.as_file().sync_all()?;
    let created_id = crate::scan::identity_from_file(tmp.path(), tmp.as_file())?;
    ensure!(
        hash_stable_regular_file(path).ok().as_ref() == Some(expected_prev),
        "existing metadata file changed before replace at {}",
        path.display()
    );
    persist_with_retry_durable_checked(tmp, path, true, Some(expected_prev))?;
    let new_fp = hash_stable_regular_file(path)?;
    ensure!(
        new_fp.0 == created_id,
        "updated metadata identity mismatch at {}",
        path.display()
    );
    Ok(new_fp)
}

pub(crate) fn write_json_durable_no_dir_sync(
    path: &Path,
    value: &impl Serialize,
) -> Result<crate::scan::Id> {
    let parent = path.parent().context("missing parent")?;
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
    tmp.as_file().sync_all()?;
    let expected_id = crate::scan::identity_from_file(tmp.path(), tmp.as_file())?;
    persist_with_retry_durable(tmp, path, true)?;
    Ok(expected_id)
}

pub(crate) fn write_json_atomic(path: &Path, value: &impl Serialize, durable: bool) -> Result<()> {
    let parent = path.parent().context("missing parent")?;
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

    #[cfg(windows)]
    #[test]
    fn durable_publish_clears_temporary_attribute() -> Result<()> {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_TEMPORARY;
        let temp = tempfile::tempdir()?;
        let meta_path = temp.path().join("meta.json");
        write_json_atomic(&meta_path, &serde_json::json!({"ok": true}), true)?;
        assert_eq!(
            meta_path.symlink_metadata()?.file_attributes() & FILE_ATTRIBUTE_TEMPORARY,
            0
        );
        let blob_path = temp.path().join("blob");
        let mut tmp = tempfile::NamedTempFile::new_in(temp.path())?;
        tmp.write_all(b"payload")?;
        tmp.as_file().sync_all()?;
        let fixed_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        tmp.as_file().set_modified(fixed_time)?;
        assert!(persist_noclobber_with_retry(tmp, &blob_path)?);
        let blob_meta = blob_path.symlink_metadata()?;
        assert_eq!(blob_meta.file_attributes() & FILE_ATTRIBUTE_TEMPORARY, 0);
        assert_eq!(blob_meta.modified()?, fixed_time);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn try_reflink_with_id_preserves_substituted_dst_on_clone_failure() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src = temp.path().join("src");
        let dst = temp.path().join("dst");
        let alt = temp.path().join("alt");
        fs::write(&src, b"source-data")?;
        fs::write(&alt, b"substituted-data")?;
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        let alt_copy = alt.clone();
        AFTER_REFLINK_FAIL_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                dst.clone(),
                Box::new(move |dst_path: &Path| {
                    hooked_copy.set(true);
                    let _ = fs::rename(&alt_copy, dst_path);
                }),
            ));
        });
        let res = try_reflink_with_id(&src, &dst)?;
        if res.is_none() {
            assert!(hooked.get());
            assert_eq!(fs::read(&dst)?, b"substituted-data");
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn durable_publish_aborts_and_preserves_substituted_temp_on_retry() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let captured = std::rc::Rc::new(std::cell::RefCell::new(None));
        let meta_path = temp.path().join("meta.json");
        fs::write(&meta_path, b"orig-meta")?;
        let swap_meta = temp.path().join("swap-meta");
        fs::write(&swap_meta, b"swapped-meta")?;
        let cap_meta = captured.clone();
        FAIL_DURABLE_PERSIST_ONCE.with(|slot| {
            *slot.borrow_mut() = Some((
                meta_path.clone(),
                Box::new(move |src_path: &Path| {
                    let _ = fs::rename(&swap_meta, src_path);
                    *cap_meta.borrow_mut() = Some(src_path.to_owned());
                }),
            ));
        });
        assert!(write_json_atomic(&meta_path, &serde_json::json!({"new": true}), true).is_err());
        assert_eq!(fs::read(&meta_path)?, b"orig-meta");
        let kept_meta = captured.borrow_mut().take().unwrap();
        assert_eq!(fs::read(&kept_meta)?, b"swapped-meta");

        let blob_path = temp.path().join("blob");
        fs::write(&blob_path, b"orig-blob")?;
        let swap_blob = temp.path().join("swap-blob");
        fs::write(&swap_blob, b"swapped-blob")?;
        let cap_blob = captured.clone();
        FAIL_DURABLE_PERSIST_ONCE.with(|slot| {
            *slot.borrow_mut() = Some((
                blob_path.clone(),
                Box::new(move |src_path: &Path| {
                    let _ = fs::rename(&swap_blob, src_path);
                    *cap_blob.borrow_mut() = Some(src_path.to_owned());
                }),
            ));
        });
        let mut tmp = tempfile::NamedTempFile::new_in(temp.path())?;
        tmp.write_all(b"new-blob")?;
        tmp.as_file().sync_all()?;
        assert!(persist_noclobber_with_retry(tmp, &blob_path).is_err());
        assert_eq!(fs::read(&blob_path)?, b"orig-blob");
        let kept_blob = captured.borrow_mut().take().unwrap();
        assert_eq!(fs::read(&kept_blob)?, b"swapped-blob");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_persist_noclobber_aborts_and_preserves_substituted_temp() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dst = temp.path().join("blob");
        let alt = temp.path().join("alt");
        fs::write(&alt, b"foreign-blob")?;
        let captured = std::rc::Rc::new(std::cell::RefCell::new(None));
        let cap = captured.clone();
        FAIL_UNIX_PERSIST_NOCLOBBER_ONCE.with(|slot| {
            *slot.borrow_mut() = Some((
                dst.clone(),
                Box::new(move |src_path: &Path| {
                    let _ = fs::rename(&alt, src_path);
                    *cap.borrow_mut() = Some(src_path.to_owned());
                }),
            ));
        });
        let mut tmp = tempfile::NamedTempFile::new_in(temp.path())?;
        tmp.write_all(b"expected-blob")?;
        tmp.as_file().sync_all()?;
        assert!(persist_noclobber_with_retry(tmp, &dst).is_err());
        assert!(!dst.exists());
        let kept = captured.borrow_mut().take().unwrap();
        assert_eq!(fs::read(&kept)?, b"foreign-blob");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_fallback_rollback_preserves_substituted_destination() -> Result<()> {
        struct FallbackGuard(bool);
        impl Drop for FallbackGuard {
            fn drop(&mut self) {
                set_force_unix_noclobber_fallback(self.0);
            }
        }
        let temp = tempfile::tempdir()?;
        let tmp_dir = temp.path().join("tmp");
        let dst_dir = temp.path().join("dst");
        fs::create_dir(&tmp_dir)?;
        fs::create_dir(&dst_dir)?;
        let dst = dst_dir.join("blob");
        let moved_pub = temp.path().join("moved-pub");
        let replacement = temp.path().join("replacement");
        fs::write(&replacement, b"keep-substituted-dst")?;

        let _fb = FallbackGuard(set_force_unix_noclobber_fallback(true));
        let captured_src = std::rc::Rc::new(std::cell::RefCell::new(None));
        let cap_src = captured_src.clone();
        AFTER_UNIX_FALLBACK_HARDLINK_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                dst.clone(),
                Box::new(move |d: &Path, s: &Path| {
                    *cap_src.borrow_mut() = Some(s.to_owned());
                    let _ = fs::rename(d, &moved_pub);
                    let _ = fs::rename(&replacement, d);
                    FAIL_UNIX_FALLBACK_UNLINK_ON.with(|u| *u.borrow_mut() = Some(s.to_owned()));
                }),
            ));
        });
        let mut tmp = tempfile::NamedTempFile::new_in(&tmp_dir)?;
        tmp.write_all(b"orig-blob")?;
        tmp.as_file().sync_all()?;
        let err = persist_noclobber_with_retry(tmp, &dst).unwrap_err();
        assert!(format!("{err:#}").contains("remove temp link"), "{err:#}");
        assert_eq!(fs::read(&dst)?, b"keep-substituted-dst");
        if let Some(src_leftover) = captured_src.borrow_mut().take() {
            let _ = fs::remove_file(src_leftover);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_fallback_rejects_substituted_destination_before_reporting_success() -> Result<()> {
        struct FallbackGuard(bool);
        impl Drop for FallbackGuard {
            fn drop(&mut self) {
                set_force_unix_noclobber_fallback(self.0);
            }
        }
        let temp = tempfile::tempdir()?;
        let dst = temp.path().join("blob");
        let moved_pub = temp.path().join("moved-pub");
        let replacement = temp.path().join("replacement");
        fs::write(&replacement, b"foreign-dst")?;

        let _fb = FallbackGuard(set_force_unix_noclobber_fallback(true));
        AFTER_UNIX_FALLBACK_HARDLINK_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                dst.clone(),
                Box::new(move |d: &Path, _: &Path| {
                    let _ = fs::rename(d, &moved_pub);
                    let _ = fs::rename(&replacement, d);
                }),
            ));
        });
        let mut tmp = tempfile::NamedTempFile::new_in(temp.path())?;
        tmp.write_all(b"orig-blob")?;
        tmp.as_file().sync_all()?;
        let err = persist_noclobber_with_retry(tmp, &dst).unwrap_err();
        assert!(
            format!("{err:#}").contains("published file identity mismatch"),
            "{err:#}"
        );
        assert_eq!(fs::read(&dst)?, b"foreign-dst");
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn create_dir_all_synced_allows_macos_tmp_ancestor() -> Result<()> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let mut base = None;
        for attempt in 0..32u32 {
            let candidate = PathBuf::from(format!(
                "/tmp/dyrust-tmp-test-{}-{nanos}-{attempt}",
                std::process::id()
            ));
            if candidate.symlink_metadata().is_err() {
                base = Some(candidate);
                break;
            }
        }
        let base = base.context("could not find unused /tmp test directory name")?;
        let nested = base.join("nested");
        let res = create_dir_all_synced(&nested);
        let exists = nested.is_dir();
        let _ = fs::remove_dir(&nested);
        let _ = fs::remove_dir(&base);
        res?;
        assert!(exists);
        Ok(())
    }

    #[test]
    fn replace_file_with_retry_checked_aborts_when_identity_changes_on_retry() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src = temp.path().join("src");
        let replacement = temp.path().join("replacement");
        let dst = temp.path().join("dst");
        fs::write(&src, b"orig-src")?;
        fs::write(&replacement, b"swapped")?;
        fs::write(&dst, b"orig-dst")?;
        let expected_src_id = crate::scan::identity_from_file(&src, &open_regular_read(&src)?)?;
        let mut calls = 0usize;
        let _guard = fail_replace_once_on(dst.clone());
        let res = replace_file_with_retry_checked(&src, &dst, || {
            calls += 1;
            if calls == 2 {
                let _ = fs::rename(&replacement, &src);
            }
            open_regular_read(&src)
                .ok()
                .and_then(|f| crate::scan::identity_from_file(&src, &f).ok())
                .as_ref()
                == Some(&expected_src_id)
        });
        assert!(res.is_err());
        assert_eq!(calls, 2);
        assert_eq!(fs::read(&dst)?, b"orig-dst");
        assert_eq!(fs::read(&src)?, b"swapped");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn remove_dir_all_checked_aborts_on_swap_before_clear_readonly_and_retry() -> Result<()> {
        use std::os::windows::{ffi::OsStrExt, fs::MetadataExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_READONLY, SetFileAttributesW,
        };
        let temp = tempfile::tempdir()?;

        let target1 = temp.path().join("target1");
        let moved1 = temp.path().join("moved1");
        let swap1 = temp.path().join("swap1");
        fs::create_dir(&target1)?;
        fs::create_dir(&swap1)?;
        let ro_file = swap1.join("ro.txt");
        fs::write(&ro_file, b"keep-ro")?;
        let wide: Vec<u16> = ro_file.as_os_str().encode_wide().chain(Some(0)).collect();
        let ro_attrs = ro_file.symlink_metadata()?.file_attributes() | FILE_ATTRIBUTE_READONLY;
        // SAFETY: wide is a valid NUL-terminated UTF-16 path string.
        unsafe {
            SetFileAttributesW(wide.as_ptr(), ro_attrs);
        }
        let expected1 = dir_identity(&target1)?;
        FAIL_REMOVE_DIR_ONCE_ON.with(|slot| *slot.borrow_mut() = Some(target1.clone()));
        BEFORE_CLEAR_READONLY_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                target1.clone(),
                Box::new(move |p: &Path| {
                    let _ = fs::rename(p, &moved1);
                    let _ = fs::rename(&swap1, p);
                }),
            ));
        });
        assert!(remove_dir_all_checked(&target1, &expected1).is_err());
        let kept_ro = target1.join("ro.txt");
        assert_eq!(fs::read(&kept_ro)?, b"keep-ro");
        assert_ne!(
            kept_ro.symlink_metadata()?.file_attributes() & FILE_ATTRIBUTE_READONLY,
            0
        );
        let wide2: Vec<u16> = kept_ro.as_os_str().encode_wide().chain(Some(0)).collect();
        let rw_attrs = kept_ro.symlink_metadata()?.file_attributes() & !FILE_ATTRIBUTE_READONLY;
        // SAFETY: wide2 is a valid NUL-terminated UTF-16 path string.
        unsafe {
            SetFileAttributesW(wide2.as_ptr(), rw_attrs);
        }

        let target2 = temp.path().join("target2");
        let moved2 = temp.path().join("moved2");
        let swap2 = temp.path().join("swap2");
        fs::create_dir(&target2)?;
        fs::create_dir(&swap2)?;
        fs::write(swap2.join("sentinel.txt"), b"keep-retry")?;
        let expected2 = dir_identity(&target2)?;
        FAIL_REMOVE_DIR_ONCE_ON.with(|slot| *slot.borrow_mut() = Some(target2.clone()));
        BEFORE_REMOVE_DIR_RETRY_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                target2.clone(),
                Box::new(move |p: &Path| {
                    let _ = fs::rename(p, &moved2);
                    let _ = fs::rename(&swap2, p);
                }),
            ));
        });
        assert!(remove_dir_all_checked(&target2, &expected2).is_err());
        assert_eq!(fs::read(target2.join("sentinel.txt"))?, b"keep-retry");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn remove_owned_tree_checked_aborts_on_descendant_mutation_under_unchanged_root() -> Result<()>
    {
        use std::os::windows::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        };
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_READONLY, SetFileAttributesW,
        };
        let temp = tempfile::tempdir()?;

        let root1 = temp.path().join("owned1");
        fs::create_dir(&root1)?;
        let f1 = root1.join("a.bin");
        fs::write(&f1, b"owned-a")?;
        let inv1 = OwnedTreeInventory {
            root_id: dir_identity(&root1)?,
            dirs: std::collections::BTreeMap::new(),
            files: std::collections::BTreeMap::from([(
                PathBuf::from("a.bin"),
                hash_stable_regular_file(&f1)?,
            )]),
        };
        let foreign_ro = root1.join("foreign.txt");
        let foreign_ro_copy = foreign_ro.clone();
        FAIL_OWNED_TREE_REMOVE_ONCE_ON.with(|slot| *slot.borrow_mut() = Some(f1.clone()));
        BEFORE_OWNED_TREE_CLEAR_READONLY_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                root1.clone(),
                Box::new(move |_| {
                    let _ = fs::write(&foreign_ro_copy, b"keep-foreign-ro");
                    let wide: Vec<u16> = foreign_ro_copy
                        .as_os_str()
                        .encode_wide()
                        .chain(Some(0))
                        .collect();
                    if let Ok(meta) = foreign_ro_copy.symlink_metadata() {
                        let attrs = meta.file_attributes() | FILE_ATTRIBUTE_READONLY;
                        // SAFETY: wide is a valid NUL-terminated UTF-16 path string.
                        unsafe {
                            SetFileAttributesW(wide.as_ptr(), attrs);
                        }
                    }
                }),
            ));
        });
        assert!(remove_owned_tree_checked(&root1, &inv1).is_err());
        assert_eq!(fs::read(&foreign_ro)?, b"keep-foreign-ro");
        assert_ne!(
            foreign_ro.symlink_metadata()?.file_attributes() & FILE_ATTRIBUTE_READONLY,
            0
        );
        let wide_clear: Vec<u16> = foreign_ro
            .as_os_str()
            .encode_wide()
            .chain(Some(0))
            .collect();
        let rw_attrs = foreign_ro.symlink_metadata()?.file_attributes() & !FILE_ATTRIBUTE_READONLY;
        // SAFETY: wide_clear is a valid NUL-terminated UTF-16 path string.
        unsafe {
            SetFileAttributesW(wide_clear.as_ptr(), rw_attrs);
        }

        let root2 = temp.path().join("owned2");
        fs::create_dir(&root2)?;
        let f2 = root2.join("b.bin");
        fs::write(&f2, b"owned-b")?;
        let inv2 = OwnedTreeInventory {
            root_id: dir_identity(&root2)?,
            dirs: std::collections::BTreeMap::new(),
            files: std::collections::BTreeMap::from([(
                PathBuf::from("b.bin"),
                hash_stable_regular_file(&f2)?,
            )]),
        };
        let swap2 = temp.path().join("swap-b");
        fs::write(&swap2, b"replaced-b")?;
        let f2_copy = f2.clone();
        FAIL_OWNED_TREE_REMOVE_ONCE_ON.with(|slot| *slot.borrow_mut() = Some(f2.clone()));
        BEFORE_OWNED_TREE_CLEAR_READONLY_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                root2.clone(),
                Box::new(move |_| {
                    let _ = fs::rename(&swap2, &f2_copy);
                }),
            ));
        });
        assert!(remove_owned_tree_checked(&root2, &inv2).is_err());
        assert_eq!(fs::read(&f2)?, b"replaced-b");

        let root3 = temp.path().join("owned3");
        fs::create_dir(&root3)?;
        let f3 = root3.join("c.bin");
        fs::write(&f3, b"owned-c")?;
        let inv3 = OwnedTreeInventory {
            root_id: dir_identity(&root3)?,
            dirs: std::collections::BTreeMap::new(),
            files: std::collections::BTreeMap::from([(
                PathBuf::from("c.bin"),
                hash_stable_regular_file(&f3)?,
            )]),
        };
        let swap3 = temp.path().join("swap-c");
        fs::write(&swap3, b"replaced-c")?;
        let lock_handle = std::rc::Rc::new(std::cell::RefCell::new(Some(
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(3)
                .open(&f3)?,
        )));
        let lock_handle_copy = lock_handle.clone();
        let retry_hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let retry_hooked_copy = retry_hooked.clone();
        let f3_copy = f3.clone();
        BEFORE_OWNED_TREE_RETRY_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                root3.clone(),
                Box::new(move |_| {
                    retry_hooked_copy.set(true);
                    drop(lock_handle_copy.borrow_mut().take());
                    let _ = fs::rename(&swap3, &f3_copy);
                }),
            ));
        });
        assert!(remove_owned_tree_checked(&root3, &inv3).is_err());
        drop(lock_handle);
        assert!(retry_hooked.get());
        assert_eq!(fs::read(&f3)?, b"replaced-c");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_fallback_preserves_substituted_temp_source() -> Result<()> {
        struct FallbackGuard(bool);
        impl Drop for FallbackGuard {
            fn drop(&mut self) {
                set_force_unix_noclobber_fallback(self.0);
            }
        }
        let temp = tempfile::tempdir()?;
        let dst = temp.path().join("blob");
        let replacement = temp.path().join("replacement");
        fs::write(&replacement, b"keep-substituted-temp")?;
        let _fb = FallbackGuard(set_force_unix_noclobber_fallback(true));
        let captured_src = std::rc::Rc::new(std::cell::RefCell::new(None));
        let cap_src = captured_src.clone();
        AFTER_UNIX_FALLBACK_HARDLINK_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                dst.clone(),
                Box::new(move |_: &Path, s: &Path| {
                    *cap_src.borrow_mut() = Some(s.to_owned());
                    let _ = fs::rename(&replacement, s);
                }),
            ));
        });
        let mut tmp = tempfile::NamedTempFile::new_in(temp.path())?;
        tmp.write_all(b"orig-blob")?;
        tmp.as_file().sync_all()?;
        assert!(persist_noclobber_with_retry(tmp, &dst).is_err());
        let src_leftover = captured_src.borrow_mut().take().unwrap();
        assert_eq!(fs::read(&src_leftover)?, b"keep-substituted-temp");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn remove_owned_tree_checked_preserves_external_hardlinks_and_handles_backslashes() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let escape_target = temp.path().join("escape.txt");
        fs::write(&escape_target, b"keep-external")?;
        let root = temp.path().join("tree");
        fs::create_dir(&root)?;
        let escape_link = root.join(r"..\escape.txt");
        fs::hard_link(&escape_target, &escape_link)?;
        let bs_file = root.join(r"a\b.txt");
        fs::write(&bs_file, b"literal-backslash")?;
        let sub_a = root.join("a");
        fs::create_dir(&sub_a)?;
        let nested_b = sub_a.join("b.txt");
        fs::write(&nested_b, b"nested-slash")?;

        let inv = OwnedTreeInventory {
            root_id: dir_identity(&root)?,
            dirs: std::collections::BTreeMap::from([(PathBuf::from("a"), dir_identity(&sub_a)?)]),
            files: std::collections::BTreeMap::from([
                (
                    PathBuf::from(r"..\escape.txt"),
                    hash_stable_regular_file(&escape_link)?,
                ),
                (
                    PathBuf::from(r"a\b.txt"),
                    hash_stable_regular_file(&bs_file)?,
                ),
                (
                    PathBuf::from("a").join("b.txt"),
                    hash_stable_regular_file(&nested_b)?,
                ),
            ]),
        };

        remove_owned_tree_checked(&root, &inv)?;
        assert!(!root.exists());
        assert_eq!(fs::read(&escape_target)?, b"keep-external");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn remove_owned_tree_checked_handles_non_utf8_names_when_supported() -> Result<()> {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("tree");
        fs::create_dir(&root)?;
        let non_utf8_name = OsStr::from_bytes(b"bad-\xff-name.bin");
        let non_utf8_file = root.join(non_utf8_name);
        let rel = validate_native_rel_path(&root, &non_utf8_file)?;
        assert_eq!(rel.as_os_str().as_bytes(), b"bad-\xff-name.bin");

        match fs::write(&non_utf8_file, b"non-utf8-owned") {
            Ok(()) => {}
            Err(err) => {
                #[cfg(target_os = "linux")]
                return Err(err.into());
                #[cfg(not(target_os = "linux"))]
                if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::EILSEQ)) {
                    return Ok(());
                } else {
                    return Err(err.into());
                }
            }
        }
        let inv = OwnedTreeInventory {
            root_id: dir_identity(&root)?,
            dirs: std::collections::BTreeMap::new(),
            files: std::collections::BTreeMap::from([(
                PathBuf::from(non_utf8_name),
                hash_stable_regular_file(&non_utf8_file)?,
            )]),
        };
        let unknown_non_utf8 = root.join(OsStr::from_bytes(b"bad-\xfe-name.bin"));
        fs::write(&unknown_non_utf8, b"keep-unknown-non-utf8")?;
        assert!(remove_owned_tree_checked(&root, &inv).is_err());
        assert_eq!(fs::read(&unknown_non_utf8)?, b"keep-unknown-non-utf8");
        fs::remove_file(&unknown_non_utf8)?;

        remove_owned_tree_checked(&root, &inv)?;
        assert!(!root.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn remove_owned_tree_checked_rejects_substituted_ancestor_with_hardlink() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("tree");
        let sub_a = root.join("a");
        let moved_a = temp.path().join("moved-a");
        let external = temp.path().join("external");
        fs::create_dir_all(&sub_a)?;
        fs::create_dir(&external)?;
        let leaf = sub_a.join("b.txt");
        fs::write(&leaf, b"keep-via-external")?;
        let ext_leaf = external.join("b.txt");
        fs::hard_link(&leaf, &ext_leaf)?;

        let inv = snapshot_owned_tree(&root)?;
        let sub_a_copy = sub_a.clone();
        let moved_a_copy = moved_a.clone();
        let ext_copy = external.clone();
        BEFORE_OWNED_TREE_UNLINK_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                root.clone(),
                Box::new(move |_| {
                    let _ = fs::rename(&sub_a_copy, &moved_a_copy);
                    let _ = std::os::unix::fs::symlink(&ext_copy, &sub_a_copy);
                }),
            ));
        });
        assert!(remove_owned_tree_checked(&root, &inv).is_err());
        assert_eq!(fs::read(&ext_leaf)?, b"keep-via-external");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn remove_owned_tree_checked_rejects_substituted_ancestor_with_hardlink() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("tree");
        let sub_a = root.join("a");
        let moved_a = temp.path().join("moved-a");
        let external = temp.path().join("external");
        fs::create_dir_all(&sub_a)?;
        fs::create_dir(&external)?;
        let leaf = sub_a.join("b.txt");
        fs::write(&leaf, b"keep-via-external")?;
        let ext_leaf = external.join("b.txt");
        fs::hard_link(&leaf, &ext_leaf)?;

        let inv = snapshot_owned_tree(&root)?;
        let sub_a_copy = sub_a.clone();
        let moved_a_copy = moved_a.clone();
        let ext_copy = external.clone();
        BEFORE_OWNED_TREE_UNLINK_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                root.clone(),
                Box::new(move |_| {
                    let _ = fs::rename(&sub_a_copy, &moved_a_copy);
                    let _ = fs::rename(&ext_copy, &sub_a_copy);
                }),
            ));
        });
        assert!(remove_owned_tree_checked(&root, &inv).is_err());
        assert_eq!(fs::read(sub_a.join("b.txt"))?, b"keep-via-external");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn open_pinned_dir_windows_blocks_ancestor_rename() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("tree");
        let sub_a = root.join("a");
        let moved_a = temp.path().join("moved-a");
        fs::create_dir_all(&sub_a)?;
        let inv = snapshot_owned_tree(&root)?;
        let pinned = open_pinned_dir_windows(&sub_a, &inv.dirs[Path::new("a")])?;
        assert!(fs::rename(&sub_a, &moved_a).is_err());
        assert!(sub_a.is_dir());
        drop(pinned);
        fs::rename(&sub_a, &moved_a)?;
        assert!(moved_a.is_dir());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn write_json_replacing_checked_aborts_when_dest_replaced_during_retry() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target = temp.path().join("owner.json");
        let orig = serde_json::json!({ "v": 1 });
        write_json_atomic(&target, &orig, true)?;
        let prev_fp = hash_stable_regular_file(&target)?;
        let swap = temp.path().join("swap.json");
        fs::write(&swap, b"{\"v\":\"foreign\"}")?;
        let target_copy = target.clone();
        FAIL_DURABLE_PERSIST_ONCE.with(|slot| {
            *slot.borrow_mut() = Some((
                target.clone(),
                Box::new(move |_| {
                    let _ = fs::rename(&swap, &target_copy);
                }),
            ));
        });
        let updated = serde_json::json!({ "v": 2 });
        assert!(write_json_replacing_checked(&target, &updated, &prev_fp).is_err());
        assert_eq!(fs::read(&target)?, b"{\"v\":\"foreign\"}");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn remove_owned_tree_checked_removes_twelve_readonly_files_across_nested_dirs() -> Result<()> {
        use std::os::windows::{ffi::OsStrExt, fs::MetadataExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_READONLY, SetFileAttributesW,
        };
        let set_ro = |p: &Path| -> Result<()> {
            let wide: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
            let attrs = p.symlink_metadata()?.file_attributes() | FILE_ATTRIBUTE_READONLY;
            // SAFETY: wide is a valid NUL-terminated UTF-16 path string.
            let ok = unsafe { SetFileAttributesW(wide.as_ptr(), attrs) };
            ensure!(ok != 0, "SetFileAttributesW failed");
            Ok(())
        };
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("ro_tree");
        fs::create_dir(&root)?;
        let mut dirs = std::collections::BTreeMap::new();
        let mut files = std::collections::BTreeMap::new();
        let mut dir_paths = Vec::new();
        for d in 0..4usize {
            let rel_dir = PathBuf::from(format!("dir-{d}"));
            let abs_dir = root.join(&rel_dir);
            fs::create_dir(&abs_dir)?;
            dirs.insert(rel_dir.clone(), dir_identity(&abs_dir)?);
            for f in 0..3usize {
                let rel_file = rel_dir.join(format!("file-{f}.bin"));
                let abs_file = root.join(&rel_file);
                fs::write(&abs_file, format!("ro-{d}-{f}").as_bytes())?;
                set_ro(&abs_file)?;
                files.insert(rel_file, hash_stable_regular_file(&abs_file)?);
            }
            dir_paths.push(abs_dir);
        }
        for abs_dir in &dir_paths {
            set_ro(abs_dir)?;
        }
        set_ro(&root)?;
        let inv = OwnedTreeInventory {
            root_id: dir_identity(&root)?,
            dirs,
            files,
        };
        remove_owned_tree_checked(&root, &inv)?;
        assert!(!root.exists());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn remove_owned_file_checked_deletes_wof_compressed_file_via_handle() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let file = root.join("wof.bin");
        fs::write(&file, vec![0x42u8; 256 * 1024])?;
        let backend = crate::os_compress::detect_backend(root);
        if !backend.is_supported() {
            return Ok(());
        }
        let outcome = crate::os_compress::compress_file_in_place(&file, backend)?;
        assert!(outcome);
        let fp = hash_stable_regular_file(&file)?;
        let parent_id = dir_identity(root)?;
        remove_owned_file_checked(root, &parent_id, std::ffi::OsStr::new("wof.bin"), &fp)?;
        assert!(!file.exists());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn remove_owned_file_checked_deletes_readonly_wof_compressed_file_via_handle() -> Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_READONLY, GetFileAttributesW, SetFileAttributesW,
        };
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let file = root.join("wof_ro.bin");
        fs::write(&file, vec![0x42u8; 256 * 1024])?;
        let backend = crate::os_compress::detect_backend(root);
        if !backend.is_supported() {
            return Ok(());
        }
        let outcome = crate::os_compress::compress_file_in_place(&file, backend)?;
        assert!(outcome);
        let fp = hash_stable_regular_file(&file)?;
        let wide: Vec<u16> = file.as_os_str().encode_wide().chain(Some(0)).collect();
        // SAFETY: wide is a valid NUL-terminated UTF-16 path string.
        let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
        ensure!(attrs != u32::MAX, "GetFileAttributesW failed");
        // SAFETY: wide is a valid NUL-terminated UTF-16 path string.
        let ok = unsafe { SetFileAttributesW(wide.as_ptr(), attrs | FILE_ATTRIBUTE_READONLY) };
        ensure!(ok != 0, "SetFileAttributesW failed");
        let parent_id = dir_identity(root)?;
        remove_owned_file_checked(root, &parent_id, std::ffi::OsStr::new("wof_ro.bin"), &fp)?;
        assert!(!file.exists());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn write_json_replacing_checked_preserves_backup_when_restore_fails() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target = temp.path().join("owner.json");
        let orig = serde_json::json!({ "v": 1 });
        write_json_atomic(&target, &orig, true)?;
        let orig_bytes = fs::read(&target)?;
        let prev_fp = hash_stable_regular_file(&target)?;
        let target_copy = target.clone();
        AFTER_WINDOWS_PREV_RENAME_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                target.clone(),
                Box::new(move |_| {
                    let _ = fs::write(&target_copy, b"{\"v\":\"foreign-after-rename\"}");
                }),
            ));
        });
        let updated = serde_json::json!({ "v": 2 });
        assert!(write_json_replacing_checked(&target, &updated, &prev_fp).is_err());
        assert_eq!(fs::read(&target)?, b"{\"v\":\"foreign-after-rename\"}");
        let mut found_backup = false;
        for entry in fs::read_dir(temp.path())? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(".dyrust-prev-") {
                assert_eq!(fs::read(entry.path())?, orig_bytes);
                found_backup = true;
            }
        }
        assert!(found_backup);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn write_json_replacing_checked_handles_all_utf16_path_alignments() -> Result<()> {
        let temp = tempfile::tempdir()?;
        for sub in ["a", "ab", "abc", "abcd"] {
            let scratch_bufs: Vec<Vec<u8>> =
                (0..64).map(|i| vec![0x41u8; 128 + (i % 4) * 64]).collect();
            drop(scratch_bufs);
            let dir = temp.path().join(sub);
            fs::create_dir_all(&dir)?;
            let target = dir.join("owner.json");
            let orig = serde_json::json!({ "v": 1 });
            write_json_atomic(&target, &orig, true)?;
            let prev_fp = hash_stable_regular_file(&target)?;
            let updated = serde_json::json!({ "v": 2, "sub": sub });
            write_json_replacing_checked(&target, &updated, &prev_fp)?;
            let actual: serde_json::Value = read_json(&target)?;
            assert_eq!(actual, updated);
        }
        Ok(())
    }
}

use crate::fs_util::{file_disk_bytes, file_link_count, is_plain_dir, is_plain_path};
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::Result;
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CompressionBackend {
    #[cfg(windows)]
    WindowsWofLzx,
    #[cfg(windows)]
    WindowsWofXpress16k,
    #[cfg(target_os = "linux")]
    LinuxBtrfsZstd,
    #[cfg(target_os = "macos")]
    MacosApfs,
    None,
}

impl CompressionBackend {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            #[cfg(windows)]
            Self::WindowsWofLzx => "windows-wof-lzx",
            #[cfg(windows)]
            Self::WindowsWofXpress16k => "windows-wof-xpress16k",
            #[cfg(target_os = "linux")]
            Self::LinuxBtrfsZstd => "linux-btrfs-zstd",
            #[cfg(target_os = "macos")]
            Self::MacosApfs => "macos-apfs",
            Self::None => "none",
        }
    }

    pub(crate) fn is_supported(self) -> bool {
        self != Self::None
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InPlaceCompressStats {
    pub files_scanned: usize,
    pub files_compressed: usize,
    pub skipped_external_links: usize,
    pub before_logical_bytes: u64,
    pub before_disk_bytes: u64,
    pub after_disk_bytes: u64,
    pub yielded: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompressFileOutcome {
    Compressed,
    Skipped,
    SkippedExternalLinks,
}

#[cfg(target_os = "macos")]
static APFS_LINK_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(target_os = "macos")]
struct PeerHandle {
    dir_fd: std::os::fd::OwnedFd,
    dir_dev: libc::dev_t,
    dir_ino: libc::ino_t,
    name: std::ffi::CString,
}

#[cfg(target_os = "macos")]
struct StageDirGuard<'a> {
    parent: &'a PeerHandle,
    stage_name: std::ffi::CString,
    stage_dir_fd: std::os::fd::OwnedFd,
    stage_dev: libc::dev_t,
    stage_ino: libc::ino_t,
    out_name: std::ffi::CString,
    out_expected: Option<(libc::dev_t, libc::ino_t)>,
    euid: libc::uid_t,
}

#[cfg(target_os = "macos")]
impl StageDirGuard<'_> {
    fn stage_dir_still_valid(&self) -> bool {
        use std::os::fd::AsRawFd;
        fstatat_dir(self.parent.dir_fd.as_raw_fd(), &self.stage_name).is_some_and(
            |(d, i, uid, mode)| {
                d == self.stage_dev && i == self.stage_ino && uid == self.euid && mode == 0o700
            },
        )
    }
}

#[cfg(target_os = "macos")]
impl Drop for StageDirGuard<'_> {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        if !self.stage_dir_still_valid() {
            return;
        }
        if let Some((ed, ei)) = self.out_expected.take()
            && fstatat_reg(self.stage_dir_fd.as_raw_fd(), &self.out_name)
                .is_some_and(|(d, i, _)| d == ed && i == ei)
        {
            // SAFETY: stage_dir_fd is live and out_name is NUL-terminated.
            unsafe {
                libc::unlinkat(self.stage_dir_fd.as_raw_fd(), self.out_name.as_ptr(), 0);
            }
        }
        if self.stage_dir_still_valid() {
            // SAFETY: parent.dir_fd is live for 'a and stage_name is NUL-terminated.
            unsafe {
                libc::unlinkat(
                    self.parent.dir_fd.as_raw_fd(),
                    self.stage_name.as_ptr(),
                    libc::AT_REMOVEDIR,
                );
            }
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
type ApfsTwoPathHook = Box<dyn FnOnce(&Path, &Path)>;

#[cfg(all(test, target_os = "macos"))]
type ApfsPeerHook = Box<dyn FnOnce(&Path)>;

#[cfg(all(test, target_os = "macos"))]
std::thread_local! {
    static BEFORE_APFS_DITTO_HOOK: std::cell::RefCell<Option<ApfsTwoPathHook>> = const { std::cell::RefCell::new(None) };
    static AFTER_APFS_DITTO_HOOK: std::cell::RefCell<Option<ApfsTwoPathHook>> = const { std::cell::RefCell::new(None) };
    static AFTER_APFS_FINAL_DIGEST_HOOK: std::cell::RefCell<Option<ApfsTwoPathHook>> = const { std::cell::RefCell::new(None) };
    static AFTER_APFS_PEER_REPLACE_HOOK: std::cell::RefCell<Option<ApfsPeerHook>> = const { std::cell::RefCell::new(None) };
    static APFS_DITTO_LAUNCH_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(all(test, target_os = "macos"))]
fn before_apfs_ditto_hook(path: &Path, stage_path: &Path) {
    let hook = BEFORE_APFS_DITTO_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(f) = hook {
        f(path, stage_path);
    }
}

#[cfg(all(test, target_os = "macos"))]
fn after_apfs_ditto_hook(path: &Path, out_path: &Path) {
    let hook = AFTER_APFS_DITTO_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(f) = hook {
        f(path, out_path);
    }
}

#[cfg(all(test, target_os = "macos"))]
fn after_apfs_final_digest_hook(path: &Path, out_path: &Path) {
    let hook = AFTER_APFS_FINAL_DIGEST_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(f) = hook {
        f(path, out_path);
    }
}

#[cfg(all(test, target_os = "macos"))]
fn after_apfs_peer_replace_hook(peer: &Path) {
    let hook = AFTER_APFS_PEER_REPLACE_HOOK.with(|slot| slot.borrow_mut().take());
    if let Some(f) = hook {
        f(peer);
    }
}

#[cfg(target_os = "macos")]
struct TempLinkGuard<'a> {
    peers: &'a [PeerHandle],
    expected_dev: libc::dev_t,
    expected_ino: libc::ino_t,
    links: Vec<Option<(usize, std::ffi::CString)>>,
}

#[cfg(target_os = "macos")]
impl Drop for TempLinkGuard<'_> {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        for slot in &mut self.links {
            if let Some((peer_idx, link_name)) = slot.take()
                && let Some(peer) = self.peers.get(peer_idx)
                && fstatat_reg(peer.dir_fd.as_raw_fd(), &link_name)
                    .is_some_and(|(d, i, _)| d == self.expected_dev && i == self.expected_ino)
            {
                // SAFETY: dir_fd is live for 'a and link_name is NUL-terminated.
                unsafe {
                    libc::unlinkat(peer.dir_fd.as_raw_fd(), link_name.as_ptr(), 0);
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn open_plain_dir_fd(dir: &Path) -> Option<(std::os::fd::OwnedFd, libc::dev_t, libc::ino_t)> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    let c_dir = CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: c_dir is NUL-terminated.
    let fd = unsafe {
        libc::open(
            c_dir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: open succeeded and returned a unique owned file descriptor.
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: owned fd is live and st is writable.
    if unsafe { libc::fstat(owned.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: fstat succeeded and initialized st.
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return None;
    }
    Some((owned, st.st_dev, st.st_ino))
}

#[cfg(target_os = "macos")]
fn peer_dir_still_valid(peer: &Path, handle: &PeerHandle, allowed_roots: &[PathBuf]) -> bool {
    if !allowed_roots.is_empty() && !ancestors_plain_under(peer, allowed_roots) {
        return false;
    }
    let Some(parent) = peer.parent() else {
        return false;
    };
    open_plain_dir_fd(parent).is_some_and(|(_, d, i)| d == handle.dir_dev && i == handle.dir_ino)
}

#[cfg(target_os = "macos")]
fn fstatat_reg(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
) -> Option<(libc::dev_t, libc::ino_t, u64)> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: dir_fd is valid, name is NUL-terminated, and st is writable.
    if unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return None;
    }
    // SAFETY: fstatat succeeded and initialized st.
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return None;
    }
    Some((st.st_dev, st.st_ino, u64::from(st.st_nlink)))
}

#[cfg(target_os = "macos")]
fn fstatat_dir(
    dir_fd: std::os::fd::RawFd,
    name: &std::ffi::CStr,
) -> Option<(libc::dev_t, libc::ino_t, libc::uid_t, libc::mode_t)> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: dir_fd is valid, name is NUL-terminated, and st is writable.
    if unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return None;
    }
    // SAFETY: fstatat succeeded and initialized st.
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return None;
    }
    Some((st.st_dev, st.st_ino, st.st_uid, st.st_mode & 0o777))
}

#[cfg(target_os = "macos")]
fn hash_fd_from_start(file: &fs::File, expected_len: u64) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::FileExt;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut offset = 0u64;
    loop {
        let n = file.read_at(&mut buf, offset).ok()?;
        if n == 0 {
            break;
        }
        let step = u64::try_from(n).ok()?;
        offset = offset.checked_add(step)?;
        if offset > expected_len {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    (offset == expected_len).then(|| hasher.finalize().into())
}

#[cfg(windows)]
fn volume_root_for(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let abs = std::path::absolute(path).ok()?;
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => {
                out.push(comp.as_os_str());
                return Some(out);
            }
            _ => break,
        }
    }
    None
}

pub(crate) fn detect_backend(path: &Path) -> CompressionBackend {
    detect_backend_with_mode(path, false)
}

pub(crate) fn detect_backend_with_mode(path: &Path, fast: bool) -> CompressionBackend {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
        let Some(root) = volume_root_for(path) else {
            return CompressionBackend::None;
        };
        let wide: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut fs_name = [0u16; 64];
        let Ok(fs_name_len) = u32::try_from(fs_name.len()) else {
            return CompressionBackend::None;
        };
        // SAFETY: wide is NUL-terminated UTF-16 and fs_name is a valid writable buffer.
        let ok = unsafe {
            GetVolumeInformationW(
                wide.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                fs_name.as_mut_ptr(),
                fs_name_len,
            )
        };
        if ok == 0 {
            return CompressionBackend::None;
        }
        let end = fs_name
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(fs_name.len());
        let name = String::from_utf16_lossy(&fs_name[..end]);
        if name.eq_ignore_ascii_case("NTFS") {
            if fast {
                CompressionBackend::WindowsWofXpress16k
            } else {
                CompressionBackend::WindowsWofLzx
            }
        } else {
            CompressionBackend::None
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let _ = fast;
        let Some(existing) = path.ancestors().find(|p| p.exists()) else {
            return CompressionBackend::None;
        };
        let Ok(c_path) = CString::new(existing.as_os_str().as_bytes()) else {
            return CompressionBackend::None;
        };
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: c_path is NUL-terminated and stat is writable for the call.
        if unsafe { libc::statfs(c_path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return CompressionBackend::None;
        }
        // SAFETY: the call succeeded and initialized stat.
        let stat = unsafe { stat.assume_init() };
        if i128::from(stat.f_type) == 0x9123_683e {
            CompressionBackend::LinuxBtrfsZstd
        } else {
            CompressionBackend::None
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::{CStr, CString};
        use std::os::unix::ffi::OsStrExt;
        let _ = fast;
        let Some(existing) = path.ancestors().find(|p| p.exists()) else {
            return CompressionBackend::None;
        };
        let Ok(c_path) = CString::new(existing.as_os_str().as_bytes()) else {
            return CompressionBackend::None;
        };
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: c_path is NUL-terminated and stat is writable for the call.
        if unsafe { libc::statfs(c_path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return CompressionBackend::None;
        }
        // SAFETY: f_fstypename is NUL-terminated by macOS statfs.
        let fs_type = unsafe {
            CStr::from_ptr(stat.assume_init().f_fstypename.as_ptr())
                .to_string_lossy()
                .into_owned()
        };
        if fs_type.eq_ignore_ascii_case("apfs") {
            CompressionBackend::MacosApfs
        } else {
            CompressionBackend::None
        }
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = (path, fast);
        CompressionBackend::None
    }
}

#[cfg(windows)]
fn is_wof_backed(file: &fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::{IO::DeviceIoControl, Ioctl::FSCTL_GET_EXTERNAL_BACKING};
    let mut out = [0u8; 64];
    let mut returned = 0u32;
    let Ok(out_len) = u32::try_from(out.len()) else {
        return false;
    };
    // SAFETY: file owns a live handle and out is writable for the synchronous call.
    unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_GET_EXTERNAL_BACKING,
            std::ptr::null(),
            0,
            out.as_mut_ptr().cast(),
            out_len,
            &mut returned,
            std::ptr::null_mut(),
        ) != 0
    }
}

#[cfg(windows)]
fn clear_ntfs_compression(file: &fs::File) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    const FSCTL_SET_COMPRESSION: u32 = 0x0009_c040;
    let format_none: u16 = 0;
    let mut returned = 0u32;
    // SAFETY: synchronous call with a live file handle and USHORT input.
    unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_COMPRESSION,
            std::ptr::from_ref(&format_none).cast(),
            2,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        );
    }
}

fn ancestors_plain_under(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| {
        let Ok(rel) = path.strip_prefix(root) else {
            return false;
        };
        let Ok(root_meta) = root.symlink_metadata() else {
            return false;
        };
        if !is_plain_path(root, &root_meta) || !root_meta.is_dir() {
            return false;
        }
        let Some(parent_rel) = rel.parent() else {
            return false;
        };
        let mut cur = root.to_owned();
        for comp in parent_rel.components() {
            cur.push(comp);
            let Ok(meta) = cur.symlink_metadata() else {
                return false;
            };
            if !is_plain_path(&cur, &meta) || !meta.is_dir() {
                return false;
            }
        }
        true
    })
}

pub(crate) fn compress_file_in_place(path: &Path, backend: CompressionBackend) -> Result<bool> {
    let expected_id = path
        .symlink_metadata()
        .ok()
        .and_then(|m| crate::scan::identity(path, &m).ok());
    Ok(compress_file_in_place_with_id(path, expected_id.as_ref(), backend)?.0)
}

pub(crate) fn compress_file_in_place_with_id(
    path: &Path,
    expected_id: Option<&crate::scan::Id>,
    backend: CompressionBackend,
) -> Result<(bool, Option<crate::scan::Id>)> {
    let allowed: Vec<PathBuf> = path.parent().map(Path::to_path_buf).into_iter().collect();
    let mut new_id = None;
    let outcome = compress_peers_in_place_raw(
        expected_id,
        std::slice::from_ref(&path.to_owned()),
        &allowed,
        backend,
        &mut new_id,
    )?;
    Ok((outcome == CompressFileOutcome::Compressed, new_id))
}

fn compress_peers_in_place(
    expected_id: Option<&crate::scan::Id>,
    peers: &[PathBuf],
    allowed_roots: &[PathBuf],
    backend: CompressionBackend,
) -> Result<CompressFileOutcome> {
    let mut new_id = None;
    compress_peers_in_place_raw(expected_id, peers, allowed_roots, backend, &mut new_id)
}

fn compress_peers_in_place_raw(
    expected_id: Option<&crate::scan::Id>,
    peers: &[PathBuf],
    allowed_roots: &[PathBuf],
    backend: CompressionBackend,
    out_new_id: &mut Option<crate::scan::Id>,
) -> Result<CompressFileOutcome> {
    let Some(path) = peers.first() else {
        return Ok(CompressFileOutcome::Skipped);
    };
    let max_links = peers.len() as u64;
    if !backend.is_supported() || max_links == 0 {
        return Ok(CompressFileOutcome::Skipped);
    }
    if !allowed_roots.is_empty()
        && !peers
            .iter()
            .all(|p| ancestors_plain_under(p, allowed_roots))
    {
        return Ok(CompressFileOutcome::Skipped);
    }
    let meta = match path.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CompressFileOutcome::Skipped);
        }
        Err(e) => return Err(e.into()),
    };
    if !is_plain_path(path, &meta) || !meta.is_file() || meta.len() < 4096 {
        return Ok(CompressFileOutcome::Skipped);
    }
    match backend {
        #[cfg(windows)]
        CompressionBackend::WindowsWofLzx | CompressionBackend::WindowsWofXpress16k => {
            use std::os::windows::{
                fs::{MetadataExt, OpenOptionsExt},
                io::AsRawHandle,
            };
            use windows_sys::Win32::{
                Storage::FileSystem::{
                    FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_READONLY,
                    FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
                    FILE_PROVIDER_COMPRESSION_LZX, FILE_PROVIDER_COMPRESSION_XPRESS16K,
                    WOF_PROVIDER_FILE,
                },
                System::{
                    IO::DeviceIoControl,
                    Ioctl::{
                        FILE_PROVIDER_CURRENT_VERSION, FILE_PROVIDER_EXTERNAL_INFO_V1,
                        FSCTL_SET_EXTERNAL_BACKING, WOF_CURRENT_VERSION, WOF_EXTERNAL_INFO,
                    },
                },
            };
            #[repr(C)]
            struct WofFileProviderInput {
                wof: WOF_EXTERNAL_INFO,
                provider: FILE_PROVIDER_EXTERNAL_INFO_V1,
            }
            if meta.file_attributes()
                & (FILE_ATTRIBUTE_REPARSE_POINT
                    | FILE_ATTRIBUTE_READONLY
                    | FILE_ATTRIBUTE_ENCRYPTED)
                != 0
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            let probe = match fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
            {
                Ok(f) => f,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
                    ) || matches!(e.raw_os_error(), Some(5 | 32 | 33)) =>
                {
                    return Ok(CompressFileOutcome::Skipped);
                }
                Err(e) => return Err(e.into()),
            };
            if is_wof_backed(&probe) {
                return Ok(CompressFileOutcome::Skipped);
            }
            if let Some(want) = expected_id
                && crate::scan::identity_from_file(path, &probe).ok().as_ref() != Some(want)
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            match file_link_count(&probe) {
                Ok(n) if n > max_links => return Ok(CompressFileOutcome::SkippedExternalLinks),
                Ok(n) if peers.len() > 1 && n != max_links => {
                    return Ok(CompressFileOutcome::Skipped);
                }
                Ok(_) => {}
                Err(_) => return Ok(CompressFileOutcome::Skipped),
            }
            let primary_id = crate::scan::identity_from_file(path, &probe).ok();
            let mtime = probe.metadata()?.modified().ok();
            drop(probe);
            let file = match fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
            {
                Ok(f) => f,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
                    ) || matches!(e.raw_os_error(), Some(5 | 32 | 33)) =>
                {
                    return Ok(CompressFileOutcome::Skipped);
                }
                Err(e) => return Err(e.into()),
            };
            let fmeta = file.metadata()?;
            if !fmeta.is_file()
                || fmeta.file_attributes()
                    & (FILE_ATTRIBUTE_REPARSE_POINT
                        | FILE_ATTRIBUTE_READONLY
                        | FILE_ATTRIBUTE_ENCRYPTED)
                    != 0
                || is_wof_backed(&file)
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            if let Some(want) = expected_id
                && crate::scan::identity_from_file(path, &file).ok().as_ref() != Some(want)
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            if primary_id.is_some()
                && crate::scan::identity_from_file(path, &file).ok() != primary_id
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            match file_link_count(&file) {
                Ok(n) if n > max_links => return Ok(CompressFileOutcome::SkippedExternalLinks),
                Ok(n) if peers.len() > 1 && n != max_links => {
                    return Ok(CompressFileOutcome::Skipped);
                }
                Ok(_) => {}
                Err(_) => return Ok(CompressFileOutcome::Skipped),
            }
            if peers.len() > 1 {
                let Some(want_id) = primary_id.as_ref() else {
                    return Ok(CompressFileOutcome::Skipped);
                };
                for peer in &peers[1..] {
                    let Ok(pm) = peer.symlink_metadata() else {
                        return Ok(CompressFileOutcome::Skipped);
                    };
                    if !is_plain_path(peer, &pm) || !pm.is_file() {
                        return Ok(CompressFileOutcome::Skipped);
                    }
                    let Ok(pf) = fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                        .open(peer)
                    else {
                        return Ok(CompressFileOutcome::Skipped);
                    };
                    if crate::scan::identity_from_file(peer, &pf).ok().as_ref() != Some(want_id) {
                        return Ok(CompressFileOutcome::Skipped);
                    }
                    match file_link_count(&pf) {
                        Ok(n) if n > max_links => {
                            return Ok(CompressFileOutcome::SkippedExternalLinks);
                        }
                        Ok(n) if n != max_links => return Ok(CompressFileOutcome::Skipped),
                        Ok(_) => {}
                        Err(_) => return Ok(CompressFileOutcome::Skipped),
                    }
                }
            }
            if fmeta.file_attributes() & FILE_ATTRIBUTE_COMPRESSED != 0 {
                clear_ntfs_compression(&file);
            }
            let algorithm = if backend == CompressionBackend::WindowsWofXpress16k {
                FILE_PROVIDER_COMPRESSION_XPRESS16K
            } else {
                FILE_PROVIDER_COMPRESSION_LZX
            };
            let input = WofFileProviderInput {
                wof: WOF_EXTERNAL_INFO {
                    Version: WOF_CURRENT_VERSION,
                    Provider: WOF_PROVIDER_FILE,
                },
                provider: FILE_PROVIDER_EXTERNAL_INFO_V1 {
                    Version: FILE_PROVIDER_CURRENT_VERSION,
                    Algorithm: algorithm,
                    Flags: 0,
                },
            };
            let mut returned = 0u32;
            let Ok(input_size) = u32::try_from(std::mem::size_of::<WofFileProviderInput>()) else {
                return Ok(CompressFileOutcome::Skipped);
            };
            // SAFETY: live handle and input struct live for the duration of the synchronous call.
            let ok = unsafe {
                DeviceIoControl(
                    file.as_raw_handle(),
                    FSCTL_SET_EXTERNAL_BACKING,
                    std::ptr::from_ref(&input).cast(),
                    input_size,
                    std::ptr::null_mut(),
                    0,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                if matches!(
                    err.raw_os_error(),
                    Some(1 | 5 | 32 | 33 | 50 | 87 | 183 | 300 | 344 | 345 | 1920 | 6002 | 6009)
                ) {
                    return Ok(CompressFileOutcome::Skipped);
                }
                return Err(err.into());
            }
            if let Some(mtime) = mtime {
                let _ = file.set_modified(mtime);
            }
            *out_new_id = crate::scan::identity_from_file(path, &file).ok();
            Ok(CompressFileOutcome::Compressed)
        }
        #[cfg(target_os = "linux")]
        CompressionBackend::LinuxBtrfsZstd => {
            use crate::fs_util::is_plain;
            use std::os::unix::{fs::OpenOptionsExt, io::AsRawFd};
            #[repr(C)]
            struct BtrfsIoctlDefragRangeArgs {
                start: u64,
                len: u64,
                flags: u64,
                extent_thresh: u32,
                compress_type: u32,
                unused: [u32; 4],
            }
            #[cfg(any(
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            ))]
            const BTRFS_IOC_DEFRAG_RANGE: libc::Ioctl = 0x8030_9410 as libc::Ioctl;
            #[cfg(not(any(
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            )))]
            const BTRFS_IOC_DEFRAG_RANGE: libc::Ioctl = 0x4030_9410 as libc::Ioctl;
            if is_already_compressed(path, &meta, backend) {
                return Ok(CompressFileOutcome::Skipped);
            }
            let file = match fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
            {
                Ok(f) => f,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
                    ) || matches!(
                        e.raw_os_error(),
                        Some(libc::EISDIR | libc::ENXIO | libc::EROFS | libc::EBUSY)
                    ) =>
                {
                    return Ok(CompressFileOutcome::Skipped);
                }
                Err(e) => return Err(e.into()),
            };
            let fmeta = file.metadata()?;
            if !is_plain(&fmeta) || !fmeta.is_file() {
                return Ok(CompressFileOutcome::Skipped);
            }
            if let Some(want) = expected_id
                && crate::scan::identity_from_file(path, &file).ok().as_ref() != Some(want)
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            match file_link_count(&file) {
                Ok(n) if n > max_links => return Ok(CompressFileOutcome::SkippedExternalLinks),
                Ok(n) if peers.len() > 1 && n != max_links => {
                    return Ok(CompressFileOutcome::Skipped);
                }
                Ok(_) => {}
                Err(_) => return Ok(CompressFileOutcome::Skipped),
            }
            if peers.len() > 1 {
                let Ok(want_id) = crate::scan::identity_from_file(path, &file) else {
                    return Ok(CompressFileOutcome::Skipped);
                };
                for peer in &peers[1..] {
                    let Ok(pf) = fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                        .open(peer)
                    else {
                        return Ok(CompressFileOutcome::Skipped);
                    };
                    let Ok(pm) = pf.metadata() else {
                        return Ok(CompressFileOutcome::Skipped);
                    };
                    if !is_plain(&pm) || !pm.is_file() {
                        return Ok(CompressFileOutcome::Skipped);
                    }
                    if crate::scan::identity_from_file(peer, &pf).ok().as_ref() != Some(&want_id) {
                        return Ok(CompressFileOutcome::Skipped);
                    }
                    match file_link_count(&pf) {
                        Ok(n) if n > max_links => {
                            return Ok(CompressFileOutcome::SkippedExternalLinks);
                        }
                        Ok(n) if n != max_links => return Ok(CompressFileOutcome::Skipped),
                        Ok(_) => {}
                        Err(_) => return Ok(CompressFileOutcome::Skipped),
                    }
                }
            }
            let mtime = fmeta.modified().ok();
            let args = BtrfsIoctlDefragRangeArgs {
                start: 0,
                len: u64::MAX,
                flags: 3,
                extent_thresh: 0,
                compress_type: 3,
                unused: [0; 4],
            };
            // SAFETY: live regular fd and args lives for the duration of the ioctl.
            let rc = unsafe {
                libc::ioctl(
                    file.as_raw_fd(),
                    BTRFS_IOC_DEFRAG_RANGE,
                    std::ptr::from_ref(&args),
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if matches!(
                    err.raw_os_error(),
                    Some(
                        libc::EOPNOTSUPP
                            | libc::ENOTTY
                            | libc::EINVAL
                            | libc::EACCES
                            | libc::EISDIR
                            | libc::ENXIO
                            | libc::EROFS
                            | libc::EBUSY
                    )
                ) {
                    return Ok(CompressFileOutcome::Skipped);
                }
                return Err(err.into());
            }
            if let Some(mtime) = mtime {
                let _ = file.set_modified(mtime);
            }
            *out_new_id = crate::scan::identity_from_file(path, &file).ok();
            Ok(CompressFileOutcome::Compressed)
        }
        #[cfg(target_os = "macos")]
        CompressionBackend::MacosApfs => {
            use crate::fs_util::open_regular_read;
            use std::ffi::CString;
            use std::os::fd::{AsRawFd, FromRawFd};
            use std::os::macos::fs::MetadataExt as _;
            use std::os::unix::ffi::OsStrExt;
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt};
            use std::process::Stdio;
            const UF_COMPRESSED: u32 = 0x20;
            if meta.st_flags() & UF_COMPRESSED != 0 {
                return Ok(CompressFileOutcome::Skipped);
            }
            if meta.nlink() > max_links {
                return Ok(CompressFileOutcome::SkippedExternalLinks);
            }
            let Ok(opened) = open_regular_read(path) else {
                return Ok(CompressFileOutcome::Skipped);
            };
            let opened_meta = opened.metadata()?;
            if opened_meta.dev() != meta.dev() || opened_meta.ino() != meta.ino() {
                return Ok(CompressFileOutcome::Skipped);
            }
            if let Some(want) = expected_id
                && crate::scan::identity_from_file(path, &opened).ok().as_ref() != Some(want)
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            let opened_nlink = match file_link_count(&opened) {
                Ok(n) => n,
                Err(_) => return Ok(CompressFileOutcome::Skipped),
            };
            if opened_nlink > max_links {
                return Ok(CompressFileOutcome::SkippedExternalLinks);
            }
            if peers.len() > 1 && opened_nlink != max_links {
                return Ok(CompressFileOutcome::Skipped);
            }
            let mut opened_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: opened is live and opened_stat is writable.
            if unsafe { libc::fstat(opened.as_raw_fd(), opened_stat.as_mut_ptr()) } != 0 {
                return Ok(CompressFileOutcome::Skipped);
            }
            // SAFETY: fstat succeeded and initialized opened_stat.
            let opened_stat = unsafe { opened_stat.assume_init() };
            let opened_dev = opened_stat.st_dev;
            let opened_ino = opened_stat.st_ino;
            let opened_mtime = opened_meta.modified().ok();
            let opened_len = opened_meta.len();
            type StatStamp = (libc::time_t, libc::c_long, libc::time_t, libc::c_long);
            let fstat_source_stamp = |want_nlink: Option<u64>| -> Option<StatStamp> {
                let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                // SAFETY: opened is live and st is writable.
                if unsafe { libc::fstat(opened.as_raw_fd(), st.as_mut_ptr()) } != 0 {
                    return None;
                }
                // SAFETY: fstat succeeded and initialized st.
                let st = unsafe { st.assume_init() };
                if st.st_dev != opened_dev
                    || st.st_ino != opened_ino
                    || u64::try_from(st.st_size).ok() != Some(opened_len)
                    || want_nlink.is_some_and(|n| u64::from(st.st_nlink) != n)
                {
                    return None;
                }
                Some((st.st_mtime, st.st_mtime_nsec, st.st_ctime, st.st_ctime_nsec))
            };
            let Some(initial_src_stamp) = fstat_source_stamp(None) else {
                return Ok(CompressFileOutcome::Skipped);
            };
            let initial_src_mtime = (initial_src_stamp.0, initial_src_stamp.1);
            let mut expected_src_stamp = initial_src_stamp;
            let Some(orig_digest) = hash_fd_from_start(&opened, opened_len) else {
                return Ok(CompressFileOutcome::Skipped);
            };
            if fstat_source_stamp(None) != Some(expected_src_stamp) {
                return Ok(CompressFileOutcome::Skipped);
            }
            let source_still_stable_with_digest =
                |want_stamp: StatStamp, want_nlink: Option<u64>| -> bool {
                    fstat_source_stamp(want_nlink) == Some(want_stamp)
                        && hash_fd_from_start(&opened, opened_len) == Some(orig_digest)
                        && fstat_source_stamp(want_nlink) == Some(want_stamp)
                };
            let mut peer_handles: Vec<PeerHandle> = Vec::with_capacity(peers.len());
            for peer in peers {
                if !allowed_roots.is_empty() && !ancestors_plain_under(peer, allowed_roots) {
                    return Ok(CompressFileOutcome::Skipped);
                }
                let Some(peer_parent) = peer.parent() else {
                    return Ok(CompressFileOutcome::Skipped);
                };
                let Some(peer_fname) = peer.file_name() else {
                    return Ok(CompressFileOutcome::Skipped);
                };
                let Ok(name_c) = CString::new(peer_fname.as_bytes()) else {
                    return Ok(CompressFileOutcome::Skipped);
                };
                let Some((dir_fd, dir_dev, dir_ino)) = open_plain_dir_fd(peer_parent) else {
                    return Ok(CompressFileOutcome::Skipped);
                };
                let Some((d, i, nlink)) = fstatat_reg(dir_fd.as_raw_fd(), &name_c) else {
                    return Ok(CompressFileOutcome::Skipped);
                };
                if d != opened_dev || i != opened_ino {
                    return Ok(CompressFileOutcome::Skipped);
                }
                if nlink > max_links {
                    return Ok(CompressFileOutcome::SkippedExternalLinks);
                }
                if peers.len() > 1 && nlink != max_links {
                    return Ok(CompressFileOutcome::Skipped);
                }
                peer_handles.push(PeerHandle {
                    dir_fd,
                    dir_dev,
                    dir_ino,
                    name: name_c,
                });
            }
            let Some(parent) = path.parent() else {
                return Ok(CompressFileOutcome::Skipped);
            };
            let before_disk = file_disk_bytes(path, &meta);
            let stage_dir = tempfile::Builder::new()
                .prefix(".dyrust-apfs-stage-")
                .rand_bytes(10)
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(parent)?;
            let stage_path = stage_dir.keep();
            let Some(stage_fname) = stage_path.file_name() else {
                return Ok(CompressFileOutcome::Skipped);
            };
            let Ok(stage_name_c) = CString::new(stage_fname.as_bytes()) else {
                return Ok(CompressFileOutcome::Skipped);
            };
            let Ok(out_name_c) = CString::new("out") else {
                return Ok(CompressFileOutcome::Skipped);
            };
            // SAFETY: geteuid has no preconditions.
            let euid = unsafe { libc::geteuid() };
            // SAFETY: parent dir_fd is live and stage_name_c is NUL-terminated.
            let raw_stage_fd = unsafe {
                libc::openat(
                    peer_handles[0].dir_fd.as_raw_fd(),
                    stage_name_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw_stage_fd < 0 {
                return Ok(CompressFileOutcome::Skipped);
            }
            // SAFETY: openat succeeded and returned a unique owned file descriptor.
            let stage_dir_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_stage_fd) };
            let mut stage_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: stage_dir_fd is live and stage_stat is writable.
            if unsafe { libc::fstat(stage_dir_fd.as_raw_fd(), stage_stat.as_mut_ptr()) } != 0 {
                return Ok(CompressFileOutcome::Skipped);
            }
            // SAFETY: fstat succeeded and initialized stage_stat.
            let stage_stat = unsafe { stage_stat.assume_init() };
            if (stage_stat.st_mode & libc::S_IFMT) != libc::S_IFDIR
                || stage_stat.st_uid != euid
                || (stage_stat.st_mode & 0o777) != 0o700
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            let mut stage_guard = StageDirGuard {
                parent: &peer_handles[0],
                stage_name: stage_name_c,
                stage_dir_fd,
                stage_dev: stage_stat.st_dev,
                stage_ino: stage_stat.st_ino,
                out_name: out_name_c,
                out_expected: None,
                euid,
            };
            let out_path = stage_path.join("out");
            let src_arg = std::path::absolute(path).unwrap_or_else(|_| {
                if path.is_relative() && path.to_string_lossy().starts_with('-') {
                    Path::new(".").join(path)
                } else {
                    path.to_owned()
                }
            });
            #[cfg(all(test, target_os = "macos"))]
            before_apfs_ditto_hook(path, &stage_path);
            let src_ok = src_arg
                .symlink_metadata()
                .ok()
                .is_some_and(|m| m.is_file() && crate::fs_util::is_plain_path(&src_arg, &m))
                && crate::fs_util::open_regular_read(&src_arg)
                    .ok()
                    .is_some_and(|f| {
                        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                        // SAFETY: f is a live regular file descriptor and st is writable.
                        let rc = unsafe { libc::fstat(f.as_raw_fd(), st.as_mut_ptr()) };
                        if rc != 0 {
                            return false;
                        }
                        // SAFETY: fstat succeeded and initialized st.
                        let st = unsafe { st.assume_init() };
                        st.st_dev == opened_dev && st.st_ino == opened_ino
                    });
            if !stage_guard.stage_dir_still_valid()
                || !peer_dir_still_valid(path, &peer_handles[0], allowed_roots)
                || !open_plain_dir_fd(&stage_path).is_some_and(|(_, d, i)| {
                    d == stage_guard.stage_dev && i == stage_guard.stage_ino
                })
                || !src_ok
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            #[cfg(all(test, target_os = "macos"))]
            APFS_DITTO_LAUNCH_COUNT.with(|c| c.set(c.get() + 1));
            let status = std::process::Command::new("/usr/bin/ditto")
                .args(["--hfsCompression"])
                .arg(&src_arg)
                .arg(&out_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if !status.is_ok_and(|s| s.success()) {
                return Ok(CompressFileOutcome::Skipped);
            }
            #[cfg(all(test, target_os = "macos"))]
            after_apfs_ditto_hook(path, &out_path);
            if !stage_guard.stage_dir_still_valid() {
                return Ok(CompressFileOutcome::Skipped);
            }
            // SAFETY: stage_dir_fd is live and out_name is NUL-terminated.
            let raw_out_fd = unsafe {
                libc::openat(
                    stage_guard.stage_dir_fd.as_raw_fd(),
                    stage_guard.out_name.as_ptr(),
                    libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                )
            };
            if raw_out_fd < 0 {
                return Ok(CompressFileOutcome::Skipped);
            }
            // SAFETY: openat succeeded and returned a unique owned file descriptor.
            let out_file = unsafe { fs::File::from_raw_fd(raw_out_fd) };
            let mut out_stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: out_file is live and out_stat is writable.
            if unsafe { libc::fstat(out_file.as_raw_fd(), out_stat.as_mut_ptr()) } != 0 {
                return Ok(CompressFileOutcome::Skipped);
            }
            // SAFETY: fstat succeeded and initialized out_stat.
            let out_stat = unsafe { out_stat.assume_init() };
            let new_dev = out_stat.st_dev;
            let new_ino = out_stat.st_ino;
            let Ok(out_len) = u64::try_from(out_stat.st_size) else {
                return Ok(CompressFileOutcome::Skipped);
            };
            if (out_stat.st_mode & libc::S_IFMT) != libc::S_IFREG
                || out_stat.st_uid != euid
                || u64::from(out_stat.st_nlink) != 1
                || new_dev != peer_handles[0].dir_dev
                || (new_dev, new_ino) == (opened_dev, opened_ino)
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            let matches_orig = out_len == opened_len
                && hash_fd_from_start(&out_file, opened_len) == Some(orig_digest);
            let matches_cur_source = !matches_orig
                && opened.metadata().ok().is_some_and(|m| m.len() == out_len)
                && hash_fd_from_start(&out_file, out_len)
                    .zip(hash_fd_from_start(&opened, out_len))
                    .is_some_and(|(out_h, src_h)| out_h == src_h);
            if !matches_orig && !matches_cur_source {
                return Ok(CompressFileOutcome::Skipped);
            }
            let mut out_recheck = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: out_file is live and out_recheck is writable.
            if unsafe { libc::fstat(out_file.as_raw_fd(), out_recheck.as_mut_ptr()) } != 0 {
                return Ok(CompressFileOutcome::Skipped);
            }
            // SAFETY: fstat succeeded and initialized out_recheck.
            let out_recheck = unsafe { out_recheck.assume_init() };
            if out_recheck.st_dev != new_dev
                || out_recheck.st_ino != new_ino
                || out_recheck.st_uid != euid
                || u64::from(out_recheck.st_nlink) != 1
                || u64::try_from(out_recheck.st_size).ok() != Some(out_len)
                || !stage_guard.stage_dir_still_valid()
                || fstatat_reg(stage_guard.stage_dir_fd.as_raw_fd(), &stage_guard.out_name)
                    != Some((new_dev, new_ino, 1))
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            stage_guard.out_expected = Some((new_dev, new_ino));
            if !matches_orig || !source_still_stable_with_digest(expected_src_stamp, None) {
                return Ok(CompressFileOutcome::Skipped);
            }
            let Ok(new_meta) = out_file.metadata() else {
                return Ok(CompressFileOutcome::Skipped);
            };
            let after_disk = file_disk_bytes(&out_path, &new_meta);
            if after_disk >= before_disk {
                return Ok(CompressFileOutcome::Skipped);
            }
            let want_mode = meta.permissions().mode() & 0o777;
            if new_meta.permissions().mode() & 0o777 != want_mode
                && out_file
                    .set_permissions(fs::Permissions::from_mode(want_mode))
                    .is_err()
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            if let Some(mtime) = opened_mtime
                && new_meta.modified().ok() != Some(mtime)
                && out_file.set_modified(mtime).is_err()
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            if !stage_guard.stage_dir_still_valid()
                || fstatat_reg(stage_guard.stage_dir_fd.as_raw_fd(), &stage_guard.out_name)
                    != Some((new_dev, new_ino, 1))
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            let mut temp_links = TempLinkGuard {
                peers: &peer_handles,
                expected_dev: new_dev,
                expected_ino: new_ino,
                links: Vec::new(),
            };
            if peers.len() > 1 {
                let pid = std::process::id();
                for (peer_idx, peer) in peers[1..].iter().enumerate().map(|(i, p)| (i + 1, p)) {
                    if !stage_guard.stage_dir_still_valid()
                        || !peer_dir_still_valid(peer, &peer_handles[peer_idx], allowed_roots)
                        || !peer_dir_still_valid(path, &peer_handles[0], allowed_roots)
                    {
                        return Ok(CompressFileOutcome::Skipped);
                    }
                    let seq = APFS_LINK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Ok(link_name_c) = CString::new(format!(".dyrust-apfs-link-{pid}-{seq}"))
                    else {
                        return Ok(CompressFileOutcome::Skipped);
                    };
                    // SAFETY: dir_fds are live and CStrings are NUL-terminated.
                    let rc = unsafe {
                        libc::linkat(
                            stage_guard.stage_dir_fd.as_raw_fd(),
                            stage_guard.out_name.as_ptr(),
                            peer_handles[peer_idx].dir_fd.as_raw_fd(),
                            link_name_c.as_ptr(),
                            0,
                        )
                    };
                    if rc != 0 {
                        return Ok(CompressFileOutcome::Skipped);
                    }
                    temp_links.links.push(Some((peer_idx, link_name_c)));
                }
            }
            for (idx, peer) in peers.iter().enumerate() {
                if !peer_dir_still_valid(peer, &peer_handles[idx], allowed_roots) {
                    return Ok(CompressFileOutcome::Skipped);
                }
                let Some((cur_dev, cur_ino, cur_nlink)) = fstatat_reg(
                    peer_handles[idx].dir_fd.as_raw_fd(),
                    &peer_handles[idx].name,
                ) else {
                    return Ok(CompressFileOutcome::Skipped);
                };
                if cur_dev != opened_dev || cur_ino != opened_ino {
                    return Ok(CompressFileOutcome::Skipped);
                }
                if cur_nlink > max_links {
                    return Ok(CompressFileOutcome::SkippedExternalLinks);
                }
                if peers.len() > 1 && cur_nlink != max_links {
                    return Ok(CompressFileOutcome::Skipped);
                }
            }
            if !stage_guard.stage_dir_still_valid()
                || !source_still_stable_with_digest(expected_src_stamp, None)
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            let rollback_peers = |replaced: &[usize]| -> usize {
                if !peer_dir_still_valid(path, &peer_handles[0], allowed_roots) {
                    return replaced.len();
                }
                let orig_ok =
                    fstatat_reg(peer_handles[0].dir_fd.as_raw_fd(), &peer_handles[0].name)
                        .is_some_and(|(d, i, _)| d == opened_dev && i == opened_ino);
                if !orig_ok {
                    return replaced.len();
                }
                let pid = std::process::id();
                let mut failures = 0usize;
                for &peer_idx in replaced {
                    if !peer_dir_still_valid(
                        &peers[peer_idx],
                        &peer_handles[peer_idx],
                        allowed_roots,
                    ) {
                        failures += 1;
                        continue;
                    }
                    let peer_ok = fstatat_reg(
                        peer_handles[peer_idx].dir_fd.as_raw_fd(),
                        &peer_handles[peer_idx].name,
                    )
                    .is_some_and(|(d, i, _)| d == new_dev && i == new_ino);
                    if !peer_ok {
                        failures += 1;
                        continue;
                    }
                    let seq = APFS_LINK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Ok(rb_name_c) = CString::new(format!(".dyrust-apfs-link-{pid}-{seq}"))
                    else {
                        failures += 1;
                        continue;
                    };
                    // SAFETY: dir_fds are live and CStrings are NUL-terminated.
                    let linked = unsafe {
                        libc::linkat(
                            peer_handles[0].dir_fd.as_raw_fd(),
                            peer_handles[0].name.as_ptr(),
                            peer_handles[peer_idx].dir_fd.as_raw_fd(),
                            rb_name_c.as_ptr(),
                            0,
                        )
                    };
                    if linked != 0 {
                        failures += 1;
                        continue;
                    }
                    let rb_id_ok =
                        fstatat_reg(peer_handles[peer_idx].dir_fd.as_raw_fd(), &rb_name_c)
                            .is_some_and(|(d, i, _)| d == opened_dev && i == opened_ino);
                    let peer_still_new = fstatat_reg(
                        peer_handles[peer_idx].dir_fd.as_raw_fd(),
                        &peer_handles[peer_idx].name,
                    )
                    .is_some_and(|(d, i, _)| d == new_dev && i == new_ino);
                    if !rb_id_ok
                        || !peer_still_new
                        || !peer_dir_still_valid(
                            &peers[peer_idx],
                            &peer_handles[peer_idx],
                            allowed_roots,
                        )
                    {
                        if rb_id_ok {
                            // SAFETY: dir_fd is live and rb_name_c is NUL-terminated.
                            unsafe {
                                libc::unlinkat(
                                    peer_handles[peer_idx].dir_fd.as_raw_fd(),
                                    rb_name_c.as_ptr(),
                                    0,
                                );
                            }
                        }
                        failures += 1;
                        continue;
                    }
                    // SAFETY: dir_fd is live and CStrings are NUL-terminated.
                    let renamed = unsafe {
                        libc::renameat(
                            peer_handles[peer_idx].dir_fd.as_raw_fd(),
                            rb_name_c.as_ptr(),
                            peer_handles[peer_idx].dir_fd.as_raw_fd(),
                            peer_handles[peer_idx].name.as_ptr(),
                        )
                    };
                    if renamed != 0 {
                        if fstatat_reg(peer_handles[peer_idx].dir_fd.as_raw_fd(), &rb_name_c)
                            .is_some_and(|(d, i, _)| d == opened_dev && i == opened_ino)
                        {
                            // SAFETY: dir_fd is live and rb_name_c is NUL-terminated.
                            unsafe {
                                libc::unlinkat(
                                    peer_handles[peer_idx].dir_fd.as_raw_fd(),
                                    rb_name_c.as_ptr(),
                                    0,
                                );
                            }
                        }
                        failures += 1;
                    }
                }
                failures
            };
            let Ok(expected_new_nlink) = u64::try_from(peers.len()) else {
                return Ok(CompressFileOutcome::Skipped);
            };
            let fstat_out_stamp = |want_nlink: u64| -> Option<StatStamp> {
                let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
                // SAFETY: out_file is live and st is writable.
                if unsafe { libc::fstat(out_file.as_raw_fd(), st.as_mut_ptr()) } != 0 {
                    return None;
                }
                // SAFETY: fstat succeeded and initialized st.
                let st = unsafe { st.assume_init() };
                if st.st_dev != new_dev
                    || st.st_ino != new_ino
                    || st.st_uid != euid
                    || u64::from(st.st_nlink) != want_nlink
                    || u64::try_from(st.st_size).ok() != Some(opened_len)
                {
                    return None;
                }
                Some((st.st_mtime, st.st_mtime_nsec, st.st_ctime, st.st_ctime_nsec))
            };
            let out_still_stable_with_digest = |want_nlink: u64| -> Option<StatStamp> {
                let before = fstat_out_stamp(want_nlink)?;
                if hash_fd_from_start(&out_file, opened_len) != Some(orig_digest) {
                    return None;
                }
                let after = fstat_out_stamp(want_nlink)?;
                (before == after).then_some(after)
            };
            let mut replaced_peers: Vec<usize> = Vec::new();
            if peers.len() > 1 {
                for (idx, peer) in peers[1..].iter().enumerate() {
                    let peer_idx = idx + 1;
                    let Some((_, link_name_c)) = temp_links.links[idx].as_ref() else {
                        let failed = rollback_peers(&replaced_peers);
                        if failed > 0 {
                            anyhow::bail!(
                                "APFS link staging missing for {} ({failed} peer rollback failures; original at {})",
                                peer.display(),
                                path.display()
                            );
                        }
                        return Ok(CompressFileOutcome::Skipped);
                    };
                    let Ok(expected_orig_nlink) =
                        u64::try_from(peers.len().saturating_sub(replaced_peers.len()))
                    else {
                        let failed = rollback_peers(&replaced_peers);
                        if failed > 0 {
                            anyhow::bail!(
                                "APFS link count overflow for {} ({failed} peer rollback failures; original at {})",
                                peer.display(),
                                path.display()
                            );
                        }
                        return Ok(CompressFileOutcome::Skipped);
                    };
                    let src_ok = source_still_stable_with_digest(
                        expected_src_stamp,
                        Some(expected_orig_nlink),
                    );
                    let out_stamp = out_still_stable_with_digest(expected_new_nlink);
                    #[cfg(all(test, target_os = "macos"))]
                    after_apfs_final_digest_hook(peer, &out_path);
                    let peer_still_orig = fstatat_reg(
                        peer_handles[peer_idx].dir_fd.as_raw_fd(),
                        &peer_handles[peer_idx].name,
                    )
                    .is_some_and(|(d, i, n)| {
                        d == opened_dev && i == opened_ino && n == expected_orig_nlink
                    });
                    let link_still_new =
                        fstatat_reg(peer_handles[peer_idx].dir_fd.as_raw_fd(), link_name_c)
                            .is_some_and(|(d, i, n)| {
                                d == new_dev && i == new_ino && n == expected_new_nlink
                            });
                    if !src_ok
                        || fstat_source_stamp(Some(expected_orig_nlink)) != Some(expected_src_stamp)
                        || out_stamp
                            .is_none_or(|want| fstat_out_stamp(expected_new_nlink) != Some(want))
                        || !peer_dir_still_valid(peer, &peer_handles[peer_idx], allowed_roots)
                        || !peer_still_orig
                        || !link_still_new
                    {
                        let failed = rollback_peers(&replaced_peers);
                        if failed > 0 {
                            anyhow::bail!(
                                "APFS ancestor or identity changed for {} ({failed} peer rollback failures; original at {})",
                                peer.display(),
                                path.display()
                            );
                        }
                        return Ok(CompressFileOutcome::Skipped);
                    }
                    // SAFETY: dir_fd is live and CStrings are NUL-terminated.
                    let rc = unsafe {
                        libc::renameat(
                            peer_handles[peer_idx].dir_fd.as_raw_fd(),
                            link_name_c.as_ptr(),
                            peer_handles[peer_idx].dir_fd.as_raw_fd(),
                            peer_handles[peer_idx].name.as_ptr(),
                        )
                    };
                    if rc == 0 {
                        temp_links.links[idx] = None;
                        replaced_peers.push(peer_idx);
                        let next_orig_nlink = expected_orig_nlink.saturating_sub(1);
                        let refreshed = fstat_source_stamp(Some(next_orig_nlink)).filter(|s| {
                            (s.0, s.1) == initial_src_mtime
                                && hash_fd_from_start(&opened, opened_len) == Some(orig_digest)
                                && fstat_source_stamp(Some(next_orig_nlink)) == Some(*s)
                        });
                        if let Some(new_stamp) = refreshed {
                            expected_src_stamp = new_stamp;
                        } else {
                            let failed = rollback_peers(&replaced_peers);
                            if failed > 0 {
                                anyhow::bail!(
                                    "APFS source changed after replacing {} ({failed} peer rollback failures; original at {})",
                                    peer.display(),
                                    path.display()
                                );
                            }
                            return Ok(CompressFileOutcome::Skipped);
                        }
                        #[cfg(all(test, target_os = "macos"))]
                        after_apfs_peer_replace_hook(peer);
                    } else {
                        let err = std::io::Error::last_os_error();
                        let failed = rollback_peers(&replaced_peers);
                        if failed > 0 {
                            return Err(err).with_context(|| {
                                format!(
                                    "APFS peer replace failed ({failed} peer rollback failures; original at {})",
                                    path.display()
                                )
                            });
                        }
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                        ) {
                            return Ok(CompressFileOutcome::Skipped);
                        }
                        return Err(err.into());
                    }
                }
            }
            let src_ok = source_still_stable_with_digest(expected_src_stamp, Some(1));
            let out_stamp = out_still_stable_with_digest(expected_new_nlink);
            #[cfg(all(test, target_os = "macos"))]
            after_apfs_final_digest_hook(path, &out_path);
            let orig_still_same =
                fstatat_reg(peer_handles[0].dir_fd.as_raw_fd(), &peer_handles[0].name)
                    .is_some_and(|(d, i, n)| d == opened_dev && i == opened_ino && n == 1);
            let tmp_still_same = stage_guard.stage_dir_still_valid()
                && fstatat_reg(stage_guard.stage_dir_fd.as_raw_fd(), &stage_guard.out_name)
                    .is_some_and(|(d, i, n)| {
                        d == new_dev && i == new_ino && n == expected_new_nlink
                    });
            if !src_ok
                || fstat_source_stamp(Some(1)) != Some(expected_src_stamp)
                || out_stamp.is_none_or(|want| fstat_out_stamp(expected_new_nlink) != Some(want))
                || !peer_dir_still_valid(path, &peer_handles[0], allowed_roots)
                || !orig_still_same
                || !tmp_still_same
            {
                let failed = rollback_peers(&replaced_peers);
                if failed > 0 {
                    anyhow::bail!(
                        "APFS ancestor or identity changed for {} ({failed} peer rollback failures; original at {})",
                        path.display(),
                        path.display()
                    );
                }
                return Ok(CompressFileOutcome::Skipped);
            }
            let published_id = crate::scan::identity_from_file(path, &out_file).ok();
            // SAFETY: dir_fds are live and CStrings are NUL-terminated.
            let rc = unsafe {
                libc::renameat(
                    stage_guard.stage_dir_fd.as_raw_fd(),
                    stage_guard.out_name.as_ptr(),
                    peer_handles[0].dir_fd.as_raw_fd(),
                    peer_handles[0].name.as_ptr(),
                )
            };
            drop(out_file);
            drop(opened);
            if rc == 0 {
                stage_guard.out_expected = None;
                *out_new_id = published_id;
                Ok(CompressFileOutcome::Compressed)
            } else {
                let err = std::io::Error::last_os_error();
                let failed = rollback_peers(&replaced_peers);
                if failed > 0 {
                    return Err(err).with_context(|| {
                        format!(
                            "APFS persist failed ({failed} peer rollback failures; original at {})",
                            path.display()
                        )
                    });
                }
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                ) {
                    return Ok(CompressFileOutcome::Skipped);
                }
                Err(err.into())
            }
        }
        CompressionBackend::None => {
            let _ = peers;
            Ok(CompressFileOutcome::Skipped)
        }
    }
}

pub(crate) fn is_already_compressed(
    path: &Path,
    meta: &fs::Metadata,
    backend: CompressionBackend,
) -> bool {
    match backend {
        #[cfg(windows)]
        CompressionBackend::WindowsWofLzx | CompressionBackend::WindowsWofXpress16k => {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
            let _ = meta;
            let Ok(file) = fs::OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
            else {
                return false;
            };
            is_wof_backed(&file)
        }
        #[cfg(target_os = "macos")]
        CompressionBackend::MacosApfs => {
            use std::os::macos::fs::MetadataExt as _;
            let _ = path;
            const UF_COMPRESSED: u32 = 0x20;
            meta.st_flags() & UF_COMPRESSED != 0
        }
        #[cfg(target_os = "linux")]
        CompressionBackend::LinuxBtrfsZstd => {
            meta.len() >= 4096 && file_disk_bytes(path, meta) < meta.len()
        }
        CompressionBackend::None => {
            let _ = (path, meta);
            false
        }
    }
}

fn is_transient_io(err: &std::io::Error) -> bool {
    let by_kind = matches!(
        err.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
    );
    #[cfg(windows)]
    {
        by_kind || matches!(err.raw_os_error(), Some(5 | 32 | 33))
    }
    #[cfg(not(windows))]
    {
        by_kind
    }
}

fn walk_plain_files(
    root: &Path,
    visit: impl FnMut(&Path, &fs::Metadata) -> Result<()>,
) -> Result<()> {
    let _ = walk_plain_files_interruptible(root, &|| false, visit)?;
    Ok(())
}

fn walk_plain_files_interruptible(
    root: &Path,
    should_stop: &(impl Fn() -> bool + Sync),
    mut visit: impl FnMut(&Path, &fs::Metadata) -> Result<()>,
) -> Result<bool> {
    let root_meta = match root.symlink_metadata() {
        Ok(m) if is_plain_path(root, &m) && m.is_dir() => m,
        Ok(_) => return Ok(false),
        Err(e) if is_transient_io(&e) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let root_id = match crate::scan::identity(root, &root_meta) {
        Ok(id) => id,
        Err(e) if is_transient_io(&e) => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let mut pending = vec![(root.to_owned(), root_id)];
    while let Some((base, expected_id)) = pending.pop() {
        if should_stop() {
            return Ok(true);
        }
        let cur_root_ok = root
            .symlink_metadata()
            .ok()
            .filter(|m| is_plain_path(root, m) && m.is_dir())
            .and_then(|m| crate::scan::identity(root, &m).ok())
            .is_some_and(|id| id == root_id);
        if !cur_root_ok {
            return Ok(false);
        }
        let base_meta = match base.symlink_metadata() {
            Ok(m) => m,
            Err(e) if is_transient_io(&e) => continue,
            Err(e) => return Err(e.into()),
        };
        if !is_plain_path(&base, &base_meta) || !base_meta.is_dir() {
            continue;
        }
        let Ok(base_id) = crate::scan::identity(&base, &base_meta) else {
            continue;
        };
        if base_id != expected_id {
            continue;
        }
        let entries = match fs::read_dir(&base) {
            Ok(it) => it,
            Err(e) if is_transient_io(&e) => continue,
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            if should_stop() {
                return Ok(true);
            }
            let entry = match entry {
                Ok(e) => e,
                Err(e) if is_transient_io(&e) => continue,
                Err(e) => return Err(e.into()),
            };
            let name = entry.file_name();
            if name.to_str().is_some_and(|s| {
                s.starts_with(".dyrust-")
                    || s == ".lock"
                    || crate::layout::CARGO_LOCK_FILES.contains(&s)
            }) {
                continue;
            }
            let path = entry.path();
            let meta = match path.symlink_metadata() {
                Ok(m) => m,
                Err(e) if is_transient_io(&e) => continue,
                Err(e) => return Err(e.into()),
            };
            if !is_plain_path(&path, &meta) {
                continue;
            }
            if meta.is_dir() {
                if let Ok(dir_id) = crate::scan::identity(&path, &meta) {
                    pending.push((path, dir_id));
                }
            } else if meta.is_file() {
                visit(&path, &meta)?;
            }
        }
    }
    Ok(false)
}

pub(crate) fn tree_logical_bytes(root: &Path) -> u64 {
    tree_logical_bytes_interruptible(root, &|| false).unwrap_or(0)
}

pub(crate) fn tree_logical_bytes_interruptible(
    root: &Path,
    should_stop: &(impl Fn() -> bool + Sync),
) -> Option<u64> {
    if should_stop() {
        return None;
    }
    let mut seen: HashSet<crate::scan::Id> = HashSet::new();
    let mut total = 0u64;
    let yielded = walk_plain_files_interruptible(root, should_stop, |path, meta| {
        if let Ok(id) = crate::scan::identity(path, meta)
            && seen.insert(id)
        {
            total = total.saturating_add(meta.len());
        }
        Ok(())
    })
    .ok()?;
    if yielded { None } else { Some(total) }
}

fn compress_jobs(backend: CompressionBackend) -> usize {
    #[cfg(target_os = "macos")]
    {
        if backend == CompressionBackend::MacosApfs {
            crate::pack::jobs().min(4)
        } else {
            crate::pack::jobs()
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = backend;
        crate::pack::jobs()
    }
}

fn push_unique_peer(peers: &mut Vec<PathBuf>, path: &Path) {
    let path_canon = path.canonicalize().ok();
    if peers.iter().any(|existing| {
        existing == path || (path_canon.is_some() && existing.canonicalize().ok() == path_canon)
    }) {
        return;
    }
    peers.push(path.to_owned());
}

fn dedup_roots(primary: &[&Path], extra: &[&Path]) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut seen_canon = HashSet::new();
    let mut out_primary = Vec::new();
    for root in primary {
        if !is_plain_dir(root) {
            continue;
        }
        let Ok(canon) = root.canonicalize() else {
            continue;
        };
        if seen_canon.insert(canon) {
            out_primary.push((*root).to_owned());
        }
    }
    let mut out_extra = Vec::new();
    for root in extra {
        if !is_plain_dir(root) {
            continue;
        }
        let Ok(canon) = root.canonicalize() else {
            continue;
        };
        if seen_canon.insert(canon) {
            out_extra.push((*root).to_owned());
        }
    }
    (out_primary, out_extra)
}

pub(crate) fn count_uncompressed_tree(
    root: &Path,
    backend: CompressionBackend,
    skip_file: impl Fn(&Path) -> bool,
) -> (u64, u64, usize) {
    if !backend.is_supported() || !is_plain_dir(root) {
        return (0, 0, 0);
    }
    let mut seen: HashSet<crate::scan::Id> = HashSet::new();
    let mut logical = 0u64;
    let mut disk = 0u64;
    let mut count = 0usize;
    let _ = walk_plain_files(root, |path, meta| {
        if meta.len() < 4096 || skip_file(path) || is_already_compressed(path, meta, backend) {
            return Ok(());
        }
        if let Ok(id) = crate::scan::identity(path, meta)
            && seen.insert(id)
        {
            logical = logical.saturating_add(meta.len());
            disk = disk.saturating_add(file_disk_bytes(path, meta));
            count = count.saturating_add(1);
        }
        Ok(())
    });
    (logical, disk, count)
}

pub(crate) fn compress_tree_in_place(
    root: &Path,
    backend: CompressionBackend,
) -> Result<InPlaceCompressStats> {
    compress_tree_in_place_with_extra_roots(root, &[], backend)
}

pub(crate) fn compress_tree_in_place_with_extra_roots(
    root: &Path,
    extra_roots: &[&Path],
    backend: CompressionBackend,
) -> Result<InPlaceCompressStats> {
    compress_tree_in_place_filtered(root, extra_roots, backend, |_| false)
}

pub(crate) fn compress_tree_in_place_filtered(
    root: &Path,
    extra_roots: &[&Path],
    backend: CompressionBackend,
    skip_file: impl Fn(&Path) -> bool,
) -> Result<InPlaceCompressStats> {
    compress_tree_in_place_filtered_interruptible(root, extra_roots, backend, skip_file, &|| false)
}

pub(crate) fn compress_tree_in_place_filtered_interruptible(
    root: &Path,
    extra_roots: &[&Path],
    backend: CompressionBackend,
    skip_file: impl Fn(&Path) -> bool,
    should_stop: &(impl Fn() -> bool + Sync),
) -> Result<InPlaceCompressStats> {
    if !backend.is_supported() || !root.try_exists()? {
        return Ok(InPlaceCompressStats::default());
    }
    if should_stop() {
        return Ok(InPlaceCompressStats {
            yielded: true,
            ..Default::default()
        });
    }
    let (_, extras) = dedup_roots(&[root], extra_roots);
    let mut seen: HashMap<crate::scan::Id, (Vec<PathBuf>, u64)> = HashMap::new();
    let mut before_logical = 0u64;
    let mut before_disk = 0u64;
    if walk_plain_files_interruptible(root, should_stop, |path, meta| {
        if skip_file(path) {
            return Ok(());
        }
        let id = match crate::scan::identity(path, meta) {
            Ok(id) => id,
            Err(e) if is_transient_io(&e) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if let Some((peers, _)) = seen.get_mut(&id) {
            peers.push(path.to_owned());
        } else {
            before_logical = before_logical.saturating_add(meta.len());
            before_disk = before_disk.saturating_add(file_disk_bytes(path, meta));
            seen.insert(id, (vec![path.to_owned()], meta.len()));
        }
        Ok(())
    })? {
        return Ok(InPlaceCompressStats {
            before_logical_bytes: before_logical,
            before_disk_bytes: before_disk,
            yielded: true,
            ..Default::default()
        });
    }
    for extra in &extras {
        if walk_plain_files_interruptible(extra, should_stop, |path, meta| {
            let id = match crate::scan::identity(path, meta) {
                Ok(id) => id,
                Err(e) if is_transient_io(&e) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            if let Some((peers, _)) = seen.get_mut(&id) {
                push_unique_peer(peers, path);
            }
            Ok(())
        })? {
            return Ok(InPlaceCompressStats {
                before_logical_bytes: before_logical,
                before_disk_bytes: before_disk,
                yielded: true,
                ..Default::default()
            });
        }
    }
    let root_id_check = root
        .symlink_metadata()
        .ok()
        .filter(|m| is_plain_path(root, m) && m.is_dir())
        .and_then(|m| crate::scan::identity(root, &m).ok());
    let mut allowed_roots = vec![root.to_owned()];
    allowed_roots.extend(extras.iter().cloned());
    let mut files: Vec<(crate::scan::Id, Vec<PathBuf>)> = seen
        .into_iter()
        .filter_map(|(id, (peers, len))| (len >= 4096).then_some((id, peers)))
        .collect();
    let files_scanned = files.len();
    let compressed_count = std::sync::atomic::AtomicUsize::new(0);
    let skipped_external = std::sync::atomic::AtomicUsize::new(0);
    let yielded = std::sync::atomic::AtomicBool::new(false);
    crate::pack::parallel(&mut files, compress_jobs(backend), |(id, peers)| {
        if yielded.load(std::sync::atomic::Ordering::Relaxed) || should_stop() {
            yielded.store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
        let root_still_same = root_id_check.is_some()
            && root
                .symlink_metadata()
                .ok()
                .filter(|m| is_plain_path(root, m) && m.is_dir())
                .and_then(|m| crate::scan::identity(root, &m).ok())
                == root_id_check;
        if !root_still_same
            || !peers
                .iter()
                .all(|p| ancestors_plain_under(p, &allowed_roots))
        {
            return Ok(());
        }
        match compress_peers_in_place(Some(id), peers, &allowed_roots, backend)? {
            CompressFileOutcome::Compressed => {
                compressed_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            CompressFileOutcome::SkippedExternalLinks => {
                skipped_external.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            CompressFileOutcome::Skipped => {}
        }
        Ok(())
    })?;
    if yielded.into_inner() {
        return Ok(InPlaceCompressStats {
            files_scanned,
            files_compressed: compressed_count.into_inner(),
            skipped_external_links: skipped_external.into_inner(),
            before_logical_bytes: before_logical,
            before_disk_bytes: before_disk,
            after_disk_bytes: 0,
            yielded: true,
        });
    }
    let mut after_seen: HashSet<crate::scan::Id> = HashSet::new();
    let mut after_disk = 0u64;
    if walk_plain_files_interruptible(root, should_stop, |path, meta| {
        if skip_file(path) {
            return Ok(());
        }
        let id = match crate::scan::identity(path, meta) {
            Ok(id) => id,
            Err(e) if is_transient_io(&e) => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        if after_seen.insert(id) {
            after_disk = after_disk.saturating_add(file_disk_bytes(path, meta));
        }
        Ok(())
    })? {
        return Ok(InPlaceCompressStats {
            files_scanned,
            files_compressed: compressed_count.into_inner(),
            skipped_external_links: skipped_external.into_inner(),
            before_logical_bytes: before_logical,
            before_disk_bytes: before_disk,
            after_disk_bytes: 0,
            yielded: true,
        });
    }
    Ok(InPlaceCompressStats {
        files_scanned,
        files_compressed: compressed_count.into_inner(),
        skipped_external_links: skipped_external.into_inner(),
        before_logical_bytes: before_logical,
        before_disk_bytes: before_disk,
        after_disk_bytes: after_disk,
        yielded: false,
    })
}

#[cfg(all(test, any(windows, target_os = "macos")))]
pub(crate) fn compress_shared_trees_in_place(
    primary_roots: &[&Path],
    witness_roots: &[&Path],
    backend: CompressionBackend,
) -> Result<InPlaceCompressStats> {
    compress_shared_trees_in_place_interruptible(primary_roots, witness_roots, backend, &|| false)
}

pub(crate) fn compress_shared_trees_in_place_interruptible(
    primary_roots: &[&Path],
    witness_roots: &[&Path],
    backend: CompressionBackend,
    should_stop: &(impl Fn() -> bool + Sync),
) -> Result<InPlaceCompressStats> {
    if !backend.is_supported() || primary_roots.is_empty() {
        return Ok(InPlaceCompressStats::default());
    }
    if should_stop() {
        return Ok(InPlaceCompressStats {
            yielded: true,
            ..Default::default()
        });
    }
    let (primaries, witnesses) = dedup_roots(primary_roots, witness_roots);
    if primaries.is_empty() || primaries.len() + witnesses.len() < 2 {
        return Ok(InPlaceCompressStats::default());
    }
    struct SharedEntry {
        peers: Vec<PathBuf>,
        before_logical: u64,
        before_disk: u64,
        first_root: usize,
        multi_root: bool,
    }
    let mut seen: HashMap<crate::scan::Id, SharedEntry> = HashMap::new();
    for (root_idx, root) in primaries.iter().enumerate() {
        if walk_plain_files_interruptible(root, should_stop, |path, meta| {
            if meta.len() < 4096 || is_already_compressed(path, meta, backend) {
                return Ok(());
            }
            let id = match crate::scan::identity(path, meta) {
                Ok(id) => id,
                Err(e) if is_transient_io(&e) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            if let Some(entry) = seen.get_mut(&id) {
                if entry.first_root != root_idx {
                    entry.multi_root = true;
                }
                push_unique_peer(&mut entry.peers, path);
            } else {
                seen.insert(
                    id,
                    SharedEntry {
                        peers: vec![path.to_owned()],
                        before_logical: meta.len(),
                        before_disk: file_disk_bytes(path, meta),
                        first_root: root_idx,
                        multi_root: false,
                    },
                );
            }
            Ok(())
        })? {
            return Ok(InPlaceCompressStats {
                yielded: true,
                ..Default::default()
            });
        }
    }
    for witness in &witnesses {
        if walk_plain_files_interruptible(witness, should_stop, |path, meta| {
            let id = match crate::scan::identity(path, meta) {
                Ok(id) => id,
                Err(e) if is_transient_io(&e) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            if let Some(entry) = seen.get_mut(&id) {
                entry.multi_root = true;
                push_unique_peer(&mut entry.peers, path);
            }
            Ok(())
        })? {
            return Ok(InPlaceCompressStats {
                yielded: true,
                ..Default::default()
            });
        }
    }
    let primary_ids: HashMap<PathBuf, Option<crate::scan::Id>> = primaries
        .iter()
        .map(|r| {
            let id = r
                .symlink_metadata()
                .ok()
                .filter(|m| is_plain_path(r, m) && m.is_dir())
                .and_then(|m| crate::scan::identity(r, &m).ok());
            ((*r).to_owned(), id)
        })
        .collect();
    let mut allowed_roots = primaries.clone();
    allowed_roots.extend(witnesses.iter().cloned());
    let mut files: Vec<(crate::scan::Id, Vec<PathBuf>, u64, u64)> = seen
        .into_iter()
        .filter_map(|(id, e)| {
            (e.multi_root && e.peers.len() >= 2).then_some((
                id,
                e.peers,
                e.before_logical,
                e.before_disk,
            ))
        })
        .collect();
    if files.is_empty() {
        return Ok(InPlaceCompressStats::default());
    }
    let before_logical = files
        .iter()
        .fold(0u64, |sum, (_, _, l, _)| sum.saturating_add(*l));
    let before_disk = files
        .iter()
        .fold(0u64, |sum, (_, _, _, b)| sum.saturating_add(*b));
    let files_scanned = files.len();
    let compressed_count = std::sync::atomic::AtomicUsize::new(0);
    let skipped_external = std::sync::atomic::AtomicUsize::new(0);
    let yielded = std::sync::atomic::AtomicBool::new(false);
    crate::pack::parallel(&mut files, compress_jobs(backend), |(id, peers, _, _)| {
        if yielded.load(std::sync::atomic::Ordering::Relaxed) || should_stop() {
            yielded.store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
        let roots_ok = primary_ids.iter().all(|(r, want)| {
            want.is_some()
                && r.symlink_metadata()
                    .ok()
                    .filter(|m| is_plain_path(r, m) && m.is_dir())
                    .and_then(|m| crate::scan::identity(r, &m).ok())
                    == *want
        });
        if !roots_ok
            || !peers
                .iter()
                .all(|p| ancestors_plain_under(p, &allowed_roots))
        {
            return Ok(());
        }
        match compress_peers_in_place(Some(id), peers, &allowed_roots, backend)? {
            CompressFileOutcome::Compressed => {
                compressed_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            CompressFileOutcome::SkippedExternalLinks => {
                skipped_external.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            CompressFileOutcome::Skipped => {}
        }
        Ok(())
    })?;
    if yielded.into_inner() {
        return Ok(InPlaceCompressStats {
            files_scanned,
            files_compressed: compressed_count.into_inner(),
            skipped_external_links: skipped_external.into_inner(),
            before_logical_bytes: before_logical,
            before_disk_bytes: before_disk,
            after_disk_bytes: 0,
            yielded: true,
        });
    }
    let mut after_disk = 0u64;
    for (_, peers, _, before) in &files {
        if should_stop() {
            return Ok(InPlaceCompressStats {
                files_scanned,
                files_compressed: compressed_count.into_inner(),
                skipped_external_links: skipped_external.into_inner(),
                before_logical_bytes: before_logical,
                before_disk_bytes: before_disk,
                after_disk_bytes: 0,
                yielded: true,
            });
        }
        let disk = peers
            .first()
            .and_then(|p| p.symlink_metadata().ok().map(|m| file_disk_bytes(p, &m)))
            .unwrap_or(*before);
        after_disk = after_disk.saturating_add(disk);
    }
    Ok(InPlaceCompressStats {
        files_scanned,
        files_compressed: compressed_count.into_inner(),
        skipped_external_links: skipped_external.into_inner(),
        before_logical_bytes: before_logical,
        before_disk_bytes: before_disk,
        after_disk_bytes: after_disk,
        yielded: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_backend_matches_host_filesystem() {
        let temp = tempfile::tempdir().unwrap();
        let backend = detect_backend(temp.path());
        #[cfg(windows)]
        assert_eq!(backend, CompressionBackend::WindowsWofLzx);
        #[cfg(target_os = "linux")]
        assert!(matches!(
            backend,
            CompressionBackend::LinuxBtrfsZstd | CompressionBackend::None
        ));
        #[cfg(target_os = "macos")]
        assert!(matches!(
            backend,
            CompressionBackend::MacosApfs | CompressionBackend::None
        ));
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        assert_eq!(backend, CompressionBackend::None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_wof_compresses_in_place_preserves_content_and_mtime() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let file = temp.path().join("sample.rlib");
        let payload = vec![0x5Au8; 512 * 1024];
        fs::write(&file, &payload)?;
        let old_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        fs::File::options()
            .write(true)
            .open(&file)?
            .set_modified(old_time)?;
        let before = file_disk_bytes(&file, &file.symlink_metadata()?);

        let backend = detect_backend(temp.path());
        assert_eq!(backend, CompressionBackend::WindowsWofLzx);
        let compressed = compress_file_in_place(&file, backend)?;
        assert!(compressed);
        let after_meta = file.symlink_metadata()?;
        let after = file_disk_bytes(&file, &after_meta);
        assert!(after < before, "before={before} after={after}");
        assert_eq!(after_meta.modified()?, old_time);

        let mut read_back = Vec::new();
        std::io::Read::read_to_end(
            &mut crate::fs_util::open_regular_read(&file)?,
            &mut read_back,
        )?;
        assert_eq!(read_back, payload);
        assert!(is_wof_backed(&crate::fs_util::open_regular_read(&file)?));
        assert!(!compress_file_in_place(&file, backend)?);
        crate::fs_util::remove_dir_all_safe(temp.path())?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_wof_xpress16k_and_tiny_file_skip() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let tiny = temp.path().join("tiny.bin");
        fs::write(&tiny, b"small")?;
        assert!(!compress_file_in_place(
            &tiny,
            CompressionBackend::WindowsWofXpress16k
        )?);

        let large = temp.path().join("large.pdb");
        let data = vec![b'A'; 256 * 1024];
        fs::write(&large, &data)?;
        let ok = compress_file_in_place(&large, CompressionBackend::WindowsWofXpress16k)?;
        assert!(ok);
        assert!(file_disk_bytes(&large, &large.symlink_metadata()?) < data.len() as u64);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn compress_tree_in_place_dedups_internal_hardlinks_and_skips_external_hardlinks() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let tree = temp.path().join("tree");
        fs::create_dir(&tree)?;
        let data = vec![0x5Au8; 256 * 1024];
        let internal_a = tree.join("a.rlib");
        let internal_b = tree.join("b.rlib");
        fs::write(&internal_a, &data)?;
        fs::hard_link(&internal_a, &internal_b)?;

        let shared_in = tree.join("shared.rlib");
        let shared_out = temp.path().join("external.rlib");
        fs::write(&shared_in, &data)?;
        fs::hard_link(&shared_in, &shared_out)?;

        let backend = detect_backend(&tree);
        let st = compress_tree_in_place(&tree, backend)?;
        assert_eq!(st.files_scanned, 2);
        assert_eq!(st.files_compressed, 1);
        assert!(st.after_disk_bytes < st.before_disk_bytes);
        assert!(is_wof_backed(&crate::fs_util::open_regular_read(
            &internal_a
        )?));
        assert!(is_wof_backed(&crate::fs_util::open_regular_read(
            &internal_b
        )?));
        assert!(!is_wof_backed(&crate::fs_util::open_regular_read(
            &shared_in
        )?));
        assert!(!is_wof_backed(&crate::fs_util::open_regular_read(
            &shared_out
        )?));
        Ok(())
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn compress_tree_in_place_with_extra_roots_compresses_shared_hardlinks_and_skips_untracked()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("target");
        let extra = temp.path().join("slot_target");
        let outside = temp.path().join("outside");
        fs::create_dir(&root)?;
        fs::create_dir(&extra)?;
        fs::create_dir(&outside)?;
        let data = vec![0x5Au8; 256 * 1024];
        let old_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let shared_root = root.join("app.exe");
        let shared_extra = extra.join("app.exe");
        fs::write(&shared_root, &data)?;
        fs::File::options()
            .write(true)
            .open(&shared_root)?
            .set_modified(old_time)?;
        fs::hard_link(&shared_root, &shared_extra)?;

        let leaked_root = root.join("leaked.exe");
        let leaked_extra = extra.join("leaked.exe");
        let leaked_out = outside.join("leaked.exe");
        fs::write(&leaked_root, &data)?;
        fs::hard_link(&leaked_root, &leaked_extra)?;
        fs::hard_link(&leaked_root, &leaked_out)?;

        let backend = detect_backend(&root);
        let st = compress_tree_in_place_with_extra_roots(&root, &[&extra], backend)?;
        assert_eq!(st.files_scanned, 2);
        assert_eq!(st.files_compressed, 1);
        assert_eq!(st.skipped_external_links, 1);
        assert!(st.after_disk_bytes < st.before_disk_bytes);
        assert!(is_already_compressed(
            &shared_root,
            &shared_root.symlink_metadata()?,
            backend
        ));
        assert!(is_already_compressed(
            &shared_extra,
            &shared_extra.symlink_metadata()?,
            backend
        ));
        assert_eq!(
            crate::scan::identity(&shared_root, &shared_root.symlink_metadata()?)?,
            crate::scan::identity(&shared_extra, &shared_extra.symlink_metadata()?)?
        );
        assert_eq!(
            file_link_count(&crate::fs_util::open_regular_read(&shared_root)?)?,
            2
        );
        assert_eq!(shared_root.symlink_metadata()?.modified()?, old_time);
        assert_eq!(shared_extra.symlink_metadata()?.modified()?, old_time);
        assert_eq!(fs::read(&shared_root)?, data);
        assert_eq!(fs::read(&shared_extra)?, data);
        assert!(!is_already_compressed(
            &leaked_root,
            &leaked_root.symlink_metadata()?,
            backend
        ));
        Ok(())
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn compress_shared_trees_in_place_compresses_only_cross_root_shared_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let slot_a = temp.path().join("slot_a");
        let slot_b = temp.path().join("slot_b");
        let outside = temp.path().join("outside");
        fs::create_dir(&slot_a)?;
        fs::create_dir(&slot_b)?;
        fs::create_dir(&outside)?;
        let data = vec![0x3Cu8; 256 * 1024];

        let cross_a = slot_a.join("libdep.rlib");
        let cross_b = slot_b.join("libdep.rlib");
        fs::write(&cross_a, &data)?;
        fs::hard_link(&cross_a, &cross_b)?;

        let solo_a = slot_a.join("solo.rlib");
        fs::write(&solo_a, &data)?;

        let ext_a = slot_a.join("ext.rlib");
        let ext_b = slot_b.join("ext.rlib");
        let ext_out = outside.join("ext.rlib");
        fs::write(&ext_a, &data)?;
        fs::hard_link(&ext_a, &ext_b)?;
        fs::hard_link(&ext_a, &ext_out)?;

        let backend = detect_backend(&slot_a);
        let st = compress_shared_trees_in_place(&[&slot_a], &[&slot_b], backend)?;
        assert_eq!(st.files_scanned, 2);
        assert_eq!(st.files_compressed, 1);
        assert_eq!(st.skipped_external_links, 1);
        assert!(st.after_disk_bytes < st.before_disk_bytes);
        assert!(is_already_compressed(
            &cross_a,
            &cross_a.symlink_metadata()?,
            backend
        ));
        assert!(is_already_compressed(
            &cross_b,
            &cross_b.symlink_metadata()?,
            backend
        ));
        assert_eq!(
            file_link_count(&crate::fs_util::open_regular_read(&cross_a)?)?,
            2
        );
        assert!(!is_already_compressed(
            &solo_a,
            &solo_a.symlink_metadata()?,
            backend
        ));
        assert!(!is_already_compressed(
            &ext_a,
            &ext_a.symlink_metadata()?,
            backend
        ));
        Ok(())
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn compress_tree_in_place_interruptible_stops_cleanly_on_yield() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let tree = temp.path().join("tree");
        fs::create_dir(&tree)?;
        let data = vec![0x42u8; 128 * 1024];
        for i in 0..4 {
            fs::write(tree.join(format!("f{i}.rlib")), &data)?;
        }
        let backend = detect_backend(&tree);
        if !backend.is_supported() {
            return Ok(());
        }
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let st =
            compress_tree_in_place_filtered_interruptible(&tree, &[], backend, |_| false, &|| {
                calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 2
            })?;
        assert!(st.yielded);
        for i in 0..4 {
            assert_eq!(fs::read(tree.join(format!("f{i}.rlib")))?, data);
        }
        Ok(())
    }

    #[test]
    fn compress_peers_skips_when_secondary_peer_moved_outside_roots() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let allowed = temp.path().join("allowed");
        let outside = temp.path().join("outside");
        fs::create_dir(&allowed)?;
        fs::create_dir(&outside)?;
        let p1 = allowed.join("a.rlib");
        let p2_old = allowed.join("b.rlib");
        let p2_moved = outside.join("b.rlib");
        let data = vec![0x5Au8; 64 * 1024];
        fs::write(&p1, &data)?;
        fs::hard_link(&p1, &p2_old)?;
        let id = crate::scan::identity(&p1, &p1.symlink_metadata()?)?;
        fs::rename(&p2_old, &p2_moved)?;

        let backend = detect_backend(&allowed);
        if !backend.is_supported() {
            return Ok(());
        }
        let outcome =
            compress_peers_in_place(Some(&id), &[p1.clone(), p2_old], &[allowed], backend)?;
        assert_eq!(outcome, CompressFileOutcome::Skipped);
        assert!(!is_already_compressed(
            &p1,
            &p1.symlink_metadata()?,
            backend
        ));
        assert_eq!(
            file_link_count(&crate::fs_util::open_regular_read(&p1)?)?,
            2
        );
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apfs_compress_skips_when_source_modified_in_place_after_ditto() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let tree = temp.path().join("tree");
        fs::create_dir(&tree)?;
        let file = tree.join("data.rlib");
        let orig = vec![0x33u8; 128 * 1024];
        let modified = vec![0x77u8; 128 * 1024];
        fs::write(&file, &orig)?;
        let orig_mtime = file.symlink_metadata()?.modified()?;
        let backend = detect_backend(&tree);
        if !backend.is_supported() {
            return Ok(());
        }
        let mod_copy = modified.clone();
        AFTER_APFS_DITTO_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |target: &Path, _: &Path| {
                if let Ok(mut f) = fs::OpenOptions::new().write(true).open(target) {
                    use std::io::Write as _;
                    let _ = f.write_all(&mod_copy);
                    let _ = f.set_modified(orig_mtime);
                }
            }));
        });
        let id = crate::scan::identity(&file, &file.symlink_metadata()?)?;
        let outcome = compress_peers_in_place(
            Some(&id),
            std::slice::from_ref(&file),
            std::slice::from_ref(&tree),
            backend,
        )?;
        assert_eq!(outcome, CompressFileOutcome::Skipped);
        assert_eq!(fs::read(&file)?, modified);
        assert!(fs::read_dir(&tree)?.all(|e| {
            e.ok().is_some_and(|ent| {
                !ent.file_name()
                    .to_string_lossy()
                    .starts_with(".dyrust-apfs-stage-")
            })
        }));
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apfs_compress_skips_when_primary_substituted_during_final_digest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let tree = temp.path().join("tree");
        fs::create_dir(&tree)?;
        let file = tree.join("data.rlib");
        let orig = vec![0x33u8; 128 * 1024];
        let replacement = vec![0x88u8; 128 * 1024];
        fs::write(&file, &orig)?;
        let backend = detect_backend(&tree);
        if !backend.is_supported() {
            return Ok(());
        }
        let alt = temp.path().join("alt.rlib");
        fs::write(&alt, &replacement)?;
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        AFTER_APFS_FINAL_DIGEST_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |target: &Path, _: &Path| {
                hooked_copy.set(true);
                let _ = fs::rename(&alt, target);
            }));
        });
        let id = crate::scan::identity(&file, &file.symlink_metadata()?)?;
        let outcome =
            compress_peers_in_place(Some(&id), std::slice::from_ref(&file), &[tree], backend)?;
        assert!(hooked.get());
        assert_eq!(outcome, CompressFileOutcome::Skipped);
        assert_eq!(fs::read(&file)?, replacement);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apfs_compress_rolls_back_when_already_replaced_peer_modified() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let tree = temp.path().join("tree");
        fs::create_dir(&tree)?;
        let p1 = tree.join("p1.rlib");
        let p2 = tree.join("p2.rlib");
        let orig = vec![0x44u8; 128 * 1024];
        let tampered = vec![0x66u8; 128 * 1024];
        fs::write(&p1, &orig)?;
        fs::hard_link(&p1, &p2)?;
        let orig_mtime = p1.symlink_metadata()?.modified()?;
        let backend = detect_backend(&tree);
        if !backend.is_supported() {
            return Ok(());
        }
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        let tampered_copy = tampered.clone();
        AFTER_APFS_PEER_REPLACE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |peer: &Path| {
                hooked_copy.set(true);
                if let Ok(mut f) = fs::OpenOptions::new().write(true).open(peer) {
                    use std::io::Write as _;
                    let _ = f.write_all(&tampered_copy);
                    let _ = f.set_modified(orig_mtime);
                }
            }));
        });
        let id = crate::scan::identity(&p1, &p1.symlink_metadata()?)?;
        let outcome =
            compress_peers_in_place(Some(&id), &[p1.clone(), p2.clone()], &[tree], backend)?;
        assert!(hooked.get());
        assert_eq!(outcome, CompressFileOutcome::Skipped);
        assert_eq!(fs::read(&p1)?, orig);
        assert_eq!(fs::read(&p2)?, orig);
        assert_eq!(
            file_link_count(&crate::fs_util::open_regular_read(&p1)?)?,
            2
        );
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apfs_compress_skips_and_preserves_substituted_ditto_output() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let tree = temp.path().join("tree");
        fs::create_dir(&tree)?;
        let file = tree.join("data.rlib");
        let orig = vec![0x33u8; 128 * 1024];
        let fake_out = vec![0x99u8; 128 * 1024];
        fs::write(&file, &orig)?;
        let backend = detect_backend(&tree);
        if !backend.is_supported() {
            return Ok(());
        }
        let preserved_copy = std::rc::Rc::new(std::cell::RefCell::new(None));
        let cap = preserved_copy.clone();
        let fake_copy = fake_out.clone();
        AFTER_APFS_DITTO_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |_: &Path, out_path: &Path| {
                if let Some(parent) = out_path.parent() {
                    let alt = parent.join("alt");
                    if fs::write(&alt, &fake_copy).is_ok() {
                        let _ = fs::rename(&alt, out_path);
                        *cap.borrow_mut() = Some(out_path.to_owned());
                    }
                }
            }));
        });
        let id = crate::scan::identity(&file, &file.symlink_metadata()?)?;
        let outcome =
            compress_peers_in_place(Some(&id), std::slice::from_ref(&file), &[tree], backend)?;
        assert_eq!(outcome, CompressFileOutcome::Skipped);
        assert_eq!(fs::read(&file)?, orig);
        let kept_out = preserved_copy.borrow_mut().take().unwrap();
        assert_eq!(fs::read(&kept_out)?, fake_out);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apfs_compress_skips_when_out_modified_during_final_digest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let tree = temp.path().join("tree");
        fs::create_dir(&tree)?;
        let file = tree.join("data.rlib");
        let orig = vec![0x33u8; 128 * 1024];
        let tampered = vec![0xaau8; 128 * 1024];
        fs::write(&file, &orig)?;
        let orig_mtime = file.symlink_metadata()?.modified()?;
        let backend = detect_backend(&tree);
        if !backend.is_supported() {
            return Ok(());
        }
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        let tampered_copy = tampered.clone();
        AFTER_APFS_FINAL_DIGEST_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |_: &Path, out_path: &Path| {
                hooked_copy.set(true);
                if let Ok(mut f) = fs::OpenOptions::new().write(true).open(out_path) {
                    use std::io::Write as _;
                    let _ = f.write_all(&tampered_copy);
                    let _ = f.set_modified(orig_mtime);
                }
            }));
        });
        let id = crate::scan::identity(&file, &file.symlink_metadata()?)?;
        let outcome =
            compress_peers_in_place(Some(&id), std::slice::from_ref(&file), &[tree], backend)?;
        assert!(hooked.get());
        assert_eq!(outcome, CompressFileOutcome::Skipped);
        assert_eq!(fs::read(&file)?, orig);
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apfs_compress_succeeds_for_two_and_three_hardlink_peers() -> Result<()> {
        for count in [2usize, 3usize] {
            let temp = tempfile::tempdir()?;
            let tree = temp.path().join("tree");
            fs::create_dir(&tree)?;
            let backend = detect_backend(&tree);
            if !backend.is_supported() {
                return Ok(());
            }
            let payload = vec![0x42u8; 256 * 1024];
            let primary = tree.join("p0.rlib");
            fs::write(&primary, &payload)?;
            let mut peers = vec![primary.clone()];
            for i in 1..count {
                let p = tree.join(format!("p{i}.rlib"));
                fs::hard_link(&primary, &p)?;
                peers.push(p);
            }
            let old_id = crate::scan::identity(&primary, &primary.symlink_metadata()?)?;
            let before_disk = file_disk_bytes(&primary, &primary.symlink_metadata()?);
            let outcome = compress_peers_in_place(Some(&old_id), &peers, &[tree], backend)?;
            assert_eq!(outcome, CompressFileOutcome::Compressed, "count={count}");
            let new_id = crate::scan::identity(&primary, &primary.symlink_metadata()?)?;
            assert_ne!(new_id, old_id, "count={count}");
            for p in &peers {
                let pid = crate::scan::identity(p, &p.symlink_metadata()?)?;
                assert_eq!(pid, new_id, "count={count}");
                assert_eq!(fs::read(p)?, payload, "count={count}");
            }
            assert_eq!(
                file_link_count(&crate::fs_util::open_regular_read(&primary)?)?,
                u64::try_from(count)?,
                "count={count}"
            );
            let after_disk = file_disk_bytes(&primary, &primary.symlink_metadata()?);
            assert!(after_disk < before_disk, "count={count}");
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apfs_ditto_skips_when_stage_ancestor_substituted_before_launch() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let tree = temp.path().join("tree");
        let outside = temp.path().join("outside");
        let moved = temp.path().join("moved_tree");
        fs::create_dir(&tree)?;
        fs::create_dir(&outside)?;
        let backend = detect_backend(&tree);
        if !backend.is_supported() {
            return Ok(());
        }
        let payload = vec![0x42u8; 256 * 1024];
        let src = tree.join("src.rlib");
        fs::write(&src, &payload)?;
        fs::write(outside.join("src.rlib"), &payload)?;
        APFS_DITTO_LAUNCH_COUNT.with(|c| c.set(0));
        let tree_copy = tree.clone();
        let outside_copy = outside.clone();
        let moved_copy = moved.clone();
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        BEFORE_APFS_DITTO_HOOK.with(|slot| {
            *slot.borrow_mut() = Some(Box::new(move |_, _| {
                hooked_copy.set(true);
                if fs::rename(&tree_copy, &moved_copy).is_ok() {
                    let _ = std::os::unix::fs::symlink(&outside_copy, &tree_copy);
                }
            }));
        });
        let outcome = compress_peers_in_place(None, &[src], &[tree], backend)?;
        assert!(hooked.get());
        assert_eq!(outcome, CompressFileOutcome::Skipped);
        assert_eq!(APFS_DITTO_LAUNCH_COUNT.with(std::cell::Cell::get), 0);
        assert_eq!(fs::read_dir(&outside)?.count(), 1);
        Ok(())
    }
}

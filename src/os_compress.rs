use crate::fs_util::{file_disk_bytes, file_link_count, is_plain_dir, is_plain_path};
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
struct TempLinkGuard(Vec<PathBuf>);

#[cfg(target_os = "macos")]
impl Drop for TempLinkGuard {
    fn drop(&mut self) {
        for path in self.0.drain(..) {
            let _ = fs::remove_file(path);
        }
    }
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
    let allowed: Vec<PathBuf> = path.parent().map(Path::to_path_buf).into_iter().collect();
    let outcome = compress_peers_in_place(
        expected_id.as_ref(),
        std::slice::from_ref(&path.to_owned()),
        &allowed,
        backend,
    )?;
    Ok(outcome == CompressFileOutcome::Compressed)
}

fn compress_peers_in_place(
    expected_id: Option<&crate::scan::Id>,
    peers: &[PathBuf],
    allowed_roots: &[PathBuf],
    backend: CompressionBackend,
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
            compress_peers_windows_wof(expected_id, peers, path, &meta, max_links, backend)
        }
        #[cfg(target_os = "linux")]
        CompressionBackend::LinuxBtrfsZstd => {
            compress_peers_linux_btrfs(expected_id, peers, path, &meta, max_links, backend)
        }
        #[cfg(target_os = "macos")]
        CompressionBackend::MacosApfs => {
            compress_peers_macos_apfs(expected_id, peers, path, &meta, max_links)
        }
        CompressionBackend::None => Ok(CompressFileOutcome::Skipped),
    }
}

#[cfg(windows)]
fn compress_peers_windows_wof(
    expected_id: Option<&crate::scan::Id>,
    peers: &[PathBuf],
    path: &Path,
    meta: &fs::Metadata,
    max_links: u64,
    backend: CompressionBackend,
) -> Result<CompressFileOutcome> {
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use windows_sys::Win32::{
        Storage::FileSystem::{
            FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_READONLY,
            FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_PROVIDER_COMPRESSION_LZX, FILE_PROVIDER_COMPRESSION_XPRESS16K, WOF_PROVIDER_FILE,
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
        & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_ENCRYPTED)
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
        Ok(n) if peers.len() > 1 && n != max_links => return Ok(CompressFileOutcome::Skipped),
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
            & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_ENCRYPTED)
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
    if primary_id.is_some() && crate::scan::identity_from_file(path, &file).ok() != primary_id {
        return Ok(CompressFileOutcome::Skipped);
    }
    match file_link_count(&file) {
        Ok(n) if n > max_links => return Ok(CompressFileOutcome::SkippedExternalLinks),
        Ok(n) if peers.len() > 1 && n != max_links => return Ok(CompressFileOutcome::Skipped),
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
                Ok(n) if n > max_links => return Ok(CompressFileOutcome::SkippedExternalLinks),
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
    Ok(CompressFileOutcome::Compressed)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn validate_unix_peers(
    peers: &[PathBuf],
    orig_dev: u64,
    orig_ino: u64,
    max_links: u64,
) -> Option<CompressFileOutcome> {
    use std::os::unix::fs::MetadataExt as _;
    for peer in &peers[1..] {
        let Ok(pf) = crate::fs_util::open_regular_read(peer) else {
            return Some(CompressFileOutcome::Skipped);
        };
        let Ok(pm) = pf.metadata() else {
            return Some(CompressFileOutcome::Skipped);
        };
        if pm.dev() != orig_dev || pm.ino() != orig_ino {
            return Some(CompressFileOutcome::Skipped);
        }
        match file_link_count(&pf) {
            Ok(n) if n > max_links => return Some(CompressFileOutcome::SkippedExternalLinks),
            Ok(n) if n != max_links => return Some(CompressFileOutcome::Skipped),
            Ok(_) => {}
            Err(_) => return Some(CompressFileOutcome::Skipped),
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn compress_peers_linux_btrfs(
    expected_id: Option<&crate::scan::Id>,
    peers: &[PathBuf],
    path: &Path,
    meta: &fs::Metadata,
    max_links: u64,
    backend: CompressionBackend,
) -> Result<CompressFileOutcome> {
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
    if is_already_compressed(path, meta, backend) {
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
        Ok(n) if peers.len() > 1 && n != max_links => return Ok(CompressFileOutcome::Skipped),
        Ok(_) => {}
        Err(_) => return Ok(CompressFileOutcome::Skipped),
    }
    if peers.len() > 1 {
        use std::os::unix::fs::MetadataExt as _;
        if let Some(outcome) = validate_unix_peers(peers, fmeta.dev(), fmeta.ino(), max_links) {
            return Ok(outcome);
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
    Ok(CompressFileOutcome::Compressed)
}

#[cfg(target_os = "macos")]
fn compress_peers_macos_apfs(
    expected_id: Option<&crate::scan::Id>,
    peers: &[PathBuf],
    path: &Path,
    meta: &fs::Metadata,
    max_links: u64,
) -> Result<CompressFileOutcome> {
    use crate::fs_util::open_regular_read;
    use std::os::macos::fs::MetadataExt as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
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
    let orig_dev = opened_meta.dev();
    let orig_ino = opened_meta.ino();
    if orig_dev != meta.dev() || orig_ino != meta.ino() {
        return Ok(CompressFileOutcome::Skipped);
    }
    if let Some(want) = expected_id
        && crate::scan::identity_from_file(path, &opened).ok().as_ref() != Some(want)
    {
        return Ok(CompressFileOutcome::Skipped);
    }
    let orig_nlink = match file_link_count(&opened) {
        Ok(n) => n,
        Err(_) => return Ok(CompressFileOutcome::Skipped),
    };
    if orig_nlink > max_links {
        return Ok(CompressFileOutcome::SkippedExternalLinks);
    }
    if peers.len() > 1 && orig_nlink != max_links {
        return Ok(CompressFileOutcome::Skipped);
    }
    if let Some(outcome) = validate_unix_peers(peers, orig_dev, orig_ino, max_links) {
        return Ok(outcome);
    }
    let orig_len = opened_meta.len();
    let orig_mtime = opened_meta.modified().ok();
    let want_mode = meta.permissions().mode() & 0o777;
    let Some(parent) = path.parent() else {
        return Ok(CompressFileOutcome::Skipped);
    };
    let before_disk = file_disk_bytes(path, meta);
    let stage_dir = tempfile::Builder::new()
        .prefix(".dyrust-apfs-stage-")
        .rand_bytes(10)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let out_path = stage_dir.path().join("out");
    let src_arg = std::path::absolute(path).unwrap_or_else(|_| {
        if path.is_relative() && path.to_string_lossy().starts_with('-') {
            Path::new(".").join(path)
        } else {
            path.to_owned()
        }
    });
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
    let Ok(out_file) = open_regular_read(&out_path) else {
        return Ok(CompressFileOutcome::Skipped);
    };
    let Ok(out_meta) = out_file.metadata() else {
        return Ok(CompressFileOutcome::Skipped);
    };
    if !out_meta.is_file()
        || out_meta.len() != orig_len
        || out_meta.dev() != orig_dev
        || out_meta.nlink() != 1
    {
        return Ok(CompressFileOutcome::Skipped);
    }
    let Ok(cur_meta) = opened.metadata() else {
        return Ok(CompressFileOutcome::Skipped);
    };
    let path_same = path
        .symlink_metadata()
        .ok()
        .is_some_and(|m| is_plain_path(path, &m) && m.dev() == orig_dev && m.ino() == orig_ino);
    if !path_same
        || cur_meta.len() != orig_len
        || cur_meta.modified().ok() != orig_mtime
        || cur_meta.nlink() != orig_nlink
    {
        return Ok(CompressFileOutcome::Skipped);
    }
    let after_disk = file_disk_bytes(&out_path, &out_meta);
    if after_disk >= before_disk {
        return Ok(CompressFileOutcome::Skipped);
    }
    if out_meta.permissions().mode() & 0o777 != want_mode
        && out_file
            .set_permissions(fs::Permissions::from_mode(want_mode))
            .is_err()
    {
        return Ok(CompressFileOutcome::Skipped);
    }
    if let Some(mtime) = orig_mtime
        && out_meta.modified().ok() != Some(mtime)
        && out_file.set_modified(mtime).is_err()
    {
        return Ok(CompressFileOutcome::Skipped);
    }
    drop(out_file);
    drop(opened);
    let pid = std::process::id();
    let mut temp_links = TempLinkGuard(Vec::new());
    if peers.len() > 1 {
        for peer in &peers[1..] {
            let Some(peer_parent) = peer.parent() else {
                return Ok(CompressFileOutcome::Skipped);
            };
            let seq = APFS_LINK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let link_path = peer_parent.join(format!(".dyrust-apfs-link-{pid}-{seq}"));
            if fs::hard_link(&out_path, &link_path).is_err() {
                return Ok(CompressFileOutcome::Skipped);
            }
            temp_links.0.push(link_path);
        }
    }
    let rollback_peers = |replaced: &[usize]| -> usize {
        let mut failures = 0usize;
        for &peer_idx in replaced {
            let peer = &peers[peer_idx];
            let Some(peer_parent) = peer.parent() else {
                failures += 1;
                continue;
            };
            let seq = APFS_LINK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let rb_path = peer_parent.join(format!(".dyrust-apfs-link-{pid}-{seq}"));
            if fs::hard_link(path, &rb_path).is_err() {
                failures += 1;
                continue;
            }
            if fs::rename(&rb_path, peer).is_err() {
                let _ = fs::remove_file(&rb_path);
                failures += 1;
            }
        }
        failures
    };
    let mut replaced_peers = Vec::new();
    for (idx, peer) in peers[1..].iter().enumerate() {
        let link_path = &temp_links.0[idx];
        if let Err(err) = fs::rename(link_path, peer) {
            let failed = rollback_peers(&replaced_peers);
            if failed > 0 {
                return Err(err.into());
            }
            if matches!(
                err.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) {
                return Ok(CompressFileOutcome::Skipped);
            }
            return Err(err.into());
        }
        replaced_peers.push(idx + 1);
    }
    if let Err(err) = fs::rename(&out_path, path) {
        let failed = rollback_peers(&replaced_peers);
        if failed > 0 {
            return Err(err.into());
        }
        if matches!(
            err.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
        ) {
            return Ok(CompressFileOutcome::Skipped);
        }
        return Err(err.into());
    }
    temp_links.0.clear();
    Ok(CompressFileOutcome::Compressed)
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
    skip_file: impl Fn(&Path) -> bool + Sync,
) -> (u64, u64, usize) {
    if !backend.is_supported() || !is_plain_dir(root) {
        return (0, 0, 0);
    }
    let Ok(root_id) = crate::fs_util::dir_identity(root) else {
        return (0, 0, 0);
    };
    #[cfg(any(unix, windows))]
    let init_root = root_id;
    #[cfg(not(any(unix, windows)))]
    let init_root = root_id.clone();
    let seen_dirs = std::sync::Mutex::new(HashSet::from([init_root]));
    let results = crate::fs_util::parallel_walk_dirs(
        root,
        |dir, local: &mut Vec<(crate::scan::Id, u64, u64)>, new_dirs| {
            let Ok(cur_id) = crate::fs_util::dir_identity(dir) else {
                return;
            };
            if dir == root && cur_id != root_id {
                return;
            }
            if !seen_dirs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&cur_id)
            {
                return;
            }
            let Ok(entries) = fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_str().is_some_and(|s| {
                    s.starts_with(".dyrust-")
                        || s == ".lock"
                        || crate::layout::CARGO_LOCK_FILES.contains(&s)
                }) {
                    continue;
                }
                let path = entry.path();
                let Ok(meta) = path.symlink_metadata() else {
                    continue;
                };
                if !is_plain_path(&path, &meta) {
                    continue;
                }
                if meta.is_dir() {
                    if let Ok(child_id) = crate::fs_util::dir_identity(&path)
                        && seen_dirs
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(child_id)
                    {
                        new_dirs.push(path);
                    }
                    continue;
                }
                if !meta.is_file() || meta.len() < 4096 || skip_file(&path) {
                    continue;
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
                    use windows_sys::Win32::Storage::FileSystem::{
                        FILE_ATTRIBUTE_ENCRYPTED, FILE_ATTRIBUTE_READONLY,
                        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
                    };
                    let attrs = meta.file_attributes();
                    if attrs
                        & (FILE_ATTRIBUTE_REPARSE_POINT
                            | FILE_ATTRIBUTE_READONLY
                            | FILE_ATTRIBUTE_ENCRYPTED)
                        != 0
                    {
                        continue;
                    }
                    let disk = file_disk_bytes(&path, &meta);
                    let maybe_compressed = disk < meta.len();
                    let mut opts = fs::OpenOptions::new();
                    if maybe_compressed {
                        opts.read(true);
                    } else {
                        opts.access_mode(0);
                    }
                    let Ok(file) = opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)
                    else {
                        continue;
                    };
                    let Ok(fmeta) = file.metadata() else {
                        continue;
                    };
                    let fattrs = fmeta.file_attributes();
                    if !fmeta.is_file()
                        || fmeta.len() < 4096
                        || fattrs
                            & (FILE_ATTRIBUTE_REPARSE_POINT
                                | FILE_ATTRIBUTE_READONLY
                                | FILE_ATTRIBUTE_ENCRYPTED)
                            != 0
                    {
                        continue;
                    }
                    if maybe_compressed && is_wof_backed(&file) {
                        continue;
                    }
                    let Ok(id) = crate::scan::identity_from_file(&path, &file) else {
                        continue;
                    };
                    let reported_disk = if maybe_compressed {
                        disk.min(fmeta.len())
                    } else {
                        fmeta.len()
                    };
                    local.push((id, fmeta.len(), reported_disk));
                }
                #[cfg(not(windows))]
                {
                    if is_already_compressed(&path, &meta, backend) {
                        continue;
                    }
                    if let Ok(id) = crate::scan::identity(&path, &meta) {
                        local.push((id, meta.len(), file_disk_bytes(&path, &meta)));
                    }
                }
            }
        },
    );
    let mut seen: HashSet<crate::scan::Id> = HashSet::new();
    let mut logical = 0u64;
    let mut disk = 0u64;
    let mut count = 0usize;
    for batch in results {
        for (id, len, d) in batch {
            if seen.insert(id) {
                logical = logical.saturating_add(len);
                disk = disk.saturating_add(d);
                count = count.saturating_add(1);
            }
        }
    }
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

fn plain_dir_identity(dir: &Path) -> Option<crate::scan::Id> {
    dir.symlink_metadata()
        .ok()
        .filter(|m| is_plain_path(dir, m) && m.is_dir())
        .and_then(|m| crate::scan::identity(dir, &m).ok())
}

fn collect_matching_peers_into(
    roots: &[PathBuf],
    should_stop: &(impl Fn() -> bool + Sync),
    mut on_match: impl FnMut(crate::scan::Id, &Path),
) -> Result<bool> {
    for extra in roots {
        if walk_plain_files_interruptible(extra, should_stop, |path, meta| {
            let id = match crate::scan::identity(path, meta) {
                Ok(id) => id,
                Err(e) if is_transient_io(&e) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            on_match(id, path);
            Ok(())
        })? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn run_parallel_compress_peers<T: Send>(
    items: &mut [T],
    allowed_roots: &[PathBuf],
    backend: CompressionBackend,
    should_stop: &(impl Fn() -> bool + Sync),
    roots_ok: impl Fn() -> bool + Sync,
    extract: impl Fn(&T) -> (&crate::scan::Id, &[PathBuf]) + Sync,
) -> Result<(usize, usize, bool)> {
    let compressed_count = std::sync::atomic::AtomicUsize::new(0);
    let skipped_external = std::sync::atomic::AtomicUsize::new(0);
    let yielded = std::sync::atomic::AtomicBool::new(false);
    crate::pack::parallel(items, compress_jobs(backend), |item| {
        if yielded.load(std::sync::atomic::Ordering::Relaxed) || should_stop() {
            yielded.store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
        let (id, peers) = extract(item);
        if !roots_ok()
            || !peers
                .iter()
                .all(|p| ancestors_plain_under(p, allowed_roots))
        {
            return Ok(());
        }
        match compress_peers_in_place(Some(id), peers, allowed_roots, backend)? {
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
    Ok((
        compressed_count.into_inner(),
        skipped_external.into_inner(),
        yielded.into_inner(),
    ))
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
    if collect_matching_peers_into(&extras, should_stop, |id, path| {
        if let Some((peers, _)) = seen.get_mut(&id) {
            push_unique_peer(peers, path);
        }
    })? {
        return Ok(InPlaceCompressStats {
            before_logical_bytes: before_logical,
            before_disk_bytes: before_disk,
            yielded: true,
            ..Default::default()
        });
    }
    let root_id_check = plain_dir_identity(root);
    let mut allowed_roots = vec![root.to_owned()];
    allowed_roots.extend(extras.iter().cloned());
    let mut files: Vec<(crate::scan::Id, Vec<PathBuf>)> = seen
        .into_iter()
        .filter_map(|(id, (peers, len))| (len >= 4096).then_some((id, peers)))
        .collect();
    let files_scanned = files.len();
    let (files_compressed, skipped_external_links, yielded) = run_parallel_compress_peers(
        &mut files,
        &allowed_roots,
        backend,
        should_stop,
        || root_id_check.is_some() && plain_dir_identity(root) == root_id_check,
        |(id, peers)| (id, peers.as_slice()),
    )?;
    if yielded {
        return Ok(InPlaceCompressStats {
            files_scanned,
            files_compressed,
            skipped_external_links,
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
            files_compressed,
            skipped_external_links,
            before_logical_bytes: before_logical,
            before_disk_bytes: before_disk,
            after_disk_bytes: 0,
            yielded: true,
        });
    }
    Ok(InPlaceCompressStats {
        files_scanned,
        files_compressed,
        skipped_external_links,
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
    if collect_matching_peers_into(&witnesses, should_stop, |id, path| {
        if let Some(entry) = seen.get_mut(&id) {
            entry.multi_root = true;
            push_unique_peer(&mut entry.peers, path);
        }
    })? {
        return Ok(InPlaceCompressStats {
            yielded: true,
            ..Default::default()
        });
    }
    let primary_ids: HashMap<PathBuf, Option<crate::scan::Id>> = primaries
        .iter()
        .map(|r| ((*r).to_owned(), plain_dir_identity(r)))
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
    let (files_compressed, skipped_external_links, yielded) = run_parallel_compress_peers(
        &mut files,
        &allowed_roots,
        backend,
        should_stop,
        || {
            primary_ids
                .iter()
                .all(|(r, want)| want.is_some() && plain_dir_identity(r) == *want)
        },
        |(id, peers, _, _)| (id, peers.as_slice()),
    )?;
    if yielded {
        return Ok(InPlaceCompressStats {
            files_scanned,
            files_compressed,
            skipped_external_links,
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
                files_compressed,
                skipped_external_links,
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
        files_compressed,
        skipped_external_links,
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

    #[cfg(windows)]
    #[test]
    fn windows_count_and_compress_skip_readonly_files() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let tree = temp.path().join("tree");
        fs::create_dir(&tree)?;
        let backend = detect_backend(&tree);
        if !backend.is_supported() {
            return Ok(());
        }
        let payload = vec![0x41u8; 64 * 1024];
        let writable = tree.join("writable.rlib");
        let readonly = tree.join("readonly.rlib");
        fs::write(&writable, &payload)?;
        fs::write(&readonly, &payload)?;
        let mut perms = fs::metadata(&readonly)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(&readonly, perms)?;

        let (_, _, preview_count) = count_uncompressed_tree(&tree, backend, |_| false);
        let stats = compress_tree_in_place(&tree, backend)?;
        assert_eq!(preview_count, 1);
        assert_eq!(stats.files_compressed, 1);
        assert!(!is_already_compressed(
            &readonly,
            &readonly.symlink_metadata()?,
            backend
        ));
        {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_ATTRIBUTE_NORMAL, SetFileAttributesW,
            };
            let wide: Vec<u16> = readonly.as_os_str().encode_wide().chain(Some(0)).collect();
            // SAFETY: wide is a NUL-terminated UTF-16 path to the test file created above.
            unsafe {
                SetFileAttributesW(wide.as_ptr(), FILE_ATTRIBUTE_NORMAL);
            }
        }
        Ok(())
    }
}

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
struct TempLinkGuard(Vec<Option<PathBuf>>);

#[cfg(target_os = "macos")]
impl Drop for TempLinkGuard {
    fn drop(&mut self) {
        for slot in &mut self.0 {
            if let Some(path) = slot.take() {
                let _ = fs::remove_file(path);
            }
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

pub(crate) fn compress_file_in_place(path: &Path, backend: CompressionBackend) -> Result<bool> {
    Ok(
        compress_peers_in_place(std::slice::from_ref(&path.to_owned()), backend)?
            == CompressFileOutcome::Compressed,
    )
}

fn compress_peers_in_place(
    peers: &[PathBuf],
    backend: CompressionBackend,
) -> Result<CompressFileOutcome> {
    let Some(path) = peers.first() else {
        return Ok(CompressFileOutcome::Skipped);
    };
    let max_links = peers.len() as u64;
    if !backend.is_supported() || max_links == 0 {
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
            match file_link_count(&probe) {
                Ok(n) if n > max_links => return Ok(CompressFileOutcome::SkippedExternalLinks),
                Ok(_) => {}
                Err(_) => return Ok(CompressFileOutcome::Skipped),
            }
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
            match file_link_count(&file) {
                Ok(n) if n > max_links => return Ok(CompressFileOutcome::SkippedExternalLinks),
                Ok(_) => {}
                Err(_) => return Ok(CompressFileOutcome::Skipped),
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
            match file_link_count(&file) {
                Ok(n) if n > max_links => return Ok(CompressFileOutcome::SkippedExternalLinks),
                Ok(_) => {}
                Err(_) => return Ok(CompressFileOutcome::Skipped),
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
        CompressionBackend::MacosApfs => {
            use crate::fs_util::{open_regular_read, set_file_metadata_no_write};
            use std::os::macos::fs::MetadataExt as _;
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
            let opened_mtime = opened_meta.modified().ok();
            let opened_len = opened_meta.len();
            drop(opened);
            if peers.len() > 1 {
                for peer in &peers[1..] {
                    let Ok(f) = open_regular_read(peer) else {
                        return Ok(CompressFileOutcome::Skipped);
                    };
                    let Ok(pm) = f.metadata() else {
                        return Ok(CompressFileOutcome::Skipped);
                    };
                    if pm.dev() != opened_meta.dev() || pm.ino() != opened_meta.ino() {
                        return Ok(CompressFileOutcome::Skipped);
                    }
                    if !file_link_count(&f).is_ok_and(|n| n == max_links) {
                        return Ok(CompressFileOutcome::SkippedExternalLinks);
                    }
                }
            }
            let Some(parent) = path.parent() else {
                return Ok(CompressFileOutcome::Skipped);
            };
            let before_disk = file_disk_bytes(path, &meta);
            let tmp = tempfile::Builder::new()
                .prefix(".dyrust-apfs-")
                .rand_bytes(10)
                .tempfile_in(parent)?;
            let tmp_path = tmp.into_temp_path();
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
                .arg(&tmp_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            if !status.is_ok_and(|s| s.success()) {
                return Ok(CompressFileOutcome::Skipped);
            }
            let Ok(new_meta) = tmp_path.symlink_metadata() else {
                return Ok(CompressFileOutcome::Skipped);
            };
            if !is_plain_path(&tmp_path, &new_meta)
                || !new_meta.is_file()
                || new_meta.len() != opened_len
            {
                return Ok(CompressFileOutcome::Skipped);
            }
            let after_disk = file_disk_bytes(&tmp_path, &new_meta);
            if after_disk >= before_disk {
                return Ok(CompressFileOutcome::Skipped);
            }
            let want_mode = meta.permissions().mode() & 0o777;
            if let Some(mtime) = opened_mtime {
                if new_meta.modified().ok() != Some(mtime)
                    || new_meta.permissions().mode() & 0o777 != want_mode
                {
                    let _ = set_file_metadata_no_write(&tmp_path, mtime, want_mode);
                }
            } else if new_meta.permissions().mode() & 0o777 != want_mode {
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(want_mode));
            }
            let mut temp_links = TempLinkGuard(Vec::new());
            if peers.len() > 1 {
                let pid = std::process::id();
                for peer in &peers[1..] {
                    let Some(peer_parent) = peer.parent() else {
                        return Ok(CompressFileOutcome::Skipped);
                    };
                    let seq = APFS_LINK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let link_path = peer_parent.join(format!(".dyrust-apfs-link-{pid}-{seq}"));
                    if fs::hard_link(&tmp_path, &link_path).is_err() {
                        return Ok(CompressFileOutcome::Skipped);
                    }
                    temp_links.0.push(Some(link_path));
                }
            }
            for (idx, peer) in peers.iter().enumerate() {
                let Ok(current) = open_regular_read(peer) else {
                    return Ok(CompressFileOutcome::Skipped);
                };
                let Ok(cur_meta) = current.metadata() else {
                    return Ok(CompressFileOutcome::Skipped);
                };
                if cur_meta.dev() != opened_meta.dev() || cur_meta.ino() != opened_meta.ino() {
                    return Ok(CompressFileOutcome::Skipped);
                }
                if idx == 0
                    && (cur_meta.len() != opened_len || cur_meta.modified().ok() != opened_mtime)
                {
                    return Ok(CompressFileOutcome::Skipped);
                }
                let Ok(cur_nlink) = file_link_count(&current) else {
                    return Ok(CompressFileOutcome::Skipped);
                };
                if cur_nlink > max_links {
                    return Ok(CompressFileOutcome::SkippedExternalLinks);
                }
                if peers.len() > 1 && cur_nlink != max_links {
                    return Ok(CompressFileOutcome::Skipped);
                }
            }
            let rollback_peers = |replaced: &[&PathBuf], orig: &Path| {
                let pid = std::process::id();
                for peer in replaced {
                    let Some(peer_parent) = peer.parent() else {
                        continue;
                    };
                    let seq = APFS_LINK_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let rb_link = peer_parent.join(format!(".dyrust-apfs-link-{pid}-{seq}"));
                    if fs::hard_link(orig, &rb_link).is_ok() && fs::rename(&rb_link, peer).is_err()
                    {
                        let _ = fs::remove_file(&rb_link);
                    }
                }
            };
            let mut replaced_peers: Vec<&PathBuf> = Vec::new();
            if peers.len() > 1 {
                for (idx, peer) in peers[1..].iter().enumerate() {
                    let Some(link_path) = temp_links.0[idx].as_deref() else {
                        rollback_peers(&replaced_peers, path);
                        return Ok(CompressFileOutcome::Skipped);
                    };
                    match fs::rename(link_path, peer) {
                        Ok(()) => {
                            temp_links.0[idx] = None;
                            replaced_peers.push(peer);
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                            ) =>
                        {
                            rollback_peers(&replaced_peers, path);
                            return Ok(CompressFileOutcome::Skipped);
                        }
                        Err(err) => {
                            rollback_peers(&replaced_peers, path);
                            return Err(err.into());
                        }
                    }
                }
            }
            match tmp_path.persist(path) {
                Ok(_) => Ok(CompressFileOutcome::Compressed),
                Err(err)
                    if matches!(
                        err.error.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
                    ) =>
                {
                    rollback_peers(&replaced_peers, path);
                    Ok(CompressFileOutcome::Skipped)
                }
                Err(err) => {
                    rollback_peers(&replaced_peers, path);
                    Err(err.error.into())
                }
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
    if !is_plain_dir(root) {
        return Ok(false);
    }
    let mut pending = vec![root.to_owned()];
    while let Some(base) = pending.pop() {
        if should_stop() {
            return Ok(true);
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
                pending.push(path);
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
    let mut files: Vec<Vec<PathBuf>> = seen
        .into_values()
        .filter_map(|(peers, len)| (len >= 4096).then_some(peers))
        .collect();
    let files_scanned = files.len();
    let compressed_count = std::sync::atomic::AtomicUsize::new(0);
    let skipped_external = std::sync::atomic::AtomicUsize::new(0);
    let yielded = std::sync::atomic::AtomicBool::new(false);
    crate::pack::parallel(&mut files, compress_jobs(backend), |peers| {
        if yielded.load(std::sync::atomic::Ordering::Relaxed) || should_stop() {
            yielded.store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
        match compress_peers_in_place(peers, backend)? {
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
    let mut files: Vec<(Vec<PathBuf>, u64, u64)> = seen
        .into_values()
        .filter_map(|e| {
            (e.multi_root && e.peers.len() >= 2).then_some((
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
        .fold(0u64, |sum, (_, l, _)| sum.saturating_add(*l));
    let before_disk = files
        .iter()
        .fold(0u64, |sum, (_, _, b)| sum.saturating_add(*b));
    let files_scanned = files.len();
    let compressed_count = std::sync::atomic::AtomicUsize::new(0);
    let skipped_external = std::sync::atomic::AtomicUsize::new(0);
    let yielded = std::sync::atomic::AtomicBool::new(false);
    crate::pack::parallel(&mut files, compress_jobs(backend), |(peers, _, _)| {
        if yielded.load(std::sync::atomic::Ordering::Relaxed) || should_stop() {
            yielded.store(true, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
        match compress_peers_in_place(peers, backend)? {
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
    for (peers, _, before) in &files {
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
}

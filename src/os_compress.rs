use crate::fs_util::{file_disk_bytes, is_plain_path};
use anyhow::Result;
use std::{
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
    pub before_disk_bytes: u64,
    pub after_disk_bytes: u64,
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
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
        let Some(root) = volume_root_for(path) else {
            return CompressionBackend::None;
        };
        let wide: Vec<u16> = root.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut fs_name = [0u16; 64];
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
                fs_name.len() as u32,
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
            CompressionBackend::WindowsWofLzx
        } else {
            CompressionBackend::None
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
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
        let _ = path;
        CompressionBackend::None
    }
}

#[cfg(windows)]
fn is_wof_backed(file: &fs::File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::{IO::DeviceIoControl, Ioctl::FSCTL_GET_EXTERNAL_BACKING};
    let mut out = [0u8; 64];
    let mut returned = 0u32;
    // SAFETY: file owns a live handle and out is writable for the synchronous call.
    unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_GET_EXTERNAL_BACKING,
            std::ptr::null(),
            0,
            out.as_mut_ptr().cast(),
            out.len() as u32,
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
    if !backend.is_supported() {
        return Ok(false);
    }
    let meta = match path.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if !is_plain_path(path, &meta) || !meta.is_file() || meta.len() < 4096 {
        return Ok(false);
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
                    FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_REPARSE_POINT,
                    FILE_FLAG_OPEN_REPARSE_POINT, FILE_PROVIDER_COMPRESSION_LZX,
                    FILE_PROVIDER_COMPRESSION_XPRESS16K, WOF_PROVIDER_FILE,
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
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Ok(false);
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
                    ) || matches!(e.raw_os_error(), Some(5 | 32)) =>
                {
                    return Ok(false);
                }
                Err(e) => return Err(e.into()),
            };
            if is_wof_backed(&probe) {
                return Ok(false);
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
                    ) || matches!(e.raw_os_error(), Some(5 | 32)) =>
                {
                    return Ok(false);
                }
                Err(e) => return Err(e.into()),
            };
            if is_wof_backed(&file) {
                return Ok(false);
            }
            if meta.file_attributes() & FILE_ATTRIBUTE_COMPRESSED != 0 {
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
            // SAFETY: live handle and input struct live for the duration of the synchronous call.
            let ok = unsafe {
                DeviceIoControl(
                    file.as_raw_handle(),
                    FSCTL_SET_EXTERNAL_BACKING,
                    std::ptr::from_ref(&input).cast(),
                    std::mem::size_of::<WofFileProviderInput>() as u32,
                    std::ptr::null_mut(),
                    0,
                    &mut returned,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(1 | 5 | 32 | 50 | 300 | 344)) {
                    return Ok(false);
                }
                return Err(err.into());
            }
            if let Some(mtime) = mtime {
                let _ = file.set_modified(mtime);
            }
            Ok(true)
        }
        #[cfg(target_os = "linux")]
        CompressionBackend::LinuxBtrfsZstd => {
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
                    ) =>
                {
                    return Ok(false);
                }
                Err(e) => return Err(e.into()),
            };
            let mtime = file.metadata()?.modified().ok();
            let args = BtrfsIoctlDefragRangeArgs {
                start: 0,
                len: u64::MAX,
                flags: 1,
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
                    Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EINVAL | libc::EACCES)
                ) {
                    return Ok(false);
                }
                return Err(err.into());
            }
            if let Some(mtime) = mtime {
                let _ = file.set_modified(mtime);
            }
            Ok(true)
        }
        #[cfg(target_os = "macos")]
        CompressionBackend::MacosApfs => {
            use std::os::macos::fs::MetadataExt as _;
            use std::os::unix::fs::PermissionsExt;
            const UF_COMPRESSED: u32 = 0x20;
            if meta.st_flags() & UF_COMPRESSED != 0 {
                return Ok(false);
            }
            let Some(parent) = path.parent() else {
                return Ok(false);
            };
            let before_disk = file_disk_bytes(path, &meta);
            let tmp = tempfile::Builder::new()
                .prefix(".dyrust-apfs-")
                .rand_bytes(10)
                .tempfile_in(parent)?;
            let tmp_path = tmp.into_temp_path();
            let status = std::process::Command::new("/usr/bin/ditto")
                .args(["--hfsCompression"])
                .arg(path)
                .arg(&tmp_path)
                .status();
            if !status.is_ok_and(|s| s.success()) {
                return Ok(false);
            }
            let Ok(new_meta) = tmp_path.symlink_metadata() else {
                return Ok(false);
            };
            if !is_plain_path(&tmp_path, &new_meta) || !new_meta.is_file() {
                return Ok(false);
            }
            let after_disk = file_disk_bytes(&tmp_path, &new_meta);
            if after_disk >= before_disk {
                return Ok(false);
            }
            let want_mode = meta.permissions().mode() & 0o777;
            if new_meta.permissions().mode() & 0o777 != want_mode {
                let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(want_mode));
            }
            fs::rename(&tmp_path, path)?;
            Ok(true)
        }
        CompressionBackend::None => Ok(false),
    }
}

pub(crate) fn compress_tree_in_place(
    root: &Path,
    backend: CompressionBackend,
) -> Result<InPlaceCompressStats> {
    if !backend.is_supported() || !root.try_exists()? {
        return Ok(InPlaceCompressStats::default());
    }
    let mut files: Vec<(PathBuf, u64)> = Vec::new();
    let mut before_disk = 0u64;
    crate::pack::walk(root, |path, meta| {
        if meta.is_file() {
            let disk = file_disk_bytes(path, meta);
            before_disk = before_disk.saturating_add(disk);
            if meta.len() >= 4096 {
                files.push((path.to_owned(), disk));
            }
        }
        Ok(())
    })?;
    let files_scanned = files.len();
    let compressed_count = std::sync::atomic::AtomicUsize::new(0);
    let jobs = {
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
            crate::pack::jobs()
        }
    };
    crate::pack::parallel(&mut files, jobs, |(path, _)| {
        if compress_file_in_place(path, backend)? {
            compressed_count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(())
    })?;
    let mut after_disk = 0u64;
    crate::pack::walk(root, |path, meta| {
        if meta.is_file() {
            after_disk = after_disk.saturating_add(file_disk_bytes(path, meta));
        }
        Ok(())
    })?;
    Ok(InPlaceCompressStats {
        files_scanned,
        files_compressed: compressed_count.into_inner(),
        before_disk_bytes: before_disk,
        after_disk_bytes: after_disk,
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
}

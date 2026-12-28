use super::*;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64"
    )
))]
const FICLONE: libc::Ioctl = 0x8004_9409 as libc::Ioctl;
#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "sparc",
        target_arch = "sparc64"
    ))
))]
const FICLONE: libc::Ioctl = 0x4004_9409 as libc::Ioctl;

pub(crate) fn try_reflink(src: &Path, dst: &Path) -> Result<bool> {
    let input = open_regular_read(src)?;
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: fclonefileat is an Apple libc syscall with the documented C signature.
        unsafe extern "C" {
            fn fclonefileat(
                srcfd: libc::c_int,
                dst_dirfd: libc::c_int,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
        }
        let c_dst = path_to_cstring(dst)?;
        // SAFETY: input is a live regular file descriptor and c_dst is NUL-terminated.
        let rc = unsafe { fclonefileat(input.as_raw_fd(), libc::AT_FDCWD, c_dst.as_ptr(), 0) };
        if rc == 0 {
            return Ok(true);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::AlreadyExists {
            return Err(err.into());
        }
        Ok(false)
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let out = File::create_new(dst)?;
        let created_id = crate::scan::identity_from_file(dst, &out)?;
        // SAFETY: both file descriptors are open regular files for the duration of the ioctl.
        if unsafe { libc::ioctl(out.as_raw_fd(), FICLONE, input.as_raw_fd()) } == 0 {
            return Ok(true);
        }
        let still_ours = open_regular_read(dst)
            .ok()
            .and_then(|f| crate::scan::identity_from_file(dst, &f).ok())
            .as_ref()
            == Some(&created_id);
        if still_ours {
            let _ = fs::remove_file(dst);
        }
        drop(out);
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

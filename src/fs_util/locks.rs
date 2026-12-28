use super::*;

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

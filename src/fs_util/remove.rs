use super::*;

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
            if !check_id()? {
                return Ok(());
            }
            let res = fs::remove_dir_all(&clean);
            match res {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(err)
                    if attempt < 5
                        && (err.kind() == io::ErrorKind::PermissionDenied
                            || matches!(err.raw_os_error(), Some(5 | 32))) =>
                {
                    if attempt == 0 {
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

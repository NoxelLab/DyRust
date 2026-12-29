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

#[cfg(unix)]
#[test]
fn lock_guard_unlocks_even_while_duplicated_fd_remains_open() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let lock = temp.path().join("dup.lock");
    let guard = open_lock(&lock)?;
    let dup_fd = guard.try_clone_file()?;
    assert!(try_open_lock_exclusive(&lock)?.is_none());
    drop(guard);
    assert!(try_open_lock_exclusive(&lock)?.is_some());
    drop(dup_fd);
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

#[cfg(windows)]
#[test]
fn windows_wide_path_normalizes_verbatim_device_and_rejects_nul() -> Result<()> {
    let as_string = |p: &Path| -> io::Result<String> {
        let w = windows_wide_path(p)?;
        assert_eq!(w.last().copied(), Some(0));
        Ok(String::from_utf16(&w[..w.len() - 1]).unwrap())
    };
    assert_eq!(
        as_string(Path::new(r"\\?\C:\foo\bar/baz/../qux.pdb"))?,
        r"\\?\C:\foo\bar\qux.pdb"
    );
    assert_eq!(
        as_string(Path::new(r"\\?\unc\srv\share/a/./b/../c"))?,
        r"\\?\UNC\srv\share\a\c"
    );
    assert_eq!(
        as_string(Path::new(r"\\.\pipe\dyrust-test"))?,
        r"\\.\pipe\dyrust-test"
    );
    assert!(windows_wide_path(Path::new("C:\\foo\0bar")).is_err());

    let temp = tempfile::tempdir()?;
    let target = temp.path().join("non_durable.json");
    write_json_atomic(&target, &"ok", false)?;
    assert_eq!(read_json::<String>(&target)?, "ok");
    Ok(())
}

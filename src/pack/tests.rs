use super::*;

#[test]
fn only_internal_hard_links_survive_restore() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path();
    let objects = slot.join("objects");
    let target = slot.join("target");
    fs::create_dir(&objects)?;
    fs::create_dir(&target)?;
    let a = target.join("a");
    let b = target.join("b");
    let c = target.join("c");
    let independent = target.join("same");
    let outside = slot.join("external");
    fs::write(&a, b"old")?;
    fs::write(&independent, b"old")?;
    fs::hard_link(&a, &b)?;
    fs::hard_link(&a, &c)?;
    fs::hard_link(&a, &outside)?;
    freeze(slot, &objects)?;
    let archived = SlotArchive::read(slot)?;
    let entries = &archived.buckets[ROOT_BUCKET].entries;
    assert_eq!(entries["b"].hash, entries["a"].hash);
    assert_eq!(entries["c"].hash, entries["a"].hash);
    assert_eq!(entries["b"].link.as_deref(), Some("a"));
    assert_eq!(entries["c"].link.as_deref(), Some("a"));
    thaw(slot, &objects)?;
    fs::write(&a, b"new")?;
    assert_eq!(fs::read(b)?, b"new");
    assert_eq!(fs::read(c)?, b"new");
    assert_eq!(fs::read(independent)?, b"old");
    assert_eq!(fs::read(outside)?, b"old");
    Ok(())
}

#[cfg(windows)]
#[test]
fn restored_files_stay_uncompressed_until_in_place_wof() -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_COMPRESSED;
    let temp = tempfile::tempdir()?;
    let slot = temp.path();
    let objects = slot.join("objects");
    let target = slot.join("target");
    fs::create_dir(&objects)?;
    fs::create_dir(&target)?;
    fs::create_dir_all(target.join("debug/deps"))?;
    let file = target.join("debug/deps/test.rlib");
    let bytes = vec![11; 256 * 1024];
    fs::write(&file, &bytes)?;
    freeze(slot, &objects)?;
    thaw(slot, &objects)?;
    let flags = fs::metadata(&file)?.file_attributes() & FILE_ATTRIBUTE_COMPRESSED;
    assert_eq!(flags, 0);
    assert_eq!(fs::read(&file)?, bytes);
    let backend = os_compress::detect_backend(&target);
    assert!(os_compress::compress_file_in_place(&file, backend)?);
    let (logical, disk) = size_pair(&target)?;
    assert_eq!(logical, bytes.len() as u64);
    assert!(disk < logical, "logical={logical} disk={disk}");
    Ok(())
}

#[test]
fn interrupted_restore_preserves_manifest_and_retries_after_repair() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path();
    let store = slot.join("objects");
    let target = slot.join("target");
    fs::create_dir(&store)?;
    fs::create_dir(&target)?;
    for file in ["a", "b"] {
        fs::write(target.join(file), b"duplicate")?;
    }
    freeze(slot, &store)?;
    assert_eq!(fs::read_dir(&store)?.count(), 1);
    let archive = slot.join("archive.json");
    let manifest = fs::read(&archive)?;
    let parsed = SlotArchive::read(slot)?;
    let object = store.join(&parsed.buckets[ROOT_BUCKET].entries["a"].hash);
    let original = fs::read(&object)?;
    fs::create_dir(&target)?;
    fs::write(target.join("a"), b"duplicate")?;
    let mut partial_guard = staging_dir(slot)?;
    fs::write(partial_guard.path().join("b"), b"partial")?;
    let partial_inv = crate::fs_util::snapshot_owned_tree(partial_guard.path())?;
    partial_guard.set_owned_inventory(partial_inv)?;
    partial_guard.persist_owned_inventory()?;
    let partial = partial_guard.keep_abandoned();
    assert!(freeze(slot, &store).is_err());
    fs::write(&object, b"corrupt")?;
    assert!(thaw(slot, &store).is_err());
    assert!(!partial.exists());
    assert_eq!(fs::read(&archive)?, manifest);
    assert_eq!(fs::read(target.join("a"))?, b"duplicate");
    assert!(!target.join("b").exists());
    fs::write(object, original)?;
    thaw(slot, &store)?;
    assert!(!archive.exists());
    fs::write(target.join("a"), b"changed")?;
    assert_eq!(fs::read(target.join("b"))?, b"duplicate");
    Ok(())
}

#[test]
fn corrupt_existing_object_prevents_freeze_commit() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path();
    let store = slot.join("objects");
    fs::create_dir(&store)?;
    fs::create_dir(slot.join("target"))?;
    let source = slot.join("target/file");
    fs::write(&source, b"data")?;
    fs::write(store.join(blob::digest(&source, 4)?), b"broken")?;
    assert!(freeze(slot, &store).is_err());
    assert!(!slot.join("archive.json").exists());
    assert_eq!(fs::read(source)?, b"data");
    Ok(())
}

#[test]
fn cleanup_restore_skips_preserved_sentinel_directory() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path();
    let owned_preserved = staging_dir(slot)?;
    let preserved = owned_preserved.path().to_owned();
    fs::write(preserved.join(PRESERVED_SENTINEL), b"preserved\n")?;
    fs::write(preserved.join("backup"), b"keep-me")?;
    let _ = owned_preserved.keep_abandoned();
    let unmarked = slot.join(format!("{STAGING}111111222222"));
    fs::create_dir(&unmarked)?;
    fs::write(unmarked.join("temp"), b"keep-unmarked")?;
    let mut owned_disposable = staging_dir(slot)?;
    fs::write(owned_disposable.path().join("temp"), b"remove-me")?;
    let disp_inv = crate::fs_util::snapshot_owned_tree(owned_disposable.path())?;
    owned_disposable.set_owned_inventory(disp_inv)?;
    owned_disposable.persist_owned_inventory()?;
    let disposable = owned_disposable.keep_abandoned();

    let owned_swapped = staging_dir(slot)?;
    let swapped = owned_swapped.path().to_owned();
    let _ = owned_swapped.keep_abandoned();
    let moved_orig = slot.join("orig-swapped");
    fs::rename(&swapped, &moved_orig)?;
    fs::create_dir(&swapped)?;
    fs::write(swapped.join("keep"), b"keep-swapped")?;

    cleanup_restore(slot)?;
    assert!(preserved.join("backup").exists());
    assert_eq!(fs::read(unmarked.join("temp"))?, b"keep-unmarked");
    assert!(!disposable.exists());
    assert_eq!(fs::read(swapped.join("keep"))?, b"keep-swapped");
    Ok(())
}

#[test]
fn cleanup_restore_preserves_interrupted_profile_and_root_backups() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path();
    let prof_backup = backup_staging_dir(slot)?;
    let prof_old = prof_backup.path().join("old/incremental");
    fs::create_dir_all(&prof_old)?;
    fs::write(prof_old.join("state.bin"), b"live-incremental")?;
    let prof_path = prof_backup.keep_abandoned();

    let root_backup = backup_staging_dir(slot)?;
    let orig_root = root_backup.path().join("orig-0");
    fs::write(&orig_root, b"live-root-file")?;
    let root_path = root_backup.keep_abandoned();

    cleanup_restore(slot)?;
    assert_eq!(
        fs::read(prof_path.join("old/incremental/state.bin"))?,
        b"live-incremental"
    );
    assert_eq!(fs::read(root_path.join("orig-0"))?, b"live-root-file");
    Ok(())
}

#[test]
fn root_bucket_rejects_nested_and_directory_entries() -> Result<()> {
    let nested = serde_json::json!({
        "version": 2,
        "buckets": {
            "_root": {
                "logical_bytes": 1,
                "entries": {
                    "subdir/evil": { "hash": "a".repeat(64), "size": 1, "mtime": { "secs": 0, "nanos": 0 }, "mode": 420 }
                }
            }
        }
    });
    assert!(SlotArchive::from_bytes(&serde_json::to_vec(&nested)?).is_err());

    let dir_entry = serde_json::json!({
        "version": 2,
        "buckets": {
            "_root": {
                "logical_bytes": 0,
                "entries": {
                    "subdir": { "hash": "", "size": 0, "mtime": { "secs": 0, "nanos": 0 }, "mode": 493 }
                }
            }
        }
    });
    assert!(SlotArchive::from_bytes(&serde_json::to_vec(&dir_entry)?).is_err());

    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let outside = temp.path().join("outside");
    fs::create_dir_all(slot.join("target"))?;
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(&outside)?;
    let link = slot.join("target").join("subdir");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &link)?;
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&outside)
            .status()?;
        assert!(status.success());
    }
    fs::write(slot.join("archive.json"), serde_json::to_vec(&nested)?)?;
    assert!(thaw_slot(&slot, &objects, &RestoreFilter::All).is_err());
    assert!(!outside.join("evil").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_fallback_returns_moved_verify_failed_when_unlink_and_cleanup_both_fail() -> Result<()> {
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            set_force_atomic_rename_unsupported(self.0);
        }
    }
    let _g = Guard(set_force_atomic_rename_unsupported(true));
    let temp = tempfile::tempdir()?;
    let src = temp.path().join("src.bin");
    let dst = temp.path().join("dst.bin");
    fs::write(&src, b"payload")?;
    let f = crate::fs_util::open_regular_read(&src)?;
    let id = scan::identity_from_file(&src, &f)?;
    drop(f);
    let src_parent = crate::fs_util::open_dir_fd_at(
        None,
        &crate::fs_util::path_to_cstring(temp.path())?,
        &crate::fs_util::dir_identity(temp.path())?,
        temp.path(),
    )?;
    let dst_parent = crate::fs_util::open_dir_fd_at(
        None,
        &crate::fs_util::path_to_cstring(temp.path())?,
        &crate::fs_util::dir_identity(temp.path())?,
        temp.path(),
    )?;
    let src_c = crate::fs_util::os_str_to_cstring(std::ffi::OsStr::new("src.bin"))?;
    let dst_c = crate::fs_util::os_str_to_cstring(std::ffi::OsStr::new("dst.bin"))?;
    set_fail_fallback_src_unlink_and_dst_cleanup_on(dst.clone());
    let res = publish_entry_noclobber_at_unix_outcome(
        UnixDirEntry {
            parent: &src_parent,
            name: &src_c,
            display: &src,
        },
        UnixDirEntry {
            parent: &dst_parent,
            name: &dst_c,
            display: &dst,
        },
        &id,
        false,
        true,
    );
    assert!(matches!(res, Err(CheckedMoveError::MovedVerifyFailed(_))));
    assert_eq!(fs::read(&dst)?, b"payload");
    assert_eq!(fs::read(&src)?, b"payload");
    Ok(())
}

#[test]
fn slot_archive_read_rejects_oversized_symlink_and_fifo() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let oversize = temp.path().join("oversize");
    fs::create_dir(&oversize)?;
    let f = fs::File::create(oversize.join("archive.json"))?;
    f.set_len((64 << 20) + 1)?;
    drop(f);
    assert!(SlotArchive::read(&oversize).is_err());

    #[cfg(unix)]
    {
        let real_slot = temp.path().join("real");
        fs::create_dir(&real_slot)?;
        let real_manifest = real_slot.join("archive.json");
        fs::write(&real_manifest, r#"{"version":2,"buckets":{}}"#)?;
        let sym_slot = temp.path().join("sym");
        fs::create_dir(&sym_slot)?;
        std::os::unix::fs::symlink(&real_manifest, sym_slot.join("archive.json"))?;
        assert!(SlotArchive::read(&sym_slot).is_err());

        let fifo_slot = temp.path().join("fifo");
        fs::create_dir(&fifo_slot)?;
        let fifo_path = fifo_slot.join("archive.json");
        let fifo_c = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(
            fifo_path.as_os_str(),
        ))?;
        // SAFETY: fifo_c is a valid NUL-terminated path for mkfifo.
        let rc = unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) };
        assert_eq!(rc, 0);
        assert!(SlotArchive::read(&fifo_slot).is_err());
    }
    Ok(())
}

#[test]
fn reject_non_local_archive_paths() {
    for name in [
        "", "../bad", "/root", "a/../bad", "a//b", "x:y", "a\\b", "a/.. ",
    ] {
        assert!(relative(name).is_err());
    }
}

#[test]
fn round_trip_keeps_time_and_isolates_writes() -> Result<()> {
    let root = tempfile::tempdir()?;
    let store = root.path().join("objects");
    fs::create_dir(&store)?;
    let mut slots = vec![];
    for n in ["a", "b"] {
        let slot = root.path().join(n);
        fs::create_dir_all(slot.join("target/debug/empty"))?;
        let data = slot.join("target/debug/file");
        fs::write(&data, vec![7; 65536])?;
        let time = data.metadata()?.modified()?;
        freeze(&slot, &store)?;
        assert!(!data.exists());
        slots.push((slot, data, time));
    }
    assert_eq!(fs::read_dir(&store)?.count(), 1);
    for (slot, data, time) in slots {
        thaw(&slot, &store)?;
        assert!(slot.join("target/debug/empty").is_dir());
        assert_eq!(data.metadata()?.modified()?, time);
        assert_eq!(fs::read(&data)?, vec![7; 65536]);
        fs::write(data, "modified")?;
    }
    Ok(())
}

#[test]
fn profile_partitioned_thaw_keeps_other_profiles_packed() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::create_dir_all(slot.join("target/release/deps"))?;
    fs::create_dir_all(slot.join("target/doc"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
    fs::write(slot.join("target/release/deps/b.rlib"), vec![2u8; 4096])?;
    fs::write(slot.join("target/doc/index.html"), b"docs")?;

    let stats = freeze_slot(&slot, &objects)?;
    assert_eq!(stats.buckets_packed, 3);
    assert!(!slot.join("target").exists());

    let filter = RestoreFilter::Profiles {
        profile: Some("debug".to_owned()),
        target_triples: Vec::new(),
        include_doc: false,
        include_incremental: true,
        include_debuginfo: true,
        include_host_for_targets: true,
    };
    let restored = thaw_slot(&slot, &objects, &filter)?;
    assert_eq!(restored, vec!["debug"]);
    assert!(slot.join("target/debug/deps/a.rlib").is_file());
    assert!(!slot.join("target/release").exists());
    assert!(!slot.join("target/doc").exists());

    let remaining = SlotArchive::read(&slot)?;
    assert_eq!(remaining.profile_names(), vec!["doc", "release"]);
    Ok(())
}

#[test]
fn differential_repack_uses_index_for_unchanged_objects() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    let unchanged = slot.join("target/debug/deps/a.rlib");
    let modified = slot.join("target/debug/deps/b.rlib");
    fs::write(&unchanged, vec![3u8; 4096])?;
    fs::write(&modified, vec![4u8; 4096])?;
    let old_time = SystemTime::now() - Duration::from_secs(10);
    fs::File::options()
        .write(true)
        .open(&unchanged)?
        .set_modified(old_time)?;
    fs::File::options()
        .write(true)
        .open(&modified)?
        .set_modified(old_time)?;

    let first = freeze_slot(&slot, &objects)?;
    assert_eq!(first.index_hits, 0);
    assert_eq!(first.hashed_files, 2);

    thaw_slot(&slot, &objects, &RestoreFilter::All)?;
    let mut index = HashIndex::load(&slot);
    index.saved_at = SystemTime::now().duration_since(UNIX_EPOCH)?;
    index.save(&slot);

    let second = freeze_slot(&slot, &objects)?;
    assert_eq!(second.index_hits, 2);
    assert_eq!(second.hashed_files, 0);

    thaw_slot(&slot, &objects, &RestoreFilter::All)?;
    fs::write(&modified, vec![5u8; 4096])?;
    fs::File::options()
        .write(true)
        .open(&modified)?
        .set_modified(old_time)?;
    let third = freeze_slot(&slot, &objects)?;
    assert_eq!(third.index_hits, 1);
    assert_eq!(third.hashed_files, 1);
    thaw_slot(&slot, &objects, &RestoreFilter::All)?;
    assert_eq!(fs::read(&modified)?, vec![5u8; 4096]);
    Ok(())
}

#[test]
fn thaw_slot_failure_in_second_bucket_leaves_target_untouched() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::create_dir_all(slot.join("target/release/deps"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
    fs::write(slot.join("target/release/deps/b.rlib"), vec![2u8; 4096])?;
    freeze_slot(&slot, &objects)?;

    let manifest = SlotArchive::read(&slot)?;
    let release_hash = manifest.buckets["release"].entries["deps/b.rlib"]
        .hash
        .clone();
    fs::write(objects.join(release_hash), b"corrupt")?;
    let archive_before = fs::read(slot.join("archive.json"))?;

    assert!(thaw_slot(&slot, &objects, &RestoreFilter::All).is_err());
    assert!(!slot.join("target/debug").exists());
    assert!(!slot.join("target/release").exists());
    assert_eq!(fs::read(slot.join("archive.json"))?, archive_before);
    Ok(())
}

#[test]
fn cold_only_pack_splits_incremental_and_keeps_deps_hot() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::create_dir_all(slot.join("target/debug/incremental"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
    fs::write(slot.join("target/debug/incremental/state"), vec![2u8; 4096])?;

    let stats = freeze_slot_filtered(&slot, &objects, true)?;
    assert_eq!(stats.buckets_packed, 1);
    assert!(slot.join("target/debug/deps/a.rlib").is_file());
    assert!(!slot.join("target/debug/incremental").exists());
    let archive = SlotArchive::read(&slot)?;
    assert_eq!(archive.profile_names(), vec!["debug@incremental"]);
    Ok(())
}

#[test]
fn thaw_slot_publishes_parent_profile_before_incremental_bucket() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::create_dir_all(slot.join("target/debug/incremental"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![3u8; 4096])?;
    fs::write(slot.join("target/debug/incremental/state"), vec![4u8; 4096])?;

    freeze_slot_filtered(&slot, &objects, false)?;
    let archive = SlotArchive::read(&slot)?;
    assert_eq!(archive.profile_names(), vec!["debug"]);
    assert!(archive.buckets.contains_key("debug@incremental"));
    assert!(archive.buckets.contains_key("debug"));

    let filter = RestoreFilter::Profiles {
        profile: Some("debug".to_owned()),
        target_triples: Vec::new(),
        include_doc: false,
        include_incremental: true,
        include_debuginfo: true,
        include_host_for_targets: true,
    };
    let restored = thaw_slot(&slot, &objects, &filter)?;
    assert_eq!(restored, vec!["debug", "debug@incremental"]);
    assert!(slot.join("target/debug/deps/a.rlib").is_file());
    assert!(slot.join("target/debug/incremental/state").is_file());
    Ok(())
}

#[test]
fn cold_size_counts_only_incremental_and_doc_buckets() -> Result<()> {
    let root = tempfile::tempdir()?;
    let target = root.path().join("target");
    assert_eq!(cold_size(&target, None)?, 0);
    fs::create_dir_all(target.join("debug/deps"))?;
    fs::create_dir_all(target.join("debug/incremental"))?;
    fs::create_dir_all(target.join("doc"))?;
    fs::write(target.join("debug/deps/a.rlib"), vec![1u8; 4096])?;
    fs::write(target.join("debug/incremental/state"), vec![2u8; 1024])?;
    fs::write(target.join("doc/index.html"), vec![3u8; 512])?;
    assert_eq!(cold_size(&target, None)?, 1536);

    let triple_inc = target.join("custom-triple/custom/incremental");
    fs::create_dir_all(&triple_inc)?;
    fs::write(triple_inc.join("s"), vec![4u8; 256])?;
    let mut known = BTreeMap::new();
    known.insert(
        "custom-triple/custom".to_owned(),
        BucketManifest {
            logical_bytes: 0,
            entries: Archive::new(),
        },
    );
    assert_eq!(cold_size(&target, Some(&known))?, 1792);
    Ok(())
}

#[test]
fn freeze_slot_replaces_existing_archived_bucket_and_reports_old_hashes() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::create_dir_all(slot.join("target/debug/incremental"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
    fs::write(slot.join("target/debug/incremental/state"), vec![2u8; 4096])?;
    freeze_slot_filtered(&slot, &objects, false)?;

    let old_hash = SlotArchive::read(&slot)?.buckets["debug@incremental"].entries["state"]
        .hash
        .clone();
    fs::create_dir_all(slot.join("target/debug/incremental"))?;
    fs::write(slot.join("target/debug/incremental/state"), vec![9u8; 4096])?;

    let stats = freeze_slot_filtered(&slot, &objects, false)?;
    assert!(stats.replaced_hashes.contains(&old_hash));
    let updated = SlotArchive::read(&slot)?;
    assert_ne!(
        updated.buckets["debug@incremental"].entries["state"].hash,
        old_hash
    );

    let debug_before = updated.buckets["debug"].entries["deps/a.rlib"].hash.clone();
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::write(slot.join("target/debug/deps/partial.rlib"), vec![3u8; 1024])?;
    assert!(freeze_slot_filtered(&slot, &objects, false).is_err());
    assert_eq!(
        SlotArchive::read(&slot)?.buckets["debug"].entries["deps/a.rlib"].hash,
        debug_before
    );
    Ok(())
}

#[test]
fn discover_live_buckets_recognizes_triple_doc_and_custom_profiles() -> Result<()> {
    let root = tempfile::tempdir()?;
    let target = root.path().join("target");
    fs::create_dir_all(target.join("x86_64-unknown-linux-gnu/doc"))?;
    fs::create_dir_all(target.join("custom-prof/deps"))?;
    let buckets = discover_live_buckets(&target)?;
    let names: Vec<&str> = buckets.iter().map(|(n, _, _)| n.as_str()).collect();
    assert_eq!(names, vec!["custom-prof", "x86_64-unknown-linux-gnu/doc"]);
    Ok(())
}

#[test]
fn thaw_slot_preserves_live_incremental_when_restoring_parent_bucket() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![5u8; 2048])?;
    freeze_slot_filtered(&slot, &objects, false)?;

    fs::create_dir_all(slot.join("target/debug/incremental"))?;
    fs::write(slot.join("target/debug/incremental/keep"), b"live")?;
    let filter = RestoreFilter::Profiles {
        profile: Some("debug".to_owned()),
        target_triples: Vec::new(),
        include_doc: false,
        include_incremental: true,
        include_debuginfo: true,
        include_host_for_targets: true,
    };
    thaw_slot(&slot, &objects, &filter)?;
    assert!(slot.join("target/debug/deps/a.rlib").is_file());
    assert_eq!(
        fs::read(slot.join("target/debug/incremental/keep"))?,
        b"live"
    );
    Ok(())
}

#[test]
fn freeze_and_thaw_round_trip_unknown_layout_opaquely() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    let debug_rel = "v3-units/pkg/blob.bin";
    let release_rel = "v3-units/pkg/blob.bin";
    let debug_bytes: Vec<u8> = (0u32..4096)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let release_bytes: Vec<u8> = (0u32..3072)
        .map(|i| u8::try_from((i * 7 + 3) % 251).unwrap())
        .collect();

    let debug_file = slot.join("target/debug").join(debug_rel);
    let release_file = slot
        .join("target/x86_64-unknown-linux-gnu/release")
        .join(release_rel);
    fs::create_dir_all(debug_file.parent().unwrap())?;
    fs::create_dir_all(release_file.parent().unwrap())?;
    fs::write(&debug_file, &debug_bytes)?;
    fs::write(&release_file, &release_bytes)?;

    let stats = freeze_slot_filtered(&slot, &objects, false)?;
    assert_eq!(stats.buckets_packed, 2);
    assert!(!debug_file.exists());
    assert!(!release_file.exists());

    let release_filter = RestoreFilter::Profiles {
        profile: Some("release".to_owned()),
        target_triples: vec!["x86_64-unknown-linux-gnu".to_owned()],
        include_doc: false,
        include_incremental: false,
        include_debuginfo: true,
        include_host_for_targets: true,
    };
    thaw_slot(&slot, &objects, &release_filter)?;
    assert_eq!(fs::read(&release_file)?, release_bytes);
    assert!(!debug_file.exists());

    let debug_filter = RestoreFilter::Profiles {
        profile: Some("debug".to_owned()),
        target_triples: Vec::new(),
        include_doc: false,
        include_incremental: false,
        include_debuginfo: true,
        include_host_for_targets: true,
    };
    thaw_slot(&slot, &objects, &debug_filter)?;
    assert_eq!(fs::read(&debug_file)?, debug_bytes);
    Ok(())
}

#[test]
fn thaw_slot_restores_multiple_buckets_in_one_batch() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    let dep_file = slot.join("target/debug/deps/libdemo.rlib");
    let inc_file = slot.join("target/debug/incremental/demo/s-1.bin");
    fs::create_dir_all(dep_file.parent().unwrap())?;
    fs::create_dir_all(inc_file.parent().unwrap())?;
    let dep_bytes = vec![7u8; 4096];
    let inc_bytes = vec![3u8; 2048];
    fs::write(&dep_file, &dep_bytes)?;
    fs::write(&inc_file, &inc_bytes)?;

    freeze_slot_filtered(&slot, &objects, false)?;
    assert!(!dep_file.exists());
    assert!(!inc_file.exists());

    let filter = RestoreFilter::Profiles {
        profile: Some("debug".to_owned()),
        target_triples: Vec::new(),
        include_doc: false,
        include_incremental: true,
        include_debuginfo: true,
        include_host_for_targets: true,
    };
    let restored = thaw_slot(&slot, &objects, &filter)?;
    assert_eq!(restored, vec!["debug", "debug@incremental"]);
    assert_eq!(fs::read(&dep_file)?, dep_bytes);
    assert_eq!(fs::read(&inc_file)?, inc_bytes);

    let (logical, disk) = size_pair(&slot.join("target"))?;
    assert_eq!(logical, (dep_bytes.len() + inc_bytes.len()) as u64);
    assert!(disk <= logical);
    Ok(())
}

#[test]
fn debuginfo_bucket_splits_skips_on_check_and_merges_on_build() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    let dep_file = slot.join("target/debug/deps/libdemo.rlib");
    let pdb_file = slot.join("target/debug/deps/demo.pdb");
    let dsym_file = slot.join("target/debug/deps/demo.dSYM/Contents/Info.plist");
    fs::create_dir_all(dep_file.parent().unwrap())?;
    fs::create_dir_all(dsym_file.parent().unwrap())?;
    let dep_bytes = vec![1u8; 4096];
    let pdb_bytes = vec![2u8; 4096];
    let dsym_bytes = b"plist".to_vec();
    fs::write(&dep_file, &dep_bytes)?;
    fs::write(&pdb_file, &pdb_bytes)?;
    fs::write(&dsym_file, &dsym_bytes)?;

    freeze_slot_filtered(&slot, &objects, false)?;
    let archive = SlotArchive::read(&slot)?;
    assert!(archive.buckets.contains_key("debug"));
    assert!(archive.buckets.contains_key("debug@debuginfo"));
    assert_eq!(archive.profile_names(), vec!["debug"]);
    assert!(!dep_file.exists());
    assert!(!pdb_file.exists());
    assert!(!dsym_file.exists());

    let check_filter = RestoreFilter::Profiles {
        profile: Some("debug".to_owned()),
        target_triples: Vec::new(),
        include_doc: false,
        include_incremental: true,
        include_debuginfo: false,
        include_host_for_targets: true,
    };
    let restored_check = thaw_slot(&slot, &objects, &check_filter)?;
    assert_eq!(restored_check, vec!["debug"]);
    assert_eq!(fs::read(&dep_file)?, dep_bytes);
    assert!(!pdb_file.exists());
    assert!(!dsym_file.exists());
    assert_eq!(
        SlotArchive::read(&slot)?.profile_names(),
        vec!["debug@debuginfo"]
    );

    let build_filter = RestoreFilter::Profiles {
        profile: Some("debug".to_owned()),
        target_triples: Vec::new(),
        include_doc: false,
        include_incremental: true,
        include_debuginfo: true,
        include_host_for_targets: true,
    };
    let restored_build = thaw_slot(&slot, &objects, &build_filter)?;
    assert_eq!(restored_build, vec!["debug@debuginfo"]);
    assert_eq!(fs::read(&dep_file)?, dep_bytes);
    assert_eq!(fs::read(&pdb_file)?, pdb_bytes);
    assert_eq!(fs::read(&dsym_file)?, dsym_bytes);
    assert!(!slot.join("archive.json").exists());

    let old_pdb_hash = archive.buckets["debug@debuginfo"].entries["deps/demo.pdb"]
        .hash
        .clone();
    fs::write(&pdb_file, vec![9u8; 4096])?;
    freeze_slot_filtered(&slot, &objects, false)?;
    let repacked = SlotArchive::read(&slot)?;
    assert_ne!(
        repacked.buckets["debug@debuginfo"].entries["deps/demo.pdb"].hash,
        old_pdb_hash
    );
    assert!(!is_debuginfo_rel_path(
        "build/demo/0123456789abcdef/out/build_script_build-0123456789abcdef.pdb"
    ));
    assert!(!is_debuginfo_rel_path(
        "build/demo/0123456789abcdef/out/build-script-build.dSYM/Contents/Info.plist"
    ));
    assert!(is_debuginfo_rel_path(
        "build/demo/0123456789abcdef/out/demo.pdb"
    ));
    Ok(())
}

#[test]
fn debuginfo_repack_preserves_untouched_drops_rebuilt_and_thaw_keeps_live_pdb() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let new_time = UNIX_EPOCH + Duration::from_secs(1_700_000_100);

    let keep_rlib = slot.join("target/debug/deps/libkeep-1111111111111111.rlib");
    let keep_pdb = slot.join("target/debug/deps/keep-1111111111111111.pdb");
    let rebuilt_rlib = slot.join("target/debug/deps/librebuilt-2222222222222222.rlib");
    let rebuilt_pdb = slot.join("target/debug/deps/rebuilt-2222222222222222.pdb");
    fs::create_dir_all(keep_rlib.parent().unwrap())?;
    for (p, data) in [
        (&keep_rlib, b"keep-rlib".as_slice()),
        (&keep_pdb, b"keep-pdb".as_slice()),
        (&rebuilt_rlib, b"rebuilt-rlib-v1".as_slice()),
        (&rebuilt_pdb, b"rebuilt-pdb-v1".as_slice()),
    ] {
        fs::write(p, data)?;
        fs::File::options()
            .write(true)
            .open(p)?
            .set_modified(old_time)?;
    }

    freeze_slot_filtered(&slot, &objects, false)?;
    let check_filter = RestoreFilter::Profiles {
        profile: Some("debug".to_owned()),
        target_triples: Vec::new(),
        include_doc: false,
        include_incremental: true,
        include_debuginfo: false,
        include_host_for_targets: true,
    };
    thaw_slot(&slot, &objects, &check_filter)?;
    fs::write(&rebuilt_rlib, b"rebuilt-rlib-v2")?;
    fs::File::options()
        .write(true)
        .open(&rebuilt_rlib)?
        .set_modified(new_time)?;

    freeze_slot_filtered(&slot, &objects, false)?;
    let repacked = SlotArchive::read(&slot)?;
    let dbg_entries = &repacked.buckets["debug@debuginfo"].entries;
    assert!(dbg_entries.contains_key("deps/keep-1111111111111111.pdb"));
    assert!(!dbg_entries.contains_key("deps/rebuilt-2222222222222222.pdb"));

    thaw_slot(&slot, &objects, &check_filter)?;
    fs::write(&keep_pdb, b"fresh-live-pdb")?;
    thaw_slot(&slot, &objects, &RestoreFilter::All)?;
    assert_eq!(fs::read(&keep_pdb)?, b"fresh-live-pdb");
    Ok(())
}

#[test]
fn parallel_with_init_handles_zero_jobs_and_fails_fast() -> Result<()> {
    let mut items = vec![1, 2, 3, 4];
    parallel_with_init(
        &mut items,
        0,
        || Ok(10),
        |bias, x| {
            *x += *bias;
            Ok(())
        },
    )?;
    assert_eq!(items, vec![11, 12, 13, 14]);

    let mut fail_items: Vec<i32> = (0..16).collect();
    let res = parallel_with_init(
        &mut fail_items,
        4,
        || Ok(()),
        |(), x| {
            if *x == 0 {
                anyhow::bail!("boom");
            }
            Ok(())
        },
    );
    assert!(res.is_err());
    Ok(())
}

#[test]
fn debuginfo_repack_keeps_pdb_when_only_fingerprint_or_rmeta_is_newer() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let new_time = UNIX_EPOCH + Duration::from_secs(1_700_000_100);

    let rlib = slot.join("target/debug/deps/libkeep-1111111111111111.rlib");
    let rmeta = slot.join("target/debug/deps/libkeep-1111111111111111.rmeta");
    let fp = slot.join("target/debug/.fingerprint/keep-1111111111111111/lib-keep");
    let pdb = slot.join("target/debug/deps/keep-1111111111111111.pdb");
    fs::create_dir_all(rlib.parent().unwrap())?;
    fs::create_dir_all(fp.parent().unwrap())?;
    for (p, data) in [
        (&rlib, b"keep-rlib".as_slice()),
        (&rmeta, b"keep-rmeta".as_slice()),
        (&fp, b"fp-v1".as_slice()),
        (&pdb, b"keep-pdb".as_slice()),
    ] {
        fs::write(p, data)?;
        fs::File::options()
            .write(true)
            .open(p)?
            .set_modified(old_time)?;
    }

    freeze_slot_filtered(&slot, &objects, false)?;
    let check_filter = RestoreFilter::Profiles {
        profile: Some("debug".to_owned()),
        target_triples: Vec::new(),
        include_doc: false,
        include_incremental: true,
        include_debuginfo: false,
        include_host_for_targets: true,
    };
    thaw_slot(&slot, &objects, &check_filter)?;
    fs::File::options()
        .write(true)
        .open(&rmeta)?
        .set_modified(new_time)?;
    fs::File::options()
        .write(true)
        .open(&fp)?
        .set_modified(new_time)?;

    freeze_slot_filtered(&slot, &objects, false)?;
    let repacked = SlotArchive::read(&slot)?;
    assert!(
        repacked.buckets["debug@debuginfo"]
            .entries
            .contains_key("deps/keep-1111111111111111.pdb")
    );

    thaw_slot(&slot, &objects, &RestoreFilter::All)?;
    let mut index = HashIndex::load(&slot);
    index.saved_at = SystemTime::now().duration_since(UNIX_EPOCH)?;
    index.save(&slot);
    let stats = freeze_slot_filtered(&slot, &objects, false)?;
    assert_eq!(stats.index_hits, 4);
    assert_eq!(stats.hashed_files, 0);
    Ok(())
}

#[test]
fn root_bucket_repack_merges_retained_entries_and_restores_all() -> Result<()> {
    let root = tempfile::tempdir()?;
    let slot = root.path().join("slot");
    let objects = root.path().join("objects");
    fs::create_dir_all(&objects)?;
    let rustc_info = slot.join("target/.rustc_info.json");
    let cache_tag = slot.join("target/CACHEDIR.TAG");
    let custom_file = slot.join("target/custom.txt");
    let dep_file = slot.join("target/debug/deps/libdemo.rlib");
    fs::create_dir_all(dep_file.parent().unwrap())?;
    fs::write(&rustc_info, br#"{"rustc_fingerprint":1}"#)?;
    fs::write(&cache_tag, b"tag-v1")?;
    fs::write(&custom_file, b"custom")?;
    fs::write(&dep_file, vec![7u8; 4096])?;

    freeze_slot_filtered(&slot, &objects, false)?;
    assert!(!rustc_info.exists());
    assert!(!cache_tag.exists());
    assert!(!custom_file.exists());
    assert!(!dep_file.exists());
    let before = SlotArchive::read(&slot)?;
    assert!(before.buckets.contains_key(ROOT_BUCKET));

    let deferred_trash = slot.join(format!("{STAGING}abcdef123456"));
    fs::create_dir(&deferred_trash)?;
    let cargo_lock = slot.join("target/.cargo-lock");
    fs::create_dir_all(slot.join("target"))?;
    fs::write(&cache_tag, b"tag-v2")?;
    fs::write(&cargo_lock, b"lock")?;

    freeze_slot_filtered(&slot, &objects, false)?;
    assert!(!cache_tag.exists());
    assert!(!cargo_lock.exists());
    assert!(deferred_trash.is_dir());
    let after = SlotArchive::read(&slot)?;
    let root_entries = &after.buckets[ROOT_BUCKET].entries;
    assert!(root_entries.contains_key(".rustc_info.json"));
    assert!(root_entries.contains_key("CACHEDIR.TAG"));
    assert!(root_entries.contains_key("custom.txt"));
    assert!(root_entries.contains_key(".cargo-lock"));

    fs::create_dir_all(slot.join("target"))?;
    fs::write(&custom_file, b"conflict")?;
    assert!(freeze_slot_filtered(&slot, &objects, false).is_err());
    fs::remove_file(&custom_file)?;

    thaw(&slot, &objects)?;
    assert_eq!(fs::read(&rustc_info)?, br#"{"rustc_fingerprint":1}"#);
    assert_eq!(fs::read(&cache_tag)?, b"tag-v2");
    assert_eq!(fs::read(&cargo_lock)?, b"lock");
    assert_eq!(fs::read(&custom_file)?, b"custom");
    assert_eq!(fs::read(&dep_file)?, vec![7u8; 4096]);
    Ok(())
}

#[test]
fn size_pair_tolerant_handles_missing_root_and_counts_files() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let missing = temp.path().join("does-not-exist");
    assert_eq!(size_pair_tolerant(&missing)?, (0, 0));
    assert!(!has_any_file(&missing)?);

    let empty = temp.path().join("empty");
    fs::create_dir_all(empty.join("nested"))?;
    assert!(!has_any_file(&empty)?);

    let data = empty.join("nested/file.bin");
    fs::write(&data, vec![1u8; 2048])?;
    assert!(has_any_file(&empty)?);
    let (logical, _disk) = size_pair_tolerant(&empty)?;
    assert_eq!(logical, 2048);
    Ok(())
}

#[test]
fn size_interruptible_and_freeze_stop_mid_scan_without_archive() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&objects)?;
    for i in 0..8 {
        fs::write(
            deps.join(format!("lib{i}.rlib")),
            vec![u8::try_from(i)?; 1024],
        )?;
    }

    let size_calls = std::sync::atomic::AtomicUsize::new(0);
    let stopped = size_interruptible(&slot.join("target"), &|| {
        size_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 3
    })?;
    assert_eq!(stopped, None);

    let freeze_calls = std::sync::atomic::AtomicUsize::new(0);
    let stats = freeze_slot_filtered_interruptible(&slot, &objects, false, &|| {
        freeze_calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) >= 3
    })?;
    assert!(stats.yielded);
    assert!(!slot.join("archive.json").exists());
    assert!(deps.is_dir());
    Ok(())
}

#[test]
fn discover_live_buckets_rejects_reserved_root_profile_dir() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let reserved = slot.join("target/_root");
    fs::create_dir_all(&reserved)?;
    fs::create_dir_all(&objects)?;
    fs::write(reserved.join("foo.txt"), b"data")?;

    assert!(discover_live_buckets(&slot.join("target")).is_err());
    assert!(freeze_slot_filtered(&slot, &objects, false).is_err());
    Ok(())
}

#[test]
fn freeze_external_buckets_fails_closed_when_objects_sync_fails() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let debug = temp.path().join("proj/target/debug");
    fs::create_dir_all(&slot)?;
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(debug.join("deps"))?;
    fs::write(debug.join("deps/liba.rlib"), vec![3u8; 1024])?;

    let _guard = crate::fs_util::fail_sync_dir_on(objects.clone());
    let err = freeze_external_buckets(
        &slot,
        &objects,
        vec![ExternalPackBucket {
            bucket: "debug".to_owned(),
            root: debug,
            subdirs: vec!["deps".to_owned()],
            v2_units: None,
        }],
    );
    assert!(err.is_err());
    assert!(!slot.join("archive.json").exists());
    Ok(())
}

#[test]
fn freeze_external_buckets_rejects_same_size_corrupt_raw_blob() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let debug = temp.path().join("proj/target/debug");
    fs::create_dir_all(&slot)?;
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(debug.join("deps"))?;
    let payload = b"healthy-adopt-payload";
    let src = debug.join("deps/liba.rlib");
    fs::write(&src, payload)?;
    let key = blob::digest(&src, payload.len() as u64)?;
    let mut corrupt_raw = b"DyRaw01\0".to_vec();
    corrupt_raw.extend_from_slice(b"corrupt-adopt-payload");
    assert_eq!(corrupt_raw.len(), 8 + payload.len());
    fs::write(objects.join(&key), corrupt_raw)?;

    let err = freeze_external_buckets(
        &slot,
        &objects,
        vec![ExternalPackBucket {
            bucket: "debug".to_owned(),
            root: debug,
            subdirs: vec!["deps".to_owned()],
            v2_units: None,
        }],
    );
    assert!(err.is_err());
    assert!(!slot.join("archive.json").exists());
    assert_eq!(fs::read(&src)?, payload);
    Ok(())
}

#[test]
fn publish_directory_durable_aborts_and_preserves_swapped_staging_on_retry() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store_base = temp.path().join("store-base");
    let store = crate::store::Store::open_at_base(store_base.clone())?;
    let mut staged = crate::store::slot_staging_dir(&store.slots)?;
    let staging = staged.path().to_owned();
    let expected_id = staged.dir_id();
    staged.disarm();
    let guard = crate::fs_util::DirRemoveOnDrop::new(staging.clone(), expected_id);
    let swap = temp.path().join("swap");
    let target = store.slots.join("target-slot");
    fs::create_dir(&swap)?;
    fs::write(staging.join("marker"), b"orig")?;
    fs::write(swap.join("marker"), b"swapped")?;
    let moved_orig = temp.path().join("moved-orig");
    let moved_orig_copy = moved_orig.clone();
    thaw::set_publish_dir_retry_hook(
        target.clone(),
        Box::new(move |src: &Path| {
            let _ = fs::rename(src, &moved_orig_copy);
            let _ = fs::rename(&swap, src);
        }),
    );
    assert!(thaw::publish_directory_durable(&staging, &target, &expected_id).is_err());
    assert!(!target.exists());
    drop(guard);
    drop(store);
    let _reopened = crate::store::Store::open_at_base(store_base)?;
    assert_eq!(fs::read(staging.join("marker"))?, b"swapped");
    assert_eq!(fs::read(moved_orig.join("marker"))?, b"orig");
    Ok(())
}

#[test]
fn freeze_external_buckets_rejects_missing_selected_subdir() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let debug = temp.path().join("target/debug");
    fs::create_dir_all(&slot)?;
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(&debug)?;
    let err = freeze_external_buckets(
        &slot,
        &objects,
        vec![ExternalPackBucket {
            bucket: "debug".to_owned(),
            root: debug,
            subdirs: vec!["deps".to_owned()],
            v2_units: None,
        }],
    );
    assert!(err.is_err());
    assert!(!slot.join("archive.json").exists());
    Ok(())
}

#[test]
fn freeze_external_buckets_rejects_partial_v2_unit_omission() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let debug = temp.path().join("target/debug");
    let unit1 = debug.join("build/pkg_a/0123456789abcdef");
    let unit2 = debug.join("build/pkg_b/fedcba9876543210");
    fs::create_dir_all(&slot)?;
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(unit1.join("out"))?;
    fs::create_dir_all(unit2.join("out"))?;
    fs::write(unit1.join("out/libpkg_a.rlib"), b"unit-one")?;
    fs::write(unit2.join("out/libpkg_b.rlib"), b"unit-two")?;
    let expected = BTreeSet::from([
        ("pkg_a".to_owned(), "0123456789abcdef".to_owned()),
        ("pkg_b".to_owned(), "fedcba9876543210".to_owned()),
    ]);
    let _fail = layout::fail_v2_units_read_dir_on(debug.join("build/pkg_b"));
    let err = freeze_external_buckets(
        &slot,
        &objects,
        vec![ExternalPackBucket {
            bucket: "debug".to_owned(),
            root: debug,
            subdirs: vec!["build".to_owned()],
            v2_units: Some(expected),
        }],
    );
    assert!(err.is_err());
    assert!(!slot.join("archive.json").exists());
    Ok(())
}

#[test]
fn thaw_interrupted_after_moving_live_incremental_preserves_it_across_cleanup() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&objects)?;
    fs::write(deps.join("liba.rlib"), vec![0x11u8; 512])?;
    freeze(&slot, &objects)?;
    let inc = slot.join("target/debug/incremental");
    fs::create_dir_all(&inc)?;
    fs::write(inc.join("state.bin"), b"only-live-incremental")?;
    let _guard = set_fail_after_restore_inc_move(true);
    let res = thaw_slot(
        &slot,
        &objects,
        &RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: false,
            include_debuginfo: false,
            include_host_for_targets: false,
        },
    );
    let _ = set_fail_after_restore_inc_move(false);
    assert!(res.is_err());
    cleanup_restore(&slot)?;
    let mut found_inc = false;
    for entry in fs::read_dir(&slot)? {
        let entry = entry?;
        let candidate = entry.path().join("incremental/state.bin");
        if candidate.is_file() {
            assert_eq!(fs::read(&candidate)?, b"only-live-incremental");
            found_inc = true;
        }
    }
    assert!(found_inc);
    Ok(())
}

#[test]
fn freeze_rejects_unarchived_file_created_before_pre_move_snapshot() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let debug = slot.join("target/debug");
    let deps = debug.join("deps");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&objects)?;
    fs::write(deps.join("liba.rlib"), vec![0x22u8; 512])?;
    let late = deps.join("unarchived.rlib");
    let late_copy = late.clone();
    BEFORE_FREEZE_PRE_MOVE_SNAP_HOOK.with(|cell| {
        *cell.borrow_mut() = Some((
            debug.clone(),
            Box::new(move |_| {
                let _ = fs::write(&late_copy, b"do-not-delete-unarchived");
            }),
        ));
    });
    assert!(freeze_slot(&slot, &objects).is_err());
    assert_eq!(fs::read(&late)?, b"do-not-delete-unarchived");
    assert!(!slot.join("archive.json").exists());
    Ok(())
}

#[test]
fn freeze_empty_bucket_preserves_concurrently_created_file() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let debug = slot.join("target/debug");
    fs::create_dir_all(&debug)?;
    fs::create_dir_all(&objects)?;
    let late = debug.join("late.bin");
    let late_copy = late.clone();
    BEFORE_EMPTY_BUCKET_REMOVE_HOOK.with(|cell| {
        *cell.borrow_mut() = Some((
            debug.clone(),
            Box::new(move |_| {
                let _ = fs::write(&late_copy, b"keep-late-in-empty-bucket");
            }),
        ));
    });
    assert!(freeze_slot(&slot, &objects).is_err());
    assert_eq!(fs::read(&late)?, b"keep-late-in-empty-bucket");
    Ok(())
}

#[test]
fn freeze_preserves_archive_and_moved_bucket_on_post_move_verify_failure() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&objects)?;
    fs::write(deps.join("liba.rlib"), vec![0x33u8; 512])?;
    FAIL_FREEZE_POST_MOVE_VERIFY_ONCE.with(|c| c.set(true));
    let res = freeze_slot(&slot, &objects);
    let _ = FAIL_FREEZE_POST_MOVE_VERIFY_ONCE.with(|c| c.replace(false));
    assert!(res.is_err());
    assert!(slot.join("archive.json").is_file());
    cleanup_restore(&slot)?;
    let mut found_moved = false;
    for entry in fs::read_dir(&slot)? {
        let entry = entry?;
        let candidate = entry.path().join("bucket/deps/liba.rlib");
        if candidate.is_file() {
            assert_eq!(fs::read(&candidate)?, vec![0x33u8; 512]);
            found_moved = true;
        }
    }
    assert!(found_moved);
    Ok(())
}

#[test]
fn restore_staging_rejects_mismatched_root_id_tampered_sha_missing_file_extra_dir_and_broken_hardlink()
-> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let other_dir = temp.path().join("other");
    fs::create_dir_all(&slot)?;
    fs::create_dir_all(&objects)?;
    fs::create_dir_all(&other_dir)?;
    let mut tmp = staging_dir(&slot)?;
    let other_inv = crate::fs_util::snapshot_owned_tree(&other_dir)?;
    assert!(tmp.set_owned_inventory(other_inv).is_err());

    fs::create_dir_all(tmp.path().join("deps"))?;
    let file_a = tmp.path().join("deps/liba.rlib");
    let file_b = tmp.path().join("deps/libb.rlib");
    fs::write(&file_a, b"alpha")?;
    let good_hash = crate::fs_util::hash_stable_regular_file(&file_a)?.3;
    let entry_a = Entry {
        link: None,
        hash: good_hash.clone(),
        size: 5,
        mtime: Duration::from_secs(1),
        #[cfg(unix)]
        mode: 0o644,
    };
    let manifest_one = BucketManifest {
        logical_bytes: 5,
        entries: BTreeMap::from([("deps/liba.rlib".to_owned(), entry_a.clone())]),
    };
    verify_staged_bucket_against_manifest(&mut tmp, &manifest_one)?;

    // Tampered SHA
    fs::write(&file_a, b"wrong")?;
    assert!(verify_staged_bucket_against_manifest(&mut tmp, &manifest_one).is_err());
    fs::write(&file_a, b"alpha")?;

    // Missing file
    let manifest_missing = BucketManifest {
        logical_bytes: 10,
        entries: BTreeMap::from([
            ("deps/liba.rlib".to_owned(), entry_a.clone()),
            ("deps/missing.rlib".to_owned(), entry_a.clone()),
        ]),
    };
    assert!(verify_staged_bucket_against_manifest(&mut tmp, &manifest_missing).is_err());

    // Extra directory
    fs::create_dir(tmp.path().join("extra"))?;
    assert!(verify_staged_bucket_against_manifest(&mut tmp, &manifest_one).is_err());
    fs::remove_dir(tmp.path().join("extra"))?;

    // Broken hardlink (separate copy instead of hardlink)
    fs::write(&file_b, b"alpha")?;
    let manifest_link = BucketManifest {
        logical_bytes: 5,
        entries: BTreeMap::from([
            ("deps/liba.rlib".to_owned(), entry_a.clone()),
            (
                "deps/libb.rlib".to_owned(),
                Entry {
                    link: Some("deps/liba.rlib".to_owned()),
                    ..entry_a
                },
            ),
        ]),
    };
    assert!(verify_staged_bucket_against_manifest(&mut tmp, &manifest_link).is_err());
    fs::remove_file(&file_b)?;
    fs::hard_link(&file_a, &file_b)?;
    verify_staged_bucket_against_manifest(&mut tmp, &manifest_link)?;
    Ok(())
}

#[test]
fn freeze_interrupted_after_move_preserves_unarchived_file_across_cleanup() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let debug = slot.join("target/debug");
    let deps = debug.join("deps");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&objects)?;
    fs::write(deps.join("liba.rlib"), vec![0x41u8; 512])?;
    let late = deps.join("unarchived.rlib");
    let late_copy = late.clone();
    BEFORE_FREEZE_MOVE_HOOK.with(|cell| {
        *cell.borrow_mut() = Some((
            debug.clone(),
            Box::new(move |_| {
                let _ = fs::write(&late_copy, b"survive-interruption");
            }),
        ));
    });
    FAIL_AFTER_FREEZE_MOVE_ONCE.with(|c| c.set(true));
    let res = freeze_slot(&slot, &objects);
    let _ = FAIL_AFTER_FREEZE_MOVE_ONCE.with(|c| c.replace(false));
    assert!(res.is_err());
    cleanup_restore(&slot)?;
    let mut found = false;
    for entry in fs::read_dir(&slot)? {
        let entry = entry?;
        let candidate = entry.path().join("bucket/deps/unarchived.rlib");
        if candidate.is_file() {
            assert_eq!(fs::read(&candidate)?, b"survive-interruption");
            found = true;
        }
    }
    assert!(found);
    Ok(())
}
#[test]
fn freeze_preserves_unarchived_file_added_between_snapshot_and_move() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let debug = slot.join("target/debug");
    let deps = debug.join("deps");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&objects)?;
    fs::write(deps.join("liba.rlib"), vec![0x42u8; 512])?;
    let late = deps.join("late-between-snap-and-move.rlib");
    let late_copy = late.clone();
    BEFORE_FREEZE_MOVE_HOOK.with(|cell| {
        *cell.borrow_mut() = Some((
            debug.clone(),
            Box::new(move |_| {
                let _ = fs::write(&late_copy, b"survive-late-write");
            }),
        ));
    });
    let _ = freeze_slot(&slot, &objects)?;
    cleanup_restore(&slot)?;
    let mut found = false;
    for entry in fs::read_dir(&slot)? {
        let entry = entry?;
        let candidate = entry
            .path()
            .join("bucket/deps/late-between-snap-and-move.rlib");
        if candidate.is_file() {
            assert_eq!(fs::read(&candidate)?, b"survive-late-write");
            found = true;
        }
    }
    assert!(found);
    Ok(())
}
#[test]
fn thaw_rejects_staged_file_modified_after_initial_validation_and_preserves_backup_and_archive()
-> Result<()> {
    // Profile bucket case: rollback succeeds cleanly and restores previous live tree.
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&objects)?;
    fs::write(deps.join("liba.rlib"), b"archived-good")?;
    freeze_slot(&slot, &objects)?;
    let live_deps = slot.join("target/debug/deps");
    fs::create_dir_all(&live_deps)?;
    fs::write(live_deps.join("liba.rlib"), b"previous-live")?;
    set_before_restore_publish_hook(
        "debug".to_owned(),
        Box::new(|staging| {
            let _ = fs::write(staging.join("deps/liba.rlib"), b"tampered-bad!");
        }),
    );
    let res = thaw_slot(&slot, &objects, &RestoreFilter::All);
    assert!(res.is_err());
    assert!(slot.join("archive.json").is_file());
    assert!(!slot.join(crate::store::RESTORE_PENDING_FILE).exists());
    assert_eq!(fs::read(live_deps.join("liba.rlib"))?, b"previous-live");
    cleanup_restore(&slot)?;
    let mut found_rejected = false;
    for entry in fs::read_dir(&slot)? {
        let entry = entry?;
        let candidate = entry.path().join("rejected/deps/liba.rlib");
        if candidate.is_file() {
            assert_eq!(fs::read(&candidate)?, b"tampered-bad!");
            found_rejected = true;
        }
    }
    assert!(found_rejected);

    // Profile bucket case: rollback failure quarantines slot and blocks seeding from it.
    let temp_q = tempfile::tempdir()?;
    let store_dir = temp_q.path().join("store");
    fs::create_dir_all(&store_dir)?;
    let store = crate::store::Store::temp_at(store_dir)?;
    let lock_path = temp_q.path().join("Cargo.lock");
    fs::write(
        &lock_path,
        "version = 3\n\n[[package]]\nname = \"ext_dep\"\nversion = \"1.0.0\"\n",
    )?;
    let (lock_hash, lock_packages) = crate::lockfile::read_lock_summary(&lock_path)?;
    let lock_hash = lock_hash.unwrap();
    let donor_proj = temp_q.path().join("donor");
    fs::create_dir_all(&donor_proj)?;
    fs::write(donor_proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let mut donor_meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    donor_meta.toolchain_key = Some("tc".into());
    donor_meta.lock_hash = Some(lock_hash.clone());
    donor_meta.lock_packages = lock_packages.clone();
    donor_meta.builds = 1;
    let donor_slot = store.slots.join(donor_meta.id()?);
    let hash = "5555555555555555";
    let fp_dir = donor_slot.join(format!("target/debug/.fingerprint/ext_dep-{hash}"));
    let donor_deps = donor_slot.join("target/debug/deps");
    fs::create_dir_all(&fp_dir)?;
    fs::create_dir_all(&donor_deps)?;
    fs::write(fp_dir.join("lib-ext_dep"), b"fp")?;
    fs::write(fp_dir.join("lib-ext_dep.json"), b"{}")?;
    fs::write(
        donor_deps.join(format!("libext_dep-{hash}.rlib")),
        b"archived-good",
    )?;
    freeze_slot(&donor_slot, &store.objects)?;
    fs::create_dir_all(&donor_deps)?;
    fs::write(
        donor_deps.join(format!("libext_dep-{hash}.rlib")),
        b"previous-live",
    )?;
    crate::fs_util::write_json_atomic(&donor_slot.join("meta.json"), &donor_meta, true)?;
    let rlib_rel = format!("deps/libext_dep-{hash}.rlib");
    set_before_restore_publish_hook(
        "debug".to_owned(),
        Box::new(move |staging| {
            let _ = fs::write(staging.join(&rlib_rel), b"tampered-bad!");
        }),
    );
    let _rb_guard = set_fail_restore_rejected_rollback_once(true);
    let q_res = thaw_slot(&donor_slot, &store.objects, &RestoreFilter::All);
    let _ = set_fail_restore_rejected_rollback_once(false);
    assert!(q_res.is_err());
    assert!(donor_slot.join("archive.json").is_file());
    assert!(
        donor_slot
            .join(crate::store::RESTORE_PENDING_FILE)
            .is_file()
    );
    assert!(crate::store::is_slot_quarantined(&donor_slot));
    cleanup_restore(&donor_slot)?;
    let mut found_backup = false;
    for entry in fs::read_dir(&donor_slot)? {
        let entry = entry?;
        let candidate = entry
            .path()
            .join(format!("old/deps/libext_dep-{hash}.rlib"));
        if candidate.is_file() {
            assert_eq!(fs::read(&candidate)?, b"previous-live");
            found_backup = true;
        }
    }
    assert!(found_backup);
    let dest_proj = temp_q.path().join("dest");
    fs::create_dir_all(&dest_proj)?;
    fs::write(dest_proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let dest_slot = temp_q.path().join("dest_slot");
    let dest_target = dest_slot.join("target");
    fs::create_dir_all(&dest_slot)?;
    let seed_res = crate::seed::seed_slot(crate::seed::SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &dest_target,
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_packages,
        workspace_members: &HashSet::new(),
        dest_member_info: &[],
        dest_lineage: None,
        toolchain_key: Some("tc"),
    })?;
    assert!(seed_res.is_none());
    assert!(!dest_target.join("debug").exists());

    // _root bucket case
    let temp_r = tempfile::tempdir()?;
    let slot_r = temp_r.path().join("slot");
    let objects_r = temp_r.path().join("objects");
    let target_r = slot_r.join("target");
    fs::create_dir_all(&target_r)?;
    fs::create_dir_all(&objects_r)?;
    fs::write(target_r.join("CACHEDIR.TAG"), b"orig-tag")?;
    freeze_slot(&slot_r, &objects_r)?;
    fs::create_dir_all(&target_r)?;
    fs::write(target_r.join("CACHEDIR.TAG"), b"live-tag")?;
    set_before_restore_publish_hook(
        ROOT_BUCKET.to_owned(),
        Box::new(|staging| {
            let _ = fs::write(staging.join("CACHEDIR.TAG"), b"evil-tag");
        }),
    );
    let res_r = thaw_slot(&slot_r, &objects_r, &RestoreFilter::All);
    assert!(res_r.is_err());
    assert!(slot_r.join("archive.json").is_file());
    assert_eq!(fs::read(target_r.join("CACHEDIR.TAG"))?, b"live-tag");
    Ok(())
}

#[test]
fn freeze_interrupted_after_archive_before_move_preserves_late_file_across_thaw() -> Result<()> {
    // Profile bucket case
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&objects)?;
    fs::write(deps.join("liba.rlib"), b"archived-v1")?;
    FAIL_AFTER_FREEZE_ARCHIVE_BEFORE_MOVE_ONCE.with(|c| c.set(true));
    let res = freeze_slot(&slot, &objects);
    let _ = FAIL_AFTER_FREEZE_ARCHIVE_BEFORE_MOVE_ONCE.with(|c| c.replace(false));
    assert!(res.is_err());
    assert!(slot.join("archive.json").is_file());
    fs::write(deps.join("late.rlib"), b"late-unarchived")?;
    thaw_slot(&slot, &objects, &RestoreFilter::All)?;
    cleanup_restore(&slot)?;
    assert_eq!(fs::read(deps.join("liba.rlib"))?, b"archived-v1");
    let mut found_late = false;
    for entry in fs::read_dir(&slot)? {
        let entry = entry?;
        let candidate = entry.path().join("old/deps/late.rlib");
        if candidate.is_file() {
            assert_eq!(fs::read(&candidate)?, b"late-unarchived");
            found_late = true;
        }
    }
    assert!(found_late);

    // _root bucket case
    let temp_r = tempfile::tempdir()?;
    let slot_r = temp_r.path().join("slot");
    let objects_r = temp_r.path().join("objects");
    let target_r = slot_r.join("target");
    fs::create_dir_all(&target_r)?;
    fs::create_dir_all(&objects_r)?;
    fs::write(target_r.join("CACHEDIR.TAG"), b"orig-tag")?;
    FAIL_AFTER_FREEZE_ARCHIVE_BEFORE_MOVE_ONCE.with(|c| c.set(true));
    let res_r = freeze_slot(&slot_r, &objects_r);
    let _ = FAIL_AFTER_FREEZE_ARCHIVE_BEFORE_MOVE_ONCE.with(|c| c.replace(false));
    assert!(res_r.is_err());
    fs::write(target_r.join("CACHEDIR.TAG"), b"late-modified-tag")?;
    thaw_slot(&slot_r, &objects_r, &RestoreFilter::All)?;
    cleanup_restore(&slot_r)?;
    assert_eq!(fs::read(target_r.join("CACHEDIR.TAG"))?, b"orig-tag");
    let mut found_root_backup = false;
    for entry in fs::read_dir(&slot_r)? {
        let entry = entry?;
        if entry.path().is_dir()
            && entry
                .file_name()
                .to_string_lossy()
                .starts_with(".dyrust-preserved-")
        {
            for sub in fs::read_dir(entry.path())? {
                let sub = sub?;
                if sub.file_name().to_string_lossy().starts_with("orig-") {
                    assert_eq!(fs::read(sub.path())?, b"late-modified-tag");
                    found_root_backup = true;
                }
            }
        }
    }
    assert!(found_root_backup);
    Ok(())
}

#[test]
fn thaw_merge_does_not_clobber_concurrent_root_or_debuginfo_file() -> Result<()> {
    // _root case
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let target = slot.join("target");
    fs::create_dir_all(&target)?;
    fs::create_dir_all(&objects)?;
    let root_file = target.join("CACHEDIR.TAG");
    fs::write(&root_file, b"archived-root")?;
    freeze_slot(&slot, &objects)?;
    assert!(!root_file.exists());
    let rf = root_file.clone();
    set_before_merge_publish_file_hook(
        root_file.clone(),
        Box::new(move |_| {
            let _ = fs::create_dir_all(rf.parent().unwrap());
            let _ = fs::write(&rf, b"concurrent-root");
        }),
    );
    let res = thaw_slot(&slot, &objects, &RestoreFilter::All);
    assert!(res.is_err());
    assert!(slot.join("archive.json").is_file());
    assert_eq!(fs::read(&root_file)?, b"concurrent-root");

    // @debuginfo case
    let temp_d = tempfile::tempdir()?;
    let slot_d = temp_d.path().join("slot");
    let objects_d = temp_d.path().join("objects");
    let deps_d = slot_d.join("target/debug/deps");
    fs::create_dir_all(&deps_d)?;
    fs::create_dir_all(&objects_d)?;
    fs::write(deps_d.join("liba.rlib"), b"archived-lib")?;
    let pdb = deps_d.join("app.pdb");
    fs::write(&pdb, b"archived-pdb")?;
    freeze_slot(&slot_d, &objects_d)?;
    let archive = SlotArchive::read(&slot_d)?;
    assert!(archive.buckets.contains_key("debug@debuginfo"));
    let pdb_copy = pdb.clone();
    set_before_merge_publish_file_hook(
        pdb.clone(),
        Box::new(move |_| {
            let _ = fs::create_dir_all(pdb_copy.parent().unwrap());
            let _ = fs::write(&pdb_copy, b"concurrent-pdb");
        }),
    );
    let res_d = thaw_slot(
        &slot_d,
        &objects_d,
        &RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: false,
            include_debuginfo: true,
            include_host_for_targets: false,
        },
    );
    assert!(res_d.is_err());
    assert!(
        SlotArchive::read(&slot_d)?
            .buckets
            .contains_key("debug@debuginfo")
    );
    assert_eq!(fs::read(&pdb)?, b"concurrent-pdb");
    Ok(())
}

#[test]
fn thaw_aborts_on_restore_marker_failure_and_quarantines_after_publish_interruption() -> Result<()>
{
    // Marker creation failure must leave target untouched.
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&objects)?;
    fs::write(deps.join("liba.rlib"), b"archived")?;
    freeze_slot(&slot, &objects)?;
    let _g = crate::store::set_fail_create_restore_pending_once(true);
    let res = thaw_slot(&slot, &objects, &RestoreFilter::All);
    let _ = crate::store::set_fail_create_restore_pending_once(false);
    assert!(res.is_err());
    assert!(!slot.join("target/debug").exists());
    assert!(slot.join("archive.json").is_file());
    assert!(!slot.join(crate::store::RESTORE_PENDING_FILE).exists());

    // Interruption after publish before clearing marker keeps slot quarantined.
    let temp_q = tempfile::tempdir()?;
    let store_dir = temp_q.path().join("store");
    fs::create_dir_all(&store_dir)?;
    let store = crate::store::Store::temp_at(store_dir)?;
    let lock_path = temp_q.path().join("Cargo.lock");
    fs::write(
        &lock_path,
        "version = 3\n\n[[package]]\nname = \"ext_dep\"\nversion = \"1.0.0\"\n",
    )?;
    let (lock_hash, lock_packages) = crate::lockfile::read_lock_summary(&lock_path)?;
    let lock_hash = lock_hash.unwrap();
    let donor_proj = temp_q.path().join("donor");
    fs::create_dir_all(&donor_proj)?;
    fs::write(donor_proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let mut donor_meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    donor_meta.toolchain_key = Some("tc".into());
    donor_meta.lock_hash = Some(lock_hash.clone());
    donor_meta.lock_packages = lock_packages.clone();
    donor_meta.builds = 1;
    let donor_slot = store.slots.join(donor_meta.id()?);
    let hash = "7777777777777777";
    let fp_dir = donor_slot.join(format!("target/debug/.fingerprint/ext_dep-{hash}"));
    let donor_deps = donor_slot.join("target/debug/deps");
    fs::create_dir_all(&fp_dir)?;
    fs::create_dir_all(&donor_deps)?;
    fs::write(fp_dir.join("lib-ext_dep"), b"fp")?;
    fs::write(fp_dir.join("lib-ext_dep.json"), b"{}")?;
    fs::write(donor_deps.join(format!("libext_dep-{hash}.rlib")), b"rlib")?;
    freeze_slot(&donor_slot, &store.objects)?;
    crate::fs_util::write_json_atomic(&donor_slot.join("meta.json"), &donor_meta, true)?;
    let _g2 = set_fail_after_restore_publish_before_clear_once(true);
    let err = thaw_slot(&donor_slot, &store.objects, &RestoreFilter::All).unwrap_err();
    let _ = set_fail_after_restore_publish_before_clear_once(false);
    assert!(err.is::<RestoreQuarantineError>());
    assert!(
        donor_slot
            .join(crate::store::RESTORE_PENDING_FILE)
            .is_file()
    );
    assert!(crate::store::is_slot_quarantined(&donor_slot));
    let dest_proj = temp_q.path().join("dest");
    fs::create_dir_all(&dest_proj)?;
    fs::write(dest_proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let dest_slot = temp_q.path().join("dest_slot");
    let dest_target = dest_slot.join("target");
    fs::create_dir_all(&dest_slot)?;
    let seeded = crate::seed::seed_slot(crate::seed::SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &dest_target,
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_packages,
        workspace_members: &HashSet::new(),
        dest_member_info: &[],
        dest_lineage: None,
        toolchain_key: Some("tc"),
    })?;
    assert!(seeded.is_none());
    assert!(!dest_target.join("debug").exists());
    Ok(())
}

#[test]
fn thaw_quarantines_when_preserved_incremental_changed_during_rollback() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&objects)?;
    fs::write(deps.join("liba.rlib"), b"archived-good")?;
    freeze_slot(&slot, &objects)?;
    let live_inc = slot.join("target/debug/incremental");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&live_inc)?;
    fs::write(deps.join("liba.rlib"), b"previous-live")?;
    fs::write(live_inc.join("state.bin"), b"orig-inc")?;
    set_before_restore_publish_hook(
        "debug".to_owned(),
        Box::new(|staging| {
            let _ = fs::write(staging.join("incremental/state.bin"), b"tampered-inc");
        }),
    );
    let err = thaw_slot(
        &slot,
        &objects,
        &RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: false,
            include_debuginfo: false,
            include_host_for_targets: false,
        },
    )
    .unwrap_err();
    assert!(err.is::<RestoreQuarantineError>());
    assert!(slot.join(crate::store::RESTORE_PENDING_FILE).is_file());
    assert!(crate::store::is_slot_quarantined(&slot));
    Ok(())
}

#[cfg(unix)]
#[test]
fn freeze_interrupted_before_move_preserves_unix_backslash_file_matching_nested_content()
-> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let nested_dir = slot.join("target/debug/deps/a");
    fs::create_dir_all(&nested_dir)?;
    fs::create_dir_all(&objects)?;
    fs::write(nested_dir.join("b.txt"), b"same-bytes")?;
    FAIL_AFTER_FREEZE_ARCHIVE_BEFORE_MOVE_ONCE.with(|c| c.set(true));
    let res = freeze_slot(&slot, &objects);
    let _ = FAIL_AFTER_FREEZE_ARCHIVE_BEFORE_MOVE_ONCE.with(|c| c.replace(false));
    assert!(res.is_err());
    let backslash_file = slot.join("target/debug/deps").join("a\\b.txt");
    fs::write(&backslash_file, b"same-bytes")?;
    thaw_slot(&slot, &objects, &RestoreFilter::All)?;
    cleanup_restore(&slot)?;
    assert_eq!(fs::read(nested_dir.join("b.txt"))?, b"same-bytes");
    let mut found_backslash = false;
    for entry in fs::read_dir(&slot)? {
        let entry = entry?;
        let candidate = entry.path().join("old/deps").join("a\\b.txt");
        if candidate.is_file() {
            assert_eq!(fs::read(&candidate)?, b"same-bytes");
            found_backslash = true;
        }
    }
    assert!(found_backslash);
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_fallback_respects_require_single_link_false() -> Result<()> {
    struct Guard(bool);
    impl Drop for Guard {
        fn drop(&mut self) {
            set_force_atomic_rename_unsupported(self.0);
        }
    }
    let _g = Guard(set_force_atomic_rename_unsupported(true));
    let temp = tempfile::tempdir()?;
    let src = temp.path().join("src.bin");
    let external = temp.path().join("external.bin");
    let dst = temp.path().join("dst.bin");
    fs::write(&src, b"shared")?;
    fs::hard_link(&src, &external)?;
    let f = crate::fs_util::open_regular_read(&src)?;
    let id = scan::identity_from_file(&src, &f)?;
    drop(f);
    publish_entry_noclobber_outcome(&src, &dst, &id, false, false)
        .map_err(CheckedMoveError::into_io)?;
    assert!(!src.exists());
    assert_eq!(fs::read(&dst)?, b"shared");
    assert_eq!(fs::read(&external)?, b"shared");
    Ok(())
}

#[test]
fn thaw_root_merge_preserves_unexpected_file_in_staging_across_cleanup_restore() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let target = slot.join("target");
    fs::create_dir_all(&target)?;
    fs::create_dir_all(&objects)?;
    fs::write(target.join("CACHEDIR.TAG"), b"orig-tag")?;
    freeze_slot(&slot, &objects)?;
    set_before_restore_publish_hook(
        ROOT_BUCKET.to_owned(),
        Box::new(|staging| {
            let _ = fs::write(staging.join("unexpected.keep"), b"keep-unknown-after-merge");
        }),
    );
    thaw_slot(&slot, &objects, &RestoreFilter::All)?;
    assert_eq!(fs::read(target.join("CACHEDIR.TAG"))?, b"orig-tag");
    cleanup_restore(&slot)?;
    let mut found = false;
    for entry in fs::read_dir(&slot)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".dyrust-preserved-")
        {
            let cand = entry.path().join("unexpected.keep");
            if cand.is_file() {
                assert_eq!(fs::read(&cand)?, b"keep-unknown-after-merge");
                found = true;
            }
        }
    }
    assert!(found);
    Ok(())
}

#[test]
fn discover_live_buckets_and_freeze_reject_reserved_bucket_suffixes() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let objects = temp.path().join("objects");
    fs::create_dir_all(&objects)?;

    let slot_dup = temp.path().join("slot-dup");
    let lit_inc = slot_dup.join("target/debug@incremental");
    let real_inc = slot_dup.join("target/debug/incremental");
    fs::create_dir_all(&lit_inc)?;
    fs::create_dir_all(&real_inc)?;
    fs::write(lit_inc.join("a.bin"), b"literal")?;
    fs::write(real_inc.join("b.bin"), b"real")?;
    assert!(discover_live_buckets(&slot_dup.join("target")).is_err());
    assert!(freeze_slot(&slot_dup, &objects).is_err());
    assert!(freeze_slot_filtered(&slot_dup, &objects, true).is_err());
    assert_eq!(fs::read(lit_inc.join("a.bin"))?, b"literal");
    assert_eq!(fs::read(real_inc.join("b.bin"))?, b"real");

    let slot_dbg = temp.path().join("slot-dbg");
    let lit_dbg = slot_dbg.join("target/debug@debuginfo");
    fs::create_dir_all(&lit_dbg)?;
    fs::write(lit_dbg.join("x.pdb"), b"pdb")?;
    assert!(discover_live_buckets(&slot_dbg.join("target")).is_err());
    assert!(freeze_slot(&slot_dbg, &objects).is_err());
    assert_eq!(fs::read(lit_dbg.join("x.pdb"))?, b"pdb");

    let slot_triple = temp.path().join("slot-triple");
    let triple = slot_triple.join("target/x86_64-unknown-linux-gnu");
    let triple_dbg = triple.join("debug");
    let triple_inc = triple.join("debug@incremental");
    let triple_root = triple.join("_root");
    fs::create_dir_all(&triple_dbg)?;
    fs::create_dir_all(&triple_inc)?;
    fs::write(triple_dbg.join("ok.bin"), b"ok")?;
    fs::write(triple_inc.join("bad.bin"), b"bad")?;
    assert!(discover_live_buckets(&slot_triple.join("target")).is_err());
    assert!(freeze_slot(&slot_triple, &objects).is_err());
    fs::remove_dir_all(&triple_inc)?;
    fs::create_dir_all(&triple_root)?;
    fs::write(triple_root.join("bad.bin"), b"bad-root")?;
    assert!(discover_live_buckets(&slot_triple.join("target")).is_err());
    assert!(freeze_slot(&slot_triple, &objects).is_err());
    assert_eq!(fs::read(triple_root.join("bad.bin"))?, b"bad-root");

    for bad in [
        "debug@incremental@debuginfo",
        "x86_64-unknown-linux-gnu/debug@incremental@debuginfo",
        "x86_64-unknown-linux-gnu/debug@incremental/sub",
        "x86_64-unknown-linux-gnu/_root",
        "debug@incremental/sub",
        "@incremental",
    ] {
        let json = serde_json::json!({
            "version": 2,
            "buckets": {
                bad: { "logical_bytes": 0, "entries": {} }
            }
        });
        assert!(
            SlotArchive::from_bytes(&serde_json::to_vec(&json)?).is_err(),
            "{bad}"
        );
    }
    assert!(!crate::auto::is_valid_profile_name("debug@incremental"));
    assert!(!crate::auto::is_valid_profile_name("debug@debuginfo"));
    assert!(!crate::auto::is_valid_profile_name("_root"));
    Ok(())
}

#[test]
fn cleanup_restore_preserves_unrecorded_and_tampered_files_in_abandoned_staging() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path();
    let mut staged = staging_dir(slot)?;
    let deps = staged.path().join("deps");
    fs::create_dir_all(&deps)?;
    let ok_file = deps.join("recorded.rlib");
    let tampered_file = deps.join("tampered.rlib");
    let unknown_file = deps.join("foreign.keep");
    fs::write(&ok_file, b"ok-bytes")?;
    fs::write(&tampered_file, b"orig-bytes")?;
    let inv = crate::fs_util::snapshot_owned_tree(staged.path())?;
    staged.set_owned_inventory(inv)?;
    staged.persist_owned_inventory()?;
    fs::write(&tampered_file, b"modified!!")?;
    fs::write(&unknown_file, b"foreign-data")?;
    let staged_name = staged
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let owner_path = slot.join(format!("{staged_name}{RESTORE_OWNER_SUFFIX}"));
    let _ = staged.keep_abandoned();

    cleanup_restore(slot)?;
    assert!(!owner_path.exists());
    let suffix = staged_name.strip_prefix(STAGING).unwrap();
    let preserved = slot.join(format!(".dyrust-preserved-{suffix}"));
    assert!(!preserved.join("deps/recorded.rlib").exists());
    assert_eq!(
        fs::read(preserved.join("deps/tampered.rlib"))?,
        b"modified!!"
    );
    assert_eq!(
        fs::read(preserved.join("deps/foreign.keep"))?,
        b"foreign-data"
    );

    cleanup_restore(slot)?;
    assert_eq!(
        fs::read(preserved.join("deps/tampered.rlib"))?,
        b"modified!!"
    );
    assert_eq!(
        fs::read(preserved.join("deps/foreign.keep"))?,
        b"foreign-data"
    );
    Ok(())
}

#[test]
fn thaw_failed_decode_cleans_completed_bucket_and_partial_copies_without_leaking() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let objects = temp.path().join("objects");
    let dbg_deps = slot.join("target/debug/deps");
    let rel_deps = slot.join("target/release/deps");
    fs::create_dir_all(&dbg_deps)?;
    fs::create_dir_all(&rel_deps)?;
    fs::create_dir_all(&objects)?;
    fs::write(dbg_deps.join("libdbg.rlib"), b"debug-valid-bytes")?;
    fs::write(rel_deps.join("libok.rlib"), b"release-valid-bytes")?;
    fs::write(rel_deps.join("libbad.rlib"), b"release-corrupt-bytes")?;
    freeze_slot(&slot, &objects)?;
    let archive = SlotArchive::read(&slot)?;
    let bad_hash = archive.buckets["release"].entries["deps/libbad.rlib"]
        .hash
        .clone();
    fs::write(objects.join(&bad_hash), b"corrupted-blob")?;

    for _ in 0..3 {
        assert!(thaw_slot(&slot, &objects, &RestoreFilter::All).is_err());
        for entry in fs::read_dir(&slot)? {
            let s = entry?.file_name().to_string_lossy().into_owned();
            assert!(
                !s.starts_with(STAGING) && !s.starts_with(".dyrust-preserved-"),
                "leaked staging entry after failed thaw: {s}"
            );
        }
    }
    Ok(())
}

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
    let partial = slot.join(format!("{STAGING}123456789abc"));
    fs::create_dir(&partial)?;
    fs::write(partial.join("b"), b"partial")?;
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
    let third = freeze_slot(&slot, &objects)?;
    assert_eq!(third.index_hits, 1);
    assert_eq!(third.hashed_files, 1);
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

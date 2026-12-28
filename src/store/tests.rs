use super::*;

#[test]
fn can_pack_estimates_scratch_without_blocking_on_min_free_space() -> Result<()> {
    assert_eq!(estimated_pack_bytes(1024), 1024 + (1 << 20));
    assert_eq!(estimated_pack_bytes(4 << 20), 5 << 20);
    assert_eq!(estimated_pack_bytes(100 << 20), 66 << 20);

    let temp = tempfile::tempdir()?;
    let root = temp.path().to_owned();
    let slots = root.join("slots");
    let objects = root.join("objects");
    let hot = root.join("hot");
    fs::create_dir(&slots)?;
    fs::create_dir(&objects)?;
    fs::create_dir(&hot)?;
    let store_lock = root.join("lock");
    let guard = open_lock(&store_lock)?;
    let gc_lock = root.join("gc.lock");
    let store = Store {
        configured: true,
        root,
        slots,
        objects,
        hot,
        gc_lock,
        store_lock,
        policy: Policy {
            enabled: true,
            min_free_space: Some(u64::MAX),
            ..Policy::default()
        },
        read_only: false,
        _guard: Some(guard),
    };
    assert!(store.can_pack(1024)?);
    assert!(!store.can_pack(u64::MAX)?);
    Ok(())
}

fn temp_store() -> Result<(tempfile::TempDir, Store)> {
    let temp = tempfile::tempdir()?;
    let store = Store::temp_at(temp.path().to_owned())?;
    Ok((temp, store))
}

#[test]
fn needs_maintenance_checks_combined_max_size_even_when_unconfigured() -> Result<()> {
    let (_temp, mut store) = temp_store()?;
    write_json(&store.root.join("last-auto.json"), &now_secs())?;
    store.policy.min_free_space = None;
    store.policy.max_size = Some(1000);
    for (name, bytes) in [("p1", 600u64), ("p2", 600u64)] {
        let mut meta = Meta::new(
            store.root.join(name),
            store.root.join(name).to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.bytes = bytes;
        let slot = store.slots.join(meta.id()?);
        fs::create_dir(&slot)?;
        write_json(&slot.join("meta.json"), &meta)?;
    }
    assert!(!store.configured);
    assert!(store.needs_maintenance(Some(600)));
    store.policy.max_size = Some(1500);
    assert!(!store.needs_maintenance(Some(600)));
    Ok(())
}

#[test]
fn incremental_discovers_custom_profiles_under_triples() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let target = temp.path().join("target");
    let plain_inc = target.join("debug/incremental");
    let triple_inc = target.join("x86_64-unknown-linux-gnu/custom/incremental");
    fs::create_dir_all(&plain_inc)?;
    fs::create_dir_all(target.join("x86_64-unknown-linux-gnu/custom/deps"))?;
    fs::create_dir_all(&triple_inc)?;
    fs::create_dir_all(target.join("doc/incremental"))?;
    let found = incremental(&target)?;
    assert_eq!(found, vec![plain_inc, triple_inc]);
    Ok(())
}

#[test]
fn restore_drops_expired_incremental_bucket_without_decompressing() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let mut meta = Meta::new(
        store.root.join("proj"),
        store
            .root
            .join("proj/target")
            .to_string_lossy()
            .into_owned(),
        "default".to_owned(),
    );
    meta.last_used = now_secs().saturating_sub(10 * 86_400);
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::create_dir_all(slot.join("target/debug/incremental"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
    fs::write(slot.join("target/debug/incremental/old"), vec![2u8; 4096])?;
    write_json(&slot.join("meta.json"), &meta)?;
    pack::freeze_slot_filtered(&slot, &store.objects, false)?;

    let filter = RestoreFilter::Profiles {
        profile: Some("debug".to_owned()),
        target_triples: Vec::new(),
        include_doc: false,
        include_incremental: true,
        include_debuginfo: true,
        include_host_for_targets: true,
    };
    store.restore(&slot, &filter)?;
    assert!(slot.join("target/debug/deps/a.rlib").is_file());
    assert!(!slot.join("target/debug/incremental").exists());
    assert!(!slot.join("archive.json").exists());
    Ok(())
}

#[test]
fn cleanup_slot_temps_and_remove_slot_leave_no_residues() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let mut owned = slot_staging_dir(&store.slots)?;
    let stale = owned.path().to_owned();
    write_json(&stale.join("meta.json"), &serde_json::json!({}))?;
    owned.record_owned_file("meta.json")?;
    owned.disarm();
    let unmarked = store.slots.join(format!("{SLOT_STAGING}123456789abc"));
    fs::create_dir(&unmarked)?;
    fs::write(unmarked.join("keep"), b"unmarked")?;
    let wrong_owner = store.slots.join(format!("{SLOT_STAGING}abcdef123456"));
    fs::create_dir(&wrong_owner)?;
    fs::write(wrong_owner.join("keep"), b"wrong-id")?;
    write_json(
        &wrong_owner.join(SLOT_STAGING_OWNER_FILE),
        &serde_json::json!({
            "owner": "dyrust-slot-staging-v1",
            "name": wrong_owner.file_name().unwrap().to_string_lossy(),
            "id": "0:0",
        }),
    )?;
    let keep = store.slots.join("other-dir");
    fs::create_dir(&keep)?;
    cleanup_slot_temps(&store.slots)?;
    assert!(!stale.exists());
    assert_eq!(fs::read(unmarked.join("keep"))?, b"unmarked");
    assert_eq!(fs::read(wrong_owner.join("keep"))?, b"wrong-id");
    assert!(keep.is_dir());

    let meta = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target/debug"))?;
    fs::write(slot.join("target/debug/a"), b"x")?;
    fs::write(slot.join(".tmpabcdef"), b"partial")?;
    write_json(&slot.join("meta.json"), &meta)?;
    remove_slot(&slot)?;
    assert!(!slot.exists());
    assert!(store.inventories()?.is_empty());
    let mut left: Vec<String> = fs::read_dir(&store.slots)?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    left.sort();
    assert_eq!(
        left,
        vec![
            format!("{SLOT_STAGING}123456789abc"),
            format!("{SLOT_STAGING}abcdef123456"),
            "other-dir".to_owned(),
        ]
    );
    Ok(())
}

#[test]
fn drop_archived_buckets_removes_only_matching_buckets_and_unreferenced_blobs() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let meta = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::create_dir_all(slot.join("target/release/deps"))?;
    fs::write(
        slot.join("target/CACHEDIR.TAG"),
        b"Signature: 8a477f597d28d172789f06886806bc55",
    )?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
    fs::write(slot.join("target/release/deps/b.rlib"), vec![2u8; 4096])?;
    write_json(&slot.join("meta.json"), &meta)?;
    pack::freeze_slot_filtered(&slot, &store.objects, false)?;

    let before = SlotArchive::read(&slot)?;
    let release_hash = before.buckets["release"].entries["deps/b.rlib"]
        .hash
        .clone();
    let debug_hash = before.buckets["debug"].entries["deps/a.rlib"].hash.clone();

    let action = auto::CleanAction::DropBuckets {
        profile: Some("release".into()),
        doc: false,
    };
    store.drop_archived_buckets(&slot, &action)?;

    let after = SlotArchive::read(&slot)?;
    assert!(!after.buckets.contains_key("release"));
    assert!(after.buckets.contains_key("debug"));
    assert!(after.buckets.contains_key(pack::ROOT_BUCKET));
    assert!(!store.objects.join(release_hash).exists());
    assert!(store.objects.join(debug_hash).exists());
    Ok(())
}

#[test]
fn shared_gc_and_lease_locks_do_not_block_status_or_skip_unsafe_gc() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let meta = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target"))?;
    write_json(&slot.join("meta.json"), &meta)?;

    let blob_hash = "a".repeat(64);
    let blob_path = store.objects.join(&blob_hash);
    fs::write(&blob_path, b"keep")?;

    let _gc_sh = open_lock_shared(&store.gc_lock)?;
    let _lease_ex = open_lock(&slot.join("lease.lock"))?;

    let report = store.collect(CollectOpts::default())?;
    assert_eq!(report["slots"][0]["active"], true);
    let candidates: HashSet<String> = [blob_hash.clone()].into_iter().collect();
    store.prune_unreferenced_objects(
        &slot,
        candidates.clone(),
        &slot.join("archive.json"),
        false,
    )?;
    assert!(blob_path.exists());
    store.prune_unreferenced_objects(&slot, candidates, &slot.join("archive.json"), true)?;
    assert!(!blob_path.exists());
    Ok(())
}

#[test]
fn recover_clears_running_slot_when_child_json_missing_and_lock_free() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let mut meta = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.running = true;
    meta.recoverable = true;
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target"))?;
    fs::write(slot.join("lease.lock"), b"")?;
    write_json(&slot.join("meta.json"), &meta)?;

    meta.recover(&slot)?;
    assert!(!meta.running);
    Ok(())
}

#[test]
fn recover_protects_running_slot_when_child_json_missing_and_target_locked() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let mut meta = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.running = true;
    meta.recoverable = true;
    let slot = store.slots.join(meta.id()?);
    let debug_dir = slot.join("target/debug");
    fs::create_dir_all(&debug_dir)?;
    fs::write(slot.join("lease.lock"), b"")?;
    write_json(&slot.join("meta.json"), &meta)?;
    let _cargo_lock = open_lock(&debug_dir.join(".cargo-lock"))?;

    meta.recover(&slot)?;
    assert!(meta.running);
    Ok(())
}

#[test]
fn recover_does_not_overwrite_newer_completed_meta() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let mut stale = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    stale.running = true;
    stale.recoverable = true;
    stale.generation = 1;
    stale.builds = 1;
    stale.bytes = 10;

    let slot = store.slots.join(stale.id()?);
    fs::create_dir_all(slot.join("target"))?;
    fs::write(slot.join("lease.lock"), b"")?;

    let mut completed = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    completed.running = false;
    completed.recoverable = true;
    completed.generation = 1;
    completed.builds = 2;
    completed.bytes = 999;
    write_json(&slot.join("meta.json"), &completed)?;

    stale.recover(&slot)?;
    let persisted: Meta = read_json(&slot.join("meta.json"))?;
    assert!(!persisted.running);
    assert_eq!(persisted.builds, 2);
    assert_eq!(persisted.bytes, 999);
    assert_eq!(stale.builds, 2);
    assert_eq!(stale.bytes, 999);
    Ok(())
}

#[test]
fn recover_ignores_stale_snapshot_from_older_generation() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let mut old = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    old.running = true;
    old.recoverable = true;
    old.generation = 1;

    let slot = store.slots.join(old.id()?);
    fs::create_dir_all(slot.join("target"))?;
    fs::write(slot.join("lease.lock"), b"")?;

    let mut newer = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    newer.running = true;
    newer.recoverable = true;
    newer.generation = 2;
    newer.builds = 5;
    write_json(&slot.join("meta.json"), &newer)?;

    old.recover(&slot)?;
    let persisted: Meta = read_json(&slot.join("meta.json"))?;
    assert!(persisted.running);
    assert_eq!(persisted.generation, 2);
    assert_eq!(persisted.builds, 5);
    assert_eq!(old.generation, 2);
    Ok(())
}

#[test]
fn recover_skips_unregistered_slot_with_recoverable_false() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let mut meta = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.running = true;
    meta.recoverable = false;
    meta.generation = 1;

    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target"))?;
    fs::write(slot.join("lease.lock"), b"")?;
    write_json(&slot.join("meta.json"), &meta)?;

    assert!(!meta.is_stale_running(&slot));
    meta.recover(&slot)?;
    let persisted: Meta = read_json(&slot.join("meta.json"))?;
    assert!(persisted.running);
    assert!(!persisted.recoverable);
    Ok(())
}

#[test]
fn restore_size_mismatch_does_not_quarantine_healthy_shared_blob() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let meta = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![3u8; 64])?;
    write_json(&slot.join("meta.json"), &meta)?;
    pack::freeze_slot_filtered(&slot, &store.objects, false)?;

    let meta2 = Meta::new(
        store.root.join("p2"),
        store.root.join("p2/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot2 = store.slots.join(meta2.id()?);
    fs::create_dir_all(slot2.join("target/debug/deps"))?;
    fs::write(slot2.join("target/debug/deps/a.rlib"), vec![3u8; 64])?;
    write_json(&slot2.join("meta.json"), &meta2)?;
    pack::freeze_slot_filtered(&slot2, &store.objects, false)?;

    let mut archive = SlotArchive::read(&slot)?;
    let hash = archive.buckets["debug"].entries["deps/a.rlib"].hash.clone();
    archive
        .buckets
        .get_mut("debug")
        .unwrap()
        .entries
        .get_mut("deps/a.rlib")
        .unwrap()
        .size = 128;
    write_json(&slot.join("archive.json"), &archive)?;

    store.restore(&slot, &RestoreFilter::All)?;
    assert!(store.objects.join(&hash).exists());
    assert!(!store.root.join("quarantine").exists());
    assert!(!slot.join("archive.json").exists());
    store.restore(&slot2, &RestoreFilter::All)?;
    assert!(slot2.join("target/debug/deps/a.rlib").is_file());
    Ok(())
}

#[test]
fn collect_defers_eviction_and_pool_gc_when_gc_shared_lock_is_held() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let mut meta = Meta::new(
        store.root.join("missing-proj"),
        store
            .root
            .join("missing-proj/target")
            .to_string_lossy()
            .into_owned(),
        "default".into(),
    );
    meta.last_used = 0;
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 1024])?;
    write_json(&slot.join("meta.json"), &meta)?;

    let _gc_sh = open_lock_shared(&store.gc_lock)?;
    let report = store.collect(CollectOpts {
        apply: true,
        prune: true,
        ..Default::default()
    })?;
    assert_eq!(report["gc_deferred"], true);
    assert_eq!(report["planned_removal_bytes"], 0);
    assert!(slot.exists());
    Ok(())
}

#[test]
fn harvest_archive_to_pool_enforces_pool_max_size_budget() -> Result<()> {
    let (_temp, mut store) = temp_store()?;
    store.policy.pool_max_size = Some(100);
    let proj = store.root.join("proj");
    fs::create_dir_all(&proj)?;
    let lock_text = "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"dep_a\"\nversion = \"1.0.0\"\nchecksum = \"1111111111111111\"\n\n[[package]]\nname = \"dep_b\"\nversion = \"1.0.0\"\nchecksum = \"2222222222222222\"\n";
    let lock_path = proj.join("Cargo.lock");
    fs::write(&lock_path, lock_text)?;
    let lock_hash = crate::fs_util::sha256_file(&lock_path, 1 << 20)?.unwrap();

    let src_a = store.root.join("a.rlib");
    let src_b = store.root.join("b.rlib");
    let data_a: Vec<u8> = (0u32..180)
        .map(|i| u8::try_from((i * 37) % 251).unwrap())
        .collect();
    let data_b: Vec<u8> = (0u32..180)
        .map(|i| u8::try_from((i * 53 + 7) % 251).unwrap())
        .collect();
    fs::write(&src_a, &data_a)?;
    fs::write(&src_b, &data_b)?;
    let ha = blob::publish_file(&store.objects, &src_a, data_a.len() as u64)?;
    let hb = blob::publish_file(&store.objects, &src_b, data_b.len() as u64)?;
    let size_a = fs::metadata(store.objects.join(&ha))?.len();
    let size_b = fs::metadata(store.objects.join(&hb))?.len();
    assert!(size_a > 100 && size_b > 100);

    let mut archive = SlotArchive::empty();
    let mut entries = std::collections::BTreeMap::new();
    for (pkg, h, key, len) in [
        ("dep_a", "0123456789abcdef", ha, data_a.len() as u64),
        ("dep_b", "fedcba9876543210", hb, data_b.len() as u64),
    ] {
        entries.insert(
            format!(".fingerprint/{pkg}-{h}/lib-{pkg}"),
            pack::Entry {
                link: None,
                hash: key.clone(),
                size: len,
                mtime: std::time::Duration::from_secs(1),
                #[cfg(unix)]
                mode: 0o644,
            },
        );
        entries.insert(
            format!("deps/lib{pkg}-{h}.rlib"),
            pack::Entry {
                link: None,
                hash: key,
                size: len,
                mtime: std::time::Duration::from_secs(1),
                #[cfg(unix)]
                mode: 0o644,
            },
        );
    }
    archive.buckets.insert(
        "debug".into(),
        pack::BucketManifest {
            logical_bytes: 360,
            entries,
        },
    );
    let mut meta = Meta::new(
        proj.clone(),
        proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.workspace_members = vec!["app".into()];
    meta.lock_hash = Some(lock_hash);
    meta.toolchain_key = Some("0123456789abcdef".into());

    let _ = store.harvest_archive_to_pool(&archive, &meta)?;
    let pool = PoolIndex::load(&store.root)?;
    assert_eq!(pool.crate_count(), 0);
    Ok(())
}

#[test]
fn collect_refreshes_meta_bytes_after_removing_live_incremental() -> Result<()> {
    let (_temp, mut store) = temp_store()?;
    store.policy.incremental_days = Some(0);
    let proj = store.root.join("app");
    fs::create_dir_all(&proj)?;
    let mut meta = Meta::new(
        proj.clone(),
        proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.last_used = now_secs().saturating_sub(5 * 86_400);
    meta.bytes = 2048;
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::create_dir_all(slot.join("target/debug/incremental"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 512])?;
    fs::write(slot.join("target/debug/incremental/state"), vec![2u8; 1536])?;
    write_json(&slot.join("meta.json"), &meta)?;

    let _ = store.collect(CollectOpts {
        apply: true,
        prune: true,
        ..Default::default()
    })?;
    let updated: Meta = read_json(&slot.join("meta.json"))?;
    assert_eq!(updated.bytes, 512);
    Ok(())
}

#[test]
fn collect_reports_pool_only_objects_and_disk_bytes() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let proj = store.root.join("app");
    fs::create_dir_all(&proj)?;
    let lock_path = proj.join("Cargo.lock");
    fs::write(
        &lock_path,
        "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nchecksum = \"1111111111111111\"\n",
    )?;
    let lock_hash = crate::fs_util::sha256_file(&lock_path, 1 << 20)?.unwrap();

    let src = proj.join("libfoo.rlib");
    let payload = vec![42u8; 4096];
    fs::write(&src, &payload)?;
    let key = blob::publish_file(&store.objects, &src, payload.len() as u64)?;
    let obj_len = fs::metadata(store.objects.join(&key))?.len();

    let mut entries = BTreeMap::new();
    let fp = "0123456789abcdef";
    entries.insert(
        format!(".fingerprint/foo-{fp}/lib-foo"),
        pack::Entry {
            link: None,
            hash: key.clone(),
            size: payload.len() as u64,
            mtime: std::time::Duration::from_secs(1),
            #[cfg(unix)]
            mode: 0o644,
        },
    );
    entries.insert(
        format!("deps/libfoo-{fp}.rlib"),
        pack::Entry {
            link: None,
            hash: key,
            size: payload.len() as u64,
            mtime: std::time::Duration::from_secs(1),
            #[cfg(unix)]
            mode: 0o644,
        },
    );
    let mut archive = SlotArchive::empty();
    archive.buckets.insert(
        "debug".into(),
        pack::BucketManifest {
            logical_bytes: (payload.len() * 2) as u64,
            entries,
        },
    );
    let mut meta = Meta::new(
        proj.clone(),
        proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.workspace_members = vec!["app".into()];
    meta.lock_hash = Some(lock_hash);
    meta.toolchain_key = Some("0123456789abcdef".into());
    assert!(store.harvest_archive_to_pool(&archive, &meta)?);

    let report = store.collect(CollectOpts::default())?;
    assert_eq!(report["archive_objects_bytes"], 0);
    assert_eq!(report["pool_objects_bytes"], obj_len);
    assert_eq!(report["pool_only_objects_bytes"], obj_len);
    let before = report["before_bytes"].as_u64().unwrap();
    let disk = report["before_disk_bytes"].as_u64().unwrap();
    assert!(disk <= before);
    Ok(())
}

#[test]
fn prune_candidates_detached_skips_when_store_lock_held_or_archive_unreadable() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let slot_a = store.slots.join("a".repeat(64));
    let slot_b = store.slots.join("b".repeat(64));
    fs::create_dir_all(&slot_a)?;
    fs::create_dir_all(&slot_b)?;
    let hash = "c".repeat(64);
    let obj = store.objects.join(&hash);
    fs::write(&obj, b"keep-me")?;
    let candidates: HashSet<String> = [hash.clone()].into_iter().collect();

    prune_candidates_detached(
        &store.root,
        &store.objects,
        &store.gc_lock,
        &store.store_lock,
        &slot_a,
        candidates.clone(),
    );
    assert!(obj.exists());

    let Store {
        root,
        objects,
        gc_lock,
        store_lock,
        _guard,
        ..
    } = store;
    drop(_guard);

    fs::write(slot_b.join("archive.json"), b"{corrupt")?;
    prune_candidates_detached(
        &root,
        &objects,
        &gc_lock,
        &store_lock,
        &slot_a,
        candidates.clone(),
    );
    assert!(obj.exists());

    fs::remove_file(slot_b.join("archive.json"))?;
    prune_candidates_detached(&root, &objects, &gc_lock, &store_lock, &slot_a, candidates);
    assert!(!obj.exists());
    Ok(())
}

#[test]
fn restore_quarantines_dependent_sub_buckets_when_parent_corrupt() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let meta = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::create_dir_all(slot.join("target/debug/incremental"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
    fs::write(slot.join("target/debug/deps/a.pdb"), vec![2u8; 4096])?;
    fs::write(slot.join("target/debug/incremental/state"), vec![3u8; 4096])?;
    write_json(&slot.join("meta.json"), &meta)?;
    pack::freeze_slot_filtered(&slot, &store.objects, false)?;

    let archive = SlotArchive::read(&slot)?;
    let parent_hash = archive.buckets["debug"].entries["deps/a.rlib"].hash.clone();
    fs::write(store.objects.join(&parent_hash), b"corrupt")?;

    store.restore(&slot, &RestoreFilter::All)?;
    assert!(!slot.join("archive.json").exists());
    assert!(!slot.join("target/debug/deps/a.pdb").exists());
    assert!(!slot.join("target/debug/incremental/state").exists());
    Ok(())
}

#[test]
fn collect_evicts_zero_ref_hot_entries_and_preserves_per_slot_bytes() -> Result<()> {
    let (_temp, mut store) = temp_store()?;
    store.policy.inactive_days = Some(0);
    let proj_a = store.root.join("proj_a");
    let proj_b = store.root.join("proj_b");
    fs::create_dir_all(&proj_a)?;
    fs::create_dir_all(&proj_b)?;
    let meta_a = Meta::new(
        proj_a.clone(),
        proj_a.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let meta_b = Meta::new(
        proj_b.clone(),
        proj_b.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot_a = store.slots.join(meta_a.id()?);
    let slot_b = store.slots.join(meta_b.id()?);
    fs::create_dir_all(slot_a.join("target/debug/deps"))?;
    fs::create_dir_all(slot_b.join("target/debug/deps"))?;
    let file_a = slot_a.join("target/debug/deps/shared.rlib");
    let file_b = slot_b.join("target/debug/deps/shared.rlib");
    fs::write(&file_a, vec![7u8; 4096])?;
    fs::hard_link(&file_a, &file_b)?;
    write_json(&slot_a.join("meta.json"), &meta_a)?;
    write_json(&slot_b.join("meta.json"), &meta_b)?;

    let status = store.collect(CollectOpts::default())?;
    assert_eq!(status["slots"][0]["bytes"], 4096);
    assert_eq!(status["slots"][1]["bytes"], 4096);
    assert_eq!(status["before_bytes"], 4096);

    let src = store.root.join("evict.rlib");
    fs::write(&src, vec![9u8; 128 * 1024])?;
    let key = blob::publish_file(&store.objects, &src, 128 * 1024)?;
    let hot_file = store.hot.join(&key);
    fs::copy(&src, &hot_file)?;
    let mut archive = SlotArchive::empty();
    let mut entries = BTreeMap::new();
    entries.insert(
        "deps/libevict-0123456789abcdef.rlib".into(),
        pack::Entry {
            link: None,
            hash: key.clone(),
            size: 128 * 1024,
            mtime: std::time::Duration::from_secs(1),
            #[cfg(unix)]
            mode: 0o644,
        },
    );
    archive.buckets.insert(
        "debug".into(),
        pack::BucketManifest {
            logical_bytes: 128 * 1024,
            entries,
        },
    );
    let mut meta_c = Meta::new(
        store.root.join("proj_c"),
        store
            .root
            .join("proj_c/target")
            .to_string_lossy()
            .into_owned(),
        "default".into(),
    );
    meta_c.last_used = 0;
    let slot_c = store.slots.join(meta_c.id()?);
    fs::create_dir_all(&slot_c)?;
    write_json(&slot_c.join("meta.json"), &meta_c)?;
    write_json(&slot_c.join("archive.json"), &archive)?;

    let _ = store.collect(CollectOpts {
        apply: true,
        prune: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert!(!hot_file.exists());
    Ok(())
}

#[test]
fn collect_evicts_all_hardlinked_slots_and_hot_when_over_max_size() -> Result<()> {
    let (_temp, mut store) = temp_store()?;
    store.policy.max_size = Some(1024);
    store.policy.min_free_space = None;
    store.policy.inactive_days = None;
    store.policy.incremental_days = None;

    let proj_a = store.root.join("proj_a");
    let proj_b = store.root.join("proj_b");
    fs::create_dir_all(&proj_a)?;
    fs::create_dir_all(&proj_b)?;
    let meta_a = Meta::new(
        proj_a.clone(),
        proj_a.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let meta_b = Meta::new(
        proj_b.clone(),
        proj_b.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot_a = store.slots.join(meta_a.id()?);
    let slot_b = store.slots.join(meta_b.id()?);
    fs::create_dir_all(slot_a.join("target/debug/deps"))?;
    fs::create_dir_all(slot_b.join("target/debug/deps"))?;

    let file_a = slot_a.join("target/debug/deps/shared.rlib");
    let file_b = slot_b.join("target/debug/deps/shared.rlib");
    let hot_file = store.hot.join("e".repeat(64));
    fs::write(&file_a, vec![0x7Au8; 128 * 1024])?;
    fs::hard_link(&file_a, &file_b)?;
    fs::hard_link(&file_a, &hot_file)?;
    write_json(&slot_a.join("meta.json"), &meta_a)?;
    write_json(&slot_b.join("meta.json"), &meta_b)?;

    let report = store.collect(CollectOpts {
        apply: true,
        prune: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert!(!slot_a.exists());
    assert!(!slot_b.exists());
    assert!(!hot_file.exists());
    assert_eq!(report["planned_removal_bytes"], 128 * 1024);
    assert_eq!(report["hot_bytes"], 0);
    Ok(())
}

#[test]
fn restore_removes_hot_copy_even_when_gc_lock_is_shared() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let meta = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
    write_json(&slot.join("meta.json"), &meta)?;
    pack::freeze_slot_filtered(&slot, &store.objects, false)?;

    let archive = SlotArchive::read(&slot)?;
    let parent_hash = archive.buckets["debug"].entries["deps/a.rlib"].hash.clone();
    let hot_copy = store.hot.join(&parent_hash);
    fs::write(&hot_copy, vec![1u8; 4096])?;
    fs::write(store.objects.join(&parent_hash), b"corrupt")?;

    let _gc_shared = open_lock_shared(&store.gc_lock)?;
    store.restore(&slot, &RestoreFilter::All)?;
    assert!(!hot_copy.exists());
    assert!(!slot.join("archive.json").exists());
    Ok(())
}

#[test]
fn restore_removes_corrupt_blob_from_pool_and_prune_clears_quarantine() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let meta = Meta::new(
        store.root.join("p"),
        store.root.join("p/target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target/debug/deps"))?;
    fs::write(slot.join("target/debug/deps/a.rlib"), vec![1u8; 4096])?;
    write_json(&slot.join("meta.json"), &meta)?;
    pack::freeze_slot_filtered(&slot, &store.objects, false)?;

    let archive = SlotArchive::read(&slot)?;
    let entry = &archive.buckets["debug"].entries["deps/a.rlib"];
    let bad_hash = entry.hash.clone();
    let mut pool = PoolIndex::default();
    pool.profiles.insert(
        "debug".to_owned(),
        BTreeMap::from([(
            "a".to_owned(),
            crate::pool::PoolCrate {
                pkg: "a".to_owned(),
                hash: bad_hash.clone(),
                lock_pkgs: vec![1],
                toolchain_key: Some("tc".to_owned()),
                last_used: now_secs(),
                logical_bytes: entry.size,
                entries: BTreeMap::from([("deps/a.rlib".to_owned(), entry.clone())]),
            },
        )]),
    );
    pool.save(&store.root)?;
    fs::write(store.objects.join(&bad_hash), b"corrupt")?;

    store.restore(&slot, &RestoreFilter::All)?;
    let pool_after = PoolIndex::load(&store.root)?;
    assert_eq!(pool_after.crate_count(), 0);
    assert!(store.root.join("quarantine").is_dir());

    let kept = store.collect(CollectOpts {
        apply: true,
        prune: true,
        keep_recent_quarantine: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert_eq!(kept["quarantine_bytes"], 7);
    assert!(store.root.join("quarantine").is_dir());

    let cleared = store.collect(CollectOpts {
        apply: true,
        prune: true,
        keep_recent_quarantine: false,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert!(
        cleared["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "quarantine")
    );
    assert_eq!(cleared["quarantine_bytes"], 0);
    assert!(!store.root.join("quarantine").exists());
    Ok(())
}

#[test]
fn quarantine_retention_uses_filename_timestamp_over_old_mtime() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let q_dir = store.root.join("quarantine");
    fs::create_dir_all(&q_dir)?;
    let hash_recent = "a".repeat(64);
    let hash_old = "b".repeat(64);
    let now_nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let old_nanos = now_nanos.saturating_sub(8 * 86_400 * 1_000_000_000);
    let recent_file = q_dir.join(format!("{hash_recent}-{now_nanos}-0"));
    let old_file = q_dir.join(format!("{hash_old}-{old_nanos}-0"));
    fs::write(&recent_file, vec![1u8; 100])?;
    fs::write(&old_file, vec![2u8; 200])?;
    let month_ago = SystemTime::now() - std::time::Duration::from_secs(30 * 86_400);
    fs::File::options()
        .write(true)
        .open(&recent_file)?
        .set_modified(month_ago)?;

    let report = store.collect(CollectOpts {
        apply: true,
        prune: true,
        keep_recent_quarantine: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert!(recent_file.exists());
    assert!(!old_file.exists());
    assert_eq!(report["quarantine_bytes"], 100);
    assert_eq!(report["planned_removal_bytes"], 200);
    Ok(())
}

#[test]
fn record_background_status_rejects_unrecognized_owner_and_keeps_commands_independent() -> Result<()>
{
    let temp = tempfile::tempdir()?;
    let base = temp.path();
    let managed = base.join("managed-v1");
    fs::create_dir_all(&managed)?;

    record_background_status_at(base, "pack", false, Some("err"));
    assert!(!managed.join("bg-status.json").exists());

    write_json(&managed.join("owner"), &"other-tool")?;
    record_background_status_at(base, "pack", false, Some("err"));
    assert!(!managed.join("bg-status.json").exists());

    write_json(&managed.join("owner"), &"dyrust-managed-v1")?;
    record_background_status_at(base, "pack", false, Some("pack boom"));
    record_background_status_at(base, "prune", true, None);
    let status = read_background_status(&managed).unwrap();
    assert_eq!(status["pack"]["ok"], false);
    assert_eq!(status["pack"]["error"], "pack boom");
    assert_eq!(status["prune"]["ok"], true);
    Ok(())
}

#[test]
fn quarantine_hardlinks_credit_reclaimed_bytes_once() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let q_dir = store.root.join("quarantine");
    fs::create_dir_all(&q_dir)?;
    let hash = "c".repeat(64);
    let now_nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let old_nanos = now_nanos.saturating_sub(8 * 86_400 * 1_000_000_000);
    let q1 = q_dir.join(format!("{hash}-{old_nanos}-0"));
    let q2 = q_dir.join(format!("{hash}-{old_nanos}-1"));
    fs::write(&q1, vec![7u8; 4096])?;
    fs::hard_link(&q1, &q2)?;

    let preview = store.collect(CollectOpts {
        apply: false,
        prune: true,
        keep_recent_quarantine: true,
        ..Default::default()
    })?;
    assert_eq!(preview["quarantine_bytes"], 4096);
    assert_eq!(preview["planned_removal_bytes"], 4096);

    let applied = store.collect(CollectOpts {
        apply: true,
        prune: true,
        keep_recent_quarantine: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert_eq!(applied["planned_removal_bytes"], 4096);
    assert_eq!(applied["quarantine_bytes"], 0);
    assert!(!q_dir.exists());
    Ok(())
}

#[test]
fn collect_dry_run_matches_apply_for_missing_pool_blob() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let missing_hash = "d".repeat(64);
    let mut pool = PoolIndex::default();
    pool.profiles.insert(
        "debug".to_owned(),
        BTreeMap::from([(
            "dead".to_owned(),
            crate::pool::PoolCrate {
                pkg: "dep".to_owned(),
                hash: missing_hash.clone(),
                lock_pkgs: vec![1],
                toolchain_key: Some("tc".to_owned()),
                last_used: 1,
                logical_bytes: 123,
                entries: BTreeMap::from([(
                    "deps/libdep.rlib".to_owned(),
                    pack::Entry {
                        link: None,
                        hash: missing_hash,
                        size: 123,
                        mtime: std::time::Duration::from_secs(1),
                        #[cfg(unix)]
                        mode: 0o644,
                    },
                )]),
            },
        )]),
    );
    pool.save(&store.root)?;

    let preview = store.collect(CollectOpts {
        apply: false,
        prune: true,
        ..Default::default()
    })?;
    assert_eq!(preview["pool_crates"], 0);
    assert_eq!(PoolIndex::load(&store.root)?.crate_count(), 1);

    let applied = store.collect(CollectOpts {
        apply: true,
        prune: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert_eq!(applied["pool_crates"], 0);
    assert_eq!(PoolIndex::load(&store.root)?.crate_count(), 0);
    Ok(())
}

#[test]
fn collect_handles_directory_blob_in_both_modes_without_deleting_it() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let dir_hash = "e".repeat(64);
    let dir_blob = store.objects.join(&dir_hash);
    fs::create_dir_all(&dir_blob)?;
    fs::write(dir_blob.join("keep.txt"), b"keep")?;

    let mut pool = PoolIndex::default();
    pool.profiles.insert(
        "debug".to_owned(),
        BTreeMap::from([(
            "dir_blob".to_owned(),
            crate::pool::PoolCrate {
                pkg: "dep".to_owned(),
                hash: dir_hash.clone(),
                lock_pkgs: vec![1],
                toolchain_key: Some("tc".to_owned()),
                last_used: 1,
                logical_bytes: 4,
                entries: BTreeMap::from([(
                    "deps/libdep.rlib".to_owned(),
                    pack::Entry {
                        link: None,
                        hash: dir_hash,
                        size: 4,
                        mtime: std::time::Duration::from_secs(1),
                        #[cfg(unix)]
                        mode: 0o644,
                    },
                )]),
            },
        )]),
    );
    pool.save(&store.root)?;

    let preview = store.collect(CollectOpts {
        apply: false,
        prune: true,
        ..Default::default()
    })?;
    assert_eq!(preview["pool_crates"], 0);
    assert!(
        preview["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "skip_unsafe_orphan")
    );
    assert_eq!(PoolIndex::load(&store.root)?.crate_count(), 1);
    assert!(dir_blob.is_dir());

    let applied = store.collect(CollectOpts {
        apply: true,
        prune: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert_eq!(applied["pool_crates"], 0);
    assert!(
        applied["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "skip_unsafe_orphan")
    );
    assert_eq!(PoolIndex::load(&store.root)?.crate_count(), 0);
    assert!(dir_blob.is_dir());
    Ok(())
}

#[test]
fn quarantine_external_hardlink_does_not_inflate_reclaimed_bytes() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let q_dir = store.root.join("quarantine");
    fs::create_dir_all(&q_dir)?;
    let hash = "f".repeat(64);
    let now_nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let old_nanos = now_nanos.saturating_sub(8 * 86_400 * 1_000_000_000);
    let q_file = q_dir.join(format!("{hash}-{old_nanos}-0"));
    let external = store.root.join("external-keep.bin");
    fs::write(&q_file, vec![9u8; 4096])?;
    fs::hard_link(&q_file, &external)?;

    let preview = store.collect(CollectOpts {
        apply: false,
        prune: true,
        keep_recent_quarantine: true,
        ..Default::default()
    })?;
    assert_eq!(preview["quarantine_bytes"], 4096);
    assert_eq!(preview["planned_removal_bytes"], 0);

    let applied = store.collect(CollectOpts {
        apply: true,
        prune: true,
        keep_recent_quarantine: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert_eq!(applied["planned_removal_bytes"], 0);
    assert_eq!(applied["quarantine_bytes"], 0);
    assert!(!q_dir.exists());
    assert!(external.is_file());
    Ok(())
}

#[cfg(unix)]
#[test]
fn collect_handles_symlink_orphan_in_objects_and_quarantine_safely() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let target = store.root.join("outside-target.bin");
    fs::write(&target, b"keep-me")?;
    let sym_hash = "1".repeat(64);
    let obj_link = store.objects.join(&sym_hash);
    std::os::unix::fs::symlink(&target, &obj_link)?;

    let q_dir = store.root.join("quarantine");
    fs::create_dir_all(&q_dir)?;
    let q_link = q_dir.join(format!("{}-1-0", "2".repeat(64)));
    std::os::unix::fs::symlink(&target, &q_link)?;

    let mut pool = PoolIndex::default();
    pool.profiles.insert(
        "debug".to_owned(),
        BTreeMap::from([(
            "sym_blob".to_owned(),
            crate::pool::PoolCrate {
                pkg: "dep".to_owned(),
                hash: sym_hash.clone(),
                lock_pkgs: vec![1],
                toolchain_key: Some("tc".to_owned()),
                last_used: 1,
                logical_bytes: 7,
                entries: BTreeMap::from([(
                    "deps/libdep.rlib".to_owned(),
                    pack::Entry {
                        link: None,
                        hash: sym_hash,
                        size: 7,
                        mtime: std::time::Duration::from_secs(1),
                        mode: 0o644,
                    },
                )]),
            },
        )]),
    );
    pool.save(&store.root)?;

    let preview = store.collect(CollectOpts {
        apply: false,
        prune: true,
        ..Default::default()
    })?;
    assert_eq!(preview["pool_crates"], 0);
    assert!(
        preview["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "skip_unsafe_orphan")
    );
    assert_eq!(PoolIndex::load(&store.root)?.crate_count(), 1);
    assert!(obj_link.symlink_metadata()?.file_type().is_symlink());
    assert!(q_link.symlink_metadata()?.file_type().is_symlink());

    let applied = store.collect(CollectOpts {
        apply: true,
        prune: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert_eq!(applied["pool_crates"], 0);
    assert!(
        applied["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "skip_unsafe_orphan")
    );
    assert_eq!(PoolIndex::load(&store.root)?.crate_count(), 0);
    assert!(obj_link.symlink_metadata()?.file_type().is_symlink());
    assert!(q_link.symlink_metadata()?.file_type().is_symlink());
    assert_eq!(fs::read(&target)?, b"keep-me");
    Ok(())
}

#[test]
fn quarantine_external_hardlink_satisfies_max_size_without_evicting_slot() -> Result<()> {
    let (_temp, mut store) = temp_store()?;
    let proj = store.root.join("proj");
    fs::create_dir_all(&proj)?;
    let meta = Meta::new(
        proj.clone(),
        proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&deps)?;
    let slot_bytes = 64 * 1024u64;
    fs::write(deps.join("liba.rlib"), vec![1u8; 64 * 1024])?;
    write_json(&slot.join("meta.json"), &meta)?;

    let q_dir = store.root.join("quarantine");
    fs::create_dir_all(&q_dir)?;
    let hash = "3".repeat(64);
    let now_nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let old_nanos = now_nanos.saturating_sub(8 * 86_400 * 1_000_000_000);
    let q_file = q_dir.join(format!("{hash}-{old_nanos}-0"));
    let external = store.root.join("external-keep.bin");
    fs::write(&q_file, vec![9u8; 4096])?;
    fs::hard_link(&q_file, &external)?;

    store.policy.max_size = Some(slot_bytes);
    store.policy.min_free_space = None;

    let preview = store.collect(CollectOpts {
        apply: false,
        prune: true,
        keep_recent_quarantine: true,
        ..Default::default()
    })?;
    assert_eq!(preview["planned_removal_bytes"], 0);
    assert!(
        !preview["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "evict")
    );

    let applied = store.collect(CollectOpts {
        apply: true,
        prune: true,
        keep_recent_quarantine: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert_eq!(applied["planned_removal_bytes"], 0);
    assert_eq!(applied["quarantine_bytes"], 0);
    assert!(
        !applied["actions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["action"] == "evict")
    );
    assert!(deps.join("liba.rlib").is_file());
    assert!(external.is_file());
    Ok(())
}

#[test]
fn maintain_preserves_protected_incremental_when_external_quarantine_satisfies_max_size()
-> Result<()> {
    let (_temp, mut store) = temp_store()?;
    let proj = store.root.join("proj");
    fs::create_dir_all(&proj)?;
    let meta = Meta::new(
        proj.clone(),
        proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    let deps = slot.join("target/debug/deps");
    let inc = slot.join("target/debug/incremental");
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(&inc)?;
    fs::write(deps.join("liba.rlib"), vec![1u8; 64 * 1024])?;
    let inc_file = inc.join("state");
    fs::write(&inc_file, vec![2u8; 4096])?;
    write_json(&slot.join("meta.json"), &meta)?;
    fs::write(slot.join("lease.lock"), b"")?;

    let q_dir = store.root.join("quarantine");
    fs::create_dir_all(&q_dir)?;
    let hash = "4".repeat(64);
    let now_nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let old_nanos = now_nanos.saturating_sub(8 * 86_400 * 1_000_000_000);
    let q_file = q_dir.join(format!("{hash}-{old_nanos}-0"));
    let external = store.root.join("external-keep.bin");
    fs::write(&q_file, vec![9u8; 4096])?;
    fs::hard_link(&q_file, &external)?;

    store.policy.enabled = true;
    store.policy.max_size = Some(68 * 1024);
    store.policy.min_free_space = None;

    store.maintain(Some(&slot), true)?;
    assert!(!q_dir.exists());
    assert!(inc_file.is_file());
    assert!(external.is_file());
    Ok(())
}

#[test]
fn open_with_deadline_returns_busy_when_store_lock_is_held() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let lock_path = temp.path().join(".dyrust-storage.lock");
    let _held = open_lock(&lock_path)?;
    let start = std::time::Instant::now();
    let deadline = start + std::time::Duration::from_millis(80);
    let err = match Store::acquire_store_lock(&lock_path, Some(deadline)) {
        Ok(_) => anyhow::bail!("expected Busy error while store lock is held"),
        Err(err) => err,
    };
    assert!(err.is::<auto::Busy>(), "unexpected error: {err:#}");
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
    Ok(())
}

#[test]
fn lease_begin_restores_idle_meta_when_slot_sync_fails() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store_dir = temp.path().join("store");
    let proj = temp.path().join("proj");
    fs::create_dir_all(&store_dir)?;
    fs::create_dir_all(&proj)?;
    let store = Store::temp_at(store_dir.clone())?;
    let target_dir = proj.join("target").to_string_lossy().into_owned();
    let meta = Meta::new(proj.clone(), target_dir.clone(), "default".into());
    let slot_path = store.slots.join(meta.id()?);
    fs::create_dir_all(&slot_path)?;
    write_json(&slot_path.join("meta.json"), &meta)?;

    let req = |s: Store| crate::lease::LeaseRequest {
        store: s,
        project: proj.clone(),
        target_dir: target_dir.clone(),
        slot: "default".into(),
        restore_filter: pack::RestoreFilter::Profiles {
            profile: Some("debug".into()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: false,
            include_debuginfo: false,
            include_host_for_targets: false,
        },
        clean_action: auto::CleanAction::None,
        recover_quarantine: false,
        workspace_members: HashSet::new(),
        workspace_member_info: Vec::new(),
        toolchain_arg: None,
        lean_test: false,
    };

    {
        let _guard = crate::fs_util::fail_sync_dir_on(slot_path.clone());
        assert!(crate::lease::Lease::begin(req(store)).is_err());
    }
    let after: Meta = read_json(&slot_path.join("meta.json"))?;
    assert!(!after.running);
    assert!(after.recoverable);

    let store2 = Store::temp_at(store_dir)?;
    let lease = crate::lease::Lease::begin(req(store2))?;
    lease.abort()?;
    Ok(())
}

#[test]
fn lease_begin_skips_gc_without_stranding_slot_when_thread_spawn_fails() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store_dir = temp.path().join("store");
    let proj = temp.path().join("proj");
    fs::create_dir_all(&store_dir)?;
    fs::create_dir_all(&proj)?;
    let mut store = Store::temp_at(store_dir)?;
    store.policy.incremental_days = Some(0);
    let target_dir = proj.join("target").to_string_lossy().into_owned();
    let mut meta = Meta::new(proj.clone(), target_dir.clone(), "default".into());
    meta.last_used = 0;
    let slot_path = store.slots.join(meta.id()?);
    fs::create_dir_all(&slot_path)?;
    write_json(&slot_path.join("meta.json"), &meta)?;

    let mut archive = SlotArchive::empty();
    let mut entries = BTreeMap::new();
    entries.insert(
        "state".into(),
        pack::Entry {
            link: None,
            hash: "5".repeat(64),
            size: 16,
            mtime: std::time::Duration::from_secs(1),
            #[cfg(unix)]
            mode: 0o644,
        },
    );
    archive.buckets.insert(
        "debug@incremental".into(),
        pack::BucketManifest {
            logical_bytes: 16,
            entries,
        },
    );
    archive.buckets.insert(
        "release".into(),
        pack::BucketManifest {
            logical_bytes: 16,
            entries: BTreeMap::from([(
                "deps/libkeep.rlib".into(),
                pack::Entry {
                    link: None,
                    hash: "6".repeat(64),
                    size: 16,
                    mtime: std::time::Duration::from_secs(1),
                    #[cfg(unix)]
                    mode: 0o644,
                },
            )]),
        },
    );
    write_json(&slot_path.join("archive.json"), &archive)?;
    let obj_path = store.objects.join("5".repeat(64));
    fs::write(&obj_path, b"placeholder-blob")?;

    let _guard = crate::lease::fail_gc_spawn_once();
    let lease = crate::lease::Lease::begin(crate::lease::LeaseRequest {
        store,
        project: proj,
        target_dir,
        slot: "default".into(),
        restore_filter: pack::RestoreFilter::Profiles {
            profile: Some("debug".into()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: false,
            include_debuginfo: false,
            include_host_for_targets: false,
        },
        clean_action: auto::CleanAction::None,
        recover_quarantine: false,
        workspace_members: HashSet::new(),
        workspace_member_info: Vec::new(),
        toolchain_arg: None,
        lean_test: false,
    })?;
    lease.abort()?;
    let after: Meta = read_json(&slot_path.join("meta.json"))?;
    assert!(!after.running);
    assert!(after.recoverable);
    assert!(obj_path.is_file());
    Ok(())
}

#[test]
fn open_at_base_rollback_preserves_swapped_root_and_unexpected_files() -> Result<()> {
    let temp1 = tempfile::tempdir()?;
    let base1 = temp1.path().join("base1");
    let root1 = base1.join("managed-v1");
    let moved1 = temp1.path().join("moved-root1");
    let swap1 = temp1.path().join("swap-root1");
    fs::create_dir(&swap1)?;
    fs::write(swap1.join("foreign.txt"), b"keep-swapped-root")?;
    AFTER_STORE_INIT_MARKER_HOOK.with(|slot| {
        *slot.borrow_mut() = Some((
            root1.clone(),
            Box::new(move |r: &Path, _| {
                let _ = fs::rename(r, &moved1);
                let _ = fs::rename(&swap1, r);
            }),
        ));
    });
    let _fail1 = crate::fs_util::fail_sync_dir_on(base1.clone());
    assert!(Store::open_at_base(base1).is_err());
    assert_eq!(fs::read(root1.join("foreign.txt"))?, b"keep-swapped-root");

    let temp2 = tempfile::tempdir()?;
    let base2 = temp2.path().join("base2");
    let root2 = base2.join("managed-v1");
    AFTER_STORE_INIT_MARKER_HOOK.with(|slot| {
        *slot.borrow_mut() = Some((
            root2.clone(),
            Box::new(|r: &Path, _| {
                let _ = fs::write(r.join("unexpected.txt"), b"keep-unexpected-file");
            }),
        ));
    });
    let _fail2 = crate::fs_util::fail_sync_dir_on(base2.clone());
    assert!(Store::open_at_base(base2).is_err());
    assert!(!root2.join("owner").exists());
    assert_eq!(
        fs::read(root2.join("unexpected.txt"))?,
        b"keep-unexpected-file"
    );
    Ok(())
}

#[test]
fn cleanup_slot_temps_preserves_staging_dir_with_unknown_entries() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let mut owned_file = slot_staging_dir(&store.slots)?;
    let file_dir = owned_file.path().to_owned();
    let marker_file = file_dir.join("meta.json");
    write_json(&marker_file, &serde_json::json!({"ok": true}))?;
    owned_file.record_owned_file("meta.json")?;
    let unknown_file = file_dir.join("foreign.txt");
    fs::write(&unknown_file, b"keep-foreign-file")?;
    drop(owned_file);
    assert_eq!(fs::read(&unknown_file)?, b"keep-foreign-file");
    cleanup_slot_temps(&store.slots)?;
    assert_eq!(fs::read(&unknown_file)?, b"keep-foreign-file");

    let mut owned_sub = slot_staging_dir(&store.slots)?;
    let sub_dir = owned_sub.path().to_owned();
    let nested = sub_dir.join("unexpected-dir");
    fs::create_dir(&nested)?;
    let nested_file = nested.join("keep.bin");
    fs::write(&nested_file, b"keep-nested")?;
    owned_sub.disarm();
    cleanup_slot_temps(&store.slots)?;
    assert_eq!(fs::read(&nested_file)?, b"keep-nested");
    Ok(())
}

#[test]
fn slot_staging_refuses_to_overwrite_replaced_owner_marker() -> Result<()> {
    let (_temp, store) = temp_store()?;
    let mut staged = slot_staging_dir(&store.slots)?;
    let dir = staged.path().to_owned();
    let marker = dir.join(SLOT_STAGING_OWNER_FILE);
    let swap = store.root.join("replaced-owner");
    fs::write(&swap, b"{\"owner\":\"foreign\"}")?;
    fs::rename(&swap, &marker)?;
    fs::write(dir.join("meta.json"), b"{}")?;
    assert!(staged.record_owned_file("meta.json").is_err());
    drop(staged);
    assert_eq!(fs::read(&marker)?, b"{\"owner\":\"foreign\"}");
    Ok(())
}

#[test]
fn lease_begin_rejects_unexpected_staging_entry() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let base = temp.path().join("store-base");
    let store = Store::open_at_base(base)?;
    let proj = temp.path().join("proj");
    let target = proj.join("target");
    fs::create_dir_all(&target)?;
    let expected_slot = store.slots.join(
        Meta::new(
            proj.clone(),
            target.to_string_lossy().into_owned(),
            "default".into(),
        )
        .id()?,
    );
    let foreign_path = std::rc::Rc::new(std::cell::RefCell::new(None));
    let fp = foreign_path.clone();
    crate::lease::set_before_lease_staging_publish_hook(
        proj.clone(),
        Box::new(move |staged_path| {
            let foreign = staged_path.join("unexpected.txt");
            let _ = fs::write(&foreign, b"keep-lease-foreign");
            *fp.borrow_mut() = Some(foreign);
        }),
    );
    let res = crate::lease::Lease::begin(crate::lease::LeaseRequest {
        store,
        project: proj,
        target_dir: target.to_string_lossy().into_owned(),
        slot: "default".into(),
        restore_filter: pack::RestoreFilter::All,
        clean_action: crate::auto::CleanAction::None,
        recover_quarantine: false,
        workspace_members: HashSet::new(),
        workspace_member_info: Vec::new(),
        toolchain_arg: None,
        lean_test: false,
    });
    assert!(res.is_err());
    assert!(!expected_slot.exists());
    let foreign = foreign_path.borrow_mut().take().unwrap();
    assert_eq!(fs::read(&foreign)?, b"keep-lease-foreign");
    Ok(())
}

#[test]
fn remove_slot_preserves_unexpected_file_across_error_and_reopen() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let base = temp.path().join("store-base");
    let store = Store::open_at_base(base.clone())?;
    let meta = Meta::new(
        store.root.join("proj"),
        store
            .root
            .join("proj/target")
            .to_string_lossy()
            .into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    fs::create_dir_all(slot.join("target/debug"))?;
    fs::write(slot.join("target/debug/a.bin"), b"orig")?;
    let foreign_path = std::rc::Rc::new(std::cell::RefCell::new(None));
    let fp = foreign_path.clone();
    meta::set_before_remove_slot_delete_hook(
        store.slots.clone(),
        Box::new(move |moved| {
            let foreign = moved.join("unexpected.txt");
            let _ = fs::write(&foreign, b"keep-remove-foreign");
            *fp.borrow_mut() = Some(foreign);
        }),
    );
    assert!(remove_slot(&slot).is_err());
    let foreign = foreign_path.borrow_mut().take().unwrap();
    assert_eq!(fs::read(&foreign)?, b"keep-remove-foreign");
    drop(store);
    let _reopened = Store::open_at_base(base)?;
    assert_eq!(fs::read(&foreign)?, b"keep-remove-foreign");
    Ok(())
}

#[cfg(unix)]
#[test]
fn uninitialized_managed_report_handles_non_utf8_root() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let bad_root = PathBuf::from(OsStr::from_bytes(b"/tmp/dyrust-\xff"));
    let report = uninitialized_managed_report(&bad_root);
    assert!(report["root"].is_string());
}

#[test]
fn lease_begin_persists_unsafe_seed_rollback_and_blocks_second_lease() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let base = temp.path().join("store-base");
    let store = Store::open_at_base(base.clone())?;
    let proj = temp.path().join("proj");
    let target = proj.join("target");
    fs::create_dir_all(&proj)?;
    fs::write(proj.join("Cargo.toml"), "[package]\nname = \"proj\"\n")?;
    fs::write(proj.join("Cargo.lock"), "version = 3\n")?;
    let expected_slot = store.slots.join(
        Meta::new(
            proj.clone(),
            target.to_string_lossy().into_owned(),
            "default".into(),
        )
        .id()?,
    );
    crate::seed::set_fail_seed_slot_unsafe_once(true);
    let first = crate::lease::Lease::begin(crate::lease::LeaseRequest {
        store,
        project: proj.clone(),
        target_dir: target.to_string_lossy().into_owned(),
        slot: "default".into(),
        restore_filter: pack::RestoreFilter::Profiles {
            profile: Some("debug".into()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: false,
            include_debuginfo: false,
            include_host_for_targets: false,
        },
        clean_action: crate::auto::CleanAction::None,
        recover_quarantine: false,
        workspace_members: HashSet::new(),
        workspace_member_info: Vec::new(),
        toolchain_arg: None,
        lean_test: false,
    });
    let _ = crate::seed::set_fail_seed_slot_unsafe_once(false);
    assert!(first.is_err());
    assert!(expected_slot.join("seed-pending.json").is_file());

    let store2 = Store::open_at_base(base)?;
    let second = crate::lease::Lease::begin(crate::lease::LeaseRequest {
        store: store2,
        project: proj,
        target_dir: target.to_string_lossy().into_owned(),
        slot: "default".into(),
        restore_filter: pack::RestoreFilter::Profiles {
            profile: Some("debug".into()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: false,
            include_debuginfo: false,
            include_host_for_targets: false,
        },
        clean_action: crate::auto::CleanAction::None,
        recover_quarantine: false,
        workspace_members: HashSet::new(),
        workspace_member_info: Vec::new(),
        toolchain_arg: None,
        lean_test: false,
    });
    assert!(second.is_err());
    assert!(expected_slot.join("seed-pending.json").is_file());
    Ok(())
}

#[test]
fn pending_seed_slot_is_excluded_from_pack_harvest_and_recovers_via_full_clean() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let base = temp.path().join("store-base");
    let store = Store::open_at_base(base.clone())?;
    let proj = temp.path().join("proj");
    let target = proj.join("target");
    fs::create_dir_all(&proj)?;
    fs::write(proj.join("Cargo.toml"), "[package]\nname = \"proj\"\n")?;
    let mut meta = Meta::new(
        proj.clone(),
        target.to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.builds = 1;
    meta.running = false;
    meta.last_used = 0;
    meta.workspace_members = vec!["proj".into()];
    let slot = store.slots.join(meta.id()?);
    let release_deps = slot.join("target/doc");
    fs::create_dir_all(&release_deps)?;
    fs::write(release_deps.join("index.html"), b"archived-payload")?;
    pack::freeze_slot_filtered(&slot, &store.objects, false)?;
    let archive = pack::SlotArchive::read(&slot)?;
    let archived_hashes = archive.all_hashes();
    assert!(!archived_hashes.is_empty());

    fs::create_dir_all(target.join("debug/deps"))?;
    fs::write(
        target.join("CACHEDIR.TAG"),
        "Signature: 8a477f597d28d172789f06886806bc55\n",
    )?;
    fs::write(target.join("debug/deps/app.bin"), vec![0x11u8; 4096])?;

    let debug_deps = slot.join("target/debug/deps");
    fs::create_dir_all(&debug_deps)?;
    let live_file = debug_deps.join("liblive.rlib");
    fs::write(&live_file, b"live-payload")?;
    let rel_deps = slot.join("target/release/deps");
    fs::create_dir_all(&rel_deps)?;
    let live_rel_file = rel_deps.join("librel.rlib");
    fs::write(&live_rel_file, b"live-rel-payload")?;
    let prov_path = slot.join("workspace-provenance.json");
    fs::write(&prov_path, b"{\"version\":2,\"profiles\":{}}")?;
    write_json(&slot.join("meta.json"), &meta)?;

    let control_in_place = store.collect(CollectOpts {
        apply: false,
        pack_days: Some(0),
        cold_only: false,
        in_place: true,
        in_place_fast: false,
        include_target: true,
        include_cargo_home: false,
        only_slot: None,
        prune: false,
        clear_pool: false,
        keep_recent_quarantine: false,
        include_quarantined: false,
        gc_exclusive: false,
        protected: None,
    })?;
    let control_actions = control_in_place["actions"].as_array().unwrap();
    assert!(
        control_actions.iter().any(|a| a["scope"].is_null()),
        "expected slot preview in positive control: {control_actions:?}"
    );
    assert!(
        control_actions.iter().any(|a| a["scope"] == "target"),
        "expected external target preview in positive control: {control_actions:?}"
    );

    write_json(
        &slot.join(SEED_PENDING_FILE),
        &serde_json::json!({ "profile": "debug" }),
    )?;
    assert!(is_slot_quarantined(&slot));

    let preview_archive = store.collect(CollectOpts {
        apply: false,
        pack_days: Some(0),
        cold_only: false,
        in_place: false,
        in_place_fast: false,
        include_target: false,
        include_cargo_home: false,
        only_slot: None,
        prune: false,
        clear_pool: false,
        keep_recent_quarantine: false,
        include_quarantined: false,
        gc_exclusive: false,
        protected: None,
    })?;
    assert_eq!(preview_archive["actions"].as_array().unwrap().len(), 0);
    let preview_in_place = store.collect(CollectOpts {
        apply: false,
        pack_days: Some(0),
        cold_only: false,
        in_place: true,
        in_place_fast: false,
        include_target: true,
        include_cargo_home: false,
        only_slot: None,
        prune: false,
        clear_pool: false,
        keep_recent_quarantine: false,
        include_quarantined: false,
        gc_exclusive: false,
        protected: None,
    })?;
    assert_eq!(preview_in_place["actions"].as_array().unwrap().len(), 0);

    // A second eligible slot sharing proj/target must still suppress scope="target".
    let mut alt_meta = Meta::new(
        proj.clone(),
        target.to_string_lossy().into_owned(),
        "alt".into(),
    );
    alt_meta.builds = 1;
    alt_meta.running = false;
    alt_meta.last_used = 0;
    let alt_slot = store.slots.join(alt_meta.id()?);
    fs::create_dir_all(alt_slot.join("target/debug/deps"))?;
    fs::write(alt_slot.join("target/debug/deps/libalt.rlib"), b"alt")?;
    write_json(&alt_slot.join("meta.json"), &alt_meta)?;
    let preview_shared = store.collect(CollectOpts {
        apply: false,
        pack_days: Some(0),
        cold_only: false,
        in_place: true,
        in_place_fast: false,
        include_target: true,
        include_cargo_home: false,
        only_slot: None,
        prune: false,
        clear_pool: false,
        keep_recent_quarantine: false,
        include_quarantined: false,
        gc_exclusive: false,
        protected: None,
    })?;
    assert!(
        preview_shared["actions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|a| a["scope"] != "target"),
        "shared external target must stay suppressed: {preview_shared:?}"
    );
    fs::remove_dir_all(&alt_slot)?;

    assert!(!store.harvest_slot_to_pool(&slot, &meta)?);
    let size = pack::size(&slot.join("target"))?;
    store.pack_test(&slot, &meta, size)?;
    assert!(live_file.is_file());
    assert!(live_rel_file.is_file());

    let _ = store.collect(CollectOpts {
        apply: true,
        pack_days: Some(0),
        cold_only: false,
        in_place: false,
        in_place_fast: false,
        include_target: false,
        include_cargo_home: false,
        only_slot: None,
        prune: true,
        clear_pool: false,
        keep_recent_quarantine: false,
        include_quarantined: false,
        gc_exclusive: false,
        protected: None,
    })?;
    assert!(live_file.is_file());
    assert!(live_rel_file.is_file());
    for hash in &archived_hashes {
        assert!(
            store.objects.join(hash).is_file(),
            "GC removed object still referenced by quarantined slot: {hash}"
        );
    }

    drop(store);
    let store_drop = Store::open_at_base(base.clone())?;
    let drop_res = crate::lease::Lease::begin(crate::lease::LeaseRequest {
        store: store_drop,
        project: proj.clone(),
        target_dir: target.to_string_lossy().into_owned(),
        slot: "default".into(),
        restore_filter: pack::RestoreFilter::All,
        clean_action: crate::auto::CleanAction::DropBuckets {
            profile: Some("debug".into()),
            doc: false,
        },
        recover_quarantine: false,
        workspace_members: HashSet::from(["proj".into()]),
        workspace_member_info: Vec::new(),
        toolchain_arg: None,
        lean_test: false,
    });
    assert!(drop_res.is_err());
    assert!(is_slot_quarantined(&slot));

    for bad_args in [
        vec!["clean", "--target", "x86_64-unknown-linux-musl"],
        vec!["clean", "--color", "--dry-run"],
        vec!["clean", "--color=invalid"],
        vec!["--color=invalid", "clean"],
        vec!["clean", "-qv"],
        vec!["clean", "--bogus"],
    ] {
        let mut cmd = std::process::Command::new("cargo");
        cmd.args(&bad_args);
        let (restore_filter, clean_action) = crate::auto::requested_restore(&cmd);
        let recover_quarantine = crate::auto::is_unscoped_quarantine_clean(&cmd);
        let store_bad = Store::open_at_base(base.clone())?;
        let bad_res = crate::lease::Lease::begin(crate::lease::LeaseRequest {
            store: store_bad,
            project: proj.clone(),
            target_dir: target.to_string_lossy().into_owned(),
            slot: "default".into(),
            restore_filter,
            clean_action,
            recover_quarantine,
            workspace_members: HashSet::from(["proj".into()]),
            workspace_member_info: Vec::new(),
            toolchain_arg: None,
            lean_test: false,
        });
        assert!(bad_res.is_err(), "expected rejection for {bad_args:?}");
        assert!(is_slot_quarantined(&slot));
        assert!(live_file.is_file());
        assert!(live_rel_file.is_file());
    }

    let store_clean = Store::open_at_base(base.clone())?;
    let clean_lease = crate::lease::Lease::begin(crate::lease::LeaseRequest {
        store: store_clean,
        project: proj.clone(),
        target_dir: target.to_string_lossy().into_owned(),
        slot: "default".into(),
        restore_filter: pack::RestoreFilter::All,
        clean_action: crate::auto::CleanAction::Full,
        recover_quarantine: true,
        workspace_members: HashSet::from(["proj".into()]),
        workspace_member_info: Vec::new(),
        toolchain_arg: None,
        lean_test: false,
    })?;
    assert!(!is_slot_quarantined(&slot));
    assert!(!live_file.exists());
    assert!(!live_rel_file.exists());
    assert!(!prov_path.exists());
    clean_lease.abort()?;

    write_restore_quarantine(&slot, "injected restore quarantine")?;
    assert!(is_slot_quarantined(&slot));
    let store_rq_bad = Store::open_at_base(base.clone())?;
    assert!(
        crate::lease::Lease::begin(crate::lease::LeaseRequest {
            store: store_rq_bad,
            project: proj.clone(),
            target_dir: target.to_string_lossy().into_owned(),
            slot: "default".into(),
            restore_filter: pack::RestoreFilter::All,
            clean_action: crate::auto::CleanAction::Full,
            recover_quarantine: false,
            workspace_members: HashSet::from(["proj".into()]),
            workspace_member_info: Vec::new(),
            toolchain_arg: None,
            lean_test: false,
        })
        .is_err()
    );
    let store_rq_ok = Store::open_at_base(base.clone())?;
    let rq_lease = crate::lease::Lease::begin(crate::lease::LeaseRequest {
        store: store_rq_ok,
        project: proj.clone(),
        target_dir: target.to_string_lossy().into_owned(),
        slot: "default".into(),
        restore_filter: pack::RestoreFilter::All,
        clean_action: crate::auto::CleanAction::Full,
        recover_quarantine: true,
        workspace_members: HashSet::from(["proj".into()]),
        workspace_member_info: Vec::new(),
        toolchain_arg: None,
        lean_test: false,
    })?;
    assert!(!is_slot_quarantined(&slot));
    rq_lease.abort()?;

    let store_next = Store::open_at_base(base)?;
    let next_lease = crate::lease::Lease::begin(crate::lease::LeaseRequest {
        store: store_next,
        project: proj,
        target_dir: target.to_string_lossy().into_owned(),
        slot: "default".into(),
        restore_filter: pack::RestoreFilter::All,
        clean_action: crate::auto::CleanAction::None,
        recover_quarantine: false,
        workspace_members: HashSet::from(["proj".into()]),
        workspace_member_info: Vec::new(),
        toolchain_arg: None,
        lean_test: false,
    })?;
    next_lease.abort()?;
    Ok(())
}

#[test]
fn restore_defer_gc_stops_on_quarantined_restore_even_with_corrupt_cas_and_valid_hot() -> Result<()>
{
    let temp = tempfile::tempdir()?;
    let base = temp.path().join("store-base");
    let store = Store::open_at_base(base)?;
    let proj = temp.path().join("proj");
    let target = proj.join("target");
    fs::create_dir_all(&proj)?;
    let meta = Meta::new(
        proj,
        target.to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    let hash_id = "8888888888888888";
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&deps)?;
    let mut payload = Vec::with_capacity(64 * 1024);
    let mut state = 0x1234_5678u32;
    for _ in 0..(64 * 1024) {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        payload.push(u8::try_from(state >> 24).unwrap());
    }
    let rlib_rel = format!("deps/libext_dep-{hash_id}.rlib");
    fs::write(slot.join("target/debug").join(&rlib_rel), &payload)?;
    pack::freeze_slot_filtered(&slot, &store.objects, false)?;
    let archive = pack::SlotArchive::read(&slot)?;
    let archive_entry = &archive.buckets["debug"].entries[&rlib_rel];
    let blob_hash = archive_entry.hash.clone();

    // Place a healthy hot copy and corrupt the CAS blob payload while keeping header/size intact.
    fs::create_dir_all(&store.hot)?;
    let hot_path = store.hot.join(&blob_hash);
    fs::write(&hot_path, &payload)?;
    let hot_file = fs::OpenOptions::new().write(true).open(&hot_path)?;
    hot_file.set_modified(
        std::time::UNIX_EPOCH
            .checked_add(archive_entry.mtime)
            .unwrap(),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        hot_file.set_permissions(fs::Permissions::from_mode(archive_entry.mode & 0o777))?;
    }
    drop(hot_file);
    let obj_path = store.objects.join(&blob_hash);
    let mut obj_bytes = fs::read(&obj_path)?;
    assert!(obj_bytes.len() > 64);
    let mid = obj_bytes.len() / 2;
    obj_bytes[mid] ^= 0xff;
    fs::write(&obj_path, &obj_bytes)?;
    assert!(blob::quick_verify(&store.objects, &blob_hash).is_ok());
    assert!(
        blob::quick_verify_sized(&store.objects, &blob_hash, u64::try_from(payload.len())?).is_ok()
    );

    fs::create_dir_all(&deps)?;
    fs::write(slot.join("target/debug").join(&rlib_rel), b"previous-live")?;
    pack::set_before_restore_publish_hook(
        "debug".to_owned(),
        Box::new(move |staging| {
            let _ = fs::write(staging.join(&rlib_rel), b"tampered!");
        }),
    );
    let _g = pack::set_fail_restore_rejected_rollback_once(true);
    let err = store
        .restore_defer_gc(&slot, &pack::RestoreFilter::All, &["proj".into()])
        .unwrap_err();
    let _ = pack::set_fail_restore_rejected_rollback_once(false);
    assert!(err.is::<pack::RestoreQuarantineError>(), "{err:#}");
    assert!(slot.join(RESTORE_PENDING_FILE).is_file());
    assert!(slot.join("archive.json").is_file());
    Ok(())
}

#[test]
fn restore_defer_gc_quarantines_on_competing_dest_with_corrupt_cas_and_valid_hot() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let base = temp.path().join("store-base");
    let store = Store::open_at_base(base)?;
    let proj = temp.path().join("proj");
    let target = proj.join("target");
    fs::create_dir_all(&proj)?;
    let meta = Meta::new(
        proj,
        target.to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot = store.slots.join(meta.id()?);
    let hash_id = "9999999999999999";
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&deps)?;
    let mut payload = Vec::with_capacity(64 * 1024);
    let mut state = 0x8765_4321u32;
    for _ in 0..(64 * 1024) {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        payload.push(u8::try_from(state >> 24).unwrap());
    }
    let rlib_rel = format!("deps/libext_dep-{hash_id}.rlib");
    fs::write(slot.join("target/debug").join(&rlib_rel), &payload)?;
    pack::freeze_slot_filtered(&slot, &store.objects, false)?;
    assert!(!slot.join("target/debug").exists());
    let archive = pack::SlotArchive::read(&slot)?;
    let archive_entry = &archive.buckets["debug"].entries[&rlib_rel];
    let blob_hash = archive_entry.hash.clone();

    fs::create_dir_all(&store.hot)?;
    let hot_path = store.hot.join(&blob_hash);
    fs::write(&hot_path, &payload)?;
    let hot_file = fs::OpenOptions::new().write(true).open(&hot_path)?;
    hot_file.set_modified(
        std::time::UNIX_EPOCH
            .checked_add(archive_entry.mtime)
            .unwrap(),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        hot_file.set_permissions(fs::Permissions::from_mode(archive_entry.mode & 0o777))?;
    }
    drop(hot_file);
    let obj_path = store.objects.join(&blob_hash);
    let mut obj_bytes = fs::read(&obj_path)?;
    let mid = obj_bytes.len() / 2;
    obj_bytes[mid] ^= 0xff;
    fs::write(&obj_path, &obj_bytes)?;
    assert!(
        blob::quick_verify_sized(&store.objects, &blob_hash, u64::try_from(payload.len())?).is_ok()
    );

    let competing_file = slot.join("target/debug/competing.txt");
    let cf = competing_file.clone();
    pack::set_before_restore_publish_hook(
        "debug".to_owned(),
        Box::new(move |_| {
            let _ = fs::create_dir_all(cf.parent().unwrap());
            let _ = fs::write(&cf, b"competing-dest");
        }),
    );
    let err = store
        .restore_defer_gc(&slot, &pack::RestoreFilter::All, &["proj".into()])
        .unwrap_err();
    assert!(err.is::<pack::RestoreQuarantineError>(), "{err:#}");
    assert!(slot.join(RESTORE_PENDING_FILE).is_file());
    assert!(slot.join("archive.json").is_file());
    assert_eq!(fs::read(&competing_file)?, b"competing-dest");
    Ok(())
}

#[test]
fn restore_defer_gc_quarantines_on_competing_debuginfo_and_rejects_unsafe_dest_with_corrupt_cas()
-> Result<()> {
    let make_corrupt_cas_hot_fixture =
        |temp: &tempfile::TempDir, with_pdb: bool| -> Result<(Store, PathBuf, PathBuf)> {
            let store = Store::open_at_base(temp.path().join("store-base"))?;
            let proj = temp.path().join("proj");
            let target = proj.join("target");
            fs::create_dir_all(&proj)?;
            let meta = Meta::new(
                proj,
                target.to_string_lossy().into_owned(),
                "default".into(),
            );
            let slot = store.slots.join(meta.id()?);
            let hash_id = "8888888888888888";
            let deps = slot.join("target/debug/deps");
            fs::create_dir_all(&deps)?;
            let mut payload = Vec::with_capacity(64 * 1024);
            let mut state = 0x5678_1234u32;
            for _ in 0..(64 * 1024) {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                payload.push(u8::try_from(state >> 24).unwrap());
            }
            let rlib_rel = format!("deps/libext_dep-{hash_id}.rlib");
            fs::write(slot.join("target/debug").join(&rlib_rel), &payload)?;
            if with_pdb {
                fs::write(deps.join("app.pdb"), b"archived-pdb")?;
            }
            pack::freeze_slot_filtered(&slot, &store.objects, false)?;
            let archive = pack::SlotArchive::read(&slot)?;
            let archive_entry = &archive.buckets["debug"].entries[&rlib_rel];
            let blob_hash = archive_entry.hash.clone();
            fs::create_dir_all(&store.hot)?;
            let hot_path = store.hot.join(&blob_hash);
            fs::write(&hot_path, &payload)?;
            let hot_file = fs::OpenOptions::new().write(true).open(&hot_path)?;
            hot_file.set_modified(
                std::time::UNIX_EPOCH
                    .checked_add(archive_entry.mtime)
                    .unwrap(),
            )?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                hot_file.set_permissions(fs::Permissions::from_mode(archive_entry.mode & 0o777))?;
            }
            drop(hot_file);
            let obj_path = store.objects.join(&blob_hash);
            let mut obj_bytes = fs::read(&obj_path)?;
            let mid = obj_bytes.len() / 2;
            obj_bytes[mid] ^= 0xff;
            fs::write(&obj_path, &obj_bytes)?;
            let pdb_path = slot.join("target/debug/deps/app.pdb");
            Ok((store, slot, pdb_path))
        };

    // Case 1: competing @debuginfo file must quarantine rather than discard debug@debuginfo.
    let temp1 = tempfile::tempdir()?;
    let (store1, slot1, pdb_path) = make_corrupt_cas_hot_fixture(&temp1, true)?;
    assert!(
        pack::SlotArchive::read(&slot1)?
            .buckets
            .contains_key("debug@debuginfo")
    );
    let pdb_copy = pdb_path.clone();
    pack::set_before_merge_publish_file_hook(
        pdb_path.clone(),
        Box::new(move |_| {
            let _ = fs::create_dir_all(pdb_copy.parent().unwrap());
            let _ = fs::write(&pdb_copy, b"competing-pdb");
        }),
    );
    let err1 = store1
        .restore_defer_gc(&slot1, &pack::RestoreFilter::All, &["proj".into()])
        .unwrap_err();
    assert!(err1.is::<pack::RestoreQuarantineError>(), "{err1:#}");
    assert!(slot1.join(RESTORE_PENDING_FILE).is_file());
    assert!(
        pack::SlotArchive::read(&slot1)?
            .buckets
            .contains_key("debug@debuginfo")
    );
    assert_eq!(fs::read(&pdb_path)?, b"competing-pdb");

    // Case 2: pre-existing regular file at target/debug must fail as RestorePublishError.
    let temp2 = tempfile::tempdir()?;
    let (store2, slot2, _) = make_corrupt_cas_hot_fixture(&temp2, false)?;
    let unsafe_dest = slot2.join("target/debug");
    fs::create_dir_all(unsafe_dest.parent().unwrap())?;
    fs::write(&unsafe_dest, b"unsafe-file")?;
    let err2 = store2
        .restore_defer_gc(&slot2, &pack::RestoreFilter::All, &["proj".into()])
        .unwrap_err();
    assert!(err2.is::<pack::RestorePublishError>(), "{err2:#}");
    assert!(!err2.is::<pack::RestoreQuarantineError>());
    assert!(!slot2.join(RESTORE_PENDING_FILE).exists());
    assert!(
        pack::SlotArchive::read(&slot2)?
            .buckets
            .contains_key("debug")
    );
    assert_eq!(fs::read(&unsafe_dest)?, b"unsafe-file");

    // Case 3: staging verification failure with corrupt CAS + healthy hot must not discard debug.
    let temp3 = tempfile::tempdir()?;
    let (store3, slot3, _) = make_corrupt_cas_hot_fixture(&temp3, false)?;
    pack::set_before_staged_verify_hook(
        "debug".to_owned(),
        Box::new(|staging| {
            let _ = fs::write(staging.join("unexpected.keep"), b"keep-staged");
        }),
    );
    let err3 = store3
        .restore_defer_gc(&slot3, &pack::RestoreFilter::All, &["proj".into()])
        .unwrap_err();
    assert!(
        !err3.chain().any(|c| c.is::<blob::BlobDecodeError>()),
        "{err3:#}"
    );
    assert!(
        pack::SlotArchive::read(&slot3)?
            .buckets
            .contains_key("debug")
    );
    let mut found_kept = false;
    for entry in fs::read_dir(&slot3)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".dyrust-preserved-")
        {
            let cand = entry.path().join("unexpected.keep");
            if cand.is_file() {
                assert_eq!(fs::read(&cand)?, b"keep-staged");
                found_kept = true;
            }
        }
    }
    assert!(found_kept);
    Ok(())
}

#[test]
fn quarantined_slot_survives_expiry_orphan_budget_and_doctor_until_prune_all() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let base = temp.path().join("store-base");
    let mut store = Store::open_at_base(base)?;
    store.policy.enabled = true;
    store.policy.inactive_days = Some(0);
    store.policy.incremental_days = Some(0);
    store.policy.max_size = Some(1);
    let missing_proj = temp.path().join("deleted-proj");
    let mut meta = Meta::new(
        missing_proj.clone(),
        missing_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.builds = 1;
    meta.running = false;
    meta.last_used = 0;
    let slot = store.slots.join(meta.id()?);
    let inc_obj_dir = slot.join("target/release/incremental");
    fs::create_dir_all(&inc_obj_dir)?;
    fs::write(inc_obj_dir.join("archived-inc.bin"), b"archived-inc-bytes")?;
    pack::freeze_slot_filtered(&slot, &store.objects, true)?;
    let archive = pack::SlotArchive::read(&slot)?;
    let inc_hashes = archive.all_hashes();
    assert!(!inc_hashes.is_empty());

    let live_inc = slot.join("target/debug/incremental/state.bin");
    fs::create_dir_all(live_inc.parent().unwrap())?;
    fs::write(&live_inc, b"live-inc")?;

    let preserved_backup = slot.join(".dyrust-preserved-test/old/keep.bin");
    fs::create_dir_all(preserved_backup.parent().unwrap())?;
    fs::write(&preserved_backup, b"keep-backup")?;
    write_json(&slot.join("meta.json"), &meta)?;
    write_restore_quarantine(&slot, "preserve-across-gc")?;

    let _ = store.collect(CollectOpts {
        apply: true,
        prune: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert!(slot.join(RESTORE_PENDING_FILE).is_file());
    assert!(preserved_backup.is_file());
    assert!(live_inc.is_file());
    for h in &inc_hashes {
        assert!(store.objects.join(h).is_file());
    }

    store.maintain(Some(&slot), true)?;
    assert!(slot.join(RESTORE_PENDING_FILE).is_file());
    assert!(preserved_backup.is_file());
    assert!(live_inc.is_file());

    let doctor_plans = super::cli::reclaim_orphans_and_expired_incrementals_in(&mut store)?;
    let slot_str = slot.to_string_lossy();
    assert!(
        !doctor_plans.iter().any(|p| p["path"]
            .as_str()
            .is_some_and(|s| s.starts_with(slot_str.as_ref()))),
        "doctor reclaimed quarantined slot: {doctor_plans:?}"
    );
    assert!(slot.join(RESTORE_PENDING_FILE).is_file());
    assert!(preserved_backup.is_file());
    assert!(live_inc.is_file());
    for h in &inc_hashes {
        assert!(store.objects.join(h).is_file());
    }

    let _ = store.collect(CollectOpts {
        apply: true,
        prune: true,
        clear_pool: true,
        include_quarantined: true,
        gc_exclusive: true,
        ..Default::default()
    })?;
    assert!(!slot.exists());
    Ok(())
}

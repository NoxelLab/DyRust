use super::*;
use std::time::Duration;

fn dummy_entry(hash: &str, size: u64, link: Option<&str>) -> pack::Entry {
    pack::Entry {
        link: link.map(str::to_owned),
        hash: hash.to_owned(),
        size,
        mtime: Duration::from_secs(0),
        #[cfg(unix)]
        mode: 0o644,
    }
}

#[test]
fn extracts_only_external_dependencies_without_build_scripts() {
    let mut entries = pack::Archive::new();
    entries.insert(
        ".fingerprint/ext_dep-0123456789abcdef/lib-ext_dep".into(),
        dummy_entry("a", 1, None),
    );
    entries.insert(
        ".fingerprint/ws-pkg-1111111111111111/lib-ws_pkg".into(),
        dummy_entry("b", 1, None),
    );
    entries.insert(
        ".fingerprint/has_build-2222222222222222/lib-has_build".into(),
        dummy_entry("c", 1, None),
    );
    entries.insert(
        "build/has_build-2222222222222222/out".into(),
        dummy_entry("", 0, None),
    );
    entries.insert(
        ".fingerprint/script_dep-3333333333333333/lib-script_dep".into(),
        dummy_entry("d", 1, None),
    );
    entries.insert(
        ".fingerprint/script_dep-3333333333333333/run-build-script-build".into(),
        dummy_entry("e", 1, None),
    );
    let mut members = HashSet::new();
    members.insert("ws-pkg".to_owned());

    let hashes = extract_safe_hashes_from_entries(&entries, &members);
    assert_eq!(hashes.len(), 1);
    assert!(hashes.contains("0123456789abcdef"));
    assert!(should_seed_path(
        "deps/libext_dep-0123456789abcdef.rmeta",
        &hashes
    ));
    assert!(!should_seed_path(
        "deps/libws_pkg-1111111111111111.rlib",
        &hashes
    ));
    assert!(!should_seed_path(
        "deps/libhas_build-2222222222222222.rlib",
        &hashes
    ));
    assert!(!should_seed_path(
        "deps/libscript_dep-3333333333333333.rlib",
        &hashes
    ));
}

#[test]
fn extract_safe_hashes_blocks_library_crate_sharing_package_name_with_build_script() {
    let mut entries = pack::Archive::new();
    entries.insert(
        ".fingerprint/serde-1111111111111111/lib-serde".into(),
        dummy_entry("a", 1, None),
    );
    entries.insert(
        ".fingerprint/serde-2222222222222222/build-script-build-script-build".into(),
        dummy_entry("b", 1, None),
    );
    entries.insert(
        ".fingerprint/pure-dep-3333333333333333/lib-pure_dep".into(),
        dummy_entry("c", 1, None),
    );
    let hashes = extract_safe_hashes_from_entries(&entries, &HashSet::new());
    assert_eq!(hashes.len(), 1);
    assert!(hashes.contains("3333333333333333"));
    assert!(!hashes.contains("1111111111111111"));
    assert!(!hashes.contains("2222222222222222"));
}

#[test]
fn extract_safe_crates_detaches_external_hardlinks_for_standalone_restore() {
    let mut entries = pack::Archive::new();
    entries.insert(
        ".fingerprint/ext_dep-0123456789abcdef/lib-ext_dep".into(),
        dummy_entry("a", 10, None),
    );
    entries.insert(
        "deps/libext_dep-0123456789abcdef.rlib".into(),
        dummy_entry("b", 100, Some("deps/other-9999999999999999.rlib")),
    );
    entries.insert(
        "deps/libext_dep-0123456789abcdef.rmeta".into(),
        dummy_entry("b", 100, Some("deps/libext_dep-0123456789abcdef.rlib")),
    );
    let crates = extract_safe_crates_from_entries(&entries, &HashSet::new());
    let (_, _, subset, logical) = &crates["ext_dep-0123456789abcdef"];
    assert!(
        subset["deps/libext_dep-0123456789abcdef.rlib"]
            .link
            .is_none()
    );
    assert_eq!(
        subset["deps/libext_dep-0123456789abcdef.rmeta"]
            .link
            .as_deref(),
        Some("deps/libext_dep-0123456789abcdef.rlib")
    );
    assert_eq!(*logical, 110);
}

#[test]
fn failed_pool_restore_does_not_pollute_main_staging() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().to_owned();
    let objects = root.join("objects");
    fs::create_dir(&objects)?;
    let src_ok = root.join("ok.bin");
    fs::write(&src_ok, b"valid-data")?;
    let h_ok = crate::blob::publish_file(&objects, &src_ok, 10)?;
    let h_bad = "f".repeat(64);
    fs::write(objects.join(&h_bad), b"corrupt")?;

    let mut entries = pack::Archive::new();
    entries.insert(
        ".fingerprint/dep_a-0123456789abcdef/lib-dep_a".into(),
        dummy_entry(&h_ok, 10, None),
    );
    entries.insert(
        "deps/libdep_a-0123456789abcdef.rmeta".into(),
        dummy_entry(&h_bad, 10, None),
    );
    let mut archive = pack::SlotArchive::empty();
    archive.buckets.insert(
        "debug".into(),
        pack::BucketManifest {
            logical_bytes: 20,
            entries,
        },
    );
    let lock_map = BTreeMap::from([("dep_a".into(), vec![42u64])]);
    let mut pool = PoolIndex::default();
    assert!(pool.harvest_archive(&archive, &lock_map, &HashSet::new(), Some("tc-1"), &objects)?);
    pool.save(&root)?;

    let store = Store::temp_at(root.clone())?;
    let staging = pack::staging_dir(&root)?;
    fs::create_dir_all(staging.path().join("deps"))?;
    fs::write(staging.path().join("deps/sentinel"), b"keep")?;

    let wanted: HashSet<u64> = [42u64].into_iter().collect();
    let empty_dirs = HashSet::new();
    let empty_hashes = HashSet::new();
    let empty_members = HashSet::new();
    let mut ctx = SeedCtx {
        store: &store,
        profile: "debug",
        slot_dir: &root,
        staging: staging.path(),
        min_free: 0,
        wanted_fps: &wanted,
        workspace_members: &empty_members,
        toolchain_key: Some("tc-1"),
        existing_dirs: &empty_dirs,
        existing_hashes: &empty_hashes,
        seeded_hashes: HashSet::new(),
    };
    let bytes = seed_from_pool(&mut ctx);
    assert_eq!(bytes, 0);
    assert!(!staging.path().join(".fingerprint").exists());
    assert_eq!(fs::read(staging.path().join("deps/sentinel"))?, b"keep");
    Ok(())
}

#[test]
fn packed_sibling_partial_match_filters_by_lockfile_and_accumulates() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().to_owned();
    let store = Store::temp_at(root.clone())?;
    let src_ok = root.join("ok.bin");
    fs::write(&src_ok, b"valid-data")?;
    let h_ok = crate::blob::publish_file(&store.objects, &src_ok, 10)?;

    let make_sibling =
        |name: &str, lock_toml: &str, crates: &[(&str, &str)]| -> Result<CandidateSlot> {
            let proj = root.join(name);
            fs::create_dir_all(&proj)?;
            fs::write(proj.join("Cargo.lock"), lock_toml)?;
            let mut entries = pack::Archive::new();
            for (pkg, hash) in crates {
                entries.insert(
                    format!(".fingerprint/{pkg}-{hash}/lib-{pkg}"),
                    dummy_entry(&h_ok, 10, None),
                );
                entries.insert(
                    format!("deps/lib{pkg}-{hash}.rmeta"),
                    dummy_entry(&h_ok, 10, None),
                );
            }
            let mut archive = pack::SlotArchive::empty();
            archive.buckets.insert(
                "debug".into(),
                pack::BucketManifest {
                    logical_bytes: (crates.len() * 20) as u64,
                    entries,
                },
            );
            let slot_dir = root.join(format!("slot-{name}"));
            fs::create_dir_all(&slot_dir)?;
            crate::fs_util::write_json(&slot_dir.join("archive.json"), &archive)?;
            let mut meta = crate::store::Meta::new(
                proj.clone(),
                root.join(format!("target-{name}"))
                    .to_string_lossy()
                    .into_owned(),
                "default".into(),
            );
            meta.lock_hash = crate::fs_util::sha256_file(&proj.join("Cargo.lock"), 1 << 20)?;
            meta.toolchain_key = Some("tc-1".into());
            crate::fs_util::write_json(&slot_dir.join("meta.json"), &meta)?;
            Ok((false, 1, false, 0, slot_dir, meta))
        };

    let lock_dest = root.join("dest-Cargo.lock");
    let lock_a = "version = 3\n\n[[package]]\nname = \"wanted_a\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"unwanted\"\nversion = \"2.0.0\"\n";
    let lock_b = "version = 3\n\n[[package]]\nname = \"wanted_b\"\nversion = \"1.0.0\"\n";
    let lock_c = "version = 3\n\n[[package]]\nname = \"from_none\"\nversion = \"1.0.0\"\n";
    let lock_d = "version = 3\n\n[[package]]\nname = \"wanted_a\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"wanted_b\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"from_none\"\nversion = \"1.0.0\"\n";
    fs::write(&lock_dest, lock_d)?;
    let wanted = lock_all_fingerprints(&lock_dest)?;

    let cand_a = make_sibling(
        "a",
        lock_a,
        &[
            ("wanted_a", "1111111111111111"),
            ("unwanted", "2222222222222222"),
        ],
    )?;
    let cand_b = make_sibling("b", lock_b, &[("wanted_b", "3333333333333333")])?;
    let mut cand_none = make_sibling("c", lock_c, &[("from_none", "4444444444444444")])?;
    cand_none.5.toolchain_key = None;

    let staging = pack::staging_dir(&root)?;
    let empty_dirs = HashSet::new();
    let empty_hashes = HashSet::new();
    let empty_members = HashSet::new();
    let mut ctx = SeedCtx {
        store: &store,
        profile: "debug",
        slot_dir: &root,
        staging: staging.path(),
        min_free: 0,
        wanted_fps: &wanted,
        workspace_members: &empty_members,
        toolchain_key: Some("tc-1"),
        existing_dirs: &empty_dirs,
        existing_hashes: &empty_hashes,
        seeded_hashes: HashSet::new(),
    };
    let bytes = seed_from_packed_siblings(&mut ctx, vec![cand_a, cand_b, cand_none]);
    assert_eq!(bytes, 40);
    assert!(
        staging
            .path()
            .join("deps/libwanted_a-1111111111111111.rmeta")
            .is_file()
    );
    assert!(
        staging
            .path()
            .join("deps/libwanted_b-3333333333333333.rmeta")
            .is_file()
    );
    assert!(
        !staging
            .path()
            .join("deps/libunwanted-2222222222222222.rmeta")
            .exists()
    );
    assert!(
        !staging
            .path()
            .join("deps/libfrom_none-4444444444444444.rmeta")
            .exists()
    );
    Ok(())
}

#[test]
fn try_seed_skips_slot_with_held_lease_lock() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().to_owned();
    let store = Store::temp_at(root.clone())?;
    let proj_src = root.join("src_proj");
    let proj_dst = root.join("dst_proj");
    fs::create_dir_all(&proj_src)?;
    fs::create_dir_all(&proj_dst)?;
    let lock_text = "version = 3\n\n[[package]]\nname = \"dep_a\"\nversion = \"1.0.0\"\n";
    let lock_dst = proj_dst.join("Cargo.lock");
    fs::write(proj_src.join("Cargo.lock"), lock_text)?;
    fs::write(&lock_dst, lock_text)?;
    let lock_hash = crate::fs_util::sha256_file(&lock_dst, 16 << 20)?.unwrap_or_default();
    let lock_packages = crate::lockfile::lock_package_fingerprints(&lock_dst)?;

    let mut meta = crate::store::Meta::new(
        proj_src,
        root.join("src_target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.lock_hash = Some(lock_hash.clone());
    meta.lock_packages = lock_packages.clone();
    let sibling = store.slots.join(meta.id()?);
    fs::create_dir_all(sibling.join("target/debug/.fingerprint/dep_a-1111111111111111"))?;
    fs::create_dir_all(sibling.join("target/debug/deps"))?;
    fs::write(
        sibling.join("target/debug/.fingerprint/dep_a-1111111111111111/lib-dep_a"),
        b"fp",
    )?;
    fs::write(
        sibling.join("target/debug/deps/libdep_a-1111111111111111.rmeta"),
        b"rmeta",
    )?;
    crate::fs_util::write_json(&sibling.join("meta.json"), &meta)?;

    let dst_slot = store.slots.join("dst-slot");
    let dst_target = dst_slot.join("target");
    fs::create_dir_all(&dst_slot)?;

    let _held = crate::fs_util::open_lock(&sibling.join("lease.lock"))?;
    let members = HashSet::new();
    assert!(
        try_seed(SeedRequest {
            store: &store,
            dest_target: &dst_target,
            profile: "debug",
            lock_path: &lock_dst,
            lock_hash: &lock_hash,
            lock_packages: &lock_packages,
            preferred_slot: "default",
            workspace_members: &members,
            toolchain_key: None,
            dest_project: lock_dst.parent().unwrap(),
            dest_member_info: &[],
            dest_lineage: None,
        })?
        .is_none()
    );
    Ok(())
}

#[test]
fn v2_layout_extract_filter_and_delta_publish() -> Result<()> {
    let mut entries = pack::Archive::new();
    entries.insert(
        "build/ext_dep/0123456789abcdef/fingerprint/lib-ext_dep".into(),
        dummy_entry("a", 10, None),
    );
    entries.insert(
        "build/ext_dep/0123456789abcdef/out/libext_dep-0123456789abcdef.rmeta".into(),
        dummy_entry("b", 120, None),
    );
    entries.insert(
        "build/script_dep/1111111111111111/run/stdout".into(),
        dummy_entry("c", 20, None),
    );
    entries.insert(
        "build/script_dep/2222222222222222/fingerprint/lib-script_dep".into(),
        dummy_entry("d", 10, None),
    );
    entries.insert(
        "build/script_dep/2222222222222222/out/libscript_dep-2222222222222222.rmeta".into(),
        dummy_entry("e", 50, None),
    );
    entries.insert(
        "build/ws_pkg/3333333333333333/fingerprint/lib-ws_pkg".into(),
        dummy_entry("f", 10, None),
    );
    entries.insert(
        "build/ws_pkg/3333333333333333/out/libws_pkg-3333333333333333.rmeta".into(),
        dummy_entry("g", 50, None),
    );
    entries.insert(
        "build/bs_dep/4444444444444444/fingerprint/build-script-build".into(),
        dummy_entry("h", 10, None),
    );
    entries.insert(
        "build/bs_dep/4444444444444444/out/build-script-build".into(),
        dummy_entry("i", 50, None),
    );
    let members = HashSet::from(["ws_pkg".to_owned()]);
    let safe = extract_safe_crates_from_entries(&entries, &members);
    assert_eq!(safe.len(), 1);
    assert!(safe.contains_key("ext_dep/0123456789abcdef"));
    assert_eq!(safe["ext_dep/0123456789abcdef"].3, 130);

    assert_eq!(path_hash("build/ext_dep/0123456789abcdef/.lock"), None);
    assert_eq!(path_hash("build/ext_dep/0123456789abcdef/run/stdout"), None);
    assert_eq!(
        path_hash("build/ext_dep/0123456789abcdef/out/libext.rmeta"),
        Some("0123456789abcdef")
    );

    let root = tempfile::tempdir()?;
    let src_profile = root.path().join("src/debug");
    fs::create_dir_all(src_profile.join("build/ext_dep/0123456789abcdef/fingerprint"))?;
    fs::create_dir_all(src_profile.join("build/ext_dep/0123456789abcdef/out"))?;
    fs::write(
        src_profile.join("build/ext_dep/0123456789abcdef/fingerprint/lib-ext_dep"),
        b"fp",
    )?;
    fs::write(
        src_profile.join("build/ext_dep/0123456789abcdef/out/libext.rmeta"),
        b"rmeta",
    )?;
    fs::write(
        src_profile.join("build/ext_dep/0123456789abcdef/.lock"),
        b"",
    )?;
    fs::create_dir_all(src_profile.join("build/script_dep/1111111111111111/run"))?;
    fs::write(
        src_profile.join("build/script_dep/1111111111111111/run/stdout"),
        b"ok",
    )?;
    fs::create_dir_all(src_profile.join("build/script_dep/2222222222222222/fingerprint"))?;
    fs::create_dir_all(src_profile.join("build/script_dep/2222222222222222/out"))?;
    fs::write(
        src_profile.join("build/script_dep/2222222222222222/fingerprint/lib-script_dep"),
        b"fp",
    )?;
    fs::write(
        src_profile.join("build/script_dep/2222222222222222/out/libscript_dep.rmeta"),
        b"rmeta",
    )?;
    let live = extract_safe_live_crates(&src_profile, &members)?;
    assert_eq!(live.len(), 1);
    assert_eq!(
        live.get("0123456789abcdef").map(String::as_str),
        Some("ext_dep")
    );

    let dest = root.path().join("dest/debug");
    fs::create_dir_all(dest.join("build/ext_dep/0123456789abcdef/fingerprint"))?;
    let (dirs, hashes) = existing_fingerprint_dirs(&dest);
    assert!(dirs.contains("ext_dep/0123456789abcdef"));
    assert!(hashes.contains("0123456789abcdef"));

    let staging = root.path().join("staging");
    fs::create_dir_all(staging.join("build/ext_dep/aaaaaaaaaaaaaaaa/fingerprint"))?;
    fs::write(
        staging.join("build/ext_dep/aaaaaaaaaaaaaaaa/fingerprint/lib-ext_dep"),
        b"new",
    )?;
    publish_delta_files(&staging, &dest)?;
    assert!(
        dest.join("build/ext_dep/0123456789abcdef/fingerprint")
            .is_dir()
    );
    assert!(
        dest.join("build/ext_dep/aaaaaaaaaaaaaaaa/fingerprint/lib-ext_dep")
            .is_file()
    );
    Ok(())
}

#[test]
fn unknown_layout_is_safely_skipped_for_seeding() -> Result<()> {
    let root = tempfile::tempdir()?;
    let src_profile = root.path().join("src/debug");
    let unknown_file = src_profile.join("v3-units/pkg/0123456789abcdef/blob.bin");
    fs::create_dir_all(unknown_file.parent().unwrap())?;
    fs::write(&unknown_file, b"v3")?;

    let members = HashSet::new();
    assert!(extract_safe_live_crates(&src_profile, &members)?.is_empty());

    let mut entries = pack::Archive::new();
    entries.insert(
        "v3-units/pkg/0123456789abcdef/blob.bin".to_owned(),
        pack::Entry {
            link: None,
            hash: "a".repeat(64),
            size: 2,
            mtime: std::time::Duration::from_secs(1),
            #[cfg(unix)]
            mode: 0o644,
        },
    );
    assert!(extract_safe_hash_packages(&entries, &members).is_empty());
    assert!(extract_safe_crates_from_entries(&entries, &members).is_empty());
    Ok(())
}

#[test]
fn existing_partial_units_are_excluded_and_delta_counts_only_moved_bytes() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dest = root.path().join("dest/debug");
    fs::create_dir_all(dest.join("deps"))?;
    fs::write(dest.join("deps/liba-0123456789abcdef.rlib"), b"partial")?;
    fs::create_dir_all(dest.join("build/b/1111111111111111/out"))?;
    let (_, hashes) = existing_fingerprint_dirs(&dest);
    assert!(hashes.contains("0123456789abcdef"));
    assert!(hashes.contains("1111111111111111"));

    let staging = root.path().join("staging");
    fs::create_dir_all(staging.join("build/b/1111111111111111/fingerprint"))?;
    fs::write(
        staging.join("build/b/1111111111111111/fingerprint/lib-b"),
        b"skip",
    )?;
    fs::create_dir_all(staging.join("build/c/2222222222222222/out"))?;
    fs::write(
        staging.join("build/c/2222222222222222/out/libc.rlib"),
        b"12345",
    )?;
    let moved = publish_delta_files(&staging, &dest)?;
    assert_eq!(moved, 5);
    assert!(
        dest.join("build/c/2222222222222222/out/libc.rlib")
            .is_file()
    );
    assert!(!dest.join("build/b/1111111111111111/fingerprint").exists());

    let deps_staging = root.path().join("deps-staging");
    fs::create_dir_all(deps_staging.join("deps"))?;
    fs::write(
        deps_staging.join("deps/libnew-3333333333333333.rlib"),
        b"0123456789",
    )?;
    let moved_deps = publish_delta_files(&deps_staging, &dest)?;
    assert_eq!(moved_deps, 10);
    assert!(dest.join("deps/libnew-3333333333333333.rlib").is_file());
    Ok(())
}

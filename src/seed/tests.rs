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
    let mut staging = pack::staging_dir(&root)?;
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
        staging: &mut staging,
        expected_ext_files: BTreeMap::new(),
        min_free: 0,
        wanted_fps: &wanted,
        workspace_members: &empty_members,
        toolchain_key: Some("tc-1"),
        existing_dirs: &empty_dirs,
        existing_hashes: &empty_hashes,
        seeded_hashes: HashSet::new(),
    };
    let bytes = seed_from_pool(&mut ctx)?;
    assert_eq!(bytes, 0);
    // Repeated failed pool restores must clean completed partial copies without leaking staging.
    for _ in 0..2 {
        assert_eq!(seed_from_pool(&mut ctx)?, 0);
    }
    assert!(!staging.path().join(".fingerprint").exists());
    assert_eq!(fs::read(staging.path().join("deps/sentinel"))?, b"keep");
    let own_name = staging.path().file_name().unwrap().to_owned();
    let own_owner = format!("{}.owner", own_name.to_string_lossy());
    for entry in fs::read_dir(&root)? {
        let name = entry?.file_name();
        let s = name.to_string_lossy();
        if name == own_name || s == own_owner {
            continue;
        }
        assert!(
            !s.starts_with(pack::STAGING) && !s.starts_with(".dyrust-preserved-"),
            "unexpected leftover staging entry after repeated failed pool restore: {s}"
        );
    }
    let suffix = own_name
        .to_str()
        .unwrap()
        .strip_prefix(pack::STAGING)
        .unwrap()
        .to_owned();
    let _ = staging.keep_abandoned();
    pack::cleanup_restore(&root)?;
    assert!(!root.join(&own_owner).exists());
    let preserved = root.join(format!(".dyrust-preserved-{suffix}"));
    assert_eq!(fs::read(preserved.join("deps/sentinel"))?, b"keep");
    pack::cleanup_restore(&root)?;
    assert_eq!(fs::read(preserved.join("deps/sentinel"))?, b"keep");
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

    let mut staging = pack::staging_dir(&root)?;
    let empty_dirs = HashSet::new();
    let empty_hashes = HashSet::new();
    let empty_members = HashSet::new();
    let mut ctx = SeedCtx {
        store: &store,
        profile: "debug",
        slot_dir: &root,
        staging: &mut staging,
        expected_ext_files: BTreeMap::new(),
        min_free: 0,
        wanted_fps: &wanted,
        workspace_members: &empty_members,
        toolchain_key: Some("tc-1"),
        existing_dirs: &empty_dirs,
        existing_hashes: &empty_hashes,
        seeded_hashes: HashSet::new(),
    };
    let bytes = seed_from_packed_siblings(&mut ctx, vec![cand_a, cand_b, cand_none])?;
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
    publish_external_delta_units(&staging, &dest)?;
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
    let moved = publish_external_delta_units(&staging, &dest)?;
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
    let moved_deps = publish_external_delta_units(&deps_staging, &dest)?;
    assert_eq!(moved_deps, 10);
    assert!(dest.join("deps/libnew-3333333333333333.rlib").is_file());
    Ok(())
}

#[test]
fn try_seed_rejects_workspace_artifacts_when_source_changes_before_final_publish() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store_dir = temp.path().join("store");
    fs::create_dir_all(&store_dir)?;
    let store = Store::temp_at(store_dir)?;
    let donor_proj = temp.path().join("donor_proj");
    let dest_proj = temp.path().join("dest_proj");
    let hash = "0123456789abcdef";
    let mut donor_meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let donor_slot = store.slots.join(donor_meta.id()?);
    let fp = donor_slot.join(format!("target/debug/.fingerprint/core-{hash}"));
    let deps = donor_slot.join("target/debug/deps");
    fs::create_dir_all(&fp)?;
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(donor_proj.join("crates/core/src"))?;
    fs::write(
        donor_proj.join("Cargo.toml"),
        "[workspace]\nmembers=[\"crates/core\"]\n",
    )?;
    fs::write(donor_proj.join("Cargo.lock"), "version = 3\n")?;
    fs::write(
        donor_proj.join("crates/core/Cargo.toml"),
        "[package]\nname=\"core\"\nversion=\"0.1.0\"\n",
    )?;
    fs::write(
        donor_proj.join("crates/core/src/lib.rs"),
        "pub fn answer() -> u32 { 1 }\n",
    )?;
    let dep_name = b"src/lib.rs";
    let mut dep_bin = Vec::new();
    dep_bin.extend_from_slice(&[1, 0, 0, 0, 0xff]);
    dep_bin.push(1);
    dep_bin.extend_from_slice(&1u32.to_le_bytes());
    dep_bin.push(0);
    dep_bin.extend_from_slice(&u32::try_from(dep_name.len())?.to_le_bytes());
    dep_bin.extend_from_slice(dep_name);
    dep_bin.push(0);
    dep_bin.extend_from_slice(&0u32.to_le_bytes());
    fs::write(fp.join("dep-lib-core"), dep_bin)?;
    fs::write(
        fp.join("lib-core.json"),
        br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
    )?;
    fs::write(fp.join("invoked.timestamp"), b"t")?;
    fs::write(
        deps.join(format!("core-{hash}.d")),
        format!(
            "target/debug/deps/core-{hash}.d: crates/core/src/lib.rs\n\ncrates/core/src/lib.rs:\n"
        ),
    )?;
    fs::write(deps.join(format!("libcore-{hash}.rlib")), [0x5au8; 64])?;

    let (lock_hash, lock_packages) =
        crate::lockfile::read_lock_summary(&donor_proj.join("Cargo.lock"))?;
    let lock_hash = lock_hash.unwrap();
    let member_info = vec![crate::metadata::WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    donor_meta.toolchain_key = Some("tc".into());
    donor_meta.lock_hash = Some(lock_hash.clone());
    donor_meta.lock_packages = lock_packages.clone();
    donor_meta.workspace_members = vec!["core".into()];
    donor_meta.workspace_member_info = member_info.clone();
    crate::fs_util::write_json_atomic(&donor_slot.join("meta.json"), &donor_meta, true)?;
    crate::workspace_seed::record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &member_info,
        None,
    )?;

    fs::create_dir_all(dest_proj.join("crates/core/src"))?;
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
    ] {
        fs::copy(donor_proj.join(rel), dest_proj.join(rel))?;
    }
    let dest_slot_ok = temp.path().join("dest_slot_ok");
    let dest_target_ok = dest_slot_ok.join("target");
    fs::create_dir_all(&dest_slot_ok)?;
    let ws_members = HashSet::from(["core".to_owned()]);
    let ok_report = try_seed(SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &dest_target_ok,
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_packages,
        workspace_members: &ws_members,
        dest_member_info: &member_info,
        dest_lineage: None,
        toolchain_key: Some("tc"),
    })?;
    assert!(ok_report.is_some());
    assert!(dest_target_ok.join("debug").is_dir());

    let dest_slot_swap = temp.path().join("dest_slot_swap");
    let dest_target_swap = dest_slot_swap.join("target");
    fs::create_dir_all(&dest_slot_swap)?;
    let older_src = temp.path().join("older_lib.rs");
    fs::write(&older_src, "pub fn answer() -> u32 { 999 }\n")?;
    let older_mtime = std::time::UNIX_EPOCH + Duration::from_secs(1_600_000_000);
    fs::File::options()
        .write(true)
        .open(&older_src)?
        .set_modified(older_mtime)?;
    let dest_lib = dest_proj.join("crates/core/src/lib.rs");
    let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
    let hooked_copy = hooked.clone();
    crate::workspace_seed::set_before_final_seed_publish_hook(
        dest_proj.clone(),
        Box::new(move |_| {
            hooked_copy.set(true);
            let _ = fs::rename(&older_src, &dest_lib);
        }),
    );
    let swap_report = try_seed(SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &dest_target_swap,
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_packages,
        workspace_members: &ws_members,
        dest_member_info: &member_info,
        dest_lineage: None,
        toolchain_key: Some("tc"),
    })?;
    assert!(hooked.get());
    assert!(swap_report.is_none());
    assert!(!dest_target_swap.join("debug").exists());
    Ok(())
}

#[test]
fn try_seed_rolls_back_workspace_batch_on_destination_artifact_collision() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store_dir = temp.path().join("store");
    fs::create_dir_all(&store_dir)?;
    let store = Store::temp_at(store_dir)?;
    let donor_proj = temp.path().join("donor_proj");
    let dest_proj = temp.path().join("dest_proj");
    let hash = "1122334455667799";
    let mut donor_meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let donor_slot = store.slots.join(donor_meta.id()?);
    let fp = donor_slot.join(format!("target/debug/.fingerprint/core-{hash}"));
    let deps = donor_slot.join("target/debug/deps");
    fs::create_dir_all(&fp)?;
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(donor_proj.join("crates/core/src"))?;
    fs::write(
        donor_proj.join("Cargo.toml"),
        "[workspace]\nmembers=[\"crates/core\"]\n",
    )?;
    fs::write(
        donor_proj.join("crates/core/Cargo.toml"),
        "[package]\nname=\"core\"\nversion=\"0.1.0\"\n",
    )?;
    fs::write(
        donor_proj.join("crates/core/src/lib.rs"),
        "pub fn answer() -> u32 { 7 }\n",
    )?;
    fs::write(donor_proj.join("Cargo.lock"), "version = 3\n")?;
    let dep_name = b"src/lib.rs";
    let mut dep_bin = Vec::new();
    dep_bin.extend_from_slice(&[1, 0, 0, 0, 0xff]);
    dep_bin.push(1);
    dep_bin.extend_from_slice(&1u32.to_le_bytes());
    dep_bin.push(0);
    dep_bin.extend_from_slice(&u32::try_from(dep_name.len())?.to_le_bytes());
    dep_bin.extend_from_slice(dep_name);
    dep_bin.push(0);
    dep_bin.extend_from_slice(&0u32.to_le_bytes());
    fs::write(fp.join("dep-lib-core"), dep_bin)?;
    fs::write(
        fp.join("lib-core.json"),
        br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
    )?;
    fs::write(fp.join("invoked.timestamp"), b"t")?;
    fs::write(
        deps.join(format!("core-{hash}.d")),
        format!(
            "target/debug/deps/core-{hash}.d: crates/core/src/lib.rs\n\ncrates/core/src/lib.rs:\n"
        ),
    )?;
    fs::write(deps.join(format!("libcore-{hash}.rlib")), [0x5au8; 64])?;

    let (lock_hash, lock_packages) =
        crate::lockfile::read_lock_summary(&donor_proj.join("Cargo.lock"))?;
    let lock_hash = lock_hash.unwrap();
    let member_info = vec![crate::metadata::WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    donor_meta.toolchain_key = Some("tc".into());
    donor_meta.lock_hash = Some(lock_hash.clone());
    donor_meta.lock_packages = lock_packages.clone();
    donor_meta.workspace_members = vec!["core".into()];
    donor_meta.workspace_member_info = member_info.clone();
    fs::create_dir_all(&donor_slot)?;
    crate::fs_util::write_json_atomic(&donor_slot.join("meta.json"), &donor_meta, true)?;
    crate::workspace_seed::record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &member_info,
        None,
    )?;
    let prov: serde_json::Value =
        crate::fs_util::read_json(&donor_slot.join("workspace-provenance.json"))?;
    assert!(prov["profiles"]["debug"]["members"].get("core").is_some());

    fs::create_dir_all(dest_proj.join("crates/core/src"))?;
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
    ] {
        fs::copy(donor_proj.join(rel), dest_proj.join(rel))?;
    }
    let dest_slot = temp.path().join("dest_slot");
    let dest_target = dest_slot.join("target");
    fs::create_dir_all(dest_target.join("debug/deps"))?;
    fs::create_dir_all(dest_target.join("debug/.fingerprint"))?;
    let colliding = dest_target.join(format!("debug/deps/libcore-{hash}.rlib"));
    let colliding_copy = colliding.clone();
    let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
    let hooked_copy = hooked.clone();
    crate::workspace_seed::set_before_final_seed_publish_hook(
        dest_proj.clone(),
        Box::new(move |_| {
            hooked_copy.set(true);
            let _ = fs::write(&colliding_copy, b"pre-existing-stale-rlib");
        }),
    );
    let ws_members = HashSet::from(["core".to_owned()]);
    let report = try_seed(SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &dest_target,
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_packages,
        workspace_members: &ws_members,
        dest_member_info: &member_info,
        dest_lineage: None,
        toolchain_key: Some("tc"),
    })?;
    assert!(hooked.get());
    assert!(report.is_none());
    assert_eq!(fs::read(&colliding)?, b"pre-existing-stale-rlib");
    assert!(
        !dest_target
            .join(format!("debug/deps/core-{hash}.d"))
            .exists()
    );
    assert!(
        !dest_target
            .join(format!("debug/.fingerprint/core-{hash}"))
            .exists()
    );

    let dest_slot2 = temp.path().join("dest_slot2");
    let dest_target2 = dest_slot2.join("target");
    fs::create_dir_all(dest_target2.join("debug/deps"))?;
    fs::create_dir_all(dest_target2.join("debug/.fingerprint"))?;
    let fp2 = dest_target2.join(format!("debug/.fingerprint/core-{hash}"));
    let dep2 = dest_target2.join(format!("debug/deps/core-{hash}.d"));
    let rlib2 = dest_target2.join(format!("debug/deps/libcore-{hash}.rlib"));
    let fp2_copy = fp2.clone();
    let dep2_copy = dep2.clone();
    let mid_hooked = std::rc::Rc::new(std::cell::Cell::new(false));
    let mid_hooked_copy = mid_hooked.clone();
    let already_published = std::rc::Rc::new(std::cell::Cell::new(false));
    let already_published_copy = already_published.clone();
    set_before_strict_delta_publish_entry_hook(
        rlib2.clone(),
        Box::new(move |_, dst| {
            mid_hooked_copy.set(true);
            already_published_copy.set(fp2_copy.is_dir() && dep2_copy.is_file());
            let _ = fs::write(dst, b"mid-batch-stale-rlib");
        }),
    );
    let report2 = try_seed(SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &dest_target2,
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_packages,
        workspace_members: &ws_members,
        dest_member_info: &member_info,
        dest_lineage: None,
        toolchain_key: Some("tc"),
    })?;
    assert!(mid_hooked.get());
    assert!(already_published.get());
    assert!(report2.is_none());
    assert_eq!(fs::read(&rlib2)?, b"mid-batch-stale-rlib");
    assert!(!dep2.exists());
    assert!(!fp2.exists());

    // Case 3: foreign file created inside an already-published dir survives rollback & cleanup.
    let dest_slot3 = temp.path().join("dest_slot3");
    let dest_target3 = dest_slot3.join("target");
    fs::create_dir_all(dest_target3.join("debug/deps"))?;
    fs::create_dir_all(dest_target3.join("debug/.fingerprint"))?;
    let fp3 = dest_target3.join(format!("debug/.fingerprint/core-{hash}"));
    let foreign3 = fp3.join("foreign.txt");
    let dep3 = dest_target3.join(format!("debug/deps/core-{hash}.d"));
    let rlib3 = dest_target3.join(format!("debug/deps/libcore-{hash}.rlib"));
    let foreign3_copy = foreign3.clone();
    let fp3_hooked = std::rc::Rc::new(std::cell::Cell::new(false));
    let fp3_hooked_copy = fp3_hooked.clone();
    set_before_strict_delta_publish_entry_hook(
        rlib3.clone(),
        Box::new(move |_, dst| {
            fp3_hooked_copy.set(true);
            let _ = fs::write(&foreign3_copy, b"keep-foreign-in-fp");
            let _ = fs::write(dst, b"mid-batch-stale-rlib-3");
        }),
    );
    let report3 = try_seed(SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &dest_target3,
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_packages,
        workspace_members: &ws_members,
        dest_member_info: &member_info,
        dest_lineage: None,
        toolchain_key: Some("tc"),
    })?;
    assert!(fp3_hooked.get());
    assert!(report3.is_none());
    assert_eq!(fs::read(&rlib3)?, b"mid-batch-stale-rlib-3");
    assert_eq!(fs::read(&foreign3)?, b"keep-foreign-in-fp");
    assert!(!fp3.join("dep-lib-core").exists());
    assert!(!fp3.join("lib-core.json").exists());
    assert!(!fp3.join("invoked.timestamp").exists());
    assert!(!dep3.exists());
    pack::cleanup_restore(&dest_slot3)?;
    assert_eq!(fs::read(&foreign3)?, b"keep-foreign-in-fp");

    // H3: in-place same-length preserved-mtime staged mutation is rejected and rolled back.
    let dest_slot4 = temp.path().join("dest_slot4");
    let dest_target4 = dest_slot4.join("target");
    fs::create_dir_all(dest_target4.join("debug/deps"))?;
    fs::create_dir_all(dest_target4.join("debug/.fingerprint"))?;
    let fp4 = dest_target4.join(format!("debug/.fingerprint/core-{hash}"));
    let dep4 = dest_target4.join(format!("debug/deps/core-{hash}.d"));
    let rlib4 = dest_target4.join(format!("debug/deps/libcore-{hash}.rlib"));
    let mutated = std::rc::Rc::new(std::cell::Cell::new(false));
    let mutated_copy = mutated.clone();
    set_before_strict_delta_publish_entry_hook(
        rlib4.clone(),
        Box::new(move |src, _| {
            if let Ok(meta) = src.symlink_metadata()
                && let Ok(orig_mtime) = meta.modified()
                && let Ok(mut f) = fs::OpenOptions::new().write(true).open(src)
            {
                use std::io::Write as _;
                let _ = f.write_all(&[0xa5u8; 64]);
                let _ = f.set_modified(orig_mtime);
                mutated_copy.set(true);
            }
        }),
    );
    let report4 = try_seed(SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &dest_target4,
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_packages,
        workspace_members: &ws_members,
        dest_member_info: &member_info,
        dest_lineage: None,
        toolchain_key: Some("tc"),
    })?;
    assert!(mutated.get());
    assert!(report4.is_none());
    assert_eq!(fs::read(&rlib4)?, [0xa5u8; 64]);
    assert!(!dep4.exists());
    assert!(!fp4.exists());
    Ok(())
}

#[test]
fn publish_delta_files_strict_rejects_redirected_build_ancestors() -> Result<()> {
    for pkg_exists in [false, true] {
        let temp = tempfile::tempdir()?;
        let staging = temp.path().join("staging");
        let dest_profile = temp.path().join("dest_profile");
        let outside = temp.path().join("outside");
        fs::create_dir_all(staging.join("build/pkg_a/0123456789abcdef"))?;
        fs::write(
            staging.join("build/pkg_a/0123456789abcdef/out.bin"),
            b"payload",
        )?;
        fs::create_dir_all(&dest_profile)?;
        if pkg_exists {
            fs::create_dir_all(outside.join("pkg_a"))?;
        } else {
            fs::create_dir_all(&outside)?;
        }
        let build_link = dest_profile.join("build");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &build_link)?;
        #[cfg(windows)]
        {
            let status = std::process::Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(&build_link)
                .arg(&outside)
                .status()?;
            assert!(status.success());
        }
        assert!(publish_delta_files_strict(&staging, &dest_profile).is_err());
        assert!(
            outside
                .join("pkg_a/0123456789abcdef")
                .symlink_metadata()
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn publish_delta_files_strict_rolls_back_entry_on_post_move_verify_failure() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let staging = temp.path().join("staging");
    let dest_profile = temp.path().join("dest_profile");
    fs::create_dir_all(staging.join("deps"))?;
    fs::create_dir_all(dest_profile.join("deps"))?;
    fs::write(staging.join("deps/a.rlib"), b"first")?;
    let dst_a = dest_profile.join("deps/a.rlib");
    pack::set_fail_post_move_verify_on(dst_a.clone());
    assert!(publish_delta_files_strict(&staging, &dest_profile).is_err());
    assert!(!dst_a.exists());
    Ok(())
}

#[test]
fn publish_delta_files_strict_blocks_ancestor_redirect_inside_publish_hook() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let staging = temp.path().join("staging");
    let dest_profile = temp.path().join("dest_profile");
    let outside = temp.path().join("outside");
    let moved_aside = temp.path().join("moved_deps");
    fs::create_dir_all(staging.join("deps"))?;
    fs::create_dir_all(dest_profile.join("deps"))?;
    fs::create_dir_all(&outside)?;
    fs::write(staging.join("deps/a.rlib"), b"payload")?;
    let dst_a = dest_profile.join("deps/a.rlib");
    let deps_dir = dest_profile.join("deps");
    #[cfg(unix)]
    let outside_copy = outside.clone();
    let moved_copy = moved_aside.clone();
    let rename_failed = std::rc::Rc::new(std::cell::Cell::new(false));
    let rename_failed_copy = rename_failed.clone();
    set_before_strict_delta_publish_entry_hook(
        dst_a.clone(),
        Box::new(move |_, _| {
            if fs::rename(&deps_dir, &moved_copy).is_err() {
                rename_failed_copy.set(true);
            } else {
                #[cfg(unix)]
                let _ = std::os::unix::fs::symlink(&outside_copy, &deps_dir);
            }
        }),
    );
    let res = publish_delta_files_strict(&staging, &dest_profile);
    #[cfg(windows)]
    {
        assert!(rename_failed.get());
        res?;
        assert!(dst_a.is_file());
    }
    #[cfg(unix)]
    {
        assert!(!rename_failed.get());
        assert!(res.is_err());
        assert!(!outside.join("a.rlib").exists());
    }
    Ok(())
}

#[test]
fn publish_external_delta_units_rolls_back_colliding_unit_and_preserves_replacement() -> Result<()>
{
    let temp = tempfile::tempdir()?;
    let staging = temp.path().join("staging");
    let dest_profile = temp.path().join("dest_profile");
    let hash = "0123456789abcdef";
    let fp_src = staging.join(format!(".fingerprint/ext_a-{hash}"));
    fs::create_dir_all(&fp_src)?;
    fs::write(fp_src.join("dep-lib-ext_a"), b"fp")?;
    fs::write(fp_src.join("lib-ext_a.json"), b"{}")?;
    fs::write(fp_src.join("invoked.timestamp"), b"t")?;
    fs::create_dir_all(staging.join("deps"))?;
    fs::write(staging.join(format!("deps/libext_a-{hash}.rlib")), b"rlib")?;
    fs::create_dir_all(dest_profile.join(".fingerprint"))?;
    fs::create_dir_all(dest_profile.join("deps"))?;
    let dst_rlib = dest_profile.join(format!("deps/libext_a-{hash}.rlib"));
    let dst_fp = dest_profile.join(format!(".fingerprint/ext_a-{hash}"));
    let foreign_fp = dst_fp.join("foreign.txt");
    let foreign_fp_copy = foreign_fp.clone();
    set_before_strict_delta_publish_entry_hook(
        dst_rlib.clone(),
        Box::new(move |_, dst| {
            let _ = fs::write(&foreign_fp_copy, b"keep-me");
            let _ = fs::write(dst, b"late-collision");
        }),
    );
    let moved = publish_external_delta_units(&staging, &dest_profile)?;
    assert_eq!(moved, 0);
    assert_eq!(fs::read(&dst_rlib)?, b"late-collision");
    assert_eq!(fs::read(&foreign_fp)?, b"keep-me");
    assert!(!dst_fp.join("dep-lib-ext_a").exists());
    assert!(!dst_fp.join("lib-ext_a.json").exists());
    assert!(!dst_fp.join("invoked.timestamp").exists());
    Ok(())
}

#[test]
fn try_seed_rejects_extra_hardlink_created_before_final_workspace_publish() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store_dir = temp.path().join("store");
    fs::create_dir_all(&store_dir)?;
    let store = Store::temp_at(store_dir)?;
    let donor_proj = temp.path().join("donor_proj");
    let dest_proj = temp.path().join("dest_proj");
    let hash = "2233445566778899";
    let mut donor_meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let donor_slot = store.slots.join(donor_meta.id()?);
    let fp = donor_slot.join(format!("target/debug/.fingerprint/core-{hash}"));
    let deps = donor_slot.join("target/debug/deps");
    fs::create_dir_all(&fp)?;
    fs::create_dir_all(&deps)?;
    fs::create_dir_all(donor_proj.join("crates/core/src"))?;
    fs::write(
        donor_proj.join("Cargo.toml"),
        "[workspace]\nmembers=[\"crates/core\"]\n",
    )?;
    fs::write(
        donor_proj.join("crates/core/Cargo.toml"),
        "[package]\nname=\"core\"\nversion=\"0.1.0\"\n",
    )?;
    fs::write(
        donor_proj.join("crates/core/src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )?;
    fs::write(donor_proj.join("Cargo.lock"), "version = 3\n")?;
    let dep_name = b"src/lib.rs";
    let mut dep_bin = Vec::new();
    dep_bin.extend_from_slice(&[1, 0, 0, 0, 0xff]);
    dep_bin.push(1);
    dep_bin.extend_from_slice(&1u32.to_le_bytes());
    dep_bin.push(0);
    dep_bin.extend_from_slice(&u32::try_from(dep_name.len())?.to_le_bytes());
    dep_bin.extend_from_slice(dep_name);
    dep_bin.push(0);
    dep_bin.extend_from_slice(&0u32.to_le_bytes());
    fs::write(fp.join("dep-lib-core"), dep_bin)?;
    fs::write(
        fp.join("lib-core.json"),
        br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
    )?;
    fs::write(fp.join("invoked.timestamp"), b"t")?;
    fs::write(
        deps.join(format!("core-{hash}.d")),
        format!(
            "target/debug/deps/core-{hash}.d: crates/core/src/lib.rs\n\ncrates/core/src/lib.rs:\n"
        ),
    )?;
    fs::write(deps.join(format!("libcore-{hash}.rlib")), [0x42u8; 64])?;
    let (lock_hash, lock_packages) =
        crate::lockfile::read_lock_summary(&donor_proj.join("Cargo.lock"))?;
    let lock_hash = lock_hash.unwrap();
    let member_info = vec![crate::metadata::WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    donor_meta.toolchain_key = Some("tc".into());
    donor_meta.lock_hash = Some(lock_hash.clone());
    donor_meta.lock_packages = lock_packages.clone();
    donor_meta.workspace_members = vec!["core".into()];
    donor_meta.workspace_member_info = member_info.clone();
    crate::fs_util::write_json_atomic(&donor_slot.join("meta.json"), &donor_meta, true)?;
    crate::workspace_seed::record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &member_info,
        None,
    )?;
    fs::create_dir_all(dest_proj.join("crates/core/src"))?;
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
    ] {
        fs::copy(donor_proj.join(rel), dest_proj.join(rel))?;
    }
    let dest_slot = temp.path().join("dest_slot_hl");
    let dest_target = dest_slot.join("target");
    fs::create_dir_all(dest_target.join("debug/deps"))?;
    fs::create_dir_all(dest_target.join("debug/.fingerprint"))?;
    let dst_rlib = dest_target.join(format!("debug/deps/libcore-{hash}.rlib"));
    let dst_fp = dest_target.join(format!("debug/.fingerprint/core-{hash}"));
    let extra_link = temp.path().join("extra_hardlink.rlib");
    let extra_link_copy = extra_link.clone();
    let linked = std::rc::Rc::new(std::cell::Cell::new(false));
    let linked_copy = linked.clone();
    set_before_strict_delta_publish_entry_hook(
        dst_rlib.clone(),
        Box::new(move |src, _| {
            if fs::hard_link(src, &extra_link_copy).is_ok() {
                linked_copy.set(true);
            }
        }),
    );
    let ws_members = HashSet::from(["core".to_owned()]);
    let report = try_seed(SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &dest_target,
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_packages,
        workspace_members: &ws_members,
        dest_member_info: &member_info,
        dest_lineage: None,
        toolchain_key: Some("tc"),
    })?;
    assert!(linked.get());
    assert!(report.is_none());
    assert!(!dst_rlib.exists());
    assert!(!dst_fp.exists());
    assert!(extra_link.is_file());
    Ok(())
}

#[test]
fn publish_delta_files_strict_rolls_back_v2_fingerprints_and_propagates_unsafe_failure()
-> Result<()> {
    let make_v2_unit = |root: &Path, pkg: &str, hash: &str| -> Result<PathBuf> {
        let unit = root.join("build").join(pkg).join(hash);
        fs::create_dir_all(unit.join("fingerprint"))?;
        fs::create_dir_all(unit.join("out"))?;
        fs::write(unit.join("fingerprint/dep-lib-core"), b"dep")?;
        fs::write(unit.join("fingerprint/lib-core.json"), b"json")?;
        fs::write(unit.join("fingerprint/invoked.timestamp"), b"ts")?;
        fs::write(unit.join("out/libcore.rlib"), b"rlib")?;
        Ok(unit)
    };
    let hash = "0123456789abcdef";

    // Case A: foreign file in v2 fingerprint survives while owned fingerprint files are removed.
    let temp_a = tempfile::tempdir()?;
    let staging_a = temp_a.path().join("staging");
    let dest_a = temp_a.path().join("dest");
    make_v2_unit(&staging_a, "core", hash)?;
    fs::create_dir_all(staging_a.join("deps"))?;
    fs::write(staging_a.join(format!("deps/libcore-{hash}.rlib")), b"rlib")?;
    fs::create_dir_all(dest_a.join("build/core"))?;
    fs::create_dir_all(dest_a.join("deps"))?;
    let dst_rlib_a = dest_a.join(format!("deps/libcore-{hash}.rlib"));
    let dst_fp_a = dest_a.join(format!("build/core/{hash}/fingerprint"));
    let foreign_a = dst_fp_a.join("foreign.txt");
    let foreign_a_copy = foreign_a.clone();
    set_before_strict_delta_publish_entry_hook(
        dst_rlib_a.clone(),
        Box::new(move |_, dst| {
            let _ = fs::write(&foreign_a_copy, b"keep-v2-foreign");
            let _ = fs::write(dst, b"collision");
        }),
    );
    let err_a = publish_delta_files_strict(&staging_a, &dest_a).unwrap_err();
    assert!(!err_a.is::<SeedRollbackUnsafe>());
    assert_eq!(fs::read(&foreign_a)?, b"keep-v2-foreign");
    assert!(!dst_fp_a.join("dep-lib-core").exists());
    assert!(!dst_fp_a.join("lib-core.json").exists());
    assert!(!dst_fp_a.join("invoked.timestamp").exists());

    // Case B: tampered v2 fingerprint prevents invalidation -> SeedRollbackUnsafe propagates.
    let temp_b = tempfile::tempdir()?;
    let staging_b = temp_b.path().join("staging");
    let dest_b = temp_b.path().join("dest");
    make_v2_unit(&staging_b, "core", hash)?;
    fs::create_dir_all(staging_b.join("deps"))?;
    fs::write(staging_b.join(format!("deps/libcore-{hash}.rlib")), b"rlib")?;
    fs::create_dir_all(dest_b.join("build/core"))?;
    fs::create_dir_all(dest_b.join("deps"))?;
    let dst_rlib_b = dest_b.join(format!("deps/libcore-{hash}.rlib"));
    let dst_fp_json_b = dest_b.join(format!("build/core/{hash}/fingerprint/lib-core.json"));
    let dst_fp_json_b_copy = dst_fp_json_b.clone();
    set_before_strict_delta_publish_entry_hook(
        dst_rlib_b,
        Box::new(move |_, dst| {
            let _ = fs::write(&dst_fp_json_b_copy, b"tampered-json");
            let _ = fs::write(dst, b"collision");
        }),
    );
    let err_b = publish_delta_files_strict(&staging_b, &dest_b).unwrap_err();
    assert!(err_b.is::<SeedRollbackUnsafe>(), "{err_b:#}");
    assert_eq!(fs::read(&dst_fp_json_b)?, b"tampered-json");

    // Same propagation through publish_external_delta_units.
    let temp_c = tempfile::tempdir()?;
    let staging_c = temp_c.path().join("staging");
    let dest_c = temp_c.path().join("dest");
    make_v2_unit(&staging_c, "core", hash)?;
    fs::create_dir_all(staging_c.join("deps"))?;
    fs::write(staging_c.join(format!("deps/libcore-{hash}.rlib")), b"rlib")?;
    fs::create_dir_all(dest_c.join("build/core"))?;
    fs::create_dir_all(dest_c.join("deps"))?;
    let dst_rlib_c = dest_c.join(format!("deps/libcore-{hash}.rlib"));
    let dst_fp_json_c = dest_c.join(format!("build/core/{hash}/fingerprint/lib-core.json"));
    let dst_fp_json_c_copy = dst_fp_json_c.clone();
    set_before_strict_delta_publish_entry_hook(
        dst_rlib_c,
        Box::new(move |_, dst| {
            let _ = fs::write(&dst_fp_json_c_copy, b"tampered-ext-json");
            let _ = fs::write(dst, b"collision");
        }),
    );
    let err_c = publish_external_delta_units(&staging_c, &dest_c).unwrap_err();
    assert!(err_c.is::<SeedRollbackUnsafe>(), "{err_c:#}");
    Ok(())
}

#[test]
fn try_seed_aborts_external_batch_when_second_donor_merge_fails() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store_dir = temp.path().join("store");
    fs::create_dir_all(&store_dir)?;
    let store = Store::temp_at(store_dir)?;
    let lock_path = temp.path().join("Cargo.lock");
    fs::write(
        &lock_path,
        "version = 3\n\n[[package]]\nname = \"ext_dep\"\nversion = \"1.0.0\"\n",
    )?;
    let (lock_hash, lock_packages) = crate::lockfile::read_lock_summary(&lock_path)?;
    let lock_hash = lock_hash.unwrap();
    let make_donor = |name: &str, hash: &str, last_used: u64| -> Result<()> {
        let proj = temp.path().join(name);
        fs::create_dir_all(&proj)?;
        fs::write(proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
        let mut meta = crate::store::Meta::new(
            proj.clone(),
            proj.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.toolchain_key = Some("tc".into());
        meta.lock_hash = Some(lock_hash.clone());
        meta.lock_packages = lock_packages.clone();
        meta.last_used = last_used;
        let slot = store.slots.join(meta.id()?);
        let fp = slot.join(format!("target/debug/.fingerprint/ext_dep-{hash}"));
        let deps = slot.join("target/debug/deps");
        fs::create_dir_all(&fp)?;
        fs::create_dir_all(&deps)?;
        fs::write(fp.join("lib-ext_dep"), b"fp")?;
        fs::write(fp.join("lib-ext_dep.json"), b"{}")?;
        fs::write(deps.join(format!("libext_dep-{hash}.rlib")), b"rlib")?;
        crate::fs_util::write_json_atomic(&slot.join("meta.json"), &meta, true)?;
        Ok(())
    };
    make_donor("donor_a", "1111111111111111", 20)?;
    make_donor("donor_b", "2222222222222222", 10)?;

    let dest_proj = temp.path().join("dest_proj");
    fs::create_dir_all(&dest_proj)?;
    fs::write(dest_proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let dest_slot = temp.path().join("dest_slot");
    let dest_target = dest_slot.join("target");
    fs::create_dir_all(&dest_slot)?;

    set_fail_external_staging_merge_after(dest_slot.clone(), 1);
    let report = try_seed(SeedRequest {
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
    assert!(report.is_none());
    assert!(!dest_target.join("debug").exists());
    // Ensure the second donor actually triggered the merge failure (hook consumed).
    assert!(!take_fail_external_staging_merge(&dest_slot));
    for entry in fs::read_dir(&dest_slot)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(pack::STAGING),
            "leftover staging artifact after external batch abort: {name}"
        );
    }
    Ok(())
}

#[test]
fn try_seed_rejects_tampered_external_staging_before_final_publish() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store_dir = temp.path().join("store");
    fs::create_dir_all(&store_dir)?;
    let store = Store::temp_at(store_dir)?;
    let lock_path = temp.path().join("Cargo.lock");
    fs::write(
        &lock_path,
        "version = 3\n\n[[package]]\nname = \"ext_dep\"\nversion = \"1.0.0\"\n",
    )?;
    let (lock_hash, lock_packages) = crate::lockfile::read_lock_summary(&lock_path)?;
    let lock_hash = lock_hash.unwrap();
    let proj = temp.path().join("donor");
    fs::create_dir_all(&proj)?;
    fs::write(proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let mut meta = crate::store::Meta::new(
        proj.clone(),
        proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.toolchain_key = Some("tc".into());
    meta.lock_hash = Some(lock_hash.clone());
    meta.lock_packages = lock_packages.clone();
    meta.last_used = 20;
    let hash = "1111111111111111";
    let slot = store.slots.join(meta.id()?);
    let fp = slot.join(format!("target/debug/.fingerprint/ext_dep-{hash}"));
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&fp)?;
    fs::create_dir_all(&deps)?;
    fs::write(fp.join("lib-ext_dep"), b"fp")?;
    fs::write(fp.join("lib-ext_dep.json"), b"{}")?;
    fs::write(deps.join(format!("libext_dep-{hash}.rlib")), b"good-rlib")?;
    crate::fs_util::write_json_atomic(&slot.join("meta.json"), &meta, true)?;

    let dest_proj = temp.path().join("dest_proj");
    fs::create_dir_all(&dest_proj)?;
    fs::write(dest_proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let dest_slot = temp.path().join("dest_slot");
    let dest_target = dest_slot.join("target");
    fs::create_dir_all(&dest_slot)?;

    let rlib_rel = format!("deps/libext_dep-{hash}.rlib");
    let rlib_rel_copy = rlib_rel.clone();
    BEFORE_EXT_FINAL_PUBLISH_HOOK.with(|cell| {
        *cell.borrow_mut() = Some((
            dest_slot.clone(),
            Box::new(move |staging| {
                let _ = fs::write(staging.join(&rlib_rel_copy), b"tampered!");
            }),
        ));
    });
    let report = try_seed(SeedRequest {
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
    assert!(report.is_none());
    assert!(!dest_target.join("debug").exists());
    assert!(BEFORE_EXT_FINAL_PUBLISH_HOOK.with(|cell| cell.borrow().is_none()));
    pack::cleanup_restore(&dest_slot)?;
    let mut preserved_tampered = false;
    for entry in fs::read_dir(&dest_slot)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".dyrust-preserved-")
        {
            let cand = entry.path().join(&rlib_rel);
            if cand.is_file() {
                assert_eq!(fs::read(&cand)?, b"tampered!");
                preserved_tampered = true;
            }
        }
    }
    assert!(preserved_tampered);
    Ok(())
}

#[test]
fn try_seed_rejects_external_unit_missing_artifact_before_unit_enum() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store_dir = temp.path().join("store");
    fs::create_dir_all(&store_dir)?;
    let store = Store::temp_at(store_dir)?;
    let lock_path = temp.path().join("Cargo.lock");
    fs::write(
        &lock_path,
        "version = 3\n\n[[package]]\nname = \"ext_dep\"\nversion = \"1.0.0\"\n",
    )?;
    let (lock_hash, lock_packages) = crate::lockfile::read_lock_summary(&lock_path)?;
    let lock_hash = lock_hash.unwrap();
    let proj = temp.path().join("donor");
    fs::create_dir_all(&proj)?;
    fs::write(proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let mut meta = crate::store::Meta::new(
        proj.clone(),
        proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.toolchain_key = Some("tc".into());
    meta.lock_hash = Some(lock_hash.clone());
    meta.lock_packages = lock_packages.clone();
    meta.last_used = 20;
    let hash = "6666666666666666";
    let slot = store.slots.join(meta.id()?);
    let fp = slot.join(format!("target/debug/.fingerprint/ext_dep-{hash}"));
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&fp)?;
    fs::create_dir_all(&deps)?;
    fs::write(fp.join("lib-ext_dep"), b"fp")?;
    fs::write(fp.join("lib-ext_dep.json"), b"{}")?;
    fs::write(deps.join(format!("libext_dep-{hash}.rlib")), b"rlib")?;
    crate::fs_util::write_json_atomic(&slot.join("meta.json"), &meta, true)?;

    let dest_proj = temp.path().join("dest_proj");
    fs::create_dir_all(&dest_proj)?;
    fs::write(dest_proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let dest_slot = temp.path().join("dest_slot");
    let dest_target = dest_slot.join("target");
    fs::create_dir_all(dest_target.join("debug/deps"))?;

    let rlib_rel = format!("deps/libext_dep-{hash}.rlib");
    BEFORE_EXT_UNIT_ENUM_HOOK.with(|cell| {
        *cell.borrow_mut() = Some((
            dest_slot.clone(),
            Box::new(move |staging| {
                let _ = fs::remove_file(staging.join(&rlib_rel));
            }),
        ));
    });
    let res = try_seed(SeedRequest {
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
    });
    assert!(res.is_err());
    assert!(BEFORE_EXT_UNIT_ENUM_HOOK.with(|cell| cell.borrow().is_none()));
    assert!(!dest_target.join("debug/.fingerprint").exists());
    Ok(())
}

#[test]
fn pending_seed_slot_is_excluded_from_external_and_workspace_donors() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store_dir = temp.path().join("store");
    fs::create_dir_all(&store_dir)?;
    let store = Store::temp_at(store_dir)?;
    let lock_path = temp.path().join("Cargo.lock");
    fs::write(
        &lock_path,
        "version = 3\n\n[[package]]\nname = \"ext_dep\"\nversion = \"1.0.0\"\n",
    )?;
    let (lock_hash, lock_packages) = crate::lockfile::read_lock_summary(&lock_path)?;
    let lock_hash = lock_hash.unwrap();
    let proj = temp.path().join("donor");
    fs::create_dir_all(&proj)?;
    fs::write(proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let mut meta = crate::store::Meta::new(
        proj.clone(),
        proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.toolchain_key = Some("tc".into());
    meta.lock_hash = Some(lock_hash.clone());
    meta.lock_packages = lock_packages.clone();
    meta.last_used = 20;
    meta.builds = 1;
    let hash = "3333333333333333";
    let slot = store.slots.join(meta.id()?);
    let fp = slot.join(format!("target/debug/.fingerprint/ext_dep-{hash}"));
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&fp)?;
    fs::create_dir_all(&deps)?;
    fs::write(fp.join("lib-ext_dep"), b"fp")?;
    fs::write(fp.join("lib-ext_dep.json"), b"{}")?;
    fs::write(deps.join(format!("libext_dep-{hash}.rlib")), b"rlib")?;
    crate::fs_util::write_json_atomic(&slot.join("meta.json"), &meta, true)?;
    crate::fs_util::write_json_atomic(
        &slot.join(crate::store::SEED_PENDING_FILE),
        &serde_json::json!({ "profile": "debug" }),
        true,
    )?;

    assert!(!sibling_meta_matches(&slot, &meta));

    let packed_proj = temp.path().join("packed_donor");
    fs::create_dir_all(&packed_proj)?;
    fs::write(packed_proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let mut packed_meta = crate::store::Meta::new(
        packed_proj.clone(),
        packed_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    packed_meta.toolchain_key = Some("tc".into());
    packed_meta.lock_hash = Some(lock_hash.clone());
    packed_meta.lock_packages = lock_packages.clone();
    packed_meta.last_used = 15;
    packed_meta.builds = 1;
    let packed_hash = "4444444444444444";
    let packed_slot = store.slots.join(packed_meta.id()?);
    let packed_fp = packed_slot.join(format!("target/debug/.fingerprint/ext_dep-{packed_hash}"));
    let packed_deps = packed_slot.join("target/debug/deps");
    fs::create_dir_all(&packed_fp)?;
    fs::create_dir_all(&packed_deps)?;
    fs::write(packed_fp.join("lib-ext_dep"), b"fp")?;
    fs::write(packed_fp.join("lib-ext_dep.json"), b"{}")?;
    fs::write(
        packed_deps.join(format!("libext_dep-{packed_hash}.rlib")),
        b"rlib",
    )?;
    pack::freeze_slot_filtered(&packed_slot, &store.objects, false)?;
    assert!(packed_slot.join("archive.json").is_file());
    crate::fs_util::write_json_atomic(&packed_slot.join("meta.json"), &packed_meta, true)?;
    crate::fs_util::write_json_atomic(
        &packed_slot.join(crate::store::SEED_PENDING_FILE),
        &serde_json::json!({ "profile": "debug" }),
        true,
    )?;
    assert!(!sibling_meta_matches(&packed_slot, &packed_meta));

    let dest_proj = temp.path().join("dest_proj");
    fs::create_dir_all(&dest_proj)?;
    fs::write(dest_proj.join("Cargo.lock"), fs::read(&lock_path)?)?;
    let dest_slot = temp.path().join("dest_slot");
    let dest_target = dest_slot.join("target");
    fs::create_dir_all(&dest_slot)?;

    let report = try_seed(SeedRequest {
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
    assert!(report.is_none());
    assert!(!dest_target.join("debug").exists());
    Ok(())
}

#[test]
fn seed_slot_propagates_unsafe_rollback_on_competing_new_profile_dest() -> Result<()> {
    // Case 1: external seed competing destination on !dest_exists.
    let temp1 = tempfile::tempdir()?;
    fs::create_dir_all(temp1.path().join("store"))?;
    let store1 = Store::temp_at(temp1.path().join("store"))?;
    let lock_path1 = temp1.path().join("Cargo.lock");
    fs::write(
        &lock_path1,
        "version = 3\n\n[[package]]\nname = \"ext_dep\"\nversion = \"1.0.0\"\n",
    )?;
    let (lock_hash1, lock_pkgs1) = crate::lockfile::read_lock_summary(&lock_path1)?;
    let lock_hash1 = lock_hash1.unwrap();
    let donor1 = temp1.path().join("donor");
    fs::create_dir_all(&donor1)?;
    fs::write(donor1.join("Cargo.lock"), fs::read(&lock_path1)?)?;
    let mut meta1 = crate::store::Meta::new(
        donor1.clone(),
        donor1.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta1.toolchain_key = Some("tc".into());
    meta1.lock_hash = Some(lock_hash1.clone());
    meta1.lock_packages = lock_pkgs1.clone();
    meta1.builds = 1;
    let slot1 = store1.slots.join(meta1.id()?);
    let h1 = "5555555555555555";
    let fp1 = slot1.join(format!("target/debug/.fingerprint/ext_dep-{h1}"));
    let deps1 = slot1.join("target/debug/deps");
    fs::create_dir_all(&fp1)?;
    fs::create_dir_all(&deps1)?;
    fs::write(fp1.join("lib-ext_dep"), b"fp")?;
    fs::write(fp1.join("lib-ext_dep.json"), b"{}")?;
    fs::write(deps1.join(format!("libext_dep-{h1}.rlib")), b"ext-rlib")?;
    crate::fs_util::write_json_atomic(&slot1.join("meta.json"), &meta1, true)?;

    let dest1 = temp1.path().join("dest");
    fs::create_dir_all(&dest1)?;
    fs::write(dest1.join("Cargo.lock"), fs::read(&lock_path1)?)?;
    let dest_slot1 = temp1.path().join("dest_slot");
    let dest_target1 = dest_slot1.join("target");
    fs::create_dir_all(&dest_slot1)?;
    let competing1 = dest_target1.join("debug/competing.txt");
    let competing1_copy = competing1.clone();
    set_before_ext_final_publish_hook(
        dest_slot1.clone(),
        Box::new(move |_| {
            let _ = fs::create_dir_all(competing1_copy.parent().unwrap());
            let _ = fs::write(&competing1_copy, b"competing-ext");
        }),
    );
    let err1 = seed_slot(SeedRequest {
        store: &store1,
        dest_project: &dest1,
        dest_target: &dest_target1,
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest1.join("Cargo.lock"),
        lock_hash: &lock_hash1,
        lock_packages: &lock_pkgs1,
        workspace_members: &HashSet::new(),
        dest_member_info: &[],
        dest_lineage: None,
        toolchain_key: Some("tc"),
    })
    .unwrap_err();
    assert!(err1.is::<SeedRollbackUnsafe>(), "{err1:#}");
    assert_eq!(fs::read(&competing1)?, b"competing-ext");

    // Case 2: workspace seed competing destination on !dest_exists.
    let temp2 = tempfile::tempdir()?;
    fs::create_dir_all(temp2.path().join("store"))?;
    let store2 = Store::temp_at(temp2.path().join("store"))?;
    let donor2 = temp2.path().join("donor_proj");
    let dest2 = temp2.path().join("dest_proj");
    let h2 = "1122334455667799";
    let mut meta2 = crate::store::Meta::new(
        donor2.clone(),
        donor2.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    let slot2 = store2.slots.join(meta2.id()?);
    let fp2 = slot2.join(format!("target/debug/.fingerprint/core-{h2}"));
    let deps2 = slot2.join("target/debug/deps");
    fs::create_dir_all(&fp2)?;
    fs::create_dir_all(&deps2)?;
    fs::create_dir_all(donor2.join("crates/core/src"))?;
    fs::write(
        donor2.join("Cargo.toml"),
        "[workspace]\nmembers=[\"crates/core\"]\n",
    )?;
    fs::write(
        donor2.join("crates/core/Cargo.toml"),
        "[package]\nname=\"core\"\nversion=\"0.1.0\"\n",
    )?;
    fs::write(
        donor2.join("crates/core/src/lib.rs"),
        "pub fn answer() -> u32 { 7 }\n",
    )?;
    fs::write(donor2.join("Cargo.lock"), "version = 3\n")?;
    let dep_name = b"src/lib.rs";
    let mut dep_bin = Vec::new();
    dep_bin.extend_from_slice(&[1, 0, 0, 0, 0xff]);
    dep_bin.push(1);
    dep_bin.extend_from_slice(&1u32.to_le_bytes());
    dep_bin.push(0);
    dep_bin.extend_from_slice(&u32::try_from(dep_name.len())?.to_le_bytes());
    dep_bin.extend_from_slice(dep_name);
    dep_bin.push(0);
    dep_bin.extend_from_slice(&0u32.to_le_bytes());
    fs::write(fp2.join("dep-lib-core"), dep_bin)?;
    fs::write(
        fp2.join("lib-core.json"),
        br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
    )?;
    fs::write(fp2.join("invoked.timestamp"), b"t")?;
    fs::write(
        deps2.join(format!("core-{h2}.d")),
        format!(
            "target/debug/deps/core-{h2}.d: crates/core/src/lib.rs\n\ncrates/core/src/lib.rs:\n"
        ),
    )?;
    fs::write(deps2.join(format!("libcore-{h2}.rlib")), [0x5au8; 64])?;
    let (lock_hash2, lock_pkgs2) = crate::lockfile::read_lock_summary(&donor2.join("Cargo.lock"))?;
    let lock_hash2 = lock_hash2.unwrap();
    let member_info = vec![crate::metadata::WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    meta2.toolchain_key = Some("tc".into());
    meta2.lock_hash = Some(lock_hash2.clone());
    meta2.lock_packages = lock_pkgs2.clone();
    meta2.workspace_members = vec!["core".into()];
    meta2.workspace_member_info = member_info.clone();
    fs::create_dir_all(&slot2)?;
    crate::fs_util::write_json_atomic(&slot2.join("meta.json"), &meta2, true)?;
    crate::workspace_seed::record_profile_provenance(
        &slot2,
        "debug",
        &donor2,
        &lock_hash2,
        "tc",
        &member_info,
        None,
    )?;
    fs::create_dir_all(dest2.join("crates/core/src"))?;
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
    ] {
        fs::copy(donor2.join(rel), dest2.join(rel))?;
    }
    let dest_slot2 = temp2.path().join("dest_slot");
    let dest_target2 = dest_slot2.join("target");
    fs::create_dir_all(&dest_slot2)?;
    let competing2 = dest_target2.join("debug/competing.txt");
    let competing2_copy = competing2.clone();
    crate::workspace_seed::set_before_final_seed_publish_hook(
        dest2.clone(),
        Box::new(move |_| {
            let _ = fs::create_dir_all(competing2_copy.parent().unwrap());
            let _ = fs::write(&competing2_copy, b"competing-ws");
        }),
    );
    let err2 = seed_slot(SeedRequest {
        store: &store2,
        dest_project: &dest2,
        dest_target: &dest_target2,
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest2.join("Cargo.lock"),
        lock_hash: &lock_hash2,
        lock_packages: &lock_pkgs2,
        workspace_members: &HashSet::from(["core".to_owned()]),
        dest_member_info: &member_info,
        dest_lineage: None,
        toolchain_key: Some("tc"),
    })
    .unwrap_err();
    assert!(err2.is::<SeedRollbackUnsafe>(), "{err2:#}");
    assert_eq!(fs::read(&competing2)?, b"competing-ws");
    Ok(())
}

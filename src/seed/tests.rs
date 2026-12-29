use super::*;
use crate::lockfile::{lock_all_fingerprints, lock_package_map};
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
    let dest_members: HashSet<String> = ["dest".to_owned()].into_iter().collect();
    let dest_lock_map = BTreeMap::new();
    let mut ctx = SeedCtx {
        store: &store,
        profile: "debug",
        slot_dir: &root,
        staging: &mut staging,
        min_free: 0,
        wanted_fps: &wanted,
        dest_lock_map: &dest_lock_map,
        workspace_members: &dest_members,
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
    drop(staging);
    assert!(!root.join(&own_owner).exists());
    assert!(!root.join(&own_name).exists());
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
            meta.workspace_members = vec!["donor".into()];
            crate::fs_util::write_json(&slot_dir.join("meta.json"), &meta)?;
            Ok((false, 1, false, 0, slot_dir, meta))
        };

    let lock_dest = root.join("dest-Cargo.lock");
    let lock_a = "version = 3\n\n[[package]]\nname = \"wanted_a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"a1\"\n\n[[package]]\nname = \"unwanted\"\nversion = \"2.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"u2\"\n";
    let lock_b = "version = 3\n\n[[package]]\nname = \"wanted_b\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"b1\"\n";
    let lock_c = "version = 3\n\n[[package]]\nname = \"from_none\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"c1\"\n";
    let lock_d = "version = 3\n\n[[package]]\nname = \"wanted_a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"a1\"\n\n[[package]]\nname = \"wanted_b\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"b1\"\n\n[[package]]\nname = \"from_none\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"c1\"\n";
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
    let mut cand_empty_members =
        make_sibling("empty", lock_b, &[("wanted_b", "5555555555555555")])?;
    cand_empty_members.5.workspace_members.clear();
    let mut cand_none = make_sibling("c", lock_c, &[("from_none", "4444444444444444")])?;
    cand_none.5.toolchain_key = None;

    let mut staging = pack::staging_dir(&root)?;
    let empty_dirs = HashSet::new();
    let empty_hashes = HashSet::new();
    let dest_members: HashSet<String> = ["dest".to_owned()].into_iter().collect();
    let dest_lock_map = lock_package_map(&lock_dest)?;
    let mut ctx = SeedCtx {
        store: &store,
        profile: "debug",
        slot_dir: &root,
        staging: &mut staging,
        min_free: 0,
        wanted_fps: &wanted,
        dest_lock_map: &dest_lock_map,
        workspace_members: &dest_members,
        toolchain_key: Some("tc-1"),
        existing_dirs: &empty_dirs,
        existing_hashes: &empty_hashes,
        seeded_hashes: HashSet::new(),
    };
    let bytes = seed_from_packed_siblings(
        &mut ctx,
        vec![cand_a, cand_b, cand_empty_members, cand_none],
    )?;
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
    assert!(
        !staging
            .path()
            .join("deps/libwanted_b-5555555555555555.rmeta")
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
    let lock_text = "version = 3\n\n[[package]]\nname = \"dep_a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n";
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
fn pending_seed_slot_is_excluded_from_external_and_workspace_donors() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let store_dir = temp.path().join("store");
    fs::create_dir_all(&store_dir)?;
    let store = Store::temp_at(store_dir)?;
    let lock_path = temp.path().join("Cargo.lock");
    fs::write(
        &lock_path,
        "version = 3\n\n[[package]]\nname = \"ext_dep\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n",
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
    meta.workspace_members = vec!["donor".into()];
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
    packed_meta.workspace_members = vec!["packed_donor".into()];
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
        workspace_members: &HashSet::from(["dest".to_owned()]),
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

#[test]
fn exact_match_donor_filters_local_and_unlisted_crates_and_empty_dest_members_skips() -> Result<()>
{
    let temp = tempfile::tempdir()?;
    let store_root = temp.path().join("store");
    fs::create_dir_all(&store_root)?;
    let store = Store::temp_at(store_root)?;

    let lock_text = "\
version = 3

[[package]]
name = \"dest\"
version = \"0.1.0\"

[[package]]
name = \"ext_path\"
version = \"0.1.0\"

[[package]]
name = \"reg_ok\"
version = \"1.0.0\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"
checksum = \"abc\"
";
    let donor_proj = temp.path().join("donor");
    let dest_proj = temp.path().join("dest");
    fs::create_dir_all(&donor_proj)?;
    fs::create_dir_all(&dest_proj)?;
    fs::write(donor_proj.join("Cargo.lock"), lock_text)?;
    fs::write(dest_proj.join("Cargo.lock"), lock_text)?;
    let (lock_hash, lock_pkgs) = crate::lockfile::read_lock_summary(&dest_proj.join("Cargo.lock"))?;
    let lock_hash = lock_hash.unwrap();

    let mut donor_meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    donor_meta.toolchain_key = Some("tc-exact".into());
    donor_meta.lock_hash = Some(lock_hash.clone());
    donor_meta.lock_packages = lock_pkgs.clone();
    donor_meta.workspace_members = vec!["donor_app".into()];
    donor_meta.builds = 1;
    let donor_slot = store.slots.join(donor_meta.id()?);
    let donor_debug = donor_slot.join("target/debug");
    fs::create_dir_all(donor_debug.join("deps"))?;
    for (pkg, hash) in [
        ("reg_ok", "1111111111111111"),
        ("ext_path", "2222222222222222"),
        ("stale_gone", "3333333333333333"),
    ] {
        let fp = donor_debug.join(format!(".fingerprint/{pkg}-{hash}"));
        fs::create_dir_all(&fp)?;
        fs::write(fp.join(format!("lib-{pkg}")), b"fp")?;
        fs::write(
            donor_debug.join(format!("deps/lib{pkg}-{hash}.rlib")),
            b"rlib",
        )?;
    }
    crate::fs_util::write_json(&donor_slot.join("meta.json"), &donor_meta)?;

    let empty_slot = temp.path().join("dest_empty_members");
    fs::create_dir_all(&empty_slot)?;
    let skipped = try_seed(SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &empty_slot.join("target"),
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_pkgs,
        workspace_members: &HashSet::new(),
        dest_member_info: &[],
        dest_lineage: None,
        toolchain_key: Some("tc-exact"),
    })?;
    assert!(skipped.is_none());

    let dest_slot = temp.path().join("dest_live");
    fs::create_dir_all(&dest_slot)?;
    let report = try_seed(SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &dest_slot.join("target"),
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_pkgs,
        workspace_members: &HashSet::from(["dest".to_owned()]),
        dest_member_info: &[],
        dest_lineage: None,
        toolchain_key: Some("tc-exact"),
    })?
    .expect("registry crate must seed");
    assert!(report.bytes > 0);
    let dest_debug = dest_slot.join("target/debug");
    assert!(
        dest_debug
            .join("deps/libreg_ok-1111111111111111.rlib")
            .is_file()
    );
    assert!(
        !dest_debug
            .join("deps/libext_path-2222222222222222.rlib")
            .exists()
    );
    assert!(
        !dest_debug
            .join("deps/libstale_gone-3333333333333333.rlib")
            .exists()
    );

    pack::freeze_slot_filtered(&donor_slot, &store.objects, false)?;
    let dest_packed_slot = temp.path().join("dest_packed");
    fs::create_dir_all(&dest_packed_slot)?;
    let packed_report = try_seed(SeedRequest {
        store: &store,
        dest_project: &dest_proj,
        dest_target: &dest_packed_slot.join("target"),
        profile: "debug",
        preferred_slot: "default",
        lock_path: &dest_proj.join("Cargo.lock"),
        lock_hash: &lock_hash,
        lock_packages: &lock_pkgs,
        workspace_members: &HashSet::from(["dest".to_owned()]),
        dest_member_info: &[],
        dest_lineage: None,
        toolchain_key: Some("tc-exact"),
    })?
    .expect("packed registry crate must seed");
    assert!(packed_report.bytes > 0);
    let dest_packed_debug = dest_packed_slot.join("target/debug");
    assert!(
        dest_packed_debug
            .join("deps/libreg_ok-1111111111111111.rlib")
            .is_file()
    );
    assert!(
        !dest_packed_debug
            .join("deps/libext_path-2222222222222222.rlib")
            .exists()
    );
    assert!(
        !dest_packed_debug
            .join("deps/libstale_gone-3333333333333333.rlib")
            .exists()
    );
    Ok(())
}

#[test]
fn publish_delta_publishes_deps_before_fingerprint_and_removes_readonly_on_rollback() -> Result<()>
{
    let temp = tempfile::tempdir()?;
    let staging = temp.path().join("staging");
    let dest = temp.path().join("dest");
    fs::create_dir_all(staging.join("deps"))?;
    fs::create_dir_all(staging.join(".fingerprint/a-1111111111111111"))?;
    fs::write(staging.join("deps/liba-1111111111111111.rlib"), b"rlib")?;
    let ro_fp = staging.join(".fingerprint/a-1111111111111111/lib-a");
    fs::write(&ro_fp, b"fp")?;
    let mut perms = fs::metadata(&ro_fp)?.permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_fp, perms)?;
    fs::create_dir_all(&dest)?;

    let err = publish_delta_files_strict_with_check(&staging, &dest, Some(&|| false)).unwrap_err();
    assert!(!err.is::<SeedRollbackUnsafe>(), "{err:#}");
    assert!(!dest.join(".fingerprint/a-1111111111111111").exists());
    assert!(!dest.join("deps/liba-1111111111111111.rlib").exists());
    Ok(())
}

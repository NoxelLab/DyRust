use super::*;

fn test_env(map: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let owned: HashMap<String, String> = map
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |k| owned.get(k).cloned()
}

#[test]
fn parse_dep_file_validates_paths_escapes_and_env_deps() {
    let variants = src_root_variants(Path::new(r"C:\work\wt1"));
    let env = test_env(&[("MY_FLAG", "hello world")]);

    let ok = "C:\\bd\\debug\\deps\\core.d: crates\\core\\src\\lib.rs crates\\core\\src\\data\\ file.txt\n\ncrates\\core\\src\\lib.rs:\n# env-dep:MY_FLAG=hello\\ world\n# env-dep:MISSING_VAR\n";
    let tracked = parse_rustc_dep_file(ok, "crates/core", &variants, &env).unwrap();
    assert!(tracked.contains("crates/core/src/lib.rs"));
    assert!(tracked.contains("crates/core/src/data file.txt"));

    let escape_ws =
        "C:\\bd\\d.d: crates\\core\\src\\lib.rs crates\\core\\src\\../../../../outside.txt\n";
    assert!(parse_rustc_dep_file(escape_ws, "crates/core", &variants, &env).is_none());

    let escape_pkg = "C:\\bd\\d.d: crates\\core\\src\\lib.rs crates\\other\\data.txt\n";
    assert!(parse_rustc_dep_file(escape_pkg, "crates/core", &variants, &env).is_none());

    let manifest_env = "C:\\bd\\d.d: crates\\core\\src\\lib.rs\n# env-dep:CARGO_MANIFEST_DIR=C:\\\\work\\\\wt1\\\\crates\\\\core\n";
    assert!(parse_rustc_dep_file(manifest_env, "crates/core", &variants, &env).is_none());

    let env_mismatch = "C:\\bd\\d.d: crates\\core\\src\\lib.rs\n# env-dep:MY_FLAG=other\n";
    assert!(parse_rustc_dep_file(env_mismatch, "crates/core", &variants, &env).is_none());

    let unknown_comment = "C:\\bd\\d.d: crates\\core\\src\\lib.rs\n# future-dep:x\n";
    assert!(parse_rustc_dep_file(unknown_comment, "crates/core", &variants, &env).is_none());
}

#[test]
fn verify_dep_info_bin_accepts_relative_and_rejects_absolute_or_unknown() {
    let variants = src_root_variants(Path::new(r"C:\work\wt1"));
    let env = test_env(&[("CUSTOM_ENV", "abc")]);

    let plain = b"\x01\x00\x00\x00\xff\x01\x01\x00\x00\x00\x00\x0a\x00\x00\x00src\\lib.rs\x00\x00\x00\x00\x00";
    assert!(verify_cargo_dep_info_bin(plain, &variants, &env));

    let with_env_match = b"\x01\x00\x00\x00\xff\x01\x01\x00\x00\x00\x00\x0a\x00\x00\x00src\\lib.rs\x00\x01\x00\x00\x00\x0a\x00\x00\x00CUSTOM_ENV\x01\x03\x00\x00\x00abc";
    assert!(verify_cargo_dep_info_bin(with_env_match, &variants, &env));

    let with_env_missing = b"\x01\x00\x00\x00\xff\x01\x01\x00\x00\x00\x00\x0a\x00\x00\x00src\\lib.rs\x00\x01\x00\x00\x00\x0b\x00\x00\x00MY_TEST_ENV\x00";
    assert!(verify_cargo_dep_info_bin(with_env_missing, &variants, &env));

    let with_env_mismatch = b"\x01\x00\x00\x00\xff\x01\x01\x00\x00\x00\x00\x0a\x00\x00\x00src\\lib.rs\x00\x01\x00\x00\x00\x0a\x00\x00\x00CUSTOM_ENV\x01\x03\x00\x00\x00xyz";
    assert!(!verify_cargo_dep_info_bin(
        with_env_mismatch,
        &variants,
        &env
    ));

    let absolute_path = b"\x01\x00\x00\x00\xff\x01\x01\x00\x00\x00\x01\x0c\x00\x00\x00/tmp/out.txt\x00\x00\x00\x00\x00";
    assert!(!verify_cargo_dep_info_bin(absolute_path, &variants, &env));

    let bad_header = b"\x02\x00\x00\x00\xff\x01\x01\x00\x00\x00\x00\x0a\x00\x00\x00src\\lib.rs\x00\x00\x00\x00\x00";
    assert!(!verify_cargo_dep_info_bin(bad_header, &variants, &env));
}

#[test]
fn verify_fingerprint_json_allows_only_check_dep_info() {
    assert!(verify_fingerprint_json(
        br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#
    ));
    assert!(!verify_fingerprint_json(br#"{"local":[]}"#));
    assert!(!verify_fingerprint_json(
        br#"{"local":[{"RerunIfChanged":"src"}]}"#
    ));
    assert!(!verify_fingerprint_json(
        br#"{"local":[{"CheckDepInfo":{},"extra":1}]}"#
    ));
}

#[test]
fn deps_closure_blocks_unverified_deps_and_cycles() {
    let a = WorkspaceMemberInfo {
        name: "a".into(),
        rel_dir: "a".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec!["b".into()],
    };
    let b = WorkspaceMemberInfo {
        name: "b".into(),
        rel_dir: "b".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    };
    let c = WorkspaceMemberInfo {
        name: "c".into(),
        rel_dir: "c".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec!["d".into()],
    };
    let d = WorkspaceMemberInfo {
        name: "d".into(),
        rel_dir: "d".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec!["c".into()],
    };
    let map = HashMap::from([("a", &a), ("b", &b), ("c", &c), ("d", &d)]);
    let mut verified: HashSet<String> = ["a", "b", "c", "d"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let mut memo = HashMap::new();
    let mut visiting = HashSet::new();
    assert!(member_deps_closure_verified(
        "a",
        &map,
        &verified,
        &mut memo,
        &mut visiting
    ));
    assert!(!member_deps_closure_verified(
        "c",
        &map,
        &verified,
        &mut memo,
        &mut visiting
    ));

    verified.remove("b");
    memo.clear();
    assert!(!member_deps_closure_verified(
        "a",
        &map,
        &verified,
        &mut memo,
        &mut visiting
    ));
}

fn build_dep_info_bin(
    header: &[u8],
    has_env: u8,
    files: &[(u8, &[u8], u8)],
    envs: &[(&[u8], u8, &[u8])],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(header);
    out.push(has_env);
    out.extend_from_slice(&u32::try_from(files.len()).unwrap().to_le_bytes());
    for (path_type, path, checksum_tag) in files {
        out.push(*path_type);
        out.extend_from_slice(&u32::try_from(path.len()).unwrap().to_le_bytes());
        out.extend_from_slice(path);
        out.push(*checksum_tag);
    }
    if has_env == 1 {
        out.extend_from_slice(&u32::try_from(envs.len()).unwrap().to_le_bytes());
        for (key, val_tag, val) in envs {
            out.extend_from_slice(&u32::try_from(key.len()).unwrap().to_le_bytes());
            out.extend_from_slice(key);
            out.push(*val_tag);
            if *val_tag == 1 {
                out.extend_from_slice(&u32::try_from(val.len()).unwrap().to_le_bytes());
                out.extend_from_slice(val);
            }
        }
    }
    out
}

#[test]
fn parse_dep_file_handles_edge_cases_and_malformed_inputs() {
    let variants = src_root_variants(Path::new(r"C:\work\wt1"));
    let env = test_env(&[
        ("MY_FLAG", "hello world"),
        ("WITH_ROOT", r"prefix C:\work\wt1 suffix"),
        ("OUT_DIR", "out"),
        ("CARGO_MANIFEST_PATH", "Cargo.toml"),
        ("CARGO_TARGET_TMPDIR", "tmp"),
        ("CARGO_BIN_EXE_app", "app"),
    ]);

    for bad in [
        "",
        "   \r\n\n",
        "crates/core/src/lib.rs",
        "a.d: crates/core/src/lib.rs\\",
        "a.d: crates/core/src/lib.rs\n# env-dep:MY_FLAG=abc\\",
        "a.d: C:\\work\\wt1\\crates\\core\\src\\lib.rs",
        "a.d: \\\\server\\share\\lib.rs",
        "a.d: /etc/passwd",
        "a.d: crates/core/src/\0lib.rs",
        "a.d: crates/core_extra/src/lib.rs",
        "a.d: crates/core/src/lib.rs\n# env-dep:CARGO_MANIFEST_PATH=Cargo.toml",
        "a.d: crates/core/src/lib.rs\n# env-dep:OUT_DIR=out",
        "a.d: crates/core/src/lib.rs\n# env-dep:CARGO_TARGET_TMPDIR=tmp",
        "a.d: crates/core/src/lib.rs\n# env-dep:CARGO_BIN_EXE_app=app",
        "a.d: crates/core/src/lib.rs\n# env-dep:=v",
        "a.d: crates/core/src/lib.rs\n# env-dep:BAD\0KEY=1",
        "a.d: crates/core/src/lib.rs\n# env-dep:MY_FLAG=a\0b",
        "a.d: crates/core/src/lib.rs\n# env-dep:WITH_ROOT=prefix\\ C:\\\\work\\\\wt1\\ suffix",
    ] {
        assert!(
            parse_rustc_dep_file(bad, "crates/core", &variants, &env).is_none(),
            "expected rejection for {bad:?}"
        );
    }

    let escaped = "a.d: crates/core/src/a\\:b.rs crates/core/src/a\\#b.rs crates/core/src/a\\\\b.rs crates/core/src/a\\xb.rs\r\n";
    let tracked = parse_rustc_dep_file(escaped, "crates/core", &variants, &env).unwrap();
    assert!(tracked.contains("crates/core/src/a:b.rs"));
    assert!(tracked.contains("crates/core/src/a#b.rs"));
    assert!(tracked.contains("crates/core/src/a/b.rs"));
    assert!(tracked.contains("crates/core/src/a/xb.rs"));

    let root_member = parse_rustc_dep_file("a.d: src/lib.rs\r\n", ".", &variants, &env).unwrap();
    assert!(root_member.contains("src/lib.rs"));
}

#[test]
fn verify_dep_info_bin_handles_truncation_overflow_and_malformed_fields() {
    let variants = src_root_variants(Path::new(r"C:\work\wt1"));
    let env = test_env(&[
        ("CUSTOM_ENV", "abc"),
        ("OUT_DIR", "out"),
        ("CARGO_BIN_EXE_x", "x"),
        ("WITH_ROOT", r"C:\work\wt1\sub"),
    ]);

    let plain = b"\x01\x00\x00\x00\xff\x01\x01\x00\x00\x00\x00\x0a\x00\x00\x00src\\lib.rs\x00\x00\x00\x00\x00";
    let with_env_match = b"\x01\x00\x00\x00\xff\x01\x01\x00\x00\x00\x00\x0a\x00\x00\x00src\\lib.rs\x00\x01\x00\x00\x00\x0a\x00\x00\x00CUSTOM_ENV\x01\x03\x00\x00\x00abc";
    assert!(verify_cargo_dep_info_bin(plain, &variants, &env));
    assert!(verify_cargo_dep_info_bin(with_env_match, &variants, &env));

    for valid in [plain.as_slice(), with_env_match.as_slice()] {
        for len in 0..valid.len() {
            assert!(!verify_cargo_dep_info_bin(&valid[..len], &variants, &env));
        }
        let mut trailing = valid.to_vec();
        trailing.push(0);
        assert!(!verify_cargo_dep_info_bin(&trailing, &variants, &env));
    }

    let no_env_exact =
        build_dep_info_bin(b"\x01\x00\x00\x00\xff", 0, &[(0, b"src/lib.rs", 0)], &[]);
    assert!(verify_cargo_dep_info_bin(&no_env_exact, &variants, &env));
    let mut no_env_trailing = no_env_exact.clone();
    no_env_trailing.push(0);
    assert!(!verify_cargo_dep_info_bin(
        &no_env_trailing,
        &variants,
        &env
    ));

    let mut bad_has_env = no_env_exact;
    bad_has_env[5] = 2;
    assert!(!verify_cargo_dep_info_bin(&bad_has_env, &variants, &env));

    let mut zero_files = Vec::from(&b"\x01\x00\x00\x00\xff\x00"[..]);
    zero_files.extend_from_slice(&0u32.to_le_bytes());
    assert!(!verify_cargo_dep_info_bin(&zero_files, &variants, &env));

    let mut max_files = Vec::from(&b"\x01\x00\x00\x00\xff\x00"[..]);
    max_files.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(!verify_cargo_dep_info_bin(&max_files, &variants, &env));

    let mut str_len_overflow = Vec::from(&b"\x01\x00\x00\x00\xff\x00"[..]);
    str_len_overflow.extend_from_slice(&1u32.to_le_bytes());
    str_len_overflow.push(0);
    str_len_overflow.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(!verify_cargo_dep_info_bin(
        &str_len_overflow,
        &variants,
        &env
    ));

    let mut max_envs =
        build_dep_info_bin(b"\x01\x00\x00\x00\xff", 0, &[(0, b"src/lib.rs", 0)], &[]);
    max_envs[5] = 1;
    max_envs.extend_from_slice(&u32::MAX.to_le_bytes());
    assert!(!verify_cargo_dep_info_bin(&max_envs, &variants, &env));

    let mut bad_val_tag =
        build_dep_info_bin(b"\x01\x00\x00\x00\xff", 0, &[(0, b"src/lib.rs", 0)], &[]);
    bad_val_tag[5] = 1;
    bad_val_tag.extend_from_slice(&1u32.to_le_bytes());
    bad_val_tag.extend_from_slice(&1u32.to_le_bytes());
    bad_val_tag.push(b'K');
    bad_val_tag.push(2);
    assert!(!verify_cargo_dep_info_bin(&bad_val_tag, &variants, &env));

    for bad in [
        build_dep_info_bin(b"\x01\x00\x00\x00\xff", 0, &[(2, b"src/lib.rs", 0)], &[]),
        build_dep_info_bin(b"\x01\x00\x00\x00\xff", 0, &[(0, b"src/lib.rs", 1)], &[]),
        build_dep_info_bin(b"\x01\x00\x00\x00\xff", 0, &[(0, b"\xff\xfe", 0)], &[]),
        build_dep_info_bin(b"\x01\x00\x00\x00\xff", 0, &[(0, b"../outside.rs", 0)], &[]),
        build_dep_info_bin(b"\x01\x00\x00\x00\xff", 0, &[(0, b"src/\0lib.rs", 0)], &[]),
        build_dep_info_bin(
            b"\x01\x00\x00\x00\xff",
            0,
            &[(0, br"C:\work\wt1\src\lib.rs", 0)],
            &[],
        ),
        build_dep_info_bin(
            b"\x01\x00\x00\x00\xff",
            1,
            &[(0, b"src/lib.rs", 0)],
            &[(b"\xff\xfe", 0, b"")],
        ),
        build_dep_info_bin(
            b"\x01\x00\x00\x00\xff",
            1,
            &[(0, b"src/lib.rs", 0)],
            &[(b"CUSTOM_ENV", 1, b"\xff\xfe")],
        ),
        build_dep_info_bin(
            b"\x01\x00\x00\x00\xff",
            1,
            &[(0, b"src/lib.rs", 0)],
            &[(b"OUT_DIR", 1, b"out")],
        ),
        build_dep_info_bin(
            b"\x01\x00\x00\x00\xff",
            1,
            &[(0, b"src/lib.rs", 0)],
            &[(b"CARGO_BIN_EXE_x", 1, b"x")],
        ),
        build_dep_info_bin(
            b"\x01\x00\x00\x00\xff",
            1,
            &[(0, b"src/lib.rs", 0)],
            &[(b"WITH_ROOT", 1, br"C:\work\wt1\sub")],
        ),
    ] {
        assert!(!verify_cargo_dep_info_bin(&bad, &variants, &env));
    }
}

#[test]
fn verify_fingerprint_json_handles_malformed_and_multi_entry_inputs() {
    for bad in [
        b"".as_slice(),
        b"{",
        b"[]",
        b"{}",
        br#"{"local":{}}"#,
        br#"{"local":["CheckDepInfo"]}"#,
        br#"{"local":[{"CheckDepInfo":{}},{"RerunIfChanged":"src"}]}"#,
    ] {
        assert!(!verify_fingerprint_json(bad));
    }
    assert!(verify_fingerprint_json(
        br#"{"local":[{"CheckDepInfo":{"dep_info":"a"}},{"CheckDepInfo":{"dep_info":"b"}}]}"#
    ));
}

#[test]
fn seed_rejects_donor_without_provenance() {
    let temp = tempfile::tempdir().unwrap();
    let donor_slot = temp.path().join("donor_slot");
    let donor_proj = temp.path().join("donor_proj");
    let dest_slot = temp.path().join("dest_slot");
    let dest_proj = temp.path().join("dest_proj");
    let staging = temp.path().join("staging");
    fs::create_dir_all(donor_slot.join("target/debug/deps")).unwrap();
    fs::create_dir_all(donor_proj.join("crates/core/src")).unwrap();
    fs::create_dir_all(&dest_slot).unwrap();
    fs::create_dir_all(dest_proj.join("crates/core/src")).unwrap();
    fs::create_dir_all(&staging).unwrap();
    fs::write(
        donor_proj.join("Cargo.toml"),
        "[workspace]\nmembers=[\"crates/core\"]\n",
    )
    .unwrap();
    fs::write(
        dest_proj.join("Cargo.toml"),
        "[workspace]\nmembers=[\"crates/core\"]\n",
    )
    .unwrap();
    fs::write(donor_proj.join("Cargo.lock"), "version = 3\n").unwrap();
    fs::write(dest_proj.join("Cargo.lock"), "version = 3\n").unwrap();

    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let hash = "0123456789abcdef";
    write_synthetic_v1_unit(&donor_slot, &donor_proj, hash, &[0x41u8; 64]);
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
    ] {
        fs::copy(donor_proj.join(rel), dest_proj.join(rel)).unwrap();
    }
    let lock_hash = sha256_file(&donor_proj.join("Cargo.lock"), MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    let mut meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.toolchain_key = Some("tc".into());
    meta.lock_hash = Some(lock_hash.clone());
    meta.workspace_members = vec!["core".into()];
    meta.workspace_member_info = info.clone();
    write_json_atomic(&donor_slot.join("meta.json"), &meta, true).unwrap();
    record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &info,
        None,
    )
    .unwrap();
    let control_staging = temp.path().join("control_staging");
    fs::create_dir_all(&control_staging).unwrap();
    let mut control_seeded = HashSet::new();
    let existing = HashSet::new();
    let control_bytes = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &control_staging,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut control_seeded,
        },
        &[(true, 1, false, 1, donor_slot.clone(), meta.clone())],
    );
    assert!(control_bytes > 0);
    assert!(!control_seeded.is_empty());

    fs::remove_file(donor_slot.join(PROVENANCE_FILE)).unwrap();
    let mut seeded = HashSet::new();
    let bytes = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded,
        },
        &[(true, 1, false, 1, donor_slot, meta)],
    );
    assert_eq!(bytes, 0);
    assert!(seeded.is_empty());
}

#[test]
fn record_profile_provenance_skips_member_without_units() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("slot");
    let proj = temp.path().join("proj");
    fs::create_dir_all(slot.join("target/debug/deps")).unwrap();
    fs::create_dir_all(proj.join("crates/empty/src")).unwrap();
    fs::write(
        proj.join("Cargo.toml"),
        "[workspace]\nmembers=[\"crates/empty\"]\n",
    )
    .unwrap();
    fs::write(
        proj.join("crates/empty/Cargo.toml"),
        "[package]\nname=\"empty\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    let info = vec![WorkspaceMemberInfo {
        name: "empty".into(),
        rel_dir: "crates/empty".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    record_profile_provenance(&slot, "debug", &proj, "lock", "tc", &info, None).unwrap();
    assert!(!slot.join(PROVENANCE_FILE).exists());
}

fn write_synthetic_v1_unit(slot: &Path, proj: &Path, hash: &str, rlib_bytes: &[u8]) {
    let fp = slot.join(format!("target/debug/.fingerprint/core-{hash}"));
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&fp).unwrap();
    fs::create_dir_all(&deps).unwrap();
    let lib_rel = proj.join("crates/core/src/lib.rs");
    fs::create_dir_all(lib_rel.parent().unwrap()).unwrap();
    fs::write(
        proj.join("Cargo.toml"),
        "[workspace]\nmembers=[\"crates/core\"]\n",
    )
    .unwrap();
    fs::write(
        proj.join("crates/core/Cargo.toml"),
        "[package]\nname=\"core\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    fs::write(&lib_rel, "pub fn answer() -> u32 { 1 }\n").unwrap();
    fs::write(proj.join("Cargo.lock"), "version = 3\n").unwrap();

    let dep_bin = build_dep_info_bin(&[1, 0, 0, 0, 0xff], 1, &[(0, b"src/lib.rs", 0)], &[]);
    fs::write(fp.join("dep-lib-core"), dep_bin).unwrap();
    fs::write(
        fp.join("lib-core.json"),
        br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
    )
    .unwrap();
    fs::write(fp.join("invoked.timestamp"), b"t").unwrap();
    fs::write(
        deps.join(format!("core-{hash}.d")),
        format!(
            "target/debug/deps/core-{hash}.d: crates/core/src/lib.rs\n\ncrates/core/src/lib.rs:\n"
        ),
    )
    .unwrap();
    fs::write(deps.join(format!("libcore-{hash}.rlib")), rlib_bytes).unwrap();
}

#[test]
fn seed_rejects_tampered_artifact_with_same_size_and_mtime() {
    let temp = tempfile::tempdir().unwrap();
    let donor_slot = temp.path().join("donor_slot");
    let donor_proj = temp.path().join("donor_proj");
    let dest_slot = temp.path().join("dest_slot");
    let dest_proj = temp.path().join("dest_proj");
    let staging = temp.path().join("staging");
    fs::create_dir_all(&dest_slot).unwrap();
    fs::create_dir_all(&staging).unwrap();
    let hash = "0123456789abcdef";
    let orig = vec![0x41u8; 64];
    write_synthetic_v1_unit(&donor_slot, &donor_proj, hash, &orig);
    fs::create_dir_all(dest_proj.join("crates/core/src")).unwrap();
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
    ] {
        fs::copy(donor_proj.join(rel), dest_proj.join(rel)).unwrap();
    }

    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let lock_hash = sha256_file(&donor_proj.join("Cargo.lock"), MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    let mut meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.toolchain_key = Some("tc".into());
    meta.lock_hash = Some(lock_hash.clone());
    meta.workspace_members = vec!["core".into()];
    meta.workspace_member_info = info.clone();
    write_json_atomic(&donor_slot.join("meta.json"), &meta, true).unwrap();
    record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &info,
        None,
    )
    .unwrap();
    assert!(donor_slot.join(PROVENANCE_FILE).exists());

    let control_staging = temp.path().join("control_staging");
    fs::create_dir_all(&control_staging).unwrap();
    let mut control_seeded = HashSet::new();
    let existing = HashSet::new();
    let control_bytes = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &control_staging,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut control_seeded,
        },
        &[(true, 1, false, 1, donor_slot.clone(), meta.clone())],
    );
    assert!(control_bytes > 0);
    assert!(!control_seeded.is_empty());

    // Tamper with the artifact using the same byte length and preserved mtime.
    let rlib = donor_slot.join(format!("target/debug/deps/libcore-{hash}.rlib"));
    let orig_mtime = rlib.symlink_metadata().unwrap().modified().unwrap();
    let mut tampered = orig;
    tampered[0] ^= 0xff;
    fs::write(&rlib, tampered).unwrap();
    fs::File::options()
        .write(true)
        .open(&rlib)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();

    let mut seeded = HashSet::new();
    let bytes = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded,
        },
        &[(true, 1, false, 1, donor_slot, meta)],
    );
    assert_eq!(bytes, 0);
    assert!(seeded.is_empty());
}

#[test]
fn record_profile_provenance_drops_unchanged_unit_without_prior_provenance() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("slot");
    let proj = temp.path().join("proj");
    write_synthetic_v1_unit(&slot, &proj, "fedcba9876543210", &[0x55u8; 32]);
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let pre = snapshot_profile_unit_digests(&slot.join("target"), "debug", &proj, &info);
    assert!(pre.complete);
    assert_eq!(pre.units.len(), 1);
    assert!(pre.uncertain.is_empty());
    record_profile_provenance(&slot, "debug", &proj, "lock", "tc", &info, Some(&pre)).unwrap();
    assert!(!slot.join(PROVENANCE_FILE).exists());
}

#[test]
fn record_profile_provenance_suppresses_fresh_when_pre_build_snapshot_incomplete_or_uncertain() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("slot");
    let proj = temp.path().join("proj");
    let hash = "1122334455667788";
    write_synthetic_v1_unit(&slot, &proj, hash, &[0x66u8; 32]);
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];

    let incomplete = PreBuildSnapshot {
        complete: false,
        units: HashMap::new(),
        uncertain: HashSet::new(),
        baseline: None,
        lockfile: None,
        sources: HashMap::new(),
    };
    record_profile_provenance(
        &slot,
        "debug",
        &proj,
        "lock",
        "tc",
        &info,
        Some(&incomplete),
    )
    .unwrap();
    assert!(!slot.join(PROVENANCE_FILE).exists());

    let uncertain = PreBuildSnapshot {
        complete: true,
        units: HashMap::new(),
        uncertain: HashSet::from([("core".to_owned(), hash.to_owned())]),
        baseline: None,
        lockfile: None,
        sources: HashMap::new(),
    };
    record_profile_provenance(&slot, "debug", &proj, "lock", "tc", &info, Some(&uncertain))
        .unwrap();
    assert!(!slot.join(PROVENANCE_FILE).exists());

    // Simulate a transiently unreadable unit file during pre-build snapshotting.
    let rlib = slot.join(format!("target/debug/deps/libcore-{hash}.rlib"));
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let _lock = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&rlib)
            .unwrap();
        let pre = snapshot_profile_unit_digests(&slot.join("target"), "debug", &proj, &info);
        assert!(
            pre.uncertain
                .contains(&("core".to_owned(), hash.to_owned()))
        );
        drop(_lock);
        record_profile_provenance(&slot, "debug", &proj, "lock", "tc", &info, Some(&pre)).unwrap();
        assert!(!slot.join(PROVENANCE_FILE).exists());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let orig_mode = rlib.symlink_metadata().unwrap().permissions().mode();
        fs::set_permissions(&rlib, fs::Permissions::from_mode(0o000)).unwrap();
        let pre = snapshot_profile_unit_digests(&slot.join("target"), "debug", &proj, &info);
        let unreadable = fs::File::open(&rlib).is_err();
        fs::set_permissions(&rlib, fs::Permissions::from_mode(orig_mode)).unwrap();
        if unreadable {
            assert!(
                pre.uncertain
                    .contains(&("core".to_owned(), hash.to_owned()))
            );
            record_profile_provenance(&slot, "debug", &proj, "lock", "tc", &info, Some(&pre))
                .unwrap();
            assert!(!slot.join(PROVENANCE_FILE).exists());
        }
    }
}

#[test]
fn nested_dir_iter_error_marks_snapshot_incomplete_and_blocks_provenance() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("slot");
    let proj = temp.path().join("proj");
    let hash = "2233445566778899";
    write_synthetic_v1_unit(&slot, &proj, hash, &[0x77u8; 32]);
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let fp_dir = slot.join(format!("target/debug/.fingerprint/core-{hash}"));
    {
        let _guard = fail_dir_iter_on(fp_dir.clone());
        let pre = snapshot_profile_unit_digests(&slot.join("target"), "debug", &proj, &info);
        assert!(!pre.complete);
        assert!(pre.units.is_empty());
        assert!(
            pre.uncertain
                .contains(&("core".to_owned(), hash.to_owned()))
        );
        record_profile_provenance(&slot, "debug", &proj, "lock", "tc", &info, Some(&pre)).unwrap();
        assert!(!slot.join(PROVENANCE_FILE).exists());
    }
    {
        let _guard = fail_dir_iter_on(fp_dir);
        record_profile_provenance(&slot, "debug", &proj, "lock", "tc", &info, None).unwrap();
        assert!(!slot.join(PROVENANCE_FILE).exists());
    }
}

#[test]
fn nested_dir_iter_error_suppresses_fresh_regardless_of_member_order() {
    let write_member = |slot: &Path, proj: &Path, name: &str, hash: &str| {
        let fp = slot.join(format!("target/debug/.fingerprint/{name}-{hash}"));
        let deps = slot.join("target/debug/deps");
        fs::create_dir_all(&fp).unwrap();
        fs::create_dir_all(&deps).unwrap();
        let lib_rel = proj.join(format!("crates/{name}/src/lib.rs"));
        fs::create_dir_all(lib_rel.parent().unwrap()).unwrap();
        fs::write(
            proj.join(format!("crates/{name}/Cargo.toml")),
            format!("[package]\nname=\"{name}\"\nversion=\"0.1.0\"\n"),
        )
        .unwrap();
        fs::write(&lib_rel, "pub fn answer() -> u32 { 1 }\n").unwrap();
        let dep_bin = build_dep_info_bin(&[1, 0, 0, 0, 0xff], 1, &[(0, b"src/lib.rs", 0)], &[]);
        fs::write(fp.join(format!("dep-lib-{name}")), dep_bin).unwrap();
        fs::write(
            fp.join(format!("lib-{name}.json")),
            br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
        )
        .unwrap();
        fs::write(fp.join("invoked.timestamp"), b"t").unwrap();
        fs::write(
            deps.join(format!("{name}-{hash}.d")),
            format!(
                "target/debug/deps/{name}-{hash}.d: crates/{name}/src/lib.rs\n\ncrates/{name}/src/lib.rs:\n"
            ),
        )
        .unwrap();
        fs::write(deps.join(format!("lib{name}-{hash}.rlib")), [0x33u8; 32]).unwrap();
    };

    let member = |name: &str| WorkspaceMemberInfo {
        name: name.into(),
        rel_dir: format!("crates/{name}"),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    };

    for order in [["core_a", "core_b"], ["core_b", "core_a"]] {
        let temp = tempfile::tempdir().unwrap();
        let slot = temp.path().join("slot");
        let proj = temp.path().join("proj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(
            proj.join("Cargo.toml"),
            "[workspace]\nmembers=[\"crates/core_a\",\"crates/core_b\"]\n",
        )
        .unwrap();
        fs::write(proj.join("Cargo.lock"), "version = 3\n").unwrap();
        write_member(&slot, &proj, "core_a", "aaaa111122223333");
        write_member(&slot, &proj, "core_b", "bbbb111122223333");
        let info = vec![member(order[0]), member(order[1])];
        let fail_fp = slot.join("target/debug/.fingerprint/core_b-bbbb111122223333");
        let _guard = fail_dir_iter_on(fail_fp);
        record_profile_provenance(&slot, "debug", &proj, "lock", "tc", &info, None).unwrap();
        assert!(!slot.join(PROVENANCE_FILE).exists(), "order={order:?}");
    }
}

#[test]
fn try_seed_rejects_when_dest_source_replaced_with_older_file_before_publish() {
    let temp = tempfile::tempdir().unwrap();
    let donor_slot = temp.path().join("donor_slot");
    let donor_proj = temp.path().join("donor_proj");
    let dest_slot = temp.path().join("dest_slot");
    let dest_proj = temp.path().join("dest_proj");
    let staging_ok = temp.path().join("staging_ok");
    let staging_swap = temp.path().join("staging_swap");
    fs::create_dir_all(&dest_slot).unwrap();
    fs::create_dir_all(&staging_ok).unwrap();
    fs::create_dir_all(&staging_swap).unwrap();
    let hash = "aa11bb22cc33dd44";
    write_synthetic_v1_unit(&donor_slot, &donor_proj, hash, &[0x5au8; 64]);
    let lock_hash = crate::lockfile::read_lock_summary(&donor_proj.join("Cargo.lock"))
        .unwrap()
        .0
        .unwrap();
    fs::create_dir_all(dest_proj.join("crates/core/src")).unwrap();
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
    ] {
        fs::copy(donor_proj.join(rel), dest_proj.join(rel)).unwrap();
    }
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let mut meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.toolchain_key = Some("tc".into());
    meta.lock_hash = Some(lock_hash.clone());
    meta.workspace_members = vec!["core".into()];
    meta.workspace_member_info = info.clone();
    write_json_atomic(&donor_slot.join("meta.json"), &meta, true).unwrap();
    record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &info,
        None,
    )
    .unwrap();
    assert!(donor_slot.join(PROVENANCE_FILE).exists());

    let existing = HashSet::new();
    let mut seeded_ok = HashSet::new();
    let bytes_ok = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging_ok,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded_ok,
        },
        &[(true, 1, false, 1, donor_slot.clone(), meta.clone())],
    );
    assert!(bytes_ok > 0);
    assert!(seeded_ok.contains(hash));

    let older_file = temp.path().join("older_lib.rs");
    fs::write(&older_file, "pub fn answer() -> u32 { 999 }\n").unwrap();
    let older_mtime = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    fs::File::options()
        .write(true)
        .open(&older_file)
        .unwrap()
        .set_modified(older_mtime)
        .unwrap();
    let dest_lib = dest_proj.join("crates/core/src/lib.rs");
    BEFORE_DEST_PUBLISH_HOOK.with(|slot| {
        *slot.borrow_mut() = Some((
            dest_proj.clone(),
            Box::new(move |_| {
                let _ = fs::rename(&older_file, &dest_lib);
            }),
        ));
    });
    let mut seeded_swap = HashSet::new();
    let bytes_swap = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging_swap,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded_swap,
        },
        &[(true, 1, false, 1, donor_slot, meta)],
    );
    assert_eq!(bytes_swap, 0);
    assert!(seeded_swap.is_empty());
    assert_eq!(fs::read_dir(&staging_swap).unwrap().count(), 0);
}

#[test]
fn two_donor_seed_rejects_donor_a_when_source_replaced_during_donor_b() {
    let temp = tempfile::tempdir().unwrap();
    let donor_a_slot = temp.path().join("donor_a_slot");
    let donor_a_proj = temp.path().join("donor_a_proj");
    let donor_b_slot = temp.path().join("donor_b_slot");
    let donor_b_proj = temp.path().join("donor_b_proj");
    let dest_slot = temp.path().join("dest_slot");
    let dest_proj = temp.path().join("dest_proj");
    let staging_ok = temp.path().join("staging_ok");
    let staging_swap = temp.path().join("staging_swap");
    fs::create_dir_all(&dest_slot).unwrap();
    fs::create_dir_all(&staging_ok).unwrap();
    fs::create_dir_all(&staging_swap).unwrap();

    let make_member_slot = |slot: &Path,
                            proj: &Path,
                            name: &str,
                            hash: &str,
                            rlib_byte: u8|
     -> crate::store::Meta {
        let fp = slot.join(format!("target/debug/.fingerprint/{name}-{hash}"));
        let deps = slot.join("target/debug/deps");
        fs::create_dir_all(&fp).unwrap();
        fs::create_dir_all(&deps).unwrap();
        fs::create_dir_all(proj.join(format!("crates/{name}/src"))).unwrap();
        fs::write(
            proj.join("Cargo.toml"),
            "[workspace]\nmembers=[\"crates/core_a\",\"crates/core_b\"]\n",
        )
        .unwrap();
        fs::write(proj.join("Cargo.lock"), "version = 3\n").unwrap();
        fs::write(
            proj.join(format!("crates/{name}/Cargo.toml")),
            format!("[package]\nname=\"{name}\"\nversion=\"0.1.0\"\n"),
        )
        .unwrap();
        fs::write(
            proj.join(format!("crates/{name}/src/lib.rs")),
            format!("pub fn {name}() -> u32 {{ 1 }}\n"),
        )
        .unwrap();
        let dep_bin = build_dep_info_bin(&[1, 0, 0, 0, 0xff], 1, &[(0, b"src/lib.rs", 0)], &[]);
        fs::write(fp.join(format!("dep-lib-{name}")), dep_bin).unwrap();
        fs::write(
            fp.join(format!("lib-{name}.json")),
            br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
        )
        .unwrap();
        fs::write(fp.join("invoked.timestamp"), b"t").unwrap();
        fs::write(
                deps.join(format!("{name}-{hash}.d")),
                format!(
                    "target/debug/deps/{name}-{hash}.d: crates/{name}/src/lib.rs\n\ncrates/{name}/src/lib.rs:\n"
                ),
            )
            .unwrap();
        fs::write(deps.join(format!("lib{name}-{hash}.rlib")), [rlib_byte; 64]).unwrap();
        let mut meta = crate::store::Meta::new(
            proj.to_owned(),
            proj.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.toolchain_key = Some("tc".into());
        meta.lock_hash = Some(
            crate::lockfile::read_lock_summary(&proj.join("Cargo.lock"))
                .unwrap()
                .0
                .unwrap(),
        );
        meta.workspace_members = vec!["core_a".into(), "core_b".into()];
        meta.workspace_member_info = vec![
            WorkspaceMemberInfo {
                name: "core_a".into(),
                rel_dir: "crates/core_a".into(),
                has_proc_macro: false,
                has_build_script: false,
                has_external_path_dep: false,
                workspace_deps: vec![],
            },
            WorkspaceMemberInfo {
                name: "core_b".into(),
                rel_dir: "crates/core_b".into(),
                has_proc_macro: false,
                has_build_script: false,
                has_external_path_dep: false,
                workspace_deps: vec![],
            },
        ];
        write_json_atomic(&slot.join("meta.json"), &meta, true).unwrap();
        record_profile_provenance(
            slot,
            "debug",
            proj,
            meta.lock_hash.as_deref().unwrap(),
            "tc",
            &meta.workspace_member_info,
            None,
        )
        .unwrap();
        meta
    };

    let meta_a = make_member_slot(
        &donor_a_slot,
        &donor_a_proj,
        "core_a",
        "aaaa000011112222",
        0x11,
    );
    let meta_b = make_member_slot(
        &donor_b_slot,
        &donor_b_proj,
        "core_b",
        "bbbb000011112222",
        0x22,
    );
    let info = meta_a.workspace_member_info.clone();
    let lock_hash = meta_a.lock_hash.clone().unwrap();
    fs::create_dir_all(dest_proj.join("crates/core_a/src")).unwrap();
    fs::create_dir_all(dest_proj.join("crates/core_b/src")).unwrap();
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core_a/Cargo.toml",
        "crates/core_a/src/lib.rs",
    ] {
        fs::copy(donor_a_proj.join(rel), dest_proj.join(rel)).unwrap();
    }
    for rel in ["crates/core_b/Cargo.toml", "crates/core_b/src/lib.rs"] {
        fs::copy(donor_b_proj.join(rel), dest_proj.join(rel)).unwrap();
    }
    let existing = HashSet::new();
    let mut seeded_ok = HashSet::new();
    let bytes_ok = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging_ok,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded_ok,
        },
        &[
            (true, 1, false, 2, donor_a_slot.clone(), meta_a.clone()),
            (true, 1, false, 1, donor_b_slot.clone(), meta_b.clone()),
        ],
    );
    assert!(bytes_ok > 0);
    assert!(seeded_ok.contains("aaaa000011112222"));
    assert!(seeded_ok.contains("bbbb000011112222"));

    let older_a = temp.path().join("older_a.rs");
    fs::write(&older_a, "pub fn core_a() -> u32 { 999 }\n").unwrap();
    let older_mtime = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    fs::File::options()
        .write(true)
        .open(&older_a)
        .unwrap()
        .set_modified(older_mtime)
        .unwrap();
    let dest_a = dest_proj.join("crates/core_a/src/lib.rs");
    let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
    let hooked_copy = hooked.clone();
    AFTER_DONOR_STAGE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some((
            dest_proj.clone(),
            Box::new(move |_, _, idx| {
                if idx == 0 {
                    hooked_copy.set(true);
                    let _ = fs::rename(&older_a, &dest_a);
                }
            }),
        ));
    });
    let mut seeded_swap = HashSet::new();
    let bytes_swap = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging_swap,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded_swap,
        },
        &[
            (true, 1, false, 2, donor_a_slot, meta_a),
            (true, 1, false, 1, donor_b_slot, meta_b),
        ],
    );
    assert!(hooked.get());
    assert_eq!(bytes_swap, 0);
    assert!(seeded_swap.is_empty());
    assert_eq!(fs::read_dir(&staging_swap).unwrap().count(), 0);
}

#[test]
fn seed_rejects_when_baseline_or_lockfile_changes_before_publish() {
    for target_rel in ["Cargo.toml", "Cargo.lock"] {
        let temp = tempfile::tempdir().unwrap();
        let donor_slot = temp.path().join("donor_slot");
        let donor_proj = temp.path().join("donor_proj");
        let dest_slot = temp.path().join("dest_slot");
        let dest_proj = temp.path().join("dest_proj");
        let staging = temp.path().join("staging");
        fs::create_dir_all(&dest_slot).unwrap();
        fs::create_dir_all(&staging).unwrap();
        let hash = "cc11dd22ee33ff44";
        write_synthetic_v1_unit(&donor_slot, &donor_proj, hash, &[0x5au8; 64]);
        let lock_hash = crate::lockfile::read_lock_summary(&donor_proj.join("Cargo.lock"))
            .unwrap()
            .0
            .unwrap();
        fs::create_dir_all(dest_proj.join("crates/core/src")).unwrap();
        for rel in [
            "Cargo.toml",
            "Cargo.lock",
            "crates/core/Cargo.toml",
            "crates/core/src/lib.rs",
        ] {
            fs::copy(donor_proj.join(rel), dest_proj.join(rel)).unwrap();
        }
        let info = vec![WorkspaceMemberInfo {
            name: "core".into(),
            rel_dir: "crates/core".into(),
            has_proc_macro: false,
            has_build_script: false,
            has_external_path_dep: false,
            workspace_deps: vec![],
        }];
        let mut meta = crate::store::Meta::new(
            donor_proj.clone(),
            donor_proj.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.toolchain_key = Some("tc".into());
        meta.lock_hash = Some(lock_hash.clone());
        meta.workspace_members = vec!["core".into()];
        meta.workspace_member_info = info.clone();
        write_json_atomic(&donor_slot.join("meta.json"), &meta, true).unwrap();
        record_profile_provenance(
            &donor_slot,
            "debug",
            &donor_proj,
            &lock_hash,
            "tc",
            &info,
            None,
        )
        .unwrap();

        let alt = temp.path().join("alt");
        fs::write(&alt, "changed = true\n").unwrap();
        let dest_file = dest_proj.join(target_rel);
        BEFORE_DEST_PUBLISH_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                dest_proj.clone(),
                Box::new(move |_| {
                    let _ = fs::rename(&alt, &dest_file);
                }),
            ));
        });
        let existing = HashSet::new();
        let mut seeded = HashSet::new();
        let bytes = seed_unchanged_workspace_crates(
            WorkspaceSeedRequest {
                profile: "debug",
                slot_dir: &dest_slot,
                staging: &staging,
                min_free: 0,
                dest_project: &dest_proj,
                dest_lock_path: &dest_proj.join("Cargo.lock"),
                dest_lock_hash: &lock_hash,
                dest_member_info: &info,
                dest_lineage: None,
                toolchain_key: Some("tc"),
                existing_hashes: &existing,
                seeded_hashes: &mut seeded,
            },
            &[(true, 1, false, 1, donor_slot, meta)],
        );
        assert_eq!(bytes, 0, "target={target_rel}");
        assert!(seeded.is_empty(), "target={target_rel}");
        assert_eq!(
            fs::read_dir(&staging).unwrap().count(),
            0,
            "target={target_rel}"
        );
    }
}

#[test]
fn failed_donor_b_merge_aborts_entire_workspace_batch() {
    let temp = tempfile::tempdir().unwrap();
    let donor_a_slot = temp.path().join("donor_a_slot");
    let donor_a_proj = temp.path().join("donor_a_proj");
    let donor_b_slot = temp.path().join("donor_b_slot");
    let donor_b_proj = temp.path().join("donor_b_proj");
    let dest_slot = temp.path().join("dest_slot");
    let dest_proj = temp.path().join("dest_proj");
    let staging = temp.path().join("staging");
    fs::create_dir_all(&dest_slot).unwrap();
    fs::create_dir_all(&staging).unwrap();

    let make_member_slot = |slot: &Path,
                            proj: &Path,
                            name: &str,
                            hash: &str,
                            rlib_byte: u8|
     -> crate::store::Meta {
        let fp = slot.join(format!("target/debug/.fingerprint/{name}-{hash}"));
        let deps = slot.join("target/debug/deps");
        fs::create_dir_all(&fp).unwrap();
        fs::create_dir_all(&deps).unwrap();
        fs::create_dir_all(proj.join(format!("crates/{name}/src"))).unwrap();
        fs::write(
            proj.join("Cargo.toml"),
            "[workspace]\nmembers=[\"crates/core_a\",\"crates/core_b\"]\n",
        )
        .unwrap();
        fs::write(proj.join("Cargo.lock"), "version = 3\n").unwrap();
        fs::write(
            proj.join(format!("crates/{name}/Cargo.toml")),
            format!("[package]\nname=\"{name}\"\nversion=\"0.1.0\"\n"),
        )
        .unwrap();
        fs::write(
            proj.join(format!("crates/{name}/src/lib.rs")),
            format!("pub fn {name}() -> u32 {{ 1 }}\n"),
        )
        .unwrap();
        let dep_bin = build_dep_info_bin(&[1, 0, 0, 0, 0xff], 1, &[(0, b"src/lib.rs", 0)], &[]);
        fs::write(fp.join(format!("dep-lib-{name}")), dep_bin).unwrap();
        fs::write(
            fp.join(format!("lib-{name}.json")),
            br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
        )
        .unwrap();
        fs::write(fp.join("invoked.timestamp"), b"t").unwrap();
        fs::write(
                deps.join(format!("{name}-{hash}.d")),
                format!(
                    "target/debug/deps/{name}-{hash}.d: crates/{name}/src/lib.rs\n\ncrates/{name}/src/lib.rs:\n"
                ),
            )
            .unwrap();
        fs::write(deps.join(format!("lib{name}-{hash}.rlib")), [rlib_byte; 64]).unwrap();
        let mut meta = crate::store::Meta::new(
            proj.to_owned(),
            proj.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.toolchain_key = Some("tc".into());
        meta.lock_hash = Some(
            crate::lockfile::read_lock_summary(&proj.join("Cargo.lock"))
                .unwrap()
                .0
                .unwrap(),
        );
        meta.workspace_members = vec!["core_a".into(), "core_b".into()];
        meta.workspace_member_info = vec![
            WorkspaceMemberInfo {
                name: "core_a".into(),
                rel_dir: "crates/core_a".into(),
                has_proc_macro: false,
                has_build_script: false,
                has_external_path_dep: false,
                workspace_deps: vec![],
            },
            WorkspaceMemberInfo {
                name: "core_b".into(),
                rel_dir: "crates/core_b".into(),
                has_proc_macro: false,
                has_build_script: false,
                has_external_path_dep: false,
                workspace_deps: vec![],
            },
        ];
        write_json_atomic(&slot.join("meta.json"), &meta, true).unwrap();
        record_profile_provenance(
            slot,
            "debug",
            proj,
            meta.lock_hash.as_deref().unwrap(),
            "tc",
            &meta.workspace_member_info,
            None,
        )
        .unwrap();
        meta
    };

    let meta_a = make_member_slot(
        &donor_a_slot,
        &donor_a_proj,
        "core_a",
        "aaaa111100002222",
        0x11,
    );
    let meta_b = make_member_slot(
        &donor_b_slot,
        &donor_b_proj,
        "core_b",
        "bbbb111100002222",
        0x22,
    );
    let info = meta_a.workspace_member_info.clone();
    let lock_hash = meta_a.lock_hash.clone().unwrap();
    fs::create_dir_all(dest_proj.join("crates/core_a/src")).unwrap();
    fs::create_dir_all(dest_proj.join("crates/core_b/src")).unwrap();
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core_a/Cargo.toml",
        "crates/core_a/src/lib.rs",
    ] {
        fs::copy(donor_a_proj.join(rel), dest_proj.join(rel)).unwrap();
    }
    for rel in ["crates/core_b/Cargo.toml", "crates/core_b/src/lib.rs"] {
        fs::copy(donor_b_proj.join(rel), dest_proj.join(rel)).unwrap();
    }

    let backup_deps = temp.path().join("backup_deps");
    let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
    let hooked_copy = hooked.clone();
    AFTER_DONOR_STAGE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some((
            dest_proj.clone(),
            Box::new(move |_, batch_staging, idx| {
                if idx == 0 {
                    hooked_copy.set(true);
                    let deps = batch_staging.join("deps");
                    let _ = fs::rename(&deps, &backup_deps);
                    let _ = fs::write(&deps, b"not-a-directory");
                }
            }),
        ));
    });
    let existing = HashSet::new();
    let mut seeded = HashSet::new();
    let bytes = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded,
        },
        &[
            (true, 1, false, 2, donor_a_slot, meta_a),
            (true, 1, false, 1, donor_b_slot, meta_b),
        ],
    );
    assert!(hooked.get());
    assert_eq!(bytes, 0);
    assert!(seeded.is_empty());
    assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
}

#[test]
fn record_profile_provenance_suppresses_fresh_when_source_replaced_with_older_file_after_build() {
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let hash = "33445566778899aa";

    let temp_ok = tempfile::tempdir().unwrap();
    let slot_ok = temp_ok.path().join("slot");
    let proj_ok = temp_ok.path().join("proj");
    write_synthetic_v1_unit(&slot_ok, &proj_ok, hash, &[0x11u8; 32]);
    let lock_ok = sha256_file(&proj_ok.join("Cargo.lock"), MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    let pre_ok = snapshot_profile_unit_digests(&slot_ok.join("target"), "debug", &proj_ok, &info);
    let rlib_ok = slot_ok.join(format!("target/debug/deps/libcore-{hash}.rlib"));
    fs::write(&rlib_ok, [0x22u8; 32]).unwrap();
    record_profile_provenance(
        &slot_ok,
        "debug",
        &proj_ok,
        &lock_ok,
        "tc",
        &info,
        Some(&pre_ok),
    )
    .unwrap();
    assert!(slot_ok.join(PROVENANCE_FILE).exists());

    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("slot");
    let proj = temp.path().join("proj");
    write_synthetic_v1_unit(&slot, &proj, hash, &[0x11u8; 32]);
    let lock = sha256_file(&proj.join("Cargo.lock"), MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    let pre = snapshot_profile_unit_digests(&slot.join("target"), "debug", &proj, &info);
    let rlib = slot.join(format!("target/debug/deps/libcore-{hash}.rlib"));
    fs::write(&rlib, [0x22u8; 32]).unwrap();
    let lib_rs = proj.join("crates/core/src/lib.rs");
    let older = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    fs::write(&lib_rs, "pub fn answer() -> u32 { 2 }\n").unwrap();
    fs::File::options()
        .write(true)
        .open(&lib_rs)
        .unwrap()
        .set_modified(older)
        .unwrap();
    record_profile_provenance(&slot, "debug", &proj, &lock, "tc", &info, Some(&pre)).unwrap();
    assert!(!slot.join(PROVENANCE_FILE).exists());
}

#[test]
fn record_profile_provenance_suppresses_fresh_when_baseline_changes_across_build() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("slot");
    let proj = temp.path().join("proj");
    let hash = "445566778899aabb";
    write_synthetic_v1_unit(&slot, &proj, hash, &[0x11u8; 32]);
    let lock = sha256_file(&proj.join("Cargo.lock"), MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let pre = snapshot_profile_unit_digests(&slot.join("target"), "debug", &proj, &info);
    let rlib = slot.join(format!("target/debug/deps/libcore-{hash}.rlib"));
    fs::write(&rlib, [0x22u8; 32]).unwrap();
    let ws_toml = proj.join("Cargo.toml");
    let older = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    fs::write(
        &ws_toml,
        "[workspace]\nmembers=[\"crates/core\"]\n# changed\n",
    )
    .unwrap();
    fs::File::options()
        .write(true)
        .open(&ws_toml)
        .unwrap()
        .set_modified(older)
        .unwrap();
    record_profile_provenance(&slot, "debug", &proj, &lock, "tc", &info, Some(&pre)).unwrap();
    assert!(!slot.join(PROVENANCE_FILE).exists());
}

#[test]
fn seed_rejects_staged_rlib_tampering_in_donor_stage_hook() {
    let temp = tempfile::tempdir().unwrap();
    let donor_slot = temp.path().join("donor_slot");
    let donor_proj = temp.path().join("donor_proj");
    let dest_slot = temp.path().join("dest_slot");
    let dest_proj = temp.path().join("dest_proj");
    let staging = temp.path().join("staging");
    fs::create_dir_all(&dest_slot).unwrap();
    fs::create_dir_all(&staging).unwrap();
    let hash = "5566778899aabbcc";
    let orig = vec![0x41u8; 64];
    write_synthetic_v1_unit(&donor_slot, &donor_proj, hash, &orig);
    fs::create_dir_all(dest_proj.join("crates/core/src")).unwrap();
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
    ] {
        fs::copy(donor_proj.join(rel), dest_proj.join(rel)).unwrap();
    }
    let lock_hash = sha256_file(&donor_proj.join("Cargo.lock"), MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let mut meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.toolchain_key = Some("tc".into());
    meta.lock_hash = Some(lock_hash.clone());
    meta.workspace_members = vec!["core".into()];
    meta.workspace_member_info = info.clone();
    write_json_atomic(&donor_slot.join("meta.json"), &meta, true).unwrap();
    record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &info,
        None,
    )
    .unwrap();

    let control_staging = temp.path().join("control_staging");
    fs::create_dir_all(&control_staging).unwrap();
    let mut control_seeded = HashSet::new();
    let existing = HashSet::new();
    let control_bytes = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &control_staging,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut control_seeded,
        },
        &[(true, 1, false, 1, donor_slot.clone(), meta.clone())],
    );
    assert!(control_bytes > 0);
    assert!(!control_seeded.is_empty());

    let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
    let hooked_copy = hooked.clone();
    AFTER_DONOR_STAGE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some((
            dest_proj.clone(),
            Box::new(move |_, batch_staging, idx| {
                if idx == 0 {
                    hooked_copy.set(true);
                    let rlib = batch_staging.join(format!("deps/libcore-{hash}.rlib"));
                    if let Ok(mtime) = rlib.symlink_metadata().and_then(|m| m.modified())
                        && let Ok(mut f) = fs::OpenOptions::new().write(true).open(&rlib)
                    {
                        use std::io::Write as _;
                        let _ = f.write_all(&[0x99u8; 64]);
                        let _ = f.set_modified(mtime);
                    }
                }
            }),
        ));
    });
    let mut seeded = HashSet::new();
    let bytes = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded,
        },
        &[(true, 1, false, 1, donor_slot, meta)],
    );
    assert!(hooked.get());
    assert_eq!(bytes, 0);
    assert!(seeded.is_empty());
    assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
    crate::pack::cleanup_restore(&dest_slot).unwrap();
    let mut found_tampered = false;
    for entry in fs::read_dir(&dest_slot).unwrap() {
        let entry = entry.unwrap();
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".dyrust-preserved-")
        {
            let cand = entry.path().join(format!("deps/libcore-{hash}.rlib"));
            if cand.is_file() {
                assert_eq!(fs::read(&cand).unwrap(), vec![0x99u8; 64]);
                found_tampered = true;
            }
        }
    }
    assert!(found_tampered);
}

#[test]
fn record_profile_provenance_suppresses_fresh_when_lockfile_changes_during_build() {
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let hash = "66778899aabbccdd";

    let temp_ok = tempfile::tempdir().unwrap();
    let slot_ok = temp_ok.path().join("slot");
    let proj_ok = temp_ok.path().join("proj");
    write_synthetic_v1_unit(&slot_ok, &proj_ok, hash, &[0x11u8; 32]);
    let lock_ok = sha256_file(&proj_ok.join("Cargo.lock"), MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    let pre_ok = snapshot_profile_unit_digests(&slot_ok.join("target"), "debug", &proj_ok, &info);
    fs::write(
        slot_ok.join(format!("target/debug/deps/libcore-{hash}.rlib")),
        [0x22u8; 32],
    )
    .unwrap();
    record_profile_provenance(
        &slot_ok,
        "debug",
        &proj_ok,
        &lock_ok,
        "tc",
        &info,
        Some(&pre_ok),
    )
    .unwrap();
    assert!(slot_ok.join(PROVENANCE_FILE).exists());

    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("slot");
    let proj = temp.path().join("proj");
    write_synthetic_v1_unit(&slot, &proj, hash, &[0x11u8; 32]);
    let pre = snapshot_profile_unit_digests(&slot.join("target"), "debug", &proj, &info);
    fs::write(
        slot.join(format!("target/debug/deps/libcore-{hash}.rlib")),
        [0x22u8; 32],
    )
    .unwrap();
    let lock_path = proj.join("Cargo.lock");
    let older = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    fs::write(&lock_path, "version = 4\n# changed\n").unwrap();
    fs::File::options()
        .write(true)
        .open(&lock_path)
        .unwrap()
        .set_modified(older)
        .unwrap();
    let post_lock = sha256_file(&lock_path, MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    record_profile_provenance(&slot, "debug", &proj, &post_lock, "tc", &info, Some(&pre)).unwrap();
    assert!(!slot.join(PROVENANCE_FILE).exists());
}

#[test]
fn record_profile_provenance_suppresses_fresh_when_lockfile_newly_created_during_build() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path().join("slot");
    let proj = temp.path().join("proj");
    let hash = "778899aabbccddee";
    write_synthetic_v1_unit(&slot, &proj, hash, &[0x11u8; 32]);
    let lock_path = proj.join("Cargo.lock");
    fs::remove_file(&lock_path).unwrap();
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let pre = snapshot_profile_unit_digests(&slot.join("target"), "debug", &proj, &info);
    assert!(pre.lockfile.is_none());
    fs::write(
        slot.join(format!("target/debug/deps/libcore-{hash}.rlib")),
        [0x22u8; 32],
    )
    .unwrap();
    fs::write(&lock_path, "version = 3\n").unwrap();
    let post_lock = sha256_file(&lock_path, MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    record_profile_provenance(&slot, "debug", &proj, &post_lock, "tc", &info, Some(&pre)).unwrap();
    assert!(!slot.join(PROVENANCE_FILE).exists());
}

#[test]
fn seed_rejects_provenance_missing_source_tracked_digest() {
    let temp = tempfile::tempdir().unwrap();
    let donor_slot = temp.path().join("donor_slot");
    let donor_proj = temp.path().join("donor_proj");
    let dest_slot = temp.path().join("dest_slot");
    let dest_proj = temp.path().join("dest_proj");
    let staging = temp.path().join("staging");
    fs::create_dir_all(&dest_slot).unwrap();
    fs::create_dir_all(&staging).unwrap();
    let hash = "8899aabbccddeeff";
    write_synthetic_v1_unit(&donor_slot, &donor_proj, hash, &[0x41u8; 64]);
    fs::create_dir_all(dest_proj.join("crates/core/src")).unwrap();
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
    ] {
        fs::copy(donor_proj.join(rel), dest_proj.join(rel)).unwrap();
    }
    let lock_hash = sha256_file(&donor_proj.join("Cargo.lock"), MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let mut meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.toolchain_key = Some("tc".into());
    meta.lock_hash = Some(lock_hash.clone());
    meta.workspace_members = vec!["core".into()];
    meta.workspace_member_info = info.clone();
    write_json_atomic(&donor_slot.join("meta.json"), &meta, true).unwrap();
    record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &info,
        None,
    )
    .unwrap();

    let ctrl_staging = temp.path().join("ctrl_staging");
    fs::create_dir_all(&ctrl_staging).unwrap();
    let existing = HashSet::new();
    let mut ctrl_seeded = HashSet::new();
    assert!(
        seed_unchanged_workspace_crates(
            WorkspaceSeedRequest {
                profile: "debug",
                slot_dir: &dest_slot,
                staging: &ctrl_staging,
                min_free: 0,
                dest_project: &dest_proj,
                dest_lock_path: &dest_proj.join("Cargo.lock"),
                dest_lock_hash: &lock_hash,
                dest_member_info: &info,
                dest_lineage: None,
                toolchain_key: Some("tc"),
                existing_hashes: &existing,
                seeded_hashes: &mut ctrl_seeded,
            },
            &[(true, 1, false, 1, donor_slot.clone(), meta.clone())],
        ) > 0
    );

    let mut prov: SlotWorkspaceProvenance = read_json(&donor_slot.join(PROVENANCE_FILE)).unwrap();
    let unit = prov
        .profiles
        .get_mut("debug")
        .unwrap()
        .members
        .get_mut("core")
        .unwrap()
        .units
        .get_mut(hash)
        .unwrap();
    assert!(
        unit.tracked_digests
            .remove("crates/core/src/lib.rs")
            .is_some()
    );
    assert!(unit.tracked_digests.contains_key("crates/core/Cargo.toml"));
    write_json_atomic(&donor_slot.join(PROVENANCE_FILE), &prov, true).unwrap();

    let mut seeded = HashSet::new();
    let bytes = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded,
        },
        &[(true, 1, false, 1, donor_slot.clone(), meta)],
    );
    assert_eq!(bytes, 0);
    assert!(seeded.is_empty());

    let pre_empty =
        snapshot_profile_unit_digests(&donor_slot.join("target"), "debug", &donor_proj, &info);
    record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &info,
        Some(&pre_empty),
    )
    .unwrap();
    assert!(!donor_slot.join(PROVENANCE_FILE).exists());
}

#[test]
fn seed_rejects_staged_rlib_replaced_with_donor_hardlink() {
    let temp = tempfile::tempdir().unwrap();
    let donor_slot = temp.path().join("donor_slot");
    let donor_proj = temp.path().join("donor_proj");
    let dest_slot = temp.path().join("dest_slot");
    let dest_proj = temp.path().join("dest_proj");
    let staging = temp.path().join("staging");
    fs::create_dir_all(&dest_slot).unwrap();
    fs::create_dir_all(&staging).unwrap();
    let hash = "99aabbccddeeff00";
    let orig = vec![0x41u8; 64];
    write_synthetic_v1_unit(&donor_slot, &donor_proj, hash, &orig);
    fs::create_dir_all(dest_proj.join("crates/core/src")).unwrap();
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
    ] {
        fs::copy(donor_proj.join(rel), dest_proj.join(rel)).unwrap();
    }
    let lock_hash = sha256_file(&donor_proj.join("Cargo.lock"), MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let mut meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.toolchain_key = Some("tc".into());
    meta.lock_hash = Some(lock_hash.clone());
    meta.workspace_members = vec!["core".into()];
    meta.workspace_member_info = info.clone();
    write_json_atomic(&donor_slot.join("meta.json"), &meta, true).unwrap();
    record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &info,
        None,
    )
    .unwrap();

    let ctrl_staging = temp.path().join("ctrl_staging");
    fs::create_dir_all(&ctrl_staging).unwrap();
    let existing = HashSet::new();
    let mut ctrl_seeded = HashSet::new();
    assert!(
        seed_unchanged_workspace_crates(
            WorkspaceSeedRequest {
                profile: "debug",
                slot_dir: &dest_slot,
                staging: &ctrl_staging,
                min_free: 0,
                dest_project: &dest_proj,
                dest_lock_path: &dest_proj.join("Cargo.lock"),
                dest_lock_hash: &lock_hash,
                dest_member_info: &info,
                dest_lineage: None,
                toolchain_key: Some("tc"),
                existing_hashes: &existing,
                seeded_hashes: &mut ctrl_seeded,
            },
            &[(true, 1, false, 1, donor_slot.clone(), meta.clone())],
        ) > 0
    );

    let donor_rlib = donor_slot.join(format!("target/debug/deps/libcore-{hash}.rlib"));
    let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
    let hooked_copy = hooked.clone();
    AFTER_DONOR_STAGE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some((
            dest_proj.clone(),
            Box::new(move |_, batch_staging, idx| {
                if idx == 0 {
                    hooked_copy.set(true);
                    let rlib = batch_staging.join(format!("deps/libcore-{hash}.rlib"));
                    let _ = fs::remove_file(&rlib);
                    let _ = fs::hard_link(&donor_rlib, &rlib);
                }
            }),
        ));
    });
    let mut seeded = HashSet::new();
    let bytes = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded,
        },
        &[(true, 1, false, 1, donor_slot, meta)],
    );
    assert!(hooked.get());
    assert_eq!(bytes, 0);
    assert!(seeded.is_empty());
    assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
}

#[test]
fn two_donor_tampered_first_donor_rlib_survives_second_donor_and_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let donor_a_slot = temp.path().join("donor_a_slot");
    let donor_a_proj = temp.path().join("donor_a_proj");
    let donor_b_slot = temp.path().join("donor_b_slot");
    let donor_b_proj = temp.path().join("donor_b_proj");
    let dest_slot = temp.path().join("dest_slot");
    let dest_proj = temp.path().join("dest_proj");
    let staging = temp.path().join("staging");
    fs::create_dir_all(&dest_slot).unwrap();
    fs::create_dir_all(&staging).unwrap();
    let info = vec![
        WorkspaceMemberInfo {
            name: "core_a".into(),
            rel_dir: "crates/core_a".into(),
            has_proc_macro: false,
            has_build_script: false,
            has_external_path_dep: false,
            workspace_deps: vec![],
        },
        WorkspaceMemberInfo {
            name: "core_b".into(),
            rel_dir: "crates/core_b".into(),
            has_proc_macro: false,
            has_build_script: false,
            has_external_path_dep: false,
            workspace_deps: vec![],
        },
    ];
    let build_donor = |slot: &Path, proj: &Path, pkg: &str, hash: &str| {
        fs::create_dir_all(slot.join("target/debug/deps")).unwrap();
        fs::create_dir_all(slot.join("target/debug/.fingerprint")).unwrap();
        fs::create_dir_all(proj.join(format!("crates/{pkg}/src"))).unwrap();
        fs::write(
            proj.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/core_a\", \"crates/core_b\"]\n",
        )
        .unwrap();
        fs::write(proj.join("Cargo.lock"), "version = 3\n").unwrap();
        fs::write(
            proj.join(format!("crates/{pkg}/Cargo.toml")),
            format!("[package]\nname = \"{pkg}\"\nversion = \"0.1.0\"\n"),
        )
        .unwrap();
        fs::write(
            proj.join(format!("crates/{pkg}/src/lib.rs")),
            format!("pub fn {pkg}() -> u32 {{ 1 }}\n"),
        )
        .unwrap();
        let dep_bytes = build_dep_info_bin(&[1, 0, 0, 0, 0xff], 1, &[(0, b"src/lib.rs", 0)], &[]);
        let fp_dir = slot.join(format!("target/debug/.fingerprint/{pkg}-{hash}"));
        fs::create_dir_all(&fp_dir).unwrap();
        let src_mtime = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let src_path = proj.join(format!("crates/{pkg}/src/lib.rs"));
        fs::File::options()
            .write(true)
            .open(&src_path)
            .unwrap()
            .set_modified(src_mtime)
            .unwrap();
        let rlib = slot.join(format!("target/debug/deps/lib{pkg}-{hash}.rlib"));
        let dep_file = fp_dir.join(format!("dep-lib-{pkg}"));
        let inv = fp_dir.join("invoked.timestamp");
        let fp_json = fp_dir.join(format!("lib-{pkg}.json"));
        fs::write(&rlib, [0x42u8; 64]).unwrap();
        fs::write(&dep_file, &dep_bytes).unwrap();
        fs::write(&inv, b"t").unwrap();
        fs::write(
            &fp_json,
            br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
        )
        .unwrap();
        fs::write(
            slot.join(format!("target/debug/deps/{pkg}-{hash}.d")),
            format!(
                "target/debug/deps/{pkg}-{hash}.d: crates/{pkg}/src/lib.rs\n\ncrates/{pkg}/src/lib.rs:\n"
            ),
        )
        .unwrap();
        let mut meta = crate::store::Meta::new(
            proj.to_owned(),
            proj.join("target").to_string_lossy().into_owned(),
            "default".into(),
        );
        meta.toolchain_key = Some("tc".into());
        meta.workspace_members = vec!["core_a".into(), "core_b".into()];
        meta.workspace_member_info = info.clone();
        meta.builds = 1;
        let lock_hash = crate::fs_util::sha256_file(&proj.join("Cargo.lock"), 1 << 20)
            .unwrap()
            .unwrap();
        meta.lock_hash = Some(lock_hash.clone());
        write_json_atomic(&slot.join("meta.json"), &meta, true).unwrap();
        let unit_info: Vec<WorkspaceMemberInfo> =
            info.iter().filter(|m| m.name == pkg).cloned().collect();
        record_profile_provenance(slot, "debug", proj, &lock_hash, "tc", &unit_info, None).unwrap();
        (meta, lock_hash)
    };
    let hash_a = "cccc000011112222";
    let hash_b = "dddd000011112222";
    let (meta_a, lock_hash) = build_donor(&donor_a_slot, &donor_a_proj, "core_a", hash_a);
    let (meta_b, _) = build_donor(&donor_b_slot, &donor_b_proj, "core_b", hash_b);
    fs::create_dir_all(dest_proj.join("crates/core_a/src")).unwrap();
    fs::create_dir_all(dest_proj.join("crates/core_b/src")).unwrap();
    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core_a/Cargo.toml",
        "crates/core_a/src/lib.rs",
    ] {
        fs::copy(donor_a_proj.join(rel), dest_proj.join(rel)).unwrap();
    }
    for rel in ["crates/core_b/Cargo.toml", "crates/core_b/src/lib.rs"] {
        fs::copy(donor_b_proj.join(rel), dest_proj.join(rel)).unwrap();
    }
    let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
    let hooked_copy = hooked.clone();
    AFTER_DONOR_STAGE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some((
            dest_proj.clone(),
            Box::new(move |_, batch_staging, idx| {
                if idx == 0 {
                    hooked_copy.set(true);
                    let rlib = batch_staging.join(format!("deps/libcore_a-{hash_a}.rlib"));
                    if let Ok(mtime) = rlib.symlink_metadata().and_then(|m| m.modified())
                        && let Ok(mut f) = fs::OpenOptions::new().write(true).open(&rlib)
                    {
                        use std::io::Write as _;
                        let _ = f.write_all(&[0x99u8; 64]);
                        let _ = f.set_modified(mtime);
                    }
                }
            }),
        ));
    });
    let existing = HashSet::new();
    let mut seeded = HashSet::new();
    let bytes = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded,
        },
        &[
            (true, 1, false, 2, donor_a_slot, meta_a),
            (true, 1, false, 1, donor_b_slot, meta_b),
        ],
    );
    assert!(hooked.get());
    assert_eq!(bytes, 0);
    assert!(seeded.is_empty());
    assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
    crate::pack::cleanup_restore(&dest_slot).unwrap();
    let mut found_tampered = false;
    for entry in fs::read_dir(&dest_slot).unwrap() {
        let entry = entry.unwrap();
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(".dyrust-preserved-")
        {
            let cand = entry.path().join(format!("deps/libcore_a-{hash_a}.rlib"));
            if cand.is_file() {
                assert_eq!(fs::read(&cand).unwrap(), vec![0x99u8; 64]);
                found_tampered = true;
            }
        }
    }
    assert!(found_tampered);
}

#[test]
fn seed_recomputes_middle_member_digest_after_unit_filtering() {
    let temp = tempfile::tempdir().unwrap();
    let donor_slot = temp.path().join("donor_slot");
    let donor_proj = temp.path().join("donor_proj");
    let dest_slot = temp.path().join("dest_slot");
    let dest_proj = temp.path().join("dest_proj");
    let staging = temp.path().join("staging");
    fs::create_dir_all(&dest_slot).unwrap();
    fs::create_dir_all(&staging).unwrap();
    fs::create_dir_all(donor_slot.join("target/debug/deps")).unwrap();
    fs::create_dir_all(donor_slot.join("target/debug/.fingerprint")).unwrap();
    fs::create_dir_all(donor_proj.join("crates/base/src")).unwrap();
    fs::create_dir_all(donor_proj.join("crates/mid/src")).unwrap();
    fs::create_dir_all(donor_proj.join("crates/top/src")).unwrap();
    fs::write(
        donor_proj.join("Cargo.toml"),
        "[workspace]\nmembers=[\"crates/base\", \"crates/mid\", \"crates/top\"]\n",
    )
    .unwrap();
    fs::write(donor_proj.join("Cargo.lock"), "version = 3\n").unwrap();
    for (name, extra) in [
        ("base", "pub fn b() -> u32 { 1 }\n"),
        ("mid", "pub fn m() -> u32 { 2 }\n"),
        ("top", "pub fn t() -> u32 { 3 }\n"),
    ] {
        fs::write(
            donor_proj.join(format!("crates/{name}/Cargo.toml")),
            format!("[package]\nname=\"{name}\"\nversion=\"0.1.0\"\n"),
        )
        .unwrap();
        fs::write(donor_proj.join(format!("crates/{name}/src/lib.rs")), extra).unwrap();
    }
    fs::write(
        donor_proj.join("crates/mid/src/alt.rs"),
        "pub fn alt() -> u32 { 9 }\n",
    )
    .unwrap();

    let write_unit = |name: &str, hash: &str, srcs: &[&str], payload: u8| {
        let fp = donor_slot.join(format!("target/debug/.fingerprint/{name}-{hash}"));
        let deps = donor_slot.join("target/debug/deps");
        fs::create_dir_all(&fp).unwrap();
        let dep_entries: Vec<(u8, &[u8], u8)> =
            srcs.iter().map(|s| (0u8, s.as_bytes(), 0u8)).collect();
        let dep_bin = build_dep_info_bin(&[1, 0, 0, 0, 0xff], 1, &dep_entries, &[]);
        fs::write(fp.join(format!("dep-lib-{name}")), dep_bin).unwrap();
        fs::write(
            fp.join(format!("lib-{name}.json")),
            br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
        )
        .unwrap();
        fs::write(fp.join("invoked.timestamp"), b"t").unwrap();
        let deps_list = srcs
            .iter()
            .map(|s| format!("crates/{name}/{s}"))
            .collect::<Vec<_>>()
            .join(" ");
        let phony_list = srcs
            .iter()
            .map(|s| format!("crates/{name}/{s}:"))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(
            deps.join(format!("{name}-{hash}.d")),
            format!("target/debug/deps/{name}-{hash}.d: {deps_list}\n\n{phony_list}\n"),
        )
        .unwrap();
        fs::write(deps.join(format!("lib{name}-{hash}.rlib")), [payload; 32]).unwrap();
    };

    let base_hash = "1111111111111111";
    let mid_u1 = "2222222222222222";
    let mid_u2 = "3333333333333333";
    let top_hash = "4444444444444444";
    write_unit("base", base_hash, &["src/lib.rs"], 0x11);
    write_unit("mid", mid_u1, &["src/lib.rs"], 0x22);
    write_unit("mid", mid_u2, &["src/lib.rs", "src/alt.rs"], 0x33);
    write_unit("top", top_hash, &["src/lib.rs"], 0x44);

    let info = vec![
        WorkspaceMemberInfo {
            name: "base".into(),
            rel_dir: "crates/base".into(),
            has_proc_macro: false,
            has_build_script: false,
            has_external_path_dep: false,
            workspace_deps: vec![],
        },
        WorkspaceMemberInfo {
            name: "mid".into(),
            rel_dir: "crates/mid".into(),
            has_proc_macro: false,
            has_build_script: false,
            has_external_path_dep: false,
            workspace_deps: vec!["base".into()],
        },
        WorkspaceMemberInfo {
            name: "top".into(),
            rel_dir: "crates/top".into(),
            has_proc_macro: false,
            has_build_script: false,
            has_external_path_dep: false,
            workspace_deps: vec!["mid".into()],
        },
    ];
    let lock_hash = sha256_file(&donor_proj.join("Cargo.lock"), MAX_HASH_FILE_BYTES)
        .unwrap()
        .unwrap();
    let mut meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.toolchain_key = Some("tc".into());
    meta.lock_hash = Some(lock_hash.clone());
    meta.workspace_members = vec!["base".into(), "mid".into(), "top".into()];
    meta.workspace_member_info = info.clone();
    write_json_atomic(&donor_slot.join("meta.json"), &meta, true).unwrap();
    record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &info,
        None,
    )
    .unwrap();

    // Force mid_u2 to be filtered out during dependency-closure iteration while mid_u1 survives.
    let mut prov: SlotWorkspaceProvenance = read_json(&donor_slot.join(PROVENANCE_FILE)).unwrap();
    prov.profiles
        .get_mut("debug")
        .unwrap()
        .members
        .get_mut("mid")
        .unwrap()
        .units
        .get_mut(mid_u2)
        .unwrap()
        .dep_member_digests
        .insert("base".to_owned(), "stale-base-digest".to_owned());
    write_json_atomic(&donor_slot.join(PROVENANCE_FILE), &prov, true).unwrap();

    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/base/Cargo.toml",
        "crates/base/src/lib.rs",
        "crates/mid/Cargo.toml",
        "crates/mid/src/lib.rs",
        "crates/mid/src/alt.rs",
        "crates/top/Cargo.toml",
        "crates/top/src/lib.rs",
    ] {
        let dst = dest_proj.join(rel);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::copy(donor_proj.join(rel), dst).unwrap();
    }
    let existing = HashSet::new();
    let mut seeded = HashSet::new();
    let bytes = seed_unchanged_workspace_crates(
        WorkspaceSeedRequest {
            profile: "debug",
            slot_dir: &dest_slot,
            staging: &staging,
            min_free: 0,
            dest_project: &dest_proj,
            dest_lock_path: &dest_proj.join("Cargo.lock"),
            dest_lock_hash: &lock_hash,
            dest_member_info: &info,
            dest_lineage: None,
            toolchain_key: Some("tc"),
            existing_hashes: &existing,
            seeded_hashes: &mut seeded,
        },
        &[(true, 1, false, 1, donor_slot, meta)],
    );
    assert!(bytes > 0);
    assert!(seeded.contains(base_hash));
    assert!(seeded.contains(mid_u1));
    assert!(!seeded.contains(mid_u2));
    assert!(!seeded.contains(top_hash));
}

#[test]
fn collect_donor_units_rejects_oversized_fingerprint_json_and_dep_info() {
    let temp = tempfile::tempdir().unwrap();
    let proj = temp.path().join("proj");
    let slot = temp.path().join("slot");
    let hash = "0123456789abcdef";
    let fp = slot.join(format!("target/debug/.fingerprint/core-{hash}"));
    let deps = slot.join("target/debug/deps");
    fs::create_dir_all(&fp).unwrap();
    fs::create_dir_all(&deps).unwrap();
    fs::create_dir_all(proj.join("crates/core/src")).unwrap();
    fs::write(proj.join("crates/core/src/lib.rs"), "pub fn a() {}\n").unwrap();
    let dep_bin = build_dep_info_bin(
        &[1, 0, 0, 0, 0xff],
        1,
        &[(0u8, b"src/lib.rs".as_slice(), 0u8)],
        &[],
    );
    fs::write(fp.join("dep-lib-core"), dep_bin).unwrap();
    fs::write(fp.join("invoked.timestamp"), b"t").unwrap();
    fs::write(deps.join(format!("libcore-{hash}.rlib")), [0x1u8; 32]).unwrap();
    let info = vec![WorkspaceMemberInfo {
        name: "core".into(),
        rel_dir: "crates/core".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let json_path = fp.join("lib-core.json");
    let d_path = deps.join(format!("core-{hash}.d"));
    let oversized = (16u64 << 20) + 1;
    let jf = fs::File::create(&json_path).unwrap();
    jf.set_len(oversized).unwrap();
    fs::write(
        &d_path,
        format!(
            "target/debug/deps/core-{hash}.d: crates/core/src/lib.rs\n\ncrates/core/src/lib.rs:\n"
        ),
    )
    .unwrap();
    let units_big_json = snapshot_profile_unit_digests(&slot.join("target"), "debug", &proj, &info);
    assert!(units_big_json.units.is_empty());

    fs::write(
        &json_path,
        br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
    )
    .unwrap();
    let df = fs::File::create(&d_path).unwrap();
    df.set_len(oversized).unwrap();
    let units_big_d = snapshot_profile_unit_digests(&slot.join("target"), "debug", &proj, &info);
    assert!(units_big_d.units.is_empty());

    fs::write(
        &d_path,
        format!(
            "target/debug/deps/core-{hash}.d: crates/core/src/lib.rs\n\ncrates/core/src/lib.rs:\n"
        ),
    )
    .unwrap();
    let dep_bin_path = fp.join("dep-lib-core");
    let bf = fs::File::create(&dep_bin_path).unwrap();
    bf.set_len(oversized).unwrap();
    let units_big_dep = snapshot_profile_unit_digests(&slot.join("target"), "debug", &proj, &info);
    assert!(units_big_dep.units.is_empty());
}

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

    #[cfg(not(windows))]
    {
        let escaped = "a.d: crates/core/src/a\\:b.rs crates/core/src/a\\#b.rs crates/core/src/a\\\\b.rs crates/core/src/a\\xb.rs\r\n";
        let tracked = parse_rustc_dep_file(escaped, "crates/core", &variants, &env).unwrap();
        assert!(tracked.contains("crates/core/src/a:b.rs"));
        assert!(tracked.contains("crates/core/src/a#b.rs"));
        assert!(tracked.contains("crates/core/src/a/b.rs"));
        assert!(tracked.contains("crates/core/src/a/xb.rs"));
    }
    #[cfg(windows)]
    {
        let win_escaped = "a.d: crates\\core\\src\\#foo.rs crates\\core\\src\\\\ foo.rs crates\\core\\src\\a\\ b.rs\r\n";
        let tracked = parse_rustc_dep_file(win_escaped, "crates/core", &variants, &env).unwrap();
        assert!(tracked.contains("crates/core/src/#foo.rs"));
        assert!(tracked.contains("crates/core/src/ foo.rs"));
        assert!(tracked.contains("crates/core/src/a b.rs"));
    }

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

#[test]
fn unc_variants_env_escapes_lib_digest_stability_and_case_key_lookup() {
    let unc = src_root_variants(Path::new(r"\\?\UNC\server\share\wt1"));
    assert!(unc.iter().any(|v| v == r"\\server\share\wt1"), "{unc:?}");
    assert!(unc.iter().any(|v| v == "//server/share/wt1"), "{unc:?}");

    let env = test_env(&[("MULTI", "line1\nline2\r\tval"), ("WIN", r"C:\new\tab")]);
    let dep = "a.d: crates/core/src/lib.rs\n# env-dep:MULTI=line1\\nline2\\r\\tval\n# env-dep:WIN=C:\\\\new\\\\tab\n";
    let tracked = parse_rustc_dep_file(dep, "crates/core", &unc, &env).unwrap();
    assert!(tracked.contains("crates/core/src/lib.rs"));

    let lib_files = BTreeMap::from([(
        ".fingerprint/core-1111111111111111/lib-core".to_owned(),
        "aaa".to_owned(),
    )]);
    let lib_tracked = BTreeMap::from([("crates/core/src/lib.rs".to_owned(), "111".to_owned())]);
    let test_files = BTreeMap::from([(
        ".fingerprint/core-2222222222222222/test-lib-core".to_owned(),
        "bbb".to_owned(),
    )]);
    let test_tracked = BTreeMap::from([
        ("crates/core/src/lib.rs".to_owned(), "111".to_owned()),
        ("crates/core/tests/extra.rs".to_owned(), "222".to_owned()),
    ]);
    let fake_bin_files = BTreeMap::from([
        ("deps/lib-cli-3333333333333333".to_owned(), "ccc".to_owned()),
        (
            ".fingerprint/core-3333333333333333/bin-lib-cli".to_owned(),
            "ddd".to_owned(),
        ),
    ]);
    let only_lib = member_input_digest_from_units([(&lib_files, &lib_tracked)]).unwrap();
    let lib_and_test = member_input_digest_from_units([
        (&lib_files, &lib_tracked),
        (&test_files, &test_tracked),
        (&fake_bin_files, &test_tracked),
    ])
    .unwrap();
    assert_eq!(only_lib, lib_and_test);
    assert!(member_input_digest_from_units([(&test_files, &test_tracked)]).is_none());
    assert!(member_input_digest_from_units([(&fake_bin_files, &test_tracked)]).is_none());

    let temp = tempfile::tempdir().unwrap();
    let proj = temp.path();
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(proj.join("Cargo.toml"), "[package]\nname = \"c\"\n").unwrap();
    fs::write(proj.join("src/MyFile.rs"), "pub fn f() {}\n").unwrap();
    let info = vec![WorkspaceMemberInfo {
        name: "c".into(),
        rel_dir: ".".into(),
        has_proc_macro: false,
        has_build_script: false,
        has_external_path_dep: false,
        workspace_deps: vec![],
    }];
    let snap = snapshot_member_sources(proj, &proj.join("target"), &info);
    assert!(snap.contains_key(source_map_key("Cargo.toml").as_ref()));
    assert!(snap.contains_key(source_map_key("src/MyFile.rs").as_ref()));
}

#[test]
fn unc_variants_symmetric_and_empty_provenance_remove_error_propagates() -> Result<()> {
    let plain_unc = src_root_variants(Path::new(r"\\server\share\wt1"));
    assert!(
        plain_unc.iter().any(|v| v == r"\\?\UNC\server\share\wt1"),
        "{plain_unc:?}"
    );
    let lower_unc = src_root_variants(Path::new(r"\\?\unc\server\share\wt1"));
    assert!(
        lower_unc.iter().any(|v| v == r"\\server\share\wt1"),
        "{lower_unc:?}"
    );
    let drive = src_root_variants(Path::new(r"C:\work\wt1"));
    assert!(drive.iter().any(|v| v == r"\\?\C:\work\wt1"), "{drive:?}");

    let temp = tempfile::tempdir()?;
    let slot = temp.path().join("slot");
    let proj = temp.path().join("proj");
    fs::create_dir_all(slot.join("target/debug"))?;
    fs::create_dir_all(&proj)?;
    fs::create_dir_all(slot.join(PROVENANCE_FILE))?;
    let err = record_profile_provenance(&slot, "debug", &proj, "lh", "tc", &[], None);
    assert!(err.is_err());
    Ok(())
}

#[test]
fn bin_only_dep_does_not_certify_downstream_and_leaf_bin_can_seed() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let donor_proj = temp.path().join("donor");
    let dest_proj = temp.path().join("dest");
    let donor_slot = temp.path().join("donor_slot");
    let dest_slot = temp.path().join("dest_slot");
    let staging = temp.path().join("staging");
    fs::create_dir_all(donor_proj.join("crates/core/src"))?;
    fs::create_dir_all(donor_proj.join("crates/app/src"))?;
    fs::create_dir_all(donor_slot.join("target/debug/deps"))?;
    fs::create_dir_all(&dest_slot)?;
    fs::create_dir_all(&staging)?;

    fs::write(
        donor_proj.join("Cargo.toml"),
        "[workspace]\nmembers = [\"crates/core\", \"crates/app\"]\n",
    )?;
    fs::write(donor_proj.join("Cargo.lock"), "version = 3\n")?;
    fs::write(
        donor_proj.join("crates/core/Cargo.toml"),
        "[package]\nname = \"core\"\nversion = \"0.1.0\"\n",
    )?;
    fs::write(
        donor_proj.join("crates/core/src/lib.rs"),
        "pub fn v() -> u32 { 1 }\n",
    )?;
    fs::write(donor_proj.join("crates/core/src/main.rs"), "fn main() {}\n")?;
    fs::write(
        donor_proj.join("crates/app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\n",
    )?;
    fs::write(donor_proj.join("crates/app/src/main.rs"), "fn main() {}\n")?;

    let write_kind_unit = |name: &str, hash: &str, kind: &str, src: &str| -> Result<()> {
        let fp = donor_slot.join(format!("target/debug/.fingerprint/{name}-{hash}"));
        let deps = donor_slot.join("target/debug/deps");
        fs::create_dir_all(&fp)?;
        let dep_bin = build_dep_info_bin(&[1, 0, 0, 0, 0xff], 1, &[(0, src.as_bytes(), 0)], &[]);
        fs::write(fp.join(format!("dep-{kind}-{name}")), dep_bin)?;
        fs::write(
            fp.join(format!("{kind}-{name}.json")),
            br#"{"local":[{"CheckDepInfo":{"dep_info":"a","checksum":false}}]}"#,
        )?;
        fs::write(fp.join(format!("{kind}-{name}")), b"h")?;
        fs::write(fp.join("invoked.timestamp"), b"t")?;
        fs::write(
            deps.join(format!("{name}-{hash}.d")),
            format!(
                "target/debug/deps/{name}-{hash}.d: crates/{name}/{src}\n\ncrates/{name}/{src}:\n"
            ),
        )?;
        fs::write(deps.join(format!("lib{name}-{hash}.rlib")), [0x55u8; 16])?;
        Ok(())
    };

    write_kind_unit("core", "1111111111111111", "bin", "src/main.rs")?;
    write_kind_unit("app", "2222222222222222", "bin", "src/main.rs")?;

    let info = vec![
        WorkspaceMemberInfo {
            name: "core".into(),
            rel_dir: "crates/core".into(),
            has_proc_macro: false,
            has_build_script: false,
            has_external_path_dep: false,
            workspace_deps: vec![],
        },
        WorkspaceMemberInfo {
            name: "app".into(),
            rel_dir: "crates/app".into(),
            has_proc_macro: false,
            has_build_script: false,
            has_external_path_dep: false,
            workspace_deps: vec!["core".into()],
        },
    ];
    let lock_hash = sha256_file(&donor_proj.join("Cargo.lock"), MAX_HASH_FILE_BYTES)?.unwrap();
    record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &info,
        None,
    )?;
    let prov: SlotWorkspaceProvenance = read_json(&donor_slot.join(PROVENANCE_FILE))?;
    assert!(
        !prov.profiles["debug"].members.contains_key("app"),
        "app must not be certified when core only has a bin unit"
    );

    write_kind_unit("core", "3333333333333333", "lib", "src/lib.rs")?;
    record_profile_provenance(
        &donor_slot,
        "debug",
        &donor_proj,
        &lock_hash,
        "tc",
        &info,
        None,
    )?;
    let prov2: SlotWorkspaceProvenance = read_json(&donor_slot.join(PROVENANCE_FILE))?;
    assert!(prov2.profiles["debug"].members.contains_key("app"));

    let mut meta = crate::store::Meta::new(
        donor_proj.clone(),
        donor_proj.join("target").to_string_lossy().into_owned(),
        "default".into(),
    );
    meta.toolchain_key = Some("tc".into());
    meta.lock_hash = Some(lock_hash.clone());
    meta.workspace_members = vec!["app".into(), "core".into()];
    meta.workspace_member_info = info.clone();
    write_json_atomic(&donor_slot.join("meta.json"), &meta, true)?;

    for rel in [
        "Cargo.toml",
        "Cargo.lock",
        "crates/core/Cargo.toml",
        "crates/core/src/lib.rs",
        "crates/core/src/main.rs",
        "crates/app/Cargo.toml",
        "crates/app/src/main.rs",
    ] {
        let dst = dest_proj.join(rel);
        fs::create_dir_all(dst.parent().unwrap())?;
        fs::copy(donor_proj.join(rel), dst)?;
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
        &[(true, 0, true, 1, donor_slot, meta)],
    );
    assert!(bytes > 0);
    assert!(
        staging.join(".fingerprint/app-2222222222222222").is_dir(),
        "leaf bin crate must still seed when its lib dep is verified"
    );
    Ok(())
}

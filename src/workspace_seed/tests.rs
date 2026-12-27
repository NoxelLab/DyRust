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

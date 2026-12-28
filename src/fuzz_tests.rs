use crate::{blob, lockfile, pack, setup, workspace_seed};
use std::{fs, path::Path};

struct Xorshift64(u64);

impl Xorshift64 {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % (bound as u64)).unwrap_or(0)
    }

    fn random_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(u8::try_from(self.next_u64() & 0xFF).unwrap_or(0));
        }
        out
    }

    fn mutate_text(&mut self, base: &str, alphabet: &[u8]) -> String {
        let mut bytes = base.as_bytes().to_vec();
        let edits = 1 + self.next_usize(4);
        for _ in 0..edits {
            match self.next_usize(3) {
                0 if !bytes.is_empty() => {
                    let i = self.next_usize(bytes.len());
                    bytes[i] = alphabet[self.next_usize(alphabet.len())];
                }
                1 => {
                    let i = self.next_usize(bytes.len() + 1);
                    bytes.insert(i, alphabet[self.next_usize(alphabet.len())]);
                }
                _ if !bytes.is_empty() => {
                    let i = self.next_usize(bytes.len());
                    bytes.remove(i);
                }
                _ => {}
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    fn mutate_bytes(&mut self, base: &[u8]) -> Vec<u8> {
        let mut out = base.to_vec();
        let edits = 1 + self.next_usize(4);
        for _ in 0..edits {
            match self.next_usize(3) {
                0 if !out.is_empty() => {
                    let i = self.next_usize(out.len());
                    out[i] ^= u8::try_from(1 + (self.next_u64() % 255)).unwrap_or(1);
                }
                1 => {
                    let i = self.next_usize(out.len() + 1);
                    out.insert(i, u8::try_from(self.next_u64() & 0xFF).unwrap_or(0));
                }
                _ if !out.is_empty() => {
                    let i = self.next_usize(out.len());
                    out.remove(i);
                }
                _ => {}
            }
        }
        out
    }
}

#[test]
fn fuzz_parse_rustc_dep_file_maintains_containment() {
    let mut rng = Xorshift64(0x5eed_cafe_1234_5678);
    let alphabet = b"abc/\\. :#\r\n_-='\"0123456789msrc";
    let variants = vec!["/repo/wt".to_owned(), "C:\\repo\\wt".to_owned()];
    let env = |_: &str| Some("val".to_owned());
    let base = "target/debug/deps/libm.rlib: crates/m/src/lib.rs crates/m/src/sub.rs\ncrates/m/src/lib.rs:\n";

    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut inputs = vec![
        base.to_owned(),
        "target/debug/deps/libm.rlib: crates/m/../other/lib.rs\n".to_owned(),
        "target/debug/deps/libm.rlib: /etc/passwd\n".to_owned(),
    ];
    for _ in 0..250 {
        inputs.push(rng.mutate_text(base, alphabet));
    }
    for input in inputs {
        match workspace_seed::parsers::parse_rustc_dep_file(&input, "crates/m", &variants, &env) {
            Some(tracked) => {
                accepted += 1;
                for rel in tracked {
                    assert!(
                        rel.starts_with("crates/m/"),
                        "path escaped member boundary: {rel:?} from {input:?}"
                    );
                    assert!(!rel.contains(".."), "parent traversal escaped: {rel:?}");
                    assert!(!rel.starts_with('/'), "absolute path escaped: {rel:?}");
                }
            }
            None => rejected += 1,
        }
    }
    assert!(
        accepted > 0 && rejected > 0,
        "accepted={accepted} rejected={rejected}"
    );
}

#[test]
fn fuzz_verify_cargo_dep_info_bin_handles_mutations() {
    let mut rng = Xorshift64(0xdead_beef_cafe_babe);
    let variants = vec!["/repo/wt".to_owned()];
    let env = |_: &str| None;
    let mut valid = Vec::new();
    valid.extend_from_slice(&[1, 0, 0, 0, 0xff, 1]);
    valid.extend_from_slice(&1u32.to_le_bytes());
    valid.push(0);
    let p = b"crates/m/src/lib.rs";
    valid.extend_from_slice(&u32::try_from(p.len()).unwrap().to_le_bytes());
    valid.extend_from_slice(p);
    valid.push(0);
    valid.extend_from_slice(&0u32.to_le_bytes());

    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut inputs = vec![valid.clone()];
    for _ in 0..250 {
        if rng.next_usize(2) == 0 {
            inputs.push(rng.mutate_bytes(&valid));
        } else {
            inputs.push(rng.random_bytes(128));
        }
    }
    for raw in inputs {
        if workspace_seed::parsers::verify_cargo_dep_info_bin(&raw, &variants, &env) {
            accepted += 1;
        } else {
            rejected += 1;
        }
    }
    assert!(
        accepted > 0 && rejected > 0,
        "accepted={accepted} rejected={rejected}"
    );
}

#[test]
fn fuzz_lockfile_parser_never_panics_and_preserves_determinism() {
    let temp = tempfile::tempdir().unwrap();
    let lock_path = temp.path().join("Cargo.lock");
    let mut rng = Xorshift64(0x1122_3344_5566_7788);
    let alphabet = b"[]\"'=\n nameversionchecksumdependencies0123456789abcdef.-_ \r";
    let base = "version = 3\n\n[[package]]\nname = \"demo\"\nversion = \"0.1.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc123\"\n";

    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut inputs = vec![base.to_owned(), "[[package\n".to_owned()];
    for _ in 0..200 {
        inputs.push(rng.mutate_text(base, alphabet));
    }
    for text in inputs {
        fs::write(&lock_path, &text).unwrap();
        let first = lockfile::lock_package_fingerprints(&lock_path).ok();
        let second = lockfile::lock_package_fingerprints(&lock_path).ok();
        assert_eq!(first, second);
        if let Some(fps) = first {
            if fps.is_empty() {
                rejected += 1;
            } else {
                accepted += 1;
            }
        } else {
            rejected += 1;
        }
        if let Ok(raw_bytes) = fs::read(&lock_path) {
            let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&raw_bytes));
            let _ = lockfile::verified_lock_package_map(&lock_path, &digest);
        }
    }
    assert!(
        accepted > 0 && rejected > 0,
        "accepted={accepted} rejected={rejected}"
    );
}

#[test]
fn fuzz_setup_jsonc_strip_and_edit_never_panics() {
    let mut rng = Xorshift64(0xa1b2_c3d4_e5f6_0718);
    let alphabet = b"{}[],:\"\\/* \n\r\t'abcdef012345";
    let exe = Path::new("/usr/local/bin/dyrust");
    let base = "{\n  // keep\n  \"editor.fontSize\": 14,\n}\n";

    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut inputs = vec![base.to_owned(), "{\"a\":1 /* unclosed".to_owned()];
    for _ in 0..220 {
        inputs.push(rng.mutate_text(base, alphabet));
    }
    for text in inputs {
        let stripped = setup::strip_jsonc(&text);
        match setup::merge_ide_settings_jsonc(&text, exe) {
            Ok(merged) => {
                assert!(stripped.is_ok());
                let removed = setup::remove_ide_settings_jsonc(&merged);
                assert!(removed.is_ok());
                accepted += 1;
            }
            Err(_) => {
                let _ = setup::remove_ide_settings_jsonc(&text);
                rejected += 1;
            }
        }
    }
    assert!(
        accepted > 0 && rejected > 0,
        "accepted={accepted} rejected={rejected}"
    );
}

#[test]
fn fuzz_pack_manifest_and_relative_reject_malformed_and_traversal() {
    let temp = tempfile::tempdir().unwrap();
    let slot = temp.path();
    let mut rng = Xorshift64(0x9988_7766_5544_3322);
    let path_alpha = b"abc/\\.:\0_-0123456789";
    let json_alpha = b"{}[],:\"\n0123456789abcdefversionbucketsentrieshashlinksize ";
    let valid_manifest = r#"{"version":2,"buckets":{}}"#;

    let mut rel_ok = 0usize;
    let mut rel_err = 0usize;
    let mut rel_inputs = vec![
        "deps/liba.rlib".to_owned(),
        "../evil".to_owned(),
        "/abs/path".to_owned(),
    ];
    for _ in 0..220 {
        rel_inputs.push(rng.mutate_text("deps/liba.rlib", path_alpha));
    }
    for candidate in rel_inputs {
        match pack::relative(&candidate) {
            Ok(rel) => {
                rel_ok += 1;
                for comp in rel.components() {
                    assert!(
                        matches!(comp, std::path::Component::Normal(_)),
                        "unsafe component in {rel:?} from {candidate:?}"
                    );
                }
            }
            Err(_) => rel_err += 1,
        }
    }
    assert!(
        rel_ok > 0 && rel_err > 0,
        "rel_ok={rel_ok} rel_err={rel_err}"
    );

    let mut man_ok = 0usize;
    let mut man_err = 0usize;
    let mut man_inputs = vec![valid_manifest.to_owned(), "{bad".to_owned()];
    for _ in 0..200 {
        man_inputs.push(rng.mutate_text(valid_manifest, json_alpha));
    }
    for body in man_inputs {
        fs::write(slot.join("archive.json"), &body).unwrap();
        match pack::SlotArchive::read(slot) {
            Ok(arch) => {
                man_ok += 1;
                for name in arch.buckets.keys() {
                    assert!(!name.contains(".."));
                }
            }
            Err(_) => man_err += 1,
        }
    }
    assert!(
        man_ok > 0 && man_err > 0,
        "man_ok={man_ok} man_err={man_err}"
    );
}

#[test]
fn fuzz_blob_decode_and_quick_verify_reject_garbage_without_leaving_dest() {
    let temp = tempfile::tempdir().unwrap();
    let objects = temp.path().join("objects");
    fs::create_dir_all(&objects).unwrap();
    let src = temp.path().join("src");
    let valid_payload = b"hello-dyrust-fuzz-payload";
    fs::write(&src, valid_payload).unwrap();
    let valid_key = blob::store(&objects, &src).unwrap();
    let valid_blob = fs::read(objects.join(&valid_key)).unwrap();

    let mut rng = Xorshift64(0x0f1e_2d3c_4b5a_6978);
    let mut scratch = blob::RestoreScratch::new().unwrap();
    let mut valid_accepted = 0usize;
    let mut invalid_accepted = 0usize;
    let mut rejected = 0usize;

    for idx in 0..200u64 {
        let (key, raw, expected_size) = if idx == 0 {
            (
                valid_key.clone(),
                valid_blob.clone(),
                valid_payload.len() as u64,
            )
        } else if idx % 2 == 0 {
            (
                format!("{idx:064x}"),
                rng.mutate_bytes(&valid_blob),
                valid_payload.len() as u64,
            )
        } else {
            (
                format!("{idx:064x}"),
                rng.random_bytes(192),
                rng.next_u64() % 256,
            )
        };
        let dest = temp.path().join(format!("out-{idx}"));
        fs::write(objects.join(&key), &raw).unwrap();
        let _ = blob::quick_verify_sized(&objects, &key, expected_size);
        match blob::restore_with_scratch(&objects, &key, expected_size, &dest, &mut scratch) {
            Ok(_) => {
                if idx == 0 {
                    assert_eq!(fs::read(&dest).unwrap(), valid_payload);
                    valid_accepted += 1;
                } else {
                    invalid_accepted += 1;
                }
                let _ = fs::remove_file(&dest);
            }
            Err(_) => {
                rejected += 1;
                assert!(!dest.exists(), "failed restore left partial dest {dest:?}");
            }
        }
    }
    assert_eq!(invalid_accepted, 0);
    assert_eq!(valid_accepted, 1);
    assert_eq!(rejected, 199);
}

use crate::fs_util::open_regular_read;
use anyhow::{Result, ensure};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashSet},
    io::{self, Read},
    path::Path,
};

const MAX_LOCK_BYTES: u64 = 16 << 20;
const MAX_LOCK_PACKAGES: usize = 64;

fn fingerprint_package(
    name: &str,
    version: Option<&str>,
    source: Option<&str>,
    checksum: Option<&str>,
    dependencies: &[String],
) -> u64 {
    let mut hasher = Sha256::new();
    for field in [Some(name), version, source, checksum] {
        match field {
            Some(v) => {
                hasher.update([1u8]);
                hasher.update((v.len() as u64).to_le_bytes());
                hasher.update(v.as_bytes());
            }
            None => hasher.update([0u8]),
        }
    }
    if source.is_none() && checksum.is_none() {
        let mut sorted = dependencies.to_vec();
        sorted.sort();
        sorted.dedup();
        hasher.update((sorted.len() as u64).to_le_bytes());
        for dep in sorted {
            hasher.update((dep.len() as u64).to_le_bytes());
            hasher.update(dep.as_bytes());
        }
    }
    let digest = hasher.finalize();
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

fn parse_quoted_value(raw: &str) -> Option<&str> {
    raw.trim().strip_prefix('"')?.strip_suffix('"')
}

fn has_unquoted_closing_bracket(s: &str) -> bool {
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in s.chars() {
        if in_quotes {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '#' {
            break;
        } else if ch == ']' {
            return true;
        }
    }
    false
}

fn extract_dep_strings(raw: &str, out: &mut Vec<String>) {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut current = String::new();
    for ch in raw.chars() {
        if in_quotes {
            if escaped {
                current.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                out.push(std::mem::take(&mut current));
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '#' {
            break;
        }
    }
}

fn read_lock_with_hash(lock_path: &Path) -> Result<Option<(String, String)>> {
    let file = match open_regular_read(lock_path) {
        Ok(file) => file,
        Err(err)
            if err
                .chain()
                .find_map(|c| c.downcast_ref::<io::Error>())
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    ensure!(
        meta.len() <= MAX_LOCK_BYTES,
        "lockfile too large: {}",
        lock_path.display()
    );
    let mut bytes = Vec::new();
    file.take(MAX_LOCK_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_LOCK_BYTES,
        "lockfile too large: {}",
        lock_path.display()
    );
    let hash = hex::encode(Sha256::digest(&bytes));
    let text = String::from_utf8(bytes)?;
    Ok(Some((text, hash)))
}

struct LockPackageEntry {
    name: String,
    is_local: bool,
    fp: u64,
}

fn parse_lock_entries(text: &str) -> Vec<LockPackageEntry> {
    let mut entries = Vec::new();
    let mut in_package = false;
    let mut in_deps = false;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut source: Option<String> = None;
    let mut checksum: Option<String> = None;
    let mut deps: Vec<String> = Vec::new();

    let flush = |out: &mut Vec<LockPackageEntry>,
                 name: &mut Option<String>,
                 version: &mut Option<String>,
                 source: &mut Option<String>,
                 checksum: &mut Option<String>,
                 deps: &mut Vec<String>| {
        if let Some(pkg) = name.take()
            && !pkg.is_empty()
        {
            let is_local = source.is_none();
            let fp = fingerprint_package(
                &pkg,
                version.as_deref(),
                source.as_deref(),
                checksum.as_deref(),
                deps,
            );
            out.push(LockPackageEntry {
                name: pkg,
                is_local,
                fp,
            });
        }
        *version = None;
        *source = None;
        *checksum = None;
        deps.clear();
    };

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            if in_package {
                flush(
                    &mut entries,
                    &mut name,
                    &mut version,
                    &mut source,
                    &mut checksum,
                    &mut deps,
                );
            }
            in_package = line == "[[package]]";
            in_deps = false;
            continue;
        }
        if !in_package {
            continue;
        }
        if in_deps {
            extract_dep_strings(line, &mut deps);
            if has_unquoted_closing_bracket(line) {
                in_deps = false;
            }
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key == "dependencies" {
            let trimmed = val.trim();
            if trimmed.starts_with('[') {
                extract_dep_strings(trimmed, &mut deps);
                in_deps = !has_unquoted_closing_bracket(trimmed);
            }
            continue;
        }
        let Some(parsed) = parse_quoted_value(val) else {
            continue;
        };
        match key {
            "name" => name = Some(parsed.to_owned()),
            "version" => version = Some(parsed.to_owned()),
            "source" => source = Some(parsed.to_owned()),
            "checksum" => checksum = Some(parsed.to_owned()),
            _ => {}
        }
    }
    if in_package {
        flush(
            &mut entries,
            &mut name,
            &mut version,
            &mut source,
            &mut checksum,
            &mut deps,
        );
    }
    entries
}

fn parse_lock_text(text: &str) -> Vec<(String, u64)> {
    let entries = parse_lock_entries(text);
    let local_norm: HashSet<String> = entries
        .iter()
        .filter(|e| e.is_local)
        .map(|e| e.name.replace('-', "_"))
        .collect();
    entries
        .into_iter()
        .filter(|e| !e.is_local && !local_norm.contains(&e.name.replace('-', "_")))
        .map(|e| (e.name, e.fp))
        .collect()
}

#[cfg(test)]
fn parse_lock_packages(lock_path: &Path) -> Result<Vec<(String, u64)>> {
    Ok(read_lock_with_hash(lock_path)?
        .map(|(text, _)| parse_lock_text(&text))
        .unwrap_or_default())
}

fn build_package_map(packages: Vec<(String, u64)>) -> BTreeMap<String, Vec<u64>> {
    let mut map = BTreeMap::<String, Vec<u64>>::new();
    for (pkg, fp) in packages {
        map.entry(pkg.clone()).or_default().push(fp);
        let normalized = pkg.replace('-', "_");
        if normalized != pkg {
            map.entry(normalized).or_default().push(fp);
        }
    }
    for fps in map.values_mut() {
        fps.sort_unstable();
        fps.dedup();
    }
    map
}

pub(crate) fn verified_lock_package_map(
    lock_path: &Path,
    expected_hash: &str,
) -> Result<Option<BTreeMap<String, Vec<u64>>>> {
    let Some((text, hash)) = read_lock_with_hash(lock_path)? else {
        return Ok(None);
    };
    if hash != expected_hash {
        return Ok(None);
    }
    Ok(Some(build_package_map(parse_lock_text(&text))))
}

pub(crate) type WorkspaceExternalLockMap = BTreeMap<(String, bool), Vec<u64>>;

pub(crate) fn verified_workspace_external_lock_map(
    lock_path: &Path,
    expected_hash: &str,
    ws_members: &HashSet<String>,
) -> Result<Option<WorkspaceExternalLockMap>> {
    let Some((text, hash)) = read_lock_with_hash(lock_path)? else {
        return Ok(None);
    };
    if hash != expected_hash {
        return Ok(None);
    }
    let norm_members: HashSet<String> = ws_members.iter().map(|m| m.replace('-', "_")).collect();
    let mut map = BTreeMap::<(String, bool), Vec<u64>>::new();
    for entry in parse_lock_entries(&text) {
        if entry.is_local
            && (ws_members.contains(&entry.name)
                || norm_members.contains(&entry.name.replace('-', "_")))
        {
            continue;
        }
        map.entry((entry.name, entry.is_local))
            .or_default()
            .push(entry.fp);
    }
    for fps in map.values_mut() {
        fps.sort_unstable();
        fps.dedup();
    }
    Ok(Some(map))
}

pub(crate) fn read_lock_summary(lock_path: &Path) -> Result<(Option<String>, Vec<u64>)> {
    let Some((text, hash)) = read_lock_with_hash(lock_path)? else {
        return Ok((None, Vec::new()));
    };
    let mut fingerprints: Vec<u64> = parse_lock_text(&text)
        .into_iter()
        .map(|(_, fp)| fp)
        .collect();
    fingerprints.sort_unstable();
    fingerprints.dedup();
    fingerprints.truncate(MAX_LOCK_PACKAGES);
    Ok((Some(hash), fingerprints))
}

pub(crate) fn lock_package_fingerprints(lock_path: &Path) -> Result<Vec<u64>> {
    Ok(read_lock_summary(lock_path)?.1)
}

#[cfg(test)]
pub(crate) fn lock_package_map(lock_path: &Path) -> Result<BTreeMap<String, Vec<u64>>> {
    Ok(build_package_map(parse_lock_packages(lock_path)?))
}

#[cfg(test)]
pub(crate) fn lock_all_fingerprints(lock_path: &Path) -> Result<HashSet<u64>> {
    Ok(parse_lock_packages(lock_path)?
        .into_iter()
        .map(|(_, fp)| fp)
        .collect())
}

pub(crate) fn lock_overlap(a: &[u64], b: &[u64]) -> usize {
    let mut i = 0;
    let mut j = 0;
    let mut matches = 0;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                matches += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    matches
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn lock_package_fingerprints_detects_partial_overlap_across_edited_lockfiles() -> Result<()> {
        let root = tempfile::tempdir()?;
        let lock1 = root.path().join("Cargo1.lock");
        let lock2 = root.path().join("Cargo2.lock");
        fs::write(
            &lock1,
            r#"version = 3

[[package]]
name = "local_dep"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"
"#,
        )?;
        fs::write(
            &lock2,
            r#"version = 3

[[package]]
name = "local_dep"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "extra_dep"
version = "0.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "def"
"#,
        )?;

        let fp1 = lock_package_fingerprints(&lock1)?;
        let fp2 = lock_package_fingerprints(&lock2)?;
        assert_eq!(fp1.len(), 1);
        assert_eq!(fp2.len(), 2);
        assert_eq!(lock_overlap(&fp1, &fp2), 1);
        assert!(lock_package_fingerprints(&root.path().join("missing.lock"))?.is_empty());
        Ok(())
    }

    #[test]
    fn lock_package_map_normalizes_hyphens_and_tracks_exact_fingerprints() -> Result<()> {
        let root = tempfile::tempdir()?;
        let lock = root.path().join("Cargo.lock");
        fs::write(
            &lock,
            r#"version = 3

[[package]]
name = "my-dep"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0123"
"#,
        )?;
        let map = lock_package_map(&lock)?;
        assert_eq!(map.get("my-dep"), map.get("my_dep"));
        assert_eq!(map["my-dep"].len(), 1);
        assert!(lock_all_fingerprints(&lock)?.contains(&map["my-dep"][0]));
        Ok(())
    }

    #[test]
    fn verified_lock_package_map_checks_hash_and_excludes_local_deps() -> Result<()> {
        let root = tempfile::tempdir()?;
        let lock_a = root.path().join("a.lock");
        let lock_b = root.path().join("b.lock");
        let text_a = "version = 3\n\n[[package]]\nname = \"local\"\nversion = \"0.1.0\"\ndependencies = [\n \"foo\",\n]\n\n[[package]]\nname = \"reg\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"abc\"\n";
        let text_b = "version = 3\n\n[[package]]\nname = \"local\"\nversion = \"0.1.0\"\ndependencies = [\"bar\"]\n";
        fs::write(&lock_a, text_a)?;
        fs::write(&lock_b, text_b)?;
        let hash_a = crate::fs_util::sha256_file(&lock_a, 1 << 20)?.unwrap();
        let map_a = verified_lock_package_map(&lock_a, &hash_a)?.unwrap();
        assert!(!map_a.contains_key("local"));
        assert!(map_a.contains_key("reg"));
        assert!(verified_lock_package_map(&lock_b, &hash_a)?.is_none());
        assert!(lock_package_map(&lock_b)?.is_empty());
        Ok(())
    }

    #[test]
    fn parse_lock_text_handles_ipv6_brackets_inside_dependencies() {
        let lock_a = "version = 3\n\n[[package]]\nname = \"local\"\nversion = \"0.1.0\"\ndependencies = [\n \"foo 0.1.0 (git+http://[::1]:8080/repo)\",\n \"bar\",\n]\n";
        assert!(parse_lock_text(lock_a).is_empty());
        assert!(has_unquoted_closing_bracket(" \"foo [::1]\" ] # trailing"));
        assert!(!has_unquoted_closing_bracket(" \"foo [::1]\", # ]"));
        let mut deps = Vec::new();
        extract_dep_strings("[\"foo\", \"a\\\"b\"] # \"comment_ignored\"", &mut deps);
        assert_eq!(deps, vec!["foo", "a\"b"]);
        let mut deps2 = Vec::new();
        extract_dep_strings(" \"foo\", # \"old\"", &mut deps2);
        assert_eq!(deps2, vec!["foo"]);
    }

    #[test]
    fn parse_lock_text_handles_malformed_crlf_and_table_boundaries() -> Result<()> {
        assert!(parse_lock_text("").is_empty());
        assert!(parse_lock_text("# comment only\nversion = 3\n").is_empty());

        let missing_and_empty = "[[package]]\nversion = \"1.0.0\"\nsource = \"registry+x\"\n\n[[package]]\nname = \"\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\n\n[[package]]\nname = \"real\"\nversion = \"0.1.0\"\nsource = \"registry+x\"\n";
        let parsed = parse_lock_text(missing_and_empty);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "real");

        let mut malformed_deps = Vec::new();
        extract_dep_strings("\"unterminated", &mut malformed_deps);
        extract_dep_strings("\"abc\\", &mut malformed_deps);
        assert!(malformed_deps.is_empty());

        let unclosed_and_tables = "[[package]]\nname = \"first\"\nversion = \"0.1.0\"\nsource = \"registry+x\"\ndependencies = [\n\"dep_a\",\n[[package]]\nname = \"second\"\nversion = \"0.2.0\"\nsource = \"registry+x\"\n[metadata]\nname = \"ignored\"\nsource = \"registry+x\"\n[patch.crates-io]\nname = \"also_ignored\"\nsource = \"registry+x\"\n";
        let table_parsed = parse_lock_text(unclosed_and_tables);
        assert_eq!(table_parsed.len(), 2);
        assert_eq!(table_parsed[0].0, "first");
        assert_eq!(table_parsed[1].0, "second");

        let lf = "version = 3\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"git+https://example.com/repo#abc\"\ndependencies = [\n \"b\",\n \"c\",\n]\n";
        let crlf = lf.replace('\n', "\r\n");
        assert_eq!(parse_lock_text(lf), parse_lock_text(&crlf));

        let reg_a = "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\nchecksum = \"abc\"\ndependencies = [\"a\"]\n";
        let reg_b = "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\nsource = \"registry+x\"\nchecksum = \"abc\"\ndependencies = [\"b\"]\n";
        assert_eq!(parse_lock_text(reg_a), parse_lock_text(reg_b));

        let local_only =
            "[[package]]\nname = \"loc\"\nversion = \"0.1.0\"\ndependencies = [\"a\", \"b\"]\n";
        assert!(parse_lock_text(local_only).is_empty());

        let root = tempfile::tempdir()?;
        assert!(read_lock_with_hash(&root.path().join("nope.lock"))?.is_none());
        let bad_utf8 = root.path().join("bad.lock");
        fs::write(&bad_utf8, [0xFFu8, 0xFE])?;
        assert!(read_lock_with_hash(&bad_utf8).is_err());

        assert_eq!(lock_overlap(&[], &[1, 2]), 0);
        assert_eq!(lock_overlap(&[1, 3], &[2, 4]), 0);
        assert_eq!(lock_overlap(&[1, 2, 3], &[1, 2, 3]), 3);
        Ok(())
    }

    #[test]
    fn same_name_local_and_registry_excludes_both_and_workspace_map_tracks_non_members()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let lock_a = root.path().join("a.lock");
        let lock_b = root.path().join("b.lock");
        let text_a = "\
version = 3

[[package]]
name = \"my-lib\"
version = \"0.1.0\"

[[package]]
name = \"my_lib\"
version = \"1.0.0\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"
checksum = \"aaa\"

[[package]]
name = \"http\"
version = \"0.1.0\"

[[package]]
name = \"http\"
version = \"1.0.0\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"
checksum = \"bbb\"

[[package]]
name = \"ext-path\"
version = \"0.1.0\"
dependencies = [\"serde\"]

[[package]]
name = \"serde\"
version = \"1.0.0\"
source = \"registry+https://github.com/rust-lang/crates.io-index\"
checksum = \"ccc\"
";
        let text_b = text_a.replace("checksum = \"bbb\"", "checksum = \"bbb2\"");
        fs::write(&lock_a, text_a)?;
        fs::write(&lock_b, &text_b)?;

        let (_, hash_a) = read_lock_with_hash(&lock_a)?.unwrap();
        let (_, hash_b) = read_lock_with_hash(&lock_b)?.unwrap();
        let map_a = verified_lock_package_map(&lock_a, &hash_a)?.unwrap();
        assert!(!map_a.contains_key("my-lib"));
        assert!(!map_a.contains_key("my_lib"));
        assert!(!map_a.contains_key("http"));
        assert!(!map_a.contains_key("ext-path"));
        assert!(map_a.contains_key("serde"));

        let ws_members: HashSet<String> = ["http".to_owned(), "my-lib".to_owned()]
            .into_iter()
            .collect();
        let ws_a = verified_workspace_external_lock_map(&lock_a, &hash_a, &ws_members)?.unwrap();
        let ws_b = verified_workspace_external_lock_map(&lock_b, &hash_b, &ws_members)?.unwrap();
        assert!(ws_a.contains_key(&("http".to_owned(), false)));
        assert!(ws_a.contains_key(&("ext-path".to_owned(), true)));
        assert!(!ws_a.contains_key(&("http".to_owned(), true)));
        assert!(!ws_a.contains_key(&("my-lib".to_owned(), true)));
        assert_ne!(ws_a, ws_b);

        let lock_c = root.path().join("c.lock");
        let text_c = text_a.replace("dependencies = [\"serde\"]", "dependencies = [\"other\"]");
        fs::write(&lock_c, &text_c)?;
        let (_, hash_c) = read_lock_with_hash(&lock_c)?.unwrap();
        let ws_c = verified_workspace_external_lock_map(&lock_c, &hash_c, &ws_members)?.unwrap();
        assert_ne!(ws_a, ws_c);
        Ok(())
    }
}

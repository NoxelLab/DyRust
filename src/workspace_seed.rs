use crate::{
    fs_util::{
        available_space, clone_or_copy, is_plain_dir, is_plain_path, set_file_metadata_no_write,
        sha256_file, try_open_lock_exclusive,
    },
    layout,
    lockfile::verified_lock_package_map,
    metadata::{self, WorkspaceMemberInfo},
    pack,
    seed::{CandidateSlot, publish_delta_files, sibling_meta_matches},
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime},
};

const WORKSPACE_BASELINE_FILES: [&str; 5] = [
    "Cargo.toml",
    ".cargo/config.toml",
    ".cargo/config",
    "rust-toolchain.toml",
    "rust-toolchain",
];
const MAX_HASH_FILE_BYTES: u64 = 64 << 20;
const RACY_CLEAN_MARGIN: Duration = Duration::from_secs(2);

pub(crate) struct WorkspaceSeedRequest<'a> {
    pub profile: &'a str,
    pub slot_dir: &'a Path,
    pub staging: &'a Path,
    pub min_free: u64,
    pub dest_project: &'a Path,
    pub dest_lock_path: &'a Path,
    pub dest_lock_hash: &'a str,
    pub dest_member_info: &'a [WorkspaceMemberInfo],
    pub dest_lineage: Option<&'a str>,
    pub toolchain_key: Option<&'a str>,
    pub existing_hashes: &'a HashSet<String>,
    pub seeded_hashes: &'a mut HashSet<String>,
}

struct UnitFile {
    src: PathBuf,
    rel: String,
    len: u64,
    align_mtime: bool,
}

struct CandidateUnit {
    hash: String,
    files: Vec<UnitFile>,
    total_bytes: u64,
}

fn is_forbidden_env_key(key: &str) -> bool {
    matches!(
        key,
        "CARGO_MANIFEST_DIR" | "CARGO_MANIFEST_PATH" | "OUT_DIR" | "CARGO_TARGET_TMPDIR"
    ) || key.starts_with("CARGO_BIN_EXE_")
}

fn src_root_variants(src_root: &Path) -> Vec<String> {
    let raw = src_root.to_string_lossy().into_owned();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_owned();
    let mut out = Vec::new();
    for base in [raw, stripped] {
        let slash = base.replace('\\', "/");
        let escaped = base.replace('\\', "\\\\");
        for v in [base, slash, escaped] {
            if !v.is_empty() && !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

fn contains_src_root(text: &str, variants: &[String]) -> bool {
    if cfg!(windows) {
        let lower = text.to_ascii_lowercase();
        variants
            .iter()
            .any(|v| lower.contains(&v.to_ascii_lowercase()))
    } else {
        variants.iter().any(|v| text.contains(v.as_str()))
    }
}

fn check_env_entry(
    key: &str,
    val: Option<&str>,
    variants: &[String],
    env_lookup: &impl Fn(&str) -> Option<String>,
) -> bool {
    if key.is_empty() || key.contains('\0') || is_forbidden_env_key(key) {
        return false;
    }
    if let Some(v) = val
        && (v.contains('\0') || contains_src_root(v, variants))
    {
        return false;
    }
    env_lookup(key).as_deref() == val
}

fn unescape_dep_token(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some(' ') => out.push(' '),
                Some(':') => out.push(':'),
                Some('#') => out.push('#'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn split_dep_tokens(text: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some(' ') => cur.push(' '),
                Some(':') => cur.push(':'),
                Some('#') => cur.push('#'),
                Some('\\') => cur.push('\\'),
                Some(other) => {
                    cur.push('\\');
                    cur.push(other);
                }
                None => return None,
            },
            ' ' | '\t' => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    Some(tokens)
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn normalize_rel_path(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || has_windows_drive_prefix(raw)
    {
        return None;
    }
    let replaced = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for seg in replaced.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn path_within_member(norm: &str, rel_dir: &str) -> bool {
    if rel_dir == "." {
        true
    } else {
        let prefix = format!("{rel_dir}/");
        norm.starts_with(&prefix)
    }
}

fn parse_rustc_dep_file(
    content: &str,
    rel_dir: &str,
    src_variants: &[String],
    env_lookup: &impl Fn(&str) -> Option<String>,
) -> Option<BTreeSet<String>> {
    let mut tracked = BTreeSet::new();
    for raw_line in content.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("# env-dep:") {
            match rest.split_once('=') {
                Some((key, val_raw)) => {
                    let val = unescape_dep_token(val_raw)?;
                    if !check_env_entry(key, Some(&val), src_variants, env_lookup) {
                        return None;
                    }
                }
                None => {
                    let key = rest.trim();
                    if !check_env_entry(key, None, src_variants, env_lookup) {
                        return None;
                    }
                }
            }
            continue;
        }
        if line.starts_with('#') {
            return None;
        }
        if let Some((_, rhs)) = line.split_once(": ") {
            let tokens = split_dep_tokens(rhs)?;
            for tok in tokens {
                let norm = normalize_rel_path(&tok)?;
                if !path_within_member(&norm, rel_dir) {
                    return None;
                }
                tracked.insert(norm);
            }
        } else {
            let phony = line.strip_suffix(':')?;
            let tokens = split_dep_tokens(phony)?;
            for tok in tokens {
                let norm = normalize_rel_path(&tok)?;
                if !path_within_member(&norm, rel_dir) {
                    return None;
                }
                tracked.insert(norm);
            }
        }
    }
    if tracked.is_empty() {
        None
    } else {
        Some(tracked)
    }
}

fn read_u32_le(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn read_u8(bytes: &[u8], pos: &mut usize) -> Option<u8> {
    let val = *bytes.get(*pos)?;
    *pos = pos.checked_add(1)?;
    Some(val)
}

fn read_str(bytes: &[u8], pos: &mut usize) -> Option<String> {
    let len = usize::try_from(read_u32_le(bytes, pos)?).ok()?;
    let end = pos.checked_add(len)?;
    let slice = bytes.get(*pos..end)?;
    *pos = end;
    String::from_utf8(slice.to_vec()).ok()
}

fn verify_cargo_dep_info_bin(
    bytes: &[u8],
    src_variants: &[String],
    env_lookup: &impl Fn(&str) -> Option<String>,
) -> bool {
    if bytes.len() < 10 {
        return false;
    }
    if bytes[..5] != [1, 0, 0, 0, 0xFF] {
        return false;
    }
    let has_env = bytes[5];
    if has_env > 1 {
        return false;
    }
    let mut pos = 6usize;
    let Some(file_count) = read_u32_le(bytes, &mut pos) else {
        return false;
    };
    if file_count == 0 {
        return false;
    }
    for _ in 0..file_count {
        let Some(path_type) = read_u8(bytes, &mut pos) else {
            return false;
        };
        if path_type != 0 {
            return false;
        }
        let Some(path) = read_str(bytes, &mut pos) else {
            return false;
        };
        if contains_src_root(&path, src_variants) || normalize_rel_path(&path).is_none() {
            return false;
        }
        let Some(checksum_tag) = read_u8(bytes, &mut pos) else {
            return false;
        };
        if checksum_tag != 0 {
            return false;
        }
    }
    if has_env == 1 {
        let Some(env_count) = read_u32_le(bytes, &mut pos) else {
            return false;
        };
        for _ in 0..env_count {
            let Some(key) = read_str(bytes, &mut pos) else {
                return false;
            };
            let Some(val_tag) = read_u8(bytes, &mut pos) else {
                return false;
            };
            let val = match val_tag {
                0 => None,
                1 => {
                    let Some(v) = read_str(bytes, &mut pos) else {
                        return false;
                    };
                    Some(v)
                }
                _ => return false,
            };
            if !check_env_entry(&key, val.as_deref(), src_variants, env_lookup) {
                return false;
            }
        }
    }
    pos == bytes.len()
}

fn verify_fingerprint_json(raw: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<Value>(raw) else {
        return false;
    };
    let Some(local) = val.get("local").and_then(Value::as_array) else {
        return false;
    };
    if local.is_empty() {
        return false;
    }
    local.iter().all(|item| {
        item.as_object()
            .is_some_and(|obj| obj.len() == 1 && obj.contains_key("CheckDepInfo"))
    })
}

fn file_digest_state(path: &Path) -> Option<Option<String>> {
    match path.symlink_metadata() {
        Ok(meta) => {
            if !is_plain_path(path, &meta) || !meta.is_file() {
                return None;
            }
            Some(sha256_file(path, MAX_HASH_FILE_BYTES).ok()?)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Some(None),
        Err(_) => None,
    }
}

fn workspace_baseline_matches(src_root: &Path, dest_root: &Path) -> bool {
    WORKSPACE_BASELINE_FILES.iter().all(|rel| {
        let s = file_digest_state(&src_root.join(rel));
        let d = file_digest_state(&dest_root.join(rel));
        matches!((s, d), (Some(a), Some(b)) if a == b)
    })
}

fn external_lock_fingerprints_match(
    src_lock: &Path,
    src_lock_hash: &str,
    dest_lock: &Path,
    dest_lock_hash: &str,
    ws_members: &HashSet<String>,
) -> bool {
    if src_lock_hash == dest_lock_hash {
        return true;
    }
    let Ok(Some(src_map)) = verified_lock_package_map(src_lock, src_lock_hash) else {
        return false;
    };
    let Ok(Some(dest_map)) = verified_lock_package_map(dest_lock, dest_lock_hash) else {
        return false;
    };
    let filter = |map: BTreeMap<String, Vec<u64>>| -> BTreeMap<String, Vec<u64>> {
        map.into_iter()
            .filter(|(k, _)| !ws_members.contains(k))
            .collect()
    };
    filter(src_map) == filter(dest_map)
}

fn collect_v1_units_for_member(
    src_profile: &Path,
    member: &WorkspaceMemberInfo,
    src_variants: &[String],
    env_lookup: &impl Fn(&str) -> Option<String>,
    excluded_hashes: &HashSet<String>,
) -> (Vec<CandidateUnit>, BTreeSet<String>) {
    let mut units = Vec::new();
    let mut all_tracked = BTreeSet::new();
    let fp_root = src_profile.join(".fingerprint");
    let deps_root = src_profile.join("deps");
    let build_root = src_profile.join("build");
    if !is_plain_dir(&fp_root) || !is_plain_dir(&deps_root) {
        return (units, all_tracked);
    }
    let mut deps_by_hash: HashMap<String, Vec<(PathBuf, String, u64)>> = HashMap::new();
    if let Ok(entries) = fs::read_dir(&deps_root) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = path.symlink_metadata() else {
                continue;
            };
            if !is_plain_path(&path, &meta) || !meta.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some(hash) = layout::file_hash(&name) {
                deps_by_hash.entry(hash.to_owned()).or_default().push((
                    path,
                    format!("deps/{name}"),
                    meta.len(),
                ));
            }
        }
    }
    let member_norm = member.name.replace('-', "_");
    let Ok(fp_entries) = fs::read_dir(&fp_root) else {
        return (units, all_tracked);
    };
    for entry in fp_entries.flatten() {
        let dir_name = entry.file_name();
        let Some(dir_str) = dir_name.to_str() else {
            continue;
        };
        let Some((pkg, hash)) = layout::split_pkg_hash(dir_str) else {
            continue;
        };
        if pkg != member.name && pkg.replace('-', "_") != member_norm {
            continue;
        }
        let unit_fp_dir = entry.path();
        if !is_plain_dir(&unit_fp_dir) {
            continue;
        }
        if build_root.join(dir_str).symlink_metadata().is_ok() {
            continue;
        }
        let Some(dep_files) = deps_by_hash.get(hash) else {
            continue;
        };
        let mut files = Vec::new();
        let mut dep_bin_count = 0usize;
        let mut json_count = 0usize;
        let mut valid = true;
        let Ok(fp_items) = fs::read_dir(&unit_fp_dir) else {
            continue;
        };
        for item in fp_items.flatten() {
            let item_name = item.file_name();
            let Some(item_str) = item_name.to_str() else {
                valid = false;
                break;
            };
            if layout::is_build_script_fingerprint(item_str) {
                valid = false;
                break;
            }
            let path = item.path();
            let Ok(meta) = path.symlink_metadata() else {
                valid = false;
                break;
            };
            if !is_plain_path(&path, &meta) || !meta.is_file() {
                valid = false;
                break;
            }
            if item_str.starts_with("dep-") {
                let Ok(raw) = fs::read(&path) else {
                    valid = false;
                    break;
                };
                if !verify_cargo_dep_info_bin(&raw, src_variants, env_lookup) {
                    valid = false;
                    break;
                }
                dep_bin_count += 1;
            } else if item_str.ends_with(".json") {
                let Ok(raw) = fs::read(&path) else {
                    valid = false;
                    break;
                };
                if !verify_fingerprint_json(&raw) {
                    valid = false;
                    break;
                }
                json_count += 1;
            }
            let align_mtime = item_str == "invoked.timestamp" || item_str.starts_with("dep-");
            files.push(UnitFile {
                src: path,
                rel: format!(".fingerprint/{dir_str}/{item_str}"),
                len: meta.len(),
                align_mtime,
            });
        }
        if !valid || dep_bin_count == 0 || json_count == 0 {
            continue;
        }
        let mut unit_tracked = BTreeSet::new();
        let mut d_count = 0usize;
        for (path, rel, len) in dep_files {
            if rel.ends_with(".d") {
                let Ok(text) = fs::read_to_string(path) else {
                    valid = false;
                    break;
                };
                let Some(parsed) =
                    parse_rustc_dep_file(&text, &member.rel_dir, src_variants, env_lookup)
                else {
                    valid = false;
                    break;
                };
                unit_tracked.extend(parsed);
                d_count += 1;
            }
            files.push(UnitFile {
                src: path.clone(),
                rel: rel.clone(),
                len: *len,
                align_mtime: true,
            });
        }
        if !valid || d_count == 0 || unit_tracked.is_empty() {
            continue;
        }
        all_tracked.extend(unit_tracked.iter().cloned());
        if !excluded_hashes.contains(hash) {
            let total_bytes = files.iter().fold(0u64, |n, f| n.saturating_add(f.len));
            units.push(CandidateUnit {
                hash: hash.to_owned(),
                files,
                total_bytes,
            });
        }
    }
    (units, all_tracked)
}

fn collect_v2_units_for_member(
    src_profile: &Path,
    member: &WorkspaceMemberInfo,
    src_variants: &[String],
    env_lookup: &impl Fn(&str) -> Option<String>,
    excluded_hashes: &HashSet<String>,
) -> (Vec<CandidateUnit>, BTreeSet<String>) {
    let mut units = Vec::new();
    let mut all_tracked = BTreeSet::new();
    let build_root = src_profile.join("build");
    if !is_plain_dir(&build_root) {
        return (units, all_tracked);
    }
    let member_norm = member.name.replace('-', "_");
    let Ok(pkg_entries) = fs::read_dir(&build_root) else {
        return (units, all_tracked);
    };
    for pkg_entry in pkg_entries.flatten() {
        let pkg_name = pkg_entry.file_name();
        let Some(pkg_str) = pkg_name.to_str() else {
            continue;
        };
        if pkg_str != member.name && pkg_str.replace('-', "_") != member_norm {
            continue;
        }
        let pkg_dir = pkg_entry.path();
        if !is_plain_dir(&pkg_dir) {
            continue;
        }
        let Ok(unit_entries) = fs::read_dir(&pkg_dir) else {
            continue;
        };
        for unit_entry in unit_entries.flatten() {
            let hash_name = unit_entry.file_name();
            let Some(hash) = hash_name.to_str().filter(|h| layout::is_unit_hash(h)) else {
                continue;
            };
            let unit_dir = unit_entry.path();
            if !is_plain_dir(&unit_dir) {
                continue;
            }
            if unit_dir.join("run").symlink_metadata().is_ok()
                || unit_dir.join("artifact").symlink_metadata().is_ok()
            {
                continue;
            }
            let fp_dir = unit_dir.join("fingerprint");
            let out_dir = unit_dir.join("out");
            if !is_plain_dir(&fp_dir) || !is_plain_dir(&out_dir) {
                continue;
            }
            let mut files = Vec::new();
            let mut dep_bin_count = 0usize;
            let mut json_count = 0usize;
            let mut valid = true;
            let Ok(fp_items) = fs::read_dir(&fp_dir) else {
                continue;
            };
            for item in fp_items.flatten() {
                let item_name = item.file_name();
                let Some(item_str) = item_name.to_str() else {
                    valid = false;
                    break;
                };
                if layout::is_build_script_fingerprint(item_str) {
                    valid = false;
                    break;
                }
                let path = item.path();
                let Ok(meta) = path.symlink_metadata() else {
                    valid = false;
                    break;
                };
                if !is_plain_path(&path, &meta) || !meta.is_file() {
                    valid = false;
                    break;
                }
                if item_str.starts_with("dep-") {
                    let Ok(raw) = fs::read(&path) else {
                        valid = false;
                        break;
                    };
                    if !verify_cargo_dep_info_bin(&raw, src_variants, env_lookup) {
                        valid = false;
                        break;
                    }
                    dep_bin_count += 1;
                } else if item_str.ends_with(".json") {
                    let Ok(raw) = fs::read(&path) else {
                        valid = false;
                        break;
                    };
                    if !verify_fingerprint_json(&raw) {
                        valid = false;
                        break;
                    }
                    json_count += 1;
                }
                let align_mtime = item_str == "invoked.timestamp" || item_str.starts_with("dep-");
                files.push(UnitFile {
                    src: path,
                    rel: format!("build/{pkg_str}/{hash}/fingerprint/{item_str}"),
                    len: meta.len(),
                    align_mtime,
                });
            }
            if !valid || dep_bin_count == 0 || json_count == 0 {
                continue;
            }
            let mut unit_tracked = BTreeSet::new();
            let mut d_count = 0usize;
            let Ok(out_items) = fs::read_dir(&out_dir) else {
                continue;
            };
            for item in out_items.flatten() {
                let item_name = item.file_name();
                let Some(item_str) = item_name.to_str() else {
                    valid = false;
                    break;
                };
                if item_str == ".lock" {
                    continue;
                }
                let path = item.path();
                let Ok(meta) = path.symlink_metadata() else {
                    valid = false;
                    break;
                };
                if !is_plain_path(&path, &meta) || !meta.is_file() {
                    valid = false;
                    break;
                }
                if item_str.ends_with(".d") {
                    let Ok(text) = fs::read_to_string(&path) else {
                        valid = false;
                        break;
                    };
                    let Some(parsed) =
                        parse_rustc_dep_file(&text, &member.rel_dir, src_variants, env_lookup)
                    else {
                        valid = false;
                        break;
                    };
                    unit_tracked.extend(parsed);
                    d_count += 1;
                }
                files.push(UnitFile {
                    src: path,
                    rel: format!("build/{pkg_str}/{hash}/out/{item_str}"),
                    len: meta.len(),
                    align_mtime: true,
                });
            }
            if !valid || d_count == 0 || unit_tracked.is_empty() {
                continue;
            }
            all_tracked.extend(unit_tracked.iter().cloned());
            if !excluded_hashes.contains(hash) {
                let total_bytes = files.iter().fold(0u64, |n, f| n.saturating_add(f.len));
                units.push(CandidateUnit {
                    hash: hash.to_owned(),
                    files,
                    total_bytes,
                });
            }
        }
    }
    (units, all_tracked)
}

fn index_is_old_enough(project: &Path, now: SystemTime) -> bool {
    let Some(index_path) = metadata::git_index_path(project) else {
        return false;
    };
    let Ok(meta) = index_path.symlink_metadata() else {
        return false;
    };
    if !is_plain_path(&index_path, &meta) || !meta.is_file() {
        return false;
    }
    let Ok(mtime) = meta.modified() else {
        return false;
    };
    now.duration_since(mtime)
        .is_ok_and(|age| age >= RACY_CLEAN_MARGIN)
}

fn git_dirty_paths(project: &Path) -> Option<Vec<String>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(project)
        .args([
            "status",
            "--porcelain=v1",
            "-z",
            "--untracked-files=normal",
            "--ignored=matching",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut parts = out.stdout.split(|&b| b == 0).filter(|p| !p.is_empty());
    let mut dirty = Vec::new();
    while let Some(entry) = parts.next() {
        let s = std::str::from_utf8(entry).ok()?;
        if s.len() < 4 {
            return None;
        }
        let status = &s[..2];
        dirty.push(s[3..].to_owned());
        if status.bytes().any(|b| b == b'R' || b == b'C')
            && let Some(orig) = parts.next()
            && let Ok(orig_s) = std::str::from_utf8(orig)
        {
            dirty.push(orig_s.to_owned());
        }
    }
    Some(dirty)
}

fn git_clean_member_trees(
    project: &Path,
    rel_prefix: &str,
    member_dirs: &[&str],
) -> Option<HashMap<String, String>> {
    let dirty = git_dirty_paths(project)?;
    let mut clean_dirs = Vec::new();
    for &dir in member_dirs {
        if dir == "." {
            continue;
        }
        let scoped = if rel_prefix == "." {
            dir.to_owned()
        } else {
            format!("{rel_prefix}/{dir}")
        };
        let scoped_prefix = format!("{scoped}/");
        let is_dirty = dirty
            .iter()
            .any(|p| p == &scoped || p.starts_with(&scoped_prefix));
        if !is_dirty {
            clean_dirs.push(dir);
        }
    }
    if clean_dirs.is_empty() {
        return Some(HashMap::new());
    }
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(project)
        .args(["ls-tree", "-z", "HEAD", "--"]);
    for dir in &clean_dirs {
        cmd.arg(dir);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let mut map = HashMap::new();
    for record in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let s = std::str::from_utf8(record).ok()?;
        let (meta_part, path_part) = s.split_once('\t')?;
        let mut fields = meta_part.split_whitespace();
        let _mode = fields.next()?;
        let kind = fields.next()?;
        let oid = fields.next()?;
        if kind == "tree" {
            map.insert(path_part.to_owned(), oid.to_owned());
        }
    }
    Some(map)
}

fn verify_dest_tracked_files(
    dest_project: &Path,
    paths: &BTreeSet<String>,
    now: SystemTime,
) -> Option<SystemTime> {
    let mut max_mtime = SystemTime::UNIX_EPOCH;
    for rel in paths {
        let path = dest_project.join(rel);
        let meta = path.symlink_metadata().ok()?;
        if !is_plain_path(&path, &meta) || !meta.is_file() {
            return None;
        }
        let mtime = meta.modified().ok()?;
        if mtime > now {
            return None;
        }
        if mtime > max_mtime {
            max_mtime = mtime;
        }
    }
    Some(max_mtime)
}

fn files_sha256_equal(src_root: &Path, dest_root: &Path, paths: &BTreeSet<String>) -> bool {
    let mut items: Vec<(String, bool)> = paths.iter().map(|p| (p.clone(), false)).collect();
    let res = pack::parallel(&mut items, pack::jobs().min(4), |(rel, eq)| {
        let sp = src_root.join(rel.as_str());
        let dp = dest_root.join(rel.as_str());
        let (Ok(sm), Ok(dm)) = (sp.symlink_metadata(), dp.symlink_metadata()) else {
            return Ok(());
        };
        if !is_plain_path(&sp, &sm)
            || !sm.is_file()
            || !is_plain_path(&dp, &dm)
            || !dm.is_file()
            || sm.len() != dm.len()
        {
            return Ok(());
        }
        let (Ok(Some(sh)), Ok(Some(dh))) = (
            sha256_file(&sp, MAX_HASH_FILE_BYTES),
            sha256_file(&dp, MAX_HASH_FILE_BYTES),
        ) else {
            return Ok(());
        };
        *eq = sh == dh;
        Ok(())
    });
    res.is_ok() && items.iter().all(|(_, eq)| *eq)
}

fn member_deps_closure_verified(
    name: &str,
    member_map: &HashMap<&str, &WorkspaceMemberInfo>,
    verified: &HashSet<String>,
    memo: &mut HashMap<String, bool>,
    visiting: &mut HashSet<String>,
) -> bool {
    if let Some(&ok) = memo.get(name) {
        return ok;
    }
    if !verified.contains(name) || !visiting.insert(name.to_owned()) {
        return false;
    }
    let ok = member_map.get(name).is_some_and(|info| {
        info.workspace_deps
            .iter()
            .all(|dep| member_deps_closure_verified(dep, member_map, verified, memo, visiting))
    });
    visiting.remove(name);
    memo.insert(name.to_owned(), ok);
    ok
}

fn member_manifest_rel(rel_dir: &str) -> String {
    if rel_dir == "." {
        "Cargo.toml".to_owned()
    } else {
        format!("{rel_dir}/Cargo.toml")
    }
}

pub(crate) fn seed_unchanged_workspace_crates(
    req: WorkspaceSeedRequest<'_>,
    live_candidates: &[CandidateSlot],
) -> u64 {
    if req.dest_member_info.is_empty() || req.toolchain_key.is_none() {
        return 0;
    }
    let dest_members_map: HashMap<&str, &WorkspaceMemberInfo> = req
        .dest_member_info
        .iter()
        .map(|m| (m.name.as_str(), m))
        .collect();
    let dest_ws_names: HashSet<String> = req
        .dest_member_info
        .iter()
        .flat_map(|m| [m.name.clone(), m.name.replace('-', "_")])
        .collect();
    let env_lookup = |k: &str| std::env::var(k).ok();
    let now = SystemTime::now();
    let dest_git_rel = metadata::git_worktree_info(req.dest_project).map(|(_, _, r)| r);
    let mut total_bytes = 0u64;

    for (exact_match, _, _, _, sibling, meta) in live_candidates {
        if !matches!(
            (req.toolchain_key, meta.toolchain_key.as_deref()),
            (Some(want), Some(have)) if want == have
        ) {
            continue;
        }
        match (req.dest_lineage, meta.repo_lineage.as_deref()) {
            (Some(d), Some(s)) if d == s => {}
            (None, None) if meta.project != req.dest_project => {}
            _ => continue,
        }
        if meta.workspace_member_info.is_empty() {
            continue;
        }
        let Ok(Some(_sib_lock)) = try_open_lock_exclusive(&sibling.join("lease.lock")) else {
            continue;
        };
        if !sibling_meta_matches(sibling, meta) {
            continue;
        }
        if !workspace_baseline_matches(&meta.project, req.dest_project) {
            continue;
        }
        let Some(src_lock_hash) = meta.lock_hash.as_deref() else {
            continue;
        };
        let src_lock = meta.project.join("Cargo.lock");
        let mut all_ws_names = dest_ws_names.clone();
        for m in &meta.workspace_members {
            all_ws_names.insert(m.clone());
            all_ws_names.insert(m.replace('-', "_"));
        }
        if !*exact_match
            && !external_lock_fingerprints_match(
                &src_lock,
                src_lock_hash,
                req.dest_lock_path,
                req.dest_lock_hash,
                &all_ws_names,
            )
        {
            continue;
        }
        let src_profile = sibling.join("target").join(req.profile);
        if !is_plain_dir(&src_profile) {
            continue;
        }
        let src_variants = src_root_variants(&meta.project);
        let src_members_map: HashMap<&str, &WorkspaceMemberInfo> = meta
            .workspace_member_info
            .iter()
            .map(|m| (m.name.as_str(), m))
            .collect();

        let mut excluded_hashes = req.existing_hashes.clone();
        excluded_hashes.extend(req.seeded_hashes.iter().cloned());

        let mut structural_members: Vec<&WorkspaceMemberInfo> = Vec::new();
        for dest_m in req.dest_member_info {
            let Some(src_m) = src_members_map.get(dest_m.name.as_str()) else {
                continue;
            };
            if src_m.rel_dir != dest_m.rel_dir
                || src_m.has_proc_macro
                || dest_m.has_proc_macro
                || src_m.has_build_script
                || dest_m.has_build_script
                || src_m.has_external_path_dep
                || dest_m.has_external_path_dep
                || src_m.workspace_deps != dest_m.workspace_deps
            {
                continue;
            }
            let manifest_rel = member_manifest_rel(&dest_m.rel_dir);
            let s_tom = file_digest_state(&meta.project.join(&manifest_rel));
            let d_tom = file_digest_state(&req.dest_project.join(&manifest_rel));
            if !matches!((s_tom, d_tom), (Some(Some(a)), Some(Some(b))) if a == b) {
                continue;
            }
            structural_members.push(dest_m);
        }
        if structural_members.is_empty() {
            continue;
        }

        let mut member_units: HashMap<String, Vec<CandidateUnit>> = HashMap::new();
        let mut member_tracked: HashMap<String, BTreeSet<String>> = HashMap::new();
        for m in &structural_members {
            let (mut units, mut tracked) = collect_v1_units_for_member(
                &src_profile,
                m,
                &src_variants,
                &env_lookup,
                &excluded_hashes,
            );
            let (v2_units, v2_tracked) = collect_v2_units_for_member(
                &src_profile,
                m,
                &src_variants,
                &env_lookup,
                &excluded_hashes,
            );
            units.extend(v2_units);
            tracked.extend(v2_tracked);
            tracked.insert(member_manifest_rel(&m.rel_dir));
            member_units.insert(m.name.clone(), units);
            member_tracked.insert(m.name.clone(), tracked);
        }

        let git_fast_allowed = req.dest_lineage.is_some()
            && meta.repo_lineage.as_deref() == req.dest_lineage
            && index_is_old_enough(&meta.project, now)
            && index_is_old_enough(req.dest_project, now);
        let (src_trees, dest_trees) = if git_fast_allowed && let Some(ref rel_prefix) = dest_git_rel
        {
            let dirs: Vec<&str> = structural_members
                .iter()
                .map(|m| m.rel_dir.as_str())
                .collect();
            (
                git_clean_member_trees(&meta.project, rel_prefix, &dirs),
                git_clean_member_trees(req.dest_project, rel_prefix, &dirs),
            )
        } else {
            (None, None)
        };

        let mut verified_members = HashSet::new();
        let mut member_max_mtime: HashMap<String, SystemTime> = HashMap::new();
        for m in &structural_members {
            let Some(tracked) = member_tracked.get(&m.name) else {
                continue;
            };
            let tree_match = src_trees
                .as_ref()
                .zip(dest_trees.as_ref())
                .is_some_and(|(st, dt)| {
                    matches!(
                        (st.get(&m.rel_dir), dt.get(&m.rel_dir)),
                        (Some(a), Some(b)) if a == b
                    )
                });
            let content_ok =
                tree_match || files_sha256_equal(&meta.project, req.dest_project, tracked);
            if !content_ok {
                continue;
            }
            let Some(max_mtime) = verify_dest_tracked_files(req.dest_project, tracked, now) else {
                continue;
            };
            verified_members.insert(m.name.clone());
            member_max_mtime.insert(m.name.clone(), max_mtime);
        }

        let mut memo = HashMap::new();
        let mut visiting = HashSet::new();
        let mut selected_units = Vec::new();
        let mut seed_stamp = SystemTime::UNIX_EPOCH;
        for m in &structural_members {
            if !member_deps_closure_verified(
                &m.name,
                &dest_members_map,
                &verified_members,
                &mut memo,
                &mut visiting,
            ) {
                continue;
            }
            if let Some(&mt) = member_max_mtime.get(&m.name)
                && mt > seed_stamp
            {
                seed_stamp = mt;
            }
            if let Some(units) = member_units.remove(&m.name) {
                selected_units.extend(units);
            }
        }
        if selected_units.is_empty() || seed_stamp == SystemTime::UNIX_EPOCH {
            continue;
        }
        let needed = selected_units
            .iter()
            .fold(0u64, |acc, u| acc.saturating_add(u.total_bytes));
        let Ok(free) = available_space(req.slot_dir) else {
            continue;
        };
        if needed == 0 || free < req.min_free.saturating_add(needed).saturating_add(1 << 20) {
            continue;
        }
        let Ok(sub_staging) = pack::staging_dir(req.slot_dir) else {
            continue;
        };
        let mut ok = true;
        for unit in &selected_units {
            for file in &unit.files {
                let Ok(rel) = pack::relative(&file.rel) else {
                    ok = false;
                    break;
                };
                let dst = sub_staging.path().join(rel);
                if let Some(parent) = dst.parent()
                    && !parent.try_exists().unwrap_or(false)
                    && fs::create_dir_all(parent).is_err()
                {
                    ok = false;
                    break;
                }
                if clone_or_copy(&file.src, &dst).is_err() {
                    ok = false;
                    break;
                }
                if file.align_mtime {
                    #[cfg(unix)]
                    let meta_ok = {
                        use std::os::unix::fs::PermissionsExt;
                        fs::symlink_metadata(&dst)
                            .ok()
                            .map(|m| m.permissions().mode() & 0o777)
                            .is_some_and(|mode| {
                                set_file_metadata_no_write(&dst, seed_stamp, mode).is_ok()
                            })
                    };
                    #[cfg(not(unix))]
                    let meta_ok = set_file_metadata_no_write(&dst, seed_stamp).is_ok();
                    if !meta_ok {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                break;
            }
        }
        if ok && let Ok(moved) = publish_delta_files(sub_staging.path(), req.staging) {
            for u in &selected_units {
                req.seeded_hashes.insert(u.hash.clone());
            }
            total_bytes = total_bytes.saturating_add(moved);
        }
    }
    total_bytes
}

#[cfg(test)]
mod tests {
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
        out.extend_from_slice(&(files.len() as u32).to_le_bytes());
        for (path_type, path, checksum_tag) in files {
            out.push(*path_type);
            out.extend_from_slice(&(path.len() as u32).to_le_bytes());
            out.extend_from_slice(path);
            out.push(*checksum_tag);
        }
        if has_env == 1 {
            out.extend_from_slice(&(envs.len() as u32).to_le_bytes());
            for (key, val_tag, val) in envs {
                out.extend_from_slice(&(key.len() as u32).to_le_bytes());
                out.extend_from_slice(key);
                out.push(*val_tag);
                if *val_tag == 1 {
                    out.extend_from_slice(&(val.len() as u32).to_le_bytes());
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

        let root_member =
            parse_rustc_dep_file("a.d: src/lib.rs\r\n", ".", &variants, &env).unwrap();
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
}

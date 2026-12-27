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

mod parsers;
use parsers::{
    parse_rustc_dep_file, src_root_variants, verify_cargo_dep_info_bin, verify_fingerprint_json,
};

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
        crate::fs_util::debug_log(
            "workspace_seed",
            "skipped: empty member info or missing toolchain_key",
        );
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
    let dest_index_ok = index_is_old_enough(req.dest_project, now);
    let dest_all_dirs: Vec<&str> = req
        .dest_member_info
        .iter()
        .map(|m| m.rel_dir.as_str())
        .collect();
    let mut dest_trees_cache: Option<Option<HashMap<String, String>>> = None;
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
            && dest_index_ok
            && index_is_old_enough(&meta.project, now);
        let (src_trees, dest_trees) = if git_fast_allowed && let Some(ref dest_rel) = dest_git_rel {
            let src_git_rel = metadata::git_worktree_info(&meta.project).map(|(_, _, r)| r);
            if let Some(ref src_rel) = src_git_rel {
                let dirs: Vec<&str> = structural_members
                    .iter()
                    .map(|m| m.rel_dir.as_str())
                    .collect();
                let dt = dest_trees_cache.get_or_insert_with(|| {
                    git_clean_member_trees(req.dest_project, dest_rel, &dest_all_dirs)
                });
                (
                    git_clean_member_trees(&meta.project, src_rel, &dirs),
                    dt.as_ref(),
                )
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let mut verified_members = HashSet::new();
        let mut member_max_mtime: HashMap<String, SystemTime> = HashMap::new();
        for m in &structural_members {
            let Some(tracked) = member_tracked.get(&m.name) else {
                continue;
            };
            let tree_match = src_trees.as_ref().zip(dest_trees).is_some_and(|(st, dt)| {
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
mod tests;

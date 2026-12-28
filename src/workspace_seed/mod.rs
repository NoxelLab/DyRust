use crate::{
    fs_util::{
        available_space, clone_or_copy, is_plain_dir, is_plain_path, read_json,
        set_file_metadata_no_write, sha256_file, try_open_lock_exclusive, write_json_atomic,
    },
    layout,
    lockfile::verified_lock_package_map,
    metadata::WorkspaceMemberInfo,
    pack,
    seed::{CandidateSlot, sibling_meta_matches},
};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

const WORKSPACE_BASELINE_FILES: [&str; 5] = [
    "Cargo.toml",
    ".cargo/config.toml",
    ".cargo/config",
    "rust-toolchain.toml",
    "rust-toolchain",
];
const PROVENANCE_FILE: &str = "workspace-provenance.json";
const PROVENANCE_VERSION: u32 = 2;
const MAX_HASH_FILE_BYTES: u64 = 64 << 20;

#[cfg(test)]
std::thread_local! {
    static FAIL_DIR_ITER_ON: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
struct DirIterFailGuard(Option<PathBuf>);

#[cfg(test)]
impl Drop for DirIterFailGuard {
    fn drop(&mut self) {
        FAIL_DIR_ITER_ON.with(|slot| {
            *slot.borrow_mut() = self.0.take();
        });
    }
}

#[cfg(test)]
fn fail_dir_iter_on(dir: PathBuf) -> DirIterFailGuard {
    let prev = FAIL_DIR_ITER_ON.with(|slot| slot.borrow_mut().replace(dir));
    DirIterFailGuard(prev)
}

fn read_dir_entries(dir: &Path) -> std::io::Result<Vec<std::io::Result<fs::DirEntry>>> {
    let entries: Vec<std::io::Result<fs::DirEntry>> = fs::read_dir(dir)?.collect();
    #[cfg(test)]
    let entries = {
        let mut entries = entries;
        if FAIL_DIR_ITER_ON.with(|slot| slot.borrow().as_deref() == Some(dir)) {
            entries.push(Err(std::io::Error::other("injected dir iter error")));
        }
        entries
    };
    Ok(entries)
}

pub(crate) struct PreBuildSnapshot {
    pub(crate) complete: bool,
    pub(crate) units: HashMap<(String, String), String>,
    pub(crate) uncertain: HashSet<(String, String)>,
    pub(crate) baseline: Option<BTreeMap<String, Option<StableFileHash>>>,
    pub(crate) lockfile: Option<StableFileHash>,
    pub(crate) sources: HashMap<String, StableFileHash>,
}

#[derive(Default, Serialize, Deserialize)]
struct SlotWorkspaceProvenance {
    version: u32,
    #[serde(default)]
    profiles: BTreeMap<String, ProfileProvenance>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ProfileProvenance {
    toolchain_key: String,
    baseline_digests: BTreeMap<String, Option<String>>,
    lock_hash: String,
    members: BTreeMap<String, MemberProvenance>,
}

#[derive(Clone, Serialize, Deserialize)]
struct MemberProvenance {
    rel_dir: String,
    workspace_deps: Vec<String>,
    units: BTreeMap<String, UnitProvenance>,
}

#[derive(Clone, Serialize, Deserialize)]
struct UnitProvenance {
    file_digests: BTreeMap<String, String>,
    tracked_digests: BTreeMap<String, String>,
    dep_member_digests: BTreeMap<String, String>,
}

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
    mtime: Option<SystemTime>,
    align_mtime: bool,
    is_dep_marker: bool,
}

struct CandidateUnit {
    hash: String,
    files: Vec<UnitFile>,
    total_bytes: u64,
    tracked: BTreeSet<String>,
    min_dep_mtime: Option<SystemTime>,
}

struct IndexedDepFile {
    path: PathBuf,
    rel: String,
    len: u64,
    mtime: Option<SystemTime>,
}

struct ProfileUnitIndex {
    v1_deps_by_hash: HashMap<String, Vec<IndexedDepFile>>,
    v1_fp_by_pkg: HashMap<String, Vec<(String, String, PathBuf)>>,
    v2_dirs_by_pkg: HashMap<String, Vec<(String, PathBuf)>>,
    build_root: PathBuf,
}

impl ProfileUnitIndex {
    fn scan(src_profile: &Path) -> (Self, bool) {
        let mut v1_deps_by_hash: HashMap<String, Vec<IndexedDepFile>> = HashMap::new();
        let mut v1_fp_by_pkg: HashMap<String, Vec<(String, String, PathBuf)>> = HashMap::new();
        let mut v2_dirs_by_pkg: HashMap<String, Vec<(String, PathBuf)>> = HashMap::new();
        let mut complete = true;
        let check_dir = |dir: &Path, complete: &mut bool| -> bool {
            match dir.symlink_metadata() {
                Ok(meta) if is_plain_path(dir, &meta) && meta.is_dir() => true,
                Ok(_) => {
                    *complete = false;
                    false
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => {
                    *complete = false;
                    false
                }
            }
        };
        let deps_root = src_profile.join("deps");
        if check_dir(&deps_root, &mut complete) {
            match fs::read_dir(&deps_root) {
                Ok(entries) => {
                    for entry_res in entries {
                        let Ok(entry) = entry_res else {
                            complete = false;
                            continue;
                        };
                        let path = entry.path();
                        let meta = match path.symlink_metadata() {
                            Ok(m) => m,
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(_) => {
                                complete = false;
                                continue;
                            }
                        };
                        if !is_plain_path(&path, &meta) || !meta.is_file() {
                            continue;
                        }
                        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                            complete = false;
                            continue;
                        };
                        if let Some(hash) = layout::file_hash(&name) {
                            let mtime = meta.modified().ok();
                            v1_deps_by_hash.entry(hash.to_owned()).or_default().push(
                                IndexedDepFile {
                                    path,
                                    rel: format!("deps/{name}"),
                                    len: meta.len(),
                                    mtime,
                                },
                            );
                        }
                    }
                }
                Err(_) => complete = false,
            }
        }
        let fp_root = src_profile.join(".fingerprint");
        if check_dir(&fp_root, &mut complete) {
            match fs::read_dir(&fp_root) {
                Ok(entries) => {
                    for entry_res in entries {
                        let Ok(entry) = entry_res else {
                            complete = false;
                            continue;
                        };
                        let dir_name = entry.file_name();
                        let Some(dir_str) = dir_name.to_str() else {
                            complete = false;
                            continue;
                        };
                        let Some((pkg, hash)) = layout::split_pkg_hash(dir_str) else {
                            continue;
                        };
                        let path = entry.path();
                        match path.symlink_metadata() {
                            Ok(meta) if is_plain_path(&path, &meta) && meta.is_dir() => {}
                            Ok(_) => continue,
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(_) => {
                                complete = false;
                                continue;
                            }
                        }
                        v1_fp_by_pkg
                            .entry(pkg.replace('-', "_"))
                            .or_default()
                            .push((dir_str.to_owned(), hash.to_owned(), path));
                    }
                }
                Err(_) => complete = false,
            }
        }
        let build_root = src_profile.join("build");
        if check_dir(&build_root, &mut complete) {
            match fs::read_dir(&build_root) {
                Ok(entries) => {
                    for entry_res in entries {
                        let Ok(entry) = entry_res else {
                            complete = false;
                            continue;
                        };
                        let pkg_name = entry.file_name();
                        let Some(pkg_str) = pkg_name.to_str() else {
                            complete = false;
                            continue;
                        };
                        let path = entry.path();
                        match path.symlink_metadata() {
                            Ok(meta) if is_plain_path(&path, &meta) && meta.is_dir() => {}
                            Ok(_) => continue,
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                            Err(_) => {
                                complete = false;
                                continue;
                            }
                        }
                        v2_dirs_by_pkg
                            .entry(pkg_str.replace('-', "_"))
                            .or_default()
                            .push((pkg_str.to_owned(), path));
                    }
                }
                Err(_) => complete = false,
            }
        }
        (
            Self {
                v1_deps_by_hash,
                v1_fp_by_pkg,
                v2_dirs_by_pkg,
                build_root,
            },
            complete,
        )
    }
}

fn compute_unit_file_digests(files: &[UnitFile]) -> Option<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for f in files {
        let sha = sha256_file(&f.src, MAX_HASH_FILE_BYTES).ok()??;
        map.insert(f.rel.clone(), sha);
    }
    Some(map)
}

pub(crate) fn snapshot_profile_unit_digests(
    target_dir: &Path,
    profile: &str,
    project: &Path,
    member_info: &[WorkspaceMemberInfo],
) -> PreBuildSnapshot {
    let mut out = PreBuildSnapshot {
        complete: true,
        units: HashMap::new(),
        uncertain: HashSet::new(),
        baseline: collect_baseline_stable_unbounded(project),
        lockfile: hash_stable_file(&project.join("Cargo.lock")),
        sources: snapshot_member_sources(project, target_dir, member_info),
    };
    let profile_dir = target_dir.join(profile);
    match profile_dir.symlink_metadata() {
        Ok(meta) if is_plain_path(&profile_dir, &meta) && meta.is_dir() => {}
        Ok(_) => {
            out.complete = false;
            return out;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return out,
        Err(_) => {
            out.complete = false;
            return out;
        }
    }
    if member_info.is_empty() {
        return out;
    }
    let (index, scan_complete) = ProfileUnitIndex::scan(&profile_dir);
    out.complete = scan_complete;
    let src_variants = src_root_variants(project);
    let env_lookup = |k: &str| std::env::var(k).ok();
    let empty_excluded = HashSet::new();
    for m in member_info
        .iter()
        .filter(|m| !m.has_proc_macro && !m.has_build_script && !m.has_external_path_dep)
    {
        let member_norm = m.name.replace('-', "_");
        let mut observed_hashes = HashSet::new();
        if let Some(fp_dirs) = index.v1_fp_by_pkg.get(&member_norm) {
            for (_, hash, _) in fp_dirs {
                observed_hashes.insert(hash.clone());
            }
        }
        if let Some(pkg_dirs) = index.v2_dirs_by_pkg.get(&member_norm) {
            for (_, pkg_dir) in pkg_dirs {
                match fs::read_dir(pkg_dir) {
                    Ok(entries) => {
                        for entry_res in entries {
                            let Ok(entry) = entry_res else {
                                out.complete = false;
                                continue;
                            };
                            let name = entry.file_name();
                            if let Some(hash) = name.to_str().filter(|h| layout::is_unit_hash(h)) {
                                observed_hashes.insert(hash.to_owned());
                            }
                        }
                    }
                    Err(_) => out.complete = false,
                }
            }
        }
        let mut units = collect_v1_units_for_member(
            &index,
            m,
            &src_variants,
            &env_lookup,
            &empty_excluded,
            &mut out.complete,
        );
        units.extend(collect_v2_units_for_member(
            &index,
            m,
            &src_variants,
            &env_lookup,
            &empty_excluded,
            &mut out.complete,
        ));
        let mut hashed_ok = HashSet::new();
        for u in units {
            if let Some(file_digests) = compute_unit_file_digests(&u.files) {
                hashed_ok.insert(u.hash.clone());
                out.units
                    .insert((m.name.clone(), u.hash), digest_tracked_map(&file_digests));
            } else {
                out.uncertain.insert((m.name.clone(), u.hash));
            }
        }
        for hash in observed_hashes {
            if !hashed_ok.contains(&hash) {
                out.uncertain.insert((m.name.clone(), hash));
            }
        }
    }
    out
}

fn compute_min_dep_mtime(files: &[UnitFile]) -> Option<SystemTime> {
    files
        .iter()
        .filter(|f| f.is_dep_marker)
        .filter_map(|f| f.mtime)
        .min()
}

fn digest_tracked_map(map: &BTreeMap<String, String>) -> String {
    let mut hasher = Sha256::new();
    for (rel, sha) in map {
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        hasher.update(sha.as_bytes());
        hasher.update([0u8]);
    }
    hex::encode(hasher.finalize())
}

fn merge_member_tracked_digests<'a>(
    units: impl IntoIterator<Item = &'a BTreeMap<String, String>>,
) -> Option<BTreeMap<String, String>> {
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    let mut saw_any = false;
    for map in units {
        saw_any = true;
        for (rel, sha) in map {
            match merged.get(rel) {
                Some(prev) if prev != sha => return None,
                Some(_) => {}
                None => {
                    merged.insert(rel.clone(), sha.clone());
                }
            }
        }
    }
    saw_any.then_some(merged)
}

pub(crate) mod parsers;
use parsers::{
    parse_rustc_dep_file, src_root_variants, verify_cargo_dep_info_bin, verify_fingerprint_json,
};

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
    index: &ProfileUnitIndex,
    member: &WorkspaceMemberInfo,
    src_variants: &[String],
    env_lookup: &impl Fn(&str) -> Option<String>,
    excluded_hashes: &HashSet<String>,
    complete: &mut bool,
) -> Vec<CandidateUnit> {
    let mut units = Vec::new();
    let member_norm = member.name.replace('-', "_");
    let Some(fp_dirs) = index.v1_fp_by_pkg.get(&member_norm) else {
        return units;
    };
    let manifest_rel = member_manifest_rel(&member.rel_dir);
    for (dir_str, hash, unit_fp_dir) in fp_dirs {
        if index.build_root.join(dir_str).symlink_metadata().is_ok() {
            continue;
        }
        if excluded_hashes.contains(hash) {
            continue;
        }
        let Some(dep_files) = index.v1_deps_by_hash.get(hash) else {
            continue;
        };
        let mut files = Vec::new();
        let mut dep_bin_count = 0usize;
        let mut json_count = 0usize;
        let mut valid = true;
        let fp_items = match read_dir_entries(unit_fp_dir) {
            Ok(items) => items,
            Err(_) => {
                *complete = false;
                continue;
            }
        };
        for item_res in fp_items {
            let Ok(item) = item_res else {
                *complete = false;
                valid = false;
                break;
            };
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
                let Ok(raw) = crate::fs_util::read_bounded_regular_file(&path, 16 << 20) else {
                    valid = false;
                    break;
                };
                if !verify_cargo_dep_info_bin(&raw, src_variants, env_lookup) {
                    valid = false;
                    break;
                }
                dep_bin_count += 1;
            } else if item_str.ends_with(".json") {
                let Ok(raw) = crate::fs_util::read_bounded_regular_file(&path, 16 << 20) else {
                    valid = false;
                    break;
                };
                if !verify_fingerprint_json(&raw) {
                    valid = false;
                    break;
                }
                json_count += 1;
            }
            let mtime = meta.modified().ok();
            let align_mtime = item_str == "invoked.timestamp" || item_str.starts_with("dep-");
            files.push(UnitFile {
                src: path,
                rel: format!(".fingerprint/{dir_str}/{item_str}"),
                len: meta.len(),
                mtime,
                align_mtime,
                is_dep_marker: align_mtime,
            });
        }
        if !valid || dep_bin_count == 0 || json_count == 0 {
            continue;
        }
        let mut unit_tracked = BTreeSet::new();
        let mut d_count = 0usize;
        for dep in dep_files {
            let is_d = dep.rel.ends_with(".d");
            if is_d {
                let Ok(raw) = crate::fs_util::read_bounded_regular_file(&dep.path, 16 << 20) else {
                    valid = false;
                    break;
                };
                let Ok(text) = String::from_utf8(raw) else {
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
                src: dep.path.clone(),
                rel: dep.rel.clone(),
                len: dep.len,
                mtime: dep.mtime,
                align_mtime: true,
                is_dep_marker: is_d,
            });
        }
        if !valid || d_count == 0 || unit_tracked.is_empty() {
            continue;
        }
        unit_tracked.insert(manifest_rel.clone());
        let total_bytes = files.iter().fold(0u64, |n, f| n.saturating_add(f.len));
        let min_dep_mtime = compute_min_dep_mtime(&files);
        units.push(CandidateUnit {
            hash: hash.to_owned(),
            files,
            total_bytes,
            tracked: unit_tracked,
            min_dep_mtime,
        });
    }
    units
}

fn collect_v2_units_for_member(
    index: &ProfileUnitIndex,
    member: &WorkspaceMemberInfo,
    src_variants: &[String],
    env_lookup: &impl Fn(&str) -> Option<String>,
    excluded_hashes: &HashSet<String>,
    complete: &mut bool,
) -> Vec<CandidateUnit> {
    let mut units = Vec::new();
    let member_norm = member.name.replace('-', "_");
    let Some(pkg_dirs) = index.v2_dirs_by_pkg.get(&member_norm) else {
        return units;
    };
    let manifest_rel = member_manifest_rel(&member.rel_dir);
    for (pkg_str, pkg_dir) in pkg_dirs {
        let unit_entries = match read_dir_entries(pkg_dir) {
            Ok(entries) => entries,
            Err(_) => {
                *complete = false;
                continue;
            }
        };
        for unit_entry_res in unit_entries {
            let Ok(unit_entry) = unit_entry_res else {
                *complete = false;
                continue;
            };
            let hash_name = unit_entry.file_name();
            let Some(hash) = hash_name.to_str().filter(|h| layout::is_unit_hash(h)) else {
                continue;
            };
            if excluded_hashes.contains(hash) {
                continue;
            }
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
            let fp_items = match read_dir_entries(&fp_dir) {
                Ok(items) => items,
                Err(_) => {
                    *complete = false;
                    continue;
                }
            };
            for item_res in fp_items {
                let Ok(item) = item_res else {
                    *complete = false;
                    valid = false;
                    break;
                };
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
                    let Ok(raw) = crate::fs_util::read_bounded_regular_file(&path, 16 << 20) else {
                        valid = false;
                        break;
                    };
                    if !verify_cargo_dep_info_bin(&raw, src_variants, env_lookup) {
                        valid = false;
                        break;
                    }
                    dep_bin_count += 1;
                } else if item_str.ends_with(".json") {
                    let Ok(raw) = crate::fs_util::read_bounded_regular_file(&path, 16 << 20) else {
                        valid = false;
                        break;
                    };
                    if !verify_fingerprint_json(&raw) {
                        valid = false;
                        break;
                    }
                    json_count += 1;
                }
                let mtime = meta.modified().ok();
                let align_mtime = item_str == "invoked.timestamp" || item_str.starts_with("dep-");
                files.push(UnitFile {
                    src: path,
                    rel: format!("build/{pkg_str}/{hash}/fingerprint/{item_str}"),
                    len: meta.len(),
                    mtime,
                    align_mtime,
                    is_dep_marker: align_mtime,
                });
            }
            if !valid || dep_bin_count == 0 || json_count == 0 {
                continue;
            }
            let mut unit_tracked = BTreeSet::new();
            let mut d_count = 0usize;
            let out_items = match read_dir_entries(&out_dir) {
                Ok(items) => items,
                Err(_) => {
                    *complete = false;
                    continue;
                }
            };
            for item_res in out_items {
                let Ok(item) = item_res else {
                    *complete = false;
                    valid = false;
                    break;
                };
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
                let is_d = item_str.ends_with(".d");
                if is_d {
                    let Ok(raw) = crate::fs_util::read_bounded_regular_file(&path, 16 << 20) else {
                        valid = false;
                        break;
                    };
                    let Ok(text) = String::from_utf8(raw) else {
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
                let mtime = meta.modified().ok();
                files.push(UnitFile {
                    src: path,
                    rel: format!("build/{pkg_str}/{hash}/out/{item_str}"),
                    len: meta.len(),
                    mtime,
                    align_mtime: true,
                    is_dep_marker: is_d,
                });
            }
            if !valid || d_count == 0 || unit_tracked.is_empty() {
                continue;
            }
            unit_tracked.insert(manifest_rel.clone());
            let total_bytes = files.iter().fold(0u64, |n, f| n.saturating_add(f.len));
            let min_dep_mtime = compute_min_dep_mtime(&files);
            units.push(CandidateUnit {
                hash: hash.to_owned(),
                files,
                total_bytes,
                tracked: unit_tracked,
                min_dep_mtime,
            });
        }
    }
    units
}

fn collect_baseline_stable_unbounded(
    root: &Path,
) -> Option<BTreeMap<String, Option<StableFileHash>>> {
    let mut out = BTreeMap::new();
    for rel in WORKSPACE_BASELINE_FILES {
        let path = root.join(rel);
        let state = match path.symlink_metadata() {
            Ok(meta) => {
                if !is_plain_path(&path, &meta) || !meta.is_file() {
                    return None;
                }
                Some(hash_stable_file(&path)?)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        out.insert((*rel).to_owned(), state);
    }
    Some(out)
}

fn snapshot_member_sources(
    project: &Path,
    target_dir: &Path,
    member_info: &[WorkspaceMemberInfo],
) -> HashMap<String, StableFileHash> {
    let mut out = HashMap::new();
    let canon_project = project.canonicalize().ok();
    let canon_target = target_dir.canonicalize().ok();
    let target_under_project = match (&canon_project, &canon_target) {
        (Some(p), Some(t)) => t.strip_prefix(p).ok().map(Path::to_path_buf),
        _ => target_dir.strip_prefix(project).ok().map(Path::to_path_buf),
    };
    let should_skip_dir = |rel: &str| -> bool {
        if rel == ".git" || rel == "target" {
            return true;
        }
        if let Some(ref tp) = target_under_project {
            let tp_str = tp.to_string_lossy().replace('\\', "/");
            if !tp_str.is_empty() && rel == tp_str {
                return true;
            }
        }
        false
    };
    let mut visited_roots = HashSet::new();
    for m in member_info
        .iter()
        .filter(|m| !m.has_proc_macro && !m.has_build_script && !m.has_external_path_dep)
    {
        let root_rel = m.rel_dir.trim_matches('/');
        if !visited_roots.insert(root_rel.to_owned()) {
            continue;
        }
        let start = if root_rel.is_empty() || root_rel == "." {
            project.to_owned()
        } else {
            project.join(root_rel)
        };
        let Ok(meta) = start.symlink_metadata() else {
            continue;
        };
        if !is_plain_path(&start, &meta) || !meta.is_dir() {
            continue;
        }
        let mut stack = vec![start];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = read_dir_entries(&dir) else {
                continue;
            };
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let path = entry.path();
                let Ok(rel_path) = path.strip_prefix(project) else {
                    continue;
                };
                let rel = rel_path.to_string_lossy().replace('\\', "/");
                let Ok(meta) = path.symlink_metadata() else {
                    continue;
                };
                if !is_plain_path(&path, &meta) {
                    continue;
                }
                if meta.is_dir() {
                    if !should_skip_dir(&rel) {
                        stack.push(path);
                    }
                } else if meta.is_file()
                    && !out.contains_key(&rel)
                    && let Some(stable) = hash_stable_file(&path)
                {
                    out.insert(rel, stable);
                }
            }
        }
    }
    out
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct StableFileHash {
    sha: String,
    id: crate::scan::Id,
    len: u64,
    mtime: SystemTime,
}

fn hash_stable_file_checked(path: &Path, require_single_link: bool) -> Option<StableFileHash> {
    use std::io::Read as _;
    let meta = path.symlink_metadata().ok()?;
    if !is_plain_path(path, &meta) || !meta.is_file() {
        return None;
    }
    let file = crate::fs_util::open_regular_read(path).ok()?;
    if require_single_link && crate::fs_util::single_link(&file).ok() != Some(true) {
        return None;
    }
    let pre_meta = file.metadata().ok()?;
    let pre_len = pre_meta.len();
    if pre_len > MAX_HASH_FILE_BYTES {
        return None;
    }
    let pre_mtime = pre_meta.modified().ok()?;
    let pre_id = crate::scan::identity_from_file(path, &file).ok()?;
    let mut reader = (&file).take(MAX_HASH_FILE_BYTES.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).ok()?);
        if total > pre_len {
            return None;
        }
        hasher.update(&buf[..n]);
    }
    if total != pre_len {
        return None;
    }
    let post_meta = file.metadata().ok()?;
    let post_id = crate::scan::identity_from_file(path, &file).ok()?;
    if post_id != pre_id || post_meta.len() != pre_len || post_meta.modified().ok()? != pre_mtime {
        return None;
    }
    if require_single_link && crate::fs_util::single_link(&file).ok() != Some(true) {
        return None;
    }
    drop(file);
    let recheck_meta = path.symlink_metadata().ok()?;
    if !is_plain_path(path, &recheck_meta) || !recheck_meta.is_file() {
        return None;
    }
    let recheck_file = crate::fs_util::open_regular_read(path).ok()?;
    if require_single_link && crate::fs_util::single_link(&recheck_file).ok() != Some(true) {
        return None;
    }
    let recheck_fmeta = recheck_file.metadata().ok()?;
    let recheck_id = crate::scan::identity_from_file(path, &recheck_file).ok()?;
    if recheck_id != pre_id
        || recheck_fmeta.len() != pre_len
        || recheck_fmeta.modified().ok()? != pre_mtime
    {
        return None;
    }
    Some(StableFileHash {
        sha: hex::encode(hasher.finalize()),
        id: pre_id,
        len: pre_len,
        mtime: pre_mtime,
    })
}

fn hash_stable_file(path: &Path) -> Option<StableFileHash> {
    hash_stable_file_checked(path, false)
}

fn hash_stable_isolated_file(path: &Path) -> Option<StableFileHash> {
    hash_stable_file_checked(path, true)
}

fn tracked_digests_cover_unit(u: &CandidateUnit, pu: &UnitProvenance) -> bool {
    !u.tracked.is_empty()
        && pu.tracked_digests.len() == u.tracked.len()
        && u.tracked
            .iter()
            .all(|rel| pu.tracked_digests.contains_key(rel))
}

fn stable_file_still_matches(path: &Path, expected: &StableFileHash) -> bool {
    let Ok(meta) = path.symlink_metadata() else {
        return false;
    };
    if !is_plain_path(path, &meta) || !meta.is_file() {
        return false;
    }
    let Ok(file) = crate::fs_util::open_regular_read(path) else {
        return false;
    };
    let Ok(fmeta) = file.metadata() else {
        return false;
    };
    if fmeta.len() != expected.len || fmeta.modified().ok() != Some(expected.mtime) {
        return false;
    }
    crate::scan::identity_from_file(path, &file).ok().as_ref() == Some(&expected.id)
}

#[derive(Clone)]
pub(crate) struct WorkspaceSeedVerification {
    pub(crate) seeded_bytes: u64,
    now: SystemTime,
    baseline: BTreeMap<String, Option<StableFileHash>>,
    lockfile: StableFileHash,
    tracked: BTreeMap<String, StableFileHash>,
    staged_files: BTreeMap<String, StableFileHash>,
}

impl WorkspaceSeedVerification {
    pub(crate) fn expected_file_fingerprints(
        &self,
    ) -> anyhow::Result<BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>> {
        let mut out = BTreeMap::new();
        for (rel, h) in &self.staged_files {
            let rel_path = crate::pack::relative(rel)?.to_path_buf();
            out.insert(rel_path, (h.id, h.len, h.mtime, h.sha.clone()));
        }
        Ok(out)
    }

    pub(crate) fn revalidate_dest_only(&self, dest_project: &Path, dest_lock_path: &Path) -> bool {
        let matches_expected = |path: &Path, expected: &StableFileHash| -> bool {
            let Some(rechecked) = hash_stable_file(path) else {
                return false;
            };
            rechecked.id == expected.id
                && rechecked.len == expected.len
                && rechecked.mtime == expected.mtime
                && rechecked.sha == expected.sha
                && rechecked.mtime <= self.now
        };
        for (rel, state) in &self.baseline {
            let path = dest_project.join(rel);
            match state {
                Some(expected) => {
                    if !matches_expected(&path, expected) {
                        return false;
                    }
                }
                None => match path.symlink_metadata() {
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    _ => return false,
                },
            }
        }
        if !matches_expected(dest_lock_path, &self.lockfile) {
            return false;
        }
        for (rel, expected) in &self.tracked {
            if !matches_expected(&dest_project.join(rel), expected) {
                return false;
            }
        }
        true
    }

    pub(crate) fn revalidate_all(
        &self,
        dest_project: &Path,
        dest_lock_path: &Path,
        staging_dir: &Path,
    ) -> bool {
        if !self.revalidate_dest_only(dest_project, dest_lock_path) {
            return false;
        }
        let mut seen_staged = 0usize;
        let Ok(root_meta) = staging_dir.symlink_metadata() else {
            return false;
        };
        if !is_plain_path(staging_dir, &root_meta) || !root_meta.is_dir() {
            return false;
        }
        let mut stack = vec![staging_dir.to_owned()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = read_dir_entries(&dir) else {
                return false;
            };
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    return false;
                };
                let path = entry.path();
                let Ok(meta) = path.symlink_metadata() else {
                    return false;
                };
                if !is_plain_path(&path, &meta) {
                    return false;
                }
                if meta.is_dir() {
                    stack.push(path);
                } else if meta.is_file() {
                    let Ok(rel_path) = path.strip_prefix(staging_dir) else {
                        return false;
                    };
                    let rel = rel_path.to_string_lossy().replace('\\', "/");
                    let Some(want) = self.staged_files.get(&rel) else {
                        return false;
                    };
                    let Some(actual) = hash_stable_isolated_file(&path) else {
                        return false;
                    };
                    if actual != *want {
                        return false;
                    }
                    seen_staged += 1;
                } else {
                    return false;
                }
            }
        }
        !self.staged_files.is_empty() && seen_staged == self.staged_files.len()
    }
}

fn collect_baseline_stable(
    root: &Path,
    now: SystemTime,
) -> Option<BTreeMap<String, Option<StableFileHash>>> {
    let mut out = BTreeMap::new();
    for rel in WORKSPACE_BASELINE_FILES {
        let path = root.join(rel);
        let state = match path.symlink_metadata() {
            Ok(meta) => {
                if !is_plain_path(&path, &meta) || !meta.is_file() {
                    return None;
                }
                let entry = hash_stable_file(&path)?;
                if entry.mtime > now {
                    return None;
                }
                Some(entry)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        out.insert((*rel).to_owned(), state);
    }
    Some(out)
}

#[cfg(test)]
type DestPublishHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
type DonorStageHook = Box<dyn FnMut(&Path, &Path, usize)>;

#[cfg(test)]
std::thread_local! {
    static BEFORE_DEST_PUBLISH_HOOK: std::cell::RefCell<Option<(PathBuf, DestPublishHook)>> = const { std::cell::RefCell::new(None) };
    static BEFORE_FINAL_SEED_PUBLISH_HOOK: std::cell::RefCell<Option<(PathBuf, DestPublishHook)>> = const { std::cell::RefCell::new(None) };
    static AFTER_DONOR_STAGE_HOOK: std::cell::RefCell<Option<(PathBuf, DonorStageHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn before_dest_publish_hook(dest_project: &Path) {
    let hook = BEFORE_DEST_PUBLISH_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == dest_project);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(dest_project);
    }
}

#[cfg(test)]
pub(crate) fn before_final_seed_publish_hook(dest_project: &Path) {
    let hook = BEFORE_FINAL_SEED_PUBLISH_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == dest_project);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(dest_project);
    }
}

#[cfg(test)]
pub(crate) fn set_before_final_seed_publish_hook(dest_project: PathBuf, hook: DestPublishHook) {
    BEFORE_FINAL_SEED_PUBLISH_HOOK.with(|slot| {
        *slot.borrow_mut() = Some((dest_project, hook));
    });
}

#[cfg(test)]
fn after_donor_stage_hook(dest_project: &Path, ws_batch_staging: &Path, donor_idx: usize) {
    AFTER_DONOR_STAGE_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        if let Some((want, f)) = cur.as_mut()
            && want == dest_project
        {
            f(dest_project, ws_batch_staging, donor_idx);
        }
    });
}

fn verify_cached_dest_tracked_files(
    dest_project: &Path,
    paths: &BTreeSet<String>,
    cache: &HashMap<String, Option<StableFileHash>>,
    now: SystemTime,
) -> Option<SystemTime> {
    let mut max_mtime = SystemTime::UNIX_EPOCH;
    for rel in paths {
        let entry = cache.get(rel)?.as_ref()?;
        if entry.mtime > now || !stable_file_still_matches(&dest_project.join(rel), entry) {
            return None;
        }
        if entry.mtime > max_mtime {
            max_mtime = entry.mtime;
        }
    }
    Some(max_mtime)
}

fn transitive_workspace_deps(
    name: &str,
    member_map: &HashMap<&str, &WorkspaceMemberInfo>,
) -> Option<BTreeSet<String>> {
    fn visit(
        cur: &str,
        member_map: &HashMap<&str, &WorkspaceMemberInfo>,
        visiting: &mut HashSet<String>,
        out: &mut BTreeSet<String>,
    ) -> bool {
        let Some(info) = member_map.get(cur) else {
            return false;
        };
        for dep in &info.workspace_deps {
            if visiting.contains(dep) {
                return false;
            }
            if out.insert(dep.clone()) {
                visiting.insert(dep.clone());
                if !visit(dep, member_map, visiting, out) {
                    visiting.remove(dep);
                    return false;
                }
                visiting.remove(dep);
            }
        }
        true
    }
    let mut visiting = HashSet::from([name.to_owned()]);
    let mut out = BTreeSet::new();
    visit(name, member_map, &mut visiting, &mut out).then_some(out)
}

fn digest_file_checked_against_mtime(
    project: &Path,
    rel: &str,
    max_mtime: SystemTime,
    cache: &mut HashMap<String, Option<StableFileHash>>,
) -> Option<String> {
    let path = project.join(rel);
    if let Some(cached) = cache.get(rel) {
        let entry = cached.as_ref()?;
        return (entry.mtime <= max_mtime && stable_file_still_matches(&path, entry))
            .then(|| entry.sha.clone());
    }
    let entry = hash_stable_file(&path);
    let result = entry
        .as_ref()
        .and_then(|e| (e.mtime <= max_mtime).then(|| e.sha.clone()));
    cache.insert(rel.to_owned(), entry);
    result
}

fn load_provenance(slot_dir: &Path) -> Option<SlotWorkspaceProvenance> {
    let path = slot_dir.join(PROVENANCE_FILE);
    let prov: SlotWorkspaceProvenance = read_json(&path).ok()?;
    (prov.version == PROVENANCE_VERSION).then_some(prov)
}

pub(crate) fn invalidate_profile_provenance(slot_dir: &Path, profile: Option<&str>) {
    let path = slot_dir.join(PROVENANCE_FILE);
    let Some(profile) = profile else {
        if path.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&path);
        }
        return;
    };
    let Ok(mut prov) = read_json::<SlotWorkspaceProvenance>(&path) else {
        if path.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&path);
        }
        return;
    };
    if prov.profiles.remove(profile).is_some() {
        if prov.profiles.is_empty() {
            let _ = fs::remove_file(&path);
        } else {
            let _ = write_json_atomic(&path, &prov, true);
        }
    }
}

pub(crate) fn record_profile_provenance(
    slot_dir: &Path,
    profile: &str,
    project: &Path,
    lock_hash: &str,
    toolchain_key: &str,
    member_info: &[WorkspaceMemberInfo],
    pre_build_units: Option<&PreBuildSnapshot>,
) -> Result<()> {
    let path = slot_dir.join(PROVENANCE_FILE);
    let profile_dir = slot_dir.join("target").join(profile);
    if !is_plain_dir(&profile_dir) || member_info.is_empty() {
        invalidate_profile_provenance(slot_dir, Some(profile));
        return Ok(());
    }
    let Some(post_baseline_stable) = collect_baseline_stable_unbounded(project) else {
        invalidate_profile_provenance(slot_dir, Some(profile));
        return Ok(());
    };
    let baseline_digests: BTreeMap<String, Option<String>> = post_baseline_stable
        .iter()
        .map(|(k, v)| (k.clone(), v.as_ref().map(|e| e.sha.clone())))
        .collect();
    let post_lock_stable = hash_stable_file(&project.join("Cargo.lock"));
    let mut full = load_provenance(slot_dir).unwrap_or(SlotWorkspaceProvenance {
        version: PROVENANCE_VERSION,
        profiles: BTreeMap::new(),
    });
    let prev_members = full
        .profiles
        .get(profile)
        .filter(|p| {
            p.toolchain_key == toolchain_key
                && p.lock_hash == lock_hash
                && p.baseline_digests == baseline_digests
        })
        .map(|p| p.members.clone())
        .unwrap_or_default();

    let member_map: HashMap<&str, &WorkspaceMemberInfo> =
        member_info.iter().map(|m| (m.name.as_str(), m)).collect();
    let eligible_members: Vec<&WorkspaceMemberInfo> = member_info
        .iter()
        .filter(|m| !m.has_proc_macro && !m.has_build_script && !m.has_external_path_dep)
        .collect();
    let (index, mut post_complete) = ProfileUnitIndex::scan(&profile_dir);
    let src_variants = src_root_variants(project);
    let env_lookup = |k: &str| std::env::var(k).ok();
    let empty_excluded = HashSet::new();
    let mut sha_cache: HashMap<String, Option<StableFileHash>> = HashMap::new();

    type DigestMap = BTreeMap<String, String>;
    let mut preserved_units: HashMap<String, BTreeMap<String, UnitProvenance>> = HashMap::new();
    let mut fresh_units: HashMap<String, BTreeMap<String, (DigestMap, DigestMap)>> = HashMap::new();

    for m in &eligible_members {
        let mut units = collect_v1_units_for_member(
            &index,
            m,
            &src_variants,
            &env_lookup,
            &empty_excluded,
            &mut post_complete,
        );
        units.extend(collect_v2_units_for_member(
            &index,
            m,
            &src_variants,
            &env_lookup,
            &empty_excluded,
            &mut post_complete,
        ));
        if units.is_empty() {
            continue;
        }
        let prev_m = prev_members
            .get(&m.name)
            .filter(|pm| pm.rel_dir == m.rel_dir && pm.workspace_deps == m.workspace_deps);
        let mut m_preserved = BTreeMap::new();
        let mut m_fresh = BTreeMap::new();
        for u in &units {
            let Some(file_digests) = compute_unit_file_digests(&u.files) else {
                continue;
            };
            let post_summary = digest_tracked_map(&file_digests);
            if let Some(prev_u) = prev_m
                .and_then(|pm| pm.units.get(&u.hash))
                .filter(|pu| pu.file_digests == file_digests && tracked_digests_cover_unit(u, pu))
            {
                m_preserved.insert(u.hash.clone(), prev_u.clone());
                continue;
            }
            if !post_complete {
                continue;
            }
            if let Some(pre) = pre_build_units {
                let key = (m.name.clone(), u.hash.clone());
                let lock_stable = pre
                    .lockfile
                    .as_ref()
                    .zip(post_lock_stable.as_ref())
                    .is_some_and(|(a, b)| a == b && b.sha == lock_hash);
                if !pre.complete
                    || !lock_stable
                    || pre.baseline.as_ref() != Some(&post_baseline_stable)
                    || pre.uncertain.contains(&key)
                    || pre.units.get(&key) == Some(&post_summary)
                {
                    continue;
                }
            }
            let Some(min_dep_mtime) = u.min_dep_mtime else {
                continue;
            };
            let mut tracked_digests = BTreeMap::new();
            let mut ok = true;
            for rel in &u.tracked {
                let Some(sha) =
                    digest_file_checked_against_mtime(project, rel, min_dep_mtime, &mut sha_cache)
                else {
                    ok = false;
                    break;
                };
                if let Some(pre) = pre_build_units {
                    let Some(Some(post_entry)) = sha_cache.get(rel) else {
                        ok = false;
                        break;
                    };
                    if pre.sources.get(rel) != Some(post_entry) {
                        ok = false;
                        break;
                    }
                }
                tracked_digests.insert(rel.clone(), sha);
            }
            if ok && !tracked_digests.is_empty() {
                m_fresh.insert(u.hash.clone(), (file_digests, tracked_digests));
            }
        }
        if !m_preserved.is_empty() {
            preserved_units.insert(m.name.clone(), m_preserved);
        }
        if !m_fresh.is_empty() {
            fresh_units.insert(m.name.clone(), m_fresh);
        }
    }
    if !post_complete {
        fresh_units.clear();
    }

    let mut next_members: BTreeMap<String, MemberProvenance> = BTreeMap::new();
    let mut member_input_digests: HashMap<String, Option<String>> = HashMap::new();
    let mut pending: Vec<&WorkspaceMemberInfo> = eligible_members
        .iter()
        .copied()
        .filter(|m| preserved_units.contains_key(&m.name) || fresh_units.contains_key(&m.name))
        .collect();

    loop {
        let mut progressed = false;
        let mut still_pending = Vec::new();
        for m in pending {
            let Some(trans_deps) = transitive_workspace_deps(&m.name, &member_map) else {
                continue;
            };
            if trans_deps
                .iter()
                .any(|d| !next_members.contains_key(d) && !member_input_digests.contains_key(d))
            {
                let dep_resolvable = trans_deps
                    .iter()
                    .all(|d| eligible_members.iter().any(|em| em.name == *d));
                if dep_resolvable {
                    still_pending.push(m);
                    continue;
                }
            }
            let mut units_out = BTreeMap::new();
            if let Some(pres) = preserved_units.get(&m.name) {
                for (h, pu) in pres {
                    units_out.insert(h.clone(), pu.clone());
                }
            }
            if let Some(fresh) = fresh_units.get(&m.name) {
                let mut dep_digests = BTreeMap::new();
                let mut deps_ok = true;
                for dep in &trans_deps {
                    match member_input_digests.get(dep).and_then(Option::as_deref) {
                        Some(d) => {
                            dep_digests.insert(dep.clone(), d.to_owned());
                        }
                        None => {
                            deps_ok = false;
                            break;
                        }
                    }
                }
                if deps_ok {
                    for (h, (file_digests, tracked_digests)) in fresh {
                        units_out.insert(
                            h.clone(),
                            UnitProvenance {
                                file_digests: file_digests.clone(),
                                tracked_digests: tracked_digests.clone(),
                                dep_member_digests: dep_digests.clone(),
                            },
                        );
                    }
                }
            }
            if units_out.is_empty() {
                member_input_digests.insert(m.name.clone(), None);
                progressed = true;
                continue;
            }
            let merged_digest =
                merge_member_tracked_digests(units_out.values().map(|u| &u.tracked_digests))
                    .map(|map| digest_tracked_map(&map));
            member_input_digests.insert(m.name.clone(), merged_digest);
            next_members.insert(
                m.name.clone(),
                MemberProvenance {
                    rel_dir: m.rel_dir.clone(),
                    workspace_deps: m.workspace_deps.clone(),
                    units: units_out,
                },
            );
            progressed = true;
        }
        if !progressed {
            break;
        }
        pending = still_pending;
    }

    if next_members.is_empty() {
        full.profiles.remove(profile);
    } else {
        full.profiles.insert(
            profile.to_owned(),
            ProfileProvenance {
                toolchain_key: toolchain_key.to_owned(),
                baseline_digests,
                lock_hash: lock_hash.to_owned(),
                members: next_members,
            },
        );
    }
    if full.profiles.is_empty() {
        if path.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&path);
        }
    } else {
        write_json_atomic(&path, &full, true)?;
    }
    Ok(())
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

#[cfg(test)]
pub(crate) fn seed_unchanged_workspace_crates(
    req: WorkspaceSeedRequest<'_>,
    live_candidates: &[CandidateSlot],
) -> u64 {
    seed_unchanged_workspace_crates_verified(req, live_candidates).map_or(0, |v| v.seeded_bytes)
}

pub(crate) fn seed_unchanged_workspace_crates_verified(
    req: WorkspaceSeedRequest<'_>,
    live_candidates: &[CandidateSlot],
) -> Option<WorkspaceSeedVerification> {
    if req.dest_member_info.is_empty() || req.toolchain_key.is_none() {
        crate::fs_util::debug_log(
            "workspace_seed",
            "skipped: empty member info or missing toolchain_key",
        );
        return None;
    }
    let now = SystemTime::now();
    let dest_baseline_stable = collect_baseline_stable(req.dest_project, now)?;
    let dest_baseline: BTreeMap<String, Option<String>> = dest_baseline_stable
        .iter()
        .map(|(k, v)| (k.clone(), v.as_ref().map(|e| e.sha.clone())))
        .collect();
    let dest_lock_stable = hash_stable_file(req.dest_lock_path)?;
    if dest_lock_stable.mtime > now || dest_lock_stable.sha != req.dest_lock_hash {
        return None;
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
    let Ok(mut ws_batch_staging) = pack::staging_dir(req.slot_dir) else {
        return None;
    };
    let mut dest_sha_cache: HashMap<String, Option<StableFileHash>> = HashMap::new();
    let mut accumulated_tracked: BTreeMap<String, StableFileHash> = BTreeMap::new();
    let mut accumulated_staged_files: BTreeMap<String, StableFileHash> = BTreeMap::new();
    let mut accumulated_fps: BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint> =
        BTreeMap::new();
    let mut batch_seeded_hashes: HashSet<String> = HashSet::new();
    let stable_file_hashes_to_fps = |map: &BTreeMap<String, StableFileHash>| -> Option<
        BTreeMap<PathBuf, crate::fs_util::StableFileFingerprint>,
    > {
        let mut out = BTreeMap::new();
        for (rel, h) in map {
            let p = pack::relative(rel).ok()?.to_path_buf();
            out.insert(p, (h.id, h.len, h.mtime, h.sha.clone()));
        }
        Some(out)
    };
    let mut total_bytes = 0u64;
    #[cfg(test)]
    let mut donor_idx = 0usize;

    for (_, _, _, _, sibling, meta) in live_candidates {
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
        let Some(slot_prov) = load_provenance(sibling) else {
            continue;
        };
        let Some(profile_prov) = slot_prov.profiles.get(req.profile) else {
            continue;
        };
        if Some(profile_prov.toolchain_key.as_str()) != req.toolchain_key {
            continue;
        }
        if profile_prov.baseline_digests != dest_baseline {
            continue;
        }
        let src_lock = meta.project.join("Cargo.lock");
        let mut all_ws_names = dest_ws_names.clone();
        for m in &meta.workspace_members {
            all_ws_names.insert(m.clone());
            all_ws_names.insert(m.replace('-', "_"));
        }
        if profile_prov.lock_hash != req.dest_lock_hash
            && !external_lock_fingerprints_match(
                &src_lock,
                &profile_prov.lock_hash,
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
        excluded_hashes.extend(batch_seeded_hashes.iter().cloned());

        let mut structural_members: Vec<&WorkspaceMemberInfo> = Vec::new();
        for dest_m in req.dest_member_info {
            let Some(src_m) = src_members_map.get(dest_m.name.as_str()) else {
                continue;
            };
            let Some(prov_m) = profile_prov.members.get(&dest_m.name) else {
                continue;
            };
            if src_m.rel_dir != dest_m.rel_dir
                || prov_m.rel_dir != dest_m.rel_dir
                || src_m.has_proc_macro
                || dest_m.has_proc_macro
                || src_m.has_build_script
                || dest_m.has_build_script
                || src_m.has_external_path_dep
                || dest_m.has_external_path_dep
                || src_m.workspace_deps != dest_m.workspace_deps
                || prov_m.workspace_deps != dest_m.workspace_deps
            {
                continue;
            }
            structural_members.push(dest_m);
        }
        if structural_members.is_empty() {
            continue;
        }

        let (unit_index, _) = ProfileUnitIndex::scan(&src_profile);

        let mut verified_member_units: HashMap<String, Vec<(CandidateUnit, UnitProvenance)>> =
            HashMap::new();
        let mut verified_members: HashSet<String> = HashSet::new();
        let mut member_max_mtime: HashMap<String, SystemTime> = HashMap::new();
        let mut member_input_digests: HashMap<String, String> = HashMap::new();

        for m in &structural_members {
            let Some(prov_m) = profile_prov.members.get(&m.name) else {
                continue;
            };
            let mut seed_complete = true;
            let mut units = collect_v1_units_for_member(
                &unit_index,
                m,
                &src_variants,
                &env_lookup,
                &excluded_hashes,
                &mut seed_complete,
            );
            units.extend(collect_v2_units_for_member(
                &unit_index,
                m,
                &src_variants,
                &env_lookup,
                &excluded_hashes,
                &mut seed_complete,
            ));
            if !seed_complete || units.is_empty() {
                continue;
            }
            let matching_units: Vec<(CandidateUnit, UnitProvenance)> = units
                .into_iter()
                .filter_map(|u| {
                    let pu = prov_m.units.get(&u.hash)?;
                    let covers_all = pu.file_digests.len() == u.files.len()
                        && u.files.iter().all(|f| pu.file_digests.contains_key(&f.rel))
                        && tracked_digests_cover_unit(&u, pu);
                    covers_all.then(|| (u, pu.clone()))
                })
                .collect();
            if matching_units.is_empty() {
                continue;
            }
            let mut accepted = Vec::new();
            let mut member_tracked = BTreeSet::new();
            for (u, pu) in matching_units {
                let unit_ok = pu.tracked_digests.iter().all(|(rel, want_sha)| {
                    let dest_path = req.dest_project.join(rel);
                    let entry = dest_sha_cache
                        .entry(rel.clone())
                        .or_insert_with(|| hash_stable_file(&dest_path))
                        .as_ref();
                    entry.is_some_and(|e| {
                        e.sha == *want_sha
                            && e.mtime <= now
                            && stable_file_still_matches(&dest_path, e)
                    })
                });
                if unit_ok {
                    member_tracked.extend(pu.tracked_digests.keys().cloned());
                    accepted.push((u, pu));
                }
            }
            if accepted.is_empty() || member_tracked.is_empty() {
                continue;
            }
            let Some(max_mtime) = verify_cached_dest_tracked_files(
                req.dest_project,
                &member_tracked,
                &dest_sha_cache,
                now,
            ) else {
                continue;
            };
            let Some(merged) =
                merge_member_tracked_digests(accepted.iter().map(|(_, pu)| &pu.tracked_digests))
            else {
                continue;
            };
            verified_members.insert(m.name.clone());
            member_max_mtime.insert(m.name.clone(), max_mtime);
            member_input_digests.insert(m.name.clone(), digest_tracked_map(&merged));
            verified_member_units.insert(m.name.clone(), accepted);
        }

        loop {
            let mut changed = false;
            let current_names: Vec<String> = verified_members.iter().cloned().collect();
            let mut memo = HashMap::new();
            let mut visiting = HashSet::new();
            for name in current_names {
                let closure_ok = member_deps_closure_verified(
                    &name,
                    &dest_members_map,
                    &verified_members,
                    &mut memo,
                    &mut visiting,
                );
                if !closure_ok {
                    verified_members.remove(&name);
                    verified_member_units.remove(&name);
                    member_input_digests.remove(&name);
                    changed = true;
                    continue;
                }
                let Some(trans_deps) = transitive_workspace_deps(&name, &dest_members_map) else {
                    verified_members.remove(&name);
                    verified_member_units.remove(&name);
                    member_input_digests.remove(&name);
                    changed = true;
                    continue;
                };
                let Some(units) = verified_member_units.get_mut(&name) else {
                    continue;
                };
                let before = units.len();
                units.retain(|(_, pu)| {
                    pu.dep_member_digests.len() == trans_deps.len()
                        && trans_deps.iter().all(|dep| {
                            pu.dep_member_digests
                                .get(dep)
                                .zip(member_input_digests.get(dep))
                                .is_some_and(|(want, have)| want == have)
                        })
                });
                if units.is_empty() {
                    verified_members.remove(&name);
                    verified_member_units.remove(&name);
                    member_input_digests.remove(&name);
                    member_max_mtime.remove(&name);
                    changed = true;
                } else if units.len() != before {
                    let updated_tracked: BTreeSet<String> = units
                        .iter()
                        .flat_map(|(_, pu)| pu.tracked_digests.keys().cloned())
                        .collect();
                    let recomputed_mtime = verify_cached_dest_tracked_files(
                        req.dest_project,
                        &updated_tracked,
                        &dest_sha_cache,
                        now,
                    );
                    let recomputed_merged = merge_member_tracked_digests(
                        units.iter().map(|(_, pu)| &pu.tracked_digests),
                    );
                    if let (Some(mt), Some(merged)) = (recomputed_mtime, recomputed_merged) {
                        member_max_mtime.insert(name.clone(), mt);
                        member_input_digests.insert(name.clone(), digest_tracked_map(&merged));
                    } else {
                        verified_members.remove(&name);
                        verified_member_units.remove(&name);
                        member_input_digests.remove(&name);
                        member_max_mtime.remove(&name);
                    }
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        let mut selected_units = Vec::new();
        let mut seed_stamp = SystemTime::UNIX_EPOCH;
        for m in &structural_members {
            if !verified_members.contains(&m.name) {
                continue;
            }
            if let Some(&mt) = member_max_mtime.get(&m.name)
                && mt > seed_stamp
            {
                seed_stamp = mt;
            }
            if let Some(units) = verified_member_units.remove(&m.name) {
                for (u, pu) in units {
                    selected_units.push((u, pu));
                }
            }
        }
        if selected_units.is_empty() || seed_stamp == SystemTime::UNIX_EPOCH {
            continue;
        }
        let needed = selected_units
            .iter()
            .fold(0u64, |acc, (u, _)| acc.saturating_add(u.total_bytes));
        let Ok(free) = available_space(req.slot_dir) else {
            continue;
        };
        if needed == 0 || free < req.min_free.saturating_add(needed).saturating_add(1 << 20) {
            continue;
        }
        let Ok(mut sub_staging) = pack::staging_dir(req.slot_dir) else {
            continue;
        };
        let mut donor_staged_files: BTreeMap<String, StableFileHash> = BTreeMap::new();
        let mut ok = true;
        for (unit, prov_u) in &selected_units {
            for file in &unit.files {
                let Some(want_sha) = prov_u.file_digests.get(&file.rel) else {
                    ok = false;
                    break;
                };
                if accumulated_staged_files.contains_key(&file.rel) {
                    ok = false;
                    break;
                }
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
                let Some(staged_stable) = hash_stable_isolated_file(&dst) else {
                    ok = false;
                    break;
                };
                if staged_stable.sha != *want_sha
                    || (file.align_mtime && staged_stable.mtime != seed_stamp)
                {
                    ok = false;
                    break;
                }
                donor_staged_files.insert(file.rel.clone(), staged_stable);
            }
            if !ok {
                break;
            }
        }
        let selected_tracked: BTreeSet<String> = selected_units
            .iter()
            .flat_map(|(_, pu)| pu.tracked_digests.keys().cloned())
            .collect();
        if ok {
            for rel in &selected_tracked {
                let Some(Some(cached)) = dest_sha_cache.get(rel) else {
                    ok = false;
                    break;
                };
                if let Some(prev) = accumulated_tracked.get(rel)
                    && (prev.id != cached.id
                        || prev.len != cached.len
                        || prev.mtime != cached.mtime
                        || prev.sha != cached.sha)
                {
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            if let Some(donor_fps) = stable_file_hashes_to_fps(&donor_staged_files) {
                let dirs = crate::fs_util::snapshot_owned_tree_checked(sub_staging.path(), true)
                    .map(|inv| inv.dirs)
                    .unwrap_or_default();
                if sub_staging
                    .set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                        root_id: sub_staging.dir_id(),
                        dirs,
                        files: donor_fps,
                    })
                    .is_ok()
                {
                    let _ = sub_staging.persist_owned_inventory();
                }
            }
            pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, sub_staging);
            continue;
        }
        let Some(donor_fps) = stable_file_hashes_to_fps(&donor_staged_files) else {
            pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, sub_staging);
            continue;
        };
        let sub_inv = match crate::fs_util::snapshot_owned_tree_checked(sub_staging.path(), true) {
            Ok(inv) => inv,
            Err(_) => {
                if sub_staging
                    .set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                        root_id: sub_staging.dir_id(),
                        dirs: BTreeMap::new(),
                        files: donor_fps,
                    })
                    .is_ok()
                {
                    let _ = sub_staging.persist_owned_inventory();
                }
                pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, sub_staging);
                continue;
            }
        };
        if sub_inv.files != donor_fps || sub_staging.set_owned_inventory(sub_inv).is_err() {
            if sub_staging
                .set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                    root_id: sub_staging.dir_id(),
                    dirs: BTreeMap::new(),
                    files: donor_fps,
                })
                .is_ok()
            {
                let _ = sub_staging.persist_owned_inventory();
            }
            pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, sub_staging);
            pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, ws_batch_staging);
            return None;
        }
        let _ = sub_staging.persist_owned_inventory();
        let moved = match crate::seed::publish_delta_files_strict_verified(
            sub_staging.path(),
            ws_batch_staging.path(),
            Some(&donor_fps),
            None,
            true,
        ) {
            Ok(moved) => moved,
            Err(err) => {
                pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, sub_staging);
                pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, ws_batch_staging);
                crate::fs_util::debug_log(
                    "workspace_seed",
                    format!("aborted workspace seed batch after donor merge failure: {err:#}"),
                );
                return None;
            }
        };
        pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, sub_staging);
        for rel in selected_tracked {
            if let Some(Some(cached)) = dest_sha_cache.get(&rel) {
                accumulated_tracked.insert(rel, cached.clone());
            }
        }
        for (rel, sha) in donor_staged_files {
            accumulated_staged_files.insert(rel, sha);
        }
        accumulated_fps.extend(donor_fps);
        let batch_inv =
            match crate::fs_util::snapshot_owned_tree_checked(ws_batch_staging.path(), true) {
                Ok(inv) => inv,
                Err(_) => {
                    if ws_batch_staging
                        .set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                            root_id: ws_batch_staging.dir_id(),
                            dirs: BTreeMap::new(),
                            files: accumulated_fps,
                        })
                        .is_ok()
                    {
                        let _ = ws_batch_staging.persist_owned_inventory();
                    }
                    pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, ws_batch_staging);
                    return None;
                }
            };
        if batch_inv.files != accumulated_fps
            || ws_batch_staging
                .set_owned_inventory(batch_inv.clone())
                .is_err()
        {
            if ws_batch_staging
                .set_owned_inventory(crate::fs_util::OwnedTreeInventory {
                    root_id: ws_batch_staging.dir_id(),
                    dirs: batch_inv.dirs,
                    files: accumulated_fps,
                })
                .is_ok()
            {
                let _ = ws_batch_staging.persist_owned_inventory();
            }
            pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, ws_batch_staging);
            return None;
        }
        let _ = ws_batch_staging.persist_owned_inventory();
        for (u, _) in &selected_units {
            batch_seeded_hashes.insert(u.hash.clone());
        }
        total_bytes = total_bytes.saturating_add(moved);
        #[cfg(test)]
        {
            after_donor_stage_hook(req.dest_project, ws_batch_staging.path(), donor_idx);
            donor_idx += 1;
        }
    }
    if total_bytes == 0 {
        pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, ws_batch_staging);
        return None;
    }
    #[cfg(test)]
    before_dest_publish_hook(req.dest_project);
    let mut verification = WorkspaceSeedVerification {
        seeded_bytes: total_bytes,
        now,
        baseline: dest_baseline_stable,
        lockfile: dest_lock_stable,
        tracked: accumulated_tracked,
        staged_files: accumulated_staged_files,
    };
    if !verification.revalidate_all(
        req.dest_project,
        req.dest_lock_path,
        ws_batch_staging.path(),
    ) {
        pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, ws_batch_staging);
        return None;
    }
    let moved = match crate::seed::publish_delta_files_strict_verified(
        ws_batch_staging.path(),
        req.staging,
        Some(&accumulated_fps),
        None,
        true,
    ) {
        Ok(moved) => moved,
        Err(_) => {
            pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, ws_batch_staging);
            return None;
        }
    };
    pack::cleanup_owned_staging_preserving_unknown(req.slot_dir, ws_batch_staging);
    if moved == 0 {
        return None;
    }
    req.seeded_hashes.extend(batch_seeded_hashes);
    verification.seeded_bytes = moved;
    Some(verification)
}

#[cfg(test)]
mod tests;

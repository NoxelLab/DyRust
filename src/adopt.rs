use crate::{
    display,
    fs_util::{
        canonical_path_string, is_plain, is_plain_dir, is_plain_path, now_secs, open_lock_existing,
        strip_trailing_sep, try_open_lock_exclusive,
    },
    layout, lockfile, pack, scan,
    store::{Meta, Store, slot_staging_dir},
};
use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    fs, io,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

const SKIP_DIRS: [&str; 9] = [
    ".git",
    "node_modules",
    ".hg",
    ".svn",
    ".dyrust",
    "__pycache__",
    ".venv",
    "venv",
    "target",
];

#[derive(Clone, Debug, Serialize)]
pub(crate) struct DiscoveredProject {
    #[serde(serialize_with = "crate::fs_util::serialize_path_lossy")]
    pub project: PathBuf,
    #[serde(serialize_with = "crate::fs_util::serialize_path_lossy")]
    pub target_dir: PathBuf,
    pub total_bytes: u64,
    pub adoptable_bytes: u64,
    pub packable_bytes: u64,
    pub last_modified: u64,
    pub idle_days: u64,
    pub profiles: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct ExternalTarget {
    #[serde(serialize_with = "crate::fs_util::serialize_path_lossy")]
    pub project: PathBuf,
    #[serde(serialize_with = "crate::fs_util::serialize_path_lossy")]
    pub target_dir: PathBuf,
    pub source: String,
    pub overridden_by: Option<String>,
    pub total_bytes: u64,
    pub adoptable_bytes: u64,
    pub profiles: Vec<String>,
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_basic {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_basic = false;
            }
        } else if in_literal {
            if ch == '\'' {
                in_literal = false;
            }
        } else {
            match ch {
                '"' => in_basic = true,
                '\'' => in_literal = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_string_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return (!inner.contains('\'')).then(|| inner.to_owned());
    }
    let inner = trimmed.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                'r' => out.push('\r'),
                _ => return None,
            }
        } else if ch == '"' {
            return None;
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

fn parse_config_target_dir(content: &str) -> Option<String> {
    let mut in_top = true;
    let mut in_build = false;
    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            in_top = false;
            if rest.starts_with('[') {
                in_build = false;
            } else if let Some(header) = rest.strip_suffix(']') {
                in_build = header.trim() == "build";
            } else {
                in_build = false;
            }
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if (in_build && key == "target-dir") || (in_top && key == "build.target-dir") {
            return parse_toml_string_value(val);
        }
    }
    None
}

fn find_config_target_dir(project: &Path) -> Option<(PathBuf, String)> {
    for anc in project.ancestors() {
        for name in ["config.toml", "config"] {
            let cfg_path = anc.join(".cargo").join(name);
            let Ok(meta) = cfg_path.symlink_metadata() else {
                continue;
            };
            if !is_plain_path(&cfg_path, &meta) || !meta.is_file() {
                continue;
            }
            let Ok(content) = fs::read_to_string(&cfg_path) else {
                continue;
            };
            if let Some(raw) = parse_config_target_dir(&content)
                && !raw.is_empty()
            {
                let parsed = PathBuf::from(&raw);
                let resolved = if parsed.is_absolute() {
                    parsed
                } else {
                    anc.join(parsed)
                };
                return Some((resolved, format!(".cargo/{name}")));
            }
        }
    }
    None
}

fn resolve_external_target(
    project: &Path,
    raw: &Path,
    cache: &mut HashMap<PathBuf, (u64, u64, Vec<String>)>,
) -> Option<(PathBuf, u64, u64, Vec<String>)> {
    let resolved = if raw.is_absolute() {
        raw.to_owned()
    } else {
        project.join(raw)
    };
    let clean = strip_trailing_sep(&resolved);
    if !is_plain_dir(&clean) || !layout::is_cargo_target_dir(&clean) {
        return None;
    }
    let canon = clean.canonicalize().ok()?;
    let (total, adoptable, profiles) = if let Some(hit) = cache.get(&canon) {
        hit.clone()
    } else {
        let (t, a, _, _, p) = measure_target(&canon).ok()?;
        cache.insert(canon.clone(), (t, a, p.clone()));
        (t, a, p)
    };
    Some((canon, total, adoptable, profiles))
}

fn measure_target(target: &Path) -> Result<(u64, u64, u64, u64, Vec<String>)> {
    let mut seen_total = HashSet::new();
    let mut seen_adopt = HashSet::new();
    let mut seen_pack = HashSet::new();
    let mut total = 0u64;
    let mut adoptable = 0u64;
    let mut packable = 0u64;
    let mut latest = 0u64;
    let mut profiles = Vec::new();
    let buckets = pack::discover_live_buckets(target)?;
    for (bucket, root, files_only) in &buckets {
        if bucket != pack::ROOT_BUCKET {
            profiles.push(bucket.clone());
        }
        if *files_only {
            for entry in fs::read_dir(root)? {
                let path = entry?.path();
                let meta = path.symlink_metadata()?;
                if is_plain_path(&path, &meta) && meta.is_file() {
                    if let Ok(mtime) = meta.modified()
                        && let Ok(dur) = mtime.duration_since(UNIX_EPOCH)
                    {
                        latest = latest.max(dur.as_secs());
                    }
                    if scan::identity(&path, &meta)
                        .map(|id| seen_total.insert(id))
                        .unwrap_or(false)
                    {
                        total = total.saturating_add(meta.len());
                    }
                }
            }
            continue;
        }
        let is_doc = bucket == "doc" || bucket.ends_with("/doc");
        let v2_units = if is_doc {
            HashSet::new()
        } else {
            layout::v2_packable_units(root)
        };
        let subdirs_non_empty = is_doc
            || layout::PACKABLE_SUBDIRS
                .iter()
                .any(|s| *s != "incremental" && is_plain_dir(&root.join(s)))
            || !v2_units.is_empty();
        let has_packable = subdirs_non_empty || is_plain_dir(&root.join("incremental"));
        pack::walk(root, |path, meta| {
            if !meta.is_file() {
                return Ok(());
            }
            let is_lock_file = path.parent() == Some(root.as_path())
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| layout::CARGO_LOCK_FILES.contains(&n));
            if !is_lock_file
                && let Ok(mtime) = meta.modified()
                && let Ok(dur) = mtime.duration_since(UNIX_EPOCH)
            {
                latest = latest.max(dur.as_secs());
            }
            let id = scan::identity(path, meta)?;
            if seen_total.insert(id) {
                total = total.saturating_add(meta.len());
            }
            let top = path
                .strip_prefix(root)
                .ok()
                .and_then(|rel| rel.components().next())
                .and_then(|c| c.as_os_str().to_str());
            let adopt = has_packable
                && (is_doc
                    || if subdirs_non_empty {
                        top.is_some_and(|t| layout::ADOPTABLE_SUBDIRS.contains(&t))
                    } else {
                        top == Some("incremental")
                    });
            if adopt && seen_adopt.insert(id) {
                adoptable = adoptable.saturating_add(meta.len());
            }
            let v2_pack = !is_doc
                && path
                    .strip_prefix(root)
                    .ok()
                    .is_some_and(|rel| layout::is_v2_packable_rel_path(rel, &v2_units));
            let pack = has_packable
                && (is_doc
                    || top.is_some_and(|t| layout::PACKABLE_SUBDIRS.contains(&t))
                    || v2_pack);
            if pack && seen_pack.insert(id) {
                packable = packable.saturating_add(meta.len());
            }
            Ok(())
        })?;
    }
    profiles.sort();
    Ok((total, adoptable, packable, latest, profiles))
}

#[cfg(test)]
pub(crate) fn discover(roots: &[PathBuf], max_depth: usize) -> Result<Vec<DiscoveredProject>> {
    Ok(discover_all(roots, max_depth, None)?.0)
}

#[cfg(test)]
pub(crate) fn discover_all(
    roots: &[PathBuf],
    max_depth: usize,
    env_target_dir: Option<&Path>,
) -> Result<(Vec<DiscoveredProject>, Vec<ExternalTarget>)> {
    discover_all_with_source(
        roots,
        max_depth,
        env_target_dir.map(|p| (p, "CARGO_TARGET_DIR")),
    )
}

fn discover_all_with_source(
    roots: &[PathBuf],
    max_depth: usize,
    env_target: Option<(&Path, &str)>,
) -> Result<(Vec<DiscoveredProject>, Vec<ExternalTarget>)> {
    let mut visited = HashSet::new();
    let mut found = Vec::new();
    let mut no_local_target = Vec::new();
    let now = now_secs();
    let mut pending: Vec<(PathBuf, usize)> =
        roots.iter().map(|p| (strip_trailing_sep(p), 0)).collect();
    while let Some((dir, depth)) = pending.pop() {
        let Ok(meta) = dir.symlink_metadata() else {
            continue;
        };
        if !is_plain(&meta) || !meta.is_dir() {
            continue;
        }
        let Ok(canon) = dir.canonicalize() else {
            continue;
        };
        if !visited.insert(canon.clone()) {
            continue;
        }
        let manifest = canon.join("Cargo.toml");
        let has_manifest = manifest
            .symlink_metadata()
            .is_ok_and(|m| is_plain_path(&manifest, &m) && m.is_file());
        let target = canon.join("target");
        let is_project =
            has_manifest && is_plain_dir(&target) && layout::is_cargo_target_dir(&target);
        if is_project
            && let Ok((total_bytes, adoptable_bytes, packable_bytes, last_modified, profiles)) =
                measure_target(&target)
        {
            let idle_days = if last_modified == 0 {
                0
            } else {
                now.saturating_sub(last_modified) / 86_400
            };
            found.push(DiscoveredProject {
                project: canon.clone(),
                target_dir: target,
                total_bytes,
                adoptable_bytes,
                packable_bytes,
                last_modified,
                idle_days,
                profiles,
            });
        } else if has_manifest {
            no_local_target.push(canon.clone());
        }
        if depth >= max_depth {
            continue;
        }
        let Ok(entries) = fs::read_dir(&canon) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(m) = path.symlink_metadata() else {
                continue;
            };
            if !is_plain(&m) || !m.is_dir() {
                continue;
            }
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| SKIP_DIRS.contains(&n))
            {
                continue;
            }
            pending.push((path, depth + 1));
        }
    }
    found.sort_by_key(|p| std::cmp::Reverse(p.total_bytes));

    let local_set: HashSet<PathBuf> = found.iter().map(|p| p.project.clone()).collect();
    no_local_target.sort();
    no_local_target.dedup();
    let candidate_set: HashSet<PathBuf> = no_local_target.iter().cloned().collect();
    let mut measure_cache = HashMap::new();
    let mut external = Vec::new();
    for project in &no_local_target {
        if project
            .ancestors()
            .skip(1)
            .any(|anc| local_set.contains(anc) || candidate_set.contains(anc))
        {
            continue;
        }
        let env_hit = env_target
            .filter(|(p, _)| !p.as_os_str().is_empty())
            .and_then(|(raw, src)| {
                resolve_external_target(project, raw, &mut measure_cache).map(|res| (res, src))
            });
        let cfg_hit = find_config_target_dir(project).and_then(|(raw, source)| {
            resolve_external_target(project, &raw, &mut measure_cache).map(|res| (res, source))
        });
        match (env_hit, cfg_hit) {
            (Some(((et, etot, ead, eprof), env_src)), Some(((ct, ctot, cad, cprof), source))) => {
                external.push(ExternalTarget {
                    project: project.clone(),
                    target_dir: et.clone(),
                    source: env_src.to_owned(),
                    overridden_by: None,
                    total_bytes: etot,
                    adoptable_bytes: ead,
                    profiles: eprof,
                });
                if ct != et {
                    external.push(ExternalTarget {
                        project: project.clone(),
                        target_dir: ct,
                        source,
                        overridden_by: Some(env_src.to_owned()),
                        total_bytes: ctot,
                        adoptable_bytes: cad,
                        profiles: cprof,
                    });
                }
            }
            (Some(((et, etot, ead, eprof), env_src)), None) => {
                external.push(ExternalTarget {
                    project: project.clone(),
                    target_dir: et,
                    source: env_src.to_owned(),
                    overridden_by: None,
                    total_bytes: etot,
                    adoptable_bytes: ead,
                    profiles: eprof,
                });
            }
            (None, Some(((ct, ctot, cad, cprof), source))) => {
                external.push(ExternalTarget {
                    project: project.clone(),
                    target_dir: ct,
                    source,
                    overridden_by: None,
                    total_bytes: ctot,
                    adoptable_bytes: cad,
                    profiles: cprof,
                });
            }
            (None, None) => {}
        }
    }
    external.sort_by(|a, b| {
        b.total_bytes
            .cmp(&a.total_bytes)
            .then_with(|| a.project.cmp(&b.project))
            .then_with(|| a.overridden_by.cmp(&b.overridden_by))
    });
    Ok((found, external))
}

type V2UnitSet = std::collections::BTreeSet<(String, String)>;

fn bucket_subdirs_strict(bucket: &str, root: &Path) -> Result<(Vec<String>, Option<V2UnitSet>)> {
    if bucket == "doc" || bucket.ends_with("/doc") {
        return Ok((vec![String::new()], None));
    }
    let mut subdirs: Vec<String> = layout::PACKABLE_SUBDIRS
        .iter()
        .filter(|s| **s != "incremental" && is_plain_dir(&root.join(s)))
        .map(|s| (*s).to_owned())
        .collect();
    let v2_units: V2UnitSet = layout::v2_packable_units_strict(root)?
        .into_iter()
        .collect();
    if !v2_units.is_empty() {
        subdirs.push("build".to_owned());
    }
    Ok((subdirs, Some(v2_units)))
}

#[cfg(test)]
fn remove_adopted_subdirs(buckets: &[(String, PathBuf)]) -> Result<()> {
    for (bucket, root) in buckets {
        if bucket == "doc" || bucket.ends_with("/doc") {
            if root.try_exists()? {
                pack::walk(root, |_, _| Ok(()))?;
                crate::fs_util::remove_dir_all_safe(root)?;
            }
            continue;
        }
        for sub in layout::ADOPTABLE_SUBDIRS {
            let dir = root.join(sub);
            if dir.try_exists()? {
                pack::walk(&dir, |_, _| Ok(()))?;
                crate::fs_util::remove_dir_all_safe(&dir)?;
            }
        }
    }
    Ok(())
}

pub(crate) struct CargoLocks {
    _guards: Vec<fs::File>,
}

fn lock_candidate_dirs(target: &Path) -> Result<Vec<PathBuf>> {
    let mut dirs = vec![target.to_owned()];
    for (bucket, root, files_only) in pack::discover_live_buckets(target)? {
        if !files_only
            && bucket != pack::ROOT_BUCKET
            && bucket != "doc"
            && !bucket.ends_with("/doc")
        {
            dirs.push(root);
        }
    }
    Ok(dirs)
}

fn try_lock_existing(path: &Path) -> Result<Option<Option<fs::File>>> {
    match open_lock_existing(path) {
        Ok(file) => {
            if fs2::FileExt::try_lock_exclusive(&file).is_err() {
                return Ok(None);
            }
            Ok(Some(Some(file)))
        }
        Err(err)
            if err
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            Ok(Some(None))
        }
        Err(err) => Err(err),
    }
}

fn acquire_cargo_locks(
    target: &Path,
    roots: &[PathBuf],
    include_target: bool,
) -> Result<Option<CargoLocks>> {
    let mut locks = CargoLocks {
        _guards: Vec::new(),
    };
    let mut locked_cargo_lock = HashSet::new();
    let mut checked = HashSet::new();
    let dirs = include_target
        .then_some(target)
        .into_iter()
        .chain(roots.iter().map(PathBuf::as_path));
    for dir in dirs {
        if !checked.insert(dir.to_owned()) {
            continue;
        }
        for name in layout::CARGO_LOCK_FILES {
            let lock_path = dir.join(name);
            let Some(maybe_file) = try_lock_existing(&lock_path)? else {
                return Ok(None);
            };
            if let Some(file) = maybe_file {
                locks._guards.push(file);
                if name == ".cargo-lock" {
                    locked_cargo_lock.insert(lock_path);
                }
            }
        }
    }
    for root in roots {
        let lock_path = root.join(".cargo-lock");
        if !locked_cargo_lock.insert(lock_path.clone()) {
            continue;
        }
        let Some(file) = try_open_lock_exclusive(&lock_path)? else {
            return Ok(None);
        };
        locks._guards.push(file);
    }
    Ok(Some(locks))
}

pub(crate) fn target_is_locked(target: &Path) -> Result<bool> {
    for dir in lock_candidate_dirs(target)? {
        for name in layout::CARGO_LOCK_FILES {
            let lock_path = dir.join(name);
            if !lock_path.try_exists()? {
                continue;
            }
            if try_lock_existing(&lock_path)?.is_none() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn has_any_cargo_lock_file(dir: &Path) -> bool {
    layout::CARGO_LOCK_FILES
        .iter()
        .any(|name| dir.join(name).symlink_metadata().is_ok())
}

fn tolerant_lock_candidate_dirs(target: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![target.to_owned()];
    let Ok(entries) = fs::read_dir(target) else {
        return dirs;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = path.symlink_metadata() else {
            continue;
        };
        if !is_plain_path(&path, &meta) || !meta.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if layout::is_profile_name(&name_str)
            || layout::has_cargo_marker(&path)
            || has_any_cargo_lock_file(&path)
        {
            dirs.push(path);
            continue;
        }
        if let Ok(sub_entries) = fs::read_dir(&path) {
            for sub in sub_entries.flatten() {
                let sub_path = sub.path();
                let Ok(sub_meta) = sub_path.symlink_metadata() else {
                    continue;
                };
                if is_plain_path(&sub_path, &sub_meta)
                    && sub_meta.is_dir()
                    && (layout::is_profile_name(&sub.file_name().to_string_lossy())
                        || layout::has_cargo_marker(&sub_path)
                        || has_any_cargo_lock_file(&sub_path))
                {
                    dirs.push(sub_path);
                }
            }
        }
    }
    dirs
}

fn is_skip_lock_io_error(err: &io::Error) -> bool {
    let by_kind = matches!(
        err.kind(),
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
    );
    #[cfg(windows)]
    {
        by_kind || matches!(err.raw_os_error(), Some(5 | 32 | 33))
    }
    #[cfg(not(windows))]
    {
        by_kind
    }
}

fn is_skip_lock_error(err: &anyhow::Error) -> bool {
    err.chain().any(|c| {
        c.downcast_ref::<io::Error>()
            .is_some_and(is_skip_lock_io_error)
    }) || err.to_string().contains("unsafe lock")
}

pub(crate) fn target_is_locked_tolerant(target: &Path) -> Result<bool> {
    for dir in tolerant_lock_candidate_dirs(target) {
        for name in layout::CARGO_LOCK_FILES {
            let lock_path = dir.join(name);
            let Ok(meta) = lock_path.symlink_metadata() else {
                continue;
            };
            if !is_plain_path(&lock_path, &meta) || !meta.is_file() {
                return Ok(true);
            }
            match try_lock_existing(&lock_path) {
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => return Ok(true),
            }
        }
    }
    Ok(false)
}

pub(crate) fn lock_target_for_in_place(target: &Path) -> Result<Option<CargoLocks>> {
    let mut locks = CargoLocks {
        _guards: Vec::new(),
    };
    let mut locked_cargo_lock = HashSet::new();
    let mut checked = HashSet::new();
    let mut candidate_dirs = Vec::new();
    for dir in tolerant_lock_candidate_dirs(target) {
        if !checked.insert(dir.clone()) {
            continue;
        }
        for name in layout::CARGO_LOCK_FILES {
            let lock_path = dir.join(name);
            let Ok(meta) = lock_path.symlink_metadata() else {
                continue;
            };
            if !is_plain_path(&lock_path, &meta) || !meta.is_file() {
                return Ok(None);
            }
            let maybe_file = match try_lock_existing(&lock_path) {
                Ok(Some(f)) => f,
                Ok(None) => return Ok(None),
                Err(err) if is_skip_lock_error(&err) => return Ok(None),
                Err(err) => return Err(err),
            };
            if let Some(file) = maybe_file {
                locks._guards.push(file);
                if name == ".cargo-lock" {
                    locked_cargo_lock.insert(lock_path);
                }
            }
        }
        candidate_dirs.push(dir);
    }
    for dir in candidate_dirs {
        if dir != target && dir.file_name().and_then(|s| s.to_str()) == Some("doc") {
            continue;
        }
        let lock_path = dir.join(".cargo-lock");
        if !locked_cargo_lock.insert(lock_path.clone()) {
            continue;
        }
        if let Ok(meta) = lock_path.symlink_metadata()
            && (!is_plain_path(&lock_path, &meta) || !meta.is_file())
        {
            return Ok(None);
        }
        let file = match try_open_lock_exclusive(&lock_path) {
            Ok(Some(f)) => f,
            Ok(None) => return Ok(None),
            Err(err) if is_skip_lock_error(&err) => return Ok(None),
            Err(err) => return Err(err),
        };
        locks._guards.push(file);
    }
    Ok(Some(locks))
}

fn slot_exists_readonly(project: &Path, target_dir: &Path) -> Result<bool> {
    let Ok(base) = crate::store::storage_base() else {
        return Ok(false);
    };
    let slots = base.join("managed-v1/slots");
    if !is_plain_dir(&slots) {
        return Ok(false);
    }
    let meta = Meta::new(
        project.to_owned(),
        canonical_path_string(target_dir)?,
        "default".to_owned(),
    );
    Ok(slots.join(meta.id()?).try_exists()?)
}

fn collect_pack_buckets(
    target_dir: &Path,
) -> Result<(Vec<pack::ExternalPackBucket>, Vec<PathBuf>)> {
    let live = pack::discover_live_buckets(target_dir)?;
    let mut pack_buckets = Vec::new();
    let mut lock_roots = Vec::new();
    for (bucket, root, files_only) in live {
        if files_only || bucket == pack::ROOT_BUCKET {
            continue;
        }
        let is_doc = bucket == "doc" || bucket.ends_with("/doc");
        let mut added = false;
        if !is_doc {
            let inc = root.join("incremental");
            if is_plain_dir(&inc) {
                pack_buckets.push(pack::ExternalPackBucket {
                    bucket: format!("{bucket}{}", pack::INCREMENTAL_SUFFIX),
                    root: inc,
                    subdirs: vec![String::new()],
                    v2_units: None,
                });
                added = true;
            }
        }
        let (subdirs, v2_units) = bucket_subdirs_strict(&bucket, &root)?;
        if !subdirs.is_empty() {
            pack_buckets.push(pack::ExternalPackBucket {
                bucket,
                root: root.clone(),
                subdirs,
                v2_units,
            });
            added = true;
        }
        if added && !is_doc {
            lock_roots.push(root);
        }
    }
    Ok((pack_buckets, lock_roots))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TreeSnapshot {
    dirs: std::collections::BTreeMap<PathBuf, crate::scan::Id>,
    files:
        std::collections::BTreeMap<PathBuf, (crate::scan::Id, u64, std::time::SystemTime, String)>,
}

impl TreeSnapshot {
    fn to_inventory(&self, root_id: crate::scan::Id) -> crate::fs_util::OwnedTreeInventory {
        crate::fs_util::OwnedTreeInventory {
            root_id,
            dirs: self.dirs.clone(),
            files: self.files.clone(),
        }
    }
}

fn native_rel_to_archive_utf8(rel: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(os) => {
                let s = os.to_str().with_context(|| {
                    format!("non-UTF8 archive path component in {}", rel.display())
                })?;
                anyhow::ensure!(
                    !s.is_empty() && s != "." && s != ".." && !s.contains(['\\', '/', '\0']),
                    "ambiguous archive path component in {}",
                    rel.display()
                );
                parts.push(s);
            }
            _ => anyhow::bail!("unsafe relative path component in {}", rel.display()),
        }
    }
    anyhow::ensure!(!parts.is_empty(), "empty relative archive path");
    Ok(parts.join("/"))
}

fn snapshot_tree_fingerprint(root: &Path) -> Result<TreeSnapshot> {
    let mut dirs = std::collections::BTreeMap::new();
    let mut files = std::collections::BTreeMap::new();
    pack::walk(root, |path, meta| {
        let rel = crate::fs_util::validate_native_rel_path(root, path)?;
        if meta.is_dir() {
            let id = crate::fs_util::dir_identity(path)?;
            dirs.insert(rel, id);
        } else if meta.is_file() {
            let entry = crate::fs_util::hash_stable_regular_file(path)?;
            files.insert(rel, entry);
        }
        Ok(())
    })?;
    Ok(TreeSnapshot { dirs, files })
}

fn verify_snapshot_matches_archive(
    archive: &pack::SlotArchive,
    bucket: &str,
    sub: &str,
    expected_v2_units: Option<&V2UnitSet>,
    snap: &TreeSnapshot,
) -> Result<()> {
    let Some(manifest) = archive.buckets.get(bucket) else {
        if sub.is_empty() && snap.files.is_empty() && snap.dirs.is_empty() {
            return Ok(());
        }
        anyhow::bail!("missing archived bucket `{bucket}`");
    };
    let prefix = if sub.is_empty() {
        String::new()
    } else {
        format!("{sub}/")
    };
    let mut archived_files: std::collections::BTreeMap<String, (u64, &str)> =
        std::collections::BTreeMap::new();
    for (entry_rel, entry) in &manifest.entries {
        if entry.hash.is_empty() {
            continue;
        }
        let local_rel = if prefix.is_empty() {
            entry_rel.as_str()
        } else if let Some(rest) = entry_rel.strip_prefix(&prefix) {
            rest
        } else {
            continue;
        };
        archived_files.insert(local_rel.to_owned(), (entry.size, entry.hash.as_str()));
    }
    let mut checked = 0usize;
    for (rel_path, &(_, len, _, ref sha)) in &snap.files {
        let rel = if sub == "build" {
            match native_rel_to_archive_utf8(rel_path) {
                Ok(s) => s,
                Err(_) => continue,
            }
        } else {
            native_rel_to_archive_utf8(rel_path)?
        };
        let file_name = rel.rsplit('/').next().unwrap_or(rel.as_str());
        if sub == ".fingerprint" && layout::is_run_build_script_fingerprint(file_name) {
            continue;
        }
        let in_selected_v2_unit = if sub == "build" {
            let mut parts = rel.split('/');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(pkg), Some(hash), Some(third)) => {
                    if third == ".lock" && parts.next().is_none() {
                        false
                    } else {
                        expected_v2_units
                            .is_some_and(|set| set.contains(&(pkg.to_owned(), hash.to_owned())))
                    }
                }
                _ => false,
            }
        } else {
            true
        };
        if sub == "build" && !in_selected_v2_unit {
            continue;
        }
        if let Some(&(want_size, want_hash)) = archived_files.get(&rel) {
            anyhow::ensure!(
                len == want_size && sha == want_hash,
                "archived content mismatch for {bucket}:{prefix}{rel}"
            );
            checked += 1;
        } else {
            anyhow::bail!("source file missing from archive for {bucket}:{prefix}{rel}");
        }
    }
    anyhow::ensure!(
        checked == archived_files.len(),
        "archived entry missing from source snapshot for {bucket}:{sub}"
    );
    Ok(())
}

#[cfg(test)]
type AdoptPublishHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
type AdoptMoveHook = Box<dyn FnOnce(&Path, &Path)>;

#[cfg(test)]
type AdoptTrashDeleteHook = Box<dyn FnMut(&Path, usize)>;

#[cfg(test)]
type AdoptStagingFailHook = Box<dyn FnOnce(&Path)>;

#[cfg(test)]
std::thread_local! {
    static AFTER_ADOPT_PUBLISH_HOOK: std::cell::RefCell<Option<(PathBuf, AdoptPublishHook)>> = const { std::cell::RefCell::new(None) };
    static AFTER_ADOPT_MOVE_HOOK: std::cell::RefCell<Option<(PathBuf, AdoptMoveHook)>> = const { std::cell::RefCell::new(None) };
    static BEFORE_UNARCHIVED_BUILD_SNAP_HOOK: std::cell::RefCell<Option<(PathBuf, AdoptPublishHook)>> = const { std::cell::RefCell::new(None) };
    static BEFORE_ADOPT_TRASH_DELETE_HOOK: std::cell::RefCell<Option<(PathBuf, AdoptTrashDeleteHook)>> = const { std::cell::RefCell::new(None) };
    static BEFORE_ADOPT_STAGING_FAIL_HOOK: std::cell::RefCell<Option<(PathBuf, AdoptStagingFailHook)>> = const { std::cell::RefCell::new(None) };
    static AFTER_ADOPT_FREEZE_HOOK: std::cell::RefCell<Option<(PathBuf, AdoptStagingFailHook)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn after_adopt_freeze_hook(project: &Path, staged_path: &Path) {
    let hook = AFTER_ADOPT_FREEZE_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == project);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(staged_path);
    }
}

#[cfg(test)]
fn before_unarchived_build_snap_hook(build_dir: &Path) {
    let hook = BEFORE_UNARCHIVED_BUILD_SNAP_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == build_dir);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(build_dir);
    }
}

#[cfg(test)]
fn before_adopt_trash_delete_hook(slot_path: &Path, idx: usize) {
    BEFORE_ADOPT_TRASH_DELETE_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        if let Some((want, f)) = cur.as_mut()
            && want == slot_path
        {
            f(slot_path, idx);
        }
    });
}

#[cfg(test)]
fn before_adopt_staging_fail_hook(project: &Path, staged_path: &Path) {
    let hook = BEFORE_ADOPT_STAGING_FAIL_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == project);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(staged_path);
    }
}

#[cfg(test)]
fn after_adopt_move_hook(slot_path: &Path, trash_path: &Path) {
    let hook = AFTER_ADOPT_MOVE_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == slot_path);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(slot_path, trash_path);
    }
}

#[cfg(test)]
fn after_adopt_publish_hook(slot_path: &Path) {
    let hook = AFTER_ADOPT_PUBLISH_HOOK.with(|slot| {
        let mut cur = slot.borrow_mut();
        let matches = cur.as_ref().is_some_and(|(want, _)| want == slot_path);
        if matches {
            cur.take().map(|(_, f)| f)
        } else {
            None
        }
    });
    if let Some(f) = hook {
        f(slot_path);
    }
}

fn adopt_project(
    store: &Store,
    item: &DiscoveredProject,
    min_age_days: u64,
) -> Result<(serde_json::Value, u64)> {
    let mut meta = Meta::new(
        item.project.clone(),
        canonical_path_string(&item.target_dir)?,
        "default".to_owned(),
    );
    let slot_path = store.slots.join(meta.id()?);
    if slot_path.try_exists()? {
        return Ok((
            json!({
                "action": "skip_already_managed",
                "project": item.project.to_string_lossy(),
                "bytes": item.adoptable_bytes,
            }),
            0,
        ));
    }
    let (_, initial_lock_roots) = collect_pack_buckets(&item.target_dir)?;
    let Some(mut cargo_lock) = acquire_cargo_locks(&item.target_dir, &initial_lock_roots, true)?
    else {
        return Ok((
            json!({
                "action": "skip_busy",
                "project": item.project.to_string_lossy(),
                "bytes": item.adoptable_bytes,
            }),
            0,
        ));
    };
    let locked_set: HashSet<PathBuf> = initial_lock_roots.into_iter().collect();
    let (pack_buckets, current_lock_roots) = collect_pack_buckets(&item.target_dir)?;
    let new_roots: Vec<PathBuf> = current_lock_roots
        .into_iter()
        .filter(|r| !locked_set.contains(r))
        .collect();
    if !new_roots.is_empty() {
        let Some(extra_locks) = acquire_cargo_locks(&item.target_dir, &new_roots, false)? else {
            return Ok((
                json!({
                    "action": "skip_busy",
                    "project": item.project.to_string_lossy(),
                    "bytes": item.adoptable_bytes,
                }),
                0,
            ));
        };
        cargo_lock._guards.extend(extra_locks._guards);
    }
    if pack_buckets.is_empty() {
        return Ok((
            json!({
                "action": "skip_empty",
                "project": item.project.to_string_lossy(),
                "bytes": 0,
            }),
            0,
        ));
    }
    let (_, adoptable_bytes, packable_bytes, last_modified, _) = measure_target(&item.target_dir)?;
    let idle_days = if last_modified == 0 {
        0
    } else {
        now_secs().saturating_sub(last_modified) / 86_400
    };
    if idle_days < min_age_days {
        return Ok((
            json!({
                "action": "skip_recent",
                "project": item.project.to_string_lossy(),
                "bytes": adoptable_bytes,
            }),
            0,
        ));
    }
    if !store.can_pack(packable_bytes)? {
        return Ok((
            json!({
                "action": "skip_low_space",
                "project": item.project.to_string_lossy(),
                "bytes": adoptable_bytes,
            }),
            0,
        ));
    }
    let lock_path = item.project.join("Cargo.lock");
    let (lock_hash, lock_packages) =
        lockfile::read_lock_summary(&lock_path).unwrap_or((None, Vec::new()));
    meta.last_used = if last_modified > 0 {
        last_modified
    } else {
        now_secs()
    };
    meta.builds = 1;
    meta.lock_hash = lock_hash;
    meta.lock_packages = lock_packages;
    meta.toolchain_key = if crate::metadata::any_toolchain_env_set() {
        None
    } else {
        crate::metadata::toolchain_key_from_rustc_info(&item.target_dir, false)
    };
    type ArchiveRef = (String, String, Option<V2UnitSet>);
    type CleanupTarget = (PathBuf, crate::scan::Id, TreeSnapshot, Option<ArchiveRef>);
    let mut cleanup_targets: Vec<CleanupTarget> = Vec::new();
    let mut seen_cleanup: HashSet<PathBuf> = HashSet::new();
    for item_bucket in &pack_buckets {
        for sub in &item_bucket.subdirs {
            let dir = if sub.is_empty() {
                item_bucket.root.clone()
            } else {
                item_bucket.root.join(sub)
            };
            if seen_cleanup.insert(dir.clone()) {
                let dir_id = crate::fs_util::dir_identity(&dir).with_context(|| {
                    format!(
                        "adopt {}: inspect source dir {}",
                        item.project.display(),
                        dir.display()
                    )
                })?;
                let snap = snapshot_tree_fingerprint(&dir).with_context(|| {
                    format!(
                        "adopt {}: snapshot source dir {}",
                        item.project.display(),
                        dir.display()
                    )
                })?;
                cleanup_targets.push((
                    dir,
                    dir_id,
                    snap,
                    Some((
                        item_bucket.bucket.clone(),
                        sub.clone(),
                        if sub == "build" {
                            item_bucket.v2_units.clone()
                        } else {
                            None
                        },
                    )),
                ));
            }
        }
        if item_bucket.bucket != "doc"
            && !item_bucket.bucket.ends_with("/doc")
            && !pack::is_incremental_bucket(&item_bucket.bucket)
        {
            let build_dir = item_bucket.root.join("build");
            if is_plain_dir(&build_dir) && seen_cleanup.insert(build_dir.clone()) {
                #[cfg(test)]
                before_unarchived_build_snap_hook(&build_dir);
                let expected_empty = item_bucket
                    .v2_units
                    .as_ref()
                    .is_some_and(V2UnitSet::is_empty);
                let current_v2 = layout::v2_packable_units_strict(&item_bucket.root)?;
                anyhow::ensure!(
                    !expected_empty || current_v2.is_empty(),
                    "new packable v2 build units appeared at {}",
                    build_dir.display()
                );
                let dir_id = crate::fs_util::dir_identity(&build_dir).with_context(|| {
                    format!(
                        "adopt {}: inspect source dir {}",
                        item.project.display(),
                        build_dir.display()
                    )
                })?;
                let snap = snapshot_tree_fingerprint(&build_dir).with_context(|| {
                    format!(
                        "adopt {}: snapshot source dir {}",
                        item.project.display(),
                        build_dir.display()
                    )
                })?;
                let after_v2 = layout::v2_packable_units_strict(&item_bucket.root)?;
                anyhow::ensure!(
                    !expected_empty || after_v2.is_empty(),
                    "new packable v2 build units appeared during snapshot at {}",
                    build_dir.display()
                );
                cleanup_targets.push((build_dir, dir_id, snap, None));
            }
        }
    }
    let mut staged = slot_staging_dir(&store.slots)?;
    let staged_id = staged.dir_id();
    let staged_path = staged.path().to_owned();
    let (stats, staged_archive_fp, staged_meta_fp, staged_slot_inventory) = (|| -> Result<_> {
        let (stats, created_archive_id, created_index_id) =
            pack::freeze_external_buckets(&staged_path, &store.objects, pack_buckets)?;
        #[cfg(test)]
        after_adopt_freeze_hook(&item.project, &staged_path);
        let index_fp = crate::fs_util::hash_stable_regular_file(&staged_path.join("index.json"))?;
        anyhow::ensure!(
            index_fp.0 == created_index_id,
            "staged index identity mismatch"
        );
        staged.record_owned_fingerprint("index.json", index_fp)?;
        let (archive_bytes, archive_fp) = crate::fs_util::read_and_hash_stable_regular_file(
            &staged_path.join("archive.json"),
            64 << 20,
        )?;
        anyhow::ensure!(
            archive_fp.0 == created_archive_id,
            "staged archive identity mismatch"
        );
        staged.record_owned_fingerprint("archive.json", archive_fp.clone())?;
        #[cfg(test)]
        before_adopt_staging_fail_hook(&item.project, &staged_path);
        anyhow::ensure!(
            crate::fs_util::hash_stable_regular_file(&staged_path.join("archive.json"))
                .ok()
                .as_ref()
                == Some(&archive_fp),
            "staged archive manifest changed"
        );
        let archive = pack::SlotArchive::from_bytes(&archive_bytes)?;
        for (_, _, snap, archived_ref) in &cleanup_targets {
            if let Some((bucket, sub, v2_units)) = archived_ref {
                verify_snapshot_matches_archive(&archive, bucket, sub, v2_units.as_ref(), snap)?;
            }
        }
        let meta_path = staged_path.join("meta.json");
        let created_meta_id = crate::fs_util::write_json_noclobber(&meta_path, &meta, true)?;
        let (meta_bytes, meta_fp) =
            crate::fs_util::read_and_hash_stable_regular_file(&meta_path, 64 << 20)?;
        anyhow::ensure!(
            meta_fp.0 == created_meta_id,
            "adopt metadata identity mismatch"
        );
        let persisted_meta: Meta = serde_json::from_slice(&meta_bytes)?;
        anyhow::ensure!(
            persisted_meta.id()? == meta.id()?,
            "adopt metadata id mismatch"
        );
        staged.record_owned_fingerprint("meta.json", meta_fp.clone())?;
        staged.verify_clean_for_publish()?;
        let slot_inv = staged.to_inventory();
        Ok((stats, archive_fp, meta_fp, slot_inv))
    })()
    .with_context(|| format!("adopt {}", item.project.display()))?;
    let trash_tmp = tempfile::Builder::new()
        .prefix(".dyrust-adopt-trash-")
        .tempdir_in(&item.target_dir)?;
    let trash_id = crate::fs_util::dir_identity(trash_tmp.path())
        .with_context(|| format!("adopt {}: inspect trash dir", item.project.display()))?;
    let trash_path = trash_tmp.keep();
    let mut trash_guard = crate::fs_util::EmptyDirRemoveOnDrop::new(trash_path.clone(), trash_id);
    pack::publish_directory_durable(&staged_path, &slot_path, &staged_id)
        .with_context(|| format!("adopt {}", item.project.display()))?;
    staged.disarm();
    let owner_marker = slot_path.join(crate::store::SLOT_STAGING_OWNER_FILE);
    #[cfg(test)]
    after_adopt_publish_hook(&slot_path);
    let ensure_published_slot_ok = || -> Result<()> {
        if crate::fs_util::dir_identity(&slot_path).ok().as_ref() != Some(&staged_id) {
            anyhow::bail!("published slot identity changed at {}", slot_path.display());
        }
        if crate::fs_util::hash_stable_regular_file(&slot_path.join("archive.json"))
            .ok()
            .as_ref()
            != Some(&staged_archive_fp)
        {
            anyhow::bail!(
                "published slot archive manifest changed at {}",
                slot_path.display()
            );
        }
        if crate::fs_util::hash_stable_regular_file(&slot_path.join("meta.json"))
            .ok()
            .as_ref()
            != Some(&staged_meta_fp)
        {
            anyhow::bail!("published slot metadata changed at {}", slot_path.display());
        }
        Ok(())
    };
    let ensure_trash_id = || -> Result<()> {
        if crate::fs_util::dir_identity(&trash_path).ok().as_ref() != Some(&trash_id) {
            anyhow::bail!(
                "adopt trash directory identity changed at {}",
                trash_path.display()
            );
        }
        Ok(())
    };
    let sync_res = (|| -> Result<()> {
        ensure_published_slot_ok()?;
        crate::fs_util::sync_dir_strict(&store.slots)
            .with_context(|| format!("adopt {}: sync slots dir", item.project.display()))?;
        crate::fs_util::sync_dir_ancestors_strict(&store.root)
            .with_context(|| format!("adopt {}: sync managed ancestors", item.project.display()))?;
        ensure_published_slot_ok()?;
        Ok(())
    })();
    if let Err(err) = sync_res {
        if let Err(id_err) = ensure_published_slot_ok() {
            return Err(err).with_context(|| {
                format!(
                    "rollback published slot {} skipped: {id_err:#}",
                    slot_path.display()
                )
            });
        }
        if let Err(rb_err) =
            crate::fs_util::remove_owned_tree_checked(&slot_path, &staged_slot_inventory)
        {
            return Err(err).with_context(|| {
                format!(
                    "rollback published slot {} failed: {rb_err:#}",
                    slot_path.display()
                )
            });
        }
        let _ = crate::fs_util::sync_dir(&store.slots);
        return Err(err);
    }
    ensure_published_slot_ok()
        .with_context(|| format!("adopt {} before moving originals", item.project.display()))?;
    if let Some(expected_owner) = staged_slot_inventory
        .files
        .get(Path::new(crate::store::SLOT_STAGING_OWNER_FILE))
        && crate::fs_util::hash_stable_regular_file(&owner_marker)
            .ok()
            .as_ref()
            == Some(expected_owner)
    {
        let _ = fs::remove_file(&owner_marker);
    }
    type MovedEntry = (PathBuf, PathBuf, crate::scan::Id, TreeSnapshot);
    let trash_entries_match = |moved_items: &[MovedEntry]| -> Result<()> {
        let mut expected_names: HashSet<std::ffi::OsString> = HashSet::new();
        for (_, tmp_dest, expected_id, expected_snap) in moved_items {
            if let Some(name) = tmp_dest.file_name() {
                expected_names.insert(name.to_os_string());
            }
            if crate::fs_util::dir_identity(tmp_dest).ok().as_ref() != Some(expected_id) {
                anyhow::bail!(
                    "adopt trash entry identity changed at {}",
                    tmp_dest.display()
                );
            }
            let cur_snap = snapshot_tree_fingerprint(tmp_dest)?;
            if cur_snap != *expected_snap {
                anyhow::bail!(
                    "adopt trash entry contents changed at {}",
                    tmp_dest.display()
                );
            }
        }
        for entry in fs::read_dir(&trash_path)? {
            let entry = entry?;
            if !expected_names.contains(&entry.file_name()) {
                anyhow::bail!(
                    "unexpected entry in adopt trash dir {}: {:?}",
                    trash_path.display(),
                    entry.file_name()
                );
            }
        }
        Ok(())
    };
    let mut moved: Vec<MovedEntry> = Vec::new();
    let move_res = (|| -> Result<()> {
        for (dir, expected_id, expected_snap, _) in &cleanup_targets {
            ensure_published_slot_ok()?;
            ensure_trash_id()?;
            if crate::fs_util::dir_identity(dir).ok().as_ref() != Some(expected_id) {
                anyhow::bail!("adopt source directory changed at {}", dir.display());
            }
            let cur_snap = snapshot_tree_fingerprint(dir)?;
            if cur_snap != *expected_snap {
                anyhow::bail!(
                    "adopt source directory contents changed at {}",
                    dir.display()
                );
            }
            if crate::fs_util::dir_identity(dir).ok().as_ref() != Some(expected_id) {
                anyhow::bail!("adopt source directory changed at {}", dir.display());
            }
            let dest = trash_path.join(format!("item-{}", moved.len()));
            match pack::publish_directory_checked_outcome(dir, &dest, expected_id) {
                Ok(()) => moved.push((dir.clone(), dest, *expected_id, expected_snap.clone())),
                Err(pack::CheckedMoveError::MovedVerifyFailed(err)) => {
                    moved.push((dir.clone(), dest, *expected_id, expected_snap.clone()));
                    return Err(err.into());
                }
                Err(pack::CheckedMoveError::NotMoved(err)) => return Err(err.into()),
            }
        }
        #[cfg(test)]
        after_adopt_move_hook(&slot_path, &trash_path);
        ensure_published_slot_ok()?;
        ensure_trash_id()?;
        trash_entries_match(&moved)?;
        Ok(())
    })();
    let mut rollback_moved = |moved_items: Vec<MovedEntry>| -> bool {
        let trash_ok = ensure_trash_id().is_ok();
        let mut all_restored = trash_ok;
        if trash_ok {
            for (orig, tmp_dest, expected_id, expected_snap) in moved_items.into_iter().rev() {
                if snapshot_tree_fingerprint(&tmp_dest).ok().as_ref() != Some(&expected_snap)
                    || pack::publish_directory_checked(&tmp_dest, &orig, &expected_id).is_err()
                {
                    all_restored = false;
                }
            }
        } else if !moved_items.is_empty() {
            all_restored = false;
        }
        if !all_restored || !trash_ok {
            trash_guard.disarm();
            return false;
        }
        true
    };
    if let Err(err) = move_res {
        if !rollback_moved(moved) {
            return Err(err).with_context(|| {
                format!(
                    "adopt {} (rollback incomplete; preserved at {})",
                    item.project.display(),
                    trash_path.display()
                )
            });
        }
        if ensure_published_slot_ok().is_ok() {
            let _ = crate::fs_util::remove_owned_tree_checked(&slot_path, &staged_slot_inventory);
        }
        return Err(err).with_context(|| format!("adopt {}", item.project.display()));
    }
    if ensure_published_slot_ok().is_err() || trash_entries_match(&moved).is_err() {
        let restored = rollback_moved(moved);
        if restored {
            if ensure_published_slot_ok().is_ok() {
                let _ =
                    crate::fs_util::remove_owned_tree_checked(&slot_path, &staged_slot_inventory);
            }
            anyhow::bail!(
                "published slot or trash contents changed before removing originals at {}",
                slot_path.display()
            );
        }
        anyhow::bail!(
            "published slot or trash contents changed before removing originals at {} (rollback incomplete; preserved at {})",
            slot_path.display(),
            trash_path.display()
        );
    }
    if ensure_trash_id().is_ok() {
        trash_guard.disarm();
        let mut all_removed = true;
        for (idx, (orig, tmp_dest, expected_id, expected_snap)) in moved.iter().enumerate() {
            #[cfg(test)]
            before_adopt_trash_delete_hook(&slot_path, idx);
            #[cfg(not(test))]
            let _ = idx;
            if let Err(err) = ensure_published_slot_ok() {
                if ensure_trash_id().is_ok() {
                    for (rest_orig, rest_dest, rest_id, rest_snap) in moved[idx..].iter().rev() {
                        if snapshot_tree_fingerprint(rest_dest).ok().as_ref() == Some(rest_snap) {
                            let _ = pack::publish_directory_checked(rest_dest, rest_orig, rest_id);
                        }
                    }
                }
                return Err(err).with_context(|| {
                    format!(
                        "published slot changed during trash cleanup at {}",
                        slot_path.display()
                    )
                });
            }
            ensure_trash_id()?;
            if crate::fs_util::dir_identity(tmp_dest).ok().as_ref() != Some(expected_id)
                || snapshot_tree_fingerprint(tmp_dest).ok().as_ref() != Some(expected_snap)
            {
                let _ = orig;
                anyhow::bail!(
                    "adopt trash entry changed during cleanup at {}",
                    tmp_dest.display()
                );
            }
            let inventory = expected_snap.to_inventory(*expected_id);
            if let Err(err) = crate::fs_util::remove_owned_tree_checked(tmp_dest, &inventory) {
                eprintln!("dyrust: deferred cleanup of {}: {err}", tmp_dest.display());
                all_removed = false;
            }
        }
        if all_removed
            && ensure_trash_id().is_ok()
            && let Err(err) = fs::remove_dir(&trash_path)
        {
            eprintln!(
                "dyrust: deferred cleanup of {}: {err}",
                trash_path.display()
            );
        }
    } else {
        trash_guard.disarm();
        anyhow::bail!(
            "adopt trash directory identity changed before cleanup at {}",
            trash_path.display()
        );
    }
    drop(cargo_lock);
    Ok((
        json!({
            "action": "adopt",
            "project": item.project.to_string_lossy(),
            "bytes": adoptable_bytes,
            "packed_bytes": stats.logical_bytes,
        }),
        adoptable_bytes,
    ))
}

pub(crate) fn run_scan(
    roots: Vec<PathBuf>,
    max_depth: usize,
    pack_flag: bool,
    min_age_days: u64,
    apply: bool,
    json: bool,
) -> Result<i32> {
    let search_roots = if roots.is_empty() {
        vec![std::env::current_dir()?]
    } else {
        roots
    };
    let env_target = crate::fs_util::env_cargo_target_dir_with_source();
    let (projects, external_targets) = discover_all_with_source(
        &search_roots,
        max_depth,
        env_target.as_ref().map(|(p, s)| (p.as_path(), *s)),
    )?;
    let mut actions = Vec::new();
    let mut adopted_bytes = 0u64;
    let mut errors = 0usize;

    if pack_flag {
        if apply {
            let mut store = Store::open()?;
            store.apply_default_policy();
            for item in &projects {
                if item.idle_days < min_age_days || item.adoptable_bytes == 0 {
                    continue;
                }
                match adopt_project(&store, item, min_age_days) {
                    Ok((action, bytes)) => {
                        adopted_bytes = adopted_bytes.saturating_add(bytes);
                        actions.push(action);
                    }
                    Err(err) => {
                        errors += 1;
                        actions.push(json!({
                            "action": "error",
                            "project": item.project.to_string_lossy(),
                            "bytes": 0,
                            "error": format!("{err:#}"),
                        }));
                    }
                }
            }
        } else {
            for item in &projects {
                if item.idle_days < min_age_days || item.adoptable_bytes == 0 {
                    continue;
                }
                let action = if slot_exists_readonly(&item.project, &item.target_dir)? {
                    "skip_already_managed"
                } else if target_is_locked(&item.target_dir)? {
                    "skip_busy"
                } else {
                    "adopt"
                };
                if action == "adopt" {
                    adopted_bytes = adopted_bytes.saturating_add(item.adoptable_bytes);
                }
                actions.push(json!({
                    "action": action,
                    "project": item.project.to_string_lossy(),
                    "bytes": item.adoptable_bytes,
                }));
            }
        }
    }

    let total_bytes: u64 = projects
        .iter()
        .fold(0u64, |sum, p| sum.saturating_add(p.total_bytes));
    let adoptable_bytes: u64 = projects
        .iter()
        .fold(0u64, |sum, p| sum.saturating_add(p.adoptable_bytes));
    let report = json!({
        "projects": projects,
        "external_targets": external_targets,
        "total_bytes": total_bytes,
        "adoptable_bytes": adoptable_bytes,
        "adopted_bytes": adopted_bytes,
        "applied": pack_flag && apply,
        "pack_requested": pack_flag,
        "errors": errors,
        "actions": actions,
    });
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", display::render_scan(&report));
    }
    Ok(if errors > 0 { 1 } else { 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_ignores_maven_target_and_skipped_dirs() -> Result<()> {
        let root = tempfile::tempdir()?;
        let rust_proj = root.path().join("rust-app");
        fs::create_dir_all(rust_proj.join("target/debug/deps"))?;
        fs::write(rust_proj.join("Cargo.toml"), "[package]\nname='a'\n")?;
        fs::write(
            rust_proj.join("target/debug/deps/liba.rlib"),
            vec![1u8; 2048],
        )?;
        fs::write(rust_proj.join("target/debug/rust-app"), b"binary")?;

        let java_proj = root.path().join("java-app");
        fs::create_dir_all(java_proj.join("target/classes"))?;
        fs::write(java_proj.join("pom.xml"), "<project/>")?;

        let nested_git = root.path().join(".git/hidden");
        fs::create_dir_all(nested_git.join("target/debug"))?;
        fs::write(nested_git.join("Cargo.toml"), "[package]\nname='h'\n")?;

        let found = discover(&[root.path().to_owned()], 6)?;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].project, rust_proj.canonicalize()?);
        assert_eq!(found[0].adoptable_bytes, 2048);
        assert_eq!(found[0].packable_bytes, 2048);
        assert_eq!(found[0].total_bytes, 2054);
        assert_eq!(found[0].profiles, vec!["debug"]);
        Ok(())
    }

    #[test]
    fn remove_adopted_subdirs_preserves_final_binaries() -> Result<()> {
        let root = tempfile::tempdir()?;
        let debug = root.path().join("target/debug");
        fs::create_dir_all(debug.join("deps"))?;
        fs::create_dir_all(debug.join("build"))?;
        fs::create_dir_all(debug.join(".fingerprint"))?;
        fs::create_dir_all(debug.join("incremental"))?;
        let bin = debug.join("app.exe");
        fs::write(&bin, b"exe")?;
        remove_adopted_subdirs(&[("debug".into(), debug.clone())])?;
        assert!(bin.is_file());
        assert!(!debug.join("deps").exists());
        assert!(!debug.join("build").exists());
        assert!(!debug.join(".fingerprint").exists());
        assert!(!debug.join("incremental").exists());
        Ok(())
    }

    #[test]
    fn adopt_project_records_toolchain_key_from_rustc_info() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        fs::write(target.join("debug/deps/libapp.rlib"), vec![7u8; 1024])?;
        let stdout = "rustc 1.93.0\ncommit-hash: deadbeef\n";
        let rustc_info = json!({
            "rustc_fingerprint": 1,
            "outputs": {
                "1": { "success": true, "stdout": stdout }
            }
        });
        fs::write(
            target.join(".rustc_info.json"),
            serde_json::to_vec(&rustc_info)?,
        )?;
        let found = discover(std::slice::from_ref(&proj), 4)?;
        assert_eq!(found.len(), 1);
        let (skipped, _) = adopt_project(&store, &found[0], 1)?;
        assert_eq!(skipped["action"], "skip_recent");
        let (action, _) = adopt_project(&store, &found[0], 0)?;
        assert_eq!(action["action"], "adopt");
        let inv = store.inventories()?;
        assert_eq!(inv.len(), 1);
        assert_eq!(
            inv[0].1.toolchain_key,
            if crate::metadata::any_toolchain_env_set() {
                None
            } else {
                crate::metadata::toolchain_key_from_rustc_info(&target, false)
            }
        );
        if !crate::metadata::any_toolchain_env_set() {
            assert!(inv[0].1.toolchain_key.is_some());
        }
        Ok(())
    }

    #[test]
    fn target_is_locked_checks_profile_cargo_lock_and_packable_excludes_build() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::create_dir_all(target.join("debug/build"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        fs::write(target.join("debug/deps/liba.rlib"), vec![1u8; 1024])?;
        fs::write(target.join("debug/build/out"), vec![2u8; 4096])?;
        let found = discover(std::slice::from_ref(&proj), 4)?;
        assert_eq!(found[0].adoptable_bytes, 5120);
        assert_eq!(found[0].packable_bytes, 1024);

        let lock_path = target.join("debug/.cargo-lock");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        fs2::FileExt::lock_exclusive(&file)?;
        assert!(target_is_locked(&target)?);
        drop(file);
        assert!(!target_is_locked(&target)?);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(temp.path(), target.join("linked"))?;
            assert!(target_is_locked(&target).is_err());
        }
        Ok(())
    }

    #[test]
    fn adopt_project_handles_v2_layout_and_skips_build_script_run_unit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        let ext_unit = target.join("debug/build/ext/0123456789abcdef");
        let run_unit = target.join("debug/build/ext_run/1111111111111111");
        fs::create_dir_all(ext_unit.join("out"))?;
        fs::create_dir_all(ext_unit.join("fingerprint"))?;
        fs::create_dir_all(run_unit.join("run"))?;
        fs::create_dir_all(run_unit.join("fingerprint"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        fs::write(ext_unit.join("out/libext.rlib"), vec![1u8; 1024])?;
        fs::write(ext_unit.join("fingerprint/lib-ext"), vec![2u8; 64])?;
        fs::write(ext_unit.join(".lock"), b"")?;
        fs::write(run_unit.join("run/stdout"), vec![3u8; 2048])?;
        fs::write(
            run_unit.join("fingerprint/run-build-script-build"),
            vec![4u8; 32],
        )?;
        let bin = target.join("debug/app.exe");
        fs::write(&bin, vec![5u8; 16])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].packable_bytes, 1024 + 64);
        assert_eq!(found[0].adoptable_bytes, 1024 + 64 + 2048 + 32);
        assert_eq!(found[0].total_bytes, 1024 + 64 + 2048 + 32 + 16);

        let (action, _) = adopt_project(&store, &found[0], 0)?;
        assert_eq!(action["action"], "adopt");
        assert!(bin.is_file());
        assert!(!target.join("debug/build").exists());

        let inv = store.inventories()?;
        assert_eq!(inv.len(), 1);
        let archive = pack::SlotArchive::read(&inv[0].0)?;
        let entries = &archive.buckets["debug"].entries;
        assert!(entries.contains_key("build/ext/0123456789abcdef/out/libext.rlib"));
        assert!(entries.contains_key("build/ext/0123456789abcdef/fingerprint/lib-ext"));
        assert!(!entries.contains_key("build/ext/0123456789abcdef/.lock"));
        assert!(
            !entries
                .keys()
                .any(|k| k.starts_with("build/ext_run/1111111111111111"))
        );
        Ok(())
    }

    #[test]
    fn adopt_project_splits_incremental_bucket() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::create_dir_all(target.join("debug/incremental"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        fs::write(target.join("debug/deps/liba.rlib"), vec![1u8; 512])?;
        fs::write(target.join("debug/incremental/state"), vec![2u8; 256])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].packable_bytes, 768);
        let (action, _) = adopt_project(&store, &found[0], 0)?;
        assert_eq!(action["action"], "adopt");
        assert!(!target.join("debug/incremental").exists());
        let inv = store.inventories()?;
        let archive = pack::SlotArchive::read(&inv[0].0)?;
        assert!(archive.buckets.contains_key("debug"));
        assert!(archive.buckets.contains_key("debug@incremental"));
        assert!(
            !archive.buckets["debug"]
                .entries
                .keys()
                .any(|k| k.starts_with("incremental"))
        );
        Ok(())
    }

    #[test]
    fn adopt_preserves_originals_when_slots_dir_sync_fails() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![4u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        assert_eq!(found.len(), 1);
        let slot_path = store.slots.join(
            Meta::new(
                proj.clone(),
                canonical_path_string(&target)?,
                "default".into(),
            )
            .id()?,
        );
        {
            let _guard = crate::fs_util::fail_sync_dir_on(store.slots.clone());
            assert!(adopt_project(&store, &found[0], 0).is_err());
        }
        assert!(rlib.is_file());
        assert!(!slot_path.exists());
        let (action, _) = adopt_project(&store, &found[0], 0)?;
        assert_eq!(action["action"], "adopt");
        Ok(())
    }

    #[test]
    fn adopt_preserves_originals_when_store_root_sync_fails() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![5u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        assert_eq!(found.len(), 1);
        let slot_path = store.slots.join(
            Meta::new(
                proj.clone(),
                canonical_path_string(&target)?,
                "default".into(),
            )
            .id()?,
        );
        {
            let _guard = crate::fs_util::fail_sync_dir_on(store.root.clone());
            assert!(adopt_project(&store, &found[0], 0).is_err());
        }
        assert!(rlib.is_file());
        assert!(!slot_path.exists());
        let (action, _) = adopt_project(&store, &found[0], 0)?;
        assert_eq!(action["action"], "adopt");
        Ok(())
    }

    #[test]
    fn adopt_retries_cleanly_after_storage_base_creation_sync_fails() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base_parent = temp.path().join("parent");
        fs::create_dir_all(&base_parent)?;
        let base = base_parent.join("nested/store");
        {
            let _guard = crate::fs_util::fail_sync_dir_on(base_parent.clone());
            assert!(crate::fs_util::create_dir_all_synced(&base).is_err());
        }
        assert!(!base.exists());
        assert!(!base_parent.join("nested").exists());

        crate::fs_util::create_dir_all_synced(&base)?;
        let store = Store::temp_at(base)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![6u8; 1024])?;
        let found = discover(std::slice::from_ref(&proj), 4)?;
        let slot_path = store.slots.join(
            Meta::new(
                proj.clone(),
                canonical_path_string(&target)?,
                "default".into(),
            )
            .id()?,
        );
        {
            let _guard = crate::fs_util::fail_sync_dir_on(base_parent);
            assert!(adopt_project(&store, &found[0], 0).is_err());
        }
        assert!(rlib.is_file());
        assert!(!slot_path.exists());
        let (action, _) = adopt_project(&store, &found[0], 0)?;
        assert_eq!(action["action"], "adopt");
        Ok(())
    }

    #[test]
    fn adopt_rollback_preserves_swapped_slot_dir_when_sync_fails() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![7u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let slot_path = store.slots.join(
            Meta::new(
                found[0].project.clone(),
                canonical_path_string(&found[0].target_dir)?,
                "default".into(),
            )
            .id()?,
        );
        let moved_orig = temp.path().join("orig-slot");
        let foreign = temp.path().join("foreign-slot");
        fs::create_dir(&foreign)?;
        fs::write(foreign.join("sentinel"), b"keep-foreign")?;
        let moved_orig_copy = moved_orig.clone();
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        AFTER_ADOPT_PUBLISH_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                slot_path.clone(),
                Box::new(move |sp: &Path| {
                    hooked_copy.set(true);
                    let _ = fs::rename(sp, &moved_orig_copy);
                    let _ = fs::rename(&foreign, sp);
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        assert!(hooked.get());
        assert!(rlib.is_file());
        assert_eq!(fs::read(slot_path.join("sentinel"))?, b"keep-foreign");
        assert!(moved_orig.join("archive.json").is_file());
        Ok(())
    }

    #[test]
    fn adopt_restores_originals_when_published_slot_swapped_during_move() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![9u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let slot_path = store.slots.join(
            Meta::new(
                found[0].project.clone(),
                canonical_path_string(&found[0].target_dir)?,
                "default".into(),
            )
            .id()?,
        );
        let moved_orig = temp.path().join("orig-slot-move");
        let foreign = temp.path().join("foreign-slot-move");
        fs::create_dir(&foreign)?;
        fs::write(foreign.join("sentinel"), b"keep-foreign-move")?;
        let moved_orig_copy = moved_orig.clone();
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        AFTER_ADOPT_MOVE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                slot_path.clone(),
                Box::new(move |sp: &Path, _: &Path| {
                    hooked_copy.set(true);
                    let _ = fs::rename(sp, &moved_orig_copy);
                    let _ = fs::rename(&foreign, sp);
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        assert!(hooked.get());
        assert!(rlib.is_file());
        assert_eq!(fs::read(&rlib)?, vec![9u8; 1024]);
        assert_eq!(fs::read(slot_path.join("sentinel"))?, b"keep-foreign-move");
        assert!(moved_orig.join("archive.json").is_file());
        Ok(())
    }

    #[test]
    fn adopt_ignores_newly_created_subdir_and_rejects_substituted_source_dir() -> Result<()> {
        let temp1 = tempfile::tempdir()?;
        let store1_dir = temp1.path().join("store");
        fs::create_dir_all(&store1_dir)?;
        let store1 = Store::temp_at(store1_dir)?;
        let proj1 = temp1.path().join("app");
        let target1 = proj1.join("target");
        fs::create_dir_all(target1.join("debug/deps"))?;
        fs::write(proj1.join("Cargo.toml"), "[package]\nname='app'\n")?;
        fs::write(target1.join("debug/deps/liba.rlib"), vec![1u8; 1024])?;
        let found1 = discover(std::slice::from_ref(&proj1), 4)?;
        let slot1 = store1.slots.join(
            Meta::new(
                found1[0].project.clone(),
                canonical_path_string(&found1[0].target_dir)?,
                "default".into(),
            )
            .id()?,
        );
        let new_native_file = found1[0].target_dir.join("debug/native/new.a");
        let new_native_copy = new_native_file.clone();
        let new_build_file = found1[0].target_dir.join("debug/build/new.out");
        let new_build_copy = new_build_file.clone();
        AFTER_ADOPT_PUBLISH_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                slot1,
                Box::new(move |_| {
                    if let Some(parent) = new_native_copy.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::write(&new_native_copy, b"unarchived-native");
                    if let Some(parent) = new_build_copy.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let _ = fs::write(&new_build_copy, b"unarchived-build");
                }),
            ));
        });
        let (action, _) = adopt_project(&store1, &found1[0], 0)?;
        assert_eq!(action["action"], "adopt");
        assert_eq!(fs::read(&new_native_file)?, b"unarchived-native");
        assert_eq!(fs::read(&new_build_file)?, b"unarchived-build");

        let temp2 = tempfile::tempdir()?;
        let store2_dir = temp2.path().join("store");
        fs::create_dir_all(&store2_dir)?;
        let store2 = Store::temp_at(store2_dir)?;
        let proj2 = temp2.path().join("app");
        let target2 = proj2.join("target");
        fs::create_dir_all(target2.join("debug/deps"))?;
        fs::write(proj2.join("Cargo.toml"), "[package]\nname='app'\n")?;
        fs::write(target2.join("debug/deps/liba.rlib"), vec![2u8; 1024])?;
        let found2 = discover(std::slice::from_ref(&proj2), 4)?;
        let slot2 = store2.slots.join(
            Meta::new(
                found2[0].project.clone(),
                canonical_path_string(&found2[0].target_dir)?,
                "default".into(),
            )
            .id()?,
        );
        let deps2 = found2[0].target_dir.join("debug/deps");
        let deps2_orig = temp2.path().join("deps-orig");
        let deps2_alt = temp2.path().join("deps-alt");
        fs::create_dir(&deps2_alt)?;
        fs::write(deps2_alt.join("swapped.rlib"), b"keep-swapped")?;
        let deps2_copy = deps2.clone();
        AFTER_ADOPT_PUBLISH_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                slot2,
                Box::new(move |_| {
                    let _ = fs::rename(&deps2_copy, &deps2_orig);
                    let _ = fs::rename(&deps2_alt, &deps2_copy);
                }),
            ));
        });
        assert!(adopt_project(&store2, &found2[0], 0).is_err());
        assert_eq!(fs::read(deps2.join("swapped.rlib"))?, b"keep-swapped");
        Ok(())
    }

    #[test]
    fn adopt_preserves_trash_when_late_rollback_cannot_restore_original() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![8u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let slot_path = store.slots.join(
            Meta::new(
                found[0].project.clone(),
                canonical_path_string(&found[0].target_dir)?,
                "default".into(),
            )
            .id()?,
        );
        let moved_slot = temp.path().join("moved-slot");
        let foreign_slot = temp.path().join("foreign-slot");
        fs::create_dir(&foreign_slot)?;
        let deps_blocker = found[0].target_dir.join("debug/deps");
        let kept_trash = std::rc::Rc::new(std::cell::RefCell::new(None));
        let cap = kept_trash.clone();
        AFTER_ADOPT_MOVE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                slot_path.clone(),
                Box::new(move |sp: &Path, tp: &Path| {
                    let _ = fs::rename(sp, &moved_slot);
                    let _ = fs::rename(&foreign_slot, sp);
                    let _ = fs::create_dir_all(&deps_blocker);
                    let _ = fs::write(deps_blocker.join("blocker"), b"occupied");
                    *cap.borrow_mut() = Some(tp.to_owned());
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        let tp = kept_trash.borrow_mut().take().unwrap();
        assert_eq!(fs::read(tp.join("item-0/liba.rlib"))?, vec![8u8; 1024]);
        let _ = fs::remove_dir_all(&tp);
        Ok(())
    }

    #[test]
    fn adopt_preserves_unexpected_file_in_trash_after_successful_rollback() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![5u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let slot_path = store.slots.join(
            Meta::new(
                found[0].project.clone(),
                canonical_path_string(&found[0].target_dir)?,
                "default".into(),
            )
            .id()?,
        );
        let kept_foreign = std::rc::Rc::new(std::cell::RefCell::new(None));
        let cap = kept_foreign.clone();
        AFTER_ADOPT_MOVE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                slot_path.clone(),
                Box::new(move |_: &Path, tp: &Path| {
                    let foreign = tp.join("foreign.rlib");
                    let _ = fs::write(&foreign, b"keep-foreign-trash-file");
                    *cap.borrow_mut() = Some(foreign);
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        assert_eq!(fs::read(&rlib)?, vec![5u8; 1024]);
        let foreign = kept_foreign.borrow_mut().take().unwrap();
        assert_eq!(fs::read(&foreign)?, b"keep-foreign-trash-file");
        Ok(())
    }

    #[test]
    fn adopt_rejects_same_length_preserved_mtime_overwrite_after_publish() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![0x11u8; 1024])?;
        let orig_mtime = rlib.symlink_metadata()?.modified()?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let slot_path = store.slots.join(
            Meta::new(
                found[0].project.clone(),
                canonical_path_string(&found[0].target_dir)?,
                "default".into(),
            )
            .id()?,
        );
        let rlib_copy = rlib.clone();
        AFTER_ADOPT_PUBLISH_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                slot_path.clone(),
                Box::new(move |_| {
                    if let Ok(mut f) = fs::OpenOptions::new().write(true).open(&rlib_copy) {
                        use std::io::Write as _;
                        let _ = f.write_all(&vec![0x22u8; 1024]);
                        let _ = f.set_modified(orig_mtime);
                    }
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        assert_eq!(fs::read(&rlib)?, vec![0x22u8; 1024]);
        assert!(!slot_path.exists());
        Ok(())
    }

    #[test]
    fn adopt_handles_hardlinked_files_in_bucket() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        let deps = target.join("debug/deps");
        fs::create_dir_all(&deps)?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib_a = deps.join("liba.rlib");
        let rlib_b = deps.join("libb.rlib");
        fs::write(&rlib_a, vec![0x33u8; 1024])?;
        fs::hard_link(&rlib_a, &rlib_b)?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let slot_path = store.slots.join(
            Meta::new(
                found[0].project.clone(),
                canonical_path_string(&found[0].target_dir)?,
                "default".into(),
            )
            .id()?,
        );
        let (action, _) = adopt_project(&store, &found[0], 0)?;
        assert_eq!(action["action"], "adopt");
        assert!(slot_path.join("archive.json").is_file());
        Ok(())
    }

    #[test]
    fn adopt_rejects_and_preserves_originals_when_published_archive_removed_or_replaced()
    -> Result<()> {
        for mode in ["remove_on_publish", "replace_on_publish", "remove_on_move"] {
            let temp = tempfile::tempdir()?;
            let store_dir = temp.path().join("store");
            fs::create_dir_all(&store_dir)?;
            let store = Store::temp_at(store_dir)?;
            let proj = temp.path().join("app");
            let target = proj.join("target");
            let deps = target.join("debug/deps");
            fs::create_dir_all(&deps)?;
            fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
            let rlib = deps.join("liba.rlib");
            fs::write(&rlib, vec![0x44u8; 1024])?;

            let found = discover(std::slice::from_ref(&proj), 4)?;
            let slot_path = store.slots.join(
                Meta::new(
                    found[0].project.clone(),
                    canonical_path_string(&found[0].target_dir)?,
                    "default".into(),
                )
                .id()?,
            );
            let archive_path = slot_path.join("archive.json");
            let archive_copy = archive_path.clone();
            match mode {
                "remove_on_publish" => {
                    AFTER_ADOPT_PUBLISH_HOOK.with(|slot| {
                        *slot.borrow_mut() = Some((
                            slot_path.clone(),
                            Box::new(move |_| {
                                let _ = fs::remove_file(&archive_copy);
                            }),
                        ));
                    });
                }
                "replace_on_publish" => {
                    AFTER_ADOPT_PUBLISH_HOOK.with(|slot| {
                        *slot.borrow_mut() = Some((
                            slot_path.clone(),
                            Box::new(move |_| {
                                let _ = fs::write(&archive_copy, b"{\"replaced\":true}");
                            }),
                        ));
                    });
                }
                _ => {
                    AFTER_ADOPT_MOVE_HOOK.with(|slot| {
                        *slot.borrow_mut() = Some((
                            slot_path.clone(),
                            Box::new(move |_, _| {
                                let _ = fs::remove_file(&archive_copy);
                            }),
                        ));
                    });
                }
            }
            assert!(adopt_project(&store, &found[0], 0).is_err(), "{mode}");
            assert_eq!(fs::read(&rlib)?, vec![0x44u8; 1024], "{mode}");
            if mode == "replace_on_publish" {
                assert_eq!(fs::read(&archive_path)?, b"{\"replaced\":true}", "{mode}");
            }
        }
        Ok(())
    }

    #[test]
    fn adopt_succeeds_with_empty_incremental_and_doc_alongside_deps() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::create_dir_all(target.join("debug/incremental"))?;
        fs::create_dir_all(target.join("doc"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        fs::write(target.join("debug/deps/liba.rlib"), vec![0x55u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let (action, _) = adopt_project(&store, &found[0], 0)?;
        assert_eq!(action["action"], "adopt");
        assert!(!target.join("debug/deps").exists());
        Ok(())
    }

    #[test]
    fn adopt_rejects_partial_v2_unit_omission_and_preserves_build_dir() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        let unit1 = target.join("debug/build/pkg_a/0123456789abcdef");
        let unit2 = target.join("debug/build/pkg_b/fedcba9876543210");
        fs::create_dir_all(unit1.join("out"))?;
        fs::create_dir_all(unit2.join("out"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let f1 = unit1.join("out/libpkg_a.rlib");
        let f2 = unit2.join("out/libpkg_b.rlib");
        fs::write(&f1, vec![0x61u8; 1024])?;
        fs::write(&f2, vec![0x62u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let _fail =
            layout::fail_v2_units_read_dir_on(found[0].target_dir.join("debug/build/pkg_b"));
        assert!(adopt_project(&store, &found[0], 0).is_err());
        assert_eq!(fs::read(&f1)?, vec![0x61u8; 1024]);
        assert_eq!(fs::read(&f2)?, vec![0x62u8; 1024]);
        Ok(())
    }

    #[test]
    fn adopt_rejects_v2_unit_appearing_in_initially_unpacked_build_dir() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        let deps = target.join("debug/deps");
        let build_dir = target.join("debug/build");
        fs::create_dir_all(&deps)?;
        fs::create_dir_all(&build_dir)?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = deps.join("liba.rlib");
        fs::write(&rlib, vec![0x12u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let build_hook_dir = found[0].target_dir.join("debug/build");
        let late_unit = build_hook_dir.join("pkg_late/0123456789abcdef/out");
        let late_file = late_unit.join("liblate.rlib");
        let late_file_copy = late_file.clone();
        BEFORE_UNARCHIVED_BUILD_SNAP_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                build_hook_dir,
                Box::new(move |_| {
                    let _ = fs::create_dir_all(&late_unit);
                    let _ = fs::write(&late_file_copy, b"keep-late-v2-unit");
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        assert_eq!(fs::read(&late_file)?, b"keep-late-v2-unit");
        assert_eq!(fs::read(&rlib)?, vec![0x12u8; 1024]);
        Ok(())
    }

    #[test]
    fn adopt_preserves_remaining_trash_entries_when_manifest_removed_mid_cleanup() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        let deps = target.join("debug/deps");
        let inc = target.join("debug/incremental");
        fs::create_dir_all(&deps)?;
        fs::create_dir_all(&inc)?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = deps.join("liba.rlib");
        let inc_file = inc.join("state.bin");
        fs::write(&rlib, vec![0x33u8; 1024])?;
        fs::write(&inc_file, vec![0x44u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let slot_path = store.slots.join(
            Meta::new(
                found[0].project.clone(),
                canonical_path_string(&found[0].target_dir)?,
                "default".into(),
            )
            .id()?,
        );
        let archive_path = slot_path.join("archive.json");
        let hooked = std::rc::Rc::new(std::cell::Cell::new(false));
        let hooked_copy = hooked.clone();
        BEFORE_ADOPT_TRASH_DELETE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                slot_path.clone(),
                Box::new(move |_, idx| {
                    if idx == 1 {
                        hooked_copy.set(true);
                        let _ = fs::remove_file(&archive_path);
                    }
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        assert!(hooked.get());
        assert_eq!(fs::read(&rlib)?, vec![0x33u8; 1024]);
        Ok(())
    }

    #[test]
    fn adopt_staging_failure_preserves_unexpected_file_on_drop_and_reopen() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_base = temp.path().join("store-base");
        let store = Store::open_at_base(store_base.clone())?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        let deps = target.join("debug/deps");
        fs::create_dir_all(&deps)?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = deps.join("liba.rlib");
        fs::write(&rlib, vec![0x77u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let foreign_path = std::rc::Rc::new(std::cell::RefCell::new(None));
        let fp = foreign_path.clone();
        BEFORE_ADOPT_STAGING_FAIL_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                found[0].project.clone(),
                Box::new(move |staged_path: &Path| {
                    let foreign = staged_path.join("unexpected.txt");
                    let _ = fs::write(&foreign, b"keep-staging-foreign");
                    let _ = fs::remove_file(staged_path.join("archive.json"));
                    *fp.borrow_mut() = Some(foreign);
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        let foreign = foreign_path.borrow_mut().take().unwrap();
        assert_eq!(fs::read(&foreign)?, b"keep-staging-foreign");
        drop(store);
        let _reopened = Store::open_at_base(store_base)?;
        assert_eq!(fs::read(&foreign)?, b"keep-staging-foreign");
        assert_eq!(fs::read(&rlib)?, vec![0x77u8; 1024]);
        Ok(())
    }

    #[test]
    fn adopt_rejects_preexisting_reserved_meta_in_staging_and_preserves_it() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![0x29u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let injected_meta = std::rc::Rc::new(std::cell::RefCell::new(None));
        let im = injected_meta.clone();
        BEFORE_ADOPT_STAGING_FAIL_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                found[0].project.clone(),
                Box::new(move |staged_path: &Path| {
                    let meta_path = staged_path.join("meta.json");
                    let _ = fs::write(&meta_path, b"{\"foreign\":true}");
                    *im.borrow_mut() = Some(meta_path);
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        let meta_path = injected_meta.borrow_mut().take().unwrap();
        assert_eq!(fs::read(&meta_path)?, b"{\"foreign\":true}");
        assert_eq!(fs::read(&rlib)?, vec![0x29u8; 1024]);
        Ok(())
    }

    #[test]
    fn adopt_rejects_preexisting_reserved_index_in_staging_and_preserves_it() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![0x31u8; 1024])?;
        let mut staged = slot_staging_dir(&store.slots)?;
        let index_path = staged.path().join("index.json");
        fs::write(&index_path, b"{\"foreign_index\":true}")?;
        let found = discover(std::slice::from_ref(&proj), 4)?;
        let (pack_buckets, _) = collect_pack_buckets(&found[0].target_dir)?;
        assert!(
            pack::freeze_external_buckets(staged.path(), &store.objects, pack_buckets).is_err()
        );
        staged.disarm();
        assert_eq!(fs::read(&index_path)?, b"{\"foreign_index\":true}");
        assert_eq!(fs::read(&rlib)?, vec![0x31u8; 1024]);
        Ok(())
    }

    #[test]
    fn adopt_rejects_substituted_index_after_freeze_and_preserves_it() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_base = temp.path().join("store-base");
        let store = Store::open_at_base(store_base.clone())?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![0x32u8; 1024])?;
        let found = discover(std::slice::from_ref(&proj), 4)?;
        let sub_path = std::rc::Rc::new(std::cell::RefCell::new(None));
        let sub_path_copy = sub_path.clone();
        let replacement = temp.path().join("foreign-index.json");
        fs::write(&replacement, b"{\"substituted_index\":true}")?;
        AFTER_ADOPT_FREEZE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                found[0].project.clone(),
                Box::new(move |staged_path: &Path| {
                    let idx = staged_path.join("index.json");
                    let _ = fs::rename(&replacement, &idx);
                    *sub_path_copy.borrow_mut() = Some(idx);
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        let substituted_index = sub_path.borrow().clone().unwrap();
        assert_eq!(
            fs::read(&substituted_index)?,
            b"{\"substituted_index\":true}"
        );
        drop(store);
        let _reopened = Store::open_at_base(store_base)?;
        assert_eq!(
            fs::read(&substituted_index)?,
            b"{\"substituted_index\":true}"
        );
        assert_eq!(fs::read(&rlib)?, vec![0x32u8; 1024]);
        Ok(())
    }

    #[test]
    fn adopt_rolls_back_moved_dir_on_post_move_verify_failure() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        let deps = target.join("debug/deps");
        fs::create_dir_all(&deps)?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = deps.join("liba.rlib");
        fs::write(&rlib, vec![0x66u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let target_canon = found[0].target_dir.clone();
        let target_copy = target_canon.clone();
        let slot_path = store.slots.join(
            Meta::new(
                found[0].project.clone(),
                canonical_path_string(&target_canon)?,
                "default".into(),
            )
            .id()?,
        );
        AFTER_ADOPT_PUBLISH_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                slot_path,
                Box::new(move |_| {
                    if let Ok(entries) = fs::read_dir(&target_copy) {
                        for entry in entries.flatten() {
                            if entry
                                .file_name()
                                .to_str()
                                .is_some_and(|s| s.starts_with(".dyrust-adopt-trash-"))
                            {
                                pack::set_fail_post_move_verify_on(entry.path().join("item-0"));
                                break;
                            }
                        }
                    }
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        assert_eq!(fs::read(&rlib)?, vec![0x66u8; 1024]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn scan_report_serializes_non_utf8_project_paths() -> Result<()> {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bad = PathBuf::from(OsStr::from_bytes(b"/tmp/proj-\xff"));
        let item = DiscoveredProject {
            project: bad.clone(),
            target_dir: bad.join("target"),
            total_bytes: 1,
            adoptable_bytes: 1,
            packable_bytes: 1,
            last_modified: 0,
            idle_days: 0,
            profiles: vec!["debug".into()],
        };
        let val = serde_json::to_value(&item)?;
        assert!(val["project"].is_string());
        assert!(val["target_dir"].is_string());
        Ok(())
    }

    #[test]
    fn adopt_rejects_and_preserves_new_file_created_inside_archived_subdir() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let orig_rlib = target.join("debug/deps/liba.rlib");
        fs::write(&orig_rlib, vec![4u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let slot_path = store.slots.join(
            Meta::new(
                found[0].project.clone(),
                canonical_path_string(&found[0].target_dir)?,
                "default".into(),
            )
            .id()?,
        );
        let new_rlib = found[0].target_dir.join("debug/deps/new.rlib");
        let new_rlib_copy = new_rlib.clone();
        AFTER_ADOPT_PUBLISH_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                slot_path,
                Box::new(move |_| {
                    let _ = fs::write(&new_rlib_copy, b"unarchived-inside-deps");
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        assert_eq!(fs::read(&orig_rlib)?, vec![4u8; 1024]);
        assert_eq!(fs::read(&new_rlib)?, b"unarchived-inside-deps");
        Ok(())
    }

    #[test]
    fn adopt_preserves_substituted_trash_entry_on_rollback_and_cleanup() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let store_dir = temp.path().join("store");
        fs::create_dir_all(&store_dir)?;
        let store = Store::temp_at(store_dir)?;
        let proj = temp.path().join("app");
        let target = proj.join("target");
        fs::create_dir_all(target.join("debug/deps"))?;
        fs::write(proj.join("Cargo.toml"), "[package]\nname='app'\n")?;
        let rlib = target.join("debug/deps/liba.rlib");
        fs::write(&rlib, vec![5u8; 1024])?;

        let found = discover(std::slice::from_ref(&proj), 4)?;
        let slot_path = store.slots.join(
            Meta::new(
                found[0].project.clone(),
                canonical_path_string(&found[0].target_dir)?,
                "default".into(),
            )
            .id()?,
        );
        let moved_item = temp.path().join("moved-item-0");
        let alt_item = temp.path().join("alt-item-0");
        fs::create_dir(&alt_item)?;
        fs::write(alt_item.join("foreign.rlib"), b"keep-foreign-trash-item")?;
        let kept_trash = std::rc::Rc::new(std::cell::RefCell::new(None));
        let cap = kept_trash.clone();
        let moved_item_copy = moved_item.clone();
        AFTER_ADOPT_MOVE_HOOK.with(|slot| {
            *slot.borrow_mut() = Some((
                slot_path,
                Box::new(move |_, tp: &Path| {
                    let item0 = tp.join("item-0");
                    let _ = fs::rename(&item0, &moved_item_copy);
                    let _ = fs::rename(&alt_item, &item0);
                    *cap.borrow_mut() = Some(tp.to_owned());
                }),
            ));
        });
        assert!(adopt_project(&store, &found[0], 0).is_err());
        assert!(!found[0].target_dir.join("debug/deps/foreign.rlib").exists());
        let tp = kept_trash.borrow_mut().take().unwrap();
        assert_eq!(
            fs::read(tp.join("item-0/foreign.rlib"))?,
            b"keep-foreign-trash-item"
        );
        assert_eq!(fs::read(moved_item.join("liba.rlib"))?, vec![5u8; 1024]);
        let _ = fs::remove_dir_all(&tp);
        Ok(())
    }

    #[test]
    fn parse_config_target_dir_handles_sections_quotes_and_comments() {
        let cfg = r#"
[env]
target-dir = "wrong"

[build] # inline comment
target-dir = 'D:\rust\custom # target' # trailing comment
"#;
        assert_eq!(
            parse_config_target_dir(cfg).as_deref(),
            Some(r"D:\rust\custom # target")
        );

        let top_dotted = r#"build.target-dir = "C:\\out\\target" # ok"#;
        assert_eq!(
            parse_config_target_dir(top_dotted).as_deref(),
            Some(r"C:\out\target")
        );

        let other_only = r#"
[[bin]]
name = "app"
target-dir = "nope"
"#;
        assert_eq!(parse_config_target_dir(other_only), None);
    }

    #[test]
    fn discover_all_reports_external_targets_and_dedups_members() -> Result<()> {
        let root = tempfile::tempdir()?;
        let ws = root.path().join("ws");
        let member = ws.join("crates/core");
        let cfg_target = root.path().join("cfg-target");
        let env_target = root.path().join("env-target");
        fs::create_dir_all(ws.join(".cargo"))?;
        fs::create_dir_all(&member)?;
        fs::create_dir_all(cfg_target.join("debug/deps"))?;
        fs::create_dir_all(env_target.join("release/deps"))?;

        fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = ['crates/core']\n",
        )?;
        fs::write(
            member.join("Cargo.toml"),
            "[package]\nname = 'core'\nversion = '0.1.0'\n",
        )?;
        fs::write(
            ws.join(".cargo/config.toml"),
            format!("[build]\ntarget-dir = '{}'\n", cfg_target.to_string_lossy()),
        )?;
        fs::write(cfg_target.join("debug/deps/liba.rlib"), vec![1u8; 1024])?;
        fs::write(env_target.join("release/deps/libb.rlib"), vec![2u8; 2048])?;

        let (local, external) = discover_all(std::slice::from_ref(&ws), 4, Some(&env_target))?;
        assert!(local.is_empty());
        assert_eq!(external.len(), 2);

        let ws_canon = ws.canonicalize()?;
        assert_eq!(external[0].project, ws_canon);
        assert_eq!(external[0].target_dir, env_target.canonicalize()?);
        assert_eq!(external[0].source, "CARGO_TARGET_DIR");
        assert_eq!(external[0].overridden_by, None);
        assert_eq!(external[0].total_bytes, 2048);

        assert_eq!(external[1].project, ws_canon);
        assert_eq!(external[1].target_dir, cfg_target.canonicalize()?);
        assert_eq!(external[1].source, ".cargo/config.toml");
        assert_eq!(
            external[1].overridden_by.as_deref(),
            Some("CARGO_TARGET_DIR")
        );
        assert_eq!(external[1].total_bytes, 1024);

        let (_, same_dedup) = discover_all(&[ws], 4, Some(&cfg_target))?;
        assert_eq!(same_dedup.len(), 1);
        assert_eq!(same_dedup[0].source, "CARGO_TARGET_DIR");
        assert_eq!(same_dedup[0].overridden_by, None);
        Ok(())
    }

    #[test]
    fn tolerant_lock_helpers_treat_non_plain_cargo_lock_as_busy_without_error() -> Result<()> {
        let root = tempfile::tempdir()?;
        let target_dir = root.path().join("target_dir");
        fs::create_dir_all(target_dir.join(".cargo-lock"))?;
        assert!(target_is_locked_tolerant(&target_dir)?);
        assert!(lock_target_for_in_place(&target_dir)?.is_none());

        #[cfg(unix)]
        {
            let target_sym = root.path().join("target_sym");
            let real_lock = root.path().join("real.lock");
            fs::create_dir_all(&target_sym)?;
            fs::write(&real_lock, b"")?;
            std::os::unix::fs::symlink(&real_lock, target_sym.join(".cargo-lock"))?;
            assert!(target_is_locked_tolerant(&target_sym)?);
            assert!(lock_target_for_in_place(&target_sym)?.is_none());
        }
        Ok(())
    }

    #[test]
    fn tolerant_lock_helpers_detect_custom_profile_cargo_artifact_locks() -> Result<()> {
        let root = tempfile::tempdir()?;
        let target = root.path().join("target");
        for rel in ["custom-dist", "x86_64-unknown-linux-gnu/custom-dist"] {
            let profile_dir = target.join(rel);
            fs::create_dir_all(&profile_dir)?;
            let lock_path = profile_dir.join(".cargo-artifact-lock");
            let guard = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&lock_path)?;
            fs2::FileExt::lock_exclusive(&guard)?;
            assert!(target_is_locked_tolerant(&target)?, "{rel}");
            assert!(lock_target_for_in_place(&target)?.is_none(), "{rel}");
            drop(guard);
            assert!(!target_is_locked_tolerant(&target)?, "{rel}");
            let acquired = lock_target_for_in_place(&target)?;
            assert!(acquired.is_some(), "{rel}");
            drop(acquired);
            fs::remove_file(&lock_path)?;
        }
        Ok(())
    }

    #[test]
    fn parse_config_target_dir_handles_boundaries_and_malformed_toml() {
        assert_eq!(parse_config_target_dir(""), None);
        assert_eq!(
            parse_config_target_dir("[build]\r\ntarget-dir = \"out\"\r\n").as_deref(),
            Some("out")
        );
        assert_eq!(
            parse_config_target_dir(
                "[build]\njobs = 4\n[target.x86_64-unknown-linux-gnu]\ntarget-dir = \"wrong\"\n"
            ),
            None
        );
        assert_eq!(
            parse_config_target_dir("[env]\nbuild.target-dir = \"wrong\"\n"),
            None
        );
        assert_eq!(
            parse_config_target_dir("[build\ntarget-dir = \"wrong\"\n"),
            None
        );
        assert_eq!(
            parse_config_target_dir("[build]\ntarget-dir = \"a # b\" # comment\n").as_deref(),
            Some("a # b")
        );
        assert_eq!(
            parse_config_target_dir(
                r#"[build]
target-dir = "q\"s\\n\n\t\r"
"#
            )
            .as_deref(),
            Some("q\"s\\n\n\t\r")
        );
        for bad in [
            "[build]\ntarget-dir = \"bad\\q\"",
            "[build]\ntarget-dir = \"a\"b\"",
            "[build]\ntarget-dir = \"abc\\",
            "[build]\ntarget-dir = 'a'b'",
            "[build]\ntarget-dir = \"abc",
            "[build]\ntarget-dir = 'abc",
        ] {
            assert_eq!(parse_config_target_dir(bad), None, "{bad:?}");
        }
        assert_eq!(
            parse_config_target_dir("[build]\ntarget-dir = \"\"").as_deref(),
            Some("")
        );
        assert_eq!(
            parse_config_target_dir("[build]\ntarget-dir = ''").as_deref(),
            Some("")
        );
    }
}

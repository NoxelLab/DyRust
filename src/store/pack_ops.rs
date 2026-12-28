use super::*;

pub(super) fn spawn_self_detached(args: &[&str]) -> Result<u32> {
    let exe = std::env::current_exe()?;
    ensure_regular(&exe)?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args);
    spawn_detached(&mut cmd)
}

pub(crate) fn prune_candidates_detached(
    root: &Path,
    objects: &Path,
    gc_lock: &Path,
    store_lock: &Path,
    slot: &Path,
    mut candidates: HashSet<String>,
) {
    if candidates.is_empty() {
        return;
    }
    let Ok(Some(_gc)) = try_open_lock_exclusive(gc_lock) else {
        return;
    };
    let Ok(Some(_store)) = try_open_lock_exclusive(store_lock) else {
        return;
    };
    let archive_path = slot.join("archive.json");
    match archive_path.try_exists() {
        Ok(true) => {
            let Ok(archive) = SlotArchive::read(slot) else {
                return;
            };
            for hash in archive.all_hashes() {
                candidates.remove(&hash);
            }
        }
        Ok(false) => {}
        Err(_) => return,
    }
    let slots_dir = root.join("slots");
    let Ok(entries) = fs::read_dir(&slots_dir) else {
        return;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            return;
        };
        let other = entry.path();
        if other == slot {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return;
        };
        if !valid_key(name_str) && !name_str.starts_with(SLOT_STAGING) {
            continue;
        }
        let other_archive = other.join("archive.json");
        match other_archive.try_exists() {
            Ok(true) => {
                let Ok(archive) = SlotArchive::read(&other) else {
                    return;
                };
                for hash in archive.all_hashes() {
                    candidates.remove(&hash);
                }
            }
            Ok(false) => {}
            Err(_) => return,
        }
    }
    let Ok(pool) = PoolIndex::load(root) else {
        return;
    };
    for hash in pool.all_hashes() {
        candidates.remove(&hash);
    }
    let mut to_remove: Vec<PathBuf> = candidates
        .into_iter()
        .filter(|hash| valid_key(hash))
        .map(|hash| objects.join(hash))
        .collect();
    let _ = pack::parallel(&mut to_remove, pack::jobs(), |path| {
        if ensure_regular(path).is_ok() {
            let _ = fs::remove_file(path);
        }
        Ok(())
    });
}

pub(super) fn canonical_target_if_plain(raw: &str) -> Option<PathBuf> {
    let path = PathBuf::from(raw);
    if !path.is_absolute() || !is_plain_dir(&path) {
        return None;
    }
    path.canonicalize().ok()
}

pub(super) fn collect_safe_final_target_dirs<'a>(
    store_root: &Path,
    candidates: impl IntoIterator<Item = (&'a Path, &'a Meta, bool)>,
    busy_targets: &HashSet<PathBuf>,
    min_age_days: u64,
    only_slot: Option<&str>,
) -> Vec<PathBuf> {
    let store_canon = store_root
        .canonicalize()
        .unwrap_or_else(|_| store_root.to_owned());
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (slot_path, meta, orphaned) in candidates {
        if orphaned {
            continue;
        }
        if let Some(only) = only_slot
            && slot_path.file_name().and_then(|s| s.to_str()) != Some(only)
        {
            continue;
        }
        if !meta.expired(Some(min_age_days)) {
            continue;
        }
        let Some(td_canon) = canonical_target_if_plain(&meta.target_dir) else {
            continue;
        };
        if td_canon.starts_with(&store_canon)
            || store_canon.starts_with(&td_canon)
            || busy_targets.contains(&td_canon)
            || !layout::is_cargo_target_dir(&td_canon)
            || adopt::target_is_locked_tolerant(&td_canon).unwrap_or(true)
        {
            continue;
        }
        if seen.insert(td_canon.clone()) {
            out.push(PathBuf::from(&meta.target_dir));
        }
    }
    out
}

pub(crate) fn spawn_background_slot_pack(slot_id: &str, in_place: bool) -> Result<u32> {
    let mut args = vec![
        "pack",
        "--apply",
        "--if-enabled",
        "--background-worker",
        "--min-age-days",
        "0",
    ];
    if in_place {
        args.push("--in-place");
        args.push("--include-target");
    } else {
        args.push("--archive");
    }
    args.push("--slot-id");
    args.push(slot_id);
    spawn_self_detached(&args)
}

pub(crate) fn spawn_background_maintain(protect_slot: Option<&str>) -> Result<u32> {
    let mut args = vec!["prune", "--apply", "--if-enabled", "--background-worker"];
    if let Some(id) = protect_slot {
        args.push("--protect-slot");
        args.push(id);
    }
    spawn_self_detached(&args)
}

pub(super) fn can_pack_at(root: &Path, host_volume: Option<&Path>, size: u64) -> Result<bool> {
    let host = host_volume
        .map(available_space)
        .transpose()?
        .unwrap_or(u64::MAX);
    Ok(available_space(root)?.min(host) >= estimated_pack_bytes(size))
}

pub(super) struct PackUnlockedOpts<'a> {
    pub(super) gc_lock_path: &'a Path,
    pub(super) min_age_days: u64,
    pub(super) cold_only: bool,
    pub(super) in_place: bool,
    pub(super) in_place_fast: bool,
    pub(super) include_target: bool,
    pub(super) include_cargo_home: bool,
    pub(super) only_slot: Option<&'a str>,
    pub(super) skip_slot: Option<&'a str>,
    pub(super) host_volume_override: Option<PathBuf>,
    pub(super) pool_max_size_override: Option<u64>,
    pub(super) require_enabled: bool,
    pub(super) yield_on_demand: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ResolvedPackMode {
    pub(super) cold_only: bool,
    pub(super) in_place: bool,
    pub(super) in_place_fast: bool,
    pub(super) include_target: bool,
    pub(super) include_cargo_home: bool,
}

pub(super) fn resolve_pack_mode(
    root: &Path,
    archive: bool,
    cold_only: bool,
    in_place: bool,
    in_place_fast: bool,
    include_target: bool,
) -> ResolvedPackMode {
    if archive {
        ResolvedPackMode {
            cold_only: false,
            in_place: false,
            in_place_fast: false,
            include_target: false,
            include_cargo_home: false,
        }
    } else if cold_only {
        ResolvedPackMode {
            cold_only: true,
            in_place: false,
            in_place_fast: false,
            include_target: false,
            include_cargo_home: false,
        }
    } else if in_place {
        ResolvedPackMode {
            cold_only: false,
            in_place: true,
            in_place_fast,
            include_target,
            include_cargo_home: false,
        }
    } else if os_compress::detect_backend(root).is_supported() {
        ResolvedPackMode {
            cold_only: false,
            in_place: true,
            in_place_fast: false,
            include_target: true,
            include_cargo_home: true,
        }
    } else {
        ResolvedPackMode {
            cold_only: false,
            in_place: false,
            in_place_fast: false,
            include_target: false,
            include_cargo_home: false,
        }
    }
}

pub(super) struct PackApplyOpts<'a> {
    pub(super) min_age_days: u64,
    pub(super) archive: bool,
    pub(super) cold_only: bool,
    pub(super) in_place: bool,
    pub(super) in_place_fast: bool,
    pub(super) include_target: bool,
    pub(super) only_slot: Option<&'a str>,
    pub(super) require_enabled: bool,
    pub(super) yield_on_demand: bool,
}

pub(super) struct FinalTargetCompressCtx<'a> {
    pub(super) td: &'a Path,
    pub(super) in_place_fast: bool,
    pub(super) min_age_days: u64,
    pub(super) protected: Option<&'a Path>,
    pub(super) skip_slot: Option<&'a str>,
    pub(super) yield_on_demand: bool,
}

pub(super) fn lock_and_compress_final_target(
    ctx: FinalTargetCompressCtx<'_>,
    fetch_inventories: impl FnOnce() -> Result<Option<Vec<(PathBuf, Meta)>>>,
) -> Result<Option<Value>> {
    if !is_plain_dir(ctx.td) {
        return Ok(None);
    }
    let Some(_cargo_locks) = adopt::lock_target_for_in_place(ctx.td)? else {
        return Ok(None);
    };
    let Some(td_canon) = canonical_target_if_plain(&ctx.td.to_string_lossy()) else {
        return Ok(None);
    };
    let Some(latest) = fetch_inventories()? else {
        return Ok(None);
    };
    let mut matching_slots = Vec::new();
    for (p, m) in latest {
        if canonical_target_if_plain(&m.target_dir).as_ref() != Some(&td_canon) {
            continue;
        }
        let slot_name = p.file_name().and_then(|s| s.to_str());
        if m.running
            || is_lock_held(&p.join("lease.lock"))
            || Some(p.as_path()) == ctx.protected
            || (ctx.skip_slot.is_some() && slot_name == ctx.skip_slot)
            || (ctx.min_age_days > 0
                && !project_missing(&m.project)
                && !m.expired(Some(ctx.min_age_days)))
        {
            return Ok(None);
        }
        matching_slots.push(p);
    }
    let mut lease_guards = Vec::with_capacity(matching_slots.len());
    let mut locked_slots = Vec::with_capacity(matching_slots.len());
    let mut extra_targets = Vec::new();
    for slot_path in matching_slots {
        if ctx.yield_on_demand && slot_yield_requested(&slot_path) {
            return Ok(Some(json!({
                "action": "yield_to_foreground",
                "scope": "target",
                "path": ctx.td.to_string_lossy(),
            })));
        }
        let guard = match try_open_lock_exclusive(&slot_path.join("lease.lock")) {
            Ok(Some(g)) => g,
            Ok(None) => return Ok(None),
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        };
        if is_slot_quarantined(&slot_path) {
            return Ok(None);
        }
        let Ok(cur) = read_json::<Meta>(&slot_path.join("meta.json")) else {
            return Ok(None);
        };
        let age_ok = ctx.min_age_days == 0
            || project_missing(&cur.project)
            || cur.expired(Some(ctx.min_age_days));
        if cur.running
            || canonical_target_if_plain(&cur.target_dir).as_ref() != Some(&td_canon)
            || !age_ok
        {
            return Ok(None);
        }
        let slot_target = slot_path.join("target");
        if is_plain_dir(&slot_target) {
            extra_targets.push(slot_target);
        }
        locked_slots.push(slot_path);
        lease_guards.push(guard);
    }
    let td_backend = os_compress::detect_backend_with_mode(ctx.td, ctx.in_place_fast);
    let should_stop =
        || ctx.yield_on_demand && locked_slots.iter().any(|p| slot_yield_requested(p));
    if !td_backend.is_supported() {
        drop(lease_guards);
        drop(_cargo_locks);
        let Some(bytes) = os_compress::tree_logical_bytes_interruptible(ctx.td, &should_stop)
        else {
            return Ok(Some(json!({
                "action": "yield_to_foreground",
                "scope": "target",
                "path": ctx.td.to_string_lossy(),
            })));
        };
        if bytes == 0 {
            return Ok(None);
        }
        return Ok(Some(json!({
            "action": "skip_unsupported_in_place",
            "scope": "target",
            "path": ctx.td.to_string_lossy(),
            "bytes": bytes,
        })));
    }
    let extra_refs: Vec<&Path> = extra_targets.iter().map(PathBuf::as_path).collect();
    let st = os_compress::compress_tree_in_place_filtered_interruptible(
        ctx.td,
        &extra_refs,
        td_backend,
        |_| false,
        &should_stop,
    )?;
    drop(lease_guards);
    drop(_cargo_locks);
    if st.yielded {
        return Ok(Some(json!({
            "action": "yield_to_foreground",
            "scope": "target",
            "path": ctx.td.to_string_lossy(),
        })));
    }
    if st.files_scanned == 0 && st.before_logical_bytes == 0 {
        return Ok(None);
    }
    Ok(Some(json!({
        "action": "compress_in_place",
        "scope": "target",
        "path": ctx.td.to_string_lossy(),
        "bytes": st.before_logical_bytes,
        "disk_before_bytes": st.before_disk_bytes,
        "disk_after_bytes": st.after_disk_bytes,
        "files_compressed": st.files_compressed,
    })))
}

pub(super) fn compress_shared_slots_in_place(
    root: &Path,
    candidate_slots: &[PathBuf],
    primary_slots: &HashSet<PathBuf>,
    backend: os_compress::CompressionBackend,
    yield_on_demand: bool,
) -> Result<Option<Value>> {
    if !backend.is_supported() || primary_slots.is_empty() || candidate_slots.len() < 2 {
        return Ok(None);
    }
    let mut lease_guards = Vec::with_capacity(candidate_slots.len());
    let mut locked_slots = Vec::with_capacity(candidate_slots.len());
    let mut primary_roots = Vec::new();
    let mut witness_roots = Vec::new();
    for slot_path in candidate_slots {
        if !is_plain_dir(slot_path) {
            continue;
        }
        if yield_on_demand && slot_yield_requested(slot_path) {
            drop(lease_guards);
            return Ok(Some(json!({
                "action": "yield_to_foreground",
                "scope": "shared",
                "path": root.join("slots").to_string_lossy(),
            })));
        }
        let guard = match try_open_lock_exclusive(&slot_path.join("lease.lock")) {
            Ok(Some(g)) => g,
            Ok(None) => continue,
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        };
        if is_slot_quarantined(slot_path) {
            continue;
        }
        let Ok(cur) = read_json::<Meta>(&slot_path.join("meta.json")) else {
            continue;
        };
        if cur.running {
            continue;
        }
        let target = slot_path.join("target");
        if !is_plain_dir(&target) {
            continue;
        }
        if primary_slots.contains(slot_path) {
            primary_roots.push(target);
        } else {
            witness_roots.push(target);
        }
        locked_slots.push(slot_path.clone());
        lease_guards.push(guard);
    }
    if primary_roots.is_empty() || primary_roots.len() + witness_roots.len() < 2 {
        return Ok(None);
    }
    let primary_refs: Vec<&Path> = primary_roots.iter().map(PathBuf::as_path).collect();
    let witness_refs: Vec<&Path> = witness_roots.iter().map(PathBuf::as_path).collect();
    let should_stop = || yield_on_demand && locked_slots.iter().any(|p| slot_yield_requested(p));
    let st = os_compress::compress_shared_trees_in_place_interruptible(
        &primary_refs,
        &witness_refs,
        backend,
        &should_stop,
    )?;
    drop(lease_guards);
    if st.yielded {
        return Ok(Some(json!({
            "action": "yield_to_foreground",
            "scope": "shared",
            "path": root.join("slots").to_string_lossy(),
        })));
    }
    if st.files_compressed == 0 {
        return Ok(None);
    }
    Ok(Some(json!({
        "action": "compress_in_place",
        "scope": "shared",
        "path": root.join("slots").to_string_lossy(),
        "bytes": st.before_disk_bytes,
        "disk_before_bytes": st.before_disk_bytes,
        "disk_after_bytes": st.after_disk_bytes,
        "files_compressed": st.files_compressed,
    })))
}

pub(super) struct PackUnlockedOutcome {
    pub(super) plans: Vec<Value>,
    pub(super) harvested: bool,
    pub(super) yielded: bool,
}

struct SlotPackLoopCtx<'a> {
    root: &'a Path,
    objects: &'a Path,
    host_volume: Option<&'a Path>,
    in_place_backend: os_compress::CompressionBackend,
    opts: &'a PackUnlockedOpts<'a>,
}

struct SlotPackLoopState {
    plans: Vec<Value>,
    replaced_by_slot: Vec<(PathBuf, HashSet<String>)>,
    shared_primary_slots: HashSet<PathBuf>,
    yielded_slots: HashSet<PathBuf>,
    yielded_targets: HashSet<PathBuf>,
    harvested: bool,
}

fn persist_meta_logged(meta_path: &Path, meta: &Meta) {
    if let Err(err) = write_json(meta_path, meta) {
        crate::fs_util::debug_log(
            "pack",
            format!("failed to update {}: {err:#}", meta_path.display()),
        );
    }
}

fn record_yielded_slot(slot_path: &Path, target_dir: Option<&str>, state: &mut SlotPackLoopState) {
    state.yielded_slots.insert(slot_path.to_owned());
    if let Some(td) = target_dir
        && let Some(td_canon) = canonical_target_if_plain(td)
    {
        state.yielded_targets.insert(td_canon);
    }
    state
        .plans
        .push(json!({"action": "yield_to_foreground", "path": slot_path.to_string_lossy()}));
}

fn process_slot_for_pack(
    ctx: &SlotPackLoopCtx<'_>,
    slot_path: PathBuf,
    state: &mut SlotPackLoopState,
) -> Result<bool> {
    if !is_plain_dir(&slot_path) {
        return Ok(false);
    }
    if ctx.opts.yield_on_demand && slot_yield_requested(&slot_path) {
        crate::fs_util::debug_log(
            "pack",
            format!("yielding before locking {}", slot_path.display()),
        );
        let td = read_json::<Meta>(&slot_path.join("meta.json"))
            .ok()
            .map(|m| m.target_dir);
        record_yielded_slot(&slot_path, td.as_deref(), state);
        return Ok(false);
    }
    let lease_lock = match try_open_lock_exclusive(&slot_path.join("lease.lock")) {
        Ok(Some(guard)) => guard,
        Ok(None) => return Ok(false),
        Err(err)
            if err
                .downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(false);
        }
        Err(err) => return Err(err),
    };
    if is_slot_quarantined(&slot_path) {
        return Ok(false);
    }
    let meta_path = slot_path.join("meta.json");
    let Ok(mut current_meta) = read_json::<Meta>(&meta_path) else {
        return Ok(false);
    };
    if current_meta.running || !current_meta.expired(Some(ctx.opts.min_age_days)) {
        return Ok(false);
    }
    let existing_archive = if slot_path.join("archive.json").try_exists()? {
        SlotArchive::read(&slot_path).ok()
    } else {
        None
    };
    let should_stop = || ctx.opts.yield_on_demand && slot_yield_requested(&slot_path);
    if ctx.opts.in_place {
        if !ctx.in_place_backend.is_supported() {
            let Some(bytes) = pack::size_interruptible(&slot_path.join("target"), &should_stop)?
            else {
                drop(lease_lock);
                record_yielded_slot(&slot_path, Some(&current_meta.target_dir), state);
                return Ok(false);
            };
            drop(lease_lock);
            if bytes > 0 {
                state.plans.push(json!({
                    "action": "skip_unsupported_in_place",
                    "path": slot_path.to_string_lossy(),
                    "bytes": bytes,
                }));
            }
            return Ok(false);
        }
        let st = os_compress::compress_tree_in_place_filtered_interruptible(
            &slot_path.join("target"),
            &[],
            ctx.in_place_backend,
            |_| false,
            &should_stop,
        )?;
        drop(lease_lock);
        if st.yielded {
            crate::fs_util::debug_log(
                "pack",
                format!("yielded in-place compression for {}", slot_path.display()),
            );
            record_yielded_slot(&slot_path, Some(&current_meta.target_dir), state);
            return Ok(false);
        }
        if st.files_scanned == 0 && st.before_logical_bytes == 0 {
            return Ok(false);
        }
        if st.skipped_external_links > 0 {
            state.shared_primary_slots.insert(slot_path.clone());
        }
        state.plans.push(json!({
            "action": "compress_in_place",
            "path": slot_path.to_string_lossy(),
            "bytes": st.before_logical_bytes,
            "disk_before_bytes": st.before_disk_bytes,
            "disk_after_bytes": st.after_disk_bytes,
            "files_compressed": st.files_compressed,
        }));
        return Ok(false);
    }
    let actual_bytes = if ctx.opts.cold_only {
        pack::cold_size_interruptible(
            &slot_path.join("target"),
            existing_archive.as_ref().map(|a| &a.buckets),
            &should_stop,
        )?
    } else {
        pack::size_interruptible(&slot_path.join("target"), &should_stop)?
    };
    let Some(actual_bytes) = actual_bytes else {
        drop(lease_lock);
        crate::fs_util::debug_log(
            "pack",
            format!("yielded size scan for {}", slot_path.display()),
        );
        record_yielded_slot(&slot_path, Some(&current_meta.target_dir), state);
        return Ok(false);
    };
    if actual_bytes == 0 {
        return Ok(false);
    }
    if !can_pack_at(ctx.root, ctx.host_volume, actual_bytes)? {
        state
            .plans
            .push(json!({"action": "skip_low_space", "path": slot_path.to_string_lossy()}));
        return Ok(false);
    }
    let stats = pack::freeze_slot_filtered_interruptible(
        &slot_path,
        ctx.objects,
        ctx.opts.cold_only,
        &should_stop,
    )?;
    if stats.yielded {
        if !stats.replaced_hashes.is_empty() {
            state
                .replaced_by_slot
                .push((slot_path.clone(), stats.replaced_hashes));
        }
        if stats.buckets_packed > 0 {
            current_meta.bytes = current_meta.bytes.saturating_sub(stats.logical_bytes);
            persist_meta_logged(&meta_path, &current_meta);
        }
        drop(lease_lock);
        crate::fs_util::debug_log(
            "pack",
            format!("yielded archive pack for {}", slot_path.display()),
        );
        record_yielded_slot(&slot_path, Some(&current_meta.target_dir), state);
        return Ok(false);
    }
    let Some(remaining_bytes) = pack::size_interruptible(&slot_path.join("target"), &should_stop)?
    else {
        if !stats.replaced_hashes.is_empty() {
            state
                .replaced_by_slot
                .push((slot_path.clone(), stats.replaced_hashes));
        }
        current_meta.bytes = current_meta.bytes.saturating_sub(stats.logical_bytes);
        persist_meta_logged(&meta_path, &current_meta);
        drop(lease_lock);
        if stats.buckets_packed > 0 {
            state
                .plans
                .push(json!({"action": "pack", "path": slot_path.to_string_lossy(), "bytes": actual_bytes}));
        }
        record_yielded_slot(&slot_path, Some(&current_meta.target_dir), state);
        return Ok(false);
    };
    if ctx.opts.cold_only && ctx.in_place_backend.is_supported() && remaining_bytes > 0 {
        let st = os_compress::compress_tree_in_place_filtered_interruptible(
            &slot_path.join("target"),
            &[],
            ctx.in_place_backend,
            |_| false,
            &should_stop,
        )?;
        if st.yielded {
            if !stats.replaced_hashes.is_empty() {
                state
                    .replaced_by_slot
                    .push((slot_path.clone(), stats.replaced_hashes));
            }
            current_meta.bytes = remaining_bytes;
            persist_meta_logged(&meta_path, &current_meta);
            drop(lease_lock);
            if stats.buckets_packed > 0 {
                state
                    .plans
                    .push(json!({"action": "pack", "path": slot_path.to_string_lossy(), "bytes": actual_bytes}));
            }
            record_yielded_slot(&slot_path, Some(&current_meta.target_dir), state);
            return Ok(false);
        }
        if st.files_compressed > 0 {
            state.plans.push(json!({
                "action": "compress_in_place",
                "path": slot_path.to_string_lossy(),
                "bytes": remaining_bytes,
                "disk_before_bytes": st.before_disk_bytes,
                "disk_after_bytes": st.after_disk_bytes,
                "files_compressed": st.files_compressed,
            }));
        }
    }
    current_meta.bytes = remaining_bytes;
    persist_meta_logged(&meta_path, &current_meta);
    let archive_for_pool = if !ctx.opts.cold_only
        && !current_meta.workspace_members.is_empty()
        && slot_path.join("archive.json").try_exists()?
    {
        SlotArchive::read(&slot_path).ok()
    } else {
        None
    };
    drop(lease_lock);

    state.plans.push(
        json!({"action": "pack", "path": slot_path.to_string_lossy(), "bytes": actual_bytes}),
    );
    if !stats.replaced_hashes.is_empty() {
        state
            .replaced_by_slot
            .push((slot_path, stats.replaced_hashes));
    }
    if let Some(archive) = archive_for_pool {
        let mut store = Store::open()?;
        store.apply_default_policy();
        if ctx.opts.require_enabled && !store.policy.enabled {
            return Ok(true);
        }
        if let Some(cap) = ctx.opts.pool_max_size_override {
            store.policy.pool_max_size = Some(cap);
        }
        if matches!(
            store.harvest_archive_to_pool(&archive, &current_meta),
            Ok(true)
        ) {
            state.harvested = true;
        }
    }
    Ok(false)
}

fn load_idle_slots_for_follow_up(
    require_enabled: bool,
    yielded_slots: &HashSet<PathBuf>,
    skip_slot: Option<&str>,
) -> Vec<PathBuf> {
    Store::open()
        .ok()
        .and_then(|mut s| {
            s.apply_default_policy();
            if require_enabled && !s.policy.enabled {
                return None;
            }
            s.inventories().ok().map(|list| {
                list.into_iter()
                    .filter(|(p, m)| {
                        let slot_name = p.file_name().and_then(|n| n.to_str());
                        !m.running
                            && !is_slot_quarantined(p)
                            && !yielded_slots.contains(p)
                            && skip_slot.is_none_or(|skip| slot_name != Some(skip))
                    })
                    .map(|(p, _)| p)
                    .collect()
            })
        })
        .unwrap_or_default()
}

pub(super) fn pack_slots_unlocked(opts: PackUnlockedOpts<'_>) -> Result<PackUnlockedOutcome> {
    let gc_shared = open_lock_shared(opts.gc_lock_path)?;
    let mut store = Store::open()?;
    store.apply_default_policy();
    if opts.require_enabled && !store.policy.enabled {
        return Ok(PackUnlockedOutcome {
            plans: Vec::new(),
            harvested: false,
            yielded: false,
        });
    }
    let root = store.root.clone();
    let objects = store.objects.clone();
    let store_lock = store.store_lock.clone();
    let host_volume = opts
        .host_volume_override
        .clone()
        .or_else(|| store.policy.host_volume.clone());
    let mut candidates = Vec::new();
    let rows = store.inventories()?;
    let excluded_targets: HashSet<PathBuf> = rows
        .iter()
        .filter(|(p, m)| {
            let slot_name = p.file_name().and_then(|s| s.to_str());
            m.running
                || is_slot_quarantined(p)
                || is_lock_held(&p.join("lease.lock"))
                || (opts.skip_slot.is_some() && slot_name == opts.skip_slot)
                || (opts.min_age_days > 0
                    && !project_missing(&m.project)
                    && !m.expired(Some(opts.min_age_days)))
        })
        .filter_map(|(_, m)| canonical_target_if_plain(&m.target_dir))
        .collect();
    let final_targets = if opts.in_place && opts.include_target {
        collect_safe_final_target_dirs(
            &root,
            rows.iter()
                .filter(|(p, m)| {
                    !m.running && !is_slot_quarantined(p) && !is_lock_held(&p.join("lease.lock"))
                })
                .map(|(p, m)| (p.as_path(), m, project_missing(&m.project))),
            &excluded_targets,
            opts.min_age_days,
            opts.only_slot,
        )
    } else {
        Vec::new()
    };
    let in_place_backend = os_compress::detect_backend_with_mode(&root, opts.in_place_fast);
    for (slot_path, meta) in rows {
        let slot_name = slot_path.file_name().and_then(|s| s.to_str());
        if let Some(only) = opts.only_slot
            && slot_name != Some(only)
        {
            continue;
        }
        if let Some(skip) = opts.skip_slot
            && slot_name == Some(skip)
        {
            continue;
        }
        if meta.running
            || is_lock_held(&slot_path.join("lease.lock"))
            || !meta.expired(Some(opts.min_age_days))
        {
            continue;
        }
        if !is_plain_dir(&slot_path.join("target")) {
            continue;
        }
        candidates.push(slot_path);
    }
    drop(store);

    let ctx = SlotPackLoopCtx {
        root: &root,
        objects: &objects,
        host_volume: host_volume.as_deref(),
        in_place_backend,
        opts: &opts,
    };
    let mut state = SlotPackLoopState {
        plans: Vec::new(),
        replaced_by_slot: Vec::new(),
        shared_primary_slots: HashSet::new(),
        yielded_slots: HashSet::new(),
        yielded_targets: HashSet::new(),
        harvested: false,
    };
    for slot_path in candidates {
        if process_slot_for_pack(&ctx, slot_path, &mut state)? {
            break;
        }
    }
    let mut any_yielded = !state.yielded_slots.is_empty();
    let should_dedup_live =
        opts.only_slot.is_none() && (opts.in_place || opts.cold_only || opts.min_age_days > 0);
    if !(opts.yield_on_demand && any_yielded)
        && should_dedup_live
        && !(opts.require_enabled && is_policy_disabled_readonly().unwrap_or(false))
    {
        let idle_slots = load_idle_slots_for_follow_up(
            opts.require_enabled,
            &state.yielded_slots,
            opts.skip_slot,
        );
        if idle_slots.len() >= 2
            && let Ok((dedup_stats, touched_slots, dedup_yielded)) =
                hot::dedup_live_slots_interruptible(
                    &idle_slots,
                    &root.join(".dyrust-hot.lock"),
                    &|p| opts.yield_on_demand && slot_yield_requested(p),
                )
        {
            if dedup_stats.files_deduplicated > 0 {
                state.plans.push(json!({
                    "action": "dedup_live",
                    "path": root.join("slots").to_string_lossy(),
                    "files_deduplicated": dedup_stats.files_deduplicated,
                    "reflinked": dedup_stats.reflinked,
                    "hardlinked": dedup_stats.hardlinked,
                    "bytes": dedup_stats.saved_bytes,
                }));
            }
            if dedup_yielded {
                any_yielded = true;
                state.yielded_slots.extend(idle_slots);
                state.plans.push(json!({
                    "action": "yield_to_foreground",
                    "scope": "dedup_live",
                    "path": root.join("slots").to_string_lossy(),
                }));
            } else if opts.in_place && in_place_backend.is_supported() && dedup_stats.hardlinked > 0
            {
                state.shared_primary_slots.extend(touched_slots);
            }
        }
    }
    if !(opts.yield_on_demand && any_yielded)
        && opts.in_place
        && in_place_backend.is_supported()
        && !state.shared_primary_slots.is_empty()
        && !(opts.require_enabled && is_policy_disabled_readonly().unwrap_or(false))
    {
        let idle_slots = load_idle_slots_for_follow_up(
            opts.require_enabled,
            &state.yielded_slots,
            opts.skip_slot,
        );
        if let Some(action) = compress_shared_slots_in_place(
            &root,
            &idle_slots,
            &state.shared_primary_slots,
            in_place_backend,
            opts.yield_on_demand,
        )? {
            if action["action"] == "yield_to_foreground" {
                any_yielded = true;
            }
            state.plans.push(action);
        }
    }
    let hot_dir = root.join("hot");
    if !(opts.yield_on_demand && any_yielded)
        && hot_dir.try_exists()?
        && !(opts.require_enabled && is_policy_disabled_readonly().unwrap_or(false))
    {
        let hot_backend = os_compress::detect_backend_with_mode(&hot_dir, opts.in_place_fast);
        if hot_backend.is_supported()
            && let Ok(st) = hot::compress_idle_entries(
                &hot_dir,
                &objects,
                &root.join(".dyrust-hot.lock"),
                &store_lock,
                hot_backend,
            )
            && st.files_compressed > 0
        {
            state.plans.push(json!({
                "action": "compress_in_place",
                "scope": "hot",
                "path": hot_dir.to_string_lossy(),
                "bytes": st.before_disk_bytes,
                "disk_before_bytes": st.before_disk_bytes,
                "disk_after_bytes": st.after_disk_bytes,
                "files_compressed": st.files_compressed,
            }));
        }
    }
    if !(opts.yield_on_demand && any_yielded) {
        for td in final_targets {
            if let Some(td_canon) = canonical_target_if_plain(&td.to_string_lossy())
                && state.yielded_targets.contains(&td_canon)
            {
                continue;
            }
            if let Some(action) = lock_and_compress_final_target(
                FinalTargetCompressCtx {
                    td: &td,
                    in_place_fast: opts.in_place_fast,
                    min_age_days: opts.min_age_days,
                    protected: None,
                    skip_slot: opts.skip_slot,
                    yield_on_demand: opts.yield_on_demand,
                },
                || {
                    let Ok(mut s) = Store::open() else {
                        return Ok(None);
                    };
                    s.apply_default_policy();
                    if opts.require_enabled && !s.policy.enabled {
                        return Ok(None);
                    }
                    Ok(s.inventories().ok())
                },
            )? {
                let yielded_here = action["action"] == "yield_to_foreground";
                state.plans.push(action);
                if yielded_here {
                    any_yielded = true;
                    if opts.yield_on_demand {
                        break;
                    }
                }
            }
        }
    }
    let allow_follow_up = !(opts.yield_on_demand && any_yielded);
    if allow_follow_up
        && opts.in_place
        && opts.include_cargo_home
        && opts.only_slot.is_none()
        && !(opts.require_enabled && is_policy_disabled_readonly().unwrap_or(false))
        && let Some(action) = cargo_home::compress_cache(true, opts.in_place_fast)?
    {
        state.plans.push(action);
    }
    drop(gc_shared);

    if allow_follow_up && !state.replaced_by_slot.is_empty() {
        let store = Store::open()?;
        for (slot_path, hashes) in state.replaced_by_slot {
            if let Err(err) = store.prune_unreferenced_objects(
                &slot_path,
                hashes,
                &slot_path.join("archive.json"),
                false,
            ) {
                crate::fs_util::debug_log(
                    "pack",
                    format!(
                        "failed to prune replaced blobs for {}: {err:#}",
                        slot_path.display()
                    ),
                );
            }
        }
    }
    Ok(PackUnlockedOutcome {
        plans: state.plans,
        harvested: state.harvested,
        yielded: any_yielded,
    })
}

pub(super) fn execute_pack_apply(opts: PackApplyOpts<'_>) -> Result<(PathBuf, Value)> {
    let init = Store::open()?;
    let gc_lock_path = init.gc_lock.clone();
    let root = init.root.clone();
    drop(init);

    let mode = resolve_pack_mode(
        &root,
        opts.archive,
        opts.cold_only,
        opts.in_place,
        opts.in_place_fast,
        opts.include_target,
    );
    let outcome = pack_slots_unlocked(PackUnlockedOpts {
        gc_lock_path: &gc_lock_path,
        min_age_days: opts.min_age_days,
        cold_only: mode.cold_only,
        in_place: mode.in_place,
        in_place_fast: mode.in_place_fast,
        include_target: mode.include_target,
        include_cargo_home: mode.include_cargo_home,
        only_slot: opts.only_slot,
        skip_slot: None,
        host_volume_override: None,
        pool_max_size_override: None,
        require_enabled: opts.require_enabled,
        yield_on_demand: opts.yield_on_demand,
    })?;
    if opts.yield_on_demand && outcome.yielded {
        let policy = read_json::<Policy>(&root.join("policy.json"))
            .unwrap_or_else(|_| Policy::built_in_defaults());
        let report = json!({
            "root": root.to_string_lossy(),
            "policy": policy,
            "applied": true,
            "yielded": true,
            "background_status": read_background_status(&root),
            "actions": outcome.plans,
        });
        return Ok((root, report));
    }
    let mut after = Store::open()?;
    after.apply_default_policy();
    let mut report = after.collect(CollectOpts {
        in_place_fast: mode.in_place_fast,
        ..Default::default()
    })?;
    report["applied"] = json!(true);
    report["actions"] = json!(outcome.plans);
    Ok((root, report))
}

pub(super) fn estimated_pack_bytes(size: u64) -> u64 {
    if size <= (4 << 20) {
        size.saturating_add(1 << 20)
    } else {
        (size / 2).saturating_add(16 << 20)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_pack_mode_covers_explicit_flags_and_auto_fallback() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();

        assert_eq!(
            resolve_pack_mode(root, true, true, true, true, true),
            ResolvedPackMode {
                cold_only: false,
                in_place: false,
                in_place_fast: false,
                include_target: false,
                include_cargo_home: false,
            }
        );
        assert_eq!(
            resolve_pack_mode(root, false, true, true, true, true),
            ResolvedPackMode {
                cold_only: true,
                in_place: false,
                in_place_fast: false,
                include_target: false,
                include_cargo_home: false,
            }
        );
        assert_eq!(
            resolve_pack_mode(root, false, false, true, true, true),
            ResolvedPackMode {
                cold_only: false,
                in_place: true,
                in_place_fast: true,
                include_target: true,
                include_cargo_home: false,
            }
        );
        let supported = os_compress::detect_backend(root).is_supported();
        assert_eq!(
            resolve_pack_mode(root, false, false, false, false, false),
            ResolvedPackMode {
                cold_only: false,
                in_place: supported,
                in_place_fast: false,
                include_target: supported,
                include_cargo_home: supported,
            }
        );
        Ok(())
    }

    #[test]
    fn can_pack_at_respects_available_space_and_overflow() -> Result<()> {
        let temp = tempfile::tempdir()?;
        assert!(can_pack_at(temp.path(), None, 0)?);
        assert!(!can_pack_at(temp.path(), None, u64::MAX)?);
        Ok(())
    }

    #[test]
    fn collect_safe_final_target_dirs_filters_orphans_busy_store_internal_and_dedups() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let store_root = temp.path().join("store");
        let t_ok = temp.path().join("target-ok");
        let t_internal = store_root.join("internal-target");
        let t_busy = temp.path().join("target-busy");
        let t_recent = temp.path().join("target-recent");
        for dir in [&t_ok, &t_internal, &t_busy, &t_recent] {
            fs::create_dir_all(dir.join("debug/deps"))?;
        }
        let make_meta = |target: &Path, last_used: u64| {
            let mut m = Meta::new(
                temp.path().to_owned(),
                target.to_string_lossy().into_owned(),
                "default".to_owned(),
            );
            m.last_used = last_used;
            m
        };
        let p1 = temp.path().join("slots/slot1");
        let p2 = temp.path().join("slots/slot2");
        let p3 = temp.path().join("slots/slot3");
        let p4 = temp.path().join("slots/slot4");
        let p5 = temp.path().join("slots/slot5");
        let p6 = temp.path().join("slots/slot6");

        let m1 = make_meta(&t_ok, 1);
        let m2 = make_meta(&t_ok, 1);
        let m3 = make_meta(&t_ok, 1);
        let m4 = make_meta(&t_internal, 1);
        let m5 = make_meta(&t_busy, 1);
        let m6 = make_meta(&t_recent, now_secs());
        let busy = HashSet::from([t_busy.canonicalize()?]);

        let rows = [
            (p1.as_path(), &m1, false),
            (p2.as_path(), &m2, false),
            (p3.as_path(), &m3, true),
            (p4.as_path(), &m4, false),
            (p5.as_path(), &m5, false),
            (p6.as_path(), &m6, false),
        ];
        let collected = collect_safe_final_target_dirs(&store_root, rows, &busy, 1, None);
        assert_eq!(collected, vec![t_ok.clone()]);

        let only_slot2 = collect_safe_final_target_dirs(&store_root, rows, &busy, 1, Some("slot2"));
        assert_eq!(only_slot2, vec![t_ok]);

        let only_missing =
            collect_safe_final_target_dirs(&store_root, rows, &busy, 1, Some("slot3"));
        assert!(only_missing.is_empty());
        Ok(())
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn compress_shared_slots_yields_before_locking_marked_slot() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path();
        let slot_a = root.join("slots/a");
        let slot_b = root.join("slots/b");
        fs::create_dir_all(slot_a.join("target"))?;
        fs::create_dir_all(slot_b.join("target"))?;
        fs::write(slot_a.join(".dyrust-yield"), now_secs().to_string())?;
        let candidates = vec![slot_a.clone(), slot_b];
        let primary = HashSet::from([slot_a]);
        #[cfg(windows)]
        let backend = os_compress::CompressionBackend::WindowsWofLzx;
        #[cfg(target_os = "linux")]
        let backend = os_compress::CompressionBackend::LinuxBtrfsZstd;
        #[cfg(target_os = "macos")]
        let backend = os_compress::CompressionBackend::MacosApfs;
        let action =
            compress_shared_slots_in_place(root, &candidates, &primary, backend, true)?.unwrap();
        assert_eq!(action["action"], "yield_to_foreground");
        assert_eq!(action["scope"], "shared");
        Ok(())
    }
}

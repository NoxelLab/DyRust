use crate::{
    auto, blob,
    fs_util::{
        LockGuard, available_space, ensure_dir, ensure_regular, is_plain_dir, now_secs, read_json,
        remove_dir_all_safe, sha256_file, try_open_lock_exclusive, write_json,
    },
    lockfile,
    pack::{self, RestoreFilter, SlotArchive},
    seed,
    store::{Meta, Reserve, SEED_PENDING_FILE, Store},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashSet,
    fs,
    path::{Path, PathBuf},
    time::Instant,
};

pub(crate) struct Lease {
    _lock: LockGuard,
    pub target: PathBuf,
    pub meta: Meta,
    pub start: Instant,
    clean_action: auto::CleanAction,
    is_clean: bool,
    restore_filter: RestoreFilter,
    pre_build_units: Option<crate::workspace_seed::PreBuildSnapshot>,
    prev_lock_state: Option<(Option<String>, Vec<u64>)>,
    prev_toolchain_key: Option<Option<String>>,
    gc_thread: Option<std::thread::JoinHandle<()>>,
}

pub(crate) struct LeaseRequest {
    pub store: Store,
    pub project: PathBuf,
    pub target_dir: String,
    pub slot: String,
    pub restore_filter: RestoreFilter,
    pub clean_action: auto::CleanAction,
    pub is_clean: bool,
    pub recover_quarantine: bool,
    pub workspace_members: HashSet<String>,
    pub workspace_member_info: Vec<crate::metadata::WorkspaceMemberInfo>,
    pub toolchain_arg: Option<std::ffi::OsString>,
    pub lean_test: bool,
}

fn acquire_slot_dir_and_lock(
    slots_dir: &Path,
    meta: &mut Meta,
) -> Result<Option<(PathBuf, LockGuard)>> {
    let path = slots_dir.join(meta.id()?);
    if !path.try_exists()? {
        let mut staged = crate::store::slot_staging_dir(slots_dir)?;
        let meta_path = staged.path().join("meta.json");
        crate::fs_util::write_json_noclobber(&meta_path, meta, true)?;
        match pack::publish_directory_checked(staged.path(), &path, &staged.dir_id()) {
            Ok(()) => {
                staged.disarm();
                let owner_marker = path.join(crate::store::SLOT_STAGING_OWNER_FILE);
                if ensure_regular(&owner_marker).is_ok() {
                    let _ = fs::remove_file(&owner_marker);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && path.try_exists()? => {}
            Err(err) => return Err(err.into()),
        }
    }
    ensure_dir(&path)?;
    let Some(lease_lock) = try_open_lock_exclusive(&path.join("lease.lock"))? else {
        crate::store::request_slot_yield(&path);
        return Ok(None);
    };
    crate::store::clear_slot_yield(&path);
    let mut previous: Meta = read_json(&path.join("meta.json"))?;
    ensure!(previous.id()? == meta.id()?, "wrong target owner");
    previous.recover_locked(&path)?;
    ensure!(!previous.running, auto::Busy);
    *meta = previous;
    Ok(Some((path, lease_lock)))
}

fn handle_quarantine_markers(
    path: &Path,
    recover_quarantine: bool,
    clean_action: &auto::CleanAction,
) -> Result<()> {
    let quarantine_markers: Vec<PathBuf> = [
        crate::store::SEED_PENDING_FILE,
        crate::store::RESTORE_PENDING_FILE,
    ]
    .into_iter()
    .filter_map(|name| {
        let marker = path.join(name);
        match marker.symlink_metadata() {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Ok(_) => Some(Ok(marker)),
            Err(err) => Some(Err(err.into())),
        }
    })
    .collect::<Result<Vec<_>>>()?;
    if quarantine_markers.is_empty() {
        return Ok(());
    }
    if recover_quarantine && *clean_action == auto::CleanAction::Full {
        for marker in &quarantine_markers {
            ensure_regular(marker)?;
        }
        let target = path.join("target");
        match target.symlink_metadata() {
            Ok(_) => {
                ensure_dir(&target)?;
                remove_dir_all_safe(&target)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        crate::workspace_seed::invalidate_profile_provenance(path, None)?;
        for marker in &quarantine_markers {
            fs::remove_file(marker)?;
        }
        return Ok(());
    }
    let names: Vec<String> = quarantine_markers
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    anyhow::bail!(
        "previous seed or restore rollback was incomplete at {}; run strictly unscoped `dyrust clean` or `dyrust prune --all --apply` (or inspect {})",
        path.display(),
        names.join(", ")
    );
}

struct SeedProfileCtx<'a> {
    store: &'a Store,
    path: &'a Path,
    target: &'a Path,
    meta: &'a mut Meta,
    restore_filter: &'a RestoreFilter,
    workspace_members: &'a HashSet<String>,
    toolchain_arg: Option<&'a std::ffi::OsStr>,
    lean_test: bool,
}

type PrevLockState = Option<(Option<String>, Vec<u64>)>;

fn maybe_seed_profile(ctx: SeedProfileCtx<'_>) -> Result<(PrevLockState, Option<Option<String>>)> {
    let mut prev_lock_state = None;
    let mut prev_toolchain_key = Some(ctx.meta.toolchain_key.clone());
    if let RestoreFilter::Profiles {
        profile: Some(ref profile),
        ref target_triples,
        ..
    } = *ctx.restore_filter
        && target_triples.is_empty()
        && let lock_path = ctx.meta.project.join("Cargo.lock")
        && let Ok(Some(lock_hash)) = sha256_file(&lock_path, 16 << 20)
        && (ctx.meta.builds == 0
            || !is_plain_dir(&ctx.target.join(profile))
            || ctx.meta.lock_hash.as_deref() != Some(lock_hash.as_str()))
    {
        prev_lock_state = Some((ctx.meta.lock_hash.clone(), ctx.meta.lock_packages.clone()));
        let lock_packages = lockfile::lock_package_fingerprints(&lock_path).unwrap_or_default();
        ctx.meta.lock_hash = Some(lock_hash.clone());
        ctx.meta.lock_packages = lock_packages.clone();
        let wanted_toolchain =
            crate::metadata::toolchain_key_from_cmd(ctx.toolchain_arg, ctx.lean_test);
        let toolchain_switched = ctx.meta.toolchain_key.is_some()
            && ctx.meta.toolchain_key.as_deref() != wanted_toolchain.as_deref();
        if toolchain_switched {
            let meta_path = ctx.path.join("meta.json");
            if let Ok(mut persisted) = read_json::<Meta>(&meta_path) {
                persisted.toolchain_key = None;
                write_json(&meta_path, &persisted)?;
            }
            ctx.meta.toolchain_key = None;
        }
        let seed_pending_path = ctx.path.join(SEED_PENDING_FILE);
        crate::fs_util::write_json_noclobber(
            &seed_pending_path,
            &serde_json::json!({ "profile": profile }),
            true,
        )?;
        let maybe_report = seed::seed_slot(seed::SeedRequest {
            store: ctx.store,
            dest_target: ctx.target,
            profile,
            lock_path: &lock_path,
            lock_hash: &lock_hash,
            lock_packages: &lock_packages,
            preferred_slot: &ctx.meta.slot,
            workspace_members: ctx.workspace_members,
            toolchain_key: wanted_toolchain.as_deref(),
            dest_project: &ctx.meta.project,
            dest_member_info: &ctx.meta.workspace_member_info,
            dest_lineage: ctx.meta.repo_lineage.as_deref(),
        })?;
        ensure_regular(&seed_pending_path)?;
        fs::remove_file(&seed_pending_path)?;
        if let Some(report) = maybe_report {
            ctx.meta.seeded_bytes = ctx.meta.seeded_bytes.saturating_add(report.bytes);
            if toolchain_switched {
                prev_toolchain_key = None;
            }
        }
    }
    Ok((prev_lock_state, prev_toolchain_key))
}

struct PostBuildMetaCtx<'a> {
    path: &'a Path,
    target: &'a Path,
    meta: &'a mut Meta,
    start: Instant,
    measured: Option<u64>,
    clean_action: &'a auto::CleanAction,
    is_clean: bool,
    restore_filter: &'a RestoreFilter,
    pre_build_units: Option<&'a crate::workspace_seed::PreBuildSnapshot>,
    prev_lock_state: PrevLockState,
    succeeded: bool,
    lean_test: bool,
}

fn update_post_build_meta(ctx: PostBuildMetaCtx<'_>) -> Result<HashSet<String>> {
    ensure_dir(ctx.path)?;
    ctx.meta.running = false;
    ctx.meta.recoverable = true;
    if let Some(bytes) = ctx.measured {
        ctx.meta.bytes = bytes;
    }
    let active_profile = match ctx.restore_filter {
        RestoreFilter::Profiles {
            profile: Some(p),
            target_triples,
            ..
        } if target_triples.is_empty() => Some(p.as_str()),
        _ => None,
    };
    let mut clean_gc_candidates = HashSet::new();
    if ctx.succeeded {
        match ctx.clean_action {
            auto::CleanAction::Full => {
                clean_gc_candidates = crate::store::clear_archived_buckets_local(ctx.path)?;
                crate::workspace_seed::invalidate_profile_provenance(ctx.path, None)?;
                ctx.meta.toolchain_key = None;
            }
            auto::CleanAction::DropBuckets {
                profile,
                target_triples,
                doc,
            } => {
                clean_gc_candidates =
                    crate::store::drop_archived_buckets_local(ctx.path, ctx.clean_action)?;
                if target_triples.is_empty() && !doc && profile.is_some() {
                    crate::workspace_seed::invalidate_profile_provenance(
                        ctx.path,
                        profile.as_deref(),
                    )?;
                }
            }
            auto::CleanAction::None if ctx.is_clean => {
                crate::workspace_seed::invalidate_profile_provenance(ctx.path, active_profile)?;
            }
            auto::CleanAction::None => {
                ctx.meta.toolchain_key =
                    crate::metadata::toolchain_key_from_rustc_info(ctx.target, ctx.lean_test);
                let lock_path = ctx.meta.project.join("Cargo.lock");
                ctx.meta.lock_hash = sha256_file(&lock_path, 16 << 20).ok().flatten();
                ctx.meta.lock_packages = if ctx.meta.lock_hash.is_some() {
                    lockfile::lock_package_fingerprints(&lock_path).unwrap_or_default()
                } else {
                    Vec::new()
                };
                if let (Some(profile), Some(tc_key), Some(lock_hash)) = (
                    active_profile,
                    ctx.meta.toolchain_key.as_deref(),
                    ctx.meta.lock_hash.as_deref(),
                ) && let Err(err) = crate::workspace_seed::record_profile_provenance(
                    ctx.path,
                    profile,
                    &ctx.meta.project,
                    lock_hash,
                    tc_key,
                    &ctx.meta.workspace_member_info,
                    ctx.pre_build_units,
                ) {
                    crate::fs_util::debug_log(
                        "workspace_seed",
                        format!("failed to record provenance for `{profile}`: {err:#}"),
                    );
                }
                ctx.meta.builds = ctx.meta.builds.saturating_add(1);
            }
        }
        if *ctx.clean_action != auto::CleanAction::None {
            ctx.meta.builds = ctx.meta.builds.saturating_add(1);
        }
    } else if !ctx.is_clean {
        ctx.meta.toolchain_key = None;
        if let Some((prev_hash, prev_pkgs)) = ctx.prev_lock_state {
            ctx.meta.lock_hash = prev_hash;
            ctx.meta.lock_packages = prev_pkgs;
        }
        if *ctx.clean_action == auto::CleanAction::None
            && let Err(err) =
                crate::workspace_seed::invalidate_profile_provenance(ctx.path, active_profile)
        {
            crate::fs_util::debug_log(
                "workspace_seed",
                format!("failed to invalidate provenance: {err:#}"),
            );
        }
    }
    ctx.meta.last_used = now_secs();
    ctx.meta.cost_ms = ctx
        .meta
        .cost_ms
        .max(u64::try_from(ctx.start.elapsed().as_millis()).unwrap_or(u64::MAX));
    write_json(&ctx.path.join("meta.json"), ctx.meta)?;
    let child = ctx.path.join("child.json");
    if ensure_regular(&child).is_ok() {
        let _ = fs::remove_file(child);
    }
    Ok(clean_gc_candidates)
}

fn run_post_build_maintenance(
    path: &Path,
    target: &Path,
    mut meta: Meta,
    measured: Option<u64>,
    clean_gc_candidates: HashSet<String>,
    pack_test: bool,
    in_place_eligible: bool,
) -> Result<()> {
    let finished_builds = meta.builds;
    let finished_last_used = meta.last_used;
    let slot_id = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_owned();
    let mut store = match Store::open_with_deadline(Instant::now() + auto::busy_wait_limit()) {
        Ok(store) => store,
        Err(err) if err.is::<auto::Busy>() => {
            crate::fs_util::debug_log(
                "lease",
                format!(
                    "deferring post-build maintenance for {} due to global lock contention",
                    slot_id
                ),
            );
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    ensure!(path == store.slots.join(meta.id()?), "wrong storage root");
    if !clean_gc_candidates.is_empty() {
        store.prune_unreferenced_objects(
            path,
            clean_gc_candidates,
            &path.join("archive.json"),
            false,
        )?;
    }
    store.apply_default_policy();
    let bg_pack = store.policy.background_pack;
    let bg_in_place = store.policy.background_pack_in_place;
    let has_output = measured.is_some_and(|b| b > 0);
    let in_place_supported =
        bg_in_place && crate::os_compress::detect_backend(&store.root).is_supported();
    let run_bg_in_place =
        in_place_eligible && in_place_supported && store.policy.enabled && has_output;
    let run_bg_pack = pack_test && store.policy.enabled && has_output && (bg_pack || bg_in_place);
    let run_pack = pack_test && store.policy.enabled && has_output && !run_bg_in_place;
    let sync_pack_size = if run_pack && !run_bg_pack {
        measured
    } else {
        None
    };
    if sync_pack_size.is_some()
        && is_plain_dir(path)
        && let Ok(Some(_pack_lock)) = try_open_lock_exclusive(&path.join("lease.lock"))
        && let Ok(mut current) = read_json::<Meta>(&path.join("meta.json"))
        && !current.running
        && current.builds == finished_builds
        && current.last_used == finished_last_used
        && let Ok(actual_size) = pack::size(target)
    {
        match store.pack_test(path, &current, actual_size) {
            Ok(()) => {
                current.bytes = pack::size(target).unwrap_or(0);
                let _ = write_json(&path.join("meta.json"), &current);
                meta = current;
            }
            Err(err) => eprintln!("dyrust: test archive skipped: {err:#}"),
        }
    }
    let low_space = store.low_free_space();
    let bg_worker_in_place = if run_bg_in_place {
        Some(true)
    } else if run_bg_pack {
        Some(false)
    } else {
        None
    };
    let needs_maint = store.policy.enabled && store.needs_maintenance(Some(meta.bytes));
    let needs_bg_maintain =
        (bg_pack || bg_in_place) && bg_worker_in_place.is_none() && needs_maint && !low_space;
    let needs_sync_maintain =
        needs_maint && !needs_bg_maintain && (bg_worker_in_place.is_none() || low_space);
    if let Some(worker_in_place) = bg_worker_in_place {
        let also_bg_maintain = !low_space && needs_maint;
        if low_space
            && store.policy.enabled
            && let Err(err) = store.maintain(Some(path), true)
        {
            eprintln!("dyrust: maintenance failed: {err:#}");
        }
        drop(store);
        if let Err(err) = crate::store::spawn_background_slot_pack(&slot_id, worker_in_place) {
            eprintln!("dyrust: background pack failed: {err:#}");
        }
        if also_bg_maintain
            && let Err(err) = crate::store::spawn_background_maintain(Some(&slot_id))
        {
            eprintln!("dyrust: background maintenance failed: {err:#}");
        }
    } else if needs_bg_maintain {
        drop(store);
        if let Err(err) = crate::store::spawn_background_maintain(Some(&slot_id)) {
            eprintln!("dyrust: background maintenance failed: {err:#}");
        }
    } else if needs_sync_maintain && let Err(err) = store.maintain(Some(path), true) {
        eprintln!("dyrust: maintenance failed: {err:#}");
    }
    Ok(())
}

impl Lease {
    pub(crate) fn begin(req: LeaseRequest) -> Result<Self> {
        let LeaseRequest {
            store,
            project,
            target_dir,
            slot,
            restore_filter,
            clean_action,
            is_clean,
            recover_quarantine,
            workspace_members,
            workspace_member_info,
            toolchain_arg,
            lean_test,
        } = req;
        let start = Instant::now();
        let non_clean = !is_clean && clean_action == auto::CleanAction::None;
        let mut meta = Meta::new(project, target_dir, slot);
        let Some((path, lease_lock)) = acquire_slot_dir_and_lock(&store.slots, &mut meta)? else {
            return Err(auto::Busy.into());
        };
        handle_quarantine_markers(&path, recover_quarantine, &clean_action)?;
        pack::cleanup_restore(&path)?;
        if !store.recent()
            && let Some(_gc) = try_open_lock_exclusive(&store.gc_lock)?
        {
            blob::cleanup_temps(&store.objects)?;
        }
        if non_clean && let Some(min) = store.policy.min_free_space.filter(|_| store.policy.enabled)
        {
            let needed = reserve_bytes(
                &path,
                min,
                &restore_filter,
                meta.expired(store.policy.incremental_days),
            )?;
            let low = available_space(&path)? < needed
                || match &store.policy.host_volume {
                    Some(host) => available_space(host)? < needed,
                    None => false,
                };
            if low {
                store.maintain(Some(&path), false)?;
            }
            ensure!(available_space(&path)? >= needed, Reserve("managed"));
            if let Some(host) = &store.policy.host_volume {
                ensure!(available_space(host)? >= needed, Reserve("host"));
            }
        }
        let target = path.join("target");
        if target.try_exists()? {
            ensure_dir(&target)?;
        }
        let mut gc_candidates = HashSet::new();
        if clean_action == auto::CleanAction::None {
            let mut members: Vec<String> = workspace_members.iter().cloned().collect();
            members.sort();
            meta.workspace_members = members;
            gc_candidates =
                store.restore_defer_gc(&path, &restore_filter, &meta.workspace_members)?;
            ensure!(
                !crate::store::is_slot_quarantined(&path),
                "restore left slot quarantined at {}",
                path.display()
            );
        }
        let mut members: Vec<String> = workspace_members.iter().cloned().collect();
        members.sort();
        meta.workspace_members = members;
        meta.workspace_member_info = workspace_member_info;
        meta.repo_lineage = crate::metadata::repo_lineage(&meta.project);
        let (prev_lock_state, prev_toolchain_key) = if non_clean {
            maybe_seed_profile(SeedProfileCtx {
                store: &store,
                path: &path,
                target: &target,
                meta: &mut meta,
                restore_filter: &restore_filter,
                workspace_members: &workspace_members,
                toolchain_arg: toolchain_arg.as_deref(),
                lean_test,
            })?
        } else {
            (None, Some(meta.toolchain_key.clone()))
        };
        if !target.try_exists()? {
            fs::create_dir(&target)?;
        }
        ensure_dir(&target)?;
        let child = path.join("child.json");
        if child.try_exists()? {
            ensure_regular(&child)?;
            fs::remove_file(child)?;
        }
        let pre_build_units = match (non_clean, &restore_filter) {
            (
                true,
                RestoreFilter::Profiles {
                    profile: Some(p),
                    target_triples,
                    ..
                },
            ) if target_triples.is_empty() => {
                Some(crate::workspace_seed::snapshot_profile_unit_digests(
                    &target,
                    p,
                    &meta.project,
                    &meta.workspace_member_info,
                ))
            }
            _ => None,
        };
        let prev_meta = meta.clone();
        if non_clean {
            meta.toolchain_key = None;
        }
        meta.generation = meta.generation.saturating_add(1);
        meta.running = true;
        meta.recoverable = false;
        let meta_path = path.join("meta.json");
        if let Err(err) = write_json(&meta_path, &meta) {
            let mut rollback = prev_meta;
            rollback.generation = meta.generation;
            if let Some((prev_hash, prev_pkgs)) = prev_lock_state {
                rollback.lock_hash = prev_hash;
                rollback.lock_packages = prev_pkgs;
            }
            if let Some(prev_tc) = prev_toolchain_key {
                rollback.toolchain_key = prev_tc;
            }
            rollback.running = false;
            rollback.recoverable = true;
            if write_json(&meta_path, &rollback).is_err() {
                let _ = crate::fs_util::write_json_atomic(&meta_path, &rollback, false);
            }
            return Err(err);
        }
        let gc_thread = if !gc_candidates.is_empty() {
            let slot_for_gc = path.clone();
            let root = store.root.clone();
            let objects = store.objects.clone();
            let gc_lock = store.gc_lock.clone();
            let store_lock = store.store_lock.clone();
            drop(store);
            spawn_gc_thread(
                root,
                objects,
                gc_lock,
                store_lock,
                slot_for_gc,
                gc_candidates,
            )
        } else {
            None
        };
        Ok(Self {
            _lock: lease_lock,
            target,
            meta,
            start,
            clean_action,
            is_clean,
            restore_filter,
            pre_build_units,
            prev_lock_state,
            prev_toolchain_key,
            gc_thread,
        })
    }

    pub(crate) fn mark_registered(&mut self) -> Result<()> {
        let path = self.target.parent().context("missing slot")?;
        self.meta.recoverable = true;
        write_json(&path.join("meta.json"), &self.meta)?;
        Ok(())
    }

    pub(crate) fn abort(self) -> Result<()> {
        let Self {
            target,
            mut meta,
            _lock,
            prev_lock_state,
            prev_toolchain_key,
            gc_thread,
            ..
        } = self;
        if let Some(handle) = gc_thread {
            let _ = handle.join();
        }
        let path = target.parent().context("missing slot")?.to_owned();
        if let Some((prev_hash, prev_pkgs)) = prev_lock_state {
            meta.lock_hash = prev_hash;
            meta.lock_packages = prev_pkgs;
        }
        if let Some(prev_tc) = prev_toolchain_key {
            meta.toolchain_key = prev_tc;
        }
        meta.running = false;
        meta.recoverable = true;
        write_json(&path.join("meta.json"), &meta)?;
        let child = path.join("child.json");
        if ensure_regular(&child).is_ok() {
            let _ = fs::remove_file(child);
        }
        Ok(())
    }

    pub(crate) fn finish(
        self,
        succeeded: bool,
        pack_test: bool,
        in_place_eligible: bool,
        lean_test: bool,
    ) -> Result<()> {
        let Self {
            target,
            mut meta,
            start,
            _lock,
            clean_action,
            is_clean,
            restore_filter,
            pre_build_units,
            prev_lock_state,
            gc_thread,
            ..
        } = self;
        if let Some(handle) = gc_thread {
            let _ = handle.join();
        }
        let path = target.parent().context("missing slot")?.to_owned();
        let measured = pack::size(&target).ok();
        let clean_gc_candidates = match update_post_build_meta(PostBuildMetaCtx {
            path: &path,
            target: &target,
            meta: &mut meta,
            start,
            measured,
            clean_action: &clean_action,
            is_clean,
            restore_filter: &restore_filter,
            pre_build_units: pre_build_units.as_ref(),
            prev_lock_state,
            succeeded,
            lean_test,
        }) {
            Ok(candidates) => candidates,
            Err(err) => {
                meta.running = false;
                meta.recoverable = true;
                meta.last_used = now_secs();
                let meta_path = path.join("meta.json");
                if write_json(&meta_path, &meta).is_err() {
                    let _ = crate::fs_util::write_json_atomic(&meta_path, &meta, false);
                }
                let child = path.join("child.json");
                if ensure_regular(&child).is_ok() {
                    let _ = fs::remove_file(child);
                }
                return Err(err);
            }
        };
        drop(_lock);
        if !succeeded && clean_gc_candidates.is_empty() {
            return Ok(());
        }
        run_post_build_maintenance(
            &path,
            &target,
            meta,
            measured,
            clean_gc_candidates,
            pack_test,
            in_place_eligible,
        )
    }
}

fn reserve_bytes(
    path: &std::path::Path,
    min: u64,
    filter: &RestoreFilter,
    expired_incremental: bool,
) -> Result<u64> {
    if path.join("archive.json").try_exists()? {
        let archive = SlotArchive::read(path)?;
        archive
            .buckets
            .iter()
            .filter(|(name, _)| {
                filter.matches(name) && !(expired_incremental && pack::is_incremental_bucket(name))
            })
            .flat_map(|(_, b)| b.entries.values())
            .filter(|e| e.link.is_none())
            .try_fold(min, |n, e| n.checked_add(e.size))
            .context("size overflow")
    } else {
        Ok(min)
    }
}

#[cfg(unix)]
struct SigMaskGuard(libc::sigset_t);

#[cfg(unix)]
impl Drop for SigMaskGuard {
    fn drop(&mut self) {
        // SAFETY: restores the thread signal mask saved by pthread_sigmask.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut());
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static FAIL_GC_SPAWN_ONCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) struct GcSpawnFailGuard(bool);

#[cfg(test)]
impl Drop for GcSpawnFailGuard {
    fn drop(&mut self) {
        FAIL_GC_SPAWN_ONCE.with(|flag| flag.set(self.0));
    }
}

#[cfg(test)]
pub(crate) fn fail_gc_spawn_once() -> GcSpawnFailGuard {
    let prev = FAIL_GC_SPAWN_ONCE.with(|flag| flag.replace(true));
    GcSpawnFailGuard(prev)
}

fn spawn_gc_thread(
    root: PathBuf,
    objects: PathBuf,
    gc_lock: PathBuf,
    store_lock: PathBuf,
    slot_for_gc: PathBuf,
    gc_candidates: HashSet<String>,
) -> Option<std::thread::JoinHandle<()>> {
    #[cfg(unix)]
    let _sig_guard = {
        // SAFETY: blocks SIGTERM only while spawning the background GC thread so it inherits a masked SIGTERM disposition and cannot run the foreground forwarding handler.
        unsafe {
            let mut mask: libc::sigset_t = std::mem::zeroed();
            let mut old_mask: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut mask);
            libc::sigaddset(&mut mask, libc::SIGTERM);
            if libc::pthread_sigmask(libc::SIG_BLOCK, &mask, &mut old_mask) != 0 {
                crate::fs_util::debug_log(
                    "lease",
                    "skipping detached GC thread because SIGTERM masking failed",
                );
                return None;
            }
            SigMaskGuard(old_mask)
        }
    };
    #[cfg(test)]
    if FAIL_GC_SPAWN_ONCE.with(|flag| flag.replace(false)) {
        crate::fs_util::debug_log("lease", "skipping detached GC thread (injected failure)");
        return None;
    }
    match std::thread::Builder::new()
        .name("dyrust-gc".to_owned())
        .spawn(move || {
            crate::store::prune_candidates_detached(
                &root,
                &objects,
                &gc_lock,
                &store_lock,
                &slot_for_gc,
                gc_candidates,
            );
        }) {
        Ok(handle) => Some(handle),
        Err(err) => {
            crate::fs_util::debug_log(
                "lease",
                format!("failed to spawn detached GC thread: {err}"),
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pack::{BucketManifest, Entry};
    use std::collections::BTreeMap;
    use std::time::Duration;

    fn test_entry(size: u64, link: Option<&str>) -> Entry {
        Entry {
            link: link.map(str::to_owned),
            hash: "a".repeat(64),
            size,
            mtime: Duration::from_secs(1),
            #[cfg(unix)]
            mode: 0o644,
        }
    }

    #[test]
    fn reserve_bytes_sums_matching_nonlinked_entries_skips_expired_inc_and_guards_overflow()
    -> Result<()> {
        let temp = tempfile::tempdir()?;
        let slot = temp.path();
        let filter = RestoreFilter::Profiles {
            profile: Some("debug".to_owned()),
            target_triples: Vec::new(),
            include_doc: false,
            include_incremental: true,
            include_debuginfo: true,
            include_host_for_targets: false,
        };
        assert_eq!(reserve_bytes(slot, 100, &filter, false)?, 100);

        let mut archive = SlotArchive::empty();
        archive.buckets.insert(
            "debug".to_owned(),
            BucketManifest {
                logical_bytes: 500,
                entries: BTreeMap::from([
                    ("deps/a.rlib".to_owned(), test_entry(300, None)),
                    (
                        "deps/b.rlib".to_owned(),
                        test_entry(200, Some("deps/a.rlib")),
                    ),
                ]),
            },
        );
        archive.buckets.insert(
            "debug@incremental".to_owned(),
            BucketManifest {
                logical_bytes: 70,
                entries: BTreeMap::from([("incremental/x".to_owned(), test_entry(70, None))]),
            },
        );
        archive.buckets.insert(
            "release".to_owned(),
            BucketManifest {
                logical_bytes: 900,
                entries: BTreeMap::from([("deps/c.rlib".to_owned(), test_entry(900, None))]),
            },
        );
        write_json(&slot.join("archive.json"), &archive)?;

        assert_eq!(reserve_bytes(slot, 100, &filter, false)?, 470);
        assert_eq!(reserve_bytes(slot, 100, &filter, true)?, 400);
        assert!(reserve_bytes(slot, u64::MAX, &filter, false).is_err());
        Ok(())
    }

    #[test]
    fn lease_abort_restores_previous_metadata_and_removes_child_json() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let slot = temp.path();
        fs::create_dir_all(slot.join("target"))?;
        fs::write(slot.join("child.json"), "12345")?;
        let lock = try_open_lock_exclusive(&slot.join("lease.lock"))?.unwrap();

        let mut meta = Meta::new(
            slot.to_owned(),
            slot.to_string_lossy().into_owned(),
            "default".to_owned(),
        );
        meta.running = true;
        meta.lock_hash = Some("new_hash".to_owned());
        meta.lock_packages = vec![9];
        meta.toolchain_key = Some("new_tc".to_owned());

        let lease = Lease {
            _lock: lock,
            target: slot.join("target"),
            meta,
            start: Instant::now(),
            clean_action: auto::CleanAction::None,
            is_clean: false,
            restore_filter: RestoreFilter::All,
            pre_build_units: None,
            prev_lock_state: Some((Some("old_hash".to_owned()), vec![1, 2])),
            prev_toolchain_key: Some(Some("old_tc".to_owned())),
            gc_thread: None,
        };
        lease.abort()?;

        let persisted: Meta = read_json(&slot.join("meta.json"))?;
        assert!(!persisted.running);
        assert_eq!(persisted.lock_hash.as_deref(), Some("old_hash"));
        assert_eq!(persisted.lock_packages, vec![1, 2]);
        assert_eq!(persisted.toolchain_key.as_deref(), Some("old_tc"));
        assert!(!slot.join("child.json").exists());
        Ok(())
    }

    #[test]
    fn update_post_build_meta_clean_pkg_and_target_drop_preserve_state() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let slot = temp.path();
        let target = slot.join("target");
        fs::create_dir_all(&target)?;
        let prov_path = slot.join("workspace-provenance.json");
        fs::write(&prov_path, r#"{"version":2,"profiles":{}}"#)?;

        let mut meta = Meta::new(
            slot.to_owned(),
            slot.to_string_lossy().into_owned(),
            "default".to_owned(),
        );
        meta.running = true;
        meta.builds = 4;
        meta.toolchain_key = Some("tc_keep".to_owned());
        let drop_target = auto::CleanAction::DropBuckets {
            profile: Some("release".to_owned()),
            target_triples: vec!["x86_64-unknown-linux-musl".to_owned()],
            doc: false,
        };
        let _ = update_post_build_meta(PostBuildMetaCtx {
            path: slot,
            target: &target,
            meta: &mut meta,
            start: Instant::now(),
            measured: Some(0),
            clean_action: &drop_target,
            is_clean: true,
            restore_filter: &RestoreFilter::All,
            pre_build_units: None,
            prev_lock_state: None,
            succeeded: true,
            lean_test: false,
        })?;
        assert!(prov_path.exists());
        assert_eq!(meta.builds, 5);
        assert!(!meta.running);

        meta.running = true;
        let _ = update_post_build_meta(PostBuildMetaCtx {
            path: slot,
            target: &target,
            meta: &mut meta,
            start: Instant::now(),
            measured: Some(0),
            clean_action: &auto::CleanAction::None,
            is_clean: true,
            restore_filter: &RestoreFilter::All,
            pre_build_units: None,
            prev_lock_state: None,
            succeeded: true,
            lean_test: false,
        })?;
        assert!(!prov_path.exists());
        assert_eq!(meta.builds, 5);
        assert_eq!(meta.toolchain_key.as_deref(), Some("tc_keep"));
        assert!(!meta.running);
        Ok(())
    }

    #[test]
    fn lease_begin_and_finish_preserve_toolchain_for_partial_and_failed_clean() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let base = temp.path().join("store-base");
        let proj = temp.path().join("proj");
        let target = proj.join("target");
        fs::create_dir_all(&proj)?;
        let store = Store::open_at_base(base.clone())?;
        let mut init_meta = Meta::new(
            proj.clone(),
            target.to_string_lossy().into_owned(),
            "default".into(),
        );
        init_meta.toolchain_key = Some("tc_keep".into());
        init_meta.builds = 2;
        let slot = store.slots.join(init_meta.id()?);
        fs::create_dir_all(slot.join("target"))?;
        write_json(&slot.join("meta.json"), &init_meta)?;
        drop(store);

        let drop_rel = auto::CleanAction::DropBuckets {
            profile: Some("release".into()),
            target_triples: Vec::new(),
            doc: false,
        };
        let mut lease_drop = Lease::begin(LeaseRequest {
            store: Store::open_at_base(base.clone())?,
            project: proj.clone(),
            target_dir: target.to_string_lossy().into_owned(),
            slot: "default".into(),
            restore_filter: RestoreFilter::All,
            clean_action: drop_rel.clone(),
            is_clean: true,
            recover_quarantine: false,
            workspace_members: HashSet::new(),
            workspace_member_info: Vec::new(),
            toolchain_arg: None,
            lean_test: false,
        })?;
        let during_drop: Meta = read_json(&slot.join("meta.json"))?;
        assert_eq!(during_drop.toolchain_key.as_deref(), Some("tc_keep"));
        let _ = update_post_build_meta(PostBuildMetaCtx {
            path: &slot,
            target: &slot.join("target"),
            meta: &mut lease_drop.meta,
            start: Instant::now(),
            measured: Some(0),
            clean_action: &drop_rel,
            is_clean: true,
            restore_filter: &RestoreFilter::All,
            pre_build_units: None,
            prev_lock_state: None,
            succeeded: true,
            lean_test: false,
        })?;
        drop(lease_drop);
        let after_drop: Meta = read_json(&slot.join("meta.json"))?;
        assert_eq!(after_drop.toolchain_key.as_deref(), Some("tc_keep"));

        let lease_pkg = Lease::begin(LeaseRequest {
            store: Store::open_at_base(base.clone())?,
            project: proj.clone(),
            target_dir: target.to_string_lossy().into_owned(),
            slot: "default".into(),
            restore_filter: RestoreFilter::All,
            clean_action: auto::CleanAction::None,
            is_clean: true,
            recover_quarantine: false,
            workspace_members: HashSet::new(),
            workspace_member_info: Vec::new(),
            toolchain_arg: None,
            lean_test: false,
        })?;
        lease_pkg.finish(false, false, false, false)?;
        let after_fail_clean: Meta = read_json(&slot.join("meta.json"))?;
        assert_eq!(after_fail_clean.toolchain_key.as_deref(), Some("tc_keep"));

        let mut lease_full = Lease::begin(LeaseRequest {
            store: Store::open_at_base(base)?,
            project: proj,
            target_dir: target.to_string_lossy().into_owned(),
            slot: "default".into(),
            restore_filter: RestoreFilter::All,
            clean_action: auto::CleanAction::Full,
            is_clean: true,
            recover_quarantine: false,
            workspace_members: HashSet::new(),
            workspace_member_info: Vec::new(),
            toolchain_arg: None,
            lean_test: false,
        })?;
        let _ = update_post_build_meta(PostBuildMetaCtx {
            path: &slot,
            target: &slot.join("target"),
            meta: &mut lease_full.meta,
            start: Instant::now(),
            measured: Some(0),
            clean_action: &auto::CleanAction::Full,
            is_clean: true,
            restore_filter: &RestoreFilter::All,
            pre_build_units: None,
            prev_lock_state: None,
            succeeded: true,
            lean_test: false,
        })?;
        drop(lease_full);
        let after_full: Meta = read_json(&slot.join("meta.json"))?;
        assert!(after_full.toolchain_key.is_none());
        Ok(())
    }
}

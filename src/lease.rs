use crate::{
    auto, blob,
    fs_util::{
        available_space, ensure_dir, ensure_regular, is_plain_dir, now_secs, read_json,
        sha256_file, try_open_lock_exclusive, write_json,
    },
    lockfile,
    pack::{self, RestoreFilter, SlotArchive},
    seed,
    store::{Meta, Reserve, Store},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashSet,
    fs::{self, File},
    path::PathBuf,
    time::Instant,
};

pub(crate) struct Lease {
    _lock: File,
    pub target: PathBuf,
    pub meta: Meta,
    pub start: Instant,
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
    pub workspace_members: HashSet<String>,
    pub workspace_member_info: Vec<crate::metadata::WorkspaceMemberInfo>,
    pub toolchain_arg: Option<std::ffi::OsString>,
    pub lean_test: bool,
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
            workspace_members,
            workspace_member_info,
            toolchain_arg,
            lean_test,
        } = req;
        let start = Instant::now();
        let mut meta = Meta::new(project, target_dir, slot);
        let path = store.slots.join(meta.id()?);
        if path.try_exists()? {
            ensure_dir(&path)?;
            let mut previous: Meta = read_json(&path.join("meta.json"))?;
            ensure!(previous.id()? == meta.id()?, "wrong target owner");
            previous.recover(&path)?;
            ensure!(!previous.running, auto::Busy);
            meta = previous;
        } else {
            let staged = crate::store::slot_staging_dir(&store.slots)?;
            write_json(&staged.path().join("meta.json"), &meta)?;
            pack::publish_directory(staged.path(), &path)?;
            let _ = staged.keep();
        }
        let Some(lease_lock) = try_open_lock_exclusive(&path.join("lease.lock"))? else {
            crate::store::request_slot_yield(&path);
            return Err(auto::Busy.into());
        };
        crate::store::clear_slot_yield(&path);
        pack::cleanup_restore(&path)?;
        if !store.recent()
            && let Some(_gc) = try_open_lock_exclusive(&store.gc_lock)?
        {
            blob::cleanup_temps(&store.objects)?;
        }
        if let Some(min) = store.policy.min_free_space.filter(|_| store.policy.enabled) {
            let needed = if clean_action != auto::CleanAction::None {
                min
            } else {
                reserve_bytes(
                    &path,
                    min,
                    &restore_filter,
                    meta.expired(store.policy.incremental_days),
                )?
            };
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
        match clean_action {
            auto::CleanAction::Full => store.clear_archived_buckets(&path)?,
            auto::CleanAction::DropMatching => {
                store.drop_archived_buckets(&path, &restore_filter)?
            }
            auto::CleanAction::None => {
                let mut members: Vec<String> = workspace_members.iter().cloned().collect();
                members.sort();
                meta.workspace_members = members;
                gc_candidates =
                    store.restore_defer_gc(&path, &restore_filter, &meta.workspace_members)?;
            }
        }
        let mut members: Vec<String> = workspace_members.iter().cloned().collect();
        members.sort();
        meta.workspace_members = members;
        meta.workspace_member_info = workspace_member_info;
        meta.repo_lineage = crate::metadata::repo_lineage(&meta.project);
        let mut prev_lock_state = None;
        let mut prev_toolchain_key = Some(meta.toolchain_key.clone());
        if clean_action == auto::CleanAction::None
            && let RestoreFilter::Profiles {
                profile: Some(ref profile),
                ref target_triples,
                ..
            } = restore_filter
            && target_triples.is_empty()
            && let lock_path = meta.project.join("Cargo.lock")
            && let Ok(Some(lock_hash)) = sha256_file(&lock_path, 16 << 20)
            && (meta.builds == 0
                || !is_plain_dir(&target.join(profile))
                || meta.lock_hash.as_deref() != Some(lock_hash.as_str()))
        {
            prev_lock_state = Some((meta.lock_hash.clone(), meta.lock_packages.clone()));
            let lock_packages = lockfile::lock_package_fingerprints(&lock_path).unwrap_or_default();
            meta.lock_hash = Some(lock_hash.clone());
            meta.lock_packages = lock_packages.clone();
            let wanted_toolchain =
                crate::metadata::toolchain_key_from_cmd(toolchain_arg.as_deref(), lean_test);
            let toolchain_switched = meta.toolchain_key.is_some()
                && meta.toolchain_key.as_deref() != wanted_toolchain.as_deref();
            if toolchain_switched {
                let meta_path = path.join("meta.json");
                if let Ok(mut persisted) = read_json::<Meta>(&meta_path) {
                    persisted.toolchain_key = None;
                    write_json(&meta_path, &persisted)?;
                }
                meta.toolchain_key = None;
            }
            if let Some(report) = seed::seed_slot(seed::SeedRequest {
                store: &store,
                dest_target: &target,
                profile,
                lock_path: &lock_path,
                lock_hash: &lock_hash,
                lock_packages: &lock_packages,
                preferred_slot: &meta.slot,
                workspace_members: &workspace_members,
                toolchain_key: wanted_toolchain.as_deref(),
                dest_project: &meta.project,
                dest_member_info: &meta.workspace_member_info,
                dest_lineage: meta.repo_lineage.as_deref(),
            }) {
                meta.seeded_bytes = meta.seeded_bytes.saturating_add(report.bytes);
                if toolchain_switched {
                    prev_toolchain_key = None;
                }
            }
        }
        if !target.try_exists()? {
            fs::create_dir(&target)?;
        }
        ensure_dir(&target)?;
        let child = path.join("child.json");
        if child.try_exists()? {
            ensure_regular(&child)?;
            fs::remove_file(child)?;
        }
        meta.toolchain_key = None;
        meta.running = true;
        meta.recoverable = true;
        write_json(&path.join("meta.json"), &meta)?;
        let gc_thread = if !gc_candidates.is_empty() {
            let slot_for_gc = path.clone();
            let root = store.root.clone();
            let objects = store.objects.clone();
            let gc_lock = store.gc_lock.clone();
            let store_lock = store.store_lock.clone();
            drop(store);
            {
                #[cfg(unix)]
                let spawn_res = {
                    // SAFETY: blocks SIGTERM only while spawning the background GC thread so it inherits a masked SIGTERM disposition and cannot run the foreground forwarding handler.
                    unsafe {
                        let mut mask: libc::sigset_t = std::mem::zeroed();
                        let mut old_mask: libc::sigset_t = std::mem::zeroed();
                        libc::sigemptyset(&mut mask);
                        libc::sigaddset(&mut mask, libc::SIGTERM);
                        if libc::pthread_sigmask(libc::SIG_BLOCK, &mask, &mut old_mask) == 0 {
                            let handle = std::thread::spawn(move || {
                                crate::store::prune_candidates_detached(
                                    &root,
                                    &objects,
                                    &gc_lock,
                                    &store_lock,
                                    &slot_for_gc,
                                    gc_candidates,
                                );
                            });
                            libc::pthread_sigmask(
                                libc::SIG_SETMASK,
                                &old_mask,
                                std::ptr::null_mut(),
                            );
                            Some(handle)
                        } else {
                            crate::fs_util::debug_log(
                                "lease",
                                "skipping detached GC thread because SIGTERM masking failed",
                            );
                            None
                        }
                    }
                };
                #[cfg(not(unix))]
                let spawn_res = Some(std::thread::spawn(move || {
                    crate::store::prune_candidates_detached(
                        &root,
                        &objects,
                        &gc_lock,
                        &store_lock,
                        &slot_for_gc,
                        gc_candidates,
                    );
                }));
                spawn_res
            }
        } else {
            None
        };
        Ok(Self {
            _lock: lease_lock,
            target,
            meta,
            start,
            prev_lock_state,
            prev_toolchain_key,
            gc_thread,
        })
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
        write_json(&path.join("meta.json"), &meta)?;
        let child = path.join("child.json");
        if ensure_regular(&child).is_ok() {
            let _ = fs::remove_file(child);
        }
        Ok(())
    }

    pub(crate) fn finish(
        self,
        pack_test: bool,
        in_place_eligible: bool,
        lean_test: bool,
    ) -> Result<()> {
        let Self {
            target,
            mut meta,
            start,
            _lock,
            gc_thread,
            ..
        } = self;
        if let Some(handle) = gc_thread {
            let _ = handle.join();
        }
        let path = target.parent().context("missing slot")?.to_owned();
        let measured = pack::size(&target).ok();
        ensure_dir(&path)?;
        meta.running = false;
        if let Some(bytes) = measured {
            meta.bytes = bytes;
        }
        meta.toolchain_key = crate::metadata::toolchain_key_from_rustc_info(&target, lean_test);
        let lock_path = meta.project.join("Cargo.lock");
        meta.lock_hash = sha256_file(&lock_path, 16 << 20).ok().flatten();
        meta.lock_packages = if meta.lock_hash.is_some() {
            lockfile::lock_package_fingerprints(&lock_path).unwrap_or_default()
        } else {
            Vec::new()
        };
        meta.last_used = now_secs();
        meta.builds = meta.builds.saturating_add(1);
        meta.cost_ms = meta
            .cost_ms
            .max(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
        write_json(&path.join("meta.json"), &meta)?;
        let child = path.join("child.json");
        if ensure_regular(&child).is_ok() {
            let _ = fs::remove_file(child);
        }
        let finished_builds = meta.builds;
        let finished_last_used = meta.last_used;
        let slot_id = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned();
        drop(_lock);

        let mut store = Store::open()?;
        ensure!(path == store.slots.join(meta.id()?), "wrong storage root");
        store.apply_default_policy();
        let bg_pack = store.policy.background_pack;
        let bg_in_place = store.policy.background_pack_in_place;
        let has_output = measured.is_some_and(|b| b > 0);
        let in_place_supported =
            bg_in_place && crate::os_compress::detect_backend(&store.root).is_supported();
        let run_bg_in_place =
            in_place_eligible && in_place_supported && store.policy.enabled && has_output;
        let run_bg_pack =
            pack_test && store.policy.enabled && has_output && (bg_pack || bg_in_place);
        let run_pack = pack_test && store.policy.enabled && has_output && !run_bg_in_place;
        let sync_pack_size = if run_pack && !run_bg_pack {
            measured
        } else {
            None
        };
        if sync_pack_size.is_some()
            && is_plain_dir(&path)
            && let Ok(Some(_pack_lock)) = try_open_lock_exclusive(&path.join("lease.lock"))
            && let Ok(mut current) = read_json::<Meta>(&path.join("meta.json"))
            && !current.running
            && current.builds == finished_builds
            && current.last_used == finished_last_used
            && let Ok(actual_size) = pack::size(&target)
        {
            match store.pack_test(&path, &current, actual_size) {
                Ok(()) => {
                    current.bytes = pack::size(&target).unwrap_or(0);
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
        let needs_bg_maintain = (bg_pack || bg_in_place)
            && bg_worker_in_place.is_none()
            && store.policy.enabled
            && store.needs_maintenance(Some(meta.bytes))
            && !low_space;
        let needs_sync_maintain = store.policy.enabled
            && store.needs_maintenance(Some(meta.bytes))
            && !needs_bg_maintain
            && (bg_worker_in_place.is_none() || low_space);
        if let Some(worker_in_place) = bg_worker_in_place {
            let also_bg_maintain =
                !low_space && store.policy.enabled && store.needs_maintenance(Some(meta.bytes));
            if low_space
                && store.policy.enabled
                && let Err(err) = store.maintain(Some(&path), true)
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
        } else if needs_sync_maintain && let Err(err) = store.maintain(Some(&path), true) {
            eprintln!("dyrust: maintenance failed: {err:#}");
        }
        Ok(())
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
}

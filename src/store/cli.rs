use super::*;

fn validate_optional_slot_id(slot_id: Option<&str>) -> Result<()> {
    if let Some(id) = slot_id {
        ensure!(valid_key(id), "invalid slot id");
    }
    Ok(())
}

fn resolve_prune_policy(base: Policy, all: bool, limits: &crate::PruneLimits) -> Result<Policy> {
    if all {
        return Ok(Policy {
            enabled: true,
            inactive_days: Some(0),
            ..Policy::default()
        });
    }
    if limits.any_retention_limit_set()
        || limits.pool_max_size.is_some()
        || limits.hot_max_size.is_some()
    {
        let mut policy = Policy::default();
        policy.merge(limits.clone().into_limits())?;
        return Ok(policy);
    }
    if limits.host_volume.is_some() {
        let mut policy = base;
        policy.merge(limits.clone().into_limits())?;
        return Ok(policy);
    }
    Ok(base)
}

fn merge_cargo_cache_report(report: &mut Value, cache: Value) {
    let extra = cache["planned_removal_bytes"].as_u64().unwrap_or(0);
    report["planned_removal_bytes"] = json!(
        report["planned_removal_bytes"]
            .as_u64()
            .unwrap_or(0)
            .saturating_add(extra)
    );
    if let (Some(actions), Some(cache_actions)) = (
        report["actions"].as_array_mut(),
        cache["actions"].as_array(),
    ) {
        actions.extend(cache_actions.iter().cloned());
    }
    report["cargo_cache"] = cache;
}

pub(super) fn reclaim_orphans_and_expired_incrementals_in(store: &mut Store) -> Result<Vec<Value>> {
    let slots = store.inventories()?;
    let scan = store.scan_slots_and_refs(&slots, false, None, false, false)?;
    let mut refs = scan.refs;
    let mut live_inode_refs = scan.live_inode_refs;
    let mut idle = scan.idle;

    let mut plans = Vec::new();
    let mut removed = HashSet::new();
    for slot in &idle {
        if !slot.orphaned || is_slot_quarantined(slot.path) {
            continue;
        }
        let mut state = EvictState {
            apply: true,
            apply_objects: true,
            refs: &mut refs,
            live_inode_refs: &mut live_inode_refs,
            plans: &mut plans,
        };
        let _ = store.evict_slot(slot, "evict_orphan", &mut state)?;
        removed.insert(slot.path);
    }
    for slot in &mut idle {
        if removed.contains(slot.path)
            || is_slot_quarantined(slot.path)
            || !slot.meta.expired(store.policy.incremental_days)
        {
            continue;
        }
        if !slot.archived {
            let target = slot.path.join("target");
            let mut removed_inc = false;
            for path in incremental(&target)? {
                let mut inc_seen = HashSet::new();
                let inc_report = pack::size_pair_with_inodes_tolerant(&path, &mut inc_seen)?;
                if inc_report.slot_logical == 0 {
                    continue;
                }
                plans.push(json!({
                    "action": "incremental",
                    "path": path.to_string_lossy(),
                    "bytes": inc_report.slot_logical,
                }));
                remove_dir_all_safe(&path)?;
                removed_inc = true;
            }
            if removed_inc {
                refresh_slot_bytes(slot.path);
            }
        }
        let _ = store.prune_archived_incrementals(slot, true, true, &mut refs, &mut plans)?;
    }
    for item in fs::read_dir(&store.objects)? {
        let path = item?.path();
        if let Some(k) = path
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| valid_key(s))
            && !refs.contains_key(k)
        {
            let _ = remove_orphan_object(&path, true, &mut plans)?;
        }
    }
    Ok(plans)
}

pub(crate) fn reclaim_orphans_and_expired_incrementals() -> Result<Vec<Value>> {
    if uninitialized_root()?.is_some() {
        return Ok(Vec::new());
    }
    let init = Store::open()?;
    let gc_path = init.gc_lock.clone();
    drop(init);
    let _gc_guard = open_lock(&gc_path)?;
    let mut store = Store::open()?;
    store.apply_default_policy();
    reclaim_orphans_and_expired_incrementals_in(&mut store)
}

pub(crate) fn apply_doctor_optimizations() -> Result<Vec<Value>> {
    let mut actions = Vec::new();
    if uninitialized_root()?.is_some() {
        if let Some(home) = cargo_home::cargo_home_dir()
            && os_compress::detect_backend(&home).is_supported()
            && let Some(action) = cargo_home::compress_cache(true, false)?
        {
            actions.push(action);
        }
        return Ok(actions);
    }
    let readonly = Store::open_readonly()?;
    let (readonly_slots, incompatible) = readonly.inventories_readonly()?;
    ensure!(
        incompatible.is_empty(),
        "managed storage contains {} incompatible slot(s); use a fresh DYRUST_STORAGE_DIR or remove legacy slots first",
        incompatible.len()
    );
    for (slot_path, _) in &readonly_slots {
        if slot_path.join("archive.json").try_exists()? {
            let _ = SlotArchive::read(slot_path)?;
        }
    }
    let _ = PoolIndex::load(&readonly.root)?;
    drop(readonly);
    let disabled = is_policy_disabled_readonly()?;
    if !disabled {
        let mut store = Store::open()?;
        store.apply_default_policy();
        if !store.policy.background_pack && !store.policy.background_pack_in_place {
            let empty_limits = crate::Limits {
                max_size: None,
                min_free_space: None,
                inactive_days: None,
                incremental_days: None,
                cold_days: None,
                host_volume: None,
                pool_max_size: None,
                hot_max_size: None,
            };
            apply_policy_limits(
                &mut store.policy,
                store.configured,
                empty_limits,
                Some(BackgroundPackMode::InPlace),
            )?;
            write_json_atomic(&store.root.join("policy.json"), &store.policy, true)?;
            actions.push(json!({
                "action": "enable_background_policy",
                "mode": "in_place",
                "path": store.root.join("policy.json").to_string_lossy(),
            }));
        }
    }
    actions.extend(reclaim_orphans_and_expired_incrementals()?);
    let init = Store::open()?;
    let root = init.root.clone();
    let gc_lock_path = init.gc_lock.clone();
    let backend = os_compress::detect_backend(&root);
    if backend.is_supported() {
        drop(init);
        let outcome = pack_slots_unlocked(PackUnlockedOpts {
            gc_lock_path: &gc_lock_path,
            min_age_days: 0,
            cold_only: false,
            in_place: true,
            in_place_fast: false,
            include_target: true,
            include_cargo_home: true,
            only_slot: None,
            skip_slot: None,
            host_volume_override: None,
            pool_max_size_override: None,
            require_enabled: true,
            yield_on_demand: false,
        })?;
        actions.extend(outcome.plans);
    } else if !disabled {
        let idle_slots: Vec<PathBuf> = init
            .inventories()?
            .into_iter()
            .filter(|(_, m)| !m.running)
            .map(|(p, _)| p)
            .collect();
        drop(init);
        if idle_slots.len() >= 2
            && let Ok((dedup_stats, _)) =
                hot::dedup_live_slots(&idle_slots, &root.join(".dyrust-hot.lock"))
            && dedup_stats.files_deduplicated > 0
        {
            actions.push(json!({
                "action": "dedup_live",
                "path": root.join("slots").to_string_lossy(),
                "files_deduplicated": dedup_stats.files_deduplicated,
                "reflinked": dedup_stats.reflinked,
                "hardlinked": dedup_stats.hardlinked,
                "bytes": dedup_stats.saved_bytes,
            }));
        }
    }
    Ok(actions)
}

pub(crate) fn execute(command: CommandKind) -> Result<i32> {
    if let CommandKind::Prune {
        storage_dir: Some(dir),
        ..
    } = &command
    {
        ensure!(dir.is_absolute(), "DYRUST_STORAGE_DIR must be absolute");
        let _ = STORAGE_DIR_OVERRIDE.set(dir.clone());
    }
    match &command {
        CommandKind::Pack { slot_id, .. } => validate_optional_slot_id(slot_id.as_deref())?,
        CommandKind::Prune { protect_slot, .. } => {
            validate_optional_slot_id(protect_slot.as_deref())?;
        }
        _ => {}
    }
    if let CommandKind::Pack {
        apply,
        background,
        if_enabled: true,
        json,
        ..
    } = &command
        && (!*apply || *background)
        && (!settings::Settings::load()?.enabled
            || uninitialized_root()?.is_some()
            || is_policy_disabled_readonly()?)
    {
        if *json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"skipped": true}))?
            );
        }
        return Ok(0);
    }
    if let CommandKind::Pack {
        apply: true,
        min_age_days,
        archive,
        cold_only,
        in_place,
        in_place_fast,
        include_target,
        background: true,
        slot_id,
        if_enabled,
        json,
        ..
    } = &command
    {
        validate_optional_slot_id(slot_id.as_deref())?;
        let root = storage_base()?.join("managed-v1");
        let mode = resolve_pack_mode(
            &root,
            *archive,
            *cold_only,
            *in_place,
            *in_place_fast,
            *include_target,
        );
        let age = min_age_days.to_string();
        let mut args = vec![
            "pack",
            "--apply",
            "--background-worker",
            "--min-age-days",
            &age,
        ];
        if *if_enabled {
            args.push("--if-enabled");
        }
        if *archive {
            args.push("--archive");
        }
        if *cold_only {
            args.push("--cold-only");
        }
        if *in_place {
            args.push("--in-place");
        }
        if *in_place_fast {
            args.push("--in-place-fast");
        }
        if *include_target {
            args.push("--include-target");
        }
        if let Some(id) = slot_id {
            args.push("--slot-id");
            args.push(id);
        }
        let pid = spawn_self_detached(&args)?;
        if *json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "background": true,
                    "pid": pid,
                    "applied": false,
                    "archive": archive,
                    "cold_only": mode.cold_only,
                    "in_place": mode.in_place,
                    "in_place_fast": mode.in_place_fast,
                    "include_target": mode.include_target,
                    "slot_id": slot_id,
                }))?
            );
        } else {
            println!("Started background pack (pid {pid})");
        }
        return Ok(0);
    }
    if let CommandKind::Prune {
        apply: false,
        if_enabled: true,
        json,
        ..
    } = &command
        && (!settings::Settings::load()?.enabled
            || uninitialized_root()?.is_some()
            || is_policy_disabled_readonly()?)
    {
        if *json {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"skipped": true}))?
            );
        }
        return Ok(0);
    }
    if let CommandKind::Prune {
        limits,
        cargo_cache: true,
        all: false,
        if_enabled: false,
        apply,
        json,
        ..
    } = &command
        && !limits.any_limit_set()
    {
        let cache = cargo_home::prune_cache(*apply)?;
        if *json {
            println!("{}", serde_json::to_string_pretty(&cache)?);
        } else {
            print!("{}", display::render_cargo_cache_prune(&cache));
        }
        return Ok(0);
    }
    if let CommandKind::Policy {
        limits,
        background: false,
        sync: false,
        background_pack: false,
        background_pack_in_place: false,
        disable: false,
        reset: false,
        json,
    } = &command
        && !limits.any_limit_set()
        && let Some(root) = uninitialized_root()?
    {
        let policy = Policy::built_in_defaults();
        let report = json!({ "root": root.to_string_lossy(), "policy": policy, "exists": false });
        if *json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print!("{}", display::render(ReportKind::Policy, &root, &report));
        }
        return Ok(0);
    }
    if let CommandKind::Pack {
        apply: true,
        min_age_days,
        archive,
        cold_only,
        in_place,
        in_place_fast,
        include_target,
        background: false,
        slot_id,
        if_enabled,
        background_worker,
        json,
        ..
    } = &command
    {
        let is_worker = *if_enabled || *background_worker;
        let run_pack = || -> Result<Option<(PathBuf, Value)>> {
            validate_optional_slot_id(slot_id.as_deref())?;
            if *if_enabled
                && (!settings::Settings::load()?.enabled
                    || uninitialized_root()?.is_some()
                    || is_policy_disabled_readonly()?)
            {
                return Ok(None);
            }
            execute_pack_apply(PackApplyOpts {
                min_age_days: *min_age_days,
                archive: *archive,
                cold_only: *cold_only,
                in_place: *in_place,
                in_place_fast: *in_place_fast,
                include_target: *include_target,
                only_slot: slot_id.as_deref(),
                require_enabled: *if_enabled,
                yield_on_demand: is_worker,
            })
            .map(Some)
        };
        let res = run_pack();
        if is_worker {
            match &res {
                Ok(Some(_)) => record_background_status("pack", true, None),
                Ok(None) => {}
                Err(err) => record_background_status("pack", false, Some(&format!("{err:#}"))),
            }
        }
        match res? {
            None => {
                if *json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({"skipped": true}))?
                    );
                }
            }
            Some((root, mut report)) => {
                if is_worker {
                    report["background_status"] = json!(read_background_status(&root));
                }
                if *json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print!("{}", display::render(ReportKind::Pack, &root, &report));
                }
            }
        }
        return Ok(0);
    }
    if let CommandKind::Prune {
        apply: true,
        limits,
        cargo_cache,
        all,
        if_enabled,
        background_worker,
        protect_slot,
        json,
        ..
    } = command
    {
        let is_worker = if_enabled || background_worker;
        let run_prune = || -> Result<Option<(PathBuf, Value)>> {
            if if_enabled
                && (!settings::Settings::load()?.enabled
                    || uninitialized_root()?.is_some()
                    || is_policy_disabled_readonly()?)
            {
                return Ok(None);
            }
            validate_optional_slot_id(protect_slot.as_deref())?;
            if if_enabled {
                let mut check = Store::open()?;
                check.apply_default_policy();
                if !check.policy.enabled {
                    return Ok(None);
                }
            }
            let init = Store::open()?;
            let gc_path = init.gc_lock.clone();
            drop(init);
            let _gc_ex = open_lock(&gc_path)?;
            let mut store = Store::open()?;
            if if_enabled {
                store.apply_default_policy();
                if !store.policy.enabled {
                    return Ok(None);
                }
            }
            let protected_path = protect_slot.as_deref().map(|id| store.slots.join(id));
            store.apply_default_policy();
            store.policy = resolve_prune_policy(store.policy.clone(), all, &limits)?;
            let mut report = store.collect(CollectOpts {
                apply: true,
                pack_days: None,
                prune: true,
                clear_pool: all,
                keep_recent_quarantine: if_enabled && !all,
                include_quarantined: all,
                gc_exclusive: true,
                protected: protected_path.as_deref(),
                ..Default::default()
            })?;
            let pack_days = if all { None } else { store.policy.cold_days };
            let host_volume = store.policy.host_volume.clone();
            let pool_max_size = store.policy.effective_pool_max_size();
            let root = store.root.clone();
            let initial_last_auto = if if_enabled {
                read_json::<u64>(&store.root.join("last-auto.json")).ok()
            } else {
                None
            };
            drop(store);
            drop(_gc_ex);
            if let Some(days) = pack_days {
                let outcome = pack_slots_unlocked(PackUnlockedOpts {
                    gc_lock_path: &gc_path,
                    min_age_days: days,
                    cold_only: false,
                    in_place: false,
                    in_place_fast: false,
                    include_target: false,
                    include_cargo_home: false,
                    only_slot: None,
                    skip_slot: protect_slot.as_deref(),
                    host_volume_override: host_volume,
                    pool_max_size_override: Some(pool_max_size),
                    require_enabled: if_enabled,
                    yield_on_demand: is_worker,
                })?;
                if let Some(actions) = report["actions"].as_array_mut() {
                    actions.extend(outcome.plans);
                }
                if outcome.harvested
                    && let Ok(updated_pool) = PoolIndex::load(&root)
                {
                    report["pool_crates"] = json!(updated_pool.crate_count());
                    report["pool_logical_bytes"] = json!(updated_pool.total_logical_bytes());
                }
                report["free_after_bytes"] = json!(available_space(&root)?);
            }
            if if_enabled && let Ok(mut after) = Store::open() {
                after.apply_default_policy();
                if after.policy.enabled
                    && read_json::<u64>(&after.root.join("last-auto.json")).ok()
                        == initial_last_auto
                {
                    let _ = write_json(&after.root.join("last-auto.json"), &now_secs());
                }
            }
            if cargo_cache {
                merge_cargo_cache_report(&mut report, cargo_home::prune_cache(true)?);
            }
            Ok(Some((root, report)))
        };
        let res = run_prune();
        if is_worker {
            match &res {
                Ok(Some(_)) => record_background_status("prune", true, None),
                Ok(None) => {}
                Err(err) => record_background_status("prune", false, Some(&format!("{err:#}"))),
            }
        }
        match res? {
            None => {
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({"skipped": true}))?
                    );
                }
            }
            Some((root, mut report)) => {
                if is_worker {
                    report["background_status"] = json!(read_background_status(&root));
                }
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print!("{}", display::render(ReportKind::Prune, &root, &report));
                }
            }
        }
        return Ok(0);
    }
    if let CommandKind::Pack {
        apply: false,
        min_age_days,
        archive,
        cold_only,
        in_place,
        in_place_fast,
        include_target,
        background: false,
        slot_id,
        if_enabled,
        json,
        ..
    } = &command
    {
        validate_optional_slot_id(slot_id.as_deref())?;
        if let Some(root) = uninitialized_root()? {
            let mut report = uninitialized_managed_report(&root);
            let mode = resolve_pack_mode(
                &root,
                *archive,
                *cold_only,
                *in_place,
                *in_place_fast,
                *include_target,
            );
            if mode.in_place
                && mode.include_cargo_home
                && slot_id.is_none()
                && let Some(action) = cargo_home::compress_cache(false, mode.in_place_fast)?
                && let Some(actions) = report["actions"].as_array_mut()
            {
                actions.push(action);
            }
            if *json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", display::render(ReportKind::Pack, &root, &report));
            }
            return Ok(0);
        }
        let mut store = Store::open_readonly()?;
        store.apply_default_policy();
        if *if_enabled && !store.policy.enabled {
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"skipped": true}))?
                );
            }
            return Ok(0);
        }
        let mode = resolve_pack_mode(
            &store.root,
            *archive,
            *cold_only,
            *in_place,
            *in_place_fast,
            *include_target,
        );
        let report = store.collect(CollectOpts {
            apply: false,
            pack_days: Some(*min_age_days),
            cold_only: mode.cold_only,
            in_place: mode.in_place,
            in_place_fast: mode.in_place_fast,
            include_target: mode.include_target,
            include_cargo_home: mode.include_cargo_home,
            only_slot: slot_id.as_deref(),
            ..Default::default()
        })?;
        if *json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print!(
                "{}",
                display::render(ReportKind::Pack, &store.root, &report)
            );
        }
        return Ok(0);
    }
    if let CommandKind::Prune {
        apply: false,
        limits,
        cargo_cache,
        all,
        if_enabled,
        protect_slot,
        json,
        ..
    } = &command
    {
        validate_optional_slot_id(protect_slot.as_deref())?;
        if let Some(root) = uninitialized_root()? {
            let policy = resolve_prune_policy(Policy::built_in_defaults(), *all, limits)?;
            if *if_enabled && !policy.enabled {
                if *json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({"skipped": true}))?
                    );
                }
                return Ok(0);
            }
            let host_free = policy
                .host_volume
                .as_ref()
                .map(available_space)
                .transpose()?;
            let mut report = uninitialized_managed_report(&root);
            let floor = policy.min_free_space.unwrap_or_default();
            let free = report["free_before_bytes"].as_u64().unwrap_or(0);
            let free_deficit = floor
                .saturating_sub(free)
                .max(host_free.map_or(0, |hf| floor.saturating_sub(hf)));
            report["policy"] = serde_json::to_value(&policy)?;
            report["host_free_bytes"] = json!(host_free);
            report["requested_bytes"] = json!(free_deficit);
            if *cargo_cache {
                merge_cargo_cache_report(&mut report, cargo_home::prune_cache(false)?);
            }
            if *json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", display::render(ReportKind::Prune, &root, &report));
            }
            return Ok(0);
        }
        let mut store = Store::open_readonly()?;
        if *if_enabled {
            store.apply_default_policy();
            if !store.policy.enabled {
                if *json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({"skipped": true}))?
                    );
                }
                return Ok(0);
            }
        }
        let protected_path = protect_slot.as_deref().map(|id| store.slots.join(id));
        store.apply_default_policy();
        store.policy = resolve_prune_policy(store.policy.clone(), *all, limits)?;
        let mut report = store.collect(CollectOpts {
            apply: false,
            pack_days: store.policy.cold_days,
            prune: true,
            clear_pool: *all,
            keep_recent_quarantine: *if_enabled && !*all,
            include_quarantined: *all,
            protected: protected_path.as_deref(),
            ..Default::default()
        })?;
        if *cargo_cache {
            merge_cargo_cache_report(&mut report, cargo_home::prune_cache(false)?);
        }
        if *json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            print!(
                "{}",
                display::render(ReportKind::Prune, &store.root, &report)
            );
        }
        return Ok(0);
    }
    let mut store = Store::open()?;
    if let CommandKind::Prune {
        if_enabled: true,
        json,
        ..
    } = &command
    {
        store.apply_default_policy();
        if !store.policy.enabled {
            if *json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({"skipped": true}))?
                );
            }
            return Ok(0);
        }
    }
    let (kind, report, json) = match command {
        CommandKind::Policy {
            limits,
            background,
            sync,
            background_pack,
            background_pack_in_place,
            disable,
            reset,
            json,
        } => {
            let bg_mode = if background || background_pack_in_place {
                Some(BackgroundPackMode::InPlace)
            } else if background_pack {
                Some(BackgroundPackMode::Pack)
            } else if sync {
                Some(BackgroundPackMode::Sync)
            } else {
                None
            };
            if disable {
                store.apply_default_policy();
                store.policy.enabled = false;
                write_json(&store.root.join("policy.json"), &store.policy)?;
            } else if reset {
                let config = store.root.join("policy.json");
                if config.try_exists()? {
                    ensure_regular(&config)?;
                    fs::remove_file(config)?;
                }
                store.configured = false;
                store.policy = Policy::built_in_defaults();
            } else if limits.any_limit_set() || bg_mode.is_some() {
                apply_policy_limits(
                    &mut store.policy,
                    store.configured,
                    limits.into_limits(),
                    bg_mode,
                )?;
                write_json(&store.root.join("last-auto.json"), &0_u64)?;
                write_json(&store.root.join("policy.json"), &store.policy)?;
            } else {
                store.apply_default_policy();
            }
            (
                ReportKind::Policy,
                json!({"root": store.root.to_string_lossy(), "policy": store.policy, "exists": true}),
                json,
            )
        }
        CommandKind::Pack { .. }
        | CommandKind::Prune { .. }
        | CommandKind::Status { .. }
        | CommandKind::Scan { .. }
        | CommandKind::Setup { .. }
        | CommandKind::Doctor { .. } => {
            anyhow::bail!("internal error: command already handled");
        }
    };
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", display::render(kind, &store.root, &report));
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_cargo_cache_report_accumulates_bytes_and_appends_actions() {
        let mut report = json!({
            "planned_removal_bytes": 100u64,
            "actions": [{ "action": "slot_evict" }],
        });
        let cache = json!({
            "planned_removal_bytes": 250u64,
            "actions": [{ "action": "cargo_cache_rm" }],
        });
        merge_cargo_cache_report(&mut report, cache.clone());
        assert_eq!(report["planned_removal_bytes"], 350);
        assert_eq!(report["actions"].as_array().unwrap().len(), 2);
        assert_eq!(report["cargo_cache"], cache);

        let mut max_report = json!({
            "planned_removal_bytes": u64::MAX - 5,
            "actions": [],
        });
        merge_cargo_cache_report(
            &mut max_report,
            json!({ "planned_removal_bytes": 100u64, "actions": [] }),
        );
        assert_eq!(max_report["planned_removal_bytes"], u64::MAX);
    }
}

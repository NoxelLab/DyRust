use crate::policy::Policy;
use serde::Serialize;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Serialize)]
pub(super) struct SlotSummary {
    #[serde(serialize_with = "crate::fs_util::serialize_path_lossy")]
    pub project: PathBuf,
    pub target_dir: String,
    pub slot: String,
    pub active: bool,
    pub archived: bool,
    pub orphaned: bool,
    pub packed_profiles: Vec<String>,
    pub unpacked_profiles: Vec<String>,
    pub bytes: u64,
    pub disk_bytes: u64,
    pub logical_bytes: u64,
    pub seeded_bytes: u64,
    pub last_used: u64,
    pub builds: u64,
    pub rebuild_ms: u64,
}

#[derive(Default, Clone, Copy)]
pub(super) struct ObjectUsageBreakdown {
    pub archive_objects_bytes: u64,
    pub pool_objects_bytes: u64,
    pub pool_only_objects_bytes: u64,
}

#[derive(Serialize)]
pub(super) struct ManagedReport<'a> {
    #[serde(serialize_with = "crate::fs_util::serialize_path_lossy")]
    pub root: &'a PathBuf,
    pub policy: &'a Policy,
    pub slots: Vec<SlotSummary>,
    pub incompatible_slots: Vec<Value>,
    pub active_excluded: usize,
    pub quarantine_bytes: u64,
    pub before_bytes: u64,
    pub before_disk_bytes: u64,
    pub hot_bytes: u64,
    pub hot_disk_bytes: u64,
    pub disk_saved_bytes: u64,
    pub in_place_backend: &'static str,
    pub in_place_supported: bool,
    pub total_logical_bytes: u64,
    pub saved_bytes: u64,
    pub saved_percent: f64,
    pub objects_bytes: u64,
    pub archive_objects_bytes: u64,
    pub pool_objects_bytes: u64,
    pub pool_only_objects_bytes: u64,
    pub pool_crates: usize,
    pub pool_logical_bytes: u64,
    pub free_before_bytes: Option<u64>,
    pub host_free_bytes: Option<u64>,
    pub requested_bytes: u64,
    pub planned_removal_bytes: u64,
    pub free_after_bytes: Option<u64>,
    pub applied: bool,
    pub gc_deferred: bool,
    pub background_status: Option<Value>,
    pub actions: Vec<Value>,
}

impl<'a> ManagedReport<'a> {
    pub(super) fn uninitialized(
        root: &'a PathBuf,
        policy: &'a Policy,
        in_place_backend: &'static str,
        in_place_supported: bool,
        free: Option<u64>,
    ) -> Self {
        Self {
            root,
            policy,
            slots: Vec::new(),
            incompatible_slots: Vec::new(),
            active_excluded: 0,
            quarantine_bytes: 0,
            before_bytes: 0,
            before_disk_bytes: 0,
            hot_bytes: 0,
            hot_disk_bytes: 0,
            disk_saved_bytes: 0,
            in_place_backend,
            in_place_supported,
            total_logical_bytes: 0,
            saved_bytes: 0,
            saved_percent: 0.0,
            objects_bytes: 0,
            archive_objects_bytes: 0,
            pool_objects_bytes: 0,
            pool_only_objects_bytes: 0,
            pool_crates: 0,
            pool_logical_bytes: 0,
            free_before_bytes: free,
            host_free_bytes: None,
            requested_bytes: 0,
            planned_removal_bytes: 0,
            free_after_bytes: free,
            applied: false,
            gc_deferred: false,
            background_status: None,
            actions: Vec::new(),
        }
    }
}

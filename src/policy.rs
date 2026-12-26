use crate::{Limits, fs_util::is_plain_dir, pool};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackgroundPackMode {
    Sync,
    Pack,
    InPlace,
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub(crate) struct Policy {
    pub enabled: bool,
    pub max_size: Option<u64>,
    pub min_free_space: Option<u64>,
    pub inactive_days: Option<u64>,
    pub incremental_days: Option<u64>,
    pub cold_days: Option<u64>,
    pub host_volume: Option<PathBuf>,
    #[serde(default)]
    pub background_pack: bool,
    #[serde(default)]
    pub background_pack_in_place: bool,
    #[serde(default)]
    pub pool_max_size: Option<u64>,
    #[serde(default)]
    pub hot_max_size: Option<u64>,
}

impl Policy {
    pub(crate) fn built_in_defaults() -> Self {
        Self {
            enabled: true,
            max_size: Some(20 << 30),
            min_free_space: Some(2 << 30),
            incremental_days: Some(3),
            cold_days: Some(7),
            inactive_days: Some(30),
            host_volume: None,
            background_pack: false,
            background_pack_in_place: false,
            pool_max_size: Some(pool::DEFAULT_POOL_MAX_BYTES),
            hot_max_size: None,
        }
    }

    pub(crate) fn effective_pool_max_size(&self) -> u64 {
        self.pool_max_size.unwrap_or_else(|| {
            self.max_size.map_or(pool::DEFAULT_POOL_MAX_BYTES, |m| {
                (m / 4).min(pool::DEFAULT_POOL_MAX_BYTES)
            })
        })
    }

    pub(crate) fn effective_hot_max_size(&self) -> u64 {
        if let Some(explicit) = self.hot_max_size {
            return explicit;
        }
        let pool_max = self.effective_pool_max_size();
        if pool_max == 0 {
            0
        } else {
            (pool_max / 2).min(1 << 30)
        }
    }

    pub(crate) fn has_retention_limit(&self) -> bool {
        self.max_size.is_some()
            || self.min_free_space.is_some()
            || self.inactive_days.is_some()
            || self.incremental_days.is_some()
            || self.cold_days.is_some()
    }

    pub(crate) fn has_any_limit(&self) -> bool {
        self.has_retention_limit() || self.pool_max_size.is_some() || self.hot_max_size.is_some()
    }

    pub(crate) fn merge(&mut self, opts: Limits) -> Result<()> {
        if let Some(path) = opts.host_volume {
            ensure!(
                path.is_absolute() && is_plain_dir(&path),
                "host volume must be an existing absolute directory"
            );
            self.host_volume = Some(path);
        }
        self.max_size = opts.max_size.or(self.max_size);
        self.min_free_space = opts.min_free_space.or(self.min_free_space);
        self.inactive_days = opts.inactive_days.or(self.inactive_days);
        self.incremental_days = opts.incremental_days.or(self.incremental_days);
        self.cold_days = opts.cold_days.or(self.cold_days);
        self.pool_max_size = opts.pool_max_size.or(self.pool_max_size);
        self.hot_max_size = opts.hot_max_size.or(self.hot_max_size);
        ensure!(self.has_any_limit(), "specify a storage limit or age");
        Ok(())
    }
}

pub(crate) fn apply_policy_limits(
    policy: &mut Policy,
    configured: bool,
    limits: Limits,
    background_mode: Option<BackgroundPackMode>,
) -> Result<()> {
    if limits.any_retention_limit_set() {
        let prev = if configured {
            policy.clone()
        } else {
            Policy::built_in_defaults()
        };
        *policy = Policy {
            background_pack: prev.background_pack,
            background_pack_in_place: prev.background_pack_in_place,
            pool_max_size: prev.pool_max_size,
            hot_max_size: prev.hot_max_size,
            host_volume: prev.host_volume,
            ..Policy::default()
        };
    } else if !configured {
        *policy = Policy::built_in_defaults();
    } else if !policy.has_retention_limit() {
        let defaults = Policy::built_in_defaults();
        policy.max_size = defaults.max_size;
        policy.min_free_space = defaults.min_free_space;
        policy.incremental_days = defaults.incremental_days;
        policy.cold_days = defaults.cold_days;
        policy.inactive_days = defaults.inactive_days;
        if policy.pool_max_size.is_none() {
            policy.pool_max_size = defaults.pool_max_size;
        }
    }
    if limits.any_limit_set() {
        policy.merge(limits)?;
    }
    if let Some(mode) = background_mode {
        match mode {
            BackgroundPackMode::Sync => {
                policy.background_pack = false;
                policy.background_pack_in_place = false;
            }
            BackgroundPackMode::Pack => {
                policy.background_pack = true;
                policy.background_pack_in_place = false;
            }
            BackgroundPackMode::InPlace => {
                policy.background_pack = false;
                policy.background_pack_in_place = true;
            }
        }
    }
    policy.enabled = true;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_limits() -> Limits {
        Limits {
            max_size: None,
            min_free_space: None,
            inactive_days: None,
            incremental_days: None,
            cold_days: None,
            host_volume: None,
            pool_max_size: None,
            hot_max_size: None,
        }
    }

    #[test]
    fn policy_background_toggle_preserves_default_retention_limits() -> Result<()> {
        let mut policy = Policy::built_in_defaults();
        apply_policy_limits(
            &mut policy,
            false,
            empty_limits(),
            Some(BackgroundPackMode::Pack),
        )?;
        assert!(policy.background_pack);
        assert!(!policy.background_pack_in_place);
        assert_eq!(policy.pool_max_size, Some(pool::DEFAULT_POOL_MAX_BYTES));
        assert_eq!(policy.max_size, Some(20 << 30));
        assert_eq!(policy.cold_days, Some(7));
        assert_eq!(policy.inactive_days, Some(30));

        let pool_only = Limits {
            pool_max_size: Some(512 << 20),
            hot_max_size: Some(64 << 20),
            ..empty_limits()
        };
        apply_policy_limits(&mut policy, true, pool_only, None)?;
        assert!(policy.background_pack);
        assert_eq!(policy.pool_max_size, Some(512 << 20));
        assert_eq!(policy.hot_max_size, Some(64 << 20));
        assert_eq!(policy.effective_hot_max_size(), 64 << 20);
        assert_eq!(policy.max_size, Some(20 << 30));

        apply_policy_limits(
            &mut policy,
            true,
            empty_limits(),
            Some(BackgroundPackMode::InPlace),
        )?;
        assert!(!policy.background_pack);
        assert!(policy.background_pack_in_place);

        let retention_only = Limits {
            max_size: Some(10 << 30),
            ..empty_limits()
        };
        apply_policy_limits(&mut policy, true, retention_only, None)?;
        assert!(!policy.background_pack);
        assert!(policy.background_pack_in_place);
        assert_eq!(policy.pool_max_size, Some(512 << 20));
        assert_eq!(policy.hot_max_size, Some(64 << 20));
        assert_eq!(policy.max_size, Some(10 << 30));
        assert_eq!(policy.cold_days, None);

        apply_policy_limits(
            &mut policy,
            true,
            empty_limits(),
            Some(BackgroundPackMode::Sync),
        )?;
        assert!(!policy.background_pack);
        assert!(!policy.background_pack_in_place);
        Ok(())
    }

    #[test]
    fn hot_max_size_overrides_pool_linked_default() {
        let mut policy = Policy::built_in_defaults();
        assert_eq!(
            policy.effective_hot_max_size(),
            (pool::DEFAULT_POOL_MAX_BYTES / 2).min(1 << 30)
        );
        policy.hot_max_size = Some(0);
        assert_eq!(policy.effective_hot_max_size(), 0);
        policy.pool_max_size = Some(0);
        policy.hot_max_size = Some(32 << 20);
        assert_eq!(policy.effective_hot_max_size(), 32 << 20);
        policy.hot_max_size = None;
        assert_eq!(policy.effective_hot_max_size(), 0);
    }

    #[test]
    fn host_volume_alone_is_rejected_on_empty_but_merges_into_defaults() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let mut empty = Policy::default();
        assert!(
            empty
                .merge(Limits {
                    host_volume: Some(temp.path().to_owned()),
                    ..empty_limits()
                })
                .is_err()
        );

        let limits = Limits {
            host_volume: Some(temp.path().to_owned()),
            ..empty_limits()
        };
        let mut policy = Policy::built_in_defaults();
        apply_policy_limits(&mut policy, true, limits, None)?;
        assert_eq!(policy.host_volume.as_deref(), Some(temp.path()));
        assert_eq!(policy.max_size, Some(20 << 30));
        assert_eq!(policy.inactive_days, Some(30));

        let mut disabled_empty = Policy::default();
        apply_policy_limits(
            &mut disabled_empty,
            true,
            empty_limits(),
            Some(BackgroundPackMode::Pack),
        )?;
        assert!(disabled_empty.enabled);
        assert!(disabled_empty.background_pack);
        assert_eq!(disabled_empty.max_size, Some(20 << 30));
        assert_eq!(disabled_empty.incremental_days, Some(3));
        assert_eq!(disabled_empty.inactive_days, Some(30));
        Ok(())
    }
}

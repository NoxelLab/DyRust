use anyhow::{Result, bail};
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Mode {
    Auto,
    Lean,
    Compact,
    Off,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Settings {
    pub mode: Mode,
    pub enabled: bool,
    pub lean_test: bool,
    pub pack_after_test: bool,
}

impl Settings {
    pub(crate) fn load() -> Result<Self> {
        let mode = std::env::var("DYRUST_STORAGE_MODE").unwrap_or_default();
        Self::resolve(
            &mode,
            crate::ci_env_active(),
            std::env::var_os("CARGO_BUILD_BUILD_DIR").is_some(),
        )
    }

    fn resolve(raw_mode: &str, ci: bool, build_dir_override: bool) -> Result<Self> {
        let mode = match raw_mode.trim().to_ascii_lowercase().as_str() {
            "" => {
                if ci {
                    Mode::Off
                } else {
                    Mode::Auto
                }
            }
            "auto" => Mode::Auto,
            "lean" => Mode::Lean,
            "compact" => Mode::Compact,
            "off" => Mode::Off,
            _ => bail!("DYRUST_STORAGE_MODE must be auto, lean, compact or off"),
        };
        Ok(Self {
            mode,
            enabled: mode != Mode::Off && !build_dir_override,
            lean_test: mode == Mode::Lean,
            pack_after_test: mode == Mode::Compact,
        })
    }

    pub(crate) fn report(&self, policy_enabled: bool) -> Value {
        json!({
            "mode": self.mode,
            "enabled": policy_enabled && self.enabled,
            "lean_test": self.lean_test,
            "pack_after_test": self.pack_after_test,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_respect_ci_and_build_dir_override() {
        let auto = Settings::resolve("", false, false).unwrap();
        assert_eq!(auto.mode, Mode::Auto);
        assert!(auto.enabled && !auto.lean_test && !auto.pack_after_test);

        let ci_default = Settings::resolve("", true, false).unwrap();
        assert_eq!(ci_default.mode, Mode::Off);
        assert!(!ci_default.enabled);

        let ci_override = Settings::resolve(" Lean ", true, false).unwrap();
        assert_eq!(ci_override.mode, Mode::Lean);
        assert!(ci_override.enabled && ci_override.lean_test && !ci_override.pack_after_test);

        let compact = Settings::resolve("compact", false, false).unwrap();
        assert!(compact.enabled && !compact.lean_test && compact.pack_after_test);

        let overridden = Settings::resolve("compact", false, true).unwrap();
        assert!(!overridden.enabled);

        let off = Settings::resolve("off", false, false).unwrap();
        assert!(!off.enabled);

        assert!(Settings::resolve("typo", false, false).is_err());
    }
}

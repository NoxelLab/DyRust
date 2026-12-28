use crate::fs_util::{is_plain, is_plain_dir, is_plain_path};
use std::{collections::HashSet, fs, path::Path};

pub(crate) const PROFILE_NAMES: [&str; 5] = ["debug", "release", "doc", "package", "tmp"];
pub(crate) const STANDARD_PROFILES: [&str; 3] = ["debug", "release", "doc"];
pub(crate) const CARGO_MARKERS: [&str; 5] =
    ["deps", ".fingerprint", "build", "incremental", "examples"];
pub(crate) const ADOPTABLE_SUBDIRS: [&str; 6] = [
    "deps",
    "build",
    ".fingerprint",
    "incremental",
    "examples",
    "native",
];
pub(crate) const PACKABLE_SUBDIRS: [&str; 5] =
    ["deps", ".fingerprint", "incremental", "examples", "native"];
pub(crate) const CARGO_LOCK_FILES: [&str; 3] =
    [".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"];

pub(crate) fn is_profile_name(name: &str) -> bool {
    PROFILE_NAMES.contains(&name)
}

pub(crate) fn is_standard_profile(name: &str) -> bool {
    STANDARD_PROFILES.contains(&name)
}

pub(crate) fn has_cargo_marker(dir: &Path) -> bool {
    CARGO_MARKERS.iter().any(|m| is_plain_dir(&dir.join(m)))
}

pub(crate) fn is_cargo_target_dir(dir: &Path) -> bool {
    [
        "CACHEDIR.TAG",
        ".rustc_info.json",
        "debug",
        "release",
        "doc",
    ]
    .iter()
    .any(|m| {
        let p = dir.join(m);
        p.symlink_metadata()
            .is_ok_and(|meta| is_plain_path(&p, &meta))
    })
}

pub(crate) fn is_unit_hash(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn split_pkg_hash(name: &str) -> Option<(&str, &str)> {
    let (pkg, hash) = name.rsplit_once('-')?;
    if is_unit_hash(hash) && !pkg.is_empty() {
        Some((pkg, hash))
    } else {
        None
    }
}

pub(crate) fn strip_hex_suffix(name: &str) -> &str {
    name.rsplit_once('-')
        .filter(|(_, suffix)| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_hexdigit()))
        .map_or(name, |(base, _)| base)
}

pub(crate) fn file_hash(filename: &str) -> Option<&str> {
    let stem = filename.split('.').next().unwrap_or(filename);
    split_pkg_hash(stem).map(|(_, hash)| hash)
}

pub(crate) fn is_build_script_fingerprint(name: &str) -> bool {
    is_run_build_script_fingerprint(name) || name.starts_with("build-script-")
}

pub(crate) fn is_run_build_script_fingerprint(name: &str) -> bool {
    name.starts_with("run-build-script-")
}

pub(crate) fn is_build_script_output(name: &str) -> bool {
    name.starts_with("build-script-") || name.starts_with("build_script_")
}

pub(crate) fn is_v2_unit_subdir(name: &str) -> bool {
    matches!(name, "out" | "fingerprint" | "run" | "artifact")
}

pub(crate) fn is_v2_packable_unit_subdir(name: &str) -> bool {
    matches!(name, "out" | "fingerprint")
}

pub(crate) fn is_v2_build_script_run_unit(unit_dir: &Path) -> bool {
    match unit_dir.join("run").symlink_metadata() {
        Ok(_) => return true,
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => return true,
        Err(_) => {}
    }
    let fp_dir = unit_dir.join("fingerprint");
    match fp_dir.symlink_metadata() {
        Ok(m) if is_plain(&m) && m.is_dir() => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
        _ => return true,
    }
    let Ok(entries) = fs::read_dir(&fp_dir) else {
        return true;
    };
    entries.into_iter().any(|entry| match entry {
        Ok(entry) => entry
            .file_name()
            .to_str()
            .is_some_and(is_run_build_script_fingerprint),
        Err(_) => true,
    })
}

#[cfg(test)]
std::thread_local! {
    static FAIL_V2_UNITS_READ_DIR_ON: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) struct V2UnitsReadDirFailGuard(Option<std::path::PathBuf>);

#[cfg(test)]
impl Drop for V2UnitsReadDirFailGuard {
    fn drop(&mut self) {
        FAIL_V2_UNITS_READ_DIR_ON.with(|slot| {
            *slot.borrow_mut() = self.0.take();
        });
    }
}

#[cfg(test)]
pub(crate) fn fail_v2_units_read_dir_on(path: std::path::PathBuf) -> V2UnitsReadDirFailGuard {
    let prev = FAIL_V2_UNITS_READ_DIR_ON.with(|slot| slot.borrow_mut().replace(path));
    V2UnitsReadDirFailGuard(prev)
}

fn read_dir_checked(dir: &Path) -> std::io::Result<Vec<std::io::Result<fs::DirEntry>>> {
    #[cfg(test)]
    if FAIL_V2_UNITS_READ_DIR_ON.with(|slot| slot.borrow().as_deref() == Some(dir)) {
        return Err(std::io::Error::other("injected v2 read_dir error"));
    }
    Ok(fs::read_dir(dir)?.collect())
}

fn is_v2_build_script_run_unit_strict(unit_dir: &Path) -> anyhow::Result<bool> {
    match unit_dir.join("run").symlink_metadata() {
        Ok(_) => return Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    let fp_dir = unit_dir.join("fingerprint");
    match fp_dir.symlink_metadata() {
        Ok(m) if is_plain(&m) && m.is_dir() => {}
        Ok(_) => anyhow::bail!("unsafe v2 fingerprint directory at {}", fp_dir.display()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    }
    for entry_res in read_dir_checked(&fp_dir)? {
        let entry = entry_res?;
        if entry
            .file_name()
            .to_str()
            .is_some_and(is_run_build_script_fingerprint)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn v2_packable_units_strict(
    profile_root: &Path,
) -> anyhow::Result<HashSet<(String, String)>> {
    let mut units = HashSet::new();
    let build_dir = profile_root.join("build");
    match build_dir.symlink_metadata() {
        Ok(m) if is_plain(&m) && m.is_dir() => {}
        Ok(_) => anyhow::bail!("unsafe build directory at {}", build_dir.display()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(units),
        Err(err) => return Err(err.into()),
    }
    for pkg_res in read_dir_checked(&build_dir)? {
        let pkg = pkg_res?;
        let pkg_path = pkg.path();
        let pkg_meta = pkg_path.symlink_metadata()?;
        anyhow::ensure!(
            is_plain(&pkg_meta),
            "unsafe build package entry at {}",
            pkg_path.display()
        );
        if !pkg_meta.is_dir() {
            continue;
        }
        let Some(pkg_name) = pkg.file_name().to_str().map(str::to_owned) else {
            anyhow::bail!("non-UTF8 build package entry at {}", pkg_path.display());
        };
        for unit_res in read_dir_checked(&pkg_path)? {
            let unit = unit_res?;
            let Some(hash) = unit
                .file_name()
                .to_str()
                .filter(|h| is_unit_hash(h))
                .map(str::to_owned)
            else {
                continue;
            };
            let unit_path = unit.path();
            let unit_meta = unit_path.symlink_metadata()?;
            anyhow::ensure!(
                is_plain(&unit_meta),
                "unsafe build unit entry at {}",
                unit_path.display()
            );
            if !unit_meta.is_dir() {
                continue;
            }
            let has_out = match unit_path.join("out").symlink_metadata() {
                Ok(m) if is_plain(&m) && m.is_dir() => true,
                Ok(_) => anyhow::bail!("unsafe v2 out directory at {}", unit_path.display()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                Err(err) => return Err(err.into()),
            };
            let has_fp = match unit_path.join("fingerprint").symlink_metadata() {
                Ok(m) if is_plain(&m) && m.is_dir() => true,
                Ok(_) => {
                    anyhow::bail!("unsafe v2 fingerprint directory at {}", unit_path.display())
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                Err(err) => return Err(err.into()),
            };
            if (has_out || has_fp) && !is_v2_build_script_run_unit_strict(&unit_path)? {
                units.insert((pkg_name.clone(), hash));
            }
        }
    }
    Ok(units)
}

pub(crate) fn v2_packable_units(profile_root: &Path) -> HashSet<(String, String)> {
    let mut units = HashSet::new();
    let build_dir = profile_root.join("build");
    if !is_plain_dir(&build_dir) {
        return units;
    }
    let Ok(pkgs) = fs::read_dir(&build_dir) else {
        return units;
    };
    for pkg in pkgs.flatten() {
        let pkg_path = pkg.path();
        if !is_plain_dir(&pkg_path) {
            continue;
        }
        let Some(pkg_name) = pkg.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(hashes) = fs::read_dir(&pkg_path) else {
            continue;
        };
        for unit in hashes.flatten() {
            let Some(hash) = unit
                .file_name()
                .to_str()
                .filter(|h| is_unit_hash(h))
                .map(str::to_owned)
            else {
                continue;
            };
            let unit_path = unit.path();
            if !is_plain_dir(&unit_path) {
                continue;
            }
            if (is_plain_dir(&unit_path.join("out"))
                || is_plain_dir(&unit_path.join("fingerprint")))
                && !is_v2_build_script_run_unit(&unit_path)
            {
                units.insert((pkg_name.clone(), hash));
            }
        }
    }
    units
}

pub(crate) fn is_v2_packable_rel_path(rel: &Path, v2_units: &HashSet<(String, String)>) -> bool {
    let mut comps = rel.components().filter_map(|c| c.as_os_str().to_str());
    match (comps.next(), comps.next(), comps.next(), comps.next()) {
        (Some("build"), Some(pkg), Some(hash), Some(sub)) => {
            sub != ".lock" && sub != "run" && v2_units.contains(&(pkg.to_owned(), hash.to_owned()))
        }
        _ => false,
    }
}

pub(crate) fn classify_relative_path(relative: &Path) -> (&'static str, Option<&str>) {
    let mut parts = relative.iter().map(|s| s.to_str().unwrap_or_default());
    while let Some(part) = parts.next() {
        match part {
            "build" => {
                let first = parts.next().unwrap_or_default();
                let second = parts.next();
                if second.is_some_and(is_unit_hash) {
                    let sub = parts.next();
                    let category = match sub {
                        Some("fingerprint") => "cargo.fingerprint",
                        Some("run") => "cargo.build_script",
                        Some("out") => {
                            let file = parts.next().unwrap_or_default();
                            if is_build_script_output(file) {
                                "cargo.build_script"
                            } else if [
                                ".rlib", ".rmeta", ".d", ".so", ".dylib", ".dll", ".a", ".lib",
                                ".pdb",
                            ]
                            .iter()
                            .any(|ext| file.ends_with(ext))
                            {
                                "cargo.deps"
                            } else {
                                "cargo.build_output"
                            }
                        }
                        _ => "cargo.build_output",
                    };
                    return (category, Some(first));
                }
                let category = if second == Some("out") {
                    "cargo.build_output"
                } else {
                    "cargo.build_script"
                };
                return (category, Some(strip_hex_suffix(first)));
            }
            ".fingerprint" | "incremental" => {
                let name = parts.next().unwrap_or_default();
                let category = if part == ".fingerprint" {
                    "cargo.fingerprint"
                } else {
                    "cargo.incremental"
                };
                let owner = if part == "incremental" {
                    name.split('-').next()
                } else {
                    Some(strip_hex_suffix(name))
                };
                return (category, owner);
            }
            "deps" | "examples" => {
                let file = parts.next().unwrap_or_default();
                let stem = file.split('.').next().unwrap_or_default();
                let stem = if file.ends_with(".rlib")
                    || file.ends_with(".rmeta")
                    || file.ends_with(".so")
                    || file.ends_with(".dylib")
                    || file.ends_with(".a")
                {
                    stem.strip_prefix("lib").unwrap_or(stem)
                } else {
                    stem
                };
                return (
                    if part == "deps" {
                        "cargo.deps"
                    } else {
                        "cargo.examples"
                    },
                    Some(strip_hex_suffix(stem)),
                );
            }
            "doc" => return ("cargo.doc", None),
            _ => {}
        }
    }
    ("cargo.other", None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn unit_hash_and_split_pkg_hash_validate_shape() {
        assert!(is_unit_hash("0123456789abcdef"));
        assert!(is_unit_hash("0123456789ABCDEF"));
        assert!(!is_unit_hash("0123456789abcde"));
        assert!(!is_unit_hash("0123456789abcdeg"));

        assert_eq!(
            split_pkg_hash("my-crate-0123456789abcdef"),
            Some(("my-crate", "0123456789abcdef"))
        );
        assert_eq!(split_pkg_hash("-0123456789abcdef"), None);
        assert_eq!(split_pkg_hash("my-crate-1234"), None);
        assert_eq!(
            file_hash("libmy_crate-0123456789abcdef.rlib"),
            Some("0123456789abcdef")
        );
    }

    #[test]
    fn v2_packable_units_skips_build_script_run_units() -> Result<()> {
        let root = tempfile::tempdir()?;
        let profile = root.path().join("debug");
        let ext = profile.join("build/ext/0123456789abcdef");
        let run_dir_unit = profile.join("build/bs_dir/1111111111111111");
        let run_fp_unit = profile.join("build/bs_fp/2222222222222222");
        fs::create_dir_all(ext.join("out"))?;
        fs::create_dir_all(run_dir_unit.join("out"))?;
        fs::create_dir_all(run_dir_unit.join("run"))?;
        fs::create_dir_all(run_fp_unit.join("fingerprint"))?;
        fs::write(run_fp_unit.join("fingerprint/run-build-script-build"), b"1")?;

        let units = v2_packable_units(&profile);
        assert!(units.contains(&("ext".to_owned(), "0123456789abcdef".to_owned())));
        assert!(!units.contains(&("bs_dir".to_owned(), "1111111111111111".to_owned())));
        assert!(!units.contains(&("bs_fp".to_owned(), "2222222222222222".to_owned())));
        assert!(is_v2_packable_rel_path(
            Path::new("build/ext/0123456789abcdef/out/libext.rlib"),
            &units
        ));
        assert!(!is_v2_packable_rel_path(
            Path::new("build/ext/0123456789abcdef/.lock"),
            &units
        ));
        assert!(!is_v2_packable_rel_path(
            Path::new("build/ext/0123456789abcdef/run/stdout"),
            &units
        ));
        Ok(())
    }

    #[test]
    fn classify_relative_path_handles_v1_v2_and_unknown_layouts() {
        assert_eq!(
            classify_relative_path(Path::new("debug/deps/libdemo-0123456789abcdef.rlib")),
            ("cargo.deps", Some("demo"))
        );
        assert_eq!(
            classify_relative_path(Path::new(
                "debug/build/demo/0123456789abcdef/out/libdemo.rlib"
            )),
            ("cargo.deps", Some("demo"))
        );
        assert_eq!(
            classify_relative_path(Path::new("debug/build/demo-0123456789abcdef/out/gen.rs")),
            ("cargo.build_output", Some("demo"))
        );
        assert_eq!(
            classify_relative_path(Path::new(
                "debug/build/demo/0123456789abcdef/fingerprint/lib-demo"
            )),
            ("cargo.fingerprint", Some("demo"))
        );
        assert_eq!(
            classify_relative_path(Path::new("debug/build/demo/0123456789abcdef/run/stdout")),
            ("cargo.build_script", Some("demo"))
        );
        assert_eq!(
            classify_relative_path(Path::new("debug/v3-units/pkg/blob.bin")),
            ("cargo.other", None)
        );
    }

    #[cfg(windows)]
    #[test]
    fn is_cargo_target_dir_accepts_wof_compressed_rustc_info() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let info = temp.path().join(".rustc_info.json");
        fs::write(&info, vec![b' '; 8192])?;
        let backend = crate::os_compress::detect_backend(temp.path());
        assert!(crate::os_compress::compress_file_in_place(&info, backend)?);
        assert!(is_cargo_target_dir(temp.path()));
        Ok(())
    }
}

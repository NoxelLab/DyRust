use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

pub(crate) fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("src")).unwrap();
    fs::create_dir(root.join(".cargo")).unwrap();
    fs::write(
        root.join(".cargo/config.toml"),
        "[build]\ntarget-dir='outside'\n",
    )
    .unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='disk_probe'\nversion='1.0.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "#[test] fn check(){assert_eq!(env!(\"BUILT\"),\"yes\");}",
    )
    .unwrap();
    fs::write(
        root.join("build.rs"),
        r#"fn main(){
        println!("cargo:rustc-env=BUILT=yes");
        std::fs::write(std::path::Path::new(&std::env::var_os("OUT_DIR").unwrap()).join("probe.bin"),vec![5u8;65536]).unwrap();
    }"#,
    )
    .unwrap();
    dir
}

pub(crate) fn cmd(root: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_dyrust"));
    c.current_dir(root)
        .env("DYRUST_STORAGE_DIR", root.join("store"))
        .env("DYRUST_STORAGE_MODE", "auto")
        .env("CARGO_HOME", root.join("cargo-home"))
        .env_remove("DYRUST_STORAGE_SLOT")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .env("CARGO_NET_OFFLINE", "true");
    c
}

pub(crate) fn ok(root: &Path, args: &[&str]) -> Output {
    let output = cmd(root).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

pub(crate) fn report(root: &Path, args: &[&str]) -> Value {
    serde_json::from_slice(&ok(root, args).stdout).unwrap()
}

pub(crate) fn cargo_supports_build_dir(root: &Path) -> bool {
    let metadata = Command::new("cargo")
        .current_dir(root)
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_BUILD_DIR")
        .args(["metadata", "--no-deps", "--format-version=1"])
        .output()
        .unwrap();
    let supported =
        !serde_json::from_slice::<Value>(&metadata.stdout).unwrap()["build_directory"].is_null();
    if !supported && std::env::var_os("DYRUST_REQUIRE_BUILD_DIR").is_some_and(|v| v == "1") {
        panic!("Cargo build_directory support is required when DYRUST_REQUIRE_BUILD_DIR=1");
    }
    supported
}

pub(crate) fn plain_project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='scan_probe'\nversion='1.0.0'\nedition='2021'\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn val() -> u32 { 42 }\n#[test] fn ok() { assert_eq!(val(), 42); }\n",
    )
    .unwrap();
    dir
}

#[cfg(unix)]
pub(crate) fn file_inode_id(path: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    let m = fs::symlink_metadata(path).unwrap();
    (m.dev(), m.ino())
}

#[cfg(windows)]
pub(crate) fn file_inode_id(path: &Path) -> (u64, u64) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let file = fs::File::open(path).unwrap();
    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    assert_ne!(
        // SAFETY: file owns a live handle and info is writable for the call.
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), info.as_mut_ptr()) },
        0
    );
    // SAFETY: call succeeded and initialized info.
    let info = unsafe { info.assume_init() };
    (
        u64::from(info.dwVolumeSerialNumber),
        (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
    )
}

pub(crate) fn collect_crate_artifacts(dir: &Path, prefix: &str, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_crate_artifacts(&p, prefix, out);
            } else if p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with(prefix) && (n.ends_with(".rlib") || n.ends_with(".rmeta"))
            }) {
                out.push(p);
            }
        }
    }
}

pub(crate) fn json_msg_fresh(stdout: &[u8], pkg_name: &str) -> Option<bool> {
    let text = String::from_utf8_lossy(stdout);
    for line in text.lines() {
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if val["reason"] == "compiler-artifact" && val["target"]["name"] == pkg_name {
            return val["fresh"].as_bool();
        }
    }
    None
}

pub(crate) fn add_vendored_crates(vendor_dir: &Path, crates: &[(&str, &str, &str)]) {
    for (name, version, lib_rs) in crates {
        let dir = vendor_dir.join(format!("{name}-{version}"));
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!("[package]\nname = \"{name}\"\nversion = \"{version}\"\nedition = \"2021\"\n"),
        )
        .unwrap();
        fs::write(dir.join("src/lib.rs"), lib_rs).unwrap();
        fs::write(dir.join(".cargo-checksum.json"), r#"{"files":{}}"#).unwrap();
    }
}

pub(crate) fn write_vendor_config(project_dir: &Path, vendor_dir: &Path) {
    let vendor_path = vendor_dir.to_string_lossy().replace('\\', "/");
    fs::create_dir_all(project_dir.join(".cargo")).unwrap();
    fs::write(
        project_dir.join(".cargo/config.toml"),
        format!(
            "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"{vendor_path}\"\n"
        ),
    )
    .unwrap();
}

pub(crate) fn create_workspace_fixture(root: &Path) {
    fs::create_dir_all(root.join("crates/core_lib/src")).unwrap();
    fs::create_dir_all(root.join("crates/mid_lib/src")).unwrap();
    fs::create_dir_all(root.join("crates/leaf_lib/src")).unwrap();
    fs::create_dir_all(root.join("crates/app_bin/src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"crates/core_lib\", \"crates/mid_lib\", \"crates/leaf_lib\", \"crates/app_bin\"]\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/core_lib/Cargo.toml"),
        "[package]\nname = \"core_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[features]\nextra = []\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/core_lib/src/lib.rs"),
        "pub fn val() -> u32 { if cfg!(feature = \"extra\") || cfg!(dyrust_seed_flag) { 99 } else { 42 } }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/mid_lib/Cargo.toml"),
        "[package]\nname = \"mid_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncore_lib = { path = \"../core_lib\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/mid_lib/src/lib.rs"),
        "pub fn doubled() -> u32 { core_lib::val() * 2 }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/leaf_lib/Cargo.toml"),
        "[package]\nname = \"leaf_lib\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(root.join("crates/leaf_lib/src/data.txt"), "leaf-v1").unwrap();
    fs::write(
        root.join("crates/leaf_lib/src/lib.rs"),
        "pub fn tag() -> &'static str { include_str!(\"data.txt\") }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/app_bin/Cargo.toml"),
        "[package]\nname = \"app_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nmid_lib = { path = \"../mid_lib\" }\nleaf_lib = { path = \"../leaf_lib\" }\n",
    )
    .unwrap();
    fs::write(
        root.join("crates/app_bin/src/main.rs"),
        "fn main() { println!(\"{}|{}\", mid_lib::doubled(), leaf_lib::tag()); }\n#[test] fn ok() { assert_eq!(mid_lib::doubled(), 84); }\n",
    )
    .unwrap();
}

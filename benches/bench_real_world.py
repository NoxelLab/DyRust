"""Real-world benchmark suite comparing plain Cargo and DyRust across
single-repo, 5-worktree, and 5-distinct-repo scenarios.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from time import perf_counter

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import bench_storage_auto as base

STRIP_ENV_KEYS = (
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_TARGET_DIR",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_PROFILE_DEV_DEBUG",
    "CARGO_PROFILE_TEST_DEBUG",
    "CARGO_PROFILE_DEV_STRIP",
    "CARGO_PROFILE_TEST_STRIP",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
)

DEFAULT_SCENARIOS = ("single", "worktrees5", "multirepo5")
ALL_SCENARIOS = ("single", "worktrees5", "multirepo5", "workspace_worktrees")

TEMPLATES = {
    "web-api": {
        "deps": """axum = "0.8.9"
tokio = { version = "1.54.2", features = ["full"] }
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
tower = { version = "0.5.3", features = ["util"] }
tracing = "0.1.45"
tracing-subscriber = { version = "0.3.20", features = ["fmt"] }
uuid = { version = "1.29.3", features = ["v4"] }
anyhow = "1.0.105"
""",
        "lib": """use axum::{routing::get, Router};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiItem {
    pub id: String,
    pub label: String,
}

pub fn build_router() -> Router {
    let _ = tracing_subscriber::fmt::Subscriber::builder();
    Router::new().route("/", get(|| async { "ok" }))
}

pub fn make_item(label: &str) -> anyhow::Result<String> {
    tracing::info!(label, "creating item");
    let item = ApiItem {
        id: uuid::Uuid::new_v4().to_string(),
        label: label.to_owned(),
    };
    Ok(serde_json::to_string(&item)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_and_runtime_build() {
        let _router = build_router();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let val = rt.block_on(async { 2 + 2 });
        assert_eq!(val, 4);
    }

    #[test]
    fn item_round_trip() {
        let json = make_item("alpha").unwrap();
        let parsed: ApiItem = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.label, "alpha");
        assert!(!parsed.id.is_empty());
    }

    #[test]
    fn tower_service_compiles() {
        let _svc = tower::service_fn(|x: u32| async move { Ok::<_, std::convert::Infallible>(x + 1) });
        assert!(!variant_tag().is_empty());
    }
}
""",
    },
    "http-worker": {
        "deps": """tokio = { version = "1.54.2", features = ["full"] }
hyper = { version = "1.13.1", features = ["full"] }
tower = { version = "0.5.3", features = ["util"] }
futures = "0.3.34"
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
tracing = "0.1.45"
anyhow = "1.0.105"
""",
        "lib": """use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobPayload {
    pub uri: String,
    pub attempt: u32,
}

pub fn parse_job(raw_uri: &str, attempt: u32) -> anyhow::Result<JobPayload> {
    let parsed: hyper::Uri = raw_uri.parse()?;
    tracing::info!(uri = %parsed, attempt, "parsed job");
    Ok(JobPayload {
        uri: parsed.to_string(),
        attempt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_uri_and_json() {
        let job = parse_job("https://example.org/work", 1).unwrap();
        let encoded = serde_json::to_string(&job).unwrap();
        let decoded: JobPayload = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, job);
    }

    #[test]
    fn executes_async_work() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(rt.block_on(async { 10 }), 10);
        assert_eq!(futures::executor::block_on(async { 7 }), 7);
        let _svc = tower::service_fn(|v: usize| async move { Ok::<_, std::convert::Infallible>(v) });
    }
}
""",
    },
    "cli-tool": {
        "deps": """clap = { version = "4.6.10", features = ["derive"] }
regex = "1.13.2"
rayon = "1.12.0"
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
zstd = "0.13.3"
sha2 = "0.10.9"
tempfile = "3.27.0"
anyhow = "1.0.105"
""",
        "lib": """use clap::Parser;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::Digest;

#[derive(Debug, Parser, Serialize, Deserialize)]
pub struct CliArgs {
    #[arg(short, long, default_value_t = 1)]
    pub count: usize,
    #[arg(short, long, default_value = "item-1")]
    pub pattern: String,
}

pub fn run_pipeline(args: &CliArgs) -> anyhow::Result<Vec<u8>> {
    let re = regex::Regex::new(r"\\d+")?;
    let total: usize = (0..args.count)
        .into_par_iter()
        .map(|i| usize::from(re.is_match(&args.pattern)) + i)
        .sum();
    let payload = serde_json::to_vec(&total)?;
    let _hash = sha2::Sha256::digest(&payload);
    Ok(zstd::encode_all(&payload[..], 1)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_args_and_compresses() {
        let args = CliArgs::try_parse_from(["cli-tool", "-c", "4", "-p", "job-42"]).unwrap();
        let compressed = run_pipeline(&args).unwrap();
        let decoded = zstd::decode_all(&compressed[..]).unwrap();
        let total: usize = serde_json::from_slice(&decoded).unwrap();
        assert_eq!(total, 10);
    }

    #[test]
    fn creates_temp_dir() {
        let dir = tempfile::tempdir().unwrap();
        assert!(dir.path().is_dir());
    }
}
""",
    },
    "data-pipe": {
        "deps": """rayon = "1.12.0"
regex = "1.13.2"
zstd = "0.13.3"
sha2 = "0.10.9"
rand = "0.10.5"
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
uuid = { version = "1.29.3", features = ["v4"] }
tempfile = "3.27.0"
anyhow = "1.0.105"
""",
        "lib": """use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::Digest;

#[derive(Debug, Serialize, Deserialize)]
pub struct BatchRecord {
    pub id: String,
    pub seed: u64,
    pub digest_len: usize,
}

pub fn process_batch(values: &[u64]) -> anyhow::Result<BatchRecord> {
    let re = regex::Regex::new(r"^[0-9a-f-]+$")?;
    let id = uuid::Uuid::new_v4().to_string();
    assert!(re.is_match(&id));
    let sum: u64 = values.par_iter().copied().sum();
    let encoded = serde_json::to_vec(&sum)?;
    let compressed = zstd::encode_all(&encoded[..], 1)?;
    let digest = sha2::Sha256::digest(&compressed);
    let _rand_val = rand::random::<u64>();
    Ok(BatchRecord {
        id,
        seed: sum,
        digest_len: digest.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_round_trip() {
        let rec = process_batch(&[1, 2, 3, 4]).unwrap();
        assert_eq!(rec.seed, 10);
        assert_eq!(rec.digest_len, 32);
    }

    #[test]
    fn temp_workspace_exists() {
        let dir = tempfile::tempdir().unwrap();
        assert!(dir.path().exists());
    }
}
""",
    },
    "proxy-svc": {
        "deps": """axum = "0.8.9"
hyper = { version = "1.13.1", features = ["full"] }
tokio = { version = "1.54.2", features = ["full"] }
tower = { version = "0.5.3", features = ["util"] }
clap = { version = "4.6.10", features = ["derive"] }
tracing = "0.1.45"
tracing-subscriber = { version = "0.3.20", features = ["fmt"] }
serde = { version = "1.0.230", features = ["derive"] }
serde_json = "1.0.157"
anyhow = "1.0.105"
""",
        "lib": """use axum::{routing::get, Router};
use clap::Parser;
use serde::{Deserialize, Serialize};

#[derive(Debug, Parser, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProxyConfig {
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    pub upstream: String,
}

pub fn build_proxy(cfg: &ProxyConfig) -> anyhow::Result<Router> {
    let _ = tracing_subscriber::fmt::Subscriber::builder();
    let uri: hyper::Uri = cfg.upstream.parse()?;
    tracing::info!(upstream = %uri, "building proxy");
    Ok(Router::new().route("/health", get(|| async { "ok" })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_proxy_and_parses_config() {
        let cfg = ProxyConfig::try_parse_from(["proxy-svc", "--upstream", "http://localhost:9000"]).unwrap();
        let json = serde_json::to_string(&cfg).unwrap();
        let back: ProxyConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back, cfg);
        let _router = build_proxy(&back).unwrap();
        let _svc = tower::service_fn(|x: u8| async move { Ok::<_, std::convert::Infallible>(x) });
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(rt.block_on(async { true }));
    }
}
""",
    },
}


def sanitize_env(extra=None):
    env = dict(os.environ)
    for key in list(env):
        if key in STRIP_ENV_KEYS or (
            key.startswith("CARGO_TARGET_") and key.endswith("_RUSTFLAGS")
        ):
            env.pop(key, None)
    env["RUSTUP_AUTO_INSTALL"] = "0"
    if extra:
        env.update(extra)
    return env


def write_template(dest: Path, template_name: str, variant: str = "base", lock_file: Path | None = None):
    spec = TEMPLATES[template_name]
    (dest / "src").mkdir(parents=True, exist_ok=True)
    manifest = (
        "[workspace]\n"
        "[package]\n"
        f'name = "{template_name.replace("-", "_")}"\n'
        'version = "0.1.0"\n'
        'edition = "2021"\n\n'
        "[dependencies]\n"
        f"{spec['deps']}"
    )
    (dest / "Cargo.toml").write_text(manifest, encoding="utf-8")
    lib_src = spec["lib"] + f'\npub fn variant_tag() -> &\'static str {{\n    "{variant}"\n}}\n'
    (dest / "src/lib.rs").write_text(lib_src, encoding="utf-8")
    if lock_file is not None and lock_file.is_file():
        shutil.copyfile(lock_file, dest / "Cargo.lock")


def ensure_deps_fetched(proj_dir: Path, env: dict, offline_only: bool) -> None:
    if offline_only:
        return
    offline_env = dict(env, CARGO_NET_OFFLINE="true")
    check_fetch = subprocess.run(
        ["cargo", "fetch", "--offline", "--locked"],
        cwd=proj_dir,
        env=offline_env,
        capture_output=True,
        text=True,
    )
    if check_fetch.returncode != 0:
        online_env = dict(env)
        online_env.pop("CARGO_NET_OFFLINE", None)
        subprocess.run(
            ["cargo", "fetch", "--locked"],
            cwd=proj_dir,
            env=online_env,
            check=True,
        )


def generate_lockfile(proj_dir: Path, env: dict, offline_only: bool) -> Path:
    offline_env = dict(env, CARGO_NET_OFFLINE="true")
    res = subprocess.run(
        ["cargo", "generate-lockfile", "--offline"],
        cwd=proj_dir,
        env=offline_env,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        if offline_only:
            raise RuntimeError(f"offline generate-lockfile failed for {proj_dir}:\n{res.stderr}")
        online_env = dict(env)
        online_env.pop("CARGO_NET_OFFLINE", None)
        subprocess.run(
            ["cargo", "generate-lockfile"],
            cwd=proj_dir,
            env=online_env,
            check=True,
        )
        subprocess.run(
            ["cargo", "fetch", "--locked"],
            cwd=proj_dir,
            env=online_env,
            check=True,
        )
    else:
        ensure_deps_fetched(proj_dir, env, offline_only=offline_only)
    lock_path = proj_dir / "Cargo.lock"
    if not lock_path.is_file():
        raise RuntimeError(f"missing Cargo.lock after generate-lockfile in {proj_dir}")
    return lock_path


def run_cmd(cmd, cwd, env, expect_tests=False, expected_inv=None):
    start = perf_counter()
    res = subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed_ms = round((perf_counter() - start) * 1000, 2)
    if res.returncode != 0:
        raise RuntimeError(
            f"{cmd} failed ({res.returncode}) in {cwd}:\n{res.stderr[-2000:]}\n{res.stdout[-2000:]}"
        )
    inv = None
    if expect_tests:
        inv = base.inventory(res.stdout.replace("\r\n", "\n"))
        if expected_inv is not None and inv != expected_inv:
            raise ValueError(f"test inventory mismatch for {cmd} in {cwd}")
    return elapsed_ms, res.stdout, inv


def read_status(binary: str, cwd: Path, env: dict) -> dict:
    raw = subprocess.check_output([binary, "status", "--json"], cwd=cwd, env=env)
    return json.loads(raw)["managed"]


def age_slots(store_dir: Path, days: int = 7) -> int:
    slots_dir = store_dir / "managed-v1" / "slots"
    if not slots_dir.is_dir():
        return 0
    target_ts = int(time.time()) - days * 86_400
    updated = 0
    for child in slots_dir.iterdir():
        if not child.is_dir() or len(child.name) != 64:
            continue
        meta_path = child / "meta.json"
        if not meta_path.is_file():
            continue
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["last_used"] = target_ts
        meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        updated += 1
    return updated


def prune_aged(binary: str, cwd: Path, env: dict) -> tuple[float, dict]:
    ms, out, _ = run_cmd(
        [
            binary,
            "prune",
            "--apply",
            "--incremental-days",
            "3",
            "--cold-days",
            "7",
            "--inactive-days",
            "30",
            "--json",
        ],
        cwd,
        env,
    )
    return ms, json.loads(out)


def pack_cmd(binary: str, cwd: Path, env: dict, *, in_place: bool = False) -> tuple[float, dict]:
    cmd = [binary, "pack", "--apply", "--json"]
    if in_place:
        cmd.insert(2, "--in-place")
    else:
        cmd.insert(2, "--archive")
    ms, out, _ = run_cmd(cmd, cwd, env)
    return ms, json.loads(out)


def has_debuginfo_packed(status: dict) -> bool:
    slots = status.get("slots", [])
    return any(
        any(p.endswith("@debuginfo") for p in slot.get("packed_profiles", []))
        for slot in slots
    )


def total_seeded_bytes(status: dict) -> int:
    return sum(int(slot.get("seeded_bytes") or 0) for slot in status.get("slots", []))


def make_arm_projects(
    arm_dir: Path,
    specs: list[tuple[str, str]],
    lock_cache: dict[str, Path],
    offline_only: bool,
    cargo_home: Path | None = None,
):
    projects = []
    lock_extra = {"CARGO_HOME": str(cargo_home)} if cargo_home is not None else None
    lock_env = sanitize_env(lock_extra)
    for idx, (template_name, variant) in enumerate(specs):
        proj = arm_dir / "ws" / f"{idx}-{template_name}-{variant}"
        lock = lock_cache.get(template_name)
        write_template(proj, template_name, variant=variant, lock_file=lock)
        if lock is None:
            generated = generate_lockfile(proj, lock_env, offline_only=offline_only)
            cache_copy = arm_dir.parent / "locks" / f"{template_name}.lock"
            cache_copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(generated, cache_copy)
            lock_cache[template_name] = cache_copy
        elif not offline_only:
            ensure_deps_fetched(proj, lock_env, offline_only=False)
        target = arm_dir / "outputs" / f"target-{idx}"
        projects.append((template_name, proj, target))
    return projects


def prepare_isolated_cargo_home(dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    src_env = os.environ.get("CARGO_HOME")
    src = Path(src_env) if src_env else (Path.home() / ".cargo")
    if src.is_dir() and src.resolve() != dest.resolve():
        for rel in ("registry/cache", "registry/index"):
            src_sub = src / rel
            dst_sub = dest / rel
            if src_sub.is_dir() and not dst_sub.exists():
                shutil.copytree(src_sub, dst_sub, symlinks=False, ignore_dangling_symlinks=True)
        src_cfg = src / "config.toml"
        dst_cfg = dest / "config.toml"
        if src_cfg.is_file() and not dst_cfg.exists():
            shutil.copyfile(src_cfg, dst_cfg)
    return dest


def measure_cargo_arm(
    base_dir: Path,
    specs: list[tuple[str, str]],
    lock_cache: dict[str, Path],
    offline_only: bool,
    with_warm: bool,
    cargo_home: Path | None = None,
) -> dict:
    with tempfile.TemporaryDirectory(prefix="rw-cargo-", dir=base_dir) as tmp:
        arm_dir = Path(tmp).resolve()
        data = arm_dir / "outputs"
        data.mkdir(parents=True)
        projects = make_arm_projects(arm_dir, specs, lock_cache, offline_only, cargo_home=cargo_home)
        total_cold_ms = 0.0
        inventories = {}
        first_warm_test_ms = None
        first_warm_check_ms = None
        for idx, (tpl, proj, target) in enumerate(projects):
            extra = {"CARGO_TARGET_DIR": str(target), "CARGO_NET_OFFLINE": "true"}
            if cargo_home is not None:
                extra["CARGO_HOME"] = str(cargo_home)
            env = sanitize_env(extra)
            cold_ms, _, inv = run_cmd(
                ["cargo", "test", "--lib", "--offline", "--locked", "--color", "never"],
                proj,
                env,
                expect_tests=True,
            )
            total_cold_ms += cold_ms
            inventories[tpl] = inv
            if with_warm and idx == 0:
                first_warm_test_ms, _, _ = run_cmd(
                    ["cargo", "test", "--lib", "--offline", "--locked", "--color", "never"],
                    proj,
                    env,
                    expect_tests=True,
                    expected_inv=inv,
                )
                first_warm_check_ms, _, _ = run_cmd(
                    ["cargo", "check", "--lib", "--offline", "--locked", "--color", "never"],
                    proj,
                    env,
                )
        result = {
            "active_bytes": base.usage(data),
            "active_disk_bytes": base.usage(data, disk=True),
            "total_cold_ms": round(total_cold_ms, 2),
        }
        if with_warm:
            result["warm_test_ms"] = first_warm_test_ms
            result["warm_check_ms"] = first_warm_check_ms
        return result, inventories


def measure_dyrust_auto(
    binary: str,
    base_dir: Path,
    specs: list[tuple[str, str]],
    lock_cache: dict[str, Path],
    expected_invs: dict,
    offline_only: bool,
    single_mode: bool,
    cargo_home: Path | None = None,
) -> dict:
    with tempfile.TemporaryDirectory(prefix="rw-dy-auto-", dir=base_dir) as tmp:
        arm_dir = Path(tmp).resolve()
        data = arm_dir / "outputs"
        store_dir = data / "store"
        data.mkdir(parents=True)
        projects = make_arm_projects(arm_dir, specs, lock_cache, offline_only, cargo_home=cargo_home)
        total_cold_ms = 0.0
        warm_test_ms = None
        envs = []
        for idx, (tpl, proj, target) in enumerate(projects):
            extra = {
                "CARGO_TARGET_DIR": str(target),
                "DYRUST_STORAGE_DIR": str(store_dir),
                "DYRUST_STORAGE_MODE": "auto",
                "CARGO_NET_OFFLINE": "true",
            }
            if cargo_home is not None:
                extra["CARGO_HOME"] = str(cargo_home)
            env = sanitize_env(extra)
            envs.append((tpl, proj, env))
            cold_ms, _, _ = run_cmd(
                [binary, "test", "--lib", "--offline", "--locked", "--color", "never"],
                proj,
                env,
                expect_tests=True,
                expected_inv=expected_invs[tpl],
            )
            total_cold_ms += cold_ms
            if single_mode and idx == 0:
                warm_test_ms, _, _ = run_cmd(
                    [binary, "test", "--lib", "--offline", "--locked", "--color", "never"],
                    proj,
                    env,
                    expect_tests=True,
                    expected_inv=expected_invs[tpl],
                )

        first_tpl, first_proj, first_env = envs[0]
        active_bytes = base.usage(data)
        active_disk_bytes = base.usage(data, disk=True)
        active_status = read_status(binary, first_proj, first_env)

        live_dedup_fields = {}
        if not single_mode:
            live_dedup_ms, live_dedup_out, _ = run_cmd(
                [binary, "pack", "--min-age-days", "7", "--apply", "--json"],
                first_proj,
                first_env,
            )
            live_dedup_report = json.loads(live_dedup_out)
            dedup_actions = [
                a for a in live_dedup_report.get("actions", []) if a.get("action") == "dedup_live"
            ]
            live_dedup_fields = {
                "live_dedup_ms": live_dedup_ms,
                "live_dedup_bytes": sum(int(a.get("bytes") or 0) for a in dedup_actions),
                "live_dedup_disk_bytes": base.usage(data, disk=True),
                "live_dedup_files": sum(int(a.get("files_deduplicated") or 0) for a in dedup_actions),
            }

        _, doctor_out, _ = run_cmd([binary, "doctor", "--json"], first_proj, first_env)
        doctor_ms = json.loads(doctor_out).get("elapsed_ms")

        in_place_ms, in_place_report = pack_cmd(binary, first_proj, first_env, in_place=True)
        in_place_supported = bool(in_place_report.get("in_place_supported"))
        in_place_disk_bytes = base.usage(data, disk=True)
        in_place_test_ms, _, _ = run_cmd(
            [binary, "test", "--lib", "--offline", "--locked", "--color", "never"],
            first_proj,
            first_env,
            expect_tests=True,
            expected_inv=expected_invs[first_tpl],
        )

        pack_ms, _ = pack_cmd(binary, first_proj, first_env, in_place=False)
        packed_bytes = base.usage(data)
        packed_disk_bytes = base.usage(data, disk=True)
        packed_status = read_status(binary, first_proj, first_env)

        result = {
            "active_bytes": active_bytes,
            "active_disk_bytes": active_disk_bytes,
            "total_cold_ms": round(total_cold_ms, 2),
            "seeded_bytes": total_seeded_bytes(active_status),
            "pool_crates": int(packed_status.get("pool_crates") or 0),
            "pool_logical_bytes": int(packed_status.get("pool_logical_bytes") or 0),
            "archive_objects_bytes": int(packed_status.get("archive_objects_bytes") or 0),
            "pool_only_objects_bytes": int(packed_status.get("pool_only_objects_bytes") or 0),
            "in_place_backend": in_place_report.get("in_place_backend"),
            "in_place_supported": in_place_supported,
            "in_place_ms": in_place_ms,
            "in_place_disk_bytes": in_place_disk_bytes,
            "in_place_test_ms": in_place_test_ms,
            "pack_ms": pack_ms,
            "packed_bytes": packed_bytes,
            "packed_disk_bytes": packed_disk_bytes,
            "doctor_ms": doctor_ms,
            **live_dedup_fields,
        }

        if single_mode:
            result["warm_test_ms"] = warm_test_ms
            restore_cold_test_ms, _, _ = run_cmd(
                [binary, "test", "--lib", "--offline", "--locked", "--color", "never"],
                first_proj,
                first_env,
                expect_tests=True,
                expected_inv=expected_invs[first_tpl],
            )
            result["restore_cold_test_ms"] = restore_cold_test_ms
            pack_cmd(binary, first_proj, first_env, in_place=False)
            hot_status_before = read_status(binary, first_proj, first_env)
            hot_bytes = int(hot_status_before.get("hot_bytes") or 0)
            result["hot_bytes"] = hot_bytes
            result["hot_disk_bytes"] = int(hot_status_before.get("hot_disk_bytes") or 0)
            result["hot_layer_populated"] = hot_bytes > 0
            if hot_bytes > 0:
                restore_hot_test_ms, _, _ = run_cmd(
                    [binary, "test", "--lib", "--offline", "--locked", "--color", "never"],
                    first_proj,
                    first_env,
                    expect_tests=True,
                    expected_inv=expected_invs[first_tpl],
                )
                result["restore_hot_test_ms"] = restore_hot_test_ms
            else:
                result["restore_hot_test_ms"] = None
            pack_cmd(binary, first_proj, first_env, in_place=False)
            restore_check_ms, _, _ = run_cmd(
                [binary, "check", "--lib", "--offline", "--locked", "--color", "never"],
                first_proj,
                first_env,
            )
            check_status = read_status(binary, first_proj, first_env)
            result["restore_check_ms"] = restore_check_ms
            result["debuginfo_skipped_on_check"] = has_debuginfo_packed(check_status)
            pack_cmd(binary, first_proj, first_env, in_place=False)
        else:
            restore_check_ms, _, _ = run_cmd(
                [binary, "check", "--lib", "--offline", "--locked", "--color", "never"],
                first_proj,
                first_env,
            )
            check_status = read_status(binary, first_proj, first_env)
            restore_merge_test_ms, _, _ = run_cmd(
                [binary, "test", "--lib", "--offline", "--locked", "--color", "never"],
                first_proj,
                first_env,
                expect_tests=True,
                expected_inv=expected_invs[first_tpl],
            )
            result["restore_check_ms"] = restore_check_ms
            result["debuginfo_skipped_on_check"] = has_debuginfo_packed(check_status)
            result["restore_merge_test_ms"] = restore_merge_test_ms
            pack_cmd(binary, first_proj, first_env, in_place=False)

        aged = age_slots(store_dir, days=7)
        prune_ms, _ = prune_aged(binary, first_proj, first_env)
        result["aged_slots"] = aged
        result["prune_7d_ms"] = prune_ms
        result["packed_7d_bytes"] = base.usage(data)
        result["packed_7d_disk_bytes"] = base.usage(data, disk=True)
        return result


def measure_dyrust_lean(
    binary: str,
    base_dir: Path,
    specs: list[tuple[str, str]],
    lock_cache: dict[str, Path],
    expected_invs: dict,
    offline_only: bool,
    cargo_home: Path | None = None,
) -> dict:
    with tempfile.TemporaryDirectory(prefix="rw-dy-lean-", dir=base_dir) as tmp:
        arm_dir = Path(tmp).resolve()
        data = arm_dir / "outputs"
        store_dir = data / "store"
        data.mkdir(parents=True)
        projects = make_arm_projects(arm_dir, specs, lock_cache, offline_only, cargo_home=cargo_home)
        total_cold_ms = 0.0
        first_proj = None
        first_env = None
        for idx, (tpl, proj, target) in enumerate(projects):
            extra = {
                "CARGO_TARGET_DIR": str(target),
                "DYRUST_STORAGE_DIR": str(store_dir),
                "DYRUST_STORAGE_MODE": "lean",
                "CARGO_NET_OFFLINE": "true",
            }
            if cargo_home is not None:
                extra["CARGO_HOME"] = str(cargo_home)
            env = sanitize_env(extra)
            if idx == 0:
                first_proj, first_env = proj, env
            cold_ms, _, _ = run_cmd(
                [binary, "test", "--lib", "--offline", "--locked", "--color", "never"],
                proj,
                env,
                expect_tests=True,
                expected_inv=expected_invs[tpl],
            )
            total_cold_ms += cold_ms
        active_bytes = base.usage(data)
        active_disk_bytes = base.usage(data, disk=True)
        pack_ms, _ = pack_cmd(binary, first_proj, first_env, in_place=False)
        packed_bytes = base.usage(data)
        packed_disk_bytes = base.usage(data, disk=True)
        aged = age_slots(store_dir, days=7)
        prune_ms, _ = prune_aged(binary, first_proj, first_env)
        return {
            "active_bytes": active_bytes,
            "active_disk_bytes": active_disk_bytes,
            "total_cold_ms": round(total_cold_ms, 2),
            "pack_ms": pack_ms,
            "packed_bytes": packed_bytes,
            "packed_disk_bytes": packed_disk_bytes,
            "aged_slots": aged,
            "prune_7d_ms": prune_ms,
            "packed_7d_bytes": base.usage(data),
            "packed_7d_disk_bytes": base.usage(data, disk=True),
        }


def make_workspace_worktree(dest: Path, app_variant: str, lib_count: int = 16) -> None:
    crates_dir = dest / "crates"
    crates_dir.mkdir(parents=True, exist_ok=True)
    members = [f"crates/mod_{i}" for i in range(lib_count)] + ["crates/app_bin"]
    members_toml = ", ".join(f'"{m}"' for m in members)
    (dest / "Cargo.toml").write_text(
        f"[workspace]\nresolver = \"2\"\nmembers = [{members_toml}]\n",
        encoding="utf-8",
    )
    for i in range(lib_count):
        cdir = crates_dir / f"mod_{i}" / "src"
        cdir.mkdir(parents=True, exist_ok=True)
        (crates_dir / f"mod_{i}" / "Cargo.toml").write_text(
            f'[package]\nname = "mod_{i}"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        lines = [
            "pub trait Kernel<const N: usize> {\n"
            "    fn run(&self, input: [u64; N]) -> u64;\n"
            "}\n"
            "pub struct Pipe<T, const N: usize>(pub std::marker::PhantomData<T>);\n"
            "impl<T: Default + Into<u64>, const N: usize> Kernel<N> for Pipe<T, N> {\n"
            "    fn run(&self, input: [u64; N]) -> u64 {\n"
            "        let mut acc = T::default().into();\n"
            "        for (idx, val) in input.into_iter().enumerate() {\n"
            "            acc = acc.wrapping_mul(6364136223846793005).wrapping_add(val ^ idx as u64);\n"
            "        }\n"
            "        acc\n"
            "    }\n"
            "}\n"
            "pub fn mono_kernel<const N: usize>(seed: u64) -> u64 {\n"
            "    let p = Pipe::<u32, N>(std::marker::PhantomData);\n"
            "    let mut arr = [seed; N];\n"
            "    for (idx, slot) in arr.iter_mut().enumerate() {\n"
            "        *slot = seed.wrapping_add(idx as u64);\n"
            "    }\n"
            "    p.run(arr)\n"
            "}\n"
        ]
        for j in range(400):
            n = 2 + (j % 6)
            lines.append(
                f"pub fn fn_{j}(x: u64) -> u64 {{\n"
                f"    let mut acc = x.wrapping_add({i * 1000 + j});\n"
                f"    for k in 0..8u64 {{\n"
                f"        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(k ^ {j});\n"
                f"    }}\n"
                f"    acc ^ mono_kernel::<{n}>(acc)\n"
                f"}}\n"
            )
        call_sum = " ^ ".join(f"fn_{j}(seed)" for j in range(400))
        lines.append(
            f"pub fn digest(seed: u64) -> u64 {{\n    {call_sum}\n}}\n"
            "#[cfg(test)]\nmod tests {\n    use super::*;\n"
            "    #[test]\n    fn digest_runs() { assert_eq!(digest(7), digest(7)); }\n}\n"
        )
        (cdir / "lib.rs").write_text("\n".join(lines), encoding="utf-8")

    app_dir = crates_dir / "app_bin" / "src"
    app_dir.mkdir(parents=True, exist_ok=True)
    dep_lines = "\n".join(f'mod_{i} = {{ path = "../mod_{i}" }}' for i in range(lib_count))
    (crates_dir / "app_bin" / "Cargo.toml").write_text(
        '[package]\nname = "app_bin"\nversion = "0.1.0"\nedition = "2021"\n\n'
        f"[dependencies]\n{dep_lines}\n",
        encoding="utf-8",
    )
    app_sum = " ^ ".join(f"mod_{i}::digest(x + {i})" for i in range(lib_count))
    (app_dir / "main.rs").write_text(
        f'pub const VARIANT: &str = "{app_variant}";\n'
        f"pub fn combine(x: u64) -> u64 {{\n    {app_sum}\n}}\n"
        "fn main() { println!(\"{}:{}\", VARIANT, combine(1)); }\n"
        "#[cfg(test)]\nmod tests {\n    use super::*;\n"
        f'    #[test]\n    fn variant_matches() {{ assert_eq!(VARIANT, "{app_variant}"); assert_eq!(combine(3), combine(3)); }}\n}}\n',
        encoding="utf-8",
    )


def init_workspace_git_pair(root: Path, lib_count: int = 16, cargo_home: Path | None = None) -> tuple[Path, Path]:
    wt0 = root / "wt-0"
    wt1 = root / "wt-1"
    make_workspace_worktree(wt0, "base", lib_count=lib_count)
    lock_extra = {"CARGO_NET_OFFLINE": "true"}
    if cargo_home is not None:
        lock_extra["CARGO_HOME"] = str(cargo_home)
    subprocess.run(
        ["cargo", "generate-lockfile", "--offline"],
        cwd=wt0,
        env=sanitize_env(lock_extra),
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(["git", "init"], cwd=wt0, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["git", "config", "core.autocrlf", "false"], cwd=wt0, check=True)
    subprocess.run(["git", "add", "."], cwd=wt0, check=True)
    subprocess.run(
        ["git", "-c", "user.name=bench", "-c", "user.email=bench@example.com", "commit", "-m", "base"],
        cwd=wt0,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["git", "worktree", "add", "--detach", str(wt1)],
        cwd=wt0,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    app_main = wt1 / "crates" / "app_bin" / "src" / "main.rs"
    app_main.write_text(
        app_main.read_text(encoding="utf-8").replace('"base"', '"wt-1"'),
        encoding="utf-8",
    )
    return wt0, wt1


def measure_workspace_worktrees(binary: str, base_dir: Path, cargo_home: Path | None = None) -> dict:
    lib_count = 16
    ch_extra = {"CARGO_HOME": str(cargo_home)} if cargo_home is not None else {}
    with tempfile.TemporaryDirectory(prefix="rw-ws-wt-", dir=base_dir) as tmp:
        root = Path(tmp).resolve()
        cargo_check_root = root / "cargo-check"
        wt0_cc, wt1_cc = init_workspace_git_pair(cargo_check_root, lib_count=lib_count, cargo_home=cargo_home)
        cargo_wt0_check_ms, _, _ = run_cmd(
            ["cargo", "check", "--workspace", "--offline", "--locked", "--color", "never"],
            wt0_cc,
            sanitize_env({"CARGO_TARGET_DIR": str(cargo_check_root / "t0"), "CARGO_NET_OFFLINE": "true", **ch_extra}),
        )
        cargo_wt1_check_ms, _, _ = run_cmd(
            ["cargo", "check", "--workspace", "--offline", "--locked", "--color", "never"],
            wt1_cc,
            sanitize_env({"CARGO_TARGET_DIR": str(cargo_check_root / "t1"), "CARGO_NET_OFFLINE": "true", **ch_extra}),
        )

        cargo_test_root = root / "cargo-test"
        wt0_ct, wt1_ct = init_workspace_git_pair(cargo_test_root, lib_count=lib_count, cargo_home=cargo_home)
        cargo_wt0_test_ms, _, _ = run_cmd(
            ["cargo", "test", "--workspace", "--lib", "--bins", "--offline", "--locked", "--color", "never"],
            wt0_ct,
            sanitize_env({"CARGO_TARGET_DIR": str(cargo_test_root / "t0"), "CARGO_NET_OFFLINE": "true", **ch_extra}),
        )
        cargo_wt1_test_ms, _, _ = run_cmd(
            ["cargo", "test", "--workspace", "--lib", "--bins", "--offline", "--locked", "--color", "never"],
            wt1_ct,
            sanitize_env({"CARGO_TARGET_DIR": str(cargo_test_root / "t1"), "CARGO_NET_OFFLINE": "true", **ch_extra}),
        )

        dy_check_root = root / "dy-check"
        wt0_dc, wt1_dc = init_workspace_git_pair(dy_check_root, lib_count=lib_count, cargo_home=cargo_home)
        dy_check_store = dy_check_root / "store"
        dy_dc_env0 = sanitize_env(
            {
                "CARGO_TARGET_DIR": str(dy_check_root / "t0"),
                "DYRUST_STORAGE_DIR": str(dy_check_store),
                "DYRUST_STORAGE_MODE": "auto",
                "CARGO_NET_OFFLINE": "true",
                **ch_extra,
            }
        )
        dy_dc_env1 = sanitize_env(
            {
                "CARGO_TARGET_DIR": str(dy_check_root / "t1"),
                "DYRUST_STORAGE_DIR": str(dy_check_store),
                "DYRUST_STORAGE_MODE": "auto",
                "CARGO_NET_OFFLINE": "true",
                **ch_extra,
            }
        )
        dyrust_wt0_check_ms, _, _ = run_cmd(
            [binary, "check", "--workspace", "--offline", "--locked", "--color", "never"],
            wt0_dc,
            dy_dc_env0,
        )
        dyrust_wt1_check_ms, _, _ = run_cmd(
            [binary, "check", "--workspace", "--offline", "--locked", "--color", "never"],
            wt1_dc,
            dy_dc_env1,
        )
        check_seeded_bytes = total_seeded_bytes(read_status(binary, wt1_dc, dy_dc_env1))

        dy_test_root = root / "dy-test"
        wt0_dt, wt1_dt = init_workspace_git_pair(dy_test_root, lib_count=lib_count, cargo_home=cargo_home)
        dy_test_store = dy_test_root / "store"
        dy_dt_env0 = sanitize_env(
            {
                "CARGO_TARGET_DIR": str(dy_test_root / "t0"),
                "DYRUST_STORAGE_DIR": str(dy_test_store),
                "DYRUST_STORAGE_MODE": "auto",
                "CARGO_NET_OFFLINE": "true",
                **ch_extra,
            }
        )
        dy_dt_env1 = sanitize_env(
            {
                "CARGO_TARGET_DIR": str(dy_test_root / "t1"),
                "DYRUST_STORAGE_DIR": str(dy_test_store),
                "DYRUST_STORAGE_MODE": "auto",
                "CARGO_NET_OFFLINE": "true",
                **ch_extra,
            }
        )
        dyrust_wt0_test_ms, _, _ = run_cmd(
            [binary, "test", "--workspace", "--lib", "--bins", "--offline", "--locked", "--color", "never"],
            wt0_dt,
            dy_dt_env0,
        )
        dyrust_wt1_test_ms, _, _ = run_cmd(
            [binary, "test", "--workspace", "--lib", "--bins", "--offline", "--locked", "--color", "never"],
            wt1_dt,
            dy_dt_env1,
        )
        seeded_bytes = total_seeded_bytes(read_status(binary, wt1_dt, dy_dt_env1))
        _, doctor_out, _ = run_cmd([binary, "doctor", "--json"], wt1_dt, dy_dt_env1)
        doctor_ms = json.loads(doctor_out).get("elapsed_ms")

        check_speedup_pct = (
            round((1.0 - dyrust_wt1_check_ms / cargo_wt1_check_ms) * 100, 1)
            if cargo_wt1_check_ms > 0
            else 0.0
        )
        test_speedup_pct = (
            round((1.0 - dyrust_wt1_test_ms / cargo_wt1_test_ms) * 100, 1)
            if cargo_wt1_test_ms > 0
            else 0.0
        )
        return {
            "cargo_wt0_check_ms": cargo_wt0_check_ms,
            "cargo_wt1_check_ms": cargo_wt1_check_ms,
            "cargo_wt0_test_ms": cargo_wt0_test_ms,
            "cargo_wt1_test_ms": cargo_wt1_test_ms,
            "dyrust_wt0_check_ms": dyrust_wt0_check_ms,
            "dyrust_wt1_check_ms": dyrust_wt1_check_ms,
            "dyrust_wt0_test_ms": dyrust_wt0_test_ms,
            "dyrust_wt1_test_ms": dyrust_wt1_test_ms,
            "check_seeded_bytes": check_seeded_bytes,
            "seeded_bytes": seeded_bytes,
            "check_speedup_pct": check_speedup_pct,
            "test_speedup_pct": test_speedup_pct,
            "doctor_ms": doctor_ms,
        }


def run_scenario(name: str, binary: str, base_dir: Path, lock_cache: dict[str, Path], offline_only: bool) -> dict:
    if name == "workspace_worktrees":
        t0 = perf_counter()
        print(f"[bench] scenario={name} start", file=sys.stderr, flush=True)
        iso_cargo_home = prepare_isolated_cargo_home(base_dir / f"cargo-home-{name}")
        ws_res = measure_workspace_worktrees(binary, base_dir, cargo_home=iso_cargo_home)
        print(f"[bench] scenario={name} done ({perf_counter() - t0:.1f}s)", file=sys.stderr, flush=True)
        return {
            "scenario": name,
            "workspaces": 2,
            "crates": 17,
            "workspace_worktrees": ws_res,
        }
    if name == "single":
        specs = [("web-api", "base")]
        single_mode = True
    elif name == "worktrees5":
        specs = [("web-api", f"wt-{i}") for i in range(5)]
        single_mode = False
    elif name == "multirepo5":
        specs = [(tpl, "main") for tpl in ("web-api", "http-worker", "cli-tool", "data-pipe", "proxy-svc")]
        single_mode = False
    else:
        raise ValueError(f"unknown scenario: {name}")

    t0 = perf_counter()
    print(f"[bench] scenario={name} start", file=sys.stderr, flush=True)
    iso_cargo_home = prepare_isolated_cargo_home(base_dir / f"cargo-home-{name}")
    cargo_res, expected_invs = measure_cargo_arm(
        base_dir,
        specs,
        lock_cache,
        offline_only,
        with_warm=single_mode,
        cargo_home=iso_cargo_home,
    )
    print(f"[bench] scenario={name} cargo done ({perf_counter() - t0:.1f}s)", file=sys.stderr, flush=True)
    auto_res = measure_dyrust_auto(
        binary,
        base_dir,
        specs,
        lock_cache,
        expected_invs,
        offline_only,
        single_mode=single_mode,
        cargo_home=iso_cargo_home,
    )
    print(f"[bench] scenario={name} auto done ({perf_counter() - t0:.1f}s)", file=sys.stderr, flush=True)
    lean_res = measure_dyrust_lean(
        binary,
        base_dir,
        specs,
        lock_cache,
        expected_invs,
        offline_only,
        cargo_home=iso_cargo_home,
    )
    print(f"[bench] scenario={name} lean done ({perf_counter() - t0:.1f}s)", file=sys.stderr, flush=True)
    return {
        "scenario": name,
        "workspaces": len(specs),
        "templates": [s[0] for s in specs],
        "cargo": cargo_res,
        "dyrust_auto": auto_res,
        "dyrust_lean": lean_res,
    }


def check_templates(base_dir: Path, offline_only: bool) -> None:
    with tempfile.TemporaryDirectory(prefix="rw-check-", dir=base_dir) as tmp:
        root = Path(tmp).resolve()
        shared_target = root / "target"
        iso_cargo_home = prepare_isolated_cargo_home(root / "cargo-home")
        env = sanitize_env({"CARGO_TARGET_DIR": str(shared_target), "CARGO_HOME": str(iso_cargo_home)})
        for name in TEMPLATES:
            t0 = perf_counter()
            proj = root / name
            write_template(proj, name, variant="check")
            generate_lockfile(proj, env, offline_only=offline_only)
            run_env = dict(env, CARGO_NET_OFFLINE="true")
            run_cmd(
                ["cargo", "test", "--lib", "--offline", "--locked", "--color", "never"],
                proj,
                run_env,
                expect_tests=True,
            )
            print(f"[check] {name} ok ({perf_counter() - t0:.1f}s)", file=sys.stderr, flush=True)


def write_payload(output: Path | None, results: list[dict]) -> str:
    payload = {
        "platform": platform.platform(),
        "wsl": "microsoft" in platform.release().lower(),
        "versions": tool_versions(),
        "scenarios": results,
    }
    encoded = json.dumps(payload, indent=2) + "\n"
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(encoded, encoding="utf-8")
    return encoded


def tool_versions() -> dict:
    env = sanitize_env()
    return {
        tool: subprocess.check_output([tool, "-V"], env=env, text=True).strip()
        for tool in ("cargo", "rustc")
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="dyrust executable")
    parser.add_argument(
        "--check-templates",
        action="store_true",
        help="compile and test all 5 templates in a shared target dir without running benchmarks",
    )
    parser.add_argument(
        "--scenarios",
        default=",".join(DEFAULT_SCENARIOS),
        help=f"comma-separated list from: {','.join(ALL_SCENARIOS)}",
    )
    parser.add_argument("--temp-dir", type=Path, help="temporary working directory root")
    parser.add_argument("--offline", action="store_true", help="forbid online Cargo.lock generation")
    parser.add_argument("--output", type=Path, help="output JSON path")
    args = parser.parse_args()

    if not args.check_templates and args.binary is None:
        parser.error("--binary is required unless --check-templates is set")

    if args.temp_dir is not None:
        args.temp_dir.mkdir(parents=True, exist_ok=True)

    if args.check_templates:
        with tempfile.TemporaryDirectory(prefix="dyrust-rw-check-", dir=args.temp_dir) as root_tmp:
            check_templates(Path(root_tmp).resolve(), args.offline)
        return

    binary = str(args.binary.resolve(strict=True))
    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    if not scenarios or any(s not in ALL_SCENARIOS for s in scenarios):
        parser.error(f"--scenarios must contain only {','.join(ALL_SCENARIOS)}")

    results: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="dyrust-rw-", dir=args.temp_dir) as root_tmp:
        root = Path(root_tmp).resolve()
        lock_cache: dict[str, Path] = {}
        for scenario in scenarios:
            results.append(run_scenario(scenario, binary, root, lock_cache, args.offline))
            if args.output is not None:
                write_payload(args.output, results)

    encoded = write_payload(args.output, results)
    if args.output is None:
        print(encoded)


if __name__ == "__main__":
    main()

"""Compare cargo test and dyrust test. Run separately on Windows and WSL
with native binaries, the same toolchain, cached dependencies and source revision.
Use --archives DIR --packages httpdate-1.0.4 for pinned .crate files, or
--workspace CHECKOUT with one of these representative library selections:

  ripgrep        -p grep-regex    --edit-file crates/regex/src/lib.rs
  tokio          -p tokio         --edit-file tokio/src/lib.rs
  axum           -p axum          --edit-file axum/src/lib.rs
  bevy           -p bevy_ecs      --edit-file crates/bevy_ecs/src/lib.rs
  tauri          -p tauri-utils   --edit-file crates/tauri-utils/src/lib.rs
  rust-analyzer  -p syntax        --edit-file crates/syntax/src/lib.rs

Check paths against your revision. Only use trusted, self-contained sources.
Cargo is offline, but tests/build scripts are not sandboxed. Cold means empty
targets, not empty Cargo home or OS caches. Bytes are logical file lengths
counted once per file identity across all targets and the store. Sampled peaks
can miss short spikes. Packing is forced separately after edit, not automatic.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import threading
from time import perf_counter


PINNED_ARCHIVES = {
    "percent-encoding-2.3.2": "9b4f627cb1b25917193a259e49bdad08f671f8d9708acfd5fe0a8c1455d87220",
    "httpdate-1.0.4": "62d75c6c4b2ce8385bdbe2bd2355b3df6a50f75d42b18d460d05c6e094c025b3",
}


def resolve_pins(names):
    pins = []
    for name in names:
        if name not in PINNED_ARCHIVES:
            known = ", ".join(sorted(PINNED_ARCHIVES))
            raise ValueError(f"unknown pinned archive {name!r} (expected one of: {known})")
        pins.append({"archive": name, "sha256": PINNED_ARCHIVES[name]})
    return pins


def unpack(base, dest, info):
    archive = base / (info["archive"] + ".crate")
    if hashlib.sha256(archive.read_bytes()).hexdigest() != info["sha256"]:
        raise ValueError("release archive changed")
    with tarfile.open(archive) as tar:
        for member in tar:
            if not (member.isfile() or member.isdir()) or not member.name.startswith(
                info["archive"] + "/"
            ):
                raise ValueError("unexpected archive member")
            tar.extract(member, dest, filter="data")
    return dest / info["archive"]

try:
    import psutil
except ImportError:
    psutil = None


def inventory(output):
    rows = sorted(re.findall(r"(?m)^test (.+?) \.\.\. (ok|ignored)(?:, .*)?$", output))
    totals = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored", output)
    if not rows or any(int(f) for _, f, _ in totals) or any(
        sum(status == kind for _, status in rows) != sum(int(t[i]) for t in totals)
        for i, kind in [(0, "ok"), (2, "ignored")]
    ):
        raise ValueError("missing or incomplete libtest results:\n" + output[-1000:])
    return rows


if os.name == "nt":
    import ctypes
    from ctypes import wintypes

    _compressed_size = ctypes.WinDLL("kernel32", use_last_error=True).GetCompressedFileSizeW
    _compressed_size.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    _compressed_size.restype = wintypes.DWORD


def disk_bytes(path, info):
    if os.name != "nt":
        return info.st_blocks * 512
    high = wintypes.DWORD()
    ctypes.set_last_error(0)
    low = _compressed_size(path, ctypes.byref(high))
    if low == 0xffffffff and ctypes.get_last_error():
        raise ctypes.WinError(ctypes.get_last_error())
    return (high.value << 32) | low


def usage(root, live=False, *, disk=False, seen=None):
    # Share identities across disjoint output roots when a cache links into target.
    if seen is None:
        seen = set()
    pending = [root]
    total = 0
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if not getattr(entry, "is_junction", lambda: False)():
                                pending.append(entry.path)
                            continue
                        # DirEntry.stat can return a zero inode on Windows.
                        info = os.stat(entry.path, follow_symlinks=False)
                    except FileNotFoundError:
                        if live:
                            continue
                        raise
                    key = info.st_dev, info.st_ino
                    if stat.S_ISREG(info.st_mode) and key not in seen:
                        if not info.st_ino:
                            raise ValueError("filesystem does not provide file identities")
                        seen.add(key)
                        total += disk_bytes(entry.path, info) if disk else info.st_size
        except FileNotFoundError:
            if not live:
                raise
    return total


def invoke(command, root, env, data, interval):
    stop = threading.Event()
    peak = usage(data)
    rss = samples = missed = 0
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        start = perf_counter()
        with subprocess.Popen(command, cwd=root, env=env, stdout=out, stderr=err) as proc:
            def sample():
                nonlocal peak, rss, samples, missed
                while not stop.wait(interval):
                    if psutil:
                        try:
                            parent = psutil.Process(proc.pid)
                            rss = max(rss, sum(p.memory_info().rss for p in
                                               [parent, *parent.children(recursive=True)]))
                        except psutil.Error:
                            pass
                    try:
                        peak = max(peak, usage(data, live=True))
                        samples += 1
                    except OSError:
                        missed += 1

            sampler = threading.Thread(target=sample)
            sampler.start()
            try:
                code = proc.wait()
                elapsed = perf_counter() - start
            finally:
                stop.set()
                sampler.join()
        if code:
            err.seek(0)
            out.seek(0)
            raise RuntimeError(f"{command} exited {code}\n" +
                               (err.read()[-2000:] + out.read()[-2000:]).decode(errors="replace"))
        end = usage(data)
        out.seek(0)
        return out.read().decode("utf-8").replace("\r\n", "\n"), {
            "ms": round(elapsed * 1000, 2), "end_bytes": end, "peak_bytes": max(peak, end),
            "disk_bytes": usage(data, disk=True),
            "samples": samples, "missed_samples": missed, "peak_tree_rss_bytes": rss or None,
        }


def check_slots(binary, root, env, copies, archived):
    result = subprocess.check_output([binary, "status", "--json"], cwd=root, env=env)
    slots = json.loads(result)["managed"]["slots"]
    if len(slots) != copies or any(s["active"] or s["archived"] != archived for s in slots):
        raise ValueError(f"unexpected managed slots (check Cargo build-dir support): {slots}")


def copy_project(source, dest):
    if dest.is_relative_to(source):
        raise ValueError("temporary directory must be outside the source workspace")
    shutil.copytree(source, dest, symlinks=True,
                    ignore=shutil.ignore_patterns(".git", "target", "node_modules"))
    return dest


def consumer_project(source, dest):
    import tomllib
    manifest = tomllib.loads((source / "Cargo.toml").read_text(encoding="utf-8"))
    name = manifest["package"]["name"]
    test = {
        "axum": 'let r = axum::response::IntoResponse::into_response("hello"); assert_eq!(r.status(), 200);',
        "tauri": 'let url: tauri::Url = "https://example.org/".parse().unwrap(); assert_eq!(url.host_str(), Some("example.org"));',
        "ra_ap_syntax": 'let file = ra_ap_syntax::SourceFile::parse("fn f() {}", ra_ap_syntax::Edition::CURRENT); assert!(file.errors().is_empty());',
    }[name]
    root = dest / "client"
    (root / "src").mkdir(parents=True)
    copy_project(source, dest / "dependency")
    (root / "Cargo.toml").write_text(
        '[workspace]\n[package]\nname="storage_client"\nversion="0.1.0"\nedition="2021"\n'
        f'[dependencies]\n{name}={{path="../dependency",default-features=false}}\n',
        encoding="utf-8")
    (root / "src/lib.rs").write_text(f'#[test] fn smoke() {{ {test} }}\n', encoding="utf-8")
    shutil.copyfile(source / "Cargo.lock", root / "Cargo.lock")
    return root


def check_lean_env(env):
    if any(key in env for key in (
            "CARGO_PROFILE_DEV_DEBUG", "CARGO_PROFILE_TEST_DEBUG", "CARGO_PROFILE_DEV_STRIP",
            "CARGO_PROFILE_TEST_STRIP", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS")) or any(
            key.startswith("CARGO_TARGET_") and key.endswith("_RUSTFLAGS") for key in env):
        raise ValueError("lean measurement requires an unmodified Cargo debug profile environment")


def run_arm(args, base, pin, managed, expected):
    data = base / "outputs"
    data.mkdir(parents=True)
    env = dict(os.environ, DYRUST_STORAGE_DIR=str(data / "store"), DYRUST_STORAGE_MODE="auto",
               CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0")
    lean = getattr(args, "lean_tests", False)
    if lean:
        check_lean_env(env)
    for key in ("CARGO_BUILD_BUILD_DIR", "CARGO_BUILD_TARGET_DIR", "CARGO_TARGET_DIR",
                "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER",
                "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"):
        env.pop(key, None)
    roots = []
    for i in range(args.copies):
        dest = base / str(i)
        root = (unpack(args.archives, dest, pin) if pin else
                consumer_project(args.workspace, dest) if getattr(args, "consumer", False)
                else copy_project(args.workspace, dest))
        if pin and (lock := args.archives / (pin["archive"] + ".lock")).is_file():
            shutil.copyfile(lock, root / "Cargo.lock")
        edit = (root / args.edit_file).resolve(strict=True)
        if not edit.is_relative_to(root) or edit.suffix != ".rs":
            raise ValueError("edit path must be a Rust file within each copy")
        target = data / str(i)
        local = dict(env, CARGO_TARGET_DIR=str(target))
        metadata = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--no-deps", "--format-version=1", "--frozen"],
            cwd=root, env=local))
        if any(Path(metadata.get(k) or ".").resolve() != target.resolve()
               for k in ("target_directory", "build_directory")):
            raise ValueError("need Cargo with build_directory support and no build-dir override")
        roots.append((root, edit, local))

    versions = {tool: subprocess.check_output([tool, "-V"], cwd=root, env=local,
                                              text=True).strip() for tool in ("cargo", "rustc")}
    command = [args.binary if managed else "cargo", "test", "--lib", "--offline", "--color", "never"]
    if args.package:
        command.extend(["-p", args.package])
    if getattr(args, "features", None):
        command.extend(["--features", args.features])
    if not args.allow_unlocked:
        command.append("--locked")
    phases = {}
    pack_tests = managed and getattr(args, "pack_tests", False)
    for phase in ("cold", "warm", "edit", "restore"):
        if phase == "restore" and managed and not pack_tests:
            check_slots(args.binary, root, local, args.copies, False)
            _, pack = invoke([args.binary, "pack", "--archive", "--apply", "--json"],
                             root, local, data, args.interval)
            phases["pack"] = [pack]
            check_slots(args.binary, root, local, args.copies, True)
        phases[phase] = []
        for root, edit, local in roots:
            if phase == "edit":
                with edit.open("ab") as file:
                    file.write(b"\n// storage benchmark edit\n")
            if managed:
                local["DYRUST_STORAGE_MODE"] = (
                    "compact" if pack_tests and phase != "restore"
                    else "lean" if lean else "auto"
                )
            output, metrics = invoke(command, root, local, data, args.interval)
            tests = inventory(output)
            if expected is None:
                expected = tests
            if tests != expected:
                raise ValueError(f"{command} {phase} {root}: test inventory changed")
            phases[phase].append(metrics)
        if pack_tests and phase != "restore":
            check_slots(args.binary, root, local, args.copies, True)
    if managed:
        check_slots(args.binary, root, local, args.copies, False)
    rows = [row for phase in phases.values() for row in phase]
    return expected, {
        "versions": versions,
        "phases": phases,
        "peak_bytes": max(row["peak_bytes"] for row in rows),
        "peak_tree_rss_bytes": max((row.get("peak_tree_rss_bytes") or 0) for row in rows) or None,
        "end_bytes": phases["edit"][-1]["end_bytes"],
        "edit_disk_bytes": phases["edit"][-1].get("disk_bytes"),
        "restore_disk_bytes": phases["restore"][-1].get("disk_bytes"),
        "packed_bytes": (phases["edit"][-1]["end_bytes"] if pack_tests else
                         phases["pack"][0]["end_bytes"] if managed else None),
        "restored_bytes": phases["restore"][-1]["end_bytes"],
    }


def measure(args, pin):
    project = {"source": pin or str(args.workspace)}
    tests = None
    for name in ("cargo", "dyrust-cargo"):
        with tempfile.TemporaryDirectory(prefix="dr-", dir=args.temp_dir) as tmp:
            tests, project[name] = run_arm(args, Path(tmp).resolve(), pin,
                                           name == "dyrust-cargo", tests)
    if project["cargo"]["versions"] != project["dyrust-cargo"]["versions"]:
        raise ValueError("toolchain changed between runs")
    project["tests"] = tests
    return project


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", required=True, type=Path, help="dyrust executable")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--archives", type=Path)
    source.add_argument("--workspace", type=Path)
    parser.add_argument("--packages", nargs="+", help="pinned archive names")
    parser.add_argument("-p", "--package", help="Cargo workspace member")
    parser.add_argument("--features", help="identical Cargo feature list for both runners")
    parser.add_argument("--consumer", action="store_true",
                        help="test a local consumer of axum, tauri or ra_ap_syntax instead of upstream tests")
    parser.add_argument("--edit-file", type=Path, default=Path("src/lib.rs"))
    parser.add_argument("--allow-unlocked", action="store_true", help="allow offline lockfile generation")
    parser.add_argument("--copies", type=int, default=2)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--lean-tests", action="store_true",
                       help="omit debug information in managed test builds and keep incremental files live")
    modes.add_argument("--pack-tests", action="store_true",
                        help="archive on each completed test, then restore without repacking")
    parser.add_argument("--interval", type=float, default=0.25, help="seconds between samples")
    parser.add_argument("--temp-dir", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.consumer and (not args.workspace or not args.allow_unlocked):
        parser.error("--consumer requires --workspace and --allow-unlocked")
    if args.copies < 1 or not 0 < args.interval <= 3600:
        parser.error("need at least one copy and 0 < interval <= 3600")
    args.binary = args.binary.resolve(strict=True)
    if args.workspace:
        if args.packages:
            parser.error("--packages requires --archives")
        args.workspace = args.workspace.resolve(strict=True)
        pins = [None]
    else:
        pins = resolve_pins(args.packages or ["percent-encoding-2.3.2", "httpdate-1.0.4"])
    report = json.dumps({
        "platform": platform.platform(), "wsl": "microsoft" in platform.release().lower(),
        "options": vars(args), "projects": [measure(args, pin) for pin in pins],
    }, default=str, indent=2)
    if args.output:
        args.output.write_text(report + "\n", encoding="utf-8")
    else:
        print(report)


if __name__ == "__main__":
    main()

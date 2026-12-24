"""Alternate managed Cargo test profiles on independent copies of pinned crates."""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
from time import perf_counter, sleep

from bench_storage_auto import check_lean_env, check_slots, inventory, resolve_pins, unpack, usage


def measure(args, pin, base):
    command = [args.binary, "test", "--offline", "--locked", "--lib", "--color", "never"]
    samples = {}
    copies = {}
    for mode in ("normal", "lean"):
        dest = base / mode
        dest.mkdir()
        root = unpack(args.archives, dest, pin)
        lock = args.archives / (pin["archive"] + ".lock")
        if lock.exists():
            shutil.copyfile(lock, root / "Cargo.lock")
        data = dest / "outputs"
        env = dict(os.environ, CARGO_TARGET_DIR=str(data / "target"),
                   DYRUST_STORAGE_DIR=str(data / "store"),
                   DYRUST_STORAGE_MODE="lean" if mode == "lean" else "auto",
                   CARGO_NET_OFFLINE="true")
        for key in ("CARGO_BUILD_BUILD_DIR", "CARGO_BUILD_TARGET_DIR", "RUSTC_WRAPPER",
                    "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTC_WRAPPER",
                    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"):
            env.pop(key, None)
        src = root / "src/lib.rs"
        copies[mode] = root, env, src, src.read_bytes(), data
        samples[mode] = {"warm_ms": [], "edit_ms": []}
    expected = None
    for i in range(args.rounds + 1):
        for mode in (reversed(copies) if i % 2 else copies):
            root, env, src, original, data = copies[mode]
            for phase in (["edit"] if not i else ["warm", "edit"]):
                if phase == "edit":
                    src.write_bytes(original + (
                        f"\n#[test] fn dyrust_storage_{i}() {{ "
                        f"assert_eq!(core::hint::black_box({i}), {i}); }}\n").encode())
                start = perf_counter()
                result = subprocess.run(command, env=env, cwd=root, capture_output=True)
                elapsed = perf_counter() - start
                if result.returncode:
                    raise RuntimeError(result.stderr.decode(errors="replace")[-2000:])
                tests = inventory(result.stdout.decode().replace("\r\n", "\n"))
                tests.remove((f"dyrust_storage_{i - (phase == 'warm')}", "ok"))
                if expected is None:
                    expected = tests
                if tests != expected:
                    raise ValueError("upstream test inventory changed")
                if i:
                    samples[mode][phase + "_ms"].append(round(elapsed * 1000, 2))
            if i == args.rounds:
                check_slots(args.binary, root, env, 1, False)
                samples[mode]["disk_bytes"] = usage(data, disk=True)
                samples[mode]["logical_bytes"] = usage(data)
    # NTFS can report different allocations while compressed writes are pending.
    sleep(10)
    for mode, (_, _, _, _, data) in copies.items():
        samples[mode]["delayed_disk_bytes"] = usage(data, disk=True)
    return {"name": pin["archive"], "sha256": pin["sha256"], "tests": len(expected), **samples}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--archives", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.binary = args.binary.resolve(strict=True)
    check_lean_env(os.environ)
    if args.rounds < 2 or args.rounds % 2:
        parser.error("use a positive even number of rounds")
    results = []
    for pin in resolve_pins(("percent-encoding-2.3.2", "httpdate-1.0.4")):
        with tempfile.TemporaryDirectory() as td:
            results.append(measure(args, pin, Path(td).resolve()))
    args.output.write_text(json.dumps({"platform": platform.platform(),
        "cargo": subprocess.check_output(["cargo", "-V"], text=True).strip(),
        "rounds": args.rounds, "projects": results}, indent=2) + "\n", encoding="utf-8")

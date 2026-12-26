import hashlib
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import bench_storage_auto as bench
import bench_storage_loop as loop
import report_storage


OUTPUT = """running 2 tests
test example::slow ... ignored, needs network
test example::fast ... ok
test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out
"""


class StorageAutoTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        source = self.base / "project"
        source.mkdir()
        (source / "lib.rs").write_text("// original")
        (source / "target").mkdir()
        self.args = SimpleNamespace(workspace=source, package="member", edit_file=Path("lib.rs"),
                                    copies=2, interval=0.1, allow_unlocked=False, binary="dyrust",
                                    temp_dir=self.base)

    def test_inventory(self):
        self.assertEqual(bench.inventory(OUTPUT), [("example::fast", "ok"), ("example::slow", "ignored")])
        for text in ("", OUTPUT.replace("1 passed", "2 passed"), OUTPUT.replace("ok", "FAILED")):
            with self.assertRaises(ValueError):
                bench.inventory(text)

    def test_hardlinks_across_store_and_target(self):
        f = self.base / "project/lib.rs"
        os.link(f, self.base / "link")
        self.assertEqual(bench.usage(self.base), f.stat().st_size)
        self.assertEqual(bench.usage(self.base, disk=True), bench.disk_bytes(str(f), f.stat()))

    def test_sampler_includes_endpoint_and_checks_exit_status(self):
        cmd = [sys.executable, "-B", "-c"]
        output, row = bench.invoke(cmd + ["print(42)"], self.base, os.environ, self.base, 1)
        self.assertEqual(output.strip(), "42")
        self.assertEqual(row["end_bytes"], bench.usage(self.base))
        self.assertGreaterEqual(row["peak_bytes"], row["end_bytes"])
        with self.assertRaisesRegex(RuntimeError, "exited 3"):
            bench.invoke(cmd + ["raise SystemExit(3)"], self.base, os.environ, self.base, 1)

    def test_bad_slots(self):
        for slots in ([], [{"active": False, "archived": False}]):
            payload = json.dumps({"managed": {"slots": slots}})
            with patch.object(bench.subprocess, "check_output", return_value=payload):
                with self.assertRaises(ValueError):
                    bench.check_slots("dyrust", self.base, {}, 1, True)

    @staticmethod
    def metadata(cmd, cwd, env, **kwargs):
        if cmd[1] == "-V":
            return "version"
        target = env["CARGO_TARGET_DIR"]
        return json.dumps({"target_directory": target, "build_directory": target})

    def test_automatic_test_archives_do_not_require_a_manual_pack(self):
        self.args.pack_tests = True
        modes = []

        def fake(cmd, root, env, data, interval):
            self.assertEqual(cmd[1], "test")
            modes.append(env["DYRUST_STORAGE_MODE"])
            return OUTPUT, {"peak_bytes": 100, "end_bytes": len(modes)}

        with patch.object(bench.subprocess, "check_output", self.metadata), \
             patch.object(bench, "check_slots") as check, patch.object(bench, "invoke", fake):
            result = bench.measure(self.args, None)
        self.assertEqual(modes, ["auto"] * 8 + ["compact"] * 6 + ["auto"] * 2)
        self.assertEqual([call.args[-1] for call in check.call_args_list], [True, True, True, False])
        self.assertEqual(result["dyrust-cargo"]["packed_bytes"], 14)

    def test_loop_alternates_profiles_and_rejects_stale_executables(self):
        self.args.rounds = 2
        self.args.archives = self.base
        self.args.binary = self.base / "dyrust"
        pin = {"archive": "example", "sha256": "unused"}
        order = []

        def unpack(archives, dest, pin):
            (dest / "src").mkdir()
            (dest / "src/lib.rs").write_bytes(b"")
            return dest

        def fake(command, env, cwd, **kwargs):
            order.append("1" if env["DYRUST_STORAGE_MODE"] == "lean" else "0")
            name = (cwd / "src/lib.rs").read_text().split("fn ")[1].split("(")[0]
            if len(order) > 10:
                name = "dyrust_storage_0"
            stdout = OUTPUT.replace("1 passed", "2 passed") + f"test {name} ... ok\n"
            return SimpleNamespace(returncode=0, stdout=stdout.encode())

        with patch.object(loop, "unpack", unpack), patch.object(loop, "sleep"), \
             patch.object(loop, "check_slots"), patch.object(loop, "usage", return_value=10), \
             patch.object(loop.subprocess, "run", fake):
            loop.measure(self.args, pin, self.base)
            self.assertEqual("".join(order), "0111000011")
            with self.assertRaises(ValueError):
                loop.measure(self.args, pin, self.args.workspace)

    def test_lean_profile_only_affects_managed_tests(self):
        self.args.lean_tests = True
        modes = []

        def fake(cmd, root, env, data, interval):
            if cmd[1] == "test":
                modes.append(env["DYRUST_STORAGE_MODE"])
            return OUTPUT, {"peak_bytes": 100, "end_bytes": 10}

        with patch.dict(os.environ, {"DYRUST_STORAGE_MODE": "lean"}, clear=True), \
             patch.object(bench.subprocess, "check_output", self.metadata), \
             patch.object(bench, "check_slots"), patch.object(bench, "invoke", fake):
            bench.measure(self.args, None)
            self.assertEqual(modes, ["auto"] * 8 + ["lean"] * 8)
            os.environ["CARGO_PROFILE_TEST_DEBUG"] = "2"
            with self.assertRaisesRegex(ValueError, "unmodified"):
                bench.measure(self.args, None)

    def test_arms_and_isolation(self):
        calls = []
        targets = set()

        def fake(cmd, root, env, data, interval):
            self.assertFalse((root / "target").exists())
            self.assertNotIn("CARGO_BUILD_BUILD_DIR", env)
            self.assertEqual(Path(env["DYRUST_STORAGE_DIR"]), data / "store")
            self.assertEqual(Path(env["CARGO_TARGET_DIR"]).parent, data)
            targets.add(env["CARGO_TARGET_DIR"])
            if cmd[1] == "test":
                self.assertIn("--locked", cmd)
                self.assertIn("--offline", cmd)
                self.assertIn("member", cmd)
                self.assertEqual("benchmark edit" in (root / "lib.rs").read_text(),
                                 calls.count((cmd[0], cmd[1])) >= 4)
            else:
                self.assertEqual(cmd[1:], ["pack", "--archive", "--apply", "--json"])
            calls.append((cmd[0], cmd[1]))
            return OUTPUT, {"peak_bytes": 100, "end_bytes": len(calls)}

        with patch.dict(os.environ, CARGO_BUILD_BUILD_DIR="outside"), \
             patch.object(bench.subprocess, "check_output", self.metadata), \
             patch.object(bench, "check_slots") as slots, patch.object(bench, "invoke", fake):
            result = bench.measure(self.args, None)
        self.assertEqual([c.args[-1] for c in slots.call_args_list], [False, True, False])
        self.assertEqual(
            calls,
            [("cargo", "test")] * 8
            + [("dyrust", "test")] * 6
            + [("dyrust", "pack")]
            + [("dyrust", "test")] * 2,
        )
        self.assertEqual(len(targets), 4)
        self.assertEqual(result["dyrust-cargo"]["packed_bytes"], 15)
        self.assertEqual(result["cargo"]["end_bytes"], 6)
        self.assertEqual((self.args.workspace / "lib.rs").read_text(), "// original")
        self.assertEqual(list(self.base.iterdir()), [self.args.workspace])

    def test_changed_test_across_arms(self):
        row = {"peak_bytes": 1, "end_bytes": 1}
        responses = [(OUTPUT, row)] * 8 + [(OUTPUT.replace("fast", "other"), row)]
        with patch.object(bench.subprocess, "check_output", self.metadata), \
             patch.object(bench, "invoke", side_effect=responses), \
             self.assertRaisesRegex(ValueError, "inventory changed"):
            bench.measure(self.args, None)

    def test_edit_outside_copy_rejected(self):
        self.args.edit_file = self.args.workspace / "lib.rs"
        with self.assertRaisesRegex(ValueError, "within each copy"):
            bench.measure(self.args, None)

    def test_cached_archive_and_lock(self):
        archive = self.base / "sample-1.crate"
        with tarfile.open(archive, "w") as tar:
            member = tarfile.TarInfo("sample-1/lib.rs")
            member.size = 2
            tar.addfile(member, io.BytesIO(b"//"))
        archive.with_suffix(".lock").write_text("cached")
        pin = {"archive": "sample-1", "sha256": hashlib.sha256(archive.read_bytes()).hexdigest()}
        self.args.archives = self.base

        def fake(cmd, root, env, data, interval):
            self.assertEqual((root / "Cargo.lock").read_text(), "cached")
            return OUTPUT, {"peak_bytes": 1, "end_bytes": 1}

        with patch.object(bench.subprocess, "check_output", self.metadata), \
             patch.object(bench, "invoke", fake), patch.object(bench, "check_slots"):
            bench.measure(self.args, pin)
        archive.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "archive changed"):
            bench.measure(self.args, pin)


    def test_resolve_pins_without_external_matrix(self):
        pins = bench.resolve_pins(["percent-encoding-2.3.2", "httpdate-1.0.4"])
        self.assertEqual([p["archive"] for p in pins], ["percent-encoding-2.3.2", "httpdate-1.0.4"])
        self.assertTrue(all(len(p["sha256"]) == 64 for p in pins))
        with self.assertRaisesRegex(ValueError, "unknown pinned archive"):
            bench.resolve_pins(["missing-crate-0.0.0"])

    def test_report_chart_shows_relative_remaining_and_saved_bars(self):
        rows = [
            {
                "name": "httpdate-1.0.4",
                "system": "WSL2",
                "consumer": False,
                "dyrust-cargo": {"end_bytes": 6813 * 1024 * 102, "packed_bytes": 658 * 1024 * 102},
            },
            {
                "name": "same-size",
                "system": "Windows",
                "consumer": True,
                "dyrust-cargo": {"end_bytes": 1024 * 1024, "packed_bytes": 1024 * 1024},
            },
            {
                "name": "zero-active",
                "system": "Linux",
                "consumer": False,
                "dyrust-cargo": {"end_bytes": 0, "packed_bytes": 0},
            },
        ]
        svg = report_storage.chart(rows)
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertIn("100%", svg)
        self.assertIn("9.7%", svg)
        self.assertIn("-90.3%", svg)
        self.assertIn("0.0%", svg)
        self.assertIn("text-anchor=\"end\"", svg)

    def test_copies_one_allowed_and_zero_rejected(self):
        fake_bin = self.base / "dyrust"
        fake_bin.write_text("", encoding="utf-8")
        with patch.object(sys, "argv", ["bench_storage_auto.py", "--binary", str(fake_bin), "--archives", str(self.base), "--copies", "0"]):
            with self.assertRaises(SystemExit) as cm:
                bench.main()
            self.assertEqual(cm.exception.code, 2)
        with patch.object(bench, "measure", return_value={"source": {"archive": "percent-encoding-2.3.2"}}) as mocked:
            with patch.object(sys, "argv", [
                "bench_storage_auto.py",
                "--binary", str(fake_bin),
                "--archives", str(self.base),
                "--packages", "percent-encoding-2.3.2",
                "--copies", "1",
                "--output", str(self.base / "out.json"),
            ]):
                bench.main()
            self.assertEqual(mocked.call_args[0][0].copies, 1)
        data = json.loads((self.base / "out.json").read_text(encoding="utf-8"))
        self.assertEqual(data["options"]["copies"], 1)

    def test_check_lean_env_rejects_target_rustflags(self):
        with self.assertRaisesRegex(ValueError, "unmodified Cargo debug profile"):
            bench.check_lean_env({"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-Copt-level=1"})


if __name__ == "__main__":
    unittest.main()

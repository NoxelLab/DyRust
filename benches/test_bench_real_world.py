import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import bench_real_world as rw
import report_real_world as rrw


TEST_OUTPUT = """running 1 test
test tests::smoke ... ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
"""


class RealWorldBenchTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()

    def test_templates_write_manifest_source_and_variant(self):
        lock = self.base / "Cargo.lock"
        lock.write_text("version = 3\n", encoding="utf-8")
        for name in rw.TEMPLATES:
            dest = self.base / name
            rw.write_template(dest, name, variant="wt-2", lock_file=lock)
            self.assertTrue((dest / "Cargo.toml").is_file())
            self.assertIn('"wt-2"', (dest / "src/lib.rs").read_text(encoding="utf-8"))
            self.assertEqual((dest / "Cargo.lock").read_text(encoding="utf-8"), "version = 3\n")

    def test_sanitize_env_strips_cargo_and_rustflags_overrides(self):
        dirty = {
            "CARGO_BUILD_BUILD_DIR": "/tmp/b",
            "CARGO_TARGET_DIR": "/tmp/t",
            "RUSTC_WRAPPER": "sccache",
            "CARGO_PROFILE_TEST_DEBUG": "2",
            "RUSTFLAGS": "-Copt-level=2",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS": "-Copt-level=1",
            "KEEP_ME": "yes",
        }
        with patch.dict(os.environ, dirty, clear=True):
            clean = rw.sanitize_env({"DYRUST_STORAGE_DIR": "/store"})
        for key in (
            "CARGO_BUILD_BUILD_DIR",
            "CARGO_TARGET_DIR",
            "RUSTC_WRAPPER",
            "CARGO_PROFILE_TEST_DEBUG",
            "RUSTFLAGS",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS",
        ):
            self.assertNotIn(key, clean)
        self.assertEqual(clean["KEEP_ME"], "yes")
        self.assertEqual(clean["DYRUST_STORAGE_DIR"], "/store")
        self.assertEqual(clean["RUSTUP_AUTO_INSTALL"], "0")

    def test_age_slots_updates_only_hex_slot_metadata(self):
        store = self.base / "store"
        slot_id = "a" * 64
        slot = store / "managed-v1/slots" / slot_id
        other = store / "managed-v1/slots/not-a-slot"
        slot.mkdir(parents=True)
        other.mkdir(parents=True)
        now = int(time.time())
        (slot / "meta.json").write_text(json.dumps({"last_used": now}), encoding="utf-8")
        (other / "meta.json").write_text(json.dumps({"last_used": now}), encoding="utf-8")

        count = rw.age_slots(store, days=7)
        self.assertEqual(count, 1)
        aged_ts = json.loads((slot / "meta.json").read_text(encoding="utf-8"))["last_used"]
        other_ts = json.loads((other / "meta.json").read_text(encoding="utf-8"))["last_used"]
        self.assertLessEqual(aged_ts, now - 7 * 86_400 + 5)
        self.assertEqual(other_ts, now)

    def test_run_scenario_schema_with_mocks(self):
        lock_cache = {}
        lock_file = self.base / "web-api.lock"
        lock_file.write_text("version = 3\n", encoding="utf-8")

        def fake_gen(proj, env, offline_only):
            dest = proj / "Cargo.lock"
            dest.write_text("version = 3\n", encoding="utf-8")
            return dest

        def fake_run(cmd, cwd, env, expect_tests=False, expected_inv=None):
            if cmd[1] == "pack":
                if "--min-age-days" in cmd:
                    return 5.0, json.dumps({"actions": [{"action": "dedup_live", "files_deduplicated": 2, "bytes": 2048}]}), None
                return 12.5, json.dumps({"in_place_supported": True, "in_place_backend": "windows-wof-lzx"}), None
            if cmd[1] == "doctor":
                return 4.0, json.dumps({"elapsed_ms": 42}), None
            if cmd[1] == "prune":
                return 9.0, json.dumps({"applied": True}), None
            return 10.0, TEST_OUTPUT, ([("tests::smoke", "ok")] if expect_tests else None)

        fake_status = {
            "pool_crates": 5,
            "pool_logical_bytes": 1000,
            "archive_objects_bytes": 300,
            "pool_only_objects_bytes": 200,
            "hot_bytes": 400,
            "hot_disk_bytes": 200,
            "slots": [{"seeded_bytes": 50, "packed_profiles": ["debug@debuginfo"]}],
        }
        with patch.dict(os.environ, {"CARGO_HOME": str(self.base / "missing-cargo-home")}, clear=False), \
             patch.object(rw, "generate_lockfile", fake_gen), \
             patch.object(rw, "run_cmd", fake_run), \
             patch.object(rw, "read_status", return_value=fake_status), \
             patch.object(rw.base, "usage", side_effect=lambda *a, **kw: 1000):
            res = rw.run_scenario("single", "dyrust", self.base, lock_cache, offline_only=True)

        self.assertEqual(res["scenario"], "single")
        self.assertEqual(res["workspaces"], 1)
        self.assertIn("active_bytes", res["cargo"])
        self.assertIn("restore_cold_test_ms", res["dyrust_auto"])
        self.assertIn("restore_hot_test_ms", res["dyrust_auto"])
        self.assertTrue(res["dyrust_auto"]["hot_layer_populated"])
        self.assertTrue(res["dyrust_auto"]["debuginfo_skipped_on_check"])
        self.assertIn("packed_7d_bytes", res["dyrust_auto"])
        self.assertIn("packed_7d_bytes", res["dyrust_lean"])
        self.assertEqual(res["dyrust_auto"]["doctor_ms"], 42)

    def test_empty_hot_layer_skips_hot_restore_timing_and_isolates_cargo_home(self):
        fake_src = self.base / "real-cargo-home"
        (fake_src / "registry/cache").mkdir(parents=True)
        (fake_src / "registry/index").mkdir(parents=True)
        (fake_src / "registry/src").mkdir(parents=True)
        (fake_src / "registry/cache/a.crate").write_bytes(b"crate")
        (fake_src / "registry/index/idx").write_bytes(b"idx")
        (fake_src / "registry/src/unpacked.rs").write_text("fn x() {}", encoding="utf-8")
        (fake_src / "config.toml").write_text("[net]\noffline = true\n", encoding="utf-8")
        iso = self.base / "iso-cargo-home"
        with patch.dict(os.environ, {"CARGO_HOME": str(fake_src)}, clear=False):
            got = rw.prepare_isolated_cargo_home(iso)
        self.assertEqual(got, iso)
        self.assertTrue((iso / "registry/cache/a.crate").is_file())
        self.assertTrue((iso / "registry/index/idx").is_file())
        self.assertTrue((iso / "config.toml").is_file())
        self.assertFalse((iso / "registry/src").exists())

        def fake_gen(proj, env, offline_only):
            dest = proj / "Cargo.lock"
            dest.write_text("version = 3\n", encoding="utf-8")
            return dest

        def fake_run(cmd, cwd, env, expect_tests=False, expected_inv=None):
            if cmd[1] == "pack":
                if "--min-age-days" in cmd:
                    return 5.0, json.dumps({"actions": []}), None
                return 12.5, json.dumps({"in_place_supported": False, "in_place_backend": "none"}), None
            if cmd[1] == "doctor":
                return 4.0, json.dumps({"elapsed_ms": 10}), None
            if cmd[1] == "prune":
                return 9.0, json.dumps({"applied": True}), None
            return 10.0, TEST_OUTPUT, ([("tests::smoke", "ok")] if expect_tests else None)

        fake_status = {
            "pool_crates": 0,
            "pool_logical_bytes": 0,
            "archive_objects_bytes": 0,
            "pool_only_objects_bytes": 0,
            "hot_bytes": 0,
            "hot_disk_bytes": 0,
            "slots": [{"seeded_bytes": 0, "packed_profiles": []}],
        }
        with patch.dict(os.environ, {"CARGO_HOME": str(self.base / "missing-cargo-home")}, clear=False), \
             patch.object(rw, "generate_lockfile", fake_gen), \
             patch.object(rw, "run_cmd", fake_run), \
             patch.object(rw, "read_status", return_value=fake_status), \
             patch.object(rw.base, "usage", side_effect=lambda *a, **kw: 1000):
            res = rw.run_scenario("single", "dyrust", self.base, {}, offline_only=True)
        self.assertFalse(res["dyrust_auto"]["hot_layer_populated"])
        self.assertIsNone(res["dyrust_auto"]["restore_hot_test_ms"])

    def test_make_arm_projects_and_workspace_worktrees_propagate_isolated_cargo_home(self):
        seen_homes = []
        iso = self.base / "iso-ch"

        def fake_gen(proj, env, offline_only):
            seen_homes.append(env.get("CARGO_HOME"))
            dest = proj / "Cargo.lock"
            dest.write_text("version = 3\n", encoding="utf-8")
            return dest

        with patch.object(rw, "generate_lockfile", fake_gen):
            rw.make_arm_projects(self.base / "arm", [("web-api", "base")], {}, offline_only=True, cargo_home=iso)
        self.assertEqual(seen_homes, [str(iso)])

        wt_homes = []

        def fake_init_pair(root, lib_count=16, cargo_home=None):
            wt_homes.append(cargo_home)
            wt0 = root / "wt-0"
            wt1 = root / "wt-1"
            wt0.mkdir(parents=True, exist_ok=True)
            wt1.mkdir(parents=True, exist_ok=True)
            return wt0, wt1

        run_homes = []

        def fake_run(cmd, cwd, env, expect_tests=False, expected_inv=None):
            run_homes.append(env.get("CARGO_HOME"))
            if cmd[1] == "doctor":
                return 1.0, json.dumps({"elapsed_ms": 5}), None
            return 10.0, "", None

        with patch.object(rw, "init_workspace_git_pair", fake_init_pair), \
             patch.object(rw, "run_cmd", fake_run), \
             patch.object(rw, "read_status", return_value={"slots": []}):
            rw.measure_workspace_worktrees("dyrust", self.base, cargo_home=iso)
        self.assertTrue(all(h == iso for h in wt_homes) and len(wt_homes) == 4)
        self.assertTrue(all(h == str(iso) for h in run_homes) and len(run_homes) >= 8)

    def test_make_arm_projects_fetches_into_isolated_cargo_home_when_online(self):
        iso = self.base / "iso-cold"
        calls = []

        def fake_subprocess_run(cmd, cwd=None, env=None, **kwargs):
            calls.append((cmd, (env or {}).get("CARGO_HOME")))
            if cmd[:2] == ["cargo", "generate-lockfile"] and "--offline" not in cmd:
                (Path(cwd) / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
                return rw.subprocess.CompletedProcess(cmd, 0, "", "")
            if "--offline" in cmd:
                return rw.subprocess.CompletedProcess(cmd, 1, "", "offline miss")
            return rw.subprocess.CompletedProcess(cmd, 0, "", "")

        lock_cache = {}
        with patch.object(rw.subprocess, "run", side_effect=fake_subprocess_run):
            rw.make_arm_projects(
                self.base / "arm-cold-1",
                [("web-api", "base")],
                lock_cache,
                offline_only=False,
                cargo_home=iso,
            )
            self.assertIn("web-api", lock_cache)
            rw.make_arm_projects(
                self.base / "arm-cold-2",
                [("web-api", "base")],
                lock_cache,
                offline_only=False,
                cargo_home=iso,
            )
        self.assertTrue(any(cmd[:2] == ["cargo", "fetch"] for cmd, _ in calls))
        self.assertTrue(all(ch == str(iso) for _, ch in calls))
        self.assertGreaterEqual(len(calls), 5)

    def test_workspace_worktrees_scenario_schema_with_mocks(self):
        def fake_init_pair(root, lib_count=16, cargo_home=None):
            wt0 = root / "wt-0"
            wt1 = root / "wt-1"
            wt0.mkdir(parents=True, exist_ok=True)
            wt1.mkdir(parents=True, exist_ok=True)
            return wt0, wt1

        def fake_run(cmd, cwd, env, expect_tests=False, expected_inv=None):
            if cmd[1] == "doctor":
                return 3.0, json.dumps({"elapsed_ms": 37}), None
            if cmd[0] == "cargo":
                return 100.0, "", None
            return 25.0, "", None

        fake_status = {"slots": [{"seeded_bytes": 4096}]}
        with patch.object(rw, "init_workspace_git_pair", fake_init_pair), \
             patch.object(rw, "run_cmd", fake_run), \
             patch.object(rw, "read_status", return_value=fake_status):
            res = rw.run_scenario("workspace_worktrees", "dyrust", self.base, {}, offline_only=True)

        self.assertEqual(res["scenario"], "workspace_worktrees")
        self.assertEqual(res["workspaces"], 2)
        self.assertEqual(res["crates"], 17)
        ws = res["workspace_worktrees"]
        self.assertEqual(ws["seeded_bytes"], 4096)
        self.assertEqual(ws["check_seeded_bytes"], 4096)
        self.assertEqual(ws["check_speedup_pct"], 75.0)
        self.assertEqual(ws["test_speedup_pct"], 75.0)
        self.assertEqual(ws["doctor_ms"], 37)

    def test_report_real_world_chart_renders_valid_svg_and_in_place_bar(self):
        def fake_scenario(name, cargo_b, auto_p, in_place_d, lean_7d, supported):
            return {
                "scenario": name,
                "cargo": {"active_bytes": cargo_b, "active_disk_bytes": cargo_b},
                "dyrust_auto": {
                    "packed_bytes": auto_p,
                    "in_place_supported": supported,
                    "in_place_disk_bytes": in_place_d,
                },
                "dyrust_lean": {"packed_7d_bytes": lean_7d},
            }

        runs = [
            {
                "platform": "Windows-11",
                "wsl": False,
                "scenarios": [
                    fake_scenario("single", 300 * 2**20, 75 * 2**20, 72 * 2**20, 57 * 2**20, True),
                    fake_scenario("worktrees5", 1300 * 2**20, 245 * 2**20, 329 * 2**20, 138 * 2**20, True),
                    fake_scenario("multirepo5", 1377 * 2**20, 311 * 2**20, 644 * 2**20, 214 * 2**20, True),
                ],
            },
            {
                "platform": "Linux-6.6",
                "wsl": True,
                "scenarios": [
                    fake_scenario("single", 314 * 2**20, 78 * 2**20, 279 * 2**20, 49 * 2**20, False),
                    fake_scenario("worktrees5", 1383 * 2**20, 164 * 2**20, 1227 * 2**20, 90 * 2**20, False),
                    fake_scenario("multirepo5", 1562 * 2**20, 264 * 2**20, 1485 * 2**20, 153 * 2**20, False),
                ],
            },
            {
                "platform": "macOS-15.8.3-x86_64-i386-64bit",
                "wsl": False,
                "scenarios": [
                    fake_scenario("single", 207 * 2**20, 64 * 2**20, 72 * 2**20, 46 * 2**20, True),
                    fake_scenario("worktrees5", 903 * 2**20, 125 * 2**20, 359 * 2**20, 98 * 2**20, True),
                    fake_scenario("multirepo5", 1009 * 2**20, 211 * 2**20, 479 * 2**20, 151 * 2**20, True),
                ],
            },
        ]
        win_svg = rrw.chart_for_os(runs, "windows")
        win_root = ET.fromstring(win_svg)
        self.assertEqual(win_root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertIn("Windows 11", win_svg)
        self.assertIn("Single repo · --in-place", win_svg)
        self.assertIn("5 worktrees · lean (7d)", win_svg)
        self.assertIn("5 distinct repos · auto", win_svg)
        self.assertIn("In-place WOF", win_svg)
        self.assertEqual(
            len([e for e in win_root.iter() if e.tag.endswith("rect") and e.attrib.get("width") == "76"]),
            7,
        )
        self.assertEqual(win_svg.count('height="16" rx="4" fill="#60a5fa"'), 2)
        self.assertIn("-76.0%", win_svg)

        linux_svg = rrw.chart_for_os(runs, "linux")
        linux_root = ET.fromstring(linux_svg)
        self.assertEqual(linux_root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertIn("Linux (WSL2)", linux_svg)
        self.assertNotIn("In-place WOF", linux_svg)
        self.assertEqual(linux_svg.count("#60a5fa"), 0)
        self.assertEqual(
            len([e for e in linux_root.iter() if e.tag.endswith("rect") and e.attrib.get("width") == "76"]),
            6,
        )
        self.assertIn("-93.5%", linux_svg)

        mac_svg = rrw.chart_for_os(runs, "macos")
        mac_root = ET.fromstring(mac_svg)
        self.assertEqual(mac_root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertIn("macOS 15", mac_svg)
        self.assertIn("In-place APFS", mac_svg)
        self.assertEqual(
            len([e for e in mac_root.iter() if e.tag.endswith("rect") and e.attrib.get("width") == "76"]),
            7,
        )
        self.assertEqual(mac_svg.count('height="16" rx="4" fill="#60a5fa"'), 2)
        self.assertIn("-89.1%", mac_svg)

    def test_load_runs_deduplicates_by_os_keeping_latest(self):
        first = self.base / "first.json"
        second = self.base / "second.json"
        first.write_text(
            json.dumps(
                {
                    "runs": [
                        {"platform": "Windows-11", "wsl": False, "tag": "win"},
                        {"platform": "macOS-15.8.3-x86_64", "wsl": False, "tag": "old-mac"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        second.write_text(
            json.dumps({"platform": "Darwin-24.0.0", "wsl": False, "tag": "new-mac"}),
            encoding="utf-8",
        )
        loaded = rrw.load_runs([first, second])
        self.assertEqual([r["tag"] for r in loaded], ["win", "new-mac"])


if __name__ == "__main__":
    unittest.main()

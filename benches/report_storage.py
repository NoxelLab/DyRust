"""Combine bench_storage_auto outputs without publishing local checkout paths."""
import argparse
import json
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs/storage-auto.json"
CHART = ROOT / "docs/assets/storage-auto.svg"


def combine(files):
    rows = []
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        opts = data["options"]
        for project in data["projects"]:
            source = project["source"]
            name = source["archive"] if isinstance(source, dict) else source.replace("\\", "/").split("/")[-1]
            if project["cargo"]["versions"] != project["dyrust-cargo"]["versions"]:
                raise ValueError(f"{name}: inconsistent toolchains")
            rows.append({
                "name": name,
                "platform": data["platform"],
                "system": "WSL2" if data["wsl"] else data["platform"].split("-")[0],
                "archive_sha256": source.get("sha256") if isinstance(source, dict) else None,
                "copies": opts["copies"], "consumer": opts.get("consumer", False),
                "features": opts.get("features"), "locked": not opts["allow_unlocked"],
                "sample_interval": opts["interval"],
                "pack_tests": opts.get("pack_tests", False),
                "lean_tests": opts.get("lean_tests", False),
                "cargo": project["cargo"], "dyrust-cargo": project["dyrust-cargo"],
            })
    return rows


def chart(rows):
    height = 99 + 36 * len(rows)
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 760 {height}" role="img">',
        '<title>Idle storage reduction after packing managed Cargo intermediates</title>',
        f'<rect width="760" height="{height}" rx="12" fill="#101c2b"/>',
        '<g font-family="system-ui,sans-serif" fill="#eef5ff" font-size="13">',
        '<text x="18" y="28" font-size="17" font-weight="600">Idle storage reduction after compression</text>',
        '<text x="18" y="52" fill="#b6c8df">Project · OS</text>',
        '<text x="726" y="52" text-anchor="end" fill="#b6c8df">Active → packed (MiB)</text>',
    ]
    for i, row in enumerate(rows):
        arm = row["dyrust-cargo"]
        active, packed = arm["end_bytes"], arm["packed_bytes"]
        percent = 100 * (1 - packed / active)
        y = 79 + 36 * i
        name = escape(row["name"]) + (" *" if row["consumer"] else "")
        parts.extend([
            f'<text x="18" y="{y}">{name} · {escape(row["system"])}</text>',
            f'<rect x="275" y="{y-10}" width="228" height="11" rx="4" fill="#30425a"/>',
            f'<rect x="275" y="{y-10}" width="{max(0, percent)*2.28:.2f}" height="11" rx="4" fill="#58d6bf"/>',
            f'<text x="558" y="{y}" text-anchor="end">{percent:.1f}%</text>',
            f'<text x="726" y="{y}" text-anchor="end">{active/2**20:,.1f} → {packed/2**20:,.1f}</text>',
        ])
    parts.append(f'<text x="18" y="{height-14}" fill="#b6c8df">* Consumer test. Logical file sizes, including final outputs. No live disk savings implied.</text></g></svg>')
    return "\n".join(parts) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--active", action="store_true",
                        help="write active file usage separately from the historical archive chart")
    parser.add_argument("files", nargs="*", type=Path)
    args = parser.parse_args()
    if args.active:
        if not args.files:
            parser.error("--active requires new benchmark files")
        results = combine(args.files)
        if not results or any(not isinstance(row[arm].get(metric), int)
                              for row in results for arm in ("cargo", "dyrust-cargo")
                              for metric in ("edit_disk_bytes", "restore_disk_bytes")):
            parser.error("missing active disk measurements")
        modes = {(row["pack_tests"], row["lean_tests"]) for row in results}
        if len(modes) != 1 or (True, True) in modes:
            parser.error("report ordinary, lean and test-packed runs separately")
        packed, lean = modes.pop()
        name = ("storage-lean.json" if lean else
                "storage-test-packed.json" if packed else "storage-active.json")
        REPORT.with_name(name).write_text(
            json.dumps(results, indent=2) + "\n", encoding="utf-8")
        raise SystemExit(0)
    if args.files:
        results = combine(args.files)
        if any(row["pack_tests"] or row["lean_tests"] for row in results):
            parser.error("lean and test-packed samples require --active")
        REPORT.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    else:
        results = json.loads(REPORT.read_text(encoding="utf-8"))
    CHART.write_text(chart(results), encoding="utf-8")

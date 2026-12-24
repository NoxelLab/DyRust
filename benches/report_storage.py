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
    height = 148 + 44 * len(rows)
    bar_x = 265
    bar_w = 300.0
    grid_y1 = 108
    grid_y2 = 108 + 44 * len(rows) - 6
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 {height}" role="img">',
        '<title>Disk usage: Before vs. After DyRust (Active = 100%)</title>',
        f'<rect width="820" height="{height}" rx="12" fill="#0f1b29" stroke="#22354a" stroke-width="1"/>',
        '<g font-family="system-ui,sans-serif" fill="#eef5ff">',
        '<text x="20" y="32" font-size="17" font-weight="600" fill="#f1f6ff">Disk usage: Before vs. After DyRust (Active = 100%)</text>',
        '<text x="20" y="52" font-size="12" fill="#9fb4ce">Relative logical size per case (shorter teal bar = less disk used after packing idle slots)</text>',
        '<rect x="20" y="65" width="12" height="8" rx="2" fill="#58718e"/>',
        '<text x="38" y="74" font-size="11.5" fill="#d4e2f2">Before (100% active)</text>',
        '<rect x="172" y="64" width="12" height="10" rx="2.5" fill="#58d6bf"/>',
        '<text x="190" y="74" font-size="11.5" fill="#d4e2f2">After (% remaining)</text>',
        '<rect x="322" y="64" width="12" height="10" rx="2.5" fill="#132638" stroke="#3c5e7a" stroke-dasharray="3 2"/>',
        '<text x="340" y="74" font-size="11.5" fill="#d4e2f2">Saved space</text>',
        '<text x="20" y="102" font-size="11.5" fill="#9fb4ce">Project · OS</text>',
        '<text x="623" y="102" text-anchor="middle" font-size="11.5" fill="#9fb4ce">Saved</text>',
        '<text x="800" y="102" text-anchor="end" font-size="11.5" fill="#9fb4ce">Before → After (MiB)</text>',
    ]
    for pct in (0, 25, 50, 75, 100):
        tx = bar_x + int(pct * 3)
        stroke = "#2d4663" if pct == 100 else "#1d3046"
        parts.extend([
            f'<text x="{tx}" y="102" text-anchor="middle" font-size="11.5" fill="#9fb4ce">{pct}%</text>',
            f'<line x1="{tx}" y1="{grid_y1}" x2="{tx}" y2="{grid_y2}" stroke="{stroke}" stroke-width="1"/>',
        ])
    for i, row in enumerate(rows):
        arm = row["dyrust-cargo"]
        active, packed = arm["end_bytes"], arm["packed_bytes"]
        rem_pct = max(0.0, min(100.0, 100.0 * packed / active)) if active > 0 else 0.0
        saved_pct = 100.0 - rem_pct
        rem_w = rem_pct * 3.0
        row_y = 114 + 44 * i
        if i > 0:
            parts.append(
                f'<line x1="20" y1="{row_y - 7}" x2="800" y2="{row_y - 7}" stroke="#18283b" stroke-width="1"/>'
            )
        name = escape(row["name"]) + (" *" if row["consumer"] else "")
        parts.extend([
            f'<text x="20" y="{row_y + 16}" font-size="12.5" fill="#eef5ff">{name} · {escape(row["system"])}</text>',
            f'<rect x="{bar_x}" y="{row_y + 1}" width="{bar_w:.0f}" height="7" rx="3" fill="#58718e"/>',
            f'<rect x="{bar_x}" y="{row_y + 12}" width="{bar_w:.0f}" height="13" rx="3.5" fill="#132638" stroke="#3c5e7a" stroke-width="1" stroke-dasharray="4 3"/>',
        ])
        if rem_w > 0:
            parts.append(
                f'<rect x="{bar_x}" y="{row_y + 12}" width="{rem_w:.2f}" height="13" rx="3.5" fill="#58d6bf"/>'
            )
        if rem_pct <= 80.0:
            parts.append(
                f'<text x="{bar_x + rem_w + 7:.1f}" y="{row_y + 22.5:.1f}" font-size="11" font-weight="600" fill="#7fe5d3">{rem_pct:.1f}%</text>'
            )
        else:
            parts.append(
                f'<text x="{bar_x + rem_w - 6:.1f}" y="{row_y + 22.5:.1f}" text-anchor="end" font-size="11" font-weight="600" fill="#0f1b29">{rem_pct:.1f}%</text>'
            )
        saved_label = "0.0%" if saved_pct <= 0 else f"-{saved_pct:.1f}%"
        parts.extend([
            f'<rect x="590" y="{row_y + 4}" width="66" height="20" rx="6" fill="#123239" stroke="#28666a" stroke-width="1"/>',
            f'<text x="623" y="{row_y + 18}" text-anchor="middle" font-size="12" font-weight="600" fill="#6ee7d2">{saved_label}</text>',
            f'<text x="800" y="{row_y + 17}" text-anchor="end" font-size="12" fill="#d4e2f2">{active/2**20:,.1f} → {packed/2**20:,.1f}</text>',
        ])
    parts.append(
        f'<text x="20" y="{height - 14}" font-size="11.5" fill="#9fb4ce">* Minimal consumer test. Logical sizes across 2–3 copies (including final outputs), normalized to active = 100%.</text></g></svg>'
    )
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

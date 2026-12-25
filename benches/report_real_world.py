"""Combine real-world benchmark JSONs and render the main SVG chart."""
import argparse
from html import escape
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUTS = [
    ROOT / "docs/storage-real-world-win.json",
    ROOT / "docs/storage-real-world-wsl.json",
]
REPORT = ROOT / "docs/storage-real-world.json"
CHART = ROOT / "docs/assets/storage-auto.svg"

MIB = 2**20


def system_label(run: dict) -> str:
    if run.get("wsl"):
        return "Linux (WSL2)"
    plat = str(run.get("platform", ""))
    return plat.split("-")[0] or "Unknown"


def build_rows(runs: list[dict]) -> list[dict]:
    by_key: dict[tuple[str, str], dict] = {}
    for run in runs:
        sys_name = system_label(run)
        for scenario in run.get("scenarios", []):
            by_key[(sys_name, scenario["scenario"])] = scenario

    specs = [
        ("Windows", "single", "Single repo (web-api × 1) · Windows · auto", "auto", False),
        ("Windows", "single", "Single repo (web-api × 1) · Windows · --in-place", "in_place", True),
        ("Linux (WSL2)", "single", "Single repo (web-api × 1) · Linux (WSL2) · auto", "auto", False),
        ("Windows", "multirepo5", "5 distinct repos · Windows · auto", "auto", False),
        ("Linux (WSL2)", "multirepo5", "5 distinct repos · Linux (WSL2) · auto", "auto", False),
        ("Linux (WSL2)", "multirepo5", "5 distinct repos · Linux (WSL2) · lean (7d)", "lean_7d", False),
        ("Windows", "worktrees5", "5 worktrees (web-api × 5) · Windows · --in-place", "in_place", True),
        ("Windows", "worktrees5", "5 worktrees (web-api × 5) · Windows · auto", "auto", False),
        ("Windows", "worktrees5", "5 worktrees (web-api × 5) · Windows · lean (7d)", "lean_7d", False),
        ("Linux (WSL2)", "worktrees5", "5 worktrees (web-api × 5) · Linux (WSL2) · auto", "auto", False),
        ("Linux (WSL2)", "worktrees5", "5 worktrees (web-api × 5) · Linux (WSL2) · lean (7d)", "lean_7d", False),
    ]

    rows = []
    for sys_name, sc_name, label, mode, is_in_place in specs:
        sc = by_key.get((sys_name, sc_name))
        if sc is None:
            continue
        cargo = sc["cargo"]
        auto = sc["dyrust_auto"]
        lean = sc["dyrust_lean"]
        if mode == "auto":
            before, after = cargo["active_bytes"], auto["packed_bytes"]
        elif mode == "in_place":
            if not auto.get("in_place_supported"):
                continue
            before, after = cargo["active_disk_bytes"], auto["in_place_disk_bytes"]
        elif mode == "lean_7d":
            before, after = cargo["active_bytes"], lean["packed_7d_bytes"]
        else:
            raise ValueError(f"unknown mode: {mode}")
        rows.append(
            {
                "label": label,
                "mode": mode,
                "in_place": is_in_place,
                "before_bytes": before,
                "after_bytes": after,
            }
        )
    return rows


def chart(runs: list[dict]) -> str:
    rows = build_rows(runs)
    if not rows:
        raise ValueError("no matching benchmark rows found")
    width = 880
    height = 152 + 44 * len(rows)
    bar_x = 340
    bar_w = 270.0
    grid_y1 = 108
    grid_y2 = 108 + 44 * len(rows) - 6
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img">',
        '<title>Disk usage: Plain Cargo vs. DyRust (Real-World Workloads)</title>',
        f'<rect width="{width}" height="{height}" rx="12" fill="#0f1b29" stroke="#22354a" stroke-width="1"/>',
        '<g font-family="system-ui,sans-serif" fill="#eef5ff">',
        '<text x="20" y="32" font-size="17" font-weight="600" fill="#f1f6ff">Disk usage: Plain Cargo vs. DyRust (Real-World Workloads)</text>',
        '<text x="20" y="52" font-size="12" fill="#9fb4ce">Real crates.io dependency graphs (Cargo = 100%, shorter bar = less space used)</text>',
        '<rect x="20" y="65" width="12" height="8" rx="2" fill="#58718e"/>',
        '<text x="38" y="74" font-size="11.5" fill="#d4e2f2">Plain Cargo (100%)</text>',
        '<rect x="164" y="64" width="12" height="10" rx="2.5" fill="#58d6bf"/>',
        '<text x="182" y="74" font-size="11.5" fill="#d4e2f2">Packed (auto / lean 7d)</text>',
        '<rect x="336" y="64" width="12" height="10" rx="2.5" fill="#60a5fa"/>',
        '<text x="354" y="74" font-size="11.5" fill="#d4e2f2">In-place WOF (live, 0s restore)</text>',
        '<rect x="546" y="64" width="12" height="10" rx="2.5" fill="#132638" stroke="#3c5e7a" stroke-dasharray="3 2"/>',
        '<text x="564" y="74" font-size="11.5" fill="#d4e2f2">Saved space</text>',
        '<text x="20" y="102" font-size="11.5" fill="#9fb4ce">Workload · OS · Mode</text>',
        '<text x="658" y="102" text-anchor="middle" font-size="11.5" fill="#9fb4ce">Saved</text>',
        '<text x="860" y="102" text-anchor="end" font-size="11.5" fill="#9fb4ce">Before → After (MiB)</text>',
    ]
    for pct in (0, 25, 50, 75, 100):
        tx = bar_x + round(pct * bar_w / 100.0)
        stroke = "#2d4663" if pct == 100 else "#1d3046"
        parts.extend(
            [
                f'<text x="{tx}" y="102" text-anchor="middle" font-size="11.5" fill="#9fb4ce">{pct}%</text>',
                f'<line x1="{tx}" y1="{grid_y1}" x2="{tx}" y2="{grid_y2}" stroke="{stroke}" stroke-width="1"/>',
            ]
        )
    for i, row in enumerate(rows):
        before = row["before_bytes"]
        after = row["after_bytes"]
        rem_pct = max(0.0, min(100.0, 100.0 * after / before)) if before > 0 else 0.0
        saved_pct = 100.0 - rem_pct
        rem_w = rem_pct * bar_w / 100.0
        row_y = 114 + 44 * i
        if i > 0:
            parts.append(
                f'<line x1="20" y1="{row_y - 7}" x2="860" y2="{row_y - 7}" stroke="#18283b" stroke-width="1"/>'
            )
        if row["in_place"]:
            bar_fill = "#60a5fa"
            pct_fill = "#93c5fd"
            pill_bg = "#132a46"
            pill_stroke = "#2d6099"
            pill_text = "#93c5fd"
        else:
            bar_fill = "#58d6bf"
            pct_fill = "#7fe5d3"
            pill_bg = "#123239"
            pill_stroke = "#28666a"
            pill_text = "#6ee7d2"
        parts.extend(
            [
                f'<text x="20" y="{row_y + 16}" font-size="11.5" fill="#eef5ff">{escape(row["label"])}</text>',
                f'<rect x="{bar_x}" y="{row_y + 1}" width="{bar_w:.0f}" height="7" rx="3" fill="#58718e"/>',
                f'<rect x="{bar_x}" y="{row_y + 12}" width="{bar_w:.0f}" height="13" rx="3.5" fill="#132638" stroke="#3c5e7a" stroke-width="1" stroke-dasharray="4 3"/>',
            ]
        )
        if rem_w > 0:
            parts.append(
                f'<rect x="{bar_x}" y="{row_y + 12}" width="{rem_w:.2f}" height="13" rx="3.5" fill="{bar_fill}"/>'
            )
        if rem_pct <= 78.0:
            parts.append(
                f'<text x="{bar_x + rem_w + 7:.1f}" y="{row_y + 22.5:.1f}" font-size="11" font-weight="600" fill="{pct_fill}">{rem_pct:.1f}%</text>'
            )
        else:
            parts.append(
                f'<text x="{bar_x + rem_w - 6:.1f}" y="{row_y + 22.5:.1f}" text-anchor="end" font-size="11" font-weight="600" fill="#0f1b29">{rem_pct:.1f}%</text>'
            )
        saved_label = "0.0%" if saved_pct <= 0 else f"-{saved_pct:.1f}%"
        parts.extend(
            [
                f'<rect x="625" y="{row_y + 4}" width="66" height="20" rx="6" fill="{pill_bg}" stroke="{pill_stroke}" stroke-width="1"/>',
                f'<text x="658" y="{row_y + 18}" text-anchor="middle" font-size="12" font-weight="600" fill="{pill_text}">{saved_label}</text>',
                f'<text x="860" y="{row_y + 17}" text-anchor="end" font-size="12" fill="#d4e2f2">{before / MIB:,.1f} → {after / MIB:,.1f}</text>',
            ]
        )
    parts.append(
        f'<text x="20" y="{height - 14}" font-size="11" fill="#9fb4ce">Windows 11 (rustc 1.93.0, NTFS) and WSL2 Ubuntu-24.04 (rustc 1.100.1, ext4). In-place uses Windows WOF LZX disk bytes; others are logical sizes.</text></g></svg>'
    )
    return "\n".join(parts) + "\n"


def load_runs(files: list[Path]) -> list[dict]:
    runs = []
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        if "runs" in data:
            runs.extend(data["runs"])
        else:
            runs.append(data)
    return runs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", type=Path)
    parser.add_argument("--report", type=Path, default=REPORT)
    parser.add_argument("--chart", type=Path, default=CHART)
    args = parser.parse_args()

    if args.files:
        inputs = args.files
    elif all(p.is_file() for p in DEFAULT_INPUTS):
        inputs = DEFAULT_INPUTS
    elif args.report.is_file():
        inputs = [args.report]
    else:
        parser.error("no real-world benchmark JSON inputs found")

    runs = load_runs(inputs)
    combined = {"runs": runs}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(combined, indent=2) + "\n", encoding="utf-8")
    args.chart.parent.mkdir(parents=True, exist_ok=True)
    args.chart.write_text(chart(runs), encoding="utf-8")


if __name__ == "__main__":
    main()

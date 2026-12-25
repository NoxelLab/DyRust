"""Combine real-world benchmark JSONs and render OS-specific SVG charts."""
import argparse
from html import escape
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INPUTS = [
    ROOT / "docs/storage-real-world-win.json",
    ROOT / "docs/storage-real-world-wsl.json",
    ROOT / "docs/storage-real-world-macos.json",
]
REPORT = ROOT / "docs/storage-real-world.json"
WINDOWS_CHART = ROOT / "docs/assets/storage-windows.svg"
LINUX_CHART = ROOT / "docs/assets/storage-linux.svg"
MACOS_CHART = ROOT / "docs/assets/storage-macos.svg"

MIB = 2**20

OS_CONFIG = {
    "windows": {
        "system": "Windows",
        "title": "Disk usage: Plain Cargo vs. DyRust — Windows 11",
        "subtitle": "Real crates.io apps on NTFS (Cargo = 100%, shorter bar = less space)",
        "has_in_place": True,
        "in_place_legend": "In-place WOF (0s restore)",
        "default_rustc": "1.93.0",
        "footer": "Windows 11 (rustc {ver}, NTFS). In-place uses WOF LZX disk bytes; others are logical sizes.",
        "specs": [
            ("Windows", "single", "Single repo · auto", "auto", False),
            ("Windows", "single", "Single repo · --in-place", "in_place", True),
            ("Windows", "multirepo5", "5 distinct repos · auto", "auto", False),
            ("Windows", "multirepo5", "5 distinct repos · lean (7d)", "lean_7d", False),
            ("Windows", "worktrees5", "5 worktrees · --in-place", "in_place", True),
            ("Windows", "worktrees5", "5 worktrees · auto", "auto", False),
            ("Windows", "worktrees5", "5 worktrees · lean (7d)", "lean_7d", False),
        ],
    },
    "linux": {
        "system": "Linux (WSL2)",
        "title": "Disk usage: Plain Cargo vs. DyRust — Linux (WSL2)",
        "subtitle": "Real crates.io apps on ext4 (Cargo = 100%, shorter bar = less space)",
        "has_in_place": False,
        "default_rustc": "1.100.1",
        "footer": "WSL2 Ubuntu-24.04 (rustc {ver}, ext4). All values are logical file sizes (MiB = 2²⁰ B).",
        "specs": [
            ("Linux (WSL2)", "single", "Single repo · auto", "auto", False),
            ("Linux (WSL2)", "single", "Single repo · lean (7d)", "lean_7d", False),
            ("Linux (WSL2)", "multirepo5", "5 distinct repos · auto", "auto", False),
            ("Linux (WSL2)", "multirepo5", "5 distinct repos · lean (7d)", "lean_7d", False),
            ("Linux (WSL2)", "worktrees5", "5 worktrees · auto", "auto", False),
            ("Linux (WSL2)", "worktrees5", "5 worktrees · lean (7d)", "lean_7d", False),
        ],
    },
    "macos": {
        "system": "macOS",
        "title": "Disk usage: Plain Cargo vs. DyRust — macOS 15",
        "subtitle": "Real crates.io apps on APFS (Cargo = 100%, shorter bar = less space)",
        "has_in_place": True,
        "in_place_legend": "In-place APFS (0s restore)",
        "default_rustc": "1.101.0",
        "footer": "macOS 15 x86_64 (CI, rustc {ver}, APFS). In-place uses APFS disk bytes; others are logical sizes.",
        "specs": [
            ("macOS", "single", "Single repo · auto", "auto", False),
            ("macOS", "single", "Single repo · --in-place", "in_place", True),
            ("macOS", "multirepo5", "5 distinct repos · auto", "auto", False),
            ("macOS", "multirepo5", "5 distinct repos · lean (7d)", "lean_7d", False),
            ("macOS", "worktrees5", "5 worktrees · --in-place", "in_place", True),
            ("macOS", "worktrees5", "5 worktrees · auto", "auto", False),
            ("macOS", "worktrees5", "5 worktrees · lean (7d)", "lean_7d", False),
        ],
    },
}


def system_label(run: dict) -> str:
    if run.get("wsl"):
        return "Linux (WSL2)"
    plat = str(run.get("platform", ""))
    head = plat.split("-")[0]
    if head.lower() in {"macos", "darwin"}:
        return "macOS"
    return head or "Unknown"


def rustc_version(runs: list[dict], sys_name: str, fallback: str) -> str:
    for run in runs:
        if system_label(run) == sys_name:
            raw = str(run.get("versions", {}).get("rustc", ""))
            tokens = raw.split()
            if len(tokens) >= 2 and tokens[0] == "rustc":
                return tokens[1]
            if tokens:
                return tokens[0]
    return fallback


def build_rows(runs: list[dict], target_os: str) -> list[dict]:
    if target_os not in OS_CONFIG:
        raise ValueError(f"unknown target_os: {target_os}")
    by_key: dict[tuple[str, str], dict] = {}
    for run in runs:
        sys_name = system_label(run)
        for scenario in run.get("scenarios", []):
            by_key[(sys_name, scenario["scenario"])] = scenario

    rows = []
    for sys_name, sc_name, label, mode, is_in_place in OS_CONFIG[target_os]["specs"]:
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


def chart_for_os(runs: list[dict], target_os: str) -> str:
    cfg = OS_CONFIG.get(target_os)
    if cfg is None:
        raise ValueError(f"unknown target_os: {target_os}")
    rows = build_rows(runs, target_os)
    if not rows:
        raise ValueError(f"no matching benchmark rows found for {target_os}")

    width = 760
    bar_x = 260
    bar_w = 232.0
    row_h = 52
    row_start = 130
    grid_y1 = 122
    grid_y2 = row_start + row_h * len(rows) - 10
    height = row_start + row_h * len(rows) + 34

    title = escape(cfg["title"])
    subtitle = escape(cfg["subtitle"])
    ver = escape(rustc_version(runs, cfg["system"], cfg["default_rustc"]))
    footer = escape(cfg["footer"].format(ver=ver))

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img">',
        f"<title>{title}</title>",
        f'<rect width="{width}" height="{height}" rx="12" fill="#0f1b29" stroke="#22354a" stroke-width="1"/>',
        '<g font-family="system-ui,sans-serif" fill="#eef5ff">',
        f'<text x="24" y="36" font-size="19" font-weight="600" fill="#f1f6ff">{title}</text>',
        f'<text x="24" y="58" font-size="13" fill="#9fb4ce">{subtitle}</text>',
        '<rect x="24" y="76" width="12" height="8" rx="2" fill="#58718e"/>',
        '<text x="42" y="85" font-size="12.5" fill="#d4e2f2">Plain Cargo (100%)</text>',
        '<rect x="178" y="75" width="12" height="10" rx="2.5" fill="#58d6bf"/>',
        '<text x="196" y="85" font-size="12.5" fill="#d4e2f2">Packed (auto / lean 7d)</text>',
    ]
    if cfg["has_in_place"]:
        in_place_label = escape(cfg["in_place_legend"])
        parts.extend(
            [
                '<rect x="358" y="75" width="12" height="10" rx="2.5" fill="#60a5fa"/>',
                f'<text x="376" y="85" font-size="12.5" fill="#d4e2f2">{in_place_label}</text>',
                '<rect x="562" y="75" width="12" height="10" rx="2.5" fill="#132638" stroke="#3c5e7a" stroke-dasharray="3 2"/>',
                '<text x="580" y="85" font-size="12.5" fill="#d4e2f2">Saved space</text>',
            ]
        )
    else:
        parts.extend(
            [
                '<rect x="358" y="75" width="12" height="10" rx="2.5" fill="#132638" stroke="#3c5e7a" stroke-dasharray="3 2"/>',
                '<text x="376" y="85" font-size="12.5" fill="#d4e2f2">Saved space</text>',
            ]
        )

    parts.extend(
        [
            '<text x="24" y="114" font-size="12.5" fill="#9fb4ce">Workload · Mode</text>',
            '<text x="548" y="114" text-anchor="middle" font-size="12.5" fill="#9fb4ce">Saved</text>',
            '<text x="736" y="114" text-anchor="end" font-size="12.5" fill="#9fb4ce">Before → After (MiB)</text>',
        ]
    )
    for pct in (0, 25, 50, 75, 100):
        tx = bar_x + round(pct * bar_w / 100.0)
        stroke = "#2d4663" if pct == 100 else "#1d3046"
        parts.extend(
            [
                f'<text x="{tx}" y="114" text-anchor="middle" font-size="12.5" fill="#9fb4ce">{pct}%</text>',
                f'<line x1="{tx}" y1="{grid_y1}" x2="{tx}" y2="{grid_y2}" stroke="{stroke}" stroke-width="1"/>',
            ]
        )
    for i, row in enumerate(rows):
        before = row["before_bytes"]
        after = row["after_bytes"]
        rem_pct = max(0.0, min(100.0, 100.0 * after / before)) if before > 0 else 0.0
        saved_pct = 100.0 - rem_pct
        rem_w = rem_pct * bar_w / 100.0
        row_y = row_start + row_h * i
        if i > 0:
            parts.append(
                f'<line x1="24" y1="{row_y - 8}" x2="736" y2="{row_y - 8}" stroke="#18283b" stroke-width="1"/>'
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
                f'<text x="24" y="{row_y + 22}" font-size="13.5" font-weight="500" fill="#eef5ff">{escape(row["label"])}</text>',
                f'<rect x="{bar_x}" y="{row_y + 3}" width="{bar_w:.0f}" height="9" rx="3.5" fill="#58718e"/>',
                f'<rect x="{bar_x}" y="{row_y + 16}" width="{bar_w:.0f}" height="16" rx="4" fill="#132638" stroke="#3c5e7a" stroke-width="1" stroke-dasharray="4 3"/>',
            ]
        )
        if rem_w > 0:
            parts.append(
                f'<rect x="{bar_x}" y="{row_y + 16}" width="{rem_w:.2f}" height="16" rx="4" fill="{bar_fill}"/>'
            )
        if rem_pct <= 78.0:
            parts.append(
                f'<text x="{bar_x + rem_w + 7:.1f}" y="{row_y + 28.5:.1f}" font-size="12.5" font-weight="600" fill="{pct_fill}">{rem_pct:.1f}%</text>'
            )
        else:
            parts.append(
                f'<text x="{bar_x + rem_w - 6:.1f}" y="{row_y + 28.5:.1f}" text-anchor="end" font-size="12.5" font-weight="600" fill="#0f1b29">{rem_pct:.1f}%</text>'
            )
        saved_label = "0.0%" if saved_pct <= 0 else f"-{saved_pct:.1f}%"
        parts.extend(
            [
                f'<rect x="510" y="{row_y + 6}" width="76" height="24" rx="6" fill="{pill_bg}" stroke="{pill_stroke}" stroke-width="1"/>',
                f'<text x="548" y="{row_y + 22.5}" text-anchor="middle" font-size="13" font-weight="600" fill="{pill_text}">{saved_label}</text>',
                f'<text x="736" y="{row_y + 22}" text-anchor="end" font-size="13" fill="#d4e2f2">{before / MIB:,.1f} → {after / MIB:,.1f}</text>',
            ]
        )
    parts.append(
        f'<text x="24" y="{height - 16}" font-size="12" fill="#9fb4ce">{footer}</text></g></svg>'
    )
    return "\n".join(parts) + "\n"


def load_runs(files: list[Path]) -> list[dict]:
    by_os: dict[str, dict] = {}
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        entries = data["runs"] if "runs" in data else [data]
        for run in entries:
            by_os[system_label(run)] = run
    return list(by_os.values())


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", type=Path)
    parser.add_argument("--report", type=Path, default=REPORT)
    parser.add_argument("--windows-chart", type=Path, default=WINDOWS_CHART)
    parser.add_argument("--linux-chart", type=Path, default=LINUX_CHART)
    parser.add_argument("--macos-chart", type=Path, default=MACOS_CHART)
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

    wrote = 0
    for target_os, path in (
        ("windows", args.windows_chart),
        ("linux", args.linux_chart),
        ("macos", args.macos_chart),
    ):
        if build_rows(runs, target_os):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(chart_for_os(runs, target_os), encoding="utf-8")
            wrote += 1
    if wrote == 0:
        raise ValueError("no matching benchmark rows found for windows, linux, or macos")


if __name__ == "__main__":
    main()

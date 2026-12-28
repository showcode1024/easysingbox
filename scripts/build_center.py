#!/usr/bin/env python3
"""Build the standalone single-file center-panel.py from the modular center/ package.

Usage:
    python scripts/build_center.py          # write center-panel.py
    python scripts/build_center.py --check  # exit 1 if center-panel.py is out of date
"""
from __future__ import annotations

import argparse
import base64
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
CENTER = ROOT / "center"
STATIC = CENTER / "static"
OUT = ROOT / "center-panel.py"

MODULE_ORDER = [
    "constants.py",
    "validators.py",
    "db.py",
    "store_auth.py",
    "store_nodes.py",
    "store_sync.py",
    "store_activity.py",
    "store_users.py",
    "store_subscriptions.py",
    "store_reports.py",
    "store.py",
    "updater.py",
    "http_server.py",
    "cli.py",
]


def _strip_internal_imports(source: str) -> str:
    kept = []
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith("from .") or stripped.startswith("# --- stdlib imports ---"):
            continue
        if stripped.startswith("#!/usr/bin/env python3"):
            continue
        kept.append(line)
    return "\n".join(kept).strip()


def _render_asset_block() -> str:
    svg = (STATIC / "icon.svg").read_text(encoding="utf-8")
    ico_b64 = base64.b64encode((STATIC / "icon.ico").read_bytes()).decode("ascii")
    ico_lines = "\n".join(repr(ico_b64[i : i + 76]) for i in range(0, len(ico_b64), 76))
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    css = (STATIC / "app.css").read_text(encoding="utf-8")
    js = (STATIC / "app.js").read_text(encoding="utf-8")
    return "\n\n".join([
        f"SITE_ICON_SVG = {svg!r}",
        f"SITE_ICON_ICO = base64.b64decode(\n{ico_lines}\n)",
        f"HTML = {html!r}",
        f"CSS = {css!r}",
        f"JS = {js!r}",
    ])


def build() -> str:
    parts = [
        "#!/usr/bin/env python3",
        "# SINGBOX_CENTER_STDLIB_V1",
        "# AUTO-GENERATED FROM center/ BY scripts/build_center.py — DO NOT EDIT DIRECTLY.",
        "",
    ]
    for name in MODULE_ORDER:
        mod_src = _strip_internal_imports((CENTER / name).read_text(encoding="utf-8"))
        parts.append(f"# === center/{name} ===")
        parts.append(mod_src)
        parts.append("")
        if name == "updater.py":
            parts.append("# === center/static assets ===")
            parts.append(_render_asset_block())
            parts.append("")
    return "\n".join(parts).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Fail if center-panel.py differs from generated output")
    args = parser.parse_args(argv)
    rendered = build()
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != rendered:
            print("center-panel.py is out of date; run: python scripts/build_center.py", file=sys.stderr)
            return 1
        print("center-panel.py is up to date.")
        return 0
    OUT.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"Built {OUT} ({len(rendered.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

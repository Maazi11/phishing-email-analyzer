"""phishscan command line.

    phishscan analyze samples/*.eml --out reports/
"""
from __future__ import annotations

import argparse
import glob
import sys
from pathlib import Path

import yaml

from . import __version__, checks, parser, report

DEFAULT_CONFIG = Path(__file__).resolve().parents[2] / "config" / "settings.yaml"


def load_config(path: str | None) -> dict:
    p = Path(path) if path else DEFAULT_CONFIG
    if not p.exists():
        return {}
    return yaml.safe_load(p.read_text(encoding="utf-8")) or {}


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # legacy Windows consoles (cp1252/cp437) can't print every character
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    ap = argparse.ArgumentParser(prog="phishscan", description="Static, explainable phishing analysis of .eml files.")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    an = sub.add_parser("analyze", help="analyse one or more .eml files")
    an.add_argument("files", nargs="+")
    an.add_argument("--config", help="YAML with protected_domains and executive_names")
    an.add_argument("--out", default="reports")
    an.add_argument("--fail-on", choices=["suspicious", "malicious"], help="exit 2 if any email reaches this verdict")
    args = ap.parse_args(argv)

    config = load_config(args.config)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    files = [m for pattern in args.files for m in (sorted(glob.glob(pattern)) or [pattern])]  # Windows shells don't expand *
    analyses = []
    for f in files:
        try:
            analyses.append(checks.run(parser.parse_file(f), config))
        except (OSError, ValueError) as exc:
            print(f"error: {f}: {exc}", file=sys.stderr)
            return 1
    for a in analyses:
        name = Path(a.email.path).stem
        (out / f"{name}.md").write_text(report.markdown(a), encoding="utf-8")
        print(f"[{a.verdict.upper():10}] {a.score:3}/100  {Path(a.email.path).name}  - {a.email.subject}")
        for f in sorted(a.findings, key=lambda f: -f.points)[:4]:
            print(f"      +{f.points:<3} {f.title}")
    report.write_json(out / "results.json", analyses)
    report.write_html(out / "report.html", analyses)
    print(f"Reports written to {out}/ (report.html, results.json, one .md per email)")

    if args.fail_on:
        floor = 60 if args.fail_on == "malicious" else 30
        if any(a.score >= floor for a in analyses):
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

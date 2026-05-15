"""mailposture CLI — measure a domain's email sending posture.

Examples:
  mailposture check example.com
  mailposture check example.com --format json --out baseline.json
  mailposture diff baseline.json after.json
  mailposture check example.com --selectors dkim,mail,google

Exit codes: 0 = no failures, 2 = one or more fail, 1 = runtime error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .checks import DEFAULT_DKIM_SELECTORS, run_all
from .report import diff_reports, render_json, render_text


def _cmd_check(args) -> int:
    selectors = tuple(s.strip() for s in args.selectors.split(",")) if args.selectors else DEFAULT_DKIM_SELECTORS
    report = run_all(args.domain, dkim_selectors=selectors)
    if args.format == "json":
        print(render_json(report))
    else:
        print(render_text(report))
    if args.out:
        Path(args.out).write_text(render_json(report) + "\n", encoding="utf-8")
    return 2 if report["summary"].get("fail", 0) > 0 else 0


def _cmd_diff(args) -> int:
    before = json.loads(Path(args.before).read_text(encoding="utf-8"))
    after = json.loads(Path(args.after).read_text(encoding="utf-8"))
    print(diff_reports(before, after))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mailposture", description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("check", help="Measure a domain's posture")
    c.add_argument("domain", help="e.g. example.com")
    c.add_argument("--format", default="text", choices=["text", "json"])
    c.add_argument("--out", help="also write JSON to this path")
    c.add_argument("--selectors", help="comma-separated DKIM selectors to probe", default=None)
    c.set_defaults(func=_cmd_check)

    d = sub.add_parser("diff", help="Diff two saved reports")
    d.add_argument("before")
    d.add_argument("after")
    d.set_defaults(func=_cmd_diff)

    args = p.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
    except Exception as e:
        print(f"mailposture: error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())

"""Render mailposture results: text for humans, JSON for diffs."""
from __future__ import annotations

import json
from typing import Any

ICON = {"pass": "✓", "warn": "!", "fail": "✗", "info": "·"}


def render_text(report: dict[str, Any]) -> str:
    out = [f"mailposture report for {report['domain']}", ""]
    width = max(len(c["name"]) for c in report["checks"])
    for c in report["checks"]:
        marker = ICON.get(c["status"], "?")
        out.append(f"  [{marker}] {c['name']:<{width}}  {c['summary']}")
        if c.get("advice"):
            out.append(f"        → {c['advice']}")
    s = report["summary"]
    out.append("")
    out.append(f"  totals: pass={s.get('pass', 0)} warn={s.get('warn', 0)} fail={s.get('fail', 0)} info={s.get('info', 0)}")
    return "\n".join(out)


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True, default=str)


def diff_reports(before: dict[str, Any], after: dict[str, Any]) -> str:
    by_name_before = {c["name"]: c for c in before["checks"]}
    by_name_after = {c["name"]: c for c in after["checks"]}
    out = [f"diff {before['domain']} → {after['domain']}", ""]
    changed = False
    for name in sorted(set(by_name_before) | set(by_name_after)):
        b = by_name_before.get(name)
        a = by_name_after.get(name)
        if b is None:
            out.append(f"  + {name}: {a['status']} — {a['summary']}")
            changed = True
        elif a is None:
            out.append(f"  - {name}: was {b['status']} — {b['summary']}")
            changed = True
        elif b["status"] != a["status"] or b["summary"] != a["summary"]:
            out.append(f"  ~ {name}: {b['status']} ({b['summary']}) → {a['status']} ({a['summary']})")
            changed = True
    if not changed:
        out.append("  (no changes)")
    out.append("")
    sb = before["summary"]
    sa = after["summary"]
    out.append(f"  totals: pass {sb.get('pass', 0)}→{sa.get('pass', 0)} | "
               f"warn {sb.get('warn', 0)}→{sa.get('warn', 0)} | "
               f"fail {sb.get('fail', 0)}→{sa.get('fail', 0)}")
    return "\n".join(out)

"""python -m cloudsentinel <command>

  policy                                   print the read-only IAM policy to give the scanner
  collect --out inventory.json [--profile P] [--region R ...]   read the account (needs boto3)
  scan inventory.json [--db cloudsentinel.db] [--format text|json]   check it and record the findings
  demo                                     scan the sample inventory into demo.db
  export --format csv|json [--db ...]      every finding, open and resolved
  serve [--db ...] [--port 8765]           the dashboard, on this computer only
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .collect import READ_ONLY_POLICY, collect_to_file
from .rules import SEVERITIES, check
from .server import serve
from .store import Store

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample-inventory.json"


def text(findings) -> str:
    if not findings:
        return "No findings. 🎉"
    lines = [f"[{f.severity.upper()}] {f.rule} {f.title}\n  {f.service} · {f.resource} · {f.region}\n  Evidence: {f.evidence}\n  Fix: {f.fix}" for f in findings]
    counts = {s: sum(1 for f in findings if f.severity == s) for s in reversed(SEVERITIES)}
    return "\n\n".join(lines + [f"{len(findings)} findings: " + ", ".join(f"{n} {s}" for s, n in counts.items() if n)])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cloudsentinel", description="Read-only security posture checks for a test AWS account.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("policy")
    c = sub.add_parser("collect")
    c.add_argument("--out", default="inventory.json")
    c.add_argument("--profile")
    c.add_argument("--region", action="append")
    s = sub.add_parser("scan")
    s.add_argument("inventory")
    s.add_argument("--db", default="cloudsentinel.db")
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("--fail-on", choices=SEVERITIES)
    d = sub.add_parser("demo")
    d.add_argument("--db", default="demo.db")
    e = sub.add_parser("export")
    e.add_argument("--format", choices=["csv", "json"], default="csv")
    e.add_argument("--db", default="cloudsentinel.db")
    v = sub.add_parser("serve")
    v.add_argument("--db", default="cloudsentinel.db")
    v.add_argument("--port", type=int, default=8765)
    a = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    if a.cmd == "policy":
        print(json.dumps(READ_ONLY_POLICY, indent=2))
        return 0
    if a.cmd == "collect":
        inv = collect_to_file(a.out, a.profile, a.region)
        print(f"Saved the inventory of account {inv['account']} to {a.out}. Next: python -m cloudsentinel scan {a.out}")
        return 0
    if a.cmd in ("scan", "demo"):
        path = SAMPLE if a.cmd == "demo" else Path(a.inventory)
        inv = json.loads(Path(path).read_text(encoding="utf-8"))
        findings = check(inv)
        result = Store(a.db).record(findings, inv.get("account", ""))
        print(text(findings) if a.cmd == "demo" or a.format == "text" else json.dumps([f.as_dict() for f in findings], indent=2))
        print(f"\nRecorded in {a.db}: {result['new']} new, {result['resolved']} resolved since the last scan. See them: python -m cloudsentinel serve --db {a.db}", file=sys.stderr)
        fail = getattr(a, "fail_on", None)
        return 1 if fail and any(SEVERITIES.index(f.severity) >= SEVERITIES.index(fail) for f in findings) else 0
    if a.cmd == "export":
        print(Store(a.db).export(a.format))
        return 0
    serve(a.db, a.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())

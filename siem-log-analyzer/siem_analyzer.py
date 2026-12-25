#!/usr/bin/env python3
"""
siem_analyzer.py - read Windows Security events (JSON) and raise correlated alerts.

Input is a JSON array of events. Each event has at least an EventID; most also
carry TimeCreated (ISO 8601), a source IP and an account. The analyzer groups
related events and applies thresholds, rather than firing on a single line, and
tags each alert with the MITRE ATT&CK technique it maps to.

What it looks for:
  - Brute force        many 4625 (failed logon) from one source within a window   T1110
  - Kerberoasting      4769 TGS requests using RC4 (0x17) encryption              T1558.003
  - Lateral movement   4624 network/RDP logons (type 3 / 10) from one source      T1021
  - Privilege use      4672 special privileges assigned at logon                  T1078
  - New account        4720 account created                                       T1136.001
  - Privileged group   4728 / 4732 / 4756 member added to an admin group          T1098

Normal interactive logons (4624 type 2) and a handful of failures do not alert.
Standard library only. Tested by tests/run_tests.py against sample_logs.json.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime


@dataclass
class Alert:
    severity: str          # high | medium | low
    technique: str         # MITRE ATT&CK id
    title: str
    entity: str            # the account or source the alert is about
    count: int
    detail: str


def _ts(ev: dict) -> datetime | None:
    raw = ev.get("TimeCreated")
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def detect_bruteforce(events: list[dict], threshold: int, window_s: int) -> list[Alert]:
    # Group 4625s by (source, target account); slide a window over their times.
    buckets: dict[tuple[str, str], list[datetime | None]] = defaultdict(list)
    for ev in events:
        if ev.get("EventID") == 4625:
            key = (ev.get("SourceIP", "?"), ev.get("TargetUserName") or ev.get("AccountName", "?"))
            buckets[key].append(_ts(ev))
    alerts = []
    for (src, acct), times in buckets.items():
        ts = sorted(t for t in times if t is not None)
        hit = len(times) >= threshold  # no timestamps: fall back to raw count
        if ts:
            hit = False
            for i in range(len(ts)):
                j = i
                while j < len(ts) and (ts[j] - ts[i]).total_seconds() <= window_s:
                    j += 1
                if j - i >= threshold:
                    hit = True
                    break
        if hit:
            alerts.append(Alert("high", "T1110", "Brute-force logon attempts",
                                 f"{acct}@{src}", len(times),
                                 f"{len(times)} failed logons for {acct} from {src}"))
    return alerts


def detect_kerberoast(events: list[dict]) -> list[Alert]:
    alerts = []
    by_acct: dict[str, int] = defaultdict(int)
    for ev in events:
        if ev.get("EventID") == 4769 and str(ev.get("TicketEncryptionType", "")).lower() == "0x17":
            by_acct[ev.get("ServiceName") or ev.get("AccountName", "?")] += 1
    for acct, n in by_acct.items():
        alerts.append(Alert("high", "T1558.003", "Kerberoasting (RC4 service ticket)",
                            acct, n, f"{n} RC4 TGS request(s) for service {acct}"))
    return alerts


def detect_lateral(events: list[dict]) -> list[Alert]:
    alerts = []
    by_src: dict[str, set[str]] = defaultdict(set)
    kind: dict[str, str] = {}
    for ev in events:
        if ev.get("EventID") == 4624 and str(ev.get("LogonType")) in ("3", "10"):
            src = ev.get("SourceIP", "?")
            by_src[src].add(ev.get("TargetUserName") or ev.get("AccountName", "?"))
            kind[src] = "RDP" if str(ev.get("LogonType")) == "10" else "network/SMB"
    for src, accts in by_src.items():
        alerts.append(Alert("medium", "T1021", f"Remote logon ({kind[src]})",
                            src, len(accts),
                            f"{kind[src]} logon from {src} as {', '.join(sorted(accts))}"))
    return alerts


def detect_simple(events: list[dict]) -> list[Alert]:
    rules = {
        4672: ("medium", "T1078", "Special privileges assigned at logon"),
        4720: ("high", "T1136.001", "New user account created"),
        4728: ("high", "T1098", "Member added to a privileged (global) group"),
        4732: ("high", "T1098", "Member added to a privileged (local) group"),
        4756: ("high", "T1098", "Member added to a privileged (universal) group"),
    }
    alerts = []
    for ev in events:
        rule = rules.get(ev.get("EventID"))
        if rule:
            sev, tech, title = rule
            who = ev.get("TargetUserName") or ev.get("AccountName", "?")
            alerts.append(Alert(sev, tech, title, who, 1,
                                f"{title}: {who} (src {ev.get('SourceIP', '?')})"))
    return alerts


def analyze(events: list[dict], threshold: int, window_s: int) -> list[Alert]:
    alerts: list[Alert] = []
    alerts += detect_bruteforce(events, threshold, window_s)
    alerts += detect_kerberoast(events)
    alerts += detect_lateral(events)
    alerts += detect_simple(events)
    order = {"high": 0, "medium": 1, "low": 2}
    alerts.sort(key=lambda a: order.get(a.severity, 9))
    return alerts


def render_text(alerts: list[Alert]) -> str:
    if not alerts:
        return "=== Security Alerts ===\nNo alerts.\n"
    lines = ["=== Security Alerts ==="]
    for a in alerts:
        lines.append(f"[{a.severity.upper():6}] {a.title}  ({a.technique})")
        lines.append(f"         {a.detail}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Correlate Windows Security events into alerts.")
    ap.add_argument("input", help="JSON array of events")
    ap.add_argument("-o", "--output", help="write alerts here (default: stdout)")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--bruteforce-threshold", type=int, default=5,
                    help="failed logons from one source to call brute force (default 5)")
    ap.add_argument("--window-seconds", type=int, default=300,
                    help="window for the brute-force threshold (default 300)")
    ap.add_argument("--fail-on-high", action="store_true",
                    help="exit 1 if any high-severity alert fires")
    args = ap.parse_args(argv)

    with open(args.input, encoding="utf-8") as fh:
        events = json.load(fh)

    alerts = analyze(events, args.bruteforce_threshold, args.window_seconds)
    out = (json.dumps([asdict(a) for a in alerts], indent=2) + "\n"
           if args.format == "json" else render_text(alerts))

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(out)
    else:
        sys.stdout.write(out)

    if args.fail_on_high and any(a.severity == "high" for a in alerts):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

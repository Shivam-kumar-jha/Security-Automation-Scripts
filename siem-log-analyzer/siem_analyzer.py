#!/usr/bin/env python3
"""
siem_analyzer.py - find attack patterns in Windows Security logs.

Reads events as JSON (one event per line, or a single array) with the field names
Windows itself uses: EventID, TargetUserName, IpAddress, LogonType and so on.

Most detections need several related events inside a time window. A single failed
logon, a normal network logon or an administrator signing in raises nothing.

  Password guessing     5+ failures, one account, one source        4625        T1110.001
  Password spraying     5+ accounts failing from one source         4625        T1110.003
  Guess that worked     success right after either of the above     4624        T1078
  Kerberoasting         one user, 3+ service tickets using RC4      4769        T1558.003
  Overpass-the-hash     logon type 9 through "seclogo"              4624        T1550.002
  DCSync                a user, not a DC, replicating the directory 4662        T1003.006
  Remote service        new service that launches a shell           4697, 7045  T1569.002
  New account           account created                             4720        T1136
  Admin group change    member added to a privileged group          4728/32/56  T1098.007

Standard library only.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone

RC4 = {"0x17", "0x18"}
# Extended rights a domain controller uses to copy the directory.
REPLICATION_RIGHTS = (
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes-All
    "89e95b76-444d-4c62-991a-0facbeda640c",  # DS-Replication-Get-Changes-In-Filtered-Set
)
# Last part of the group's SID. Unlike names, these are the same in every language.
PRIVILEGED_GROUPS = {"512": "Domain Admins", "518": "Schema Admins", "519": "Enterprise Admins",
                     "544": "Administrators", "548": "Account Operators", "551": "Backup Operators"}
SHELL_IN_SERVICE = re.compile(r"%comspec%|cmd(\.exe)?\s+/c|powershell|\\\\127\.0\.0\.1\\", re.IGNORECASE)


@dataclass
class Alert:
    severity: str    # high | medium
    technique: str   # MITRE ATT&CK ID
    title: str
    account: str     # who; empty if not known
    source: str      # where from: address or computer name
    host: str        # the computer that logged it
    count: int       # events behind the alert
    first_seen: str
    detail: str


# --- Reading events ----------------------------------------------------------

def parse_events(text: str) -> list[dict]:
    """Read a JSON array, or one JSON object per line. Skip lines cut off mid-write."""
    if text.lstrip().startswith("["):
        return json.loads(text)
    events = []
    for line in text.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict):
            events.append(event)
    return events


def load(path: str) -> list[dict]:
    with open(path, encoding="utf-8-sig", errors="replace") as fh:
        return parse_events(fh.read())


def get(ev: dict, name: str) -> str:
    """A field as text. Windows writes "-" for an empty field.

    Control characters are dropped: attackers choose user names and service names, and
    a line break in one could fake an extra line in the report.
    """
    value = "".join(c for c in str(ev.get(name, "")) if c.isprintable()).strip()
    return "" if value == "-" else value


def when(ev: dict) -> datetime:
    for name in ("TimeCreated", "EventTime", "@timestamp"):
        raw = get(ev, name)
        if raw:
            try:
                t = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                continue
            return t.astimezone(timezone.utc).replace(tzinfo=None) if t.tzinfo else t
    return datetime.min


def account(ev: dict) -> str:
    return get(ev, "TargetUserName").split("@")[0].lower()


def source(ev: dict) -> str:
    """Where a logon came from: the address, or the computer name if there is none."""
    ip = get(ev, "IpAddress").removeprefix("::ffff:")
    if ip and ip not in ("::1", "127.0.0.1"):
        return ip
    return get(ev, "WorkstationName") or get(ev, "Hostname") or "unknown"


def is_machine(name: str) -> bool:
    return name.endswith("$")


def best_window(events: list[dict], seconds: int, key) -> list[dict]:
    """The run of events within `seconds` that has the most distinct key values."""
    best, start = [], 0
    for end in range(len(events)):
        while when(events[end]) - when(events[start]) > timedelta(seconds=seconds):
            start += 1
        run = events[start:end + 1]
        if len({key(e) for e in run}) > len({key(e) for e in best}):
            best = run
    return best


def group(events: list[dict], key) -> dict:
    out = defaultdict(list)
    for ev in events:
        out[key(ev)].append(ev)
    return out


# --- Detections --------------------------------------------------------------

def alert(severity, technique, title, evs, detail, who="", src="") -> Alert:
    return Alert(severity, technique, title, who, src, get(evs[0], "Hostname"), len(evs), str(when(evs[0])), detail)


def password_attacks(events, threshold, window) -> list[Alert]:
    failures = [e for e in events if e["EventID"] == 4625]
    successes = [e for e in events if e["EventID"] == 4624]
    alerts, attacks = [], []

    for (src, user), evs in group(failures, lambda e: (source(e), account(e))).items():
        run = best_window(evs, window, id)
        if len(run) >= threshold:
            attacks.append((src, {user}, run))
            alerts.append(alert("high", "T1110.001", "Password guessing", run,
                                f"{len(run)} failed logons for one account", user, src))

    for src, evs in group(failures, source).items():
        run = best_window(evs, window, account)
        users = {account(e) for e in run}
        if len(users) >= threshold:
            attacks.append((src, users, run))
            alerts.append(alert("high", "T1110.003", "Password spraying", run,
                                f"{len(users)} accounts tried: {', '.join(sorted(users))}", src=src))

    # The question that matters after either one: did a guess work?
    seen = set()
    for src, users, run in attacks:
        end = when(run[-1])
        for ok in successes:
            hit = (src, account(ok))
            if (source(ok) == src and account(ok) in users and hit not in seen
                    and end <= when(ok) <= end + timedelta(seconds=window)):
                seen.add(hit)
                alerts.append(alert("high", "T1078", "Logon succeeded after password attack", [ok],
                                    f"logon type {get(ok, 'LogonType')}; treat the account as compromised",
                                    account(ok), src))
    return alerts


def kerberoasting(events, services, window) -> list[Alert]:
    def wanted(e):
        name = get(e, "ServiceName").lower()
        return (e["EventID"] == 4769 and get(e, "TicketEncryptionType").lower() in RC4
                and name and not is_machine(name) and name != "krbtgt")

    alerts = []
    for user, evs in group([e for e in events if wanted(e)], account).items():
        run = best_window(evs, window, lambda e: get(e, "ServiceName").lower())
        names = sorted({get(e, "ServiceName") for e in run})
        if len(names) >= services:
            alerts.append(alert("high", "T1558.003", "Kerberoasting", run,
                                f"RC4 tickets for {len(names)} services: {', '.join(names)}", user, source(run[0])))
    return alerts


def overpass_the_hash(events) -> list[Alert]:
    hits = [e for e in events if e["EventID"] == 4624 and get(e, "LogonType") == "9"
            and get(e, "LogonProcessName").lower() == "seclogo"]
    return [alert("medium", "T1550.002", "Possible overpass-the-hash", evs,
                  "logon type 9 through seclogo; 'runas /netonly' looks the same", user)
            for (user, _), evs in group(hits, lambda e: (account(e), get(e, "Hostname"))).items()]


def dcsync(events) -> list[Alert]:
    def wanted(e):
        rights = get(e, "Properties").lower()
        return (e["EventID"] == 4662 and any(r in rights for r in REPLICATION_RIGHTS)
                and not is_machine(get(e, "SubjectUserName")))

    return [alert("high", "T1003.006", "DCSync", evs,
                  "a user account asked for directory replication; only domain controllers should", user)
            for user, evs in group([e for e in events if wanted(e)], lambda e: get(e, "SubjectUserName")).items()]


def remote_service(events) -> list[Alert]:
    found = {}
    for e in events:
        command = get(e, "ServiceFileName") or get(e, "ImagePath")
        if e["EventID"] in (4697, 7045) and SHELL_IN_SERVICE.search(command):
            # The Security log (4697) and System log (7045) both record it: keep one,
            # and prefer 4697 because only that one names the user.
            key = (get(e, "ServiceName"), get(e, "Hostname"))
            if key not in found or e["EventID"] == 4697:
                found[key] = alert("high", "T1569.002", "New service runs a shell", [e],
                                   f"service {key[0]}: {command[:100]}", get(e, "SubjectUserName"))
    return list(found.values())


def account_changes(events) -> list[Alert]:
    alerts = []
    for e in events:
        by = get(e, "SubjectUserName") or "unknown"
        if e["EventID"] == 4720:
            alerts.append(alert("medium", "T1136", "Account created", [e], f"created by {by}", get(e, "TargetUserName")))
        elif e["EventID"] in (4728, 4732, 4756):
            name = PRIVILEGED_GROUPS.get(get(e, "TargetSid").rsplit("-", 1)[-1])
            if name:
                alerts.append(alert("high", "T1098.007", f"Member added to {name}", [e], f"added by {by}",
                                    get(e, "MemberName") or get(e, "MemberSid")))
    return alerts


def analyze(events: list[dict], threshold: int = 5, services: int = 3, window: int = 300) -> list[Alert]:
    events = sorted((e for e in events if isinstance(e, dict) and isinstance(e.get("EventID"), int)), key=when)
    alerts = (password_attacks(events, threshold, window) + kerberoasting(events, services, window)
              + overpass_the_hash(events) + dcsync(events) + remote_service(events) + account_changes(events))
    return sorted(alerts, key=lambda a: (a.severity != "high", a.first_seen))


# --- Command line ------------------------------------------------------------

def render(alerts: list[Alert]) -> str:
    if not alerts:
        return "No alerts.\n"
    lines = []
    for a in alerts:
        place = " ".join(p for p in (a.account, a.source and f"from {a.source}", a.host and f"on {a.host}") if p)
        lines.append(f"[{a.severity.upper()}] {a.title} ({a.technique}): {place}")
        lines.append(f"    {a.first_seen}  {a.detail}")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Find attack patterns in Windows Security logs.")
    ap.add_argument("input", help="events as JSON lines or a JSON array")
    ap.add_argument("-o", "--output", help="write the alerts here instead of the screen")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--threshold", type=int, default=5, help="failures (or accounts) that count as an attack")
    ap.add_argument("--services", type=int, default=3, help="RC4 service tickets that count as Kerberoasting")
    ap.add_argument("--window", type=int, default=300, help="time window in seconds")
    ap.add_argument("--fail-on-high", action="store_true", help="exit 1 if there is a high alert")
    args = ap.parse_args(argv)

    alerts = analyze(load(args.input), args.threshold, args.services, args.window)
    text = json.dumps([asdict(a) for a in alerts], indent=2) + "\n" if args.format == "json" else render(alerts)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    return 1 if args.fail_on_high and any(a.severity == "high" for a in alerts) else 0


if __name__ == "__main__":
    raise SystemExit(main())

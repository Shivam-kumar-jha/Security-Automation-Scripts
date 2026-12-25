#!/usr/bin/env python3
"""
ir_triage.py - turn an alert from siem_analyzer.py into first-response steps.

It prints commands and never runs them. A person decides.

Alert text is untrusted. An attacker picks the user name in a failed logon and the
name of a service, so a name could contain a command of its own. Every value is
checked or quoted before it goes into a command that someone may paste.

Standard library only.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys


def printable(value) -> str:
    """Drop line breaks and control characters, which could fake an extra step."""
    return "".join(c for c in str(value) if c.isprintable())


def ps(value: str) -> str:
    """Quote text for PowerShell. Nothing inside single quotes is run."""
    clean = printable(value)
    # PowerShell also accepts curly quotes as string delimiters, so double all of them.
    for quote in "'\u2018\u2019\u201a\u201b":
        clean = clean.replace(quote, quote * 2)
    return f"'{clean}'"


def block(source: str) -> str:
    try:
        ip = ipaddress.ip_address(source)
    except ValueError:
        return f"# The source is a computer name, not an address: isolate {ps(source)} at the switch or in EDR."
    return f"New-NetFirewallRule -DisplayName 'IR block' -Direction Inbound -Action Block -RemoteAddress {ip}"


def disable(account: str) -> str:
    return f"Disable-ADAccount -Identity {ps(account)}"


# For each technique: what to check first, what to run once confirmed, what to keep.
def plan(a: dict) -> tuple[list[str], list[str], list[str]] | None:
    who, src, host = a.get("account", ""), a.get("source", ""), a.get("host", "")
    failures = "4625 and 4624 events from this source, one hour either side"
    return {
        "T1110.001": (["Did any attempt succeed? Look for a 4624 from the same source.",
                       "Is it a service or phone still using an old password?"],
                      [block(src)], [failures]),
        "T1110.003": (["Did any of the accounts log on afterwards?",
                       "Is the source a shared server that many people sign in through?"],
                      [block(src)], [failures, "The full list of accounts that were tried"]),
        "T1078": (["Ask the account owner, by phone, whether it was them.",
                   "What did the account do next, and on which computers?"],
                  [disable(who), block(src)], ["All events for this account since the logon"]),
        "T1558.003": (["Does this user have a reason to query many services at once?",
                       "How old are the passwords of the services listed in the alert?"],
                      [disable(who), "# Then reset the password of every service in the alert. Tickets can be cracked offline."],
                      ["4769 events for this user"]),
        "T1550.002": (["Did someone run 'runas /netonly' for a normal reason?",
                       "Which process opened the logon session?"],
                      [disable(who)], [f"Memory and process list from {host}, before any reboot"]),
        "T1003.006": (["Is this a known sync account, such as Entra Connect? Those replicate on purpose.",
                       "Who gave this account replication rights?"],
                      [disable(who), "# Treat every password hash in the domain as stolen. Plan a krbtgt reset (twice)."],
                      ["4662 events on every domain controller", "Permissions on the domain root"]),
        "T1569.002": (["Was a deployment or remote support tool in use at that time?",
                       "Decode the command in the alert. What does it download or start?"],
                      [disable(who), f"# Isolate {ps(host)} before removing the service."],
                      ["4697 and 7045 events", f"Memory from {host}"]),
        "T1136": (["Is there a ticket for this account?"], [disable(who)], ["What created it: 4688 events just before"]),
        "T1098.007": (["Is there an approved change for this?"],
                      ["# Remove the member from the group, then disable the account that added it."],
                      ["4728, 4732 and 4756 events"]),
    }.get(a.get("technique", ""))


def runbook(a: dict) -> str:
    a = {key: printable(value) for key, value in a.items()}
    title = f"{a.get('title', 'Alert')} ({a.get('technique', '?')}), {a.get('severity', '?')}"
    steps = plan(a)
    if steps is None:
        return f"{title}\n  No runbook for this technique. Hand it to a senior analyst.\n"
    check, contain, keep = steps
    lines = [title, f"  {a.get('first_seen', '')}  {a.get('detail', '')}", "  Check first:"]
    lines += [f"    {i}. {c}" for i, c in enumerate(check, 1)]
    lines += ["  Keep as evidence:"] + [f"    - {k}" for k in keep]
    lines += ["  If confirmed (read before running):"] + [f"    {c}" for c in contain]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Print first-response steps for each alert.")
    ap.add_argument("alerts", nargs="?", default="-", help="JSON from siem_analyzer.py --format json (default: stdin)")
    args = ap.parse_args(argv)
    if args.alerts == "-":
        alerts = json.load(sys.stdin)
    else:
        with open(args.alerts, encoding="utf-8") as fh:
            alerts = json.load(fh)
    alerts = alerts if isinstance(alerts, list) else [alerts]
    print("\n".join(runbook(a) for a in alerts) or "No alerts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""
ir_triage.py - turn an alert into a first-responder runbook.

Given an alert (JSON), this classifies the incident and prints a response plan:
a triage checklist, the containment commands an analyst would run, the evidence
to collect, and who to escalate to.

It PRINTS the containment commands - it does not run them. Automatically firewalling
a host or killing a process from an unattended script is how an incident becomes an
outage; a human reviews the plan and runs the steps. The value here is turning a raw
alert into the right, ordered actions in seconds, not pretending to automate the
judgement.

Standard library only. Tested by tests/run_tests.py against the sample alerts.
"""

from __future__ import annotations

import argparse
import json
import sys

BANNER = "  !! Review every command below before running it. These are suggestions, not actions. !!"


def plan_bruteforce(a: dict, os_name: str) -> list[str]:
    src = a.get("source_ip", "<source-ip>")
    user = a.get("target_user", "<account>")
    contain = (
        [f"netsh advfirewall firewall add rule name=\"IR-block-{src}\" dir=in action=block remoteip={src}",
         f"net user {user} /active:no    # disable the targeted account if compromise is suspected"]
        if os_name == "windows" else
        [f"sudo iptables -A INPUT -s {src} -j DROP",
         f"sudo passwd -l {user}    # lock the targeted account if compromise is suspected"]
    )
    return [
        f"Incident: Brute-force logon  (MITRE T1110)  severity: HIGH",
        f"Source {src} attempted repeated failed logons against '{user}'.",
        "",
        "Triage:",
        "  1. Confirm the failures are from one source and not a broken service account.",
        "  2. Check whether any attempt SUCCEEDED (a 4624 from the same source/account).",
        "  3. Check the account's lockout and current session state.",
        "",
        "Containment (review first):",
        *(f"  $ {c}" for c in contain),
        "",
        "Evidence to collect:",
        "  - Security log events 4625/4624 for the account and source, with timestamps.",
        "  - Current sessions for the account (quser / `who`).",
        "",
        "Escalate to the SOC lead if a logon succeeded or the account is privileged.",
    ]


def plan_lateral(a: dict, os_name: str) -> list[str]:
    src = a.get("source_ip", "<source-ip>")
    host = a.get("host", "<host>")
    contain = (
        [f"netsh advfirewall firewall add rule name=\"IR-iso-{host}\" dir=in action=block remoteip={src}"]
        if os_name == "windows" else
        [f"sudo iptables -A INPUT -s {src} -j DROP"]
    )
    return [
        f"Incident: Lateral movement  (MITRE T1021)  severity: HIGH",
        f"Remote logon to {host} from {src}.",
        "",
        "Triage:",
        "  1. Is this source expected to reach this host? Check the asset owner.",
        "  2. What account was used, and is it privileged?",
        "  3. Look for follow-on logons from the same account to other hosts.",
        "",
        "Containment (review first):",
        *(f"  $ {c}" for c in contain),
        "  - Isolate the destination host from the network if compromise is confirmed.",
        "",
        "Evidence to collect:",
        "  - 4624 logon events (type 3/10) across hosts for this account.",
        "  - Running processes and new services on the destination host.",
        "",
        "Escalate to the SOC lead; treat as potential hands-on-keyboard activity.",
    ]


def plan_malware(a: dict, os_name: str) -> list[str]:
    host = a.get("host", "<host>")
    pid = a.get("pid", "<pid>")
    contain = (
        [f"Get-Process -Id {pid}    # confirm before stopping",
         f"Stop-Process -Id {pid} -Force"]
        if os_name == "windows" else
        [f"ps -fp {pid}    # confirm before killing",
         f"sudo kill -9 {pid}"]
    )
    return [
        f"Incident: Malware / suspicious process  (MITRE T1059)  severity: HIGH",
        f"Suspicious process {pid} on {host}.",
        "",
        "Triage:",
        "  1. Identify the process image path, parent, and signer before acting.",
        "  2. Capture volatile evidence BEFORE killing the process.",
        "",
        "Containment (review first):",
        *(f"  $ {c}" for c in contain),
        "  - Isolate the host from the network rather than only killing the process.",
        "",
        "Evidence to collect:",
        "  - Process image, command line, parent PID, and network connections.",
        "  - A memory capture if the host supports it.",
        "",
        "Escalate to the SOC lead and preserve the host for forensics.",
    ]


PLANS = {"bruteforce": plan_bruteforce, "lateral_movement": plan_lateral,
         "lateral": plan_lateral, "malware": plan_malware}


def build(alert: dict, os_name: str) -> str:
    kind = (alert.get("alert_type") or "").lower()
    fn = PLANS.get(kind)
    if fn is None:
        return (f"Unrecognised alert_type: {alert.get('alert_type')!r}\n"
                f"Known types: bruteforce, lateral_movement, malware\n")
    return BANNER + "\n\n" + "\n".join(fn(alert, os_name)) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate an incident-response runbook from an alert.")
    ap.add_argument("alert", help="path to an alert JSON file")
    ap.add_argument("--os", choices=("linux", "windows"), default="linux",
                    help="which command flavour to print (default linux)")
    args = ap.parse_args(argv)
    with open(args.alert, encoding="utf-8") as fh:
        alert = json.load(fh)
    sys.stdout.write(build(alert, args.os))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

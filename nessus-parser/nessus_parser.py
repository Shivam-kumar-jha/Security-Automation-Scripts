#!/usr/bin/env python3
"""
nessus_parser.py - turn a Nessus export into a patch list, most urgent first.

One row is one fix: the same check on seven machines is one row that names seven machines.

Order: flaws that are used in attacks (with --kev), then Nessus severity, then whether
a public exploit exists, then CVSS score. A severity says how bad a flaw could be.
CISA's list says that somebody is using it.

CVSS v2 and v3 stay in separate columns. Many Nessus checks have only a v2 score,
and the two scales are not comparable: EternalBlue is 9.3 on v2 and 8.8 on v3.

Standard library only.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field

SEVERITY = ["Info", "Low", "Medium", "High", "Critical"]   # Nessus uses 0 to 4


@dataclass
class Finding:
    host: str
    port: str
    protocol: str
    service: str
    severity: int
    cvss3: float | None
    cvss2: float | None
    exploit: bool
    plugin_id: str
    cves: list[str]
    name: str
    solution: str
    attacked: list[str] = field(default_factory=list)   # its CVEs that are on CISA's list

    def urgency(self) -> tuple:
        return (bool(self.attacked), self.severity, self.exploit, self.cvss3 or 0, self.cvss2 or 0)


def text(item: ET.Element, tag: str) -> str:
    return " ".join((item.findtext(tag) or "").split())


def score(item: ET.Element, tag: str) -> float | None:
    try:
        return float(text(item, tag))
    except ValueError:
        return None


def known_exploited(path: str) -> set[str]:
    """The CVE numbers in CISA's Known Exploited Vulnerabilities catalogue (the JSON file)."""
    with open(path, encoding="utf-8") as fh:
        return {entry["cveID"] for entry in json.load(fh)["vulnerabilities"]}


def parse(path: str, exploited: set[str] | None = None) -> list[Finding]:
    findings = []
    for host in ET.parse(path).getroot().iter("ReportHost"):
        for item in host.iter("ReportItem"):
            cves = [c.text.strip() for c in item.findall("cve") if c.text]
            findings.append(Finding(
                host=host.get("name", "unknown"),
                port=item.get("port", "0"),
                protocol=item.get("protocol", ""),
                service=item.get("svc_name", ""),
                severity=int(item.get("severity", "0")),
                cvss3=score(item, "cvss3_base_score"),
                cvss2=score(item, "cvss_base_score"),
                exploit=text(item, "exploit_available").lower() == "true",
                plugin_id=item.get("pluginID", ""),
                cves=cves,
                name=item.get("pluginName", "unknown"),
                solution=text(item, "solution"),
                attacked=[cve for cve in cves if cve in (exploited or ())],
            ))
    return sorted(findings, key=Finding.urgency, reverse=True)


def cell(value: object) -> str:
    """A spreadsheet runs text that starts with one of these as a formula, and a scanned machine
    can choose some of the text in a report. A quote in front makes it plain text again."""
    written = "" if value is None else str(value)
    return "'" + written if written.startswith(("=", "+", "-", "@", "\t", "\r")) else written


def rating(f: Finding) -> list:
    return [";".join(f.attacked), SEVERITY[f.severity], "yes" if f.exploit else "", f.cvss3, f.cvss2]


def write_rows(header: list[str], rows: list[list], out) -> None:
    w = csv.writer(out)
    w.writerow(header)
    w.writerows([cell(value) for value in row] for row in rows)


def write_fixes(findings: list[Finding], out) -> None:
    """One row for each check. The findings are sorted, so the first one of a check is the most urgent."""
    checks: dict[str, list[Finding]] = {}
    for f in findings:
        checks.setdefault(f.plugin_id, []).append(f)
    rows = []
    for same in checks.values():
        first = same[0]
        where = "; ".join(f"{f.host} {f.port}/{f.protocol}" for f in same)
        rows.append([*rating(first), first.name, len({f.host for f in same}), len(same), where,
                     first.plugin_id, ";".join(first.cves), first.solution])
    write_rows(["Used in attacks", "Severity", "Exploit", "CVSS3", "CVSS2", "Name", "Hosts", "Findings", "Where",
                "PluginID", "CVE", "Fix"], rows, out)


def write_findings(findings: list[Finding], out) -> None:
    write_rows(["Used in attacks", "Severity", "Exploit", "CVSS3", "CVSS2", "Host", "Port", "Service", "PluginID",
                "Name", "CVE", "Fix"],
               [[*rating(f), f.host, f"{f.port}/{f.protocol}", f.service, f.plugin_id, f.name, ";".join(f.cves),
                 f.solution] for f in findings], out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Turn a Nessus export into a patch list, most urgent first.")
    ap.add_argument("input", help="a .nessus file")
    ap.add_argument("-o", "--output", help="write the CSV here instead of the screen")
    ap.add_argument("--kev", metavar="FILE", help="CISA's list of exploited flaws (JSON): those come first")
    ap.add_argument("--per-host", action="store_true", help="one row for each finding instead of each fix")
    ap.add_argument("--min-severity", choices=SEVERITY, default="Low", help="default: Low, which hides Info")
    ap.add_argument("--fail-on", choices=SEVERITY, help="exit 1 if a finding is this severe or worse")
    args = ap.parse_args(argv)

    exploited = None
    if args.kev:
        try:
            exploited = known_exploited(args.kev)
        except (OSError, ValueError, KeyError, TypeError):
            ap.error(f"{args.kev} is not CISA's list as a JSON file")
    write = write_findings if args.per_host else write_fixes
    findings = [f for f in parse(args.input, exploited) if f.severity >= SEVERITY.index(args.min_severity)]
    if args.output:
        with open(args.output, "w", newline="", encoding="utf-8") as fh:
            write(findings, fh)
    else:
        write(findings, sys.stdout)

    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[i]} {SEVERITY[i]}" for i in range(4, -1, -1) if counts[i]) or "none"
    print(f"{len(findings)} findings on {len({f.host for f in findings})} hosts: {summary}", file=sys.stderr)
    if exploited is not None:
        print(f"{sum(bool(f.attacked) for f in findings)} of them are used in attacks, says CISA", file=sys.stderr)
    return 1 if args.fail_on and any(f.severity >= SEVERITY.index(args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())

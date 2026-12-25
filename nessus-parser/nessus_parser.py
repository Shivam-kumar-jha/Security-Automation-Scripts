#!/usr/bin/env python3
"""
nessus_parser.py - turn a Nessus export into a patch list, most urgent first.

Order: Nessus severity, then whether a public exploit exists, then CVSS score.

CVSS v2 and v3 stay in separate columns. Many Nessus checks have only a v2 score,
and the two scales are not comparable: EternalBlue is 9.3 on v2 and 8.8 on v3.

Standard library only.
"""

from __future__ import annotations

import argparse
import csv
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass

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

    def urgency(self) -> tuple:
        return (self.severity, self.exploit, self.cvss3 or 0, self.cvss2 or 0)


def text(item: ET.Element, tag: str) -> str:
    return " ".join((item.findtext(tag) or "").split())


def score(item: ET.Element, tag: str) -> float | None:
    try:
        return float(text(item, tag))
    except ValueError:
        return None


def parse(path: str) -> list[Finding]:
    findings = []
    for host in ET.parse(path).getroot().iter("ReportHost"):
        for item in host.iter("ReportItem"):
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
                cves=[c.text.strip() for c in item.findall("cve") if c.text],
                name=item.get("pluginName", "unknown"),
                solution=text(item, "solution"),
            ))
    return sorted(findings, key=Finding.urgency, reverse=True)


def cell(value: object) -> str:
    """A spreadsheet runs text that starts with one of these as a formula, and a scanned machine
    can choose some of the text in a report. A quote in front makes it plain text again."""
    written = "" if value is None else str(value)
    return "'" + written if written.startswith(("=", "+", "-", "@", "\t", "\r")) else written


def write_csv(findings: list[Finding], out) -> None:
    w = csv.writer(out)
    w.writerow(["Severity", "Exploit", "CVSS3", "CVSS2", "Host", "Port", "Service", "PluginID", "Name", "CVE", "Fix"])
    for f in findings:
        row = [SEVERITY[f.severity], "yes" if f.exploit else "", f.cvss3, f.cvss2, f.host, f"{f.port}/{f.protocol}",
               f.service, f.plugin_id, f.name, ";".join(f.cves), f.solution]
        w.writerow([cell(value) for value in row])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Turn a Nessus export into a patch list, most urgent first.")
    ap.add_argument("input", help="a .nessus file")
    ap.add_argument("-o", "--output", help="write the CSV here instead of the screen")
    ap.add_argument("--min-severity", choices=SEVERITY, default="Low", help="default: Low, which hides Info")
    ap.add_argument("--fail-on", choices=SEVERITY, help="exit 1 if a finding is this severe or worse")
    args = ap.parse_args(argv)

    findings = [f for f in parse(args.input) if f.severity >= SEVERITY.index(args.min_severity)]
    if args.output:
        with open(args.output, "w", newline="", encoding="utf-8") as fh:
            write_csv(findings, fh)
    else:
        write_csv(findings, sys.stdout)

    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[i]} {SEVERITY[i]}" for i in range(4, -1, -1) if counts[i]) or "none"
    print(f"{len(findings)} findings on {len({f.host for f in findings})} hosts: {summary}", file=sys.stderr)
    return 1 if args.fail_on and any(f.severity >= SEVERITY.index(args.fail_on) for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())

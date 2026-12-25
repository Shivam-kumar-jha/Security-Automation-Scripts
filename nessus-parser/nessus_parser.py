#!/usr/bin/env python3
"""
nessus_parser.py - turn a Nessus .nessus export into a triage-ready CSV.

A .nessus file is XML. Each <ReportItem> is one finding on one host. This tool
reads the fields an analyst actually triages on - severity, CVSS v3 base score,
CVE, port/service - drops informational noise, ranks the rest worst-first, and
prints a risk summary. It can also exit non-zero when findings at or above a
chosen severity exist, so it can gate a pipeline.

Standard library only. Tested by tests/run_tests.py against sample_report.nessus.
"""

from __future__ import annotations

import argparse
import csv
import sys
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

SEVERITY_NAME = {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
SEVERITY_RANK = {v: k for k, v in SEVERITY_NAME.items()}


@dataclass
class Finding:
    host: str
    port: str
    protocol: str
    service: str
    severity: int
    plugin_id: str
    name: str
    cvss3: float | None
    cvss3_vector: str
    cves: list[str] = field(default_factory=list)
    risk_factor: str = ""

    @property
    def severity_name(self) -> str:
        return SEVERITY_NAME.get(self.severity, str(self.severity))

    # Sort key: CVSS first (a 9.8 outranks a 7.5 of the same severity band),
    # then the severity band, so the most urgent patch is row one.
    def rank(self) -> tuple[float, int]:
        return (self.cvss3 if self.cvss3 is not None else -1.0, self.severity)


def _text(item: ET.Element, tag: str) -> str:
    el = item.find(tag)
    return el.text.strip() if el is not None and el.text else ""


def parse(path: str) -> list[Finding]:
    root = ET.parse(path).getroot()
    findings: list[Finding] = []
    for host_el in root.iter("ReportHost"):
        host = host_el.attrib.get("name", "unknown")
        for item in host_el.iter("ReportItem"):
            try:
                severity = int(item.attrib.get("severity", "0"))
            except ValueError:
                severity = 0
            cvss_raw = _text(item, "cvss3_base_score") or _text(item, "cvss_base_score")
            cvss3: float | None
            try:
                cvss3 = float(cvss_raw) if cvss_raw else None
            except ValueError:
                cvss3 = None
            findings.append(
                Finding(
                    host=host,
                    port=item.attrib.get("port", "0"),
                    protocol=item.attrib.get("protocol", ""),
                    service=item.attrib.get("svc_name", ""),
                    severity=severity,
                    plugin_id=item.attrib.get("pluginID", ""),
                    name=item.attrib.get("pluginName", "Unknown"),
                    cvss3=cvss3,
                    cvss3_vector=_text(item, "cvss3_vector"),
                    cves=[e.text.strip() for e in item.findall("cve") if e.text],
                    risk_factor=_text(item, "risk_factor"),
                )
            )
    return findings


def summarise(findings: list[Finding]) -> dict:
    by_sev = {name: 0 for name in SEVERITY_NAME.values()}
    cves: set[str] = set()
    hosts: set[str] = set()
    for f in findings:
        by_sev[f.severity_name] = by_sev.get(f.severity_name, 0) + 1
        cves.update(f.cves)
        hosts.add(f.host)
    return {"by_severity": by_sev, "unique_cves": sorted(cves), "hosts": sorted(hosts)}


def write_csv(findings: list[Finding], out) -> None:
    w = csv.writer(out)
    w.writerow(["Host", "Port", "Protocol", "Service", "Severity",
                "CVSS3", "CVSS3_Vector", "PluginID", "CVE", "Name"])
    for f in findings:
        w.writerow([f.host, f.port, f.protocol, f.service, f.severity_name,
                    f.cvss3 if f.cvss3 is not None else "",
                    f.cvss3_vector, f.plugin_id, ";".join(f.cves), f.name])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Parse a .nessus export into a ranked CSV.")
    ap.add_argument("input", help="path to a .nessus file")
    ap.add_argument("-o", "--output", help="CSV path (default: stdout)")
    ap.add_argument("--min-severity", choices=list(SEVERITY_RANK), default="Low",
                    help="drop findings below this severity (default: Low, i.e. hide Info)")
    ap.add_argument("--fail-on", choices=list(SEVERITY_RANK), default=None,
                    help="exit 1 if any finding is at or above this severity")
    ap.add_argument("--summary", action="store_true", help="print a risk summary to stderr")
    args = ap.parse_args(argv)

    findings = parse(args.input)
    floor = SEVERITY_RANK[args.min_severity]
    findings = [f for f in findings if f.severity >= floor]
    findings.sort(key=lambda f: f.rank(), reverse=True)

    if args.output:
        with open(args.output, "w", newline="", encoding="utf-8") as fh:
            write_csv(findings, fh)
    else:
        write_csv(findings, sys.stdout)

    s = summarise(findings)
    if args.summary:
        print(f"[+] {len(findings)} findings across {len(s['hosts'])} host(s), "
              f"{len(s['unique_cves'])} unique CVE(s)", file=sys.stderr)
        for name in ("Critical", "High", "Medium", "Low"):
            if s["by_severity"].get(name):
                print(f"    {name:9} {s['by_severity'][name]}", file=sys.stderr)
        if findings:
            top = findings[0]
            print(f"[+] Highest: {top.name} (CVSS {top.cvss3}) on {top.host}", file=sys.stderr)

    if args.fail_on is not None:
        gate = SEVERITY_RANK[args.fail_on]
        if any(f.severity >= gate for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

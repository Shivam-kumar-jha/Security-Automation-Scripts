#!/usr/bin/env python3
"""
run_tests.py - exercise every tool against its sample data and check the output.

Each tool ships with sample input whose correct output is known. This runs the
tools on that input and asserts what should come out: which findings, which
alerts, which runbook steps. Exit 0 means every check passed. It also rewrites
docs/RESULTS.md with --write-results.

Standard library only, no network, no external tools - runs anywhere Python does.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
for sub in ("nessus-parser", "siem-log-analyzer", "incident-response"):
    sys.path.insert(0, str(ROOT / sub))

import ir_triage          # noqa: E402
import nessus_parser      # noqa: E402
import siem_analyzer      # noqa: E402

NESSUS = ROOT / "nessus-parser" / "sample_report.nessus"
LOGS = ROOT / "siem-log-analyzer" / "sample_logs.json"
BF_ALERT = ROOT / "incident-response" / "sample_bruteforce_alert.json"
LAT_ALERT = ROOT / "incident-response" / "sample_lateral_alert.json"

failures: list[str] = []
notes: list[str] = []


def check(cond: bool, msg: str) -> None:
    if cond:
        notes.append(f"  PASS  {msg}")
    else:
        failures.append(msg)
        notes.append(f"  FAIL  {msg}")


def run_capture(fn, argv) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = fn(argv)
    return code, buf.getvalue()


def test_nessus() -> None:
    notes.append("## Nessus parser")
    findings = nessus_parser.parse(str(NESSUS))
    check(len(findings) == 5, f"parsed all 5 report items (got {len(findings)})")

    summary = nessus_parser.summarise(findings)
    check(summary["by_severity"]["Critical"] == 2, "counts 2 Critical findings")
    check(summary["by_severity"]["High"] == 1, "counts 1 High finding")
    check("CVE-2017-0144" in summary["unique_cves"], "extracts the EternalBlue CVE")

    # Default run hides Info and ranks worst-first.
    code, out = run_capture(nessus_parser.main, [str(NESSUS), "--min-severity", "Low"])
    rows = [r for r in out.splitlines() if r and not r.startswith("Host,")]
    check(len(rows) == 4, f"drops the Info finding, keeps 4 (got {len(rows)})")
    check(out.splitlines()[1].split(",")[4] == "Critical", "ranks a Critical first")
    check("9.8" in out.splitlines()[1], "top finding carries its CVSS 9.8")

    # Gating: Criticals present, so --fail-on High exits 1.
    code, _ = run_capture(nessus_parser.main, [str(NESSUS), "--fail-on", "High"])
    check(code == 1, "exits 1 when findings are at/above the fail threshold")
    code, _ = run_capture(nessus_parser.main, [str(NESSUS), "--min-severity", "Critical", "--fail-on", "High"])
    check(code == 1, "still gates after filtering to Critical only")


def test_siem() -> None:
    notes.append("## SIEM analyzer")
    import json
    events = json.loads(LOGS.read_text())
    alerts = siem_analyzer.analyze(events, threshold=5, window_s=300)
    techniques = {a.technique for a in alerts}
    for tech, label in [("T1110", "brute force"), ("T1558.003", "Kerberoasting"),
                        ("T1021", "lateral movement"), ("T1078", "privileged logon"),
                        ("T1136.001", "new account"), ("T1098", "privileged group add")]:
        check(tech in techniques, f"detects {label} ({tech})")

    entities = {a.entity for a in alerts}
    check(not any("bob" in e for e in entities), "a single failed logon does not alert")
    check(not any(e == "127.0.0.1" for e in entities), "local interactive logon does not alert as lateral")

    code, _ = run_capture(siem_analyzer.main, [str(LOGS), "--fail-on-high"])
    check(code == 1, "exits 1 when a high-severity alert fires")


def test_ir() -> None:
    notes.append("## IR runbook")
    import json
    bf = ir_triage.build(json.loads(BF_ALERT.read_text()), "linux")
    check("T1110" in bf, "brute-force runbook cites T1110")
    check("iptables -A INPUT -s 10.0.0.5" in bf, "fills the source IP into the Linux block command")
    check("Review every command" in bf, "prints the review-before-running banner")

    lat = ir_triage.build(json.loads(LAT_ALERT.read_text()), "windows")
    check("T1021" in lat, "lateral runbook cites T1021")
    check("netsh advfirewall" in lat, "prints Windows commands when --os windows")

    unknown = ir_triage.build({"alert_type": "nonsense"}, "linux")
    check("Unrecognised" in unknown, "an unknown alert type is reported, not guessed")


def write_results() -> None:
    lines = ["# Test results", "",
             "Written by `tests/run_tests.py`. Standard library only; no network.",
             "Each tool is run against its sample input and the output is checked.", ""]
    lines += notes
    lines += ["", f"{'All checks passed.' if not failures else str(len(failures)) + ' check(s) failed.'}", ""]
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs" / "RESULTS.md").write_text("\n".join(lines), encoding="utf-8")
    print("Wrote docs/RESULTS.md")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-results", action="store_true")
    args = ap.parse_args()

    test_nessus()
    test_siem()
    test_ir()

    print(f"Nessus parser   checks run")
    print(f"SIEM analyzer   checks run")
    print(f"IR runbook      checks run")
    total = sum(1 for n in notes if n.startswith(("  PASS", "  FAIL")))
    print(f"\n{total - len(failures)} of {total} checks passed")

    if args.write_results:
        write_results()
    if failures:
        print("\nFAILED")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("\nAll checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

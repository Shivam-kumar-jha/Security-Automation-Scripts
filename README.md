# Security Automation Scripts

![CI](https://github.com/Shivam-kumar-jha/security-automation-scripts/actions/workflows/ci.yml/badge.svg)

Three small, standalone tools for everyday security operations, each with sample
input and an automated test that checks its output. Standard-library Python only —
nothing to install, no network calls.

```bash
git clone https://github.com/Shivam-kumar-jha/security-automation-scripts.git
cd security-automation-scripts
python3 tests/run_tests.py          # runs every tool against its sample data
```

The test harness is the honest claim here: it runs each tool on input whose correct
output is known and checks what comes out. The latest run is in
[`docs/RESULTS.md`](docs/RESULTS.md), and CI re-runs it on every push.

---

## 1. Nessus parser — `nessus-parser/nessus_parser.py`

Turns a `.nessus` export into a triage-ready CSV: one row per finding, with
severity, CVSS v3 base score and vector, CVE(s), and port/service. It drops
informational items, ranks the rest worst-first (by CVSS, then severity), prints a
risk summary, and can exit non-zero when findings at or above a chosen severity
exist — so it can gate a build.

```bash
python3 nessus-parser/nessus_parser.py scan.nessus --summary -o findings.csv
python3 nessus-parser/nessus_parser.py scan.nessus --fail-on High   # exit 1 if any High+
```

On the sample scan it ranks two CVSS-9.8 criticals (EternalBlue, BlueKeep-class)
above a 7.5 Apache finding and hides the informational SSH banner.

## 2. SIEM log analyzer — `siem-log-analyzer/siem_analyzer.py`

Reads a JSON array of Windows Security events and raises **correlated** alerts
rather than firing per line. It groups events and applies a time-windowed threshold,
and tags each alert with its MITRE ATT&CK technique:

| Signal | Events | Technique |
|--------|--------|-----------|
| Brute force | many 4625 from one source in a window | T1110 |
| Kerberoasting | 4769 TGS with RC4 (0x17) | T1558.003 |
| Lateral movement | 4624 logon type 3 / 10 | T1021 |
| Privilege use | 4672 special privileges | T1078 |
| New account | 4720 | T1136.001 |
| Privileged group add | 4728 / 4732 / 4756 | T1098 |

A single failed logon and a normal interactive (type 2) logon do **not** alert — the
test checks both, because not-alerting is as important as alerting.

```bash
python3 siem-log-analyzer/siem_analyzer.py logs.json --format json --fail-on-high
```

## 3. Incident-response runbook — `incident-response/ir_triage.py`

Given an alert, it classifies the incident and prints a response plan: a triage
checklist, the containment commands an analyst would run (Linux or Windows), the
evidence to collect, and who to escalate to.

It **prints** the containment commands; it does not run them. Auto-firewalling a host
or killing a process from an unattended script is how an incident becomes an outage —
a human reviews the plan and runs the steps. The tool's job is to turn a raw alert
into the right, ordered actions in seconds.

```bash
python3 incident-response/ir_triage.py incident-response/sample_bruteforce_alert.json --os linux
```

---

## Layout

```
security-automation-scripts/
├── nessus-parser/         nessus_parser.py + sample .nessus and CSV
├── siem-log-analyzer/     siem_analyzer.py + sample events and alerts
├── incident-response/     ir_triage.py + sample alerts
├── tests/run_tests.py     runs every tool and checks its output
├── docs/RESULTS.md        latest test output (generated)
└── .github/workflows/     CI that runs the tests on every push
```

## Scope and honesty

These are compact operational helpers, not products. They parse and correlate the
fields they document and are covered by the tests in `tests/`. They do not replace a
SIEM, a scanner, or a SOAR platform — they do one useful step each, and prove they do
it. Sample data uses RFC 1918 and documentation addresses only.

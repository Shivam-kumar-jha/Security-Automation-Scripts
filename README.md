# Security Automation Scripts

[![CI](https://github.com/Shivam-kumar-jha/security-automation-scripts/actions/workflows/ci.yml/badge.svg)](https://github.com/Shivam-kumar-jha/security-automation-scripts/actions/workflows/ci.yml)

Three command-line tools for security operations. Python standard library only, so there is nothing to install.

| Tool | Input | Output |
| --- | --- | --- |
| [siem_analyzer.py](siem-log-analyzer) | Windows Security logs | Alerts, each with its MITRE ATT&CK technique |
| [ir_triage.py](incident-response) | Those alerts | What to check, keep and run for each one |
| [nessus_parser.py](nessus-parser) | A Nessus scan | A patch list: one row for each fix, flaws that are used in attacks first |

## Tested on real attack logs

The log analyzer runs on logs that other researchers recorded while using real attack tools ([Security-Datasets](https://github.com/OTRF/Security-Datasets)).

| Recorded attack | Reported as |
| --- | --- |
| Password spray, then Kerberoasting | T1110.003, T1558.003 |
| DCSync, with two different tools | T1003.006 |
| Overpass-the-hash, with two different tools | T1550.002 |
| Remote service, PsExec and SMBExec style | T1569.002 |
| Local backdoor account | T1136 |

Across all 114 Windows recordings (786,312 events) it raised alerts in 9, and each alert matched the attack in that recording. It missed two attacks it could have caught. [Full results, with the misses](docs/RECORDED_ATTACKS.md).

That is a small lab network, and I wrote the detections with these logs in view. A company network will produce false alerts that this one did not.

## Try it

```bash
git clone https://github.com/Shivam-kumar-jha/security-automation-scripts.git
cd security-automation-scripts

python3 siem-log-analyzer/siem_analyzer.py siem-log-analyzer/sample_logs.jsonl

# Send the alerts straight to the runbook
python3 siem-log-analyzer/siem_analyzer.py siem-log-analyzer/sample_logs.jsonl --format json | python3 incident-response/ir_triage.py

python3 nessus-parser/nessus_parser.py nessus-parser/sample_report.nessus

make test
```

The tests download 6 MB of recorded logs, two Nessus exports and CISA's list of exploited flaws the first time. GitHub Actions runs them on every push.

## Three problems worth knowing about

**Windows does not log failures the way tutorials say.** The recorded password spray has no IP address: the field is "-" because the attack ran on the machine itself. An analyzer that groups failures by address sees nothing. This one falls back to the computer name.

**CVSS v2 and v3 are different scales.** EternalBlue is 9.3 on v2 and 8.8 on v3. Many Nessus checks have only a v2 score, so the two stay in separate columns.

**Alert text is attacker-controlled.** An attacker chooses the user name in a failed logon. If a runbook pastes that name into a command, the analyst runs the attacker's text. Names are quoted for PowerShell and addresses are validated, with tests for both.

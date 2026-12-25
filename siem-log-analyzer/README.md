# SIEM log analyzer

Reads a JSON array of Windows Security events and raises correlated alerts, each
tagged with its MITRE ATT&CK technique.

```bash
python3 siem_analyzer.py sample_logs.json
python3 siem_analyzer.py logs.json --format json -o alerts.json
python3 siem_analyzer.py logs.json --bruteforce-threshold 10 --window-seconds 600 --fail-on-high
```

Detections:

| Signal | Events | Technique |
|--------|--------|-----------|
| Brute force (threshold in a time window, per source + account) | 4625 | T1110 |
| Kerberoasting (RC4 / 0x17 service tickets) | 4769 | T1558.003 |
| Lateral movement (network / RDP logons) | 4624 type 3 / 10 | T1021 |
| Privilege use (special privileges at logon) | 4672 | T1078 |
| New account | 4720 | T1136.001 |
| Member added to a privileged group | 4728 / 4732 / 4756 | T1098 |

The brute-force check slides a window over each source's failed logons rather than
counting the whole file, so one noisy afternoon doesn't look like an attack. A single
4625 and a normal interactive logon (type 2) stay quiet — the tests check that too.

Event fields used: `EventID`, `TimeCreated` (ISO 8601), `SourceIP`, `TargetUserName`
/ `AccountName`, `LogonType`, `ServiceName`, `TicketEncryptionType`. See
`sample_logs.json` and `sample_alerts.txt`.

Standard library only. Covered by `../tests/run_tests.py`.

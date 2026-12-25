# siem_analyzer.py

Finds attack patterns in Windows Security logs.

```bash
python3 siem_analyzer.py sample_logs.jsonl
python3 siem_analyzer.py logs.jsonl --format json -o alerts.json
python3 siem_analyzer.py logs.jsonl --threshold 10 --window 600 --fail-on-high
```

| Detection | Rule | Event | Technique |
| --- | --- | --- | --- |
| Password guessing | 5 failures for one account from one source in 5 minutes | 4625 | T1110.001 |
| Password spraying | 5 accounts failing from one source in 5 minutes | 4625 | T1110.003 |
| Guess that worked | A logon from the same source within 5 minutes of either | 4624 | T1078 |
| Kerberoasting | One user gets RC4 tickets for 3 services in 5 minutes | 4769 | T1558.003 |
| Overpass-the-hash | Logon type 9 through `seclogo` | 4624 | T1550.002 |
| DCSync | A user account asks for directory replication | 4662 | T1003.006 |
| Remote service | A new service launches a shell | 4697, 7045 | T1569.002 |
| New account | Any | 4720 | T1136 |
| Admin group change | Member added to a privileged group, matched by SID | 4728, 4732, 4756 | T1098.007 |

## Input

JSON, one event per line or one array, with the field names Windows uses (`EventID`, `TargetUserName`, `IpAddress`, `LogonType`). NXLog writes this format. Winlogbeat nests its fields, so flatten them first.

## Known limits

- Someone who stays under the threshold is not seen.
- A guess that works from a different address is not linked to the failures.
- Kerberoasting with AES tickets is not seen.
- `runas /netonly` looks the same as overpass-the-hash, so that alert is only medium.
- Tools that legitimately replicate the directory, such as Entra Connect, will raise a DCSync alert.
- DCSync is only visible if auditing of directory service access is on.

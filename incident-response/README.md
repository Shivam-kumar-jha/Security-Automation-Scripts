# ir_triage.py

Prints first-response steps for each alert from `siem_analyzer.py`.

```bash
python3 ../siem-log-analyzer/siem_analyzer.py logs.jsonl --format json | python3 ir_triage.py
```

```text
Logon succeeded after password attack (T1078), high
  2026-12-20 02:02:05  logon type 10; treat the account as compromised
  Check first:
    1. Ask the account owner, by phone, whether it was them.
    2. What did the account do next, and on which computers?
  Keep as evidence:
    - All events for this account since the logon
  If confirmed (read before running):
    Disable-ADAccount -Identity 'administrator'
    New-NetFirewallRule -DisplayName 'IR block' -Direction Inbound -Action Block -RemoteAddress 192.0.2.50
```

It prints commands and never runs them. Disabling the wrong account can stop a business, so a person decides.

Account names come from the log, so an attacker can choose them. Each one is quoted for PowerShell, and only a valid IP address reaches the firewall command.

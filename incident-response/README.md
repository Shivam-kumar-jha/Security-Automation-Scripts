# Incident-response runbook

Given an alert (JSON), classifies the incident and prints a response plan — triage
steps, containment commands, evidence to collect, and escalation.

```bash
python3 ir_triage.py sample_bruteforce_alert.json --os linux
python3 ir_triage.py sample_lateral_alert.json --os windows
```

Alert shape:

```json
{ "alert_type": "bruteforce", "source_ip": "10.0.0.5", "target_user": "administrator", "host": "DC01" }
```

`alert_type` is one of `bruteforce`, `lateral_movement`, or `malware`. The tool fills
the alert's details into the right runbook and prints Linux or Windows containment
commands depending on `--os`.

**It prints commands; it does not run them.** Automatically firewalling a host or
killing a process from an unattended script turns an incident into an outage. A human
reviews the plan and runs the steps — the value is going from a raw alert to the
correct, ordered actions in seconds. Every run starts with a review-before-running
banner. An unknown `alert_type` is reported, not guessed.

Standard library only. Covered by `../tests/run_tests.py`.

# Test results

Written by `tests/run_tests.py`. Standard library only; no network.
Each tool is run against its sample input and the output is checked.

## Nessus parser
  PASS  parsed all 5 report items (got 5)
  PASS  counts 2 Critical findings
  PASS  counts 1 High finding
  PASS  extracts the EternalBlue CVE
  PASS  drops the Info finding, keeps 4 (got 4)
  PASS  ranks a Critical first
  PASS  top finding carries its CVSS 9.8
  PASS  exits 1 when findings are at/above the fail threshold
  PASS  still gates after filtering to Critical only
## SIEM analyzer
  PASS  detects brute force (T1110)
  PASS  detects Kerberoasting (T1558.003)
  PASS  detects lateral movement (T1021)
  PASS  detects privileged logon (T1078)
  PASS  detects new account (T1136.001)
  PASS  detects privileged group add (T1098)
  PASS  a single failed logon does not alert
  PASS  local interactive logon does not alert as lateral
  PASS  exits 1 when a high-severity alert fires
## IR runbook
  PASS  brute-force runbook cites T1110
  PASS  fills the source IP into the Linux block command
  PASS  prints the review-before-running banner
  PASS  lateral runbook cites T1021
  PASS  prints Windows commands when --os windows
  PASS  an unknown alert type is reported, not guessed

All checks passed.

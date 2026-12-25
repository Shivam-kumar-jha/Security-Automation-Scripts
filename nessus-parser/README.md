# nessus_parser.py

Turns a Nessus export into a patch list, most urgent first.

```bash
python3 nessus_parser.py sample_report.nessus
python3 nessus_parser.py scan.nessus -o patch_list.csv --min-severity Medium
python3 nessus_parser.py scan.nessus --fail-on Critical     # exit code 1 if there is one
```

Order: Nessus severity, then whether a public exploit exists, then CVSS score. Two findings can both score 9.8, and the one that already has an exploit should be patched first.

CVSS v2 and v3 have separate columns. If a check has no v3 score, that column stays empty.

`sample_report.nessus` is written by hand. Its plugin IDs, names and scores match tenable.com.

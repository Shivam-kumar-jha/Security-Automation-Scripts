# Nessus parser

Turns a Nessus `.nessus` export (XML) into a ranked, triage-ready CSV.

```bash
python3 nessus_parser.py sample_report.nessus --summary
python3 nessus_parser.py scan.nessus -o findings.csv --min-severity Medium
python3 nessus_parser.py scan.nessus --fail-on High     # exit 1 if any High or Critical
```

For each `<ReportItem>` it reads the host, port/protocol/service, severity, CVSS v3
base score and vector, CVE(s), and risk factor. It then:

- drops findings below `--min-severity` (default `Low`, which hides Info);
- sorts worst-first by CVSS v3, then by severity band, so the top row is the first
  thing to patch;
- prints a per-severity summary and the single highest finding with `--summary`;
- exits `1` with `--fail-on <severity>` when anything at or above that level exists.

Output columns: `Host, Port, Protocol, Service, Severity, CVSS3, CVSS3_Vector,
PluginID, CVE, Name`. See `sample_output.csv`.

Standard library only (`xml.etree`, `csv`, `argparse`). Covered by `../tests/run_tests.py`.

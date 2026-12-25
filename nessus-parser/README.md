# nessus_parser.py

Turns a Nessus export into a patch list, most urgent first.

```bash
python3 nessus_parser.py sample_report.nessus
python3 nessus_parser.py scan.nessus -o patch_list.csv --min-severity Medium
python3 nessus_parser.py scan.nessus --per-host             # one row for each finding
python3 nessus_parser.py scan.nessus --fail-on Critical     # exit code 1 if there is one
```

**One row is one fix.** The same check on seven servers is one row that names all seven.

**Flaws that are used in attacks come first.** CISA publishes a list of them. Download it and pass it on:

```bash
curl -sLO https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json
python3 nessus_parser.py scan.nessus --kev known_exploited_vulnerabilities.json
```

After that the order is Nessus severity, then whether a public exploit exists, then CVSS score. A flaw that is not on the list may still be attacked: the list holds only what CISA has evidence for.

CVSS v2 and v3 have separate columns. If a check has no v3 score, that column stays empty.

**Cells cannot run as formulas.** A spreadsheet runs text that starts with `=`, `+`, `-` or `@`, and a scanned machine can choose some of the text in a report. Such cells get a quote in front.

## Tested on

`sample_report.nessus` is written by hand. Its plugin IDs, names and scores match tenable.com. That file hid three problems, which two Nessus exports published by [DefectDojo](https://github.com/DefectDojo/django-DefectDojo) made visible:

| Export | What it showed | Now |
| --- | --- | --- |
| Seven Windows servers | One fix filled seven rows: 30 rows for 5 fixes | 5 rows |
| The same | The advice for one check starts with `- `, which a spreadsheet takes for a formula | Plain text |
| A web server with an old PHP | CVE-2012-1823, which is used in attacks, was in third place | First |

Two exports are a small sample. Newer Nessus versions may write fields that these do not have.

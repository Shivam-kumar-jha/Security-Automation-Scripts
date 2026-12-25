"""The numbers here were counted in the raw files with a text search, not with the parser."""

import contextlib
import csv
import io
import unittest

from tests.scans import fetch
from tests.tools import nessus_parser

WEB, WINDOWS = "nessus_with_cvssv3.nessus", "nessus_v_unknown.xml"


def run(name, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        nessus_parser.main([fetch(name), *args])
    return list(csv.DictReader(io.StringIO(out.getvalue())))


class Exports(unittest.TestCase):
    def test_one_row_for_each_fix(self):
        rows = run(WINDOWS)
        self.assertEqual(len(rows), 5)
        self.assertEqual(sum(int(r["Findings"]) for r in rows), 30)
        remote_desktop = next(r for r in rows if r["PluginID"] == "18405")
        self.assertEqual((remote_desktop["Hosts"], len(remote_desktop["Where"].split("; "))), ("7", 7))

    def test_one_row_for_each_finding_if_asked_for(self):
        self.assertEqual(len(run(WINDOWS, "--per-host")), 30)
        self.assertEqual(len(run(WEB, "--per-host")), 26)

    def test_a_flaw_that_is_used_in_attacks_comes_first(self):
        without, using = run(WEB), run(WEB, "--kev", fetch("known_exploited_vulnerabilities.json"))
        self.assertEqual(without[0]["Severity"], "Critical")
        self.assertEqual((using[0]["PluginID"], using[0]["Severity"]), ("58988", "High"))
        self.assertEqual(using[0]["Used in attacks"], "CVE-2012-1823")
        self.assertEqual([r["PluginID"] for r in using if r["Used in attacks"]], ["58988"])
        self.assertEqual(len(using), len(without))

    def test_no_cell_is_a_formula(self):
        # The advice for one of the checks begins with "- ", which a spreadsheet takes for a formula.
        for mode in ([], ["--per-host"]):
            cells = [cell for row in run(WINDOWS, *mode) for cell in row.values()]
            self.assertFalse([cell for cell in cells if cell[:1] in ("=", "+", "-", "@")])
            self.assertTrue([cell for cell in cells if cell.startswith("'- ")])


if __name__ == "__main__":
    unittest.main()

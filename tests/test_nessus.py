import contextlib
import csv
import io
import unittest

from tests.tools import ROOT, nessus_parser

SAMPLE = str(ROOT / "nessus-parser/sample_report.nessus")


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        code = nessus_parser.main([SAMPLE, *args])
    return code, list(csv.DictReader(io.StringIO(out.getvalue())))


class Nessus(unittest.TestCase):
    def test_most_urgent_first(self):
        _, rows = run()
        # Two findings score 9.8. The one with a public exploit comes first.
        self.assertEqual([r["PluginID"] for r in rows], ["125313", "158900", "97833", "57608"])

    def test_v2_and_v3_scores_stay_apart(self):
        rows = {r["PluginID"]: r for r in run()[1]}
        self.assertEqual((rows["97833"]["CVSS3"], rows["97833"]["CVSS2"]), ("8.8", "9.3"))
        self.assertEqual((rows["158900"]["CVSS3"], rows["158900"]["CVSS2"]), ("9.8", ""))

    def test_info_is_hidden_unless_asked_for(self):
        self.assertEqual(len(run()[1]), 4)
        self.assertEqual(len(run("--min-severity", "Info")[1]), 5)

    def test_every_cve_is_kept(self):
        self.assertEqual(len(run()[1][1]["CVE"].split(";")), 4)

    def test_a_list_that_is_not_cisas_is_refused(self):
        # Otherwise every flaw would look unused, and that is a dangerous thing to get wrong.
        for path in (SAMPLE, "no-such-file.json"):
            with self.assertRaises(SystemExit):
                run("--kev", path)

    def test_exit_code(self):
        self.assertEqual(run("--fail-on", "Critical")[0], 1)
        self.assertEqual(run()[0], 0)


if __name__ == "__main__":
    unittest.main()

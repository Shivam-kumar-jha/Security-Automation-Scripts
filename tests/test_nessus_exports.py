"""The numbers here were counted in the raw files with a text search, not with the parser."""

import contextlib
import csv
import io
import unittest

from tests.scans import fetch
from tests.tools import nessus_parser

WINDOWS = "nessus_v_unknown.xml"


def run(name, *args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        nessus_parser.main([fetch(name), *args])
    return list(csv.DictReader(io.StringIO(out.getvalue())))


class Exports(unittest.TestCase):
    def test_no_cell_is_a_formula(self):
        # The advice for one of the checks begins with "- ", which a spreadsheet takes for a formula.
        cells = [cell for row in run(WINDOWS) for cell in row.values()]
        self.assertFalse([cell for cell in cells if cell[:1] in ("=", "+", "-", "@")])
        self.assertTrue([cell for cell in cells if cell.startswith("'- ")])


if __name__ == "__main__":
    unittest.main()

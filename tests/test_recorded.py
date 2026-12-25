"""Run the analyzer on logs from real attack tools. Needs the network the first time."""

import os
import unittest
import urllib.error

from tests import recorded


class RecordedAttacks(unittest.TestCase):
    def events(self, path, sha256):
        try:
            return recorded.fetch(path, sha256)
        except urllib.error.URLError as e:
            if os.environ.get("CI"):
                raise
            self.skipTest(f"could not download the recording: {e}")

    def test_caught(self):
        for name, path, sha256, expected in recorded.CAUGHT:
            with self.subTest(name):
                self.assertEqual(recorded.techniques(self.events(path, sha256)), expected)

    def test_known_misses(self):
        """If one of these starts being caught, the documentation needs updating."""
        for name, path, sha256, _ in recorded.MISSED:
            with self.subTest(name):
                self.assertEqual(recorded.techniques(self.events(path, sha256)), [])


if __name__ == "__main__":
    unittest.main()

"""Nessus exports that other people made, for test_nessus_exports.py.

They are test files of DefectDojo (BSD 3-Clause, https://github.com/DefectDojo/django-DefectDojo).
The list of exploited flaws is the one CISA publishes (CC0, https://github.com/cisagov/kev-data).
Both are downloaded, pinned to one version and checked against a known hash.
"""

from __future__ import annotations

import hashlib
import urllib.request

from tests.tools import ROOT

CACHE = ROOT / ".cache"
DOJO = ("https://raw.githubusercontent.com/DefectDojo/django-DefectDojo/83ed119721d801dd4461e9e1f7473761ffadc0ae"
        "/unittests/scans/tenable/nessus/")
CISA = "https://raw.githubusercontent.com/cisagov/kev-data/2907ab2297f5f3350e92cc0e1359bcc703371a57/"

FILES = {
    # A web server with an old PHP: 26 findings, not counting Info
    "nessus_with_cvssv3.nessus": (DOJO, "ffe0306a4ec2b33b4a0c39031fe556aa0425f1359fd7f0fef24700eb79de6928"),
    # Seven Windows servers: 30 findings from 5 checks
    "nessus_v_unknown.xml": (DOJO, "2e81c9969845da0cae7c7f91ab3133e58fd07592446ca688734942d53088fd50"),
    "known_exploited_vulnerabilities.json": (CISA, "a3f9e35384b410faf0a31248ec922163be10495022af76ba2086c2890a20ca4b"),
}


def fetch(name: str) -> str:
    base, digest = FILES[name]
    path = CACHE / name
    if not path.exists():
        with urllib.request.urlopen(base + name, timeout=60) as answer:
            data = answer.read()
        CACHE.mkdir(exist_ok=True)
        path.write_bytes(data)
    if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        path.unlink()
        raise ValueError(f"{name} is not the file that was expected")
    return str(path)

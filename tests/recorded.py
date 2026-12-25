"""
Recorded attacks used by test_recorded.py, and the expected result for each.

They come from Security-Datasets by the Open Threat Research Forge (MIT license):
https://github.com/OTRF/Security-Datasets. Its authors ran real attack tools in a lab
and saved the Windows logs. The files are downloaded, pinned to one version and checked
against a known hash.

    python3 -m tests.recorded              write docs/RECORDED_ATTACKS.md
    python3 -m tests.recorded --all DIR    check every recording in a local copy
"""

from __future__ import annotations

import argparse
import hashlib
import io
import urllib.request
import zipfile
from pathlib import Path

from tests.tools import ROOT, siem_analyzer

COMMIT = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
BASE = f"https://raw.githubusercontent.com/OTRF/Security-Datasets/{COMMIT}/datasets/atomic/windows"
CACHE = ROOT / ".cache"

# (what happened, file, sha256, techniques the analyzer should report)
CAUGHT = [
    ("Password spray, then Kerberoasting (PurpleSharp)",
     "lateral_movement/host/purplesharp_ad_playbook_I.zip",
     "2a2d80e7b8d8ee6821a1754118f3ab908b4bac84cf4ed3d018e281f631bd2870", ["T1110.003", "T1558.003"]),
    ("DCSync (Empire)",
     "credential_access/host/empire_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip",
     "fe1fcc96c0ff0cbae8fd4ffaadf85f51e28475441774f6fda3d963d4e2962800", ["T1003.006"]),
    ("DCSync (Covenant)",
     "credential_access/host/covenant_dcsync_dcerpc_drsuapi_DsGetNCChanges.zip",
     "ccbb0e91c03fa1d575b3bfccba59f3bba62479860bd9ee8b571a907333eb9082", ["T1003.006"]),
    ("Overpass-the-hash (Mimikatz through Empire)",
     "credential_access/host/empire_over_pth_patch_lsass.zip",
     "daee42bbd9f7c6265e5614ce468ec868a399ee03877456dd01ec34e3e06479e7", ["T1550.002"]),
    ("Ticket request in a new logon session (Rubeus)",
     "credential_access/host/empire_shell_rubeus_asktgt_createnetonly.zip",
     "3ed7d6d93ccadac94b0022151aa76ab54070c0ff7b977f6642bb4ee2f34b13da", ["T1550.002"]),
    ("Remote service, PsExec style (Empire)",
     "lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip",
     "8f40e7fc86bbbf31ebd50b3ba537cf0f4378392ae3e74de84bee00aeb0de1fa5", ["T1569.002"]),
    ("Remote service, SMBExec style (Empire)",
     "lateral_movement/host/empire_smbexec_dcerpc_smb_svcctl.zip",
     "c0fc435c9ce0ecdc7cd57b4055977b949ac6b1cae9d7f4ce7aa0f0e5eae7d7f1", ["T1569.002"]),
    ("Local backdoor account (WMIC through Empire)",
     "lateral_movement/host/empire_wmic_add_user_backdoor.zip",
     "88502d9a8d90f17aa638d7331120d52e7295480ea5fc4a156463399181d1c6e1", ["T1136"]),
]

# Attacks of a kind the analyzer looks for, which it does not catch.
MISSED = [
    ("Service that starts a dropped program (Covenant)",
     "lateral_movement/host/covenant_sharpsc_create_dcerpc_smb_svcctl.zip",
     "77487bbd1fc7954adbc9ba07bfeeeb9d57192b0f0e0f54e1ee5a05c71a5be84a",
     "The service runs an .exe in System32, not a shell"),
    ("Sysinternals PsExec",
     "credential_access/host/cmd_psexec_lsa_secrets_dump.zip",
     "c52e6145fefe37373a5274e2976ccf6d62e4d33e13c55dc1a2ce17f00506d1a6",
     "Administrators use the same tool, so the service name alone proves nothing"),
]


def events_in(data: bytes) -> list[dict]:
    events = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for name in z.namelist():
            if name.endswith(".json"):
                events += siem_analyzer.parse_events(z.read(name).decode("utf-8", "replace"))
    return events


def fetch(path: str, sha256: str) -> list[dict]:
    saved = CACHE / Path(path).name
    if not saved.exists():
        with urllib.request.urlopen(f"{BASE}/{path}", timeout=60) as r:
            data = r.read()
        CACHE.mkdir(exist_ok=True)
        saved.write_bytes(data)
    data = saved.read_bytes()
    if hashlib.sha256(data).hexdigest() != sha256:
        saved.unlink()
        raise ValueError(f"{path} does not match its expected hash")
    return events_in(data)


def techniques(events: list[dict]) -> list[str]:
    return sorted({a.technique for a in siem_analyzer.analyze(events)})


def write_table() -> None:
    lines = ["# Results on recorded attacks", "",
             "Written by `python3 -m tests.recorded`. Do not edit by hand.", "",
             f"Source: [Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT license), version `{COMMIT[:7]}`.",
             "I did not run these attacks. Its authors did, and published the logs.", "",
             "## Caught", "", "| Attack | Events in file | Reported |", "| --- | ---: | --- |"]
    for name, path, sha, _ in CAUGHT:
        events = fetch(path, sha)
        lines.append(f"| {name} | {len(events):,} | {', '.join(techniques(events))} |")
    lines += ["", "## Missed", "", "| Attack | Events in file | Why |", "| --- | ---: | --- |"]
    for name, path, sha, why in MISSED:
        events = fetch(path, sha)
        assert not techniques(events), name
        lines.append(f"| {name} | {len(events):,} | {why} |")
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs/RECORDED_ATTACKS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("Wrote docs/RECORDED_ATTACKS.md")


def check_all(folder: Path) -> None:
    files = events_total = with_alerts = 0
    for path in sorted(folder.glob("datasets/atomic/windows/*/host/*.zip")):
        events = events_in(path.read_bytes())
        files, events_total = files + 1, events_total + len(events)
        alerts = siem_analyzer.analyze(events)
        with_alerts += bool(alerts)
        for a in alerts:
            print(f"{path.parent.parent.name}/{path.stem}: {a.title} {a.account or a.source}")
    print(f"\n{files} recordings, {events_total:,} events, alerts in {with_alerts}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", type=Path, metavar="DIR", help="a local copy of Security-Datasets")
    args = ap.parse_args()
    check_all(args.all) if args.all else write_table()

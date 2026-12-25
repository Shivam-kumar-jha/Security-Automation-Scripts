import unittest

from tests.tools import ROOT, ir_triage, siem_analyzer


class Runbook(unittest.TestCase):
    def test_every_technique_has_a_runbook(self):
        for t in ("T1110.001", "T1110.003", "T1078", "T1558.003", "T1550.002",
                  "T1003.006", "T1569.002", "T1136", "T1098.007"):
            self.assertIn("Check first", ir_triage.runbook({"technique": t}), t)

    def test_takes_the_analyzer_output(self):
        alerts = siem_analyzer.analyze(siem_analyzer.load(str(ROOT / "siem-log-analyzer/sample_logs.jsonl")))
        text = ir_triage.runbook(vars(alerts[0]))
        self.assertIn("-RemoteAddress 192.0.2.50", text)

    def test_unknown_technique_is_not_guessed(self):
        self.assertIn("No runbook", ir_triage.runbook({"technique": "T9999"}))

    def test_a_name_cannot_break_out_of_a_command(self):
        for name in ("x'; Stop-Computer; '", "x\u2019; Stop-Computer; \u2019", "x\nStop-Computer"):
            text = ir_triage.runbook({"technique": "T1078", "account": name, "source": "192.0.2.1"})
            line = next(x for x in text.splitlines() if "Disable-ADAccount" in x)
            quoted = line.split("-Identity ", 1)[1]
            inside = quoted[1:-1]
            for quote in "'\u2018\u2019":
                inside = inside.replace(quote * 2, "")
                self.assertNotIn(quote, inside)
            self.assertFalse(any(x.strip() == "Stop-Computer" for x in text.splitlines()))

    def test_only_real_addresses_reach_the_firewall_command(self):
        text = ir_triage.runbook({"technique": "T1110.001", "source": "1.2.3.4; Stop-Computer"})
        self.assertNotIn("New-NetFirewallRule", text)


if __name__ == "__main__":
    unittest.main()

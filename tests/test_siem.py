import json
import unittest

from tests.tools import ROOT, siem_analyzer as siem


def failed(second, user="amit", ip="192.0.2.50"):
    return {"EventID": 4625, "EventTime": f"2026-01-01 10:{second // 60:02d}:{second % 60:02d}",
            "TargetUserName": user, "IpAddress": ip, "Hostname": "PC1"}


def ticket(service, user="amit", encryption="0x17"):
    return {"EventID": 4769, "EventTime": "2026-01-01 10:00:00", "TargetUserName": f"{user}@LAB",
            "ServiceName": service, "TicketEncryptionType": encryption, "IpAddress": "::ffff:192.0.2.50"}


def found(events):
    return [a.technique for a in siem.analyze(events)]


class PasswordAttacks(unittest.TestCase):
    def test_five_failures_in_the_window(self):
        self.assertEqual(found([failed(i * 10) for i in range(5)]), ["T1110.001"])

    def test_four_failures_are_quiet(self):
        self.assertEqual(found([failed(i * 10) for i in range(4)]), [])

    def test_failures_spread_over_time_are_quiet(self):
        self.assertEqual(found([failed(i * 100) for i in range(8)]), [])

    def test_order_in_the_file_does_not_matter(self):
        self.assertEqual(found([failed(i * 10) for i in (4, 0, 3, 1, 2)]), ["T1110.001"])

    def test_one_try_each_on_many_accounts_is_a_spray(self):
        self.assertEqual(found([failed(i, user=f"user{i}") for i in range(5)]), ["T1110.003"])

    def test_success_after_guessing(self):
        ok = {**failed(60), "EventID": 4624, "LogonType": "3"}
        self.assertEqual(found([failed(i * 10) for i in range(5)] + [ok]), ["T1110.001", "T1078"])

    def test_success_from_elsewhere_is_not_linked(self):
        ok = {**failed(60, ip="192.0.2.99"), "EventID": 4624, "LogonType": "3"}
        self.assertEqual(found([failed(i * 10) for i in range(5)] + [ok]), ["T1110.001"])


class OtherDetections(unittest.TestCase):
    def test_kerberoasting_needs_several_services(self):
        self.assertEqual(found([ticket("sql"), ticket("web"), ticket("print")]), ["T1558.003"])
        self.assertEqual(found([ticket("sql"), ticket("sql"), ticket("sql")]), [])

    def test_aes_and_computer_tickets_are_normal(self):
        self.assertEqual(found([ticket(s, encryption="0x12") for s in ("sql", "web", "print")]), [])
        self.assertEqual(found([ticket(s) for s in ("PC1$", "PC2$", "PC3$", "krbtgt")]), [])

    def test_domain_controllers_may_replicate(self):
        ev = {"EventID": 4662, "Properties": "{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}"}
        self.assertEqual(found([{**ev, "SubjectUserName": "DC02$"}]), [])
        self.assertEqual(found([{**ev, "SubjectUserName": "amit"}]), ["T1003.006"])

    def test_only_privileged_groups_count(self):
        ev = {"EventID": 4728, "MemberSid": "S-1-5-21-1-2-3-1105"}
        self.assertEqual(found([{**ev, "TargetSid": "S-1-5-21-1-2-3-513"}]), [])   # Domain Users
        self.assertEqual(found([{**ev, "TargetSid": "S-1-5-21-1-2-3-512"}]), ["T1098.007"])

    def test_one_service_logged_twice_is_one_alert(self):
        ev = {"ServiceName": "x", "Hostname": "PC1", "ServiceFileName": "%COMSPEC% /C whoami"}
        self.assertEqual(found([{**ev, "EventID": 7045}, {**ev, "EventID": 4697}]), ["T1569.002"])


class Input(unittest.TestCase):
    def test_array_lines_and_a_cut_off_line(self):
        self.assertEqual(len(siem.parse_events('[{"EventID": 1}, {"EventID": 2}]')), 2)
        self.assertEqual(len(siem.parse_events('{"EventID": 1}\n{"EventID": 2}\n{"Eve')), 2)

    def test_a_line_break_in_a_name_cannot_fake_a_report_line(self):
        report = siem.render(siem.analyze([failed(i, user="x\n[HIGH] fake") for i in range(5)]))
        self.assertEqual(len(report.splitlines()), 2)

    def test_sample_file(self):
        alerts = siem.analyze(siem.load(str(ROOT / "siem-log-analyzer/sample_logs.jsonl")))
        self.assertEqual([a.technique for a in alerts], ["T1110.001", "T1078", "T1098.007", "T1136"])
        json.dumps([vars(a) for a in alerts])


if __name__ == "__main__":
    unittest.main()

import tempfile
import unittest
from pathlib import Path

from log_etl_engine import classify_severity, parse_firewall_line, run_security_log_etl


class TestSecurityLogEtl(unittest.TestCase):
    def test_parse_alert_drop_reverse_shell(self):
        raw_line = (
            "May 27 13:12:05 core-fw-01 kernel: [ALERT_DROP] IN=vlan30 OUT=wan "
            "SRC=10.10.30.51 DST=185.220.101.5 PROTO=TCP SPT=49152 DPT=4444"
        )

        incident = parse_firewall_line(raw_line, 3)

        self.assertEqual(incident["incident_id"], "INC-2026-003")
        self.assertEqual(
            incident["severity_level"],
            "CRITICAL (Potential Reverse Shell Callout)",
        )
        self.assertEqual(incident["indicators"]["targeted_port"], 4444)

    def test_allow_logs_are_filtered_out(self):
        raw_line = (
            "May 27 13:10:01 core-fw-01 kernel: [ALLOW] IN=vlan10 OUT=wan "
            "SRC=10.10.10.15 DST=8.8.8.8 PROTO=UDP SPT=53 DPT=53"
        )

        self.assertIsNone(parse_firewall_line(raw_line, 1))

    def test_classify_ssh_lateral_movement(self):
        self.assertEqual(classify_severity("22"), "HIGH (Lateral Movement SSH Attempt)")

    def test_run_security_log_etl_outputs_two_incidents(self):
        sample_log = "\n".join(
            [
                "May 27 13:10:01 core-fw-01 kernel: [ALLOW] IN=vlan10 OUT=wan SRC=10.10.10.15 DST=8.8.8.8 PROTO=UDP SPT=53 DPT=53",
                "May 27 13:12:05 core-fw-01 kernel: [ALERT_DROP] IN=vlan30 OUT=wan SRC=10.10.30.51 DST=185.220.101.5 PROTO=TCP SPT=49152 DPT=4444",
                "May 27 13:14:55 core-fw-01 kernel: [ALERT_DROP] IN=vlan30 OUT=vlan10 SRC=10.10.30.52 DST=10.10.10.10 PROTO=TCP SPT=49153 DPT=22",
            ]
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "sample.log"
            path.write_text(sample_log, encoding="utf-8")

            incidents = run_security_log_etl(path)

        self.assertEqual(len(incidents), 2)
        self.assertEqual(incidents[0]["indicators"]["destination_ip"], "185.220.101.5")
        self.assertEqual(incidents[1]["indicators"]["targeted_port"], 22)


if __name__ == "__main__":
    unittest.main()

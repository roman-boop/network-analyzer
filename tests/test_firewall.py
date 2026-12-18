import subprocess
import unittest
from unittest.mock import patch

from analyzer_app.firewall import _run, inspect_firewall
from analyzer_app.models import FirewallRule, ListeningSocket


class FirewallTest(unittest.TestCase):
    @patch("analyzer_app.firewall._run")
    def test_reads_visible_rules_and_sockets(self, run):
        run.side_effect = [
            subprocess.CompletedProcess(
                "ufw",
                0,
                """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
443/tcp (v6)               DENY IN     Anywhere (v6)
8080/tcp                   LIMIT IN    192.168.10.0/24 # local
10.77.112.10 8081/tcp on ens18 ALLOW IN    10.77.112.20
""",
                "",
            ),
            subprocess.CompletedProcess(
                "ss",
                0,
                """LISTEN 0 32 0.0.0.0:22 0.0.0.0:*
LISTEN 0 32 [::]:443 [::]:*
LISTEN 0 32 0.0.0.0:22 0.0.0.0:*
""",
                "",
            ),
        ]
        report = inspect_firewall()
        self.assertEqual(report.status, "active")
        self.assertEqual(
            report.rules,
            [
                FirewallRule("22/tcp", "ALLOW IN", "Anywhere"),
                FirewallRule("443/tcp (v6)", "DENY IN", "Anywhere (v6)"),
                FirewallRule("8080/tcp", "LIMIT IN", "192.168.10.0/24"),
                FirewallRule(
                    "10.77.112.10 8081/tcp on ens18",
                    "ALLOW IN",
                    "10.77.112.20",
                ),
            ],
        )
        self.assertEqual(
            report.sockets,
            [
                ListeningSocket("0.0.0.0", 22),
                ListeningSocket("::", 443),
            ],
        )
        self.assertEqual(
            run.call_args_list[0].args, ("ufw", "status", "verbose")
        )
        self.assertEqual(run.call_args_list[1].args, ("ss", "-H", "-ltn"))

    @patch("analyzer_app.firewall._run")
    def test_missing_ufw_preserves_socket_information(self, run):
        run.side_effect = [
            FileNotFoundError("ufw"),
            subprocess.CompletedProcess(
                "ss", 0, "LISTEN 0 32 127.0.0.1:22 0.0.0.0:*", ""
            ),
        ]
        report = inspect_firewall()
        self.assertEqual(report.status, "unavailable")
        self.assertEqual(report.sockets, [ListeningSocket("127.0.0.1", 22)])

    @patch("analyzer_app.firewall._run")
    def test_permission_error_and_inactive_status_are_distinct(self, run):
        for result, status in (
            (
                subprocess.CalledProcessError(
                    1, "ufw", stderr="ERROR: You need to be root"
                ),
                "denied",
            ),
            (
                subprocess.CompletedProcess(
                    "ufw", 0, "Status: inactive\n", ""
                ),
                "inactive",
            ),
        ):
            with self.subTest(status=status):
                run.side_effect = [result, FileNotFoundError("ss")]
                self.assertEqual(inspect_firewall().status, status)

    @patch("analyzer_app.firewall.subprocess.run")
    @patch("analyzer_app.firewall.shutil.which")
    def test_command_is_executed_when_found_in_path(self, which, run):
        which.return_value = "bin/ufw"
        result = _run("ufw", "status", "verbose")
        self.assertIs(result, run.return_value)
        which.assert_called_once_with("ufw")
        self.assertEqual(
            run.call_args.args[0], ["bin/ufw", "status", "verbose"]
        )
        self.assertEqual(run.call_args.kwargs["env"]["LC_ALL"], "C")
        self.assertTrue(run.call_args.kwargs["check"])

    @patch("analyzer_app.firewall.shutil.which", return_value=None)
    def test_command_without_program_raises(self, which):
        with self.assertRaises(FileNotFoundError):
            _run("ss", "-H", "-ltn")
        which.assert_called_once_with("ss")


if __name__ == "__main__":
    unittest.main()

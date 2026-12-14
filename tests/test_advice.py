import unittest

from analyzer_app.advice import (
    AccessPlan,
    can_plan_local_block,
    plan_local_block,
    recommend,
)
from analyzer_app.models import FirewallReport, FirewallRule, ListeningSocket


class AdviceTests(unittest.TestCase):
    def test_only_valid_sockets_produce_an_advice_command(self):
        report = FirewallReport(
            "active",
            [FirewallRule("Anywhere", "ALLOW IN", "Anywhere")],
            [
                ListeningSocket("неизвестный адрес", 22),
                ListeningSocket("0.0.0.0", 0),
                ListeningSocket("0.0.0.0", 65535),
            ],
        )

        self.assertEqual(
            [item.command for item in recommend(report)],
            ["sudo ufw insert 1 deny in 65535/tcp"],
        )

    def test_suggests_one_command_per_matching_port(self):
        report = FirewallReport(
            "active",
            [
                FirewallRule("80/tcp", "ALLOW IN", "Anywhere"),
                FirewallRule("80/tcp (v6)", "ALLOW IN", "Anywhere (v6)"),
                FirewallRule("8000:8100/tcp", "ALLOW IN", "Anywhere"),
            ],
            [
                ListeningSocket("0.0.0.0", 80),
                ListeningSocket("::", 80),
                ListeningSocket("192.0.2.5", 8080),
            ],
        )
        self.assertEqual(
            [item.command for item in recommend(report)],
            [
                "sudo ufw insert 1 deny in 80/tcp",
                "sudo ufw insert 1 deny in 8080/tcp",
            ],
        )

    def test_ignores_loopback_and_narrow_or_unrelated_rules(self):
        report = FirewallReport(
            "active",
            [
                FirewallRule("80/tcp", "ALLOW IN", "Anywhere"),
                FirewallRule("443/tcp", "ALLOW IN", "192.0.2.0/24"),
                FirewallRule("445/udp", "ALLOW IN", "Anywhere"),
                FirewallRule("22/tcp", "ALLOW OUT", "Anywhere"),
                FirewallRule("23/tcp (v6)", "ALLOW IN", "Anywhere (v6)"),
                FirewallRule("111/tcp", "ALLOW FWD", "Anywhere"),
            ],
            [
                ListeningSocket("127.0.0.1", 80),
                ListeningSocket("::ffff:127.0.0.1", 80),
                ListeningSocket("0.0.0.0", 443),
                ListeningSocket("0.0.0.0", 445),
                ListeningSocket("0.0.0.0", 22),
                ListeningSocket("0.0.0.0", 23),
                ListeningSocket("0.0.0.0", 111),
            ],
        )
        self.assertFalse(any(item.command for item in recommend(report)))

    def test_inactive_and_unavailable_have_no_commands(self):
        self.assertFalse(
            recommend(FirewallReport("inactive", [], []))[0].command
        )
        self.assertEqual(recommend(FirewallReport("unavailable", [], [])), [])

    def test_explicit_deny_can_take_priority_over_an_allow(self):
        report = FirewallReport(
            "active",
            [
                FirewallRule("80/tcp", "DENY IN", "Anywhere"),
                FirewallRule("80/tcp", "ALLOW IN", "Anywhere"),
            ],
            [ListeningSocket("0.0.0.0", 80)],
        )
        self.assertFalse(any(item.command for item in recommend(report)))


class LocalBlockTests(unittest.TestCase):
    def setUp(self):
        self.report = FirewallReport(
            "active",
            [FirewallRule("8080/tcp", "ALLOW IN", "Anywhere")],
            [ListeningSocket("0.0.0.0", 8080)],
        )

    def test_builds_preview_apply_and_exact_undo_for_one_host(self):
        self.assertEqual(
            plan_local_block(
                self.report, 8080, "192.0.2.0/24", "192.0.2.51/32"
            ),
            AccessPlan(
                "sudo ufw --dry-run insert 1 deny in proto tcp "
                "from 192.0.2.51 to any port 8080",
                "sudo ufw insert 1 deny in proto tcp "
                "from 192.0.2.51 to any port 8080",
                "sudo ufw delete deny in proto tcp "
                "from 192.0.2.51 to any port 8080",
            ),
        )

    def test_accepts_cidr_within_the_audited_subnet(self):
        result = plan_local_block(
            self.report, 8080, "192.0.2.0/24", " 192.0.2.128/25 "
        )
        self.assertIn("from 192.0.2.128/25 to any port 8080", result.apply)

    def test_rejects_input_outside_scope_or_invalid(self):
        for subnet, source in (
            ("192.0.2.0/24", "192.0.3.51"),
            ("192.0.2.0/24", "192.0.2.0/23"),
            ("192.0.2.0/24", "192.0.2.1/26"),
            ("192.0.2.0/24", "192.0.2.51 ; echo unsafe"),
            ("192.0.2.0/24", "2001:db8::1"),
            ("192.0.0.0/16", "192.0.2.51"),
            ("127.0.0.0/24", "127.0.0.8"),
            ("invalid scope", "192.0.2.51"),
        ):
            with self.subTest(subnet=subnet, source=source):
                with self.assertRaises(ValueError):
                    plan_local_block(self.report, 8080, subnet, source)

    def test_requires_an_observed_ipv4_listener_and_active_ufw(self):
        self.assertTrue(can_plan_local_block(self.report, 8080))
        for bad_port in (0, 8081, 65536, True):
            with self.subTest(port=bad_port):
                self.assertFalse(can_plan_local_block(self.report, bad_port))
        self.report.status = "inactive"
        self.assertFalse(can_plan_local_block(self.report, 8080))
        with self.assertRaisesRegex(ValueError, "активный UFW"):
            plan_local_block(self.report, 8080, "192.0.2.0/24", "192.0.2.51")
        self.report.status = "active"
        for address in ("127.0.0.1", "::ffff:127.0.0.1", "::", "*", "bad"):
            with self.subTest(address=address):
                self.report.sockets = [ListeningSocket(address, 8080)]
                self.assertFalse(can_plan_local_block(self.report, 8080))

    def test_declines_duplicate_rule_with_the_same_host(self):
        self.report.rules.append(
            FirewallRule("8080/tcp", "DENY IN", "192.0.2.51")
        )
        with self.assertRaisesRegex(ValueError, "уже есть"):
            plan_local_block(
                self.report, 8080, "192.0.2.0/24", "192.0.2.51/32"
            )

    def test_existing_outbound_deny_does_not_prevent_inbound_plan(self):
        self.report.rules.append(
            FirewallRule("8080/tcp", "DENY OUT", "192.0.2.51")
        )
        self.assertIn(
            "deny in",
            plan_local_block(
                self.report, 8080, "192.0.2.0/24", "192.0.2.51"
            ).apply,
        )

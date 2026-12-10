import unittest

from analyzer_app.models import Audit, Change, Device, Port, Profile
from analyzer_app.rules import analyze

MAC = "00:00:5e:00:53:01"
IP = "192.0.2.1"


def audit(*ports):
    device = Device(IP, MAC, ports=list(ports))
    return Audit(
        "2026-12-07T10:00:00Z",
        "eth0",
        "192.0.2.0/24",
        None,
        [port.number for port in ports],
        [device],
    )


class RulesTests(unittest.TestCase):
    def test_legacy_rule_requires_an_open_port(self):
        current = audit(
            Port(21, "open"), Port(110, "unknown"), Port(143, "closed")
        )
        warnings = analyze(current, [], {})

        self.assertEqual(
            [(item.level, item.port) for item in warnings],
            [("medium", 21)],
        )

    def test_all_severity_levels(self):
        current = audit(
            Port(22, "open"), Port(23, "open"), Port(3389, "unknown")
        )
        changes = [Change("new_device", MAC, IP, "")]
        self.assertEqual(
            [
                (item.level, item.port)
                for item in analyze(current, changes, {})
            ],
            [("low", None), ("medium", 22), ("high", 23)],
        )

    def test_profiles_and_allowed_ports(self):
        current = audit(Port(22, "open"), Port(23, "open"))
        profile = {MAC.upper(): Profile("server", [23])}
        self.assertEqual(
            [
                (item.level, item.port)
                for item in analyze(current, [], profile)
            ],
            [("medium", 22)],
        )

    def test_allowed_list_catches_stable_unlisted_services(self):
        current = audit(
            Port(443, "open"),
            Port(80, "open"),
            Port(8080, "unknown"),
            Port(8443, "closed"),
        )
        self.assertEqual(analyze(current, [], {MAC: Profile("server")}), [])
        warnings = analyze(current, [], {MAC: Profile("server", [443])})
        self.assertEqual(
            [(item.level, item.port) for item in warnings], [("medium", 80)]
        )
        self.assertIn("вне разрешённого списка", warnings[0].message)

    def test_policy_does_not_duplicate_a_high_severity_warning(self):
        warnings = analyze(
            audit(Port(23, "open")), [], {MAC: Profile("server", [443])}
        )
        self.assertEqual(
            [(item.level, item.port) for item in warnings], [("high", 23)]
        )

    def test_mac_change_warns_to_check_inventory_instead_of_new_device(self):
        change = Change("mac_changed", MAC.upper(), IP, "Новый MAC-адрес.")
        new_device = Change("new_device", MAC, IP, "")
        warnings = analyze(audit(), [change, new_device], {})
        self.assertEqual(
            [(item.level, item.port) for item in warnings], [("medium", None)]
        )
        self.assertIn(change.message, warnings[0].message)
        self.assertIn("DHCP", warnings[0].message)

    def test_mac_conflict_is_reported_without_historical_changes(self):
        current = audit()
        other_mac = "00:00:5e:00:53:02"
        current.devices[0].alternate_macs = [other_mac]
        (warning,) = analyze(current, [], {})

        self.assertEqual(
            (warning.level, warning.ip, warning.port),
            (
                "medium",
                IP,
                None,
            ),
        )
        self.assertIn(MAC, warning.message)
        self.assertIn(other_mac, warning.message)
        self.assertIn("DHCP", warning.message)
        self.assertIn("ARP-таблицу", warning.message)

    def test_duplicate_observation_of_same_mac_is_not_a_conflict(self):
        current = audit()
        current.devices[0].alternate_macs = [MAC.upper(), MAC]

        self.assertEqual(analyze(current, [], {}), [])

    def test_no_profile_allowlist_is_trusted_during_a_mac_conflict(self):
        current = audit(Port(23, "open"))
        current.devices[0].alternate_macs = ["00:00:5e:00:53:02"]
        warnings = analyze(current, [], {MAC: Profile("server", [23])})

        self.assertEqual(
            [(warning.level, warning.port) for warning in warnings],
            [("medium", None), ("high", 23)],
        )

    def test_new_admin_port_on_server_and_new_other_port(self):
        current = audit(Port(22, "open"), Port(443, "open"))
        changes = [
            Change("port_opened", MAC, IP, "", 22),
            Change("port_opened", MAC, IP, "", 443),
        ]
        self.assertEqual(
            [
                (item.level, item.port)
                for item in analyze(current, changes, {MAC: Profile("server")})
            ],
            [("medium", 22), ("low", 443)],
        )

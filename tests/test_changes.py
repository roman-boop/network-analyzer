import unittest

from analyzer_app.changes import compare
from analyzer_app.models import Audit, Device, Port

MAC = "00:00:5e:00:53:01"
OTHER_MAC = "00:00:5e:00:53:02"


def audit(*devices, subnet="192.0.2.0/24", interface="eth0"):
    ports = sorted(
        {port.number for device in devices for port in device.ports}
    )
    return Audit(
        "2026-12-07T10:00:00Z", interface, subnet, None, ports, list(devices)
    )


class ChangesTests(unittest.TestCase):
    def test_first_audit_and_other_scopes_do_not_create_events(self):
        current = audit(Device("192.0.2.1", MAC))
        self.assertEqual(compare(current, []), [])
        self.assertEqual(
            compare(current, [audit(subnet="198.51.100.0/24")]), []
        )
        self.assertEqual(compare(current, [audit(interface="eth1")]), [])

    def test_detects_new_device_and_ip_change(self):
        previous = audit(Device("192.0.2.1", MAC))
        current = audit(
            Device("192.0.2.2", MAC.upper()), Device("192.0.2.3", "")
        )
        changes = compare(current, [previous])
        self.assertEqual(
            [(item.kind, item.ip) for item in changes],
            [("ip_changed", "192.0.2.2"), ("new_device", "192.0.2.3")],
        )

    def test_detects_mac_change_for_a_known_ip(self):
        ip = "192.0.2.1"
        new_mac = "00:00:5e:00:53:02"
        previous = audit(Device(ip, MAC, ports=[Port(443, "closed")]))
        current = audit(Device(ip, new_mac, ports=[Port(443, "open")]))

        changes = compare(current, [previous])

        self.assertEqual(
            [(item.kind, item.ip, item.mac) for item in changes],
            [("mac_changed", ip, new_mac)],
        )
        self.assertIn(MAC, changes[0].message)
        self.assertIn(new_mac, changes[0].message)

    def test_mac_change_requires_adjacent_audits_in_the_same_scope(self):
        ip = "192.0.2.1"
        present = audit(Device(ip, MAC))
        current = audit(Device(ip, "00:00:5e:00:53:02"))
        other = audit(Device(ip, MAC), interface="eth1")
        for history in ([other], [present, audit()]):
            with self.subTest(history=history):
                self.assertNotIn(
                    "mac_changed",
                    [item.kind for item in compare(current, history)],
                )

    def test_mac_change_ignores_unknown_and_multiple_addresses(self):
        ip = "192.0.2.1"
        new_mac = "00:00:5e:00:53:02"
        present = audit(Device(ip, MAC))
        ambiguous = audit(Device(ip, MAC), Device(ip, new_mac))
        for previous, current in (
            (present, audit(Device(ip, MAC.upper()))),
            (present, audit(Device(ip, ""))),
            (present, ambiguous),
            (ambiguous, audit(Device(ip, new_mac))),
        ):
            with self.subTest(previous=previous, current=current):
                self.assertNotIn(
                    "mac_changed",
                    [item.kind for item in compare(current, [previous])],
                )

    def test_conflict_is_logged_even_in_the_first_audit(self):
        ip = "192.0.2.1"
        current = audit(Device(ip, MAC, alternate_macs=[OTHER_MAC]))
        for history in ([], [audit(Device(ip, MAC), interface="eth1")]):
            with self.subTest(history=history):
                changes = compare(current, history)
                self.assertEqual(
                    [(change.kind, change.ip) for change in changes],
                    [("mac_conflict", ip)],
                )
                self.assertIn(MAC, changes[0].message)
                self.assertIn(OTHER_MAC, changes[0].message)

    def test_conflict_events_ignore_order_and_track_new_contenders(self):
        ip = "192.0.2.1"
        first = audit(Device(ip, MAC, alternate_macs=[OTHER_MAC]))
        reordered = audit(Device(ip, OTHER_MAC, alternate_macs=[MAC.upper()]))
        changed = audit(
            Device(ip, MAC, alternate_macs=["00:00:5e:00:53:03", OTHER_MAC])
        )

        self.assertEqual(compare(reordered, [first]), [])
        self.assertEqual(
            [change.kind for change in compare(changed, [first, reordered])],
            ["mac_conflict"],
        )

    def test_primary_mac_switch_does_not_create_false_device_events(self):
        ip = "192.0.2.1"
        stable = audit(Device(ip, MAC))
        ambiguous = audit(Device(ip, OTHER_MAC, alternate_macs=[MAC]))
        still_ambiguous = audit(Device(ip, OTHER_MAC, alternate_macs=[MAC]))
        resolved = audit(Device(ip, MAC))

        self.assertEqual(compare(still_ambiguous, [stable, ambiguous]), [])
        self.assertEqual(compare(resolved, [stable, ambiguous]), [])

    def test_alternate_mac_at_original_ip_is_not_a_confirmed_move(self):
        ip = "192.0.2.1"
        before = audit(Device(ip, MAC))
        current = audit(
            Device(ip, OTHER_MAC, alternate_macs=[MAC]),
            Device("192.0.2.2", MAC),
        )

        changes = compare(current, [before])

        self.assertNotIn("ip_changed", [change.kind for change in changes])

    def test_missing_is_confirmed_once_after_two_audits(self):
        present = audit(Device("192.0.2.1", MAC))
        missing = audit()
        self.assertEqual(compare(missing, [present]), [])
        self.assertEqual(
            [item.kind for item in compare(missing, [present, missing])],
            ["device_missing"],
        )
        self.assertEqual(compare(missing, [present, missing, missing]), [])
        self.assertEqual(compare(present, [present, missing]), [])

    def test_device_is_not_missing_when_its_mac_replies_at_another_ip(self):
        before = audit(Device("192.0.2.1", MAC))
        conflicted = audit(
            Device("192.0.2.2", OTHER_MAC, alternate_macs=[MAC])
        )
        self.assertEqual(compare(conflicted, [before, conflicted]), [])

    def test_port_changes_require_clear_states_in_both_audits(self):
        previous = audit(
            Device(
                "192.0.2.1",
                MAC,
                ports=[
                    Port(22, "open"),
                    Port(23, "closed"),
                    Port(80, "unknown"),
                    Port(443, "open"),
                    Port(3389, "open"),
                ],
            )
        )
        current = audit(
            Device(
                "192.0.2.1",
                MAC,
                ports=[
                    Port(22, "closed"),
                    Port(23, "open"),
                    Port(80, "closed"),
                    Port(443, "unknown"),
                    Port(8080, "open"),
                ],
            )
        )
        self.assertEqual(
            [(item.kind, item.port) for item in compare(current, [previous])],
            [("port_closed", 22), ("port_opened", 23)],
        )

    def test_devices_sharing_mac_remain_distinct(self):
        first = Device("192.0.2.1", MAC)
        second = Device("192.0.2.2", MAC)
        both = audit(first, second)
        only_first = audit(first)
        self.assertEqual(compare(only_first, [both]), [])
        changes = compare(only_first, [both, only_first])
        self.assertEqual(
            [(item.kind, item.ip) for item in changes],
            [("device_missing", second.ip)],
        )

    def test_quick_scan_does_not_hide_changes_on_ports_it_skips(self):
        previous = audit(
            Device("192.0.2.1", MAC, ports=[Port(8444, "closed")])
        )
        quick = audit(Device("192.0.2.1", MAC, ports=[Port(22, "open")]))
        current = audit(Device("192.0.2.1", MAC, ports=[Port(8444, "open")]))
        self.assertEqual(
            [
                (change.kind, change.port)
                for change in compare(current, [previous, quick])
            ],
            [("port_opened", 8444)],
        )

    def test_does_not_skip_an_inconclusive_check_to_report_a_change(self):
        previous = audit(
            Device("192.0.2.1", MAC, ports=[Port(8444, "closed")])
        )
        unknown = audit(
            Device("192.0.2.1", MAC, ports=[Port(8444, "unknown")])
        )
        current = audit(Device("192.0.2.1", MAC, ports=[Port(8444, "open")]))
        self.assertEqual(compare(current, [previous, unknown]), [])

"""Проверки состояний TCP-портов, хода аудита и его отмены."""

import errno
import socket
import unittest
from ipaddress import ip_network
from threading import Event
from unittest.mock import MagicMock, patch

from analyzer_app.models import Device, Interface, Port, PortResults, ScanPlan
from analyzer_app.scanner import ScanCancelled, _connect, scan


class ScannerTests(unittest.TestCase):
    def test_open_and_closed_on_loopback(self):
        interface = Interface("lo", "127.0.0.1", "127.0.0.0/8")
        with socket.socket() as listener:
            listener.bind((interface.address, 0))
            port = listener.getsockname()[1]
            self.assertEqual(
                _connect(interface, interface.address, port, Event()), "closed"
            )
            listener.listen()
            self.assertEqual(
                _connect(interface, interface.address, port, Event()), "open"
            )

    @patch("analyzer_app.scanner.local_socket")
    def test_timeout_remains_unknown(self, local_socket):
        sock = MagicMock()
        sock.connect_ex.return_value = errno.ETIMEDOUT
        local_socket.return_value.__enter__.return_value = sock
        interface = Interface("eth0", "192.168.10.1", "192.168.10.0/24")
        self.assertEqual(
            _connect(interface, "192.168.10.2", 80, Event()), "unknown"
        )

    @patch("analyzer_app.scanner._connect")
    @patch("analyzer_app.scanner.discover")
    @patch("analyzer_app.scanner.audit_network")
    def test_port_results_sorted_and_progress_reaches_total(
        self, validate, discover, connect
    ):
        network = "192.168.10.0/24"
        validate.return_value = ip_network(network)
        discover.return_value = [
            Device("192.168.10.2", "02:00:00:00:00:02"),
            Device("192.168.10.3", "02:00:00:00:00:03"),
        ]

        def connection_state(_interface, ip, port, _cancel):
            if ip == "192.168.10.3":
                return "unknown"
            return "open" if port == 22 else "closed"

        connect.side_effect = connection_state
        progress = []

        result = scan(
            ScanPlan(
                Interface("eth0", "192.168.10.1", network),
                network,
                [80, 22, 80],
            ),
            progress=lambda checked, total: progress.append((checked, total)),
        )

        self.assertEqual(result.ports, [22, 80])
        first, second = result.devices
        self.assertEqual(
            list(first.ports), [Port(22, "open"), Port(80, "closed")]
        )
        self.assertEqual(
            list(second.ports), [Port(22, "unknown"), Port(80, "unknown")]
        )
        self.assertIs(first.ports.numbers, result.ports)
        self.assertIs(second.ports.numbers, result.ports)
        self.assertEqual(progress[0], (0, 0))
        self.assertEqual(progress[-1], (4, 4))

    @patch("analyzer_app.scanner._connect")
    @patch("analyzer_app.scanner.discover")
    @patch("analyzer_app.scanner.audit_network")
    def test_cancel_during_port_check_interrupts_audit(
        self, validate, discover, connect
    ):
        network = "192.168.10.0/24"
        validate.return_value = ip_network(network)
        discover.return_value = [Device("192.168.10.2", "02:00:00:00:00:02")]
        cancelled = Event()

        def request_cancel(*args):
            cancelled.set()
            return "unknown"

        connect.side_effect = request_cancel
        with self.assertRaises(ScanCancelled):
            scan(
                ScanPlan(
                    Interface("eth0", "192.168.10.1", network),
                    network,
                    list(range(1, 1000)),
                ),
                cancelled,
            )
        self.assertLess(connect.call_count, 1000)
        self.assertEqual(discover.return_value[0].ports, [])

    @patch("analyzer_app.scanner.discover")
    @patch("analyzer_app.scanner.audit_network")
    def test_invalid_port_plan_is_rejected_before_discovery(
        self, validate, discover
    ):
        subnet = "192.168.10.0/24"
        validate.return_value = ip_network(subnet)
        interface = Interface("eth0", "192.168.10.1", subnet)
        for ports in ([], [0], [65536], [True]):
            with self.subTest(ports=ports), self.assertRaises(ValueError):
                scan(ScanPlan(interface, subnet, ports))
        discover.assert_not_called()


class PortResultsTests(unittest.TestCase):
    def test_reads_each_state_from_full_port_range(self):
        numbers = list(range(1, 65536))
        states = "?o" + "c" * 65532 + "o"
        ports = PortResults(numbers, states)
        device = Device("192.168.10.2", "02:00:00:00:00:02", ports=ports)

        self.assertEqual(len(ports), 65535)
        self.assertEqual(
            ports[:3], [Port(1, "unknown"), Port(2, "open"), Port(3, "closed")]
        )
        self.assertEqual(ports[-1], Port(65535, "open"))
        self.assertEqual(
            list(device.open_ports()), [Port(2, "open"), Port(65535, "open")]
        )
        self.assertEqual(device.open_port_count(), 2)
        with self.assertRaises(IndexError):
            _ = ports[len(ports)]

    def test_rejects_missing_or_unrecognized_states(self):
        for states in ("", "x", "oo"):
            with self.subTest(states=states), self.assertRaises(ValueError):
                PortResults([80], states)

    def test_legacy_list_still_lists_open_ports(self):
        port = Port(80, "open")
        device = Device(
            "192.168.10.2",
            "02:00:00:00:00:02",
            ports=[port, Port(81, "closed")],
        )
        self.assertEqual(list(device.open_ports()), [port])
        self.assertEqual(device.open_port_count(), 1)

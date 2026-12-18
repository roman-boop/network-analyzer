"""Проверки выбора интерфейса и границ безопасного локального аудита."""

import json
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch

from analyzer_app.models import Interface
from analyzer_app.network import audit_network, list_interfaces, port_selection


class NetworkTests(unittest.TestCase):
    @patch("analyzer_app.network.subprocess.run")
    def test_selects_ethernet_address_and_gateway(self, run_ip):
        samples = [
            [
                {"ifname": "lo", "link_type": "loopback"},
                {
                    "ifname": "eth0",
                    "link_type": "ether",
                    "addr_info": [
                        {
                            "local": "192.168.10.11",
                            "prefixlen": 23,
                            "family": "inet",
                        },
                    ],
                },
            ],
            [
                {"dev": "eth0", "gateway": "192.168.10.2", "metric": 100},
                {"dev": "eth0", "gateway": "192.168.10.1", "metric": 10},
            ],
        ]
        run_ip.side_effect = [
            CompletedProcess("ip", 0, stdout=json.dumps(sample))
            for sample in samples
        ]
        self.assertEqual(
            list_interfaces(),
            [
                Interface(
                    "eth0", "192.168.10.11", "192.168.10.0/23", "192.168.10.1"
                ),
            ],
        )
        self.assertEqual(
            [command.args[0] for command in run_ip.call_args_list],
            [
                ["ip", "-j", "addr", "show", "up"],
                ["ip", "-j", "-4", "route", "show", "default"],
            ],
        )

    @patch("analyzer_app.network.subprocess.run")
    def test_cannot_read_interfaces_with_invalid_ip_output(self, run_ip):
        for output in ("{", "{}", '[{"link_type": "ether"}]'):
            with self.subTest(output=output):
                run_ip.return_value = CompletedProcess("ip", 0, stdout=output)
                with self.assertRaisesRegex(RuntimeError, "данные сети"):
                    list_interfaces()

    def test_limits_audit_to_current_local_subnet(self):
        actual = Interface("eth0", "192.168.10.11", "192.168.10.0/23")
        forged = Interface("eth0", "192.168.10.11", "0.0.0.0/0")
        with patch(
            "analyzer_app.network.list_interfaces", return_value=[actual]
        ):
            self.assertEqual(
                str(audit_network(actual, "192.168.11.0/24")),
                "192.168.11.0/24",
            )
            for subnet in (
                "192.168.10.0/23",
                "192.168.12.0/24",
                "2001:db8::/120",
                "192.168.11.3/24",
            ):
                with (
                    self.subTest(subnet=subnet),
                    self.assertRaises(ValueError),
                ):
                    audit_network(actual, subnet)
            with self.assertRaises(ValueError):
                audit_network(forged, "192.168.11.0/24")

    def test_port_modes_include_their_endpoints(self):
        self.assertIn(443, port_selection("quick"))
        self.assertEqual(port_selection("standard")[-1], 1024)
        self.assertEqual(port_selection("full")[-1], 65535)
        self.assertEqual(
            port_selection("custom", 8080, 8082), [8080, 8081, 8082]
        )
        with self.assertRaises(ValueError):
            port_selection("custom", 8082, 8080)
        with self.assertRaisesRegex(ValueError, "Неизвестный режим"):
            port_selection("invalid")

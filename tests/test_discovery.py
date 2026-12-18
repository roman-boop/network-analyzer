"""Проверки обработки ARP-ответов собственной тестовой подсети."""

import sys
import unittest
from ipaddress import ip_network
from threading import Event
from types import SimpleNamespace
from unittest.mock import Mock, patch

from analyzer_app.discovery import discover
from analyzer_app.models import Device, Interface


class DiscoveryTests(unittest.TestCase):
    def test_checks_only_local_addresses_and_ignores_outside_answers(self):
        interface = Interface("eth0", "192.168.10.1", "192.168.10.0/29")
        arp = Mock()
        ethernet = Mock(return_value=MockEthernet())
        own_mac = "02:00:00:00:00:01"
        device_mac = "02:00:00:00:00:02"
        answers = Mock(
            return_value=(
                [
                    (
                        SimpleNamespace(pdst="192.168.10.2", sent_time=10.0),
                        SimpleNamespace(
                            op=2,
                            psrc="192.168.10.2",
                            hwsrc=device_mac,
                            time=10.002,
                        ),
                    ),
                    (
                        SimpleNamespace(pdst="192.168.10.8", sent_time=10.0),
                        SimpleNamespace(
                            op=2,
                            psrc="192.168.10.8",
                            hwsrc=device_mac,
                            time=10.002,
                        ),
                    ),
                ],
                [],
            )
        )
        scapy = SimpleNamespace(
            ARP=arp,
            Ether=ethernet,
            srp=answers,
            get_if_hwaddr=Mock(return_value=own_mac),
        )
        with patch.dict(sys.modules, {"scapy.all": scapy}):
            with patch("analyzer_app.discovery._hostname", return_value="lab"):
                devices = discover(
                    interface, ip_network(interface.network), Event()
                )

        arp.assert_called_once_with(
            psrc=interface.address,
            hwsrc=own_mac,
            pdst=[f"192.168.10.{number}" for number in range(2, 7)],
        )
        answers.assert_called_once_with(
            arp.return_value,
            iface="eth0",
            timeout=1,
            multi=True,
            verbose=False,
        )
        self.assertEqual(
            devices, [Device("192.168.10.2", device_mac, "lab", 2.0)]
        )

    def test_records_distinct_macs_for_one_ip_and_preserves_first_answer(self):
        interface = Interface("eth0", "192.168.10.1", "192.168.10.0/29")
        ip = "192.168.10.2"
        request = SimpleNamespace(pdst=ip, sent_time=10.0)
        first_mac = "02:00:00:00:00:0a"
        second_mac = "02:00:00:00:00:0b"
        replies = [
            (first_mac.upper(), 10.002),
            (second_mac, 10.004),
            (first_mac, 10.006),
            ("01:00:00:00:00:01", 10.008),
            (second_mac.upper(), 10.010),
        ]
        answers = [
            (request, SimpleNamespace(op=2, psrc=ip, hwsrc=mac, time=time))
            for mac, time in replies
        ]
        scapy = SimpleNamespace(
            ARP=Mock(),
            Ether=Mock(return_value=MockEthernet()),
            srp=Mock(return_value=(answers, [])),
            get_if_hwaddr=Mock(return_value="02:00:00:00:00:01"),
        )
        with patch.dict(sys.modules, {"scapy.all": scapy}):
            with patch("analyzer_app.discovery._hostname", return_value=None):
                devices = discover(
                    interface, ip_network(interface.network), Event()
                )

        self.assertEqual(
            devices,
            [
                Device(
                    ip, first_mac, latency_ms=2.0, alternate_macs=[second_mac]
                )
            ],
        )

    def test_rejects_addresses_outside_the_selected_interface(self):
        interface = Interface("eth0", "192.168.10.1", "192.168.10.0/24")
        for subnet in ("192.168.11.0/24", "192.168.10.0/23", "2001:db8::/120"):
            with self.subTest(subnet=subnet), self.assertRaises(ValueError):
                discover(interface, ip_network(subnet), Event())

    def test_discovery_translates_missing_raw_socket_permissions(self):
        interface = Interface("eth0", "192.168.10.1", "192.168.10.0/24")
        scapy = SimpleNamespace(
            ARP=Mock(),
            Ether=Mock(),
            srp=Mock(),
            get_if_hwaddr=Mock(side_effect=PermissionError),
        )
        with patch.dict(sys.modules, {"scapy.all": scapy}):
            with self.assertRaisesRegex(RuntimeError, "raw-сокета"):
                discover(interface, ip_network(interface.network), Event())
        scapy.srp.assert_not_called()


class MockEthernet:
    def __truediv__(self, arp):
        return arp

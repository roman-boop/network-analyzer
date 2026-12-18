"""Проверки ручной диагностики сервисов из завершённого аудита."""

import subprocess
import unittest
from unittest.mock import MagicMock, patch

from analyzer_app.diagnostics import diagnose
from analyzer_app.models import Audit, Device, Interface, Port


class DiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.interface = Interface("eth0", "192.168.10.1", "192.168.10.0/24")
        ports = [22, 80, 443]
        self.device = Device(
            "192.168.10.2",
            "02:00:00:00:00:02",
            ports=[Port(port, "open") for port in ports],
        )
        self.audit = Audit(
            "2026-01-01T10:00:00+00:00",
            "eth0",
            self.interface.network,
            None,
            ports,
            [self.device],
        )

    @patch("analyzer_app.diagnostics.local_socket")
    @patch("analyzer_app.diagnostics.list_interfaces")
    def test_gets_http_headers(self, interfaces, local_socket):
        interfaces.return_value = [self.interface]
        sock = MagicMock()
        sock.recv.return_value = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nExample"
        )
        local_socket.return_value.__enter__.return_value = sock
        result = diagnose(self.audit, self.device, 80, "http")

        self.assertEqual(result, "HTTP/1.1 200 OK\nContent-Type: text/html")
        sock.connect.assert_called_once_with((self.device.ip, 80))
        self.assertTrue(
            sock.sendall.call_args.args[0].startswith(b"HEAD / HTTP/1.1")
        )

    @patch("analyzer_app.diagnostics.local_socket")
    @patch("analyzer_app.diagnostics.list_interfaces")
    def test_reads_ssh_identification_without_transmitting(
        self, interfaces, local_socket
    ):
        interfaces.return_value = [self.interface]
        sock = MagicMock()
        sock.recv.side_effect = [b"Warning\r\nSSH-", b"2.0-Example\r\n"]
        local_socket.return_value.__enter__.return_value = sock
        self.assertEqual(
            diagnose(self.audit, self.device, 22, "ssh"), "SSH-2.0-Example"
        )
        sock.sendall.assert_not_called()

    @patch("analyzer_app.diagnostics.local_socket")
    def test_rejects_port_that_was_not_open_in_audit(self, local_socket):
        with self.assertRaises(ValueError):
            diagnose(self.audit, self.device, 23, "ssh")
        local_socket.assert_not_called()

    @patch("analyzer_app.diagnostics.local_socket")
    @patch("analyzer_app.diagnostics.list_interfaces")
    def test_refuses_diagnostics_when_audit_network_is_detached(
        self, interfaces, local_socket
    ):
        interfaces.return_value = [
            Interface("eth0", "192.168.11.1", "192.168.11.0/24")
        ]
        with self.assertRaisesRegex(ValueError, "больше не подключена"):
            diagnose(self.audit, self.device, 80, "http")
        local_socket.assert_not_called()

    @patch("analyzer_app.diagnostics.ssl.SSLContext")
    @patch("analyzer_app.diagnostics.subprocess.run")
    @patch("analyzer_app.diagnostics.local_socket")
    @patch("analyzer_app.diagnostics.list_interfaces")
    def test_tls_expiry_and_invalid_certificate_date(
        self, interfaces, local_socket, openssl, context
    ):
        interfaces.return_value = [self.interface]
        sock = local_socket.return_value.__enter__.return_value
        connect = context.return_value.wrap_socket
        peer = connect.return_value.__enter__.return_value
        peer.getpeercert.return_value = b"certificate"
        openssl.return_value = subprocess.CompletedProcess(
            "openssl", 0, stdout=b"notAfter=May  6 07:08:09 2030 GMT\n"
        )

        result = diagnose(self.audit, self.device, 443, "tls")

        self.assertIn("06.05.2030 07:08:09 UTC", result)
        connect.assert_called_once_with(sock, server_hostname=self.device.ip)
        self.assertEqual(openssl.call_args.kwargs["input"], b"certificate")

        openssl.return_value.stdout = b"notAfter=broken\n"
        with self.assertRaisesRegex(RuntimeError, "Некорректная дата"):
            diagnose(self.audit, self.device, 443, "tls")

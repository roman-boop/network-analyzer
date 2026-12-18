"""Проверки DNS и TLS с контролируемыми локальными ответами."""

import socket
import ssl
import subprocess
import unittest
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch

import dns.message
import dns.rcode
import dns.rrset

from analyzer_app.models import Audit, Device, Interface
from analyzer_app.service_check import _dns_result, _tls_result, check_service

INTERFACE = Interface("lo", "127.0.0.1", "127.0.0.0/8")
DEVICE = Device("127.0.0.1", "02:00:00:00:00:01")
AUDIT = Audit("2026-01-01", "lo", "127.0.0.0/24", None, [], [DEVICE])


class ServiceCheckTests(unittest.TestCase):
    def test_dns_against_local_responder(self):
        for record, code, message in (
            ("127.0.0.1", dns.rcode.NOERROR, "127.0.0.1."),
            ("127.0.0.2", dns.rcode.NOERROR, "В ответе нет IP"),
            (None, dns.rcode.NOERROR, "нет IPv4-записей"),
            (None, dns.rcode.NXDOMAIN, "NXDOMAIN"),
        ):
            with self.subTest(record=record, code=code):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    sock.bind(("127.0.0.1", 0))
                    sock.settimeout(3)

                    def respond():
                        packet, peer = sock.recvfrom(4096)
                        request = dns.message.from_wire(packet)
                        reply = dns.message.make_response(request)
                        reply.set_rcode(code)
                        if record is not None:
                            reply.answer.append(dns.rrset.from_text(
                                "demo.test.", 60, "IN", "A", record
                            ))
                        sock.sendto(reply.to_wire(), peer)

                    thread = Thread(target=respond)
                    thread.start()
                    resolver = dns.resolver.Resolver(configure=False)
                    resolver.port = sock.getsockname()[1]
                    try:
                        with patch(
                            "analyzer_app.service_check.dns.resolver.Resolver",
                            return_value=resolver,
                        ):
                            result = _dns_result(
                                "demo.test", DEVICE.ip, "127.0.0.1", DEVICE.ip
                            )
                        self.assertIn(message, result)
                    finally:
                        thread.join()

    @patch("analyzer_app.service_check.dns.resolver.Resolver")
    def test_dns_timeout(self, resolver):
        resolver.return_value.resolve.side_effect = dns.exception.Timeout
        self.assertIn("истекло", _dns_result("demo.test", DEVICE.ip, "", None))

    @patch(
        "analyzer_app.diagnostics.list_interfaces", return_value=[INTERFACE]
    )
    @patch(
        "analyzer_app.service_check._dns_result", return_value="DNS: ответ."
    )
    @patch("analyzer_app.service_check._tls_result")
    def test_dns_only_and_rejects_bad_inputs(self, tls, dns_check, interfaces):
        self.assertEqual(
            check_service(AUDIT, DEVICE, "DEMO.test.", 0, "127.0.0.2"),
            "DNS: ответ.",
        )
        dns_check.assert_called_once_with(
            "demo.test", DEVICE.ip, "127.0.0.2", INTERFACE.address
        )
        tls.assert_not_called()
        for name, port, resolver in (
            ("https://demo.test", 0, ""),
            ("demo.test", 65536, ""),
            ("demo.test", 0, "192.0.2.1"),
        ):
            with self.subTest(name=name, port=port, resolver=resolver):
                with self.assertRaises(ValueError):
                    check_service(AUDIT, DEVICE, name, port, resolver)
        tls.assert_not_called()

    @contextmanager
    def tls_server(self, cert, key, connections):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(3)
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)

            def serve():
                for _ in range(connections):
                    client, _ = listener.accept()
                    try:
                        with client, context.wrap_socket(
                            client, server_side=True
                        ):
                            pass
                    except ssl.SSLError:
                        # Клиент может отклонить сертификат при рукопожатии.
                        continue

            thread = Thread(target=serve)
            thread.start()
            try:
                yield listener.getsockname()[1]
            finally:
                thread.join()

    def test_tls_trust_hostname_and_expiry(self):
        with TemporaryDirectory() as temporary:
            cert = Path(temporary) / "cert.pem"
            key = Path(temporary) / "key.pem"
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-days", "1", "-subj", "/CN=demo.test", "-addext",
                 "subjectAltName=DNS:demo.test", "-keyout", str(key),
                 "-out", str(cert)],
                capture_output=True, check=True, timeout=10,
            )

            def client_socket(_interface, timeout):
                sock = socket.socket()
                sock.settimeout(timeout)
                return sock

            for name, trusted, connections, expected in (
                ("demo.test", True, 1, "доверия подтверждены"),
                ("wrong.test", True, 2, "Hostname mismatch"),
                ("demo.test", False, 2, "self-signed certificate"),
            ):
                with self.subTest(name=name, trusted=trusted):
                    client = ssl.create_default_context()
                    if trusted:
                        client.load_verify_locations(cafile=str(cert))
                    with (
                        patch("analyzer_app.service_check.local_socket",
                              side_effect=client_socket),
                        patch("analyzer_app.service_check.ssl."
                              "create_default_context", return_value=client),
                        self.tls_server(cert, key, connections) as port,
                    ):
                        result = "\n".join(
                            _tls_result(INTERFACE, DEVICE.ip, port, name)
                        )
                    self.assertIn(expected, result)
                    self.assertIn("срок действия до", result)

    @patch("analyzer_app.service_check.local_socket")
    def test_closed_tls_port(self, local_socket):
        sock = local_socket.return_value
        sock.connect.side_effect = ConnectionRefusedError("отказано")
        self.assertEqual(
            _tls_result(INTERFACE, DEVICE.ip, 443, "demo.test"),
            ["Соединение 127.0.0.1:443: отказано."],
        )
        sock.close.assert_called_once()

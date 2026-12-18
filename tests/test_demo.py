"""Проверки ответов DNS учебного стенда."""

import argparse
import unittest

import dns.message
import dns.rcode

from demo.services import dns_reply, local_ipv4


class DemoTests(unittest.TestCase):
    def test_dns_cases(self):
        for name, kind, expected, code in (
            ("demo.test", "A", "10.77.112.20", dns.rcode.NOERROR),
            ("mismatch.demo.test", "A", "10.77.112.20", dns.rcode.NOERROR),
            ("other.demo.test", "A", "10.77.112.99", dns.rcode.NOERROR),
            ("missing.demo.test", "A", None, dns.rcode.NXDOMAIN),
            ("demo.test", "AAAA", None, dns.rcode.NOERROR),
        ):
            with self.subTest(name=name, kind=kind):
                query = dns.message.make_query(name, kind)
                result = dns.message.from_wire(dns_reply(
                    query.to_wire(), "10.77.112.20", "10.77.112.99"
                ))
                self.assertEqual(result.id, query.id)
                self.assertEqual(result.rcode(), code)
                if expected is None:
                    self.assertFalse(result.answer)
                else:
                    self.assertEqual(result.answer[0][0].address, expected)

    def test_bind_address_requires_private_ipv4(self):
        self.assertEqual(local_ipv4("10.77.112.20"), "10.77.112.20")
        for value in ("0.0.0.0", "8.8.8.8", "::1", "demo.test"):
            with self.subTest(value=value), self.assertRaises(
                argparse.ArgumentTypeError
            ):
                local_ipv4(value)

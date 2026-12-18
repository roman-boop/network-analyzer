import unittest

from analyzer_app.services import PROFILE_NAMES, service_name


class ServicesTests(unittest.TestCase):
    def test_typical_and_unknown_ports(self):
        self.assertEqual(service_name(22), "SSH")
        self.assertEqual(service_name(443), "HTTPS")
        self.assertEqual(service_name(65535), "Неизвестный сервис")

    def test_all_device_profiles_have_names(self):
        self.assertEqual(
            set(PROFILE_NAMES), {"unknown", "workstation", "server", "network"}
        )

    def test_alternative_http_port(self):
        self.assertEqual(service_name(8080), "HTTP (альтернативный)")

import csv
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from analyzer_app.models import (
    Audit,
    Change,
    Device,
    Port,
    PortResults,
    Profile,
)
from analyzer_app.storage import Settings, Storage, StorageError


def sample_audit(index: int, devices=None) -> Audit:
    return Audit(
        f"2026-01-{index:02}T00:00:00+00:00",
        "eth0",
        "192.168.10.0/24",
        "192.168.10.1",
        [22, 443],
        devices or [],
    )


class StorageTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.storage = Storage(self.root)

    def test_retains_20_reports_and_does_not_duplicate_a_retry(self):
        event = Change(
            "new", "aa:bb:cc:dd:ee:ff", "192.168.10.2", "Новый узел"
        )
        for index in range(1, 23):
            self.storage.record(sample_audit(index), [event])
        self.storage.record(sample_audit(22), [event])
        self.assertEqual(
            self.storage.history(),
            [sample_audit(index) for index in range(3, 23)],
        )
        self.assertEqual(len(self.storage.events()), 22)
        self.assertEqual(
            self.storage.events()[0], (sample_audit(1).timestamp, event)
        )

    def test_json_and_csv_export_include_device_and_state(self):
        device = Device(
            "192.168.10.2",
            "aa:bb:cc:dd:ee:ff",
            "=untrusted",
            2.5,
            [Port(22, "open"), Port(443, "unknown")],
        )
        audit = sample_audit(1, [device])
        self.storage.record(audit)
        self.assertEqual(self.storage.history(), [audit])

        json_path = self.root / "audit.json"
        csv_path = self.root / "audit.csv"
        self.storage.export(audit, json_path)
        self.storage.export(audit, csv_path)
        data = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertEqual(data["devices"][0]["hostname"], "=untrusted")
        with csv_path.open(encoding="utf-8", newline="") as file:
            rows = list(csv.DictReader(file))
        self.assertEqual([row["state"] for row in rows], ["open", "unknown"])
        self.assertEqual(rows[0]["hostname"], "'=untrusted")

    def test_snapshot_reads_legacy_and_compact_reports_with_events(self):
        legacy = sample_audit(
            1,
            [
                Device(
                    "192.168.10.2",
                    "",
                    ports=[
                        Port(22, "closed"),
                        Port(443, "unknown"),
                    ],
                )
            ],
        )
        compact = sample_audit(2)
        other_mac = "02:00:00:00:00:03"
        compact.devices.append(
            Device(
                "192.168.10.2",
                "02:00:00:00:00:02",
                ports=PortResults(compact.ports, "o?"),
                alternate_macs=[other_mac],
            )
        )
        event = Change("port_opened", "", "192.168.10.2", "Открыт порт", 22)
        self.storage.record(legacy)
        self.storage.record(compact, [event])

        raw = json.loads(self.storage.reports_path.read_text(encoding="utf-8"))
        devices = [item["devices"][0] for item in raw["audits"]]
        self.assertIn("ports", devices[0])
        self.assertNotIn("ports", devices[1])
        self.assertEqual(devices[1]["port_states"], "o?")
        del devices[0]["alternate_macs"]
        self.storage.reports_path.write_text(json.dumps(raw), encoding="utf-8")
        audits, events = self.storage.snapshot()
        self.assertEqual(audits[0], legacy)
        self.assertEqual(events, [(compact.timestamp, event)])
        loaded = audits[1]
        self.assertIs(loaded.devices[0].ports.numbers, loaded.ports)
        self.assertEqual(loaded.devices[0].alternate_macs, [other_mac])
        self.assertEqual(
            list(loaded.devices[0].ports),
            [
                Port(22, "open"),
                Port(443, "unknown"),
            ],
        )

        json_path = self.root / "export.json"
        csv_path = self.root / "export.csv"
        self.storage.export(loaded, json_path)
        self.storage.export(loaded, csv_path)
        exported = json.loads(json_path.read_text(encoding="utf-8"))
        self.assertNotIn("port_states", exported["devices"][0])
        self.assertEqual(exported["devices"][0]["alternate_macs"], [other_mac])
        self.assertEqual(
            exported["devices"][0]["ports"],
            [
                {"number": 22, "state": "open"},
                {"number": 443, "state": "unknown"},
            ],
        )
        with csv_path.open(encoding="utf-8", newline="") as file:
            rows = list(csv.DictReader(file))
        self.assertEqual([row["state"] for row in rows], ["open", "unknown"])
        self.assertEqual(
            [row["alternate_macs"] for row in rows], [other_mac] * 2
        )

    def test_snapshot_rejects_corrupted_compact_states(self):
        audit = sample_audit(1)
        audit.devices.append(
            Device("192.168.10.2", "", ports=PortResults(audit.ports, "oc"))
        )
        self.storage.record(audit)
        path = self.storage.reports_path
        content = json.loads(path.read_text(encoding="utf-8"))
        for invalid in ("o", "ox", None):
            with self.subTest(states=invalid):
                content["audits"][0]["devices"][0]["port_states"] = invalid
                path.write_text(json.dumps(content), encoding="utf-8")
                with self.assertRaises(StorageError):
                    self.storage.snapshot()

    def test_compact_device_ports_must_match_audit_plan(self):
        audit = sample_audit(
            1,
            [
                Device(
                    "192.168.10.2",
                    "",
                    ports=PortResults(
                        [23, 443],
                        "oc",
                    ),
                )
            ],
        )
        with self.assertRaises(StorageError):
            self.storage.record(audit)
        self.assertEqual(self.storage.snapshot(), ([], []))

    def test_settings_and_invalid_contents(self):
        settings = Settings(
            interval=15,
            profiles={"aa:bb:cc:dd:ee:ff": Profile("server", [443])},
        )
        self.storage.save_settings(settings)
        self.assertEqual(self.storage.settings(), settings)
        self.storage.settings_path.write_text(
            '{"interval": 2}', encoding="utf-8"
        )
        with self.assertRaises(StorageError):
            self.storage.settings()

    def test_damaged_history_is_preserved(self):
        malformed = "["
        self.storage.reports_path.write_text(malformed, encoding="utf-8")
        with self.assertRaises(StorageError):
            self.storage.record(sample_audit(1))
        self.assertEqual(
            self.storage.reports_path.read_text(encoding="utf-8"), malformed
        )

    def test_history_rejects_fields_with_wrong_types(self):
        reports = self.storage.reports_path
        self.storage.record(sample_audit(1))
        content = json.loads(reports.read_text(encoding="utf-8"))
        content["audits"][0]["timestamp"] = None
        reports.write_text(json.dumps(content), encoding="utf-8")
        with self.assertRaises(StorageError):
            self.storage.history()

    def test_files_can_be_in_separate_directories(self):
        reports = self.root / "проверки" / "архив.json"
        settings = self.root / "параметры" / "профили.json"
        storage = Storage(
            self.root / "unused",
            reports_path=reports,
            settings_path=settings,
        )
        audit = sample_audit(1)
        storage.record(audit)
        storage.save_settings(Settings(interval=15))
        self.assertEqual(storage.history(), [audit])
        self.assertEqual(storage.settings().interval, 15)
        self.assertTrue(reports.is_file())
        self.assertTrue(settings.is_file())
        self.assertEqual(
            storage.lock_path, reports.with_name("архив.json.lock")
        )

    def test_refuses_paths_for_same_file(self):
        reports = self.storage.reports_path
        alias = self.root / "alias.json"
        alias.symlink_to(reports)
        with self.assertRaises(StorageError):
            Storage(self.root, reports_path=reports, settings_path=alias)
        with self.assertRaises(StorageError):
            Storage(self.root, settings_path=self.storage.lock_path)

    def test_export_rejects_reserved_file_or_wrong_extension(self):
        audit = sample_audit(1)
        self.storage.record(audit)
        for path in (self.storage.reports_path, self.root / "unsupported.txt"):
            with self.subTest(path=path), self.assertRaises(StorageError):
                self.storage.export(audit, path)
        self.assertEqual(self.storage.history(), [audit])

    def test_write_failures_keep_existing_files(self):
        existing_file = self.root / "file"
        existing_file.write_text("сохранить", encoding="utf-8")
        storage = Storage(
            self.root, settings_path=existing_file / "config.json"
        )
        with self.assertRaises(StorageError):
            storage.save_settings(Settings())
        self.assertEqual(
            existing_file.read_text(encoding="utf-8"), "сохранить"
        )


if __name__ == "__main__":
    unittest.main()

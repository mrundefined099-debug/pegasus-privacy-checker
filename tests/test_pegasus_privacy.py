import unittest
from datetime import date
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import pegasus_privacy as privacy


class DeviceSelectionTests(unittest.TestCase):
    def test_selects_single_authorized_device(self):
        self.assertEqual(
            privacy.choose_device(
                [("private-device-id", "device"), ("other-id", "offline")], None
            ),
            "private-device-id",
        )

    def test_requires_explicit_selection_for_multiple_devices(self):
        with self.assertRaisesRegex(privacy.AuditError, "--serial"):
            privacy.choose_device([("one", "device"), ("two", "device")], None)

    def test_rejects_unauthorized_device(self):
        with self.assertRaisesRegex(privacy.AuditError, "authorized ADB"):
            privacy.choose_device([("one", "unauthorized")], None)

    def test_device_parser_ignores_adb_banner(self):
        self.assertEqual(
            privacy.parse_devices(
                "List of devices attached\n* daemon started successfully\nphone-1\tdevice\nphone-2\toffline\n"
            ),
            [("phone-1", "device"), ("phone-2", "offline")],
        )

    def test_device_parser_recognizes_missing_host_permissions(self):
        self.assertEqual(
            privacy.parse_devices("device-1 no permissions (user is not in plugdev group)\n"),
            [("device-1", "no permissions")],
        )


class ReportTests(unittest.TestCase):
    def test_warns_for_stale_patch_and_unlocked_bootloader(self):
        report = privacy.build_report(
            {
                "ro.crypto.state": "encrypted",
                "ro.boot.verifiedbootstate": "green",
                "ro.boot.flash.locked": "0",
                "ro.debuggable": "0",
                "ro.build.version.security_patch": "2025-01-01",
            },
            today=date(2025, 7, 1),
        )
        statuses = {check["id"]: check["status"] for check in report["checks"]}
        self.assertEqual(statuses["storage_encryption"], "PASS")
        self.assertEqual(statuses["bootloader"], "WARN")
        self.assertEqual(statuses["security_patch"], "WARN")
        self.assertFalse(report["privacy"]["telemetry"])
        self.assertNotIn("serial", report)

    def test_patch_at_warning_threshold_passes(self):
        report = privacy.build_report(
            {"ro.build.version.security_patch": "2025-01-02"},
            today=date(2025, 7, 1),
        )
        patch_check = next(
            check for check in report["checks"] if check["id"] == "security_patch"
        )
        self.assertEqual(patch_check["status"], "PASS")

    def test_missing_values_are_reported_as_unknown(self):
        report = privacy.build_report({}, today=date(2025, 7, 1))
        self.assertTrue(all(check["status"] == "UNKNOWN" for check in report["checks"]))


class CollectionTests(unittest.TestCase):
    @patch("pegasus_privacy.subprocess.run")
    def test_only_queries_fixed_read_only_properties(self, run):
        run.return_value.stdout = "sample"
        run.return_value.returncode = 0
        properties = privacy.collect_properties("adb", "local-id")

        self.assertEqual(len(properties), len(privacy.PROPERTY_NAMES))
        self.assertEqual(run.call_count, len(privacy.PROPERTY_NAMES))
        for invocation, name in zip(run.call_args_list, privacy.PROPERTY_NAMES):
            command = invocation.args[0]
            self.assertEqual(command, ["adb", "-s", "local-id", "shell", "getprop", name])
            self.assertNotIn("shell", invocation.kwargs)


class AdbPathTests(unittest.TestCase):
    def test_resolves_an_explicit_adb_path(self):
        with TemporaryDirectory() as temporary_directory:
            adb_path = Path(temporary_directory) / "adb.exe"
            adb_path.write_text("", encoding="utf-8")
            self.assertEqual(privacy.resolve_adb_path(str(adb_path)), str(adb_path))

    def test_rejects_a_missing_explicit_adb_path(self):
        with self.assertRaisesRegex(privacy.AuditError, "--adb"):
            privacy.resolve_adb_path("missing-adb-executable")

    @unittest.skipUnless(privacy.os.name == "nt", "Windows SDK path only")
    def test_finds_adb_in_the_standard_windows_sdk_location(self):
        with TemporaryDirectory() as temporary_directory:
            adb_path = (
                Path(temporary_directory)
                / "Android"
                / "Sdk"
                / "platform-tools"
                / "adb.exe"
            )
            adb_path.parent.mkdir(parents=True)
            adb_path.write_text("", encoding="utf-8")
            with patch("pegasus_privacy.shutil.which", return_value=None):
                with patch.dict(
                    "pegasus_privacy.os.environ",
                    {"LOCALAPPDATA": temporary_directory},
                ):
                    self.assertEqual(
                        privacy.resolve_adb_path(None), str(adb_path)
                    )


if __name__ == "__main__":
    unittest.main()

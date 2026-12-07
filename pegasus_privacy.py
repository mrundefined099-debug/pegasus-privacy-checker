#!/usr/bin/env python3
"""Read-only, local Android privacy checks using Android Debug Bridge."""

import argparse
import json
import os
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


PROPERTY_NAMES = (
    "ro.product.manufacturer",
    "ro.product.model",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.version.security_patch",
    "ro.crypto.state",
    "ro.crypto.type",
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
    "ro.debuggable",
)

ADB_TIMEOUT_SECONDS = 10
PATCH_WARNING_DAYS = 180


class AuditError(Exception):
    """An expected issue that prevents a privacy report from being produced."""


def resolve_adb_path(requested_path: Optional[str]) -> Optional[str]:
    if requested_path:
        candidate = Path(requested_path).expanduser()
        if candidate.is_file():
            return str(candidate)
        raise AuditError("ADB executable not found at the supplied --adb path.")

    adb_path = shutil.which("adb")
    if adb_path:
        return adb_path

    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA")
        if local_app_data:
            candidate = (
                Path(local_app_data) / "Android" / "Sdk" / "platform-tools" / "adb.exe"
            )
            if candidate.is_file():
                return str(candidate)

    return None


def parse_devices(output: str) -> List[Tuple[str, str]]:
    devices = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 3 and fields[1:3] == ["no", "permissions"]:
            devices.append((fields[0], "no permissions"))
        elif len(fields) >= 2 and fields[1] in (
            "device",
            "unauthorized",
            "offline",
        ):
            devices.append((fields[0], fields[1]))
    return devices


def run_adb(adb_path: str, arguments: Sequence[str]) -> str:
    try:
        result = subprocess.run(
            [adb_path] + list(arguments),
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=ADB_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        raise AuditError("ADB did not respond within 10 seconds.") from error
    except OSError as error:
        raise AuditError("Could not start ADB: {}".format(error)) from error

    if result.returncode != 0:
        detail = result.stderr.strip()
        message = "ADB command failed (exit code {}).".format(result.returncode)
        if detail:
            if len(arguments) > 1 and arguments[0] == "-s":
                detail = detail.replace(arguments[1], "[redacted device id]")
            message += " " + detail
        raise AuditError(message)
    return result.stdout


def choose_device(
    devices: Sequence[Tuple[str, str]], requested_serial: Optional[str]
) -> str:
    authorized = [serial for serial, state in devices if state == "device"]

    if requested_serial:
        if requested_serial in authorized:
            return requested_serial
        raise AuditError(
            "The requested device is not connected and authorized in ADB. "
            "Check `adb devices`, unlock the device, and accept its debugging prompt."
        )

    if len(authorized) == 1:
        return authorized[0]
    if len(authorized) > 1:
        raise AuditError(
            "More than one authorized device is connected. Specify one with --serial; "
            "device identifiers are not printed or saved by this tool."
        )

    if any(state == "unauthorized" for _, state in devices):
        raise AuditError(
            "The connected device has not authorized ADB. Unlock it and accept "
            "the USB debugging prompt, then try again."
        )
    if any(state == "offline" for _, state in devices):
        raise AuditError("The connected device is offline. Reconnect it and try again.")
    raise AuditError(
        "No authorized Android device found. Connect your device and check `adb devices`."
    )


def collect_properties(adb_path: str, serial: str) -> Dict[str, str]:
    properties = {}
    for name in PROPERTY_NAMES:
        value = run_adb(adb_path, ["-s", serial, "shell", "getprop", name]).strip()
        if value:
            properties[name] = value
    return properties


def _finding(check_id: str, status: str, details: str) -> Dict[str, str]:
    return {"id": check_id, "status": status, "details": details}


def build_report(properties: Dict[str, str], today: Optional[date] = None) -> Dict:
    today = today or date.today()
    get_value = lambda name: properties.get(name, "Not available")
    checks = []

    encryption = properties.get("ro.crypto.state", "").lower()
    if encryption == "encrypted":
        checks.append(_finding("storage_encryption", "PASS", "Device reports encrypted storage."))
    elif encryption == "unencrypted":
        checks.append(_finding("storage_encryption", "WARN", "Device reports unencrypted storage."))
    else:
        checks.append(
            _finding("storage_encryption", "UNKNOWN", "Storage encryption state is unavailable.")
        )

    verified_boot = properties.get("ro.boot.verifiedbootstate", "").lower()
    if verified_boot == "green":
        checks.append(_finding("verified_boot", "PASS", "Verified Boot state is green."))
    elif verified_boot:
        checks.append(
            _finding("verified_boot", "WARN", "Verified Boot state is {!r}.".format(verified_boot))
        )
    else:
        checks.append(_finding("verified_boot", "UNKNOWN", "Verified Boot state is unavailable."))

    boot_locked = properties.get("ro.boot.flash.locked", "")
    if boot_locked == "1":
        checks.append(_finding("bootloader", "PASS", "Device reports a locked bootloader."))
    elif boot_locked == "0":
        checks.append(_finding("bootloader", "WARN", "Device reports an unlocked bootloader."))
    else:
        checks.append(_finding("bootloader", "UNKNOWN", "Bootloader state is unavailable."))

    debuggable = properties.get("ro.debuggable", "")
    if debuggable == "0":
        checks.append(_finding("debug_build", "PASS", "Build is not marked debuggable."))
    elif debuggable == "1":
        checks.append(_finding("debug_build", "WARN", "Build is marked debuggable."))
    else:
        checks.append(_finding("debug_build", "UNKNOWN", "Build debug state is unavailable."))

    patch_level = properties.get("ro.build.version.security_patch", "")
    try:
        patch_date = date.fromisoformat(patch_level)
    except ValueError:
        checks.append(
            _finding("security_patch", "UNKNOWN", "Security patch date is missing or invalid.")
        )
    else:
        patch_age = (today - patch_date).days
        if patch_age < 0:
            checks.append(
                _finding("security_patch", "UNKNOWN", "Security patch date is in the future.")
            )
        elif patch_age > PATCH_WARNING_DAYS:
            checks.append(
                _finding(
                    "security_patch",
                    "WARN",
                    "Patch level {} is {} days old; check for an OS update.".format(
                        patch_level, patch_age
                    ),
                )
            )
        else:
            checks.append(
                _finding(
                    "security_patch",
                    "PASS",
                    "Patch level {} is {} days old.".format(patch_level, patch_age),
                )
            )

    return {
        "device": {
            "manufacturer": get_value("ro.product.manufacturer"),
            "model": get_value("ro.product.model"),
            "android_release": get_value("ro.build.version.release"),
            "android_sdk": get_value("ro.build.version.sdk"),
            "security_patch": get_value("ro.build.version.security_patch"),
            "encryption_type": get_value("ro.crypto.type"),
        },
        "checks": checks,
        "privacy": {
            "network_requests": False,
            "telemetry": False,
            "device_identifier_saved": False,
        },
    }


def print_report(report: Dict) -> None:
    print("Android privacy report (read-only)")
    for label, key in (
        ("Manufacturer", "manufacturer"),
        ("Model", "model"),
        ("Android release", "android_release"),
        ("Android SDK", "android_sdk"),
        ("Security patch", "security_patch"),
        ("Encryption type", "encryption_type"),
    ):
        print("{}: {}".format(label, report["device"][key]))

    print("\nChecks:")
    for check in report["checks"]:
        print("[{}] {}: {}".format(check["status"], check["id"], check["details"]))
    print("\nNo device identifier is included in this report.")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create a local, read-only privacy report for an authorized Android device."
    )
    parser.add_argument(
        "--confirm-owned-device",
        action="store_true",
        help="confirm that you own the device or have the owner's permission",
    )
    parser.add_argument(
        "--serial",
        help="select one ADB device when multiple authorized devices are connected",
    )
    parser.add_argument(
        "--adb",
        help="path to adb if it is not on PATH or in the standard Windows SDK location",
    )
    parser.add_argument(
        "--output",
        help="optional JSON report path; files are never overwritten",
    )
    args = parser.parse_args(argv)

    if not args.confirm_owned_device:
        parser.error("use --confirm-owned-device only for a device you own or are authorized to audit")

    try:
        adb_path = resolve_adb_path(args.adb)
    except AuditError as error:
        print("Error: {}".format(error), file=sys.stderr)
        return 2

    if not adb_path:
        print(
            "Error: ADB was not found. Install Android Platform Tools, add its folder to PATH, "
            "or pass its executable path with --adb.",
            file=sys.stderr,
        )
        return 2

    try:
        devices = parse_devices(run_adb(adb_path, ["devices"]))
        serial = choose_device(devices, args.serial)
        properties = collect_properties(adb_path, serial)
        report = build_report(properties)
        if args.output:
            output_path = Path(args.output).expanduser()
            with output_path.open("x", encoding="utf-8") as output_file:
                json.dump(report, output_file, indent=2, ensure_ascii=True)
                output_file.write("\n")
            print("JSON report saved to {}.".format(output_path))
        else:
            print_report(report)
    except (AuditError, OSError) as error:
        print("Error: {}".format(error), file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())

# Pegasus Privacy Checker

A small, read-only Android privacy report tool. It collects a limited set of
Android system properties through Android Debug Bridge (ADB). It does not
install an app on the phone, change device settings, read messages or contacts,
capture the screen or camera, or run arbitrary shell commands.

## Privacy

- No telemetry or network requests are made by this Python program.
- The connected device's identifier is used only to address ADB commands; it
  is not shown in the report or written to the JSON output.
- Reports are printed locally by default. A JSON file is created only when you
  supply `--output`, and existing files are never overwritten.
- The tool makes only fixed `getprop` reads after the user confirms
  authorization. ADB itself may use a network connection if you have already
  configured wireless debugging.

## Requirements

- Python 3.8 or newer
- Android Platform Tools (`adb`) installed and available on `PATH`
- An Android device you own or are authorized to audit

ADB must be installed on the computer running this tool, not on the phone.
Google's official download and instructions are on the
[SDK Platform-Tools page](https://developer.android.com/tools/releases/platform-tools).

### Windows ADB setup

1. Download the Windows Platform-Tools ZIP from Google's page above.
2. Extract its `platform-tools` folder to
   `%LOCALAPPDATA%\Android\Sdk\platform-tools` (for example,
   `C:\Users\YourName\AppData\Local\Android\Sdk\platform-tools`).
3. Add that folder to your **user** `Path` environment variable, then restart
   the terminal or VS Code so it reads the updated PATH.
4. Verify with `adb version` and `where.exe adb`.

This checker also looks for `adb.exe` in that standard Windows folder. If ADB
is installed elsewhere, pass its full path with `--adb`, for example:

```text
python pegasus_privacy.py --confirm-owned-device --adb "C:\Android\platform-tools\adb.exe"
```

On the phone, enable Developer options and USB debugging, connect it, unlock
the screen, and accept the Android debugging authorization prompt. You can
check the connection with `adb devices`.

## Run

From this directory:

```text
python pegasus_privacy.py --confirm-owned-device
```

If more than one device is authorized, choose one explicitly:

```text
python pegasus_privacy.py --confirm-owned-device --serial YOUR_ADB_SERIAL
```

To save a local JSON report (choose a path that does not already exist):

```text
python pegasus_privacy.py --confirm-owned-device --output privacy-report.json
```

The report is an informational snapshot, not a complete security assessment.
Some Android manufacturers omit or customize system properties. `UNKNOWN`
means the tool could not verify a value; it does not mean the device failed a
check. The security-patch warning threshold is 180 days and should be
interpreted alongside your manufacturer's update policy.

## Test

The tests use only Python's standard library and do not require a connected
phone:

```text
python -m unittest discover -s tests -v
```

## Publish on GitHub

Create a new GitHub repository and upload the contents of this folder, or
initialize Git in this folder and push it to that repository. Do not include
the original PEGASUS scripts or their embedded payloads in the privacy-checker
repository. GitHub Actions runs the unit tests on Windows, Linux, and macOS
for pushes and pull requests.

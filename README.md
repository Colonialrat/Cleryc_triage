# Cleryc Triage

Current version: **v1.3.0**

**Cleryc Triage by Cleryc Labs** is a portable, read-only Windows & Linux diagnostic collector for the tech bench. Put it on a USB drive, plug the drive into a sick PC (Windows, or an unbootable PC booted from a Linux Mint Live USB), and it gathers diagnostics into one compact `triage-report-*.txt` file (about 50-200 KB) in the `reports/` folder.

Nothing runs AI on the customer machine. The collector only reads; it never changes customer settings, registry keys, services, or files.

## Quick download on Windows 10/11 (no login needed)

Open **Command Prompt** and paste this to download, extract, and run Cleryc Triage:

```bat
mkdir "%TEMP%\triage" 2>nul & curl -fL https://github.com/Colonialrat/Cleryc_triage/releases/latest/download/Cleryc_triage.zip -o "%TEMP%\triage.zip" && tar -xf "%TEMP%\triage.zip" -C "%TEMP%\triage" && "%TEMP%\triage\Run-Triage.bat"
```

To download and extract only, so you can inspect the files first:

```bat
mkdir "%TEMP%\triage" 2>nul & curl -fL https://github.com/Colonialrat/Cleryc_triage/releases/latest/download/Cleryc_triage.zip -o "%TEMP%\triage.zip" && tar -xf "%TEMP%\triage.zip" -C "%TEMP%\triage" && explorer "%TEMP%\triage"
```

You can also download `Cleryc_triage.zip` from the [latest release](https://github.com/Colonialrat/Cleryc_triage/releases/latest) and extract it onto a USB drive.

## Offline USB usage

**Windows 10/11:** plug in the USB and double-click `Run-Triage.bat`. If the window is not already running as Administrator, choose:

- `[Y]` Elevate to Admin (recommended: unlocks SMART counters and full System logs)
- `[N]` Run as Standard User (no UAC prompt, read-only)
- `[R]` Elevate to Admin + Redact mode (masks usernames, emails, IPs, serials)
- `[S]` Standard User + Redact mode

Collection takes about 10-20 seconds. The report is saved as `reports\triage-report-<COMPUTER>-<YYYYMMDD-HHMMSS>.txt`.

Optional command line: `Run-Triage.bat -Redact`. Works with built-in Windows PowerShell 5.1 and PowerShell 7+.

**Linux Mint / Live USB (unbootable Windows PCs or Linux PCs):** boot the Live USB, plug in the data USB holding this folder, open a terminal in the folder, then run:

```bash
chmod +x collect-triage.sh    # only needed once
sudo ./collect-triage.sh
```

Options: `--mount-ntfs` / `--no-mount-ntfs` (skip the question about the read-only Windows partition check), `--redact`, `--help`. NTFS partitions are mounted read-only into a temporary folder under `/tmp` and always unmounted afterwards. The report is saved as `reports/triage-report-linux-<HOST>-<YYYYMMDD-HHMMSS>.txt`.

## What it captures

- System overview: OS, hardware, CPU, RAM (per-module slot, bank, rated/configured speed, voltage), uptime, privilege level
- Disk health: free space, SMART / reliability counters, disk errors
- Crash evidence: recent BSODs, minidumps (cross-checked against BugCheck events), Kernel-Power 41 details, WHEA hardware errors
- Devices: errored Device Manager devices, driver problems
- Drivers: storage driver file versions, Display / Network / Storage driver list (Windows)
- Security and state: Defender status, pending reboot, update state
- Network basics: adapters, reachability, DNS
- Bench checks (Windows): BitLocker status (no recovery keys), domain/Entra join, GPU TDR events, proxy/Wi-Fi/down adapters, partition style/EFI/pagefile, VMD/RST/RAID, Windows Update and CBS health, battery and power plan, antivirus conflicts
- Linux: dmesg, journal errors, SMART, dmidecode, thermal data, and (optionally) a read-only look at Windows NTFS partitions
- Performance / slow-PC checks (Windows, v1.3.0): app memory and live CPU grouped by app, disk activity/queue/latency and top I/O processes, memory commit, paging, kernel pools and handle counts, CPU clock/throttling, power source and plan, thermal zone, startup items, non-Microsoft scheduled tasks, installed software (PUP, OEM, antivirus, remote-access tools), and boot performance

Every report starts with **auto-flags** (low disk space, unhealthy disks, recent BSODs, hardware errors, and similar) so the most likely problems are visible first. See `README.txt` for the full quick-start guide.

## What's new in v1.3.0

Slow PC / software performance diagnostics (Windows):

- **Processes / resource usage** now groups processes by app (Chrome, Edge + WebView2, Firefox, Teams, VS Code, Outlook) and shows the top 12 apps by private memory and the top 10 apps by **live CPU %**, measured over a shared ~1 second sample. If the live sample is unavailable, the old cumulative CPU tables are shown and labeled as such.
- New **PERFORMANCE / SLOW-PC CHECKS** section:
  - Disk activity per physical disk: active %, disk time, queue length, read/write latency, MB/s and media type (HDD/SSD), plus the top 8 processes by I/O rate.
  - Memory commit, available RAM, pages/sec, kernel pools, and the top processes by handle and thread count.
  - CPU performance as a percentage of nominal clock, effective MHz, power source (AC/battery), active power plan, and ACPI thermal zone when reported.
  - Startup items from Run/RunOnce keys and Startup folders, with Task Manager disabled entries marked `[disabled]` and left out of the enabled count.
  - Enabled non-Microsoft scheduled tasks (author and user are never printed).
  - Installed software from the Uninstall registry keys (never `Win32_Product`): total count, 15 most recent installs, and matches for PUPs/adware, OEM bloat, antivirus, and remote-access/RMM tools.
  - Boot performance from the Diagnostics-Performance log: last 5 boot times and the top boot slowdowns (events 101-103).
  - Top-level item count of the user TEMP folder (bounded, no recursive sizing).
- New auto-flags for busy disks, high disk queue or latency (HDD vs SSD thresholds), high commit charge, low available memory, heavy paging, large non-paged pool, handle leaks, CPU stuck at a low clock on AC, Power saver plan, high thermal readings, slow boots, PUPs, OEM bloat, multiple remote-access tools, many enabled startup items or scheduled tasks, one app dominating RAM or CPU, and large Memory Compression.
- `-Redact` also masks user SIDs (`S-1-5-21-...`) in addition to the existing username, path, email, IP, MAC and serial masking.
- Linux: the SYSTEM section adds load averages, available memory and swap, CPU frequency vs max, and the scaling governor, plus a grouped top-10 process list on installed systems (skipped in Live USB sessions).
- Still strictly read-only, zero external dependencies, and compatible with Windows PowerShell 5.1.

## What's new in v1.2.1

Hotfix from a live Windows 11 25H2 (Windows PowerShell 5.1) bench test:

- Fixed all crash-history event queries (BugCheck 1001, Kernel-Power 41, unexpected shutdown 6008, WHEA-Logger), plus the BugCheck provider, Display 4101 and WindowsUpdateClient queries. In v1.2.0 they failed with `(query failed: )` because the event XML lookup lost its `$_` when the query text was built. They now return events, feed the auto-flags, and feed the dump cross-check.
- "No events found" is treated as a clean 0, and a real query failure always shows a non-empty error message.
- BitLocker: only the actual system drive is labeled OS; fixed data volumes show Data and USB/removable volumes show Removable.
- USB flash drives that report placeholder reliability values (0C, 0% wear, no error counters) now show `not reported (USB)`.

## What's new in v1.2.0

Audit fixes and bench additions. Everything stays read-only and runs on Windows PowerShell 5.1.

Fixes:
- Dump cross-check: dumps saved as `MEMORY.DMP` are checked against `C:\Windows\MEMORY.DMP` instead of the Minidump folder, and only minidumps from the last 30 days are flagged as having no matching BugCheck event.
- WHEA: also collects WHEA-Logger events 1, 46 and 47, and decodes their event data (error source, type, bank, status).
- Standard User: an access-denied Minidump folder or `MEMORY.DMP` is reported as access denied instead of "does not exist" / "not present".
- RAM: each module shows `at rated`, `below rated (JEDEC)` or `above rated`; unreported speeds show `n/a` instead of `0 MT/s`.
- SMART: unsupported legacy SMART predict queries show a short message instead of a long exception.
- USB flash drives that return empty reliability counters no longer print a row of zeros.
- Serial numbers lose a trailing `.`.
- Device Manager codes 2, 4-9, 55 and 56 now have descriptions (56 = class configuration still being set up).
- `Run-Triage.bat`: detects elevation with WindowsPrincipal (works when the Server service is disabled) and forwards all arguments, including `-OutputDir`, when elevating.
- Linux: `umount -l` fallback on every unmount path, and more robust SMART raw-value parsing.

New bench checks (Windows):
- BitLocker protection/conversion status per volume (recovery keys and protectors are never read).
- Domain / Microsoft Entra ID join status (`dsregcmd /status`).
- GPU timeout/recovery events (Display 4101) and LiveKernelReports dumps grouped by subfolder.
- Proxy settings (WinINET and WinHTTP), Wi-Fi interface details, and down/disabled physical adapters.
- Disk partition style (GPT/MBR), EFI System Partition free space, and pagefile configuration/usage.
- Intel VMD / RST / RAID controller detection, with a note that SMART may be hidden.
- Windows Update errors from the last 30 days and corruption/repair lines from the tail of `CBS.log`.
- Laptop battery charge, wear and cycle count (skipped on desktops), and the active power plan.
- Flag when two or more antivirus products are enabled at the same time.

## What's new in v1.1

Field-tested updates to the Windows collector (still read-only, still Windows PowerShell 5.1 compatible):

- Fixed a false-positive disk-error warning caused by `volmgr` crash-dump events (46, 161, 162); they are now listed separately as informational.
- RAM details per module: slot index, DeviceLocator, BankLabel, rated vs configured speed, and configured voltage.
- Kernel-Power 41 entries now include BugcheckCode (hex and decimal), PowerButtonTimestamp, and SleepInProgress, and up to 30 entries are shown instead of 8.
- New DRIVERS section: storage driver file versions (`stornvme.sys` and others) plus a concise Display / Network / Storage signed-driver list.
- Application Error messages are kept up to 600 characters so exception codes are not cut off.
- Disk and RAM serials are cleaned of non-printable control characters.
- New cross-check of dump files named in BugCheck 1001 events against the files actually in `Minidump`.

## Privacy

Reports can contain hostnames, usernames, serial numbers, and IP/MAC addresses. Use Redact mode (`-Redact` / `--redact`) before sharing a report, and don't commit reports to this repository (`reports/*.txt` is ignored by git).

## License

[MIT](LICENSE) - Copyright (c) 2026 Wyatt Petersen / Cleryc Labs

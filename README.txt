CLERYC TRIAGE v1.3.0 BY CLERYC LABS - PORTABLE USB TRIAGE COLLECTOR  (Bench Quick-Start)
=======================================================================

WHAT IT IS
  A read-only diagnostic collector for customer PCs. Nothing runs AI on the
  customer machine: the script only gathers diagnostics into one compact
  triage-report-*.txt file (about 50-200 KB) in the reports\ folder on the USB.
  It never changes customer settings, registry keys, services, or files.

FOLDER CONTENTS
  Run-Triage.bat        Windows 10/11 launcher (double-click this)
  Collect-Triage.ps1    Windows collector (called by the .bat)
  collect-triage.sh     Linux Mint / Live USB collector (unbootable or Linux PCs)
  reports\              Saved triage reports land here
  README.txt            This file

1) COPY TO THE 256 GB USB DRIVE
  - Extract Cleryc_triage.zip.
  - Copy the whole "Cleryc_triage" folder onto the USB drive
    (for example E:\Cleryc_triage\). Keep all files together.
  - For unbootable PCs, also keep your bootable Linux Mint Live USB handy;
    copy this folder onto a separate data USB (or a data partition) that the
    Live session can write to.

2) WINDOWS 10/11
  - Plug in the USB and double-click  Run-Triage.bat
  - If the window is not already Administrator, press one key:
      [Y] Elevate to Admin          (recommended - unlocks SMART counters & full System logs)
      [N] Run as Standard User      (no UAC prompt, read-only)
      [R] Elevate to Admin + Redact mode   (masks usernames, emails, IPs, serials)
      [S] Standard User + Redact mode
  - Collection takes about 10-20 seconds. The window stays open and shows the
    saved report path, file size, and the auto-flagged warnings.
  - Report:  reports\triage-report-<COMPUTER>-<YYYYMMDD-HHMMSS>.txt

  Command-line use (optional), from a Command Prompt in this folder:
      Run-Triage.bat -Redact
      powershell -NoProfile -ExecutionPolicy Bypass -File .\Collect-Triage.ps1 -Redact
  Works with built-in Windows PowerShell 5.1 and PowerShell 7+.
  Standard User mode still works, but SMART/reliability counters, TPM details,
  and some log entries can be missing - the report header says which mode was used.

3) LINUX MINT LIVE USB (unbootable Windows PCs or Linux PCs)
  - Boot the Linux Mint Live USB, plug in the data USB holding this folder.
  - Open a terminal in this folder, then:
        chmod +x collect-triage.sh          (only needed once)
        sudo ./collect-triage.sh
    If NTFS Windows partitions are found you are asked [y/N] whether to run the
    read-only Windows check (minidumps, MEMORY.DMP, event log file sizes).
  - Skip the question:
        sudo ./collect-triage.sh --mount-ntfs       (do the read-only NTFS check)
        sudo ./collect-triage.sh --no-mount-ntfs    (skip it)
  - Privacy mode:
        sudo ./collect-triage.sh --mount-ntfs --redact
  - Help:  ./collect-triage.sh --help
  - NTFS partitions are mounted with "ro" (ntfs-3g uses ro,norecover) into a
    temporary folder under /tmp and are always unmounted afterwards, even if the
    script is interrupted. Nothing is written to the customer's drive.
  - Report:  reports/triage-report-linux-<HOST>-<YYYYMMDD-HHMMSS>.txt
  - Tip: if Windows used Fast Startup / hibernation, BitLocker, or the disk is
    failing, the NTFS mount may be refused; the rest of the report is still saved.
  - Run with sudo: SMART, dmidecode, dmesg and NTFS checks need root.

4) ANALYZE THE REPORT
  - Open your analysis tool or AI assistant and drop (attach) the generated
    reports/triage-report-*.txt file into the chat.
  - Ask for example: "Analyze this triage report" - you get the likely root
    cause, the top next troubleshooting checks with copy-paste commands,
    hardware failure flags (SMART, RAM, thermals, power), and clean
    ticket notes ready to paste.

AUTO-FLAGS TO LOOK AT FIRST (top of every report)
  Low disk space (<10% free), unhealthy disks / SMART errors, recent BSODs,
  minidumps, Kernel-Power 41 and WHEA hardware errors, errored Device Manager
  devices, pending reboot, Defender disabled, kernel disk/memory/thermal errors.

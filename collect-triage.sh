#!/usr/bin/env bash
# =============================================================================
#  Cleryc Triage by Cleryc Labs - Portable USB Triage Collector (Linux Mint / Live USB)
#  Strictly READ-ONLY on customer drives. The only files written are the report
#  in <script dir>/reports/ and a temporary mount point under /tmp.
#  Usage: sudo ./collect-triage.sh [--redact] [--mount-ntfs | --no-mount-ntfs]
# =============================================================================

VERSION="1.3.0"
START_TS=$(date +%s)

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")")" && pwd)"
HOST_NAME="$(hostname 2>/dev/null || cat /etc/hostname 2>/dev/null || echo linux)"
STAMP="$(date +%Y%m%d-%H%M%S)"

REDACT=0
MOUNT_NTFS="ask"   # ask | yes | no

usage() {
    cat <<EOF
Cleryc Triage by Cleryc Labs - Linux Mint / Live USB triage collector v${VERSION}

Usage: sudo ./collect-triage.sh [options]

Options:
  --redact          Mask usernames, emails, IPv4 and MAC addresses, serial numbers
  --mount-ntfs      Check detected NTFS Windows partitions read-only (mount -o ro)
  --no-mount-ntfs   Skip the NTFS Windows partition check (no prompt)
  -h, --help        Show this help

Without --mount-ntfs/--no-mount-ntfs, if NTFS partitions are found and the script
runs as root on a terminal, you are asked [y/N] whether to run the read-only check.
Report: <script folder>/reports/triage-report-linux-<HOST>-<YYYYMMDD-HHMMSS>.txt
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --redact) REDACT=1 ;;
        --mount-ntfs)
            if [ "$MOUNT_NTFS" = "no" ]; then echo "Use only one of --mount-ntfs / --no-mount-ntfs" >&2; exit 2; fi
            MOUNT_NTFS="yes" ;;
        --no-mount-ntfs)
            if [ "$MOUNT_NTFS" = "yes" ]; then echo "Use only one of --mount-ntfs / --no-mount-ntfs" >&2; exit 2; fi
            MOUNT_NTFS="no" ;;
        -h|--help) usage; exit 0 ;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

IS_ROOT=0
[ "$(id -u)" -eq 0 ] && IS_ROOT=1

have() { command -v "$1" >/dev/null 2>&1; }

# Make sbin tools visible for non-root shells
PATH="$PATH:/usr/sbin:/sbin:/usr/local/sbin"
export PATH

TMP_REPORT="$(mktemp /tmp/cleryc-triage.XXXXXX)" || { echo "Cannot create temp file" >&2; exit 1; }
MOUNT_POINTS=()

cleanup() {
    local mp
    for mp in "${MOUNT_POINTS[@]:-}"; do
        [ -n "$mp" ] || continue
        if mountpoint -q "$mp" 2>/dev/null || grep -qs " $mp " /proc/mounts; then
            umount "$mp" 2>/dev/null || umount -l "$mp" 2>/dev/null
        fi
        rmdir "$mp" 2>/dev/null
    done
    [ -n "${TMP_REPORT:-}" ] && rm -f "$TMP_REPORT" "$TMP_REPORT.raw" "$TMP_REPORT.red"
    return 0
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

section() { printf '\n%s\n  %s\n%s\n' "$(printf '=%.0s' $(seq 1 78))" "$1" "$(printf '=%.0s' $(seq 1 78))"; }
note() { printf '  [note] %s\n' "$*"; }

run_t() {
    local secs="$1"; shift
    if have timeout; then timeout "$secs" "$@"; else "$@"; fi
}

FLAGS=()
flag() { FLAGS+=("[$1] $2"); }

# ---------------------------------------------------------------- header ----
DISTRO="$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"
LIVE_ENV="installed system"
if [ -d /rofs ] || grep -qsE 'boot=(live|casper)|cdrom-detect' /proc/cmdline || [ -d /cdrom/casper ]; then
    LIVE_ENV="Live session (USB/CD)"
fi
ROOT_TXT="no (run with sudo for SMART, dmidecode, dmesg and NTFS checks)"
[ "$IS_ROOT" -eq 1 ] && ROOT_TXT="yes"
REDACT_TXT="False"; [ "$REDACT" -eq 1 ] && REDACT_TXT="True"

# ------------------------------------------------------------ body output ---
collect_body() {

section "SYSTEM / CPU / RAM / BOARD"
echo "Distro            : $DISTRO"
echo "Environment       : $LIVE_ENV"
echo "Kernel            : $(uname -srmo 2>/dev/null)"
echo "Kernel cmdline    : $(cat /proc/cmdline 2>/dev/null)"
echo "Uptime            : $(uptime -p 2>/dev/null || uptime 2>/dev/null)"
if [ -r /sys/class/dmi/id/sys_vendor ]; then
    echo "Manufacturer      : $(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)"
    echo "Model             : $(cat /sys/class/dmi/id/product_name 2>/dev/null)"
    echo "Serial Number     : $(cat /sys/class/dmi/id/product_serial 2>/dev/null || echo '(requires root)')"
    echo "Baseboard         : $(cat /sys/class/dmi/id/board_vendor 2>/dev/null) $(cat /sys/class/dmi/id/board_name 2>/dev/null)"
    echo "BIOS              : $(cat /sys/class/dmi/id/bios_vendor 2>/dev/null) $(cat /sys/class/dmi/id/bios_version 2>/dev/null) (date $(cat /sys/class/dmi/id/bios_date 2>/dev/null))"
fi
if [ -d /sys/firmware/efi ]; then
    sb="UEFI"
    if have mokutil; then sb="$sb; Secure Boot: $(mokutil --sb-state 2>/dev/null | head -n1)"; fi
    echo "Firmware Type     : $sb"
else
    echo "Firmware Type     : Legacy BIOS"
fi
echo
if have lscpu; then lscpu 2>/dev/null | grep -Ev '^(Flags|Vulnerability|NUMA node[0-9]+ CPU)'; else grep -m1 'model name' /proc/cpuinfo; fi
echo
if have free; then free -h; else grep -E '^(MemTotal|MemAvailable|SwapTotal)' /proc/meminfo; fi


# v1.3.0: light performance snapshot (read-only)
echo
echo "--- Performance snapshot ---"
if [ -r /proc/loadavg ]; then
    echo "Load average (1/5/15 min): $(awk '{print $1", "$2", "$3}' /proc/loadavg)   ($(nproc 2>/dev/null || echo '?') logical CPUs)"
fi
if [ -r /proc/meminfo ]; then
    awk '/^MemTotal:/ {mt=$2} /^MemAvailable:/ {ma=$2} /^SwapTotal:/ {st=$2} /^SwapFree:/ {sf=$2}
         END {
           if (mt > 0) printf "Memory available         : %.0f MB of %.0f MB (%.0f%%)\n", ma/1024, mt/1024, 100*ma/mt
           if (st > 0) printf "Swap                     : %.0f MB free of %.0f MB\n", sf/1024, st/1024
           else print "Swap                     : none configured"
         }' /proc/meminfo
fi
cf=/sys/devices/system/cpu/cpu0/cpufreq
if [ -r "$cf/scaling_cur_freq" ] || [ -r "$cf/cpuinfo_max_freq" ]; then
    cur="n/a"; mx="n/a"; gov="n/a"
    [ -r "$cf/scaling_cur_freq" ] && cur="$(awk '{printf "%.0f", $1/1000}' "$cf/scaling_cur_freq")"
    [ -r "$cf/cpuinfo_max_freq" ] && mx="$(awk '{printf "%.0f", $1/1000}' "$cf/cpuinfo_max_freq")"
    [ -r "$cf/scaling_governor" ] && gov="$(cat "$cf/scaling_governor" 2>/dev/null)"
    echo "CPU frequency (cpu0)     : ${cur} MHz current / ${mx} MHz max   governor: ${gov}"
else
    echo "CPU frequency (cpu0)     : not reported (no cpufreq data, common in VMs)"
fi
if [ "$LIVE_ENV" = "installed system" ] && have ps; then
    echo
    echo "Top 10 apps by memory (grouped by process name):"
    printf "   %-32s %6s %10s %9s\n" "App" "Procs" "RSS MB" "CPU %"
    ps -eo comm=,rss=,pcpu= --sort=-rss 2>/dev/null | awk '
      { n=$1; rss=$2; cpu=$3; c[n]++; r[n]+=rss; p[n]+=cpu }
      END { for (n in c) printf "%s\t%d\t%.0f\t%.1f\n", n, c[n], r[n]/1024, p[n] }' | sort -t "$(printf '\t')" -k3,3nr | head -n 10 | awk -F '\t' '{ printf "   %-32s %6d %10d %9.1f\n", $1, $2, $3, $4 }'
else
    echo "Process list skipped in a Live session (it would describe the live USB, not the installed system)."
fi

if [ "$IS_ROOT" -eq 1 ] && have dmidecode; then
    echo
    echo "--- dmidecode: system / baseboard / BIOS ---"
    run_t 15 dmidecode -t system -t baseboard -t bios 2>&1 | grep -Ev '^(#|$|Getting SMBIOS|SMBIOS|Scanning /dev/mem)'
    echo
    echo "--- dmidecode: memory devices ---"
    run_t 15 dmidecode -t memory 2>&1 | grep -E '^(Memory Device|Physical Memory Array|Maximum Capacity|Number Of Devices|Error Correction Type|[[:space:]]+(Size|Form Factor|Locator|Bank Locator|Type|Type Detail|Speed|Configured (Memory|Clock) Speed|Manufacturer|Serial Number|Part Number|Rank|Configured Voltage):)'
elif ! have dmidecode; then
    note "dmidecode not installed - SMBIOS memory/board details skipped."
else
    note "dmidecode needs root - SMBIOS memory/board details skipped (sudo ./collect-triage.sh)."
fi

section "PCI / USB / NETWORK DEVICES"
if have lspci; then lspci -nn 2>/dev/null; else note "lspci not installed (package pciutils)."; fi
echo
echo "--- USB devices ---"
if have lsusb; then lsusb 2>/dev/null; else note "lsusb not installed (package usbutils)."; fi
echo
echo "--- Network interfaces ---"
if have ip; then
    ip -br addr 2>/dev/null
    echo
    echo "--- Routes ---"
    ip route 2>/dev/null
    echo
    echo "--- NIC link speeds ---"
    for n in /sys/class/net/*; do
        ifn="$(basename "$n")"
        [ "$ifn" = "lo" ] && continue
        spd="$(cat "$n/speed" 2>/dev/null)"; st="$(cat "$n/operstate" 2>/dev/null)"
        if [ "${spd:-0}" -le 0 ] 2>/dev/null; then spd="n/a"; fi
        printf '  %-16s state=%-8s speed=%s%s\n' "$ifn" "${st:-?}" "$spd" "$( [ "$spd" = n/a ] && echo '' || echo ' Mb/s')"
    done
    echo
    echo "--- DNS resolvers ---"
    if have resolvectl; then resolvectl dns 2>/dev/null | head -n 10; fi
    grep -E '^nameserver' /etc/resolv.conf 2>/dev/null
else
    note "ip command not found."
fi

section "STORAGE LAYOUT"
if have lsblk; then
    echo "--- lsblk -f ---"
    lsblk -f 2>/dev/null
    echo
    echo "--- Physical disks ---"
    lsblk -d -o NAME,MODEL,SERIAL,SIZE,ROTA,TRAN 2>/dev/null
else
    note "lsblk not found."
fi
echo
echo "--- Filesystem usage (mounted) ---"
df -hT -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null
while read -r fs pct mp; do
    p="${pct%\%}"
    if [ -n "$p" ] && [ "$p" -ge 90 ] 2>/dev/null; then
        flag WARN "Low disk space on $mp ($fs): ${p}% used"
    fi
done < <(df -P -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | awk 'NR>1 {print $1, $5, $6}')

section "SMART & NVMe HEALTH"
DISKS=()
if have lsblk; then
    while read -r name type; do
        [ "$type" = "disk" ] || continue
        case "$name" in loop*|ram*|zram*|sr*|fd*|dm-*) continue ;; esac
        DISKS+=("$name")
    done < <(lsblk -dno NAME,TYPE 2>/dev/null)
fi
if [ "${#DISKS[@]}" -eq 0 ]; then
    for d in /sys/block/*; do
        n="$(basename "$d")"
        case "$n" in loop*|ram*|zram*|sr*|fd*|dm-*) continue ;; esac
        DISKS+=("$n")
    done
fi
echo "Physical drives detected: ${DISKS[*]:-none}"
[ "$IS_ROOT" -ne 1 ] && note "Not running as root - SMART/NVMe data may be unavailable or incomplete."
have smartctl || note "smartctl not installed (package smartmontools) - SMART details skipped."
have nvme || note "nvme-cli not installed (package nvme-cli) - nvme smart-log skipped."

for n in "${DISKS[@]:-}"; do
    [ -n "$n" ] || continue
    dev="/dev/$n"
    echo
    echo "---------------- $dev ----------------"
    if have smartctl; then
        out="$(run_t 30 smartctl -H -i -A "$dev" 2>&1)"
        if echo "$out" | grep -q 'Unable to detect device type'; then
            for dt in sat scsi nvme; do
                o2="$(run_t 30 smartctl -d "$dt" -H -i -A "$dev" 2>&1)"
                if ! echo "$o2" | grep -qE 'Unable to detect device type|Unknown USB bridge|INQUIRY failed'; then out="$o2"; break; fi
            done
        fi
        if echo "$out" | grep -qiE 'Unable to detect device type|Read Device Identity failed|mandatory SMART command failed|Unable to|Permission denied|Operation not permitted'; then
            reason="$(echo "$out" | grep -iE 'Unable to detect device type|Read Device Identity failed|mandatory SMART command failed|Permission denied|Operation not permitted' | head -n1)"
            echo "  SMART data not available for $dev: ${reason:-unknown}"
            smart_ok=0
        else
            smart_ok=1
        fi
        if [ "$smart_ok" -eq 1 ]; then
            echo "$out" | grep -Ev '^(smartctl [0-9]|Copyright|\(C\)|=== START OF)'
            if echo "$out" | grep -qiE 'SMART overall-health self-assessment test result: (FAILED|FAILING)|SMART Health Status: (FAILED|BAD)'; then
                flag CRIT "SMART overall health FAILED on $dev"
            fi
            # RAW_VALUE is the last column; it can carry suffixes such as "36 (Min/Max 20/45)",
            # "0/12345" or "-" so take the leading integer of the last field instead of a fixed column.
            smart_raw() {
                echo "$out" | awk -v id="$1" '$1==id { v=$NF; if (v ~ /^[0-9]+/) { sub(/[^0-9].*$/, "", v); print v; exit } }'
            }
            realloc="$(smart_raw 5)"
            pending="$(smart_raw 197)"
            uncorr="$(smart_raw 198)"
            crc="$(smart_raw 199)"
            [ -n "$realloc" ] && [ "$realloc" -gt 0 ] 2>/dev/null && flag WARN "$dev: Reallocated_Sector_Ct = $realloc"
            [ -n "$pending" ] && [ "$pending" -gt 0 ] 2>/dev/null && flag CRIT "$dev: Current_Pending_Sector = $pending"
            [ -n "$uncorr" ] && [ "$uncorr" -gt 0 ] 2>/dev/null && flag CRIT "$dev: Offline_Uncorrectable = $uncorr"
            [ -n "$crc" ] && [ "$crc" -gt 0 ] 2>/dev/null && flag INFO "$dev: UDMA_CRC_Error_Count = $crc (cable/port errors)"
            media="$(echo "$out" | awk -F: '/^Media and Data Integrity Errors/ {gsub(/[ ,]/,"",$2); print $2}' | head -n1)"
            pctused="$(echo "$out" | awk -F: '/^Percentage Used/ {gsub(/[ %]/,"",$2); print $2}' | head -n1)"
            critwarn="$(echo "$out" | awk -F: '/^Critical Warning/ {gsub(/ /,"",$2); print $2}' | head -n1)"
            [ -n "$media" ] && [ "$media" -gt 0 ] 2>/dev/null && flag CRIT "$dev: NVMe Media and Data Integrity Errors = $media"
            [ -n "$pctused" ] && [ "$pctused" -ge 90 ] 2>/dev/null && flag WARN "$dev: NVMe Percentage Used = ${pctused}%"
            [ -n "$critwarn" ] && [ "$critwarn" != "0x00" ] && [ "$critwarn" != "0" ] && flag CRIT "$dev: NVMe Critical Warning = $critwarn"
            echo "--- SMART error log summary ---"
            run_t 20 smartctl -l error "$dev" 2>&1 | grep -Ev '^(smartctl [0-9]|Copyright|\(C\)|=== START OF)' | head -n 25
        fi
    fi
    case "$n" in
        nvme*)
            if have nvme; then
                echo "--- nvme smart-log $dev ---"
                nlog="$(run_t 15 nvme smart-log "$dev" 2>&1)"
                echo "$nlog"
                cw="$(echo "$nlog" | awk '/^critical_warning/ {print $3}' | head -n1)"
                if [ -n "$cw" ] && [ "$cw" != "0" ] && [ "$cw" != "0x0" ] && ! printf '%s\n' "${FLAGS[@]}" | grep -q "$dev: NVMe Critical Warning"; then
                    flag CRIT "$dev: nvme smart-log critical_warning = $cw"
                fi
            fi
            ;;
    esac
done

section "KERNEL LOG (dmesg) - HARDWARE / DISK / RAM / THERMAL ERRORS"
DMESG_OK=0
DMESG_OUT=""
if DMESG_OUT="$(dmesg -T 2>/dev/null)"; then DMESG_OK=1
elif DMESG_OUT="$(dmesg 2>/dev/null)"; then DMESG_OK=1
elif [ -r /var/log/kern.log ]; then DMESG_OUT="$(tail -n 5000 /var/log/kern.log 2>/dev/null)"; DMESG_OK=2
fi
if [ "$DMESG_OK" -eq 0 ]; then
    note "dmesg not readable (kernel.dmesg_restrict) - re-run with sudo."
else
    [ "$DMESG_OK" -eq 2 ] && note "dmesg unavailable; using tail of /var/log/kern.log."
    PATTERN='I/O error|medium error|critical medium|ata[0-9]+\.[0-9]+: (failed|error)|nvme.*(error|timeout|reset|I/O)|blk_update_request|Buffer I/O|EXT4-fs error|XFS.*(error|corrupt)|BTRFS.*(error|corrupt)|ntfs.*(error|corrupt)|Machine check|\[Hardware Error\]|mce:|EDAC|memory failure|uncorrect|AER:|PCIe Bus Error|thermal.*(critical|trip)|temperature above|critical temperature|overheat|Out of memory|oom-kill|usb .*(not accepting|device descriptor read)|firmware.*(fail|error)|Kernel panic|hard LOCKUP|soft lockup|hung_task'
    MATCHES="$(printf '%s\n' "$DMESG_OUT" | grep -Ei "$PATTERN")"
    MCNT="$(printf '%s' "$MATCHES" | grep -c .)"
    echo "Matching error lines this boot: $MCNT"
    if [ "$MCNT" -gt 0 ]; then
        printf '%s\n' "$MATCHES" | cut -c1-220 | tail -n 80
        [ "$MCNT" -gt 80 ] && echo "  ... (showing last 80 of $MCNT)"
        printf '%s\n' "$MATCHES" | grep -qiE 'I/O error|medium error|critical medium|nvme.*(error|timeout)|ata[0-9]+.*failed' && flag CRIT "Kernel log shows disk I/O / storage errors (see dmesg section)"
        printf '%s\n' "$MATCHES" | grep -qiE 'Machine check|\[Hardware Error\]|mce:|EDAC|memory failure' && flag CRIT "Kernel log shows machine-check / hardware / memory (EDAC) errors"
        printf '%s\n' "$MATCHES" | grep -qiE 'thermal.*(critical|trip)|critical temperature|overheat|temperature above' && flag WARN "Kernel log shows thermal events"
        printf '%s\n' "$MATCHES" | grep -qiE 'AER:|PCIe Bus Error' && flag WARN "Kernel log shows PCIe AER bus errors"
        printf '%s\n' "$MATCHES" | grep -qiE 'Out of memory|oom-kill' && flag WARN "Kernel log shows out-of-memory kills"
    fi
    echo
    echo "--- Last 25 kernel warnings/errors (level err..emerg) ---"
    if dmesg --level=emerg,alert,crit,err,warn >/dev/null 2>&1; then
        dmesg -T --level=emerg,alert,crit,err,warn 2>/dev/null | cut -c1-220 | tail -n 25
    else
        note "dmesg --level filtering not supported or not permitted."
    fi
fi

section "THERMAL SENSORS"
if have sensors; then
    sensors 2>&1 | grep -v '^$' | head -n 60
else
    note "lm-sensors not installed (package lm-sensors) - using thermal_zone fallback."
fi
echo "--- /sys/class/thermal ---"
found_tz=0
for z in /sys/class/thermal/thermal_zone*; do
    [ -r "$z/temp" ] || continue
    found_tz=1
    t="$(cat "$z/temp" 2>/dev/null)"
    typ="$(cat "$z/type" 2>/dev/null)"
    if [ -n "$t" ] && [ "$t" -eq "$t" ] 2>/dev/null; then
        c=$(( t / 1000 ))
        printf '  %-14s %-24s %s C\n' "$(basename "$z")" "$typ" "$c"
        [ "$c" -ge 90 ] && flag WARN "$(basename "$z") ($typ) temperature ${c} C"
    fi
done
[ "$found_tz" -eq 0 ] && echo "  (no thermal zones exposed)"

section "WINDOWS (NTFS) PARTITION CHECK - READ-ONLY"
NTFS_PARTS=()
if have lsblk; then
    while read -r name fstype type; do
        [ "${fstype,,}" = "ntfs" ] || continue
        case "$type" in part|disk|lvm|crypt) ;; *) continue ;; esac
        NTFS_PARTS+=("$name")
    done < <(lsblk -rno NAME,FSTYPE,TYPE 2>/dev/null)
fi
# Fallback: lsblk may not report FSTYPE without udev; ask blkid directly.
if [ "${#NTFS_PARTS[@]}" -eq 0 ] && have blkid; then
    while read -r dev; do
        [ -n "$dev" ] || continue
        name="${dev#/dev/}"
        case "$name" in dm-*) continue ;; esac
        dup=0
        for e in "${NTFS_PARTS[@]:-}"; do [ "$e" = "$name" ] && dup=1; done
        [ "$dup" -eq 0 ] && NTFS_PARTS+=("$name")
    done < <(blkid -t TYPE=ntfs -o device 2>/dev/null)
fi
if [ "${#NTFS_PARTS[@]}" -eq 0 ]; then
    echo "No NTFS partitions detected."
else
    echo "NTFS partitions detected: ${NTFS_PARTS[*]}"
    do_ntfs="$MOUNT_NTFS"
    if [ "$do_ntfs" = "ask" ]; then
        if [ "$IS_ROOT" -eq 1 ] && [ -t 0 ]; then
            printf 'Run the READ-ONLY Windows check on these NTFS partitions (mount -o ro)? [y/N] ' >&2
            ans=""
            read -r ans || ans=""
            case "${ans,,}" in y|yes) do_ntfs="yes" ;; *) do_ntfs="no" ;; esac
        else
            do_ntfs="no"
            note "NTFS check not requested (non-interactive or not root). Use --mount-ntfs with sudo to enable."
        fi
    fi
    if [ "$do_ntfs" = "no" ]; then
        echo "NTFS check skipped."
    elif [ "$IS_ROOT" -ne 1 ]; then
        note "Mounting NTFS requires root - re-run with: sudo ./collect-triage.sh --mount-ntfs"
    else
        for n in "${NTFS_PARTS[@]}"; do
            dev="/dev/$n"
            echo
            echo "---------------- $dev ----------------"
            existing="$(findmnt -n -o TARGET --source "$dev" 2>/dev/null | head -n1)"
            mp=""
            if [ -n "$existing" ]; then
                mp="$existing"
                echo "Already mounted at $existing (inspecting in place, directory listing only)."
            else
                mp="$(mktemp -d /tmp/cleryc-ntfs.XXXXXX)" || { note "Cannot create temp mount point"; continue; }
                MOUNT_POINTS+=("$mp")
                mounted=0
                # Prefer the in-kernel ntfs3 driver, read-only. Fall back to ntfs-3g read-only
                # with norecover so a dirty / Fast Startup hibernated volume is never replayed or written.
                if mount -t ntfs3 -o ro "$dev" "$mp" 2>/dev/null; then mounted=1; echo "Mounted read-only with ntfs3."
                elif have ntfs-3g && ntfs-3g -o ro,norecover "$dev" "$mp" 2>/dev/null; then mounted=1; echo "Mounted read-only with ntfs-3g (ro,norecover)."
                elif mount -t ntfs-3g -o ro,norecover "$dev" "$mp" 2>/dev/null; then mounted=1; echo "Mounted read-only with ntfs-3g (ro,norecover)."
                elif mount -o ro,noload "$dev" "$mp" 2>/dev/null; then mounted=1; echo "Mounted read-only (ro,noload)."
                elif mount -o ro "$dev" "$mp" 2>/dev/null; then
                    opts="$(findmnt -n -o OPTIONS --mountpoint "$mp" 2>/dev/null)"
                    if [[ ",$opts," == *,ro,* ]]; then mounted=1; echo "Mounted read-only."
                    else umount "$mp" 2>/dev/null || umount -l "$mp" 2>/dev/null; fi
                fi
                if [ "$mounted" -ne 1 ]; then
                    note "Could not mount $dev read-only (BitLocker? dirty volume? unsupported driver?)."
                    blkid "$dev" 2>/dev/null | sed 's/^/  /'
                    rmdir "$mp" 2>/dev/null
                    continue
                fi
                opts="$(findmnt -n -o OPTIONS --mountpoint "$mp" 2>/dev/null)"
                echo "Mount options: $opts"
                if [[ ",$opts," != *,ro,* ]]; then
                    note "Mount is not read-only - unmounting without inspecting."
                    umount "$mp" 2>/dev/null || umount -l "$mp" 2>/dev/null
                    continue
                fi
            fi

            # Case-insensitive path resolution (NTFS drivers differ in case handling)
            ci_path() {
                local base="$1"; shift
                local cur="$base" part found
                for part in "$@"; do
                    found="$(find "$cur" -mindepth 1 -maxdepth 1 -iname "$part" 2>/dev/null | head -n1)"
                    [ -n "$found" ] || return 1
                    cur="$found"
                done
                printf '%s' "$cur"
            }
            winroot="$(ci_path "$mp" Windows)"
            if [ -z "$winroot" ]; then
                echo "No Windows folder found on this partition (data/recovery volume?)."
                continue
            fi
            echo "Windows folder: ${winroot#$mp}"
            sw_hive="$(ci_path "$winroot" System32 config SOFTWARE)"
            if [ -n "$sw_hive" ]; then
                pv="$(strings -el "$sw_hive" 2>/dev/null | grep -m1 -E '^Windows (7|8|10|11|Vista)')"
                [ -n "$pv" ] && echo "Windows product (SOFTWARE hive): $pv"
            fi
            hib="$(ci_path "$mp" hiberfil.sys)"
            [ -n "$hib" ] && echo "hiberfil.sys present (Fast Startup/hibernation may leave the volume dirty)."

            echo "--- Minidumps ---"
            md="$(ci_path "$winroot" Minidump)"
            if [ -n "$md" ] && [ -d "$md" ]; then
                cnt="$(find "$md" -maxdepth 1 -type f -iname '*.dmp' 2>/dev/null | wc -l)"
                echo "Minidump files: $cnt"
                if [ "$cnt" -gt 0 ]; then
                    find "$md" -maxdepth 1 -type f -iname '*.dmp' -printf '%TY-%Tm-%Td %TH:%TM  %10s bytes  %f\n' 2>/dev/null | sort -r | head -n 20
                    latest="$(find "$md" -maxdepth 1 -type f -iname '*.dmp' -printf '%TY-%Tm-%Td\n' 2>/dev/null | sort -r | head -n1)"
                    flag CRIT "$cnt Windows minidump file(s) found on $dev (latest $latest)"
                fi
            else
                echo "No Windows/Minidump folder."
            fi
            memdmp="$(ci_path "$winroot" MEMORY.DMP)"
            if [ -n "$memdmp" ]; then
                echo "MEMORY.DMP: present  $(stat -c '%y' "$memdmp" 2>/dev/null | cut -c1-19)  $(stat -c '%s' "$memdmp" 2>/dev/null) bytes"
            else
                echo "MEMORY.DMP: not present"
            fi
            lkr="$(ci_path "$winroot" LiveKernelReports)"
            if [ -n "$lkr" ] && [ -d "$lkr" ]; then
                echo "LiveKernelReports dumps: $(find "$lkr" -type f -iname '*.dmp' 2>/dev/null | wc -l)"
            fi

            echo "--- Event logs (Windows/System32/winevt/Logs) - top 20 by size ---"
            ev="$(ci_path "$winroot" System32 winevt Logs)"
            if [ -n "$ev" ] && [ -d "$ev" ]; then
                printf '  %-19s  %12s  %s\n' "Modified" "Size (bytes)" "File"
                find "$ev" -maxdepth 1 -type f -iname '*.evtx' -printf '  %TY-%Tm-%Td %TH:%TM  %12s  %f\n' 2>/dev/null | sort -k3 -n -r | head -n 20
                echo "--- Event logs - 10 most recently modified ---"
                find "$ev" -maxdepth 1 -type f -iname '*.evtx' -printf '  %TY-%Tm-%Td %TH:%TM  %12s  %f\n' 2>/dev/null | sort -r | head -n 10
                echo "  (Copy System.evtx / Application.evtx to the USB for offline review if needed - never modify them in place.)"
            else
                echo "No winevt/Logs folder found."
            fi
        done
        # Unmount everything we mounted now (the EXIT trap also covers errors/interrupts)
        for mp in "${MOUNT_POINTS[@]:-}"; do
            [ -n "$mp" ] || continue
            if mountpoint -q "$mp" 2>/dev/null; then umount "$mp" 2>/dev/null || umount -l "$mp" 2>/dev/null; fi
            rmdir "$mp" 2>/dev/null
        done
        MOUNT_POINTS=()
        echo
        echo "NTFS check complete; temporary read-only mounts released."
    fi
fi

section "END OF REPORT"
}

# ------------------------------------------------------------ run & redact --
collect_body > "$TMP_REPORT.raw" 2>&1

{
    echo "CLERYC TRIAGE - PORTABLE USB TRIAGE REPORT (Linux / Live USB)"
    echo "Generated       : $(date '+%Y-%m-%d %H:%M:%S %Z')"
    echo "Host            : $HOST_NAME"
    echo "Distro          : $DISTRO ($LIVE_ENV)"
    echo "Kernel          : $(uname -r 2>/dev/null)"
    echo "Root            : $ROOT_TXT"
    echo "Redacted        : $REDACT_TXT"
    echo "Collector       : Cleryc Triage v$VERSION by Cleryc Labs (read-only on customer drives)"
    echo
    printf '%s\n' "$(printf '=%.0s' $(seq 1 78))"
    echo "  AUTO-FLAGS SUMMARY"
    printf '%s\n' "$(printf '=%.0s' $(seq 1 78))"
    if [ "${#FLAGS[@]}" -eq 0 ]; then
        echo "  [OK] No automatic warnings detected by collector checks"
    else
        printf '  %s\n' "${FLAGS[@]}"
    fi
    [ "$IS_ROOT" -ne 1 ] && echo "  [NOTE] Not run as root - SMART, dmidecode, dmesg and NTFS checks may be limited."
    cat "$TMP_REPORT.raw"
    echo "  Collection took $(( $(date +%s) - START_TS )) s"
} > "$TMP_REPORT"
rm -f "$TMP_REPORT.raw"

if [ "$REDACT" -eq 1 ]; then
    RED_TMP="$TMP_REPORT.red"
    if have python3; then
        REDACT_USERS="$(whoami 2>/dev/null) ${SUDO_USER:-} ${USER:-}" python3 - "$TMP_REPORT" > "$RED_TMP" <<'PY'
import os, re, sys
text = open(sys.argv[1], encoding='utf-8', errors='replace').read()

serials = set()
for m in re.finditer(r'(?im)^\s*Serial Number\s*:\s*(\S.*?)\s*$', text):
    serials.add(m.group(1).strip())
lines = text.splitlines()
for i, ln in enumerate(lines):
    if re.match(r'^NAME\s+MODEL\s+SERIAL\s+SIZE', ln):
        s_start = ln.index('SERIAL'); s_end = ln.index('SIZE')
        for row in lines[i+1:]:
            if not row.strip():
                break
            if len(row) > s_start:
                val = row[s_start:s_end].strip()
                if val:
                    serials.add(val)
generic = re.compile(r'^(to be filled|default string|system serial|none|not specified|0+|n/a|\(requires.*)$', re.I)
for s in sorted(serials, key=len, reverse=True):
    if len(s) >= 4 and not generic.match(s):
        text = text.replace(s, '[REDACTED-SERIAL]')
text = re.sub(r'(?im)^(\s*Serial Number\s*:\s*)(?!\[REDACTED)(\S.*)$', r'\1[REDACTED-SERIAL]', text)

text = re.sub(r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}', '[REDACTED-EMAIL]', text)

users = set(u for u in os.environ.get('REDACT_USERS', '').split() if u)
for m in re.finditer(r'(?i)[A-Z]:\\Users\\([^\\\s"\'/:]+)', text):
    users.add(m.group(1))
for m in re.finditer(r'/home/([^/\s"\':]+)', text):
    users.add(m.group(1))
skip = {'root', 'mint', 'ubuntu', 'public', 'default', 'live'}
for u in sorted(users, key=len, reverse=True):
    if len(u) < 3 or u.lower() in skip:
        continue
    text = re.sub(r'(?<![A-Za-z0-9_-])' + re.escape(u) + r'(?![A-Za-z0-9])', '[REDACTED-USER]', text, flags=re.I)

def ip_sub(m):
    ip = m.group(0)
    if ip.startswith('127.') or ip == '0.0.0.0' or ip.startswith('255.'):
        return ip
    parts = ip.split('.')
    try:
        a, b = int(parts[0]), int(parts[1])
    except ValueError:
        return ip
    private = a == 10 or (a == 192 and b == 168) or (a == 172 and 16 <= b <= 31) or (a == 169 and b == 254)
    return '[REDACTED-IP:%s]' % ('private' if private else 'public')

text = re.sub(r'\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b', ip_sub, text)
text = re.sub(r'\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b', '[REDACTED-MAC]', text)
sys.stdout.write(text)
PY
        if [ -s "$RED_TMP" ]; then mv "$RED_TMP" "$TMP_REPORT"; else rm -f "$RED_TMP"; fi
    else
        sed -E \
          -e 's/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/[REDACTED-EMAIL]/g' \
          -e 's/\b([0-9]{1,3}\.){3}[0-9]{1,3}\b/[REDACTED-IP]/g' \
          -e 's/\b([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b/[REDACTED-MAC]/g' \
          -e 's/(Serial Number[[:space:]]*:[[:space:]]*).*/\1[REDACTED-SERIAL]/I' \
          "$TMP_REPORT" > "$RED_TMP" && mv "$RED_TMP" "$TMP_REPORT"
    fi
fi

# Keep the report compact (~200 KB max)
MAXB=204800
if [ "$(stat -c %s "$TMP_REPORT")" -gt "$MAXB" ]; then
    head -c "$MAXB" "$TMP_REPORT" > "$TMP_REPORT.cut" && printf '\n[... report truncated at 200 KB ...]\n' >> "$TMP_REPORT.cut" && mv "$TMP_REPORT.cut" "$TMP_REPORT"
fi

OUT_DIR="$SCRIPT_DIR/reports"
if ! mkdir -p "$OUT_DIR" 2>/dev/null || [ ! -w "$OUT_DIR" ]; then
    OUT_DIR="/tmp/cleryc-triage-reports"
    mkdir -p "$OUT_DIR"
    echo "Script folder not writable - saving to $OUT_DIR instead." >&2
fi
HOST_SAFE="$(printf '%s' "$HOST_NAME" | tr -c 'A-Za-z0-9_-' '_' | sed 's/_*$//')"
[ -n "$HOST_SAFE" ] || HOST_SAFE="linux"
OUT_FILE="$OUT_DIR/triage-report-linux-${HOST_SAFE}-${STAMP}.txt"
cp "$TMP_REPORT" "$OUT_FILE"
chmod 644 "$OUT_FILE" 2>/dev/null

echo
echo "  ---------------- AUTO-FLAGS ----------------"
if [ "${#FLAGS[@]}" -eq 0 ]; then echo "  [OK] No automatic warnings detected by collector checks"; else printf '  %s\n' "${FLAGS[@]}"; fi
[ "$IS_ROOT" -ne 1 ] && echo "  [NOTE] Not run as root - re-run with sudo for SMART, dmidecode, dmesg and NTFS checks."
echo "  --------------------------------------------"
echo "  Report saved : $OUT_FILE"
echo "  File size    : $(( ( $(stat -c %s "$OUT_FILE") + 1023 ) / 1024 )) KB"
echo "  Elapsed      : $(( $(date +%s) - START_TS )) s"
echo "  Drop this .txt file into your analysis tool or AI assistant for root-cause analysis and ticket notes."
echo
exit 0

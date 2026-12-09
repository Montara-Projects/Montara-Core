#!/bin/sh
# One optional read-only probe, no installation, media, identifiers or paths.
# Run only by JM or with his authorization; no network, sudo or V1 scan.
set -eu
# Only sanitized markers leave the probe, including failures.
exec 2>/dev/null
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
LC_ALL=C
export LC_ALL
stop() { printf '%s\n' "MAC_PROBE=STOP $1"; exit 1; }
[ "$(/usr/bin/uname -s)" = Darwin ] || stop NOT_MACOS
[ "$(/usr/bin/id -u)" -ne 0 ] || stop ROOT
machine=$(/usr/bin/uname -m)
version=$(/usr/bin/sw_vers -productVersion)
case "$version" in ''|*[!0-9.]*) stop OS_VERSION;; esac
major=${version%%.*}
arm=$(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || printf 0)
translated=$(/usr/sbin/sysctl -n sysctl.proc_translated 2>/dev/null || printf 0)
printf 'MAC_OS=%s MACHINE=%s ARM64_HARDWARE=%s TRANSLATED=%s\n' "$version" "$machine" "$arm" "$translated"
[ "$machine" = arm64 ] && [ "$arm" = 1 ] && [ "$translated" = 0 ] || stop NATIVE_ARM64_REQUIRED
[ "$major" -ge 14 ] || stop MACOS14_REQUIRED
# Only intended V2 root and nearest existing parent; do not read V1 contents.
base="$HOME/Library/Application Support"
root="$base/MontaraV2Lab"
[ ! -L "$HOME" ] && [ ! -L "$HOME/Library" ] && [ ! -L "$base" ] && [ ! -L "$root" ] || stop SYMLINK
if [ -e "$root" ]; then
    [ -d "$root" ] || stop V2_ROOT_TYPE
    printf '%s\n' 'V2_ROOT=PRESENT_PRESERVE'
    target="$root"
else
    printf '%s\n' 'V2_ROOT=ABSENT'
    target="$base"
    [ -d "$target" ] || target="$HOME/Library"
    [ -d "$target" ] || target="$HOME"
fi
target=$(cd -P "$target" && pwd -P) || stop PARENT_PATH
[ "$(/usr/bin/stat -f %u "$target")" = "$(/usr/bin/id -u)" ] || stop PARENT_OWNER
device=$(/bin/df -Pk "$target" | /usr/bin/awk 'NR==2 {print $1}') || stop LOCAL_VOLUME_REQUIRED
case "$device" in /dev/disk*) ;; *) stop LOCAL_VOLUME_REQUIRED;; esac
fs=$(/usr/sbin/diskutil info -plist "$device" | /usr/bin/plutil -extract FilesystemType raw -o - - 2>/dev/null) || stop FS_UNKNOWN
[ "$fs" = apfs ] || stop APFS_REQUIRED
free=$(/bin/df -Pk "$target" | /usr/bin/awk 'NR==2 {printf "%.0f", $4*1024}')
case "$free" in ''|*[!0-9]*) stop FREE_UNKNOWN;; esac
printf 'FILESYSTEM=APFS FREE_BYTES=%s\n' "$free"
printf '%s\n' 'MAC_PROBE=PASS_READ_ONLY PROFILE_NOT_YET_ADMITTED INSTALL=0 AV=0'

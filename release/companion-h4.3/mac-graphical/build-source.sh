#!/bin/sh
# Compile only, for the native source gate. No seed, signature, installation,
# distribution or user machine. Do not deliver this bare binary.
set -eu
[ "$(/usr/bin/uname -m)" = arm64 ]
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
[ "$#" -eq 1 ]
[ ! -e "$1" ]
/usr/bin/xcrun swiftc -swift-version 5 -target arm64-apple-macos14.0 -O \
  "$here/Release.swift" "$here/Session.swift" "$here/App.swift" -o "$1"

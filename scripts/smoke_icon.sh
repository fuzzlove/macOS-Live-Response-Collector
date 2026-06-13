#!/bin/sh
set -eu

cd "$(dirname "$0")/.."

test -f resources/icon/icon.svg
test -f resources/icon/icon_1024.png
test -f resources/icon/MLRC.icns
test -f MLRC.app/Contents/Resources/MLRC.icns

if ! /usr/bin/plutil -p MLRC.app/Contents/Info.plist | /usr/bin/grep -q 'CFBundleIconFile'; then
  printf 'Missing CFBundleIconFile in MLRC.app/Contents/Info.plist\n' >&2
  exit 1
fi

printf 'Icon smoke check passed.\n'

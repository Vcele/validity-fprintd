#!/usr/bin/env bash
# Downloads Lenovo's Synaptics driver package and unpacks synaWudfBioUsb.dll into vendor/,
# where build.rs picks it up. Needs curl and innoextract.
set -euo pipefail

URL=https://download.lenovo.com/pccbbs/mobiles/nz3gf07w.exe
SHA512=a4a4e6058b1ea8ab721953d2cfd775a1e7bc589863d160e5ebbb90344858f147d695103677a8df0b2de0c95345df108bda97196245b067f45630038fb7c807cd

cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

curl -sSfLo "$tmp/driver.exe" "$URL"
echo "$SHA512  $tmp/driver.exe" | sha512sum -c --quiet
innoextract -s -d "$tmp/x" --include synaWudfBioUsb.dll "$tmp/driver.exe"
mkdir -p vendor
find "$tmp/x" -name synaWudfBioUsb.dll -exec cp {} vendor/ \;
echo "vendor/synaWudfBioUsb.dll ready"

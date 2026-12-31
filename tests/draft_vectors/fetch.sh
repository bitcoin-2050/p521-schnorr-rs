#!/bin/bash
# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# Downloads the vectors published with draft 6 of libp521 at a fixed commit, and refuses a file that
# is not the one expected: it then keeps the name <file>.part, which no test reads.
# Usage: fetch.sh <folder to fill>
set -euo pipefail

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    echo "usage: $0 <folder to fill>" >&2
    exit 1
fi
folder=$1
commit=88cba2909059b9b554085a8a4d6020663c1f728e
source=https://raw.githubusercontent.com/Roasbeef/libp521/$commit/testdata

# <SHA-256> <file>
files='843d1ecd6fe612e8a2e05821681770ff27685e0d33c079b9af6ec7164766b1a5 masked521/compact131/adaptor.txt
99d996e088c6f8bc9beb802811018085f40dfcebbe0c7ac1e1381799769ad64a masked521/compact131/preprocess.txt
6245e212013b3a77f1e3cb5c81f29e350d44fd0525cbf6c21cffc282f04ad01e masked521/compact131/session.txt
71705ccb600a90c4942a40a7cabb5529c030e85595e87cebc2f30aeca8f89410 masked521/compact131/shake256.txt
7bf87588eae5d6c2d332d9a68750780327c68f0ab486fccd28663e114208ec59 masked521/compact131/tweaked.txt
3c24bfab42fcdd8a68cb3ed1dd36c02630bcceea9ca4ec0abd378bbb51a1ddff masked521/adaptor.txt
16e57125d3bcd09df0aca4b0e9eed9e6aef3711012ec8a22a60861e8ebfcda40 masked521/hd.txt
610ef0a0ac00d37a94b7516cb51e4c09c13d81a97c5f971958057fb32a653005 masked521/preprocess.txt
89a854f882ef269f4f9cef0f2d8ccaad680ebd7e4de78dc845c0d361b260e179 masked521/session.txt
1a21bd2f41f3e7b5ef9bbd73d9cf408de51ce498748059ccc26d1727260a8ae9 masked521/shake256.txt
8d9a102276e1b8d1cfb841f383063e7912932fd4ddb9c7874630a6658fc543ff masked521/tweaked.txt'

sha256_of() {
    if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1
}

while read -r expected file; do
    mkdir -p "$folder/$(dirname "$file")"
    curl --fail --silent --show-error --location --max-filesize 65536 --output "$folder/$file.part" "$source/$file"
    received=$(sha256_of "$folder/$file.part")
    if [ "$received" != "$expected" ]; then
        echo "$file: SHA-256 $received, expected $expected" >&2
        exit 1
    fi
    mv "$folder/$file.part" "$folder/$file"
    echo "$file"
done <<< "$files"

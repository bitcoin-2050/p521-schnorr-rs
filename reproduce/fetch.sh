#!/bin/sh
# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# Downloads what the checks compare the library with, and refuses any other file: the signatures published with
# draft 6 of libp521, and RFC 9591, whose appendix has the vectors of FROST. They are not in this repository.
# Usage: reproduce/fetch.sh <folder>
set -eu

folder=${1:?usage: reproduce/fetch.sh <folder>}
address=https://www.rfc-editor.org/rfc/rfc9591.txt
expected_sha256=fd8366795c833348d552e6a4141e8bf413310940fd50af484283207716d1a6a7

sha256_of() {
    if command -v sha256sum > /dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1
}

mkdir -p "$folder"
"$(dirname "$0")/../tests/draft_vectors/fetch.sh" "$folder/draft-vectors"

curl --fail --silent --show-error --location --output "$folder/rfc9591.txt.part" "$address"
received=$(sha256_of "$folder/rfc9591.txt.part")
if [ "$received" != "$expected_sha256" ]; then
    echo "$address: SHA-256 $received, expected $expected_sha256" >&2
    exit 1
fi
mv "$folder/rfc9591.txt.part" "$folder/rfc9591.txt"

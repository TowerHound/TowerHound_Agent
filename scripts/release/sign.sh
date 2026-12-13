#!/bin/sh
# Sign a built release with the offline release key (OpenSSL 3 asks for the key's passphrase).
#
#   scripts/release/sign.sh dist/release/0.2.0 /secure/offline/path/rel-2026-a.pem rel-2026-a
#
# Writes manifest.sig (raw Ed25519 signature over "towerhound-release-v1\n" || manifest.json) and release.json
# (the envelope: what the API sends in heartbeats and what the installer reads), then verifies release.json with
# the keys embedded in this checkout and checks the binaries against it.
set -eu
dir=${1:?usage: sign.sh RELEASE_DIR KEY.pem KEY_ID}
key=${2:?usage: sign.sh RELEASE_DIR KEY.pem KEY_ID}
id=${3:?usage: sign.sh RELEASE_DIR KEY.pem KEY_ID}
cd "$(dirname "$0")/../.."
msg=$(mktemp)
trap 'rm -f "$msg"' EXIT
{
	printf 'towerhound-release-v1\n'
	cat "$dir/manifest.json"
} >"$msg"
openssl pkeyutl -sign -inkey "$key" -rawin -in "$msg" -out "$dir/manifest.sig"
go run ./cmd/towerhound-release seal -manifest "$dir/manifest.json" -sig "$dir/manifest.sig" -key-id "$id" -out "$dir/release.json"
go run ./cmd/towerhound-release verify -dir "$dir" "$dir/release.json"
echo "signed: $dir/release.json"

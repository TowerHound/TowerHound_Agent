#!/bin/sh
# Release a Composer version for the package previews, with the offline release key (OpenSSL 3 asks for its passphrase).
#
#   scripts/release/composer.sh 2.11.4 /secure/offline/path/rel-2026-a.pem rel-2026-a
#
# Downloads the version from getcomposer.org, checks the signature of the Composer project with the key next to this script
# and that the file is the version asked for, and writes to
# dist/composer/<version>/: composer.phar, to be published as https://get.towerhound.com/composer/<version>/composer.phar,
# and composer.json, the signed record (Ed25519 over "towerhound-composer-release-v1\n" || record), which the API hands out.
set -eu
version=${1:?usage: composer.sh VERSION KEY.pem KEY_ID}
key=${2:?usage: composer.sh VERSION KEY.pem KEY_ID}
id=${3:?usage: composer.sh VERSION KEY.pem KEY_ID}
cd "$(dirname "$0")/../.."
dir="dist/composer/$version"
mkdir -p "$dir"
curl -fsS --proto '=https' -o "$dir/composer.phar" "https://getcomposer.org/download/$version/composer.phar"
msg=$(mktemp)
trap 'rm -f "$msg"' EXIT
# A digest from the same site would prove nothing. The key is the one for tagged versions, from
# https://composer.github.io/pubkeys.html and the same in github.com/composer/getcomposer.org (web/installer).
curl -fsS --proto '=https' "https://getcomposer.org/download/$version/composer.phar.sig" | sed -n 's/.*"sha384": *"\([^"]*\)".*/\1/p' | sed 's#\\/#/#g' | openssl base64 -d -A >"$msg"
openssl dgst -sha384 -verify scripts/release/composer-tags.pub -signature "$msg" "$dir/composer.phar" >/dev/null ||
	{ rm -f "$dir/composer.phar"; echo "the download is not signed by the Composer project" >&2; exit 1; }
go run ./cmd/towerhound-release composer -version "$version" -out "$dir/record.json" "$dir/composer.phar" ||
	{ rm -f "$dir/composer.phar"; exit 1; }
{
	printf 'towerhound-composer-release-v1\n'
	cat "$dir/record.json"
} >"$msg"
openssl pkeyutl -sign -inkey "$key" -rawin -in "$msg" -out "$dir/record.sig"
go run ./cmd/towerhound-release composer-seal -record "$dir/record.json" -sig "$dir/record.sig" -key-id "$id" -out "$dir/composer.json"
echo "signed: $dir/composer.json"

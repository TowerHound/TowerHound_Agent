#!/bin/sh
# Release a Composer version for the package previews, with the offline release key (OpenSSL 3 asks for its passphrase).
#
#   scripts/release/composer.sh 2.11.4 /secure/offline/path/rel-2026-a.pem rel-2026-a
#
# Downloads the version from getcomposer.org, compares it with the published SHA-256, and writes to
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
want=$(curl -fsS --proto '=https' "https://getcomposer.org/download/$version/composer.phar.sha256")
[ "$(sha256sum "$dir/composer.phar" | cut -d' ' -f1)" = "${want%% *}" ] || { echo "the download does not match its published SHA-256" >&2; exit 1; }
msg=$(mktemp)
trap 'rm -f "$msg"' EXIT
go run ./cmd/towerhound-release composer -version "$version" -out "$dir/record.json" "$dir/composer.phar"
{
	printf 'towerhound-composer-release-v1\n'
	cat "$dir/record.json"
} >"$msg"
openssl pkeyutl -sign -inkey "$key" -rawin -in "$msg" -out "$dir/record.sig"
go run ./cmd/towerhound-release composer-seal -record "$dir/record.json" -sig "$dir/record.sig" -key-id "$id" -out "$dir/composer.json"
echo "signed: $dir/composer.json"

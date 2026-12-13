#!/bin/sh
# Generate a release signing key (Ed25519, PKCS#8 encrypted with a passphrase; OpenSSL 3).
#
#   scripts/release/keygen.sh rel-2026-a /secure/offline/path/rel-2026-a.pem
#
# Run on an offline or trusted machine. The private key never goes into this repository, CI or a server; keep an
# offline backup together with the passphrase. The printed public key goes into internal/trust/keys_prod.go
# (releaseKeys) and scripts/install.sh (RELEASE_KEYS). Generate a primary and a backup key the same way.
set -eu
id=${1:?usage: keygen.sh KEY_ID OUT.pem}
out=${2:?usage: keygen.sh KEY_ID OUT.pem}
case "$id" in rel-*) ;; *) echo "key IDs start with rel-" >&2; exit 2 ;; esac
[ ! -e "$out" ] || { echo "$out exists" >&2; exit 1; }
openssl version | grep -q '^OpenSSL [3-9]' || { echo "OpenSSL 3 is required" >&2; exit 1; }
umask 077
openssl genpkey -algorithm ed25519 -aes-256-cbc -out "$out"
pub=$(openssl pkey -in "$out" -pubout -outform DER | tail -c 32 | base64)
cat <<MSG

Private key: $out (encrypted; keep it offline with a backup)
Public key:  $id = $pub

internal/trust/keys_prod.go, releaseKeys:
	"$id": "$pub",
scripts/install.sh, RELEASE_KEYS (space-separated):
	$id=$pub
MSG

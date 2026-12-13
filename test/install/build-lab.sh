#!/usr/bin/env bash
# Builds the /work directory for test/install/run.sh: the mock API, dev-tagged agent releases 0.9.0 and 0.9.1 signed
# with the public test release key (agent protocol test vectors), a broken 0.9.2 and tampered envelopes.
# Usage: test/install/build-lab.sh OUT_DIR   (needs the scanner engine bundle: scripts/fetch-engine.sh)
set -euo pipefail
out=$(realpath -m "${1:?usage: build-lab.sh OUT_DIR}")
cd "$(dirname "$0")/../.."
base=https://127.0.0.1:8443
seed=404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f # keys.release.seed_hex (public test key)
pub=JUO5L/EJVRFHatyDadtt3JM2ZaEZeN2hQE7hBmypVZ0=
rm -rf "$out" && mkdir -p "$out/bin" "$out/www/agent" "$out/releases"
CGO_ENABLED=0 go build -o "$out/bin/" ./cmd/towerhound-mockapi
go build -o "$out/tools/" ./cmd/towerhound-release
rel="$out/tools/towerhound-release"

release() { # release VERSION: manifest + release.json for the binary already in www/agent/VERSION
	local v=$1 d="$out/www/agent/$1"
	"$rel" manifest -version "$v" -base-url "$base" -out "$d/manifest.json" "$d/towerhound-agent-linux-amd64"
	"$rel" sign-test -manifest "$d/manifest.json" -seed-hex "$seed" -key-id rel-test-1 -out "$d/release.json"
	"$rel" verify -key "rel-test-1=$pub" -dir "$d" "$d/release.json"
}
for v in 0.9.0 0.9.1; do
	mkdir -p "$out/www/agent/$v"
	CGO_ENABLED=0 go build -tags "dev engine" -trimpath -ldflags "-s -w -X github.com/TowerHound/TowerHound_Agent/internal/version.Version=$v" \
		-o "$out/www/agent/$v/towerhound-agent-linux-amd64" ./cmd/towerhound-agent
	release "$v"
done
# 0.9.2 runs `version` correctly (so it passes the pre-install check) but never sends a heartbeat.
mkdir -p "$out/www/agent/0.9.2"
printf '#!/bin/sh\nif [ "$1" = version ]; then echo "towerhound-agent/0.9.2 (linux; amd64)"; exit 0; fi\nexec sleep 100000\n' \
	>"$out/www/agent/0.9.2/towerhound-agent-linux-amd64"
release 0.9.2

cp "$out/www/agent/0.9.0/release.json" "$out/www/agent/stable.json"
cp "$out/www/agent/0.9.1/release.json" "$out/releases/0.9.1.json"
cp "$out/www/agent/0.9.2/release.json" "$out/releases/0.9.2.json"
# Tampered copies: the signed manifest bytes changed after signing (channel "stable" -> "stablf").
tamper() {
	local m
	m=$(sed -n 's/.*"manifest":"\([^"]*\)".*/\1/p' "$1" | base64 -d | sed 's/"channel":"stable"/"channel":"stablf"/' | base64 -w0)
	sed "s|\"manifest\":\"[^\"]*\"|\"manifest\":\"$m\"|" "$1" >"$2"
}
tamper "$out/www/agent/0.9.0/release.json" "$out/releases/tampered-0.9.0.json"
tamper "$out/www/agent/0.9.2/release.json" "$out/releases/tampered-0.9.2.json"
! "$rel" verify -key "rel-test-1=$pub" "$out/releases/tampered-0.9.2.json" 2>/dev/null || { echo "tampered copy still verifies"; exit 1; }

sed "s|^RELEASE_KEYS=\"[^\"]*\"|RELEASE_KEYS=\"rel-test-1=$pub\"|" scripts/install.sh >"$out/www/install.sh"
grep -q '^RELEASE_KEYS="rel-test-1=' "$out/www/install.sh"
echo "lab ready in $out"

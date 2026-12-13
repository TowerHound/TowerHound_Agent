#!/bin/sh
# Build the release binaries and the unsigned manifest.
#
#   scripts/release/build.sh 0.2.0 [stable|beta] [min_from_version]
#
# Output: dist/release/<version>/towerhound-agent-linux-{amd64,arm64} and manifest.json. The binaries embed the
# scanner engine bundle (-tags engine) and the production keys; builds are reproducible (-trimpath, same Go version).
# Sign afterwards with scripts/release/sign.sh.
set -eu
version=${1:?usage: build.sh VERSION [CHANNEL] [MIN_FROM]}
channel=${2:-stable}
min_from=${3:-0.0.0}
cd "$(dirname "$0")/../.."
if [ -n "$(git status --porcelain)" ]; then
	echo "working tree is not clean; release from a committed state" >&2
	exit 1
fi
if ! grep -q '"rel-' internal/trust/keys_prod.go; then
	echo "internal/trust/keys_prod.go has no release keys: a release built now could never self-update again" >&2
	exit 1
fi
scripts/fetch-engine.sh
out="dist/release/$version"
rm -rf "$out"
mkdir -p "$out"
for arch in amd64 arm64; do
	CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -tags engine -trimpath \
		-ldflags "-s -w -X github.com/TowerHound/TowerHound_Agent/internal/version.Version=$version" \
		-o "$out/towerhound-agent-linux-$arch" ./cmd/towerhound-agent
done
go run ./cmd/towerhound-release manifest -version "$version" -channel "$channel" -min-from "$min_from" \
	-out "$out/manifest.json" "$out"/towerhound-agent-linux-*
(cd "$out" && sha256sum towerhound-agent-linux-* >SHA256SUMS)
echo "built $out (commit $(git rev-parse --short HEAD)); next: scripts/release/sign.sh $out KEY.pem KEY_ID"

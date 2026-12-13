#!/usr/bin/env bash
#
# Fetches the scanner engine bundle pinned in internal/engine/engine.lock for a release build:
#   scripts/fetch-engine.sh && go build -tags engine ./cmd/towerhound-agent
# ENGINE_BUNDLE_FILE=path uses a local copy instead of downloading; ENGINE_BUNDLE_BASE_URL overrides the location.
# The bundle must match the pinned SHA-256 either way.

set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
lock="$root/internal/engine/engine.lock"
name=$(sed -n 's/^name=//p' "$lock")
sha=$(sed -n 's/^sha256=//p' "$lock")
dest="$root/internal/engine/bundle.tar.gz"
base=${ENGINE_BUNDLE_BASE_URL:-https://get.towerhound.com/engine}

if [ -n "${ENGINE_BUNDLE_FILE:-}" ]; then
	cp "$ENGINE_BUNDLE_FILE" "$dest.tmp"
else
	curl -fsSL --retry 3 -o "$dest.tmp" "$base/$name"
fi
if ! echo "$sha  $dest.tmp" | sha256sum -c --quiet -; then
	rm -f "$dest.tmp"
	echo "fetch-engine: $name does not match the pinned SHA-256 $sha" >&2
	exit 1
fi
mv "$dest.tmp" "$dest"
echo "fetch-engine: $name ($sha) -> internal/engine/bundle.tar.gz"

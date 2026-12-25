#!/usr/bin/env bash
# Writes the checksums of the PHP files in system/ of every CodeIgniter 3 release, taken from the tags of the official
# repository:
#
#   scripts/ci3-checksums.sh > internal/apps/ci3_system.txt
#
# Format: the path below system/, then one indented line per different content: the first 32 hex digits of its SHA-256
# and the releases that have it. The official files have no carriage returns; the agent removes them before it compares.
set -euo pipefail

repo=https://github.com/bcit-ci/CodeIgniter.git
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export LC_ALL=C

git init -q "$work/repo"
git -C "$work/repo" fetch -q --depth 1 "$repo" 'refs/tags/3.*:refs/tags/3.*'
git -C "$work/repo" tag | grep -E '^3\.[0-9]+\.[0-9]+$' | sort -V | while read -r tag; do
	mkdir "$work/$tag"
	git -C "$work/repo" archive "$tag" system | tar -x -C "$work/$tag"
	cd "$work/$tag/system"
	if grep -rlq --include='*.php' $'\r' .; then echo "$tag: carriage returns" >&2; exit 1; fi
	find . -type f -name '*.php' -printf '%P\0' | xargs -0 sha256sum | sed -E "s|^(.{32})\S+  (.*)|\2 \1 $tag|"
done | sort -k1,1 -k3,3V | awk '
	function flush(  i) { for (i = 1; i <= n; i++) print " " order[i] versions[order[i]]; delete versions; n = 0 }
	$1 != file { flush(); file = $1; print file }
	{ if (!($2 in versions)) order[++n] = $2; versions[$2] = versions[$2] " " $3 }
	END { flush() }'

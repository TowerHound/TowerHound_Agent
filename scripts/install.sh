#!/bin/sh
# TowerHound agent installer.
#
#   curl -fsSL https://get.towerhound.com | sudo sh -s -- --token th_enr_...
#   curl -fsSL https://get.towerhound.com | sh -s -- --token th_enr_...        (no root: user mode)
#
# Downloads the signed release description, verifies its Ed25519 signature with the release keys below (the same
# keys the agent binary trusts for self-update), downloads the agent binary for this machine, checks its size and
# SHA-256 against the signed description, then installs /usr/local/bin/towerhound-agent and its systemd unit,
# sets up the scanner engine, enrolls the server with the panel token and starts the service.
#
# Run as a regular user (shared hosting without root or sudo), it installs in user mode instead: everything goes under
# ~/.towerhound, a crontab entry replaces the systemd unit and only that user's home directory is scanned.
#
# Nothing is installed if any check fails. Run with --help for the options; the source of this script is
# https://github.com/TowerHound/TowerHound_Agent/blob/main/scripts/install.sh
#
# Everything is inside main(), called on the last line, so a truncated download runs nothing.

# Release public keys: "key_id=base64" pairs separated by spaces. Keep in sync with internal/trust/keys_prod.go.
RELEASE_KEYS="rel-2026-a=9HwbaqNcGdNzUrAl3hZceuYTV1m00UGcvWuX7HvG4VY= rel-2026-b=Bu6fHno9AxEFhUKxDww3Xz5zSLscf0cwGUGCAYApGVI="

BASE_URL="https://get.towerhound.com"
BIN="/usr/local/bin/towerhound-agent"
SIGNED_PREFIX="towerhound-release-v1"

usage() {
	cat <<'EOF'
TowerHound agent installer

Install and connect this server (the token comes from the panel: Servers > Add server):
  curl -fsSL https://get.towerhound.com | sudo sh -s -- --token th_enr_...

Without root or sudo (shared hosting), run it as the hosting account; the agent is installed in user mode:
  curl -fsSL https://get.towerhound.com | sh -s -- --token th_enr_...
  Everything goes under ~/.towerhound, the agent is started from the account's crontab and only this account's
  home directory is scanned.

Options:
  --token TOKEN      Enrollment token from the panel (single use, valid for 1 hour)
  --reinstall        Enroll again even if this server is already enrolled (replaces its identity)
  --channel NAME     Release channel: stable (default) or beta
  --version X.Y.Z    Install this exact version instead of the channel's current release
  --proxy URL        HTTPS proxy for downloads and for the agent (written to agent.toml)
  --api-url URL      Agent API address (default https://api.towerhound.com/agent/v1)
  --base-url URL     Download host (default https://get.towerhound.com)
  --check            Only download and verify the release; install nothing (root not needed)
  --uninstall        Remove the server from the panel and delete the agent, its unit (or crontab entry) and its files
                     (the scanner engine too, if the agent installed it)
  --keep-scanner     With --uninstall: keep the scanner engine
  -h, --help         Show this help

Requirements: Linux (amd64 or arm64) with systemd (as root) or the crontab command (user mode), curl or wget,
and OpenSSL 3 or python3 with the cryptography module for the signature check.
EOF
}

say() { printf '%s\n' "towerhound: $*"; }
warn() { printf '%s\n' "towerhound: warning: $*" >&2; }
die() {
	printf '%s\n' "towerhound: error: $*" >&2
	exit 1
}

has() { command -v "$1" >/dev/null 2>&1; }

# fetch URL FILE
fetch() {
	if has curl; then
		curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 20 -o "$2" "$1"
	elif has wget; then
		wget -q --https-only -O "$2" "$1"
	else
		die "curl or wget is required"
	fi
}

# json_str FILE KEY: value of a top-level string field in the compact JSON written by the release tooling.
json_str() {
	sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p" "$1" | head -n 1
}

platform() {
	[ "$(uname -s)" = "Linux" ] || die "the TowerHound agent runs on Linux only"
	case "$(uname -m)" in
	x86_64 | amd64) echo "linux-amd64" ;;
	aarch64 | arm64) echo "linux-arm64" ;;
	*) die "unsupported CPU architecture $(uname -m) (amd64 and arm64 are supported)" ;;
	esac
}

sha256_of() {
	if has sha256sum; then
		sha256sum "$1" | cut -d ' ' -f 1
	elif has openssl; then
		openssl dgst -sha256 -r "$1" | cut -d ' ' -f 1
	else
		die "sha256sum or openssl is required"
	fi
}

python_with_cryptography() {
	for py in python3 /usr/libexec/platform-python; do
		if has "$py" && "$py" -c 'from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey' >/dev/null 2>&1; then
			echo "$py"
			return 0
		fi
	done
	return 1
}

# ed25519_verify PUB_B64 MESSAGE_FILE SIG_FILE
ed25519_verify() {
	if has openssl && openssl version 2>/dev/null | grep -Eq '^OpenSSL ([3-9]|[1-9][0-9])\.'; then
		# An Ed25519 SubjectPublicKeyInfo is a fixed 12-byte prefix (base64 MCowBQYDK2VwAyEA) plus the 32-byte key.
		printf '%s\n' "-----BEGIN PUBLIC KEY-----" "MCowBQYDK2VwAyEA$1" "-----END PUBLIC KEY-----" >"$WORK/release-key.pem"
		openssl pkeyutl -verify -pubin -inkey "$WORK/release-key.pem" -rawin -in "$2" -sigfile "$3" >/dev/null 2>&1
		return
	fi
	if py=$(python_with_cryptography); then
		"$py" - "$1" "$2" "$3" <<'PY' >/dev/null 2>&1
import base64, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
key = Ed25519PublicKey.from_public_bytes(base64.b64decode(sys.argv[1]))
with open(sys.argv[2], "rb") as m, open(sys.argv[3], "rb") as s:
    key.verify(s.read(), m.read())
PY
		return
	fi
	die "cannot check the release signature: install OpenSSL 3, or python3 with the cryptography module
  (for example: dnf install python3-cryptography, or apt-get install python3-cryptography), then run again"
}

# verify_release ENVELOPE_FILE: checks the signature and writes the manifest to $WORK/manifest.json.
verify_release() {
	[ -n "$RELEASE_KEYS" ] || die "this installer has no release keys; download it again from $BASE_URL"
	key_id=$(json_str "$1" key_id)
	manifest_b64=$(json_str "$1" manifest)
	sig_b64=$(json_str "$1" manifest_sig)
	case "$key_id" in "" | *[!A-Za-z0-9._-]*) die "release description is malformed (key_id)" ;; esac
	case "$manifest_b64" in "" | *[!A-Za-z0-9+/=]*) die "release description is malformed (manifest)" ;; esac
	case "$sig_b64" in "" | *[!A-Za-z0-9+/=]*) die "release description is malformed (manifest_sig)" ;; esac
	pub=""
	for pair in $RELEASE_KEYS; do
		if [ "${pair%%=*}" = "$key_id" ]; then
			pub=${pair#*=}
		fi
	done
	[ -n "$pub" ] || die "the release is signed with key \"$key_id\", which this installer does not trust"
	printf '%s' "$manifest_b64" | base64 -d >"$WORK/manifest.json" 2>/dev/null || die "release manifest is not valid base64"
	printf '%s' "$sig_b64" | base64 -d >"$WORK/manifest.sig" 2>/dev/null || die "release signature is not valid base64"
	[ "$(wc -c <"$WORK/manifest.sig" | tr -d ' ')" = 64 ] || die "release signature is malformed"
	{
		printf '%s\n' "$SIGNED_PREFIX"
		cat "$WORK/manifest.json"
	} >"$WORK/signed-message"
	ed25519_verify "$pub" "$WORK/signed-message" "$WORK/manifest.sig" ||
		die "the release signature does not verify: the download was altered or is not an official release. Nothing was installed."
	say "release signature verified (key $key_id)"
}

# download_agent PLATFORM: fetch the binary named in the verified manifest to $WORK/towerhound-agent.
download_agent() {
	m="$WORK/manifest.json"
	grep -q '"v":1,"product":"towerhound-agent",' "$m" || die "the signed manifest is not a towerhound-agent release"
	VERSION_FOUND=$(json_str "$m" version)
	art=$(sed -n "s/.*\"$1\":{\"url\":\"\\(https:\\/\\/[^\"]*\\)\",\"sha256\":\"\\([0-9a-f]\\{64\\}\\)\",\"size\":\\([0-9][0-9]*\\)}.*/\\1 \\2 \\3/p" "$m")
	[ -n "$art" ] || die "release $VERSION_FOUND has no build for $1"
	set -- $art
	url=$1 want_sha=$2 want_size=$3
	if [ -n "$WANT_VERSION" ] && [ "$VERSION_FOUND" != "$WANT_VERSION" ]; then
		die "asked for version $WANT_VERSION but the signed manifest is for $VERSION_FOUND"
	fi
	say "downloading towerhound-agent $VERSION_FOUND"
	fetch "$url" "$WORK/towerhound-agent" || die "download failed: $url"
	size=$(wc -c <"$WORK/towerhound-agent" | tr -d ' ')
	[ "$size" = "$want_size" ] || die "downloaded file has $size bytes, the signed manifest says $want_size. Nothing was installed."
	sha=$(sha256_of "$WORK/towerhound-agent")
	[ "$sha" = "$want_sha" ] || die "downloaded file does not match the signed SHA-256. Nothing was installed."
	chmod 0755 "$WORK/towerhound-agent"
	out=$("$WORK/towerhound-agent" version </dev/null 2>/dev/null) || die "the downloaded agent does not run on this machine"
	case "$out" in
	"towerhound-agent/$VERSION_FOUND "*) ;;
	*) die "the downloaded agent reports \"$out\", expected version $VERSION_FOUND" ;;
	esac
	say "binary verified (sha256 $sha)"
}

install_binary() {
	mkdir -p "$(dirname "$BIN")"
	cp "$WORK/towerhound-agent" "$BIN.new.$$"
	chmod 0755 "$BIN.new.$$"
	if [ -f "$BIN" ]; then
		if cmp -s "$BIN" "$BIN.new.$$"; then
			rm -f "$BIN.new.$$"
			say "$BIN is already this version"
			return
		fi
		ln -f "$BIN" "$BIN.prev"
	fi
	mv -f "$BIN.new.$$" "$BIN"
	say "installed $BIN"
}

# can_exec DIR: true if a program written to DIR can be run (fails on noexec mounts).
can_exec() {
	printf '#!/bin/sh\nexit 0\n' >"$1/.exec-check" 2>/dev/null && chmod 0700 "$1/.exec-check" && "$1/.exec-check" 2>/dev/null
}

# make_work prints a new private temporary directory the downloaded binary can be run from. /tmp is often mounted
# noexec (CageFS shared hosting, cPanel "secure /tmp"), so it falls back to the agent's own bin directory, then HOME.
make_work() {
	if d=$(mktemp -d 2>/dev/null || mktemp -d -t towerhound 2>/dev/null); then
		if can_exec "$d"; then
			echo "$d"
			return 0
		fi
		rm -rf "$d"
	fi
	for base in "$(dirname "$BIN")" "${HOME:-}"; do
		case "$base" in /*) ;; *) continue ;; esac
		[ -d "$base" ] || mkdir -p "$base" 2>/dev/null || continue
		d=$(mktemp -d "$base/.towerhound-install.XXXXXX" 2>/dev/null) || continue
		if can_exec "$d"; then
			echo "$d"
			return 0
		fi
		rm -rf "$d"
	done
	return 1
}

enrolled() {
	"$BIN" status --json </dev/null 2>/dev/null | grep -q '"enrolled": true'
}

# revoked: the server was removed from the panel; its identity no longer works and it must enroll again.
revoked() {
	"$BIN" status --json </dev/null 2>/dev/null | grep -q '"revoked":'
}

heartbeat_at() {
	at=$("$BIN" status --json </dev/null 2>/dev/null | sed -n 's/.*"last_heartbeat_at": *\([0-9][0-9]*\).*/\1/p' | head -n 1)
	echo "${at:-0}"
}

# wait_for_heartbeat SINCE: waits for a heartbeat newer than SINCE (the value before the service was restarted).
wait_for_heartbeat() {
	i=0
	while [ $i -lt 30 ]; do
		if [ "$(heartbeat_at)" -gt "$1" ]; then
			return 0
		fi
		sleep 2
		i=$((i + 1))
	done
	return 1
}

do_uninstall() {
	if [ -x "$BIN" ]; then
		log=$(mktemp)
		set -- uninstall --yes
		[ -z "$KEEP_SCANNER" ] || set -- "$@" --keep-scanner
		if ! "$BIN" "$@" </dev/null 2>"$log"; then
			tail -n 40 "$log" >&2
			rm -f "$log"
			die "uninstall failed (see the messages above)"
		fi
		rm -f "$log"
	elif [ -n "$USER_MODE" ]; then
		warn "$BIN not found; removing leftovers only"
		# Only rewrite the crontab if it could be read: a failed read must not drop the account's own entries.
		if cur=$(crontab -l 2>/dev/null) && printf '%s\n' "$cur" | grep -q '^# BEGIN towerhound-agent'; then
			printf '%s\n' "$cur" | sed '/^# BEGIN towerhound-agent/,/^# END towerhound-agent/d' | crontab - || warn "cannot remove the crontab entry"
		fi
	else
		warn "$BIN not found; removing leftovers only"
		systemctl disable --now towerhound-agent.service </dev/null >/dev/null 2>&1 || true
		rm -f /etc/systemd/system/towerhound-agent.service
		rm -rf /etc/systemd/system/towerhound-agent.service.d
		systemctl daemon-reload </dev/null >/dev/null 2>&1 || true
	fi
	rm -f "$BIN" "$BIN.prev" "$BIN.new"
	say "TowerHound agent removed"
}

main() {
	set -eu
	umask 022
	TOKEN="" REINSTALL="" CHANNEL="stable" WANT_VERSION="" PROXY="" API_URL="" CHECK="" UNINSTALL="" KEEP_SCANNER="" USER_MODE=""
	while [ $# -gt 0 ]; do
		case "$1" in
		--token) TOKEN=${2:?--token needs a value}; shift ;;
		--token=*) TOKEN=${1#*=} ;;
		--reinstall) REINSTALL=1 ;;
		--channel) CHANNEL=${2:?--channel needs a value}; shift ;;
		--channel=*) CHANNEL=${1#*=} ;;
		--version) WANT_VERSION=${2:?--version needs a value}; shift ;;
		--version=*) WANT_VERSION=${1#*=} ;;
		--proxy) PROXY=${2:?--proxy needs a value}; shift ;;
		--proxy=*) PROXY=${1#*=} ;;
		--api-url) API_URL=${2:?--api-url needs a value}; shift ;;
		--api-url=*) API_URL=${1#*=} ;;
		--base-url) BASE_URL=${2:?--base-url needs a value}; shift ;;
		--base-url=*) BASE_URL=${1#*=} ;;
		--check) CHECK=1 ;;
		--uninstall) UNINSTALL=1 ;;
		--keep-scanner) KEEP_SCANNER=1 ;;
		-h | --help) usage; exit 0 ;;
		*) usage >&2; die "unknown option: $1" ;;
		esac
		shift
	done
	case "$CHANNEL" in stable | beta) ;; *) die "--channel must be stable or beta" ;; esac
	case "$WANT_VERSION" in "" | [0-9]*.[0-9]*.[0-9]*) ;; *) die "--version must look like 1.2.3" ;; esac
	case "$WANT_VERSION" in *[!A-Za-z0-9.+-]*) die "--version must look like 1.2.3" ;; esac
	case "$BASE_URL" in https://*) BASE_URL=${BASE_URL%/} ;; *) die "--base-url must start with https://" ;; esac
	case "$TOKEN" in "" | th_enr_*) ;; *) die "the token must start with th_enr_ (copy it from the panel)" ;; esac
	if [ -n "$PROXY" ]; then
		export https_proxy="$PROXY" HTTPS_PROXY="$PROXY"
	fi

	if [ -z "$CHECK" ]; then
		if [ "$(id -u)" = 0 ]; then
			[ -d /run/systemd/system ] || die "systemd is not running on this machine; the agent needs it as root (run this command as a regular user to install in user mode instead)"
		else
			USER_MODE=1
			[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die "HOME is not set; cannot install in user mode"
			case "$HOME" in
			/*[!A-Za-z0-9._/-]* | [!/]*) die "user mode needs a home directory path with letters, digits, . _ - / only (it goes into the crontab): $HOME" ;;
			esac
			has crontab || die "not running as root and the crontab command is not available: run as root (sudo sh -s -- ...), or ask the hosting provider to enable cron jobs for this account"
			BIN="$HOME/.towerhound/bin/towerhound-agent"
			[ -n "$UNINSTALL" ] || say "not running as root: installing in user mode for $(id -un) (files under ~/.towerhound, started from the crontab, scans this account's home directory only)"
		fi
	fi
	if [ -n "$UNINSTALL" ]; then
		do_uninstall
		return
	fi

	plat=$(platform)
	WORK=$(make_work) || die "cannot create a temporary directory that can run programs (/tmp is mounted noexec and $(dirname "$BIN") is not writable); set TMPDIR to such a directory and run again"
	trap 'rm -rf "$WORK"' EXIT
	trap 'exit 1' INT TERM
	has base64 || die "base64 is required"

	if [ -n "$WANT_VERSION" ]; then
		rel_url="$BASE_URL/agent/$WANT_VERSION/release.json"
	else
		rel_url="$BASE_URL/agent/$CHANNEL.json"
	fi
	fetch "$rel_url" "$WORK/release.json" || die "cannot download the release description: $rel_url"
	verify_release "$WORK/release.json"
	download_agent "$plat"
	if [ -n "$CHECK" ]; then
		say "check passed: towerhound-agent $VERSION_FOUND for $plat is signed and intact (nothing installed)"
		return
	fi

	install_binary
	if ! "$BIN" service install </dev/null >"$WORK/service.log" 2>&1; then
		cat "$WORK/service.log" >&2
		if [ -n "$USER_MODE" ]; then
			die "cannot write the crontab entry"
		fi
		die "cannot write the systemd unit"
	fi
	say "setting up the scanner engine (this can take a minute)"
	# The engine's own progress output goes to a log; it is shown only if the setup fails. Only the one-line
	# summary (version and action) is printed.
	if ! "$BIN" scanner ensure </dev/null >"$WORK/scanner.out" 2>"$WORK/scanner.log"; then
		tail -n 40 "$WORK/scanner.log" >&2
		die "scanner engine setup failed (see the messages above); fix it and run this command again"
	fi
	sed -n '1s/^/  /p' "$WORK/scanner.out"

	if [ -n "$TOKEN" ]; then
		if enrolled && ! revoked && [ -z "$REINSTALL" ]; then
			warn "this server is already enrolled; the token was not used (add --reinstall to enroll it again)"
		else
			set -- enroll --token "$TOKEN"
			# A server removed from the panel enrolls again with the new token without needing --reinstall.
			if [ -n "$REINSTALL" ] || revoked; then
				set -- "$@" --reinstall
			fi
			[ -z "$API_URL" ] || set -- "$@" --api-url "$API_URL"
			[ -z "$PROXY" ] || set -- "$@" --proxy "$PROXY"
			if ! "$BIN" "$@" </dev/null >"$WORK/enroll.out" 2>"$WORK/enroll.log"; then
				cat "$WORK/enroll.out" "$WORK/enroll.log" >&2
				die "enrollment failed (see the message above); get a new token from the panel and run this command again"
			fi
			sed 's/^/  /' "$WORK/enroll.out"
		fi
	fi
	if ! enrolled; then
		say "installed, but not connected: run this command again with --token from the panel"
		return
	fi
	if revoked; then
		say "installed, but this server was removed from the panel: run this command again with a new --token from the panel"
		return
	fi
	HB_BEFORE=$(heartbeat_at)

	if [ -n "$USER_MODE" ]; then
		if ! "$BIN" service restart </dev/null >"$WORK/restart.log" 2>&1; then
			cat "$WORK/restart.log" >&2
			die "cannot start the agent (see ~/.towerhound/var/agent.log)"
		fi
		say "agent started (the crontab entry keeps it running); waiting for the first heartbeat"
		if wait_for_heartbeat "$HB_BEFORE"; then
			say "connected: this server now shows as online in the panel"
		else
			warn "no heartbeat yet; check: $BIN status, tail -n 50 ~/.towerhound/var/agent.log"
		fi
		say "status: $BIN status"
		return
	fi
	systemctl enable towerhound-agent.service </dev/null >/dev/null 2>&1 || die "cannot enable towerhound-agent.service"
	systemctl restart towerhound-agent.service </dev/null || die "cannot start towerhound-agent.service (journalctl -u towerhound-agent)"
	say "service started; waiting for the first heartbeat"
	if wait_for_heartbeat "$HB_BEFORE"; then
		say "connected: this server now shows as online in the panel"
	else
		warn "no heartbeat yet; check: towerhound-agent status, journalctl -u towerhound-agent -n 50"
	fi
}

main "$@"

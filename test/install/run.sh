#!/usr/bin/env bash
#
# Installer + self-update + uninstall test. Runs as root inside a clean distribution container booted with systemd
# (docker run --privileged ... /usr/lib/systemd/systemd; then docker exec ... bash /test/run.sh). /work holds
# the output of test/install/build-lab.sh:
#   bin/towerhound-mockapi   mock API that also serves www/ as the download host
#   www/                     install.sh (test release key), agent/<version>/..., agent/stable.json
#   releases/                release.json envelopes offered as heartbeat updates
# Agent binaries are dev builds (they trust the public test release key) with the bundled scanner engine.
#
# Scenarios: tampered release refused by the installer; one-line install + enrollment + heartbeat; self-update
# 0.9.0 -> 0.9.1; tampered update refused; broken 0.9.2 rolled back by the guard; uninstall removes everything.

set -euo pipefail
BASE=https://127.0.0.1:8443
TOKEN=th_enr_7Hq2Lw9Xc4Vb8Nm1Pz6Rt3Ys5Ka0Dg2F
BIN=/usr/local/bin/towerhound-agent
step() { printf '\n===== %s\n' "$*"; }
fail() {
	echo "FAIL: $*"
	echo "--- agent journal"; journalctl -u towerhound-agent -o cat --no-pager | tail -40 || true
	echo "--- guard journal"; journalctl -u 'towerhound-agent-update-guard-*' -o cat --no-pager | tail -20 || true
	echo "--- mock API"; journalctl -u th-mockapi -o cat --no-pager | tail -30 || true
	exit 1
}
mocklog() { journalctl -u th-mockapi -o cat --no-pager; }
# wait_mock SECONDS PATTERN: wait until the mock API log has a line matching PATTERN.
wait_mock() {
	local end=$((SECONDS + $1))
	while [ $SECONDS -lt $end ]; do
		mocklog | grep -q -- "$2" && return 0
		sleep 3
	done
	fail "timed out after $1 s waiting for: $2"
}
installer() { curl -fsSL "$BASE" >/tmp/install.sh && sh /tmp/install.sh --base-url "$BASE" "$@"; }

. /etc/os-release
step "$PRETTY_NAME"
openssl version 2>/dev/null || echo "(no openssl binary)"

step "mock API + download host"
rm -rf /lab && cp -r /work /lab && : >/lab/update.json
systemd-run --unit th-mockapi -p WorkingDirectory=/lab /lab/bin/towerhound-mockapi -addr 127.0.0.1:8443 \
	-cert /lab/cert.pem -static /lab/www -update /lab/update.json -dump /lab/dump
for _ in $(seq 1 20); do [ -s /lab/cert.pem ] && break; sleep 0.5; done
if [ -d /usr/local/share/ca-certificates ]; then
	cp /lab/cert.pem /usr/local/share/ca-certificates/th-lab.crt && update-ca-certificates >/dev/null
else
	cp /lab/cert.pem /etc/pki/ca-trust/source/anchors/th-lab.pem && update-ca-trust
fi
curl -fsS "$BASE/agent/stable.json" >/dev/null || fail "download host not reachable"

step "tampered release: the installer must refuse and install nothing"
cp /lab/www/agent/stable.json /lab/stable.good
cp /lab/releases/tampered-0.9.0.json /lab/www/agent/stable.json
if installer --token "$TOKEN" --api-url "$BASE/agent/v1" >/tmp/out 2>&1; then cat /tmp/out; fail "tampered release installed"; fi
cat /tmp/out
grep -q "signature does not verify" /tmp/out || fail "unexpected refusal message"
[ ! -e "$BIN" ] && [ ! -e /etc/systemd/system/towerhound-agent.service ] && [ ! -e /etc/towerhound ] || fail "files left behind"
cp /lab/stable.good /lab/www/agent/stable.json

step "one-line install with the panel token"
installer --token "$TOKEN" --api-url "$BASE/agent/v1" 2>&1 | tee /tmp/out
grep -q "connected" /tmp/out || fail "installer did not report the connection"
# Only the installer's own lines and the indented engine summary reach the terminal (engine progress goes to a log).
if grep -v -E '^(towerhound: |  )' /tmp/out; then fail "unexpected installer output (lines above)"; fi
systemctl is-active --quiet towerhound-agent || fail "service not active"
"$BIN" version | grep -q "^towerhound-agent/0.9.0 " || fail "installed version is not 0.9.0"
"$BIN" status
wait_mock 60 "version=0.9.0 last_update=null"
scanner_dir=$(sed -n 's/^scanner_dir = "\(.*\)"$/\1/p' /etc/towerhound/agent.toml)
[ -n "$scanner_dir" ] && [ -d "$scanner_dir" ] || fail "scanner engine directory not recorded"
echo "scanner engine directory: $scanner_dir"

step "self-update 0.9.0 -> 0.9.1 offered in the heartbeat"
cp /lab/releases/0.9.1.json /lab/update.json
wait_mock 240 "version=0.9.1 last_update=0.9.1:installed"
"$BIN" version | grep -q "^towerhound-agent/0.9.1 " || fail "binary is not 0.9.1"
"$BIN.prev" version | grep -q "^towerhound-agent/0.9.0 " || fail ".prev is not 0.9.0"
systemctl is-active --quiet towerhound-agent || fail "service not active after the update"
"$BIN" status

step "tampered update: refused and reported, binary unchanged"
cp /lab/releases/tampered-0.9.2.json /lab/update.json
wait_mock 120 "version=0.9.1 last_update=0.9.2:failed"
"$BIN" version | grep -q "^towerhound-agent/0.9.1 " || fail "binary changed after a tampered offer"
"$BIN" status | grep -i "update"

step "broken 0.9.2 (never sends a heartbeat): the guard rolls back to 0.9.1"
cp /lab/releases/0.9.2.json /lab/update.json
start=$SECONDS
wait_mock 420 "version=0.9.1 last_update=0.9.2:rolled_back"
echo "rolled back after $((SECONDS - start)) s"
"$BIN" version | grep -q "^towerhound-agent/0.9.1 " || fail "binary is not 0.9.1 after the rollback"
systemctl is-active --quiet towerhound-agent || fail "service not active after the rollback"
journalctl -u 'towerhound-agent-update-guard-*' -o cat --no-pager | tail -5
"$BIN" status
: >/lab/update.json

step "uninstall"
installer --uninstall 2>&1 | tee /tmp/out
if grep -v -E '^(towerhound: |  |TowerHound agent uninstalled)' /tmp/out; then fail "unexpected uninstall output (lines above)"; fi
wait_mock 10 "deregister .* 200 revoked"
for p in "$BIN" "$BIN.prev" "$BIN.new" /etc/systemd/system/towerhound-agent.service \
	/etc/systemd/system/towerhound-agent.service.d /etc/towerhound /var/lib/towerhound "$scanner_dir"; do
	[ ! -e "$p" ] || fail "$p still exists after uninstall"
done
systemctl list-units --all --no-legend 'towerhound-agent*' | grep . && fail "units left behind" || true
echo "all files removed"

step "PASS ($PRETTY_NAME)"

# TowerHound agent

The TowerHound agent (Go) runs on the customer's server. It collects malware scanner engine results,
sends them to the TowerHound API (`https://api.towerhound.com/agent/v1`) and verifies **signed** commands coming
from the panel.

> **Status: developer skeleton (0.1.x).** Enrollment, heartbeat, command polling/verification and scan collection
> work, `scanner ensure` installs the bundled scanner engine and `init/` has the systemd unit; **command execution,
> the install script and self-update are not there yet** (see "Out of scope" below). Do not install it on production servers.

## Product principles

- **Outbound connections only.** The agent listens on no port; all traffic is HTTPS requests to the API
  (TLS 1.2+, system CA store, `HTTPS_PROXY` / `proxy` in `agent.toml`). This is also enforced by a test
  (`cmd/towerhound-agent/main_test.go`).
- **There is no generic command execution capability, and there never will be.** The agent only knows six scanner
  actions (`scan_all`, `scan_recent`, `kill`, `quarantine`, `clean`, `restore`) and invokes the engine without a shell,
  with a fixed argv and an absolute path. Actions such as "read file" or "run script" will not be accepted into
  this repository.
- **The API is not trusted.** Every command is checked for its signature against an embedded public key, the target
  agent, the time window, the local policy, and its arguments/paths. Command keys do not come from the API; they are
  built into the binary.
- **Command mode lives in the panel, the kill switch on the server.** Monitor + scan (default) or managed mode is
  chosen per server in the panel and enforced on the API side. The server's root user can only narrow this further
  with the optional `/etc/towerhound/policy.toml`; the API cannot modify that file.

Agent protocol: the TowerHound agent protocol v1, maintained with the TowerHound API together with its OpenAPI
description.
This repository implements the protocol; any behavior not described in the protocol is added to the protocol first.

## Requirements

- Development: Go 1.26+ (`go.mod`), Linux (the agent targets Linux only). The only external dependency is
  `github.com/BurntSushi/toml`.
- Target server: Linux amd64/arm64, systemd. No runtime dependencies (static binary, `CGO_ENABLED=0`).

## Build and test

```bash
go test ./...                       # unit + end-to-end tests (against a mock API)
go test -race ./...
go test -tags dev ./...             # build with test keys

# Static binary (same as CI)
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X github.com/TowerHound/TowerHound_Agent/internal/version.Version=0.1.0" \
  -o dist/towerhound-agent-linux-amd64 ./cmd/towerhound-agent
ldd dist/towerhound-agent-linux-amd64   # "not a dynamic executable"
```

CI (`.github/workflows/ci.yml`): `gofmt`, `go vet` (normal + `dev`), `go test -race`, static linux amd64/arm64
builds + an `ldd` check. CI produces **unsigned** artifacts; release signatures are applied manually with an offline key.

### The `engine` build tag (bundled scanner engine)

Release builds embed the scanner engine bundle pinned in `internal/engine/engine.lock` (file name, engine version,
SHA-256). The bundle itself is not in this repository; `scripts/fetch-engine.sh` downloads it and checks the hash:

```bash
scripts/fetch-engine.sh                       # or ENGINE_BUNDLE_FILE=/path/to/bundle scripts/fetch-engine.sh
CGO_ENABLED=0 go build -tags engine -trimpath -o dist/towerhound-agent ./cmd/towerhound-agent
```

Builds without the tag (development, CI) carry no bundle; `scanner ensure --bundle FILE` still works there, and the
file must match the pinned hash as well.

The bundle is a gzip tar archive with an executable `setup` at its root, and the engine's own license and source
notice next to it. The agent extracts it into a private directory under `/var/lib/towerhound` (no symlink or path may
leave that directory) and only relies on this contract:

| Call | Meaning |
|---|---|
| `setup ensure [--no-upgrade] [--set key=value]...` | Install the engine if it is missing, upgrade it if it is older than the bundled version, leave a newer or equal one in place, then write the settings into the engine configuration |
| `setup remove --quarantine-backup DIR` | Uninstall the engine; a non-empty quarantine is copied to `DIR` first |

`setup` prints progress on stderr and one JSON object as the last stdout line (`action`, `version`,
`previous_version`, `installed_by_bundle`, `engine_dir`, `engine_bin`, `settings_changed`, or `error`). Exit code 3
means "upgrade required but `--no-upgrade` was given".

### The `dev` build tag

A binary built with `-tags dev` embeds the **public** command/release keys from the agent protocol test vectors
(`cmd-test-1`, `rel-test-1`); `towerhound-agent version` says so explicitly. The production binary has no embedded
command key yet (it will be added once the signing service is in place), so it rejects every command with
`unknown_key`, which is the safe default.

## Local trial (mock API)

`cmd/towerhound-mockapi` is a development server that implements the agent protocol in memory and really verifies
signatures (it is not part of the agent binary).

```bash
go build -o bin/ ./cmd/towerhound-mockapi ./cmd/towerhound-agent
mkdir -p lab/etc lab/var
bin/towerhound-mockapi -addr 127.0.0.1:8443 -cert lab/cert.pem -dump lab/dump -demo-commands &

# Without a scanner engine: point scanner_dir at a directory whose `scanner` script prints fixtures,
# like fakeEngine in internal/agent/e2e_test.go.
cat > lab/etc/agent.toml <<'TOML'
api_url = "https://127.0.0.1:8443/agent/v1"
scanner_dir = "/usr/local/towerhound/scanner"
TOML

export SSL_CERT_FILE=$PWD/lab/cert.pem   # the mock API's self-signed certificate
A="bin/towerhound-agent --config-dir lab/etc --state-dir lab/var --log-level debug"
$A enroll --token th_enr_7Hq2Lw9Xc4Vb8Nm1Pz6Rt3Ys5Ka0Dg2F
$A run        # stop with Ctrl-C
$A status
$A uninstall --yes
```

The agent does not accept `http://` URLs; put TLS in front of a local API when testing (the mock API does this itself).

## Commands

| Command | What it does |
|---|---|
| `enroll --token th_enr_… [--reinstall] [--api-url URL] [--proxy URL]` | Generates an Ed25519 key pair, calls `POST /enroll`, writes `agent_id` to `agent.toml`. A failed enrollment does not break the existing key. |
| `run` | Heartbeat (60 s), command polling (10 s), collection/ingest (30 s during an active scan, otherwise 5 min) loops. The API sets the intervals. |
| `status [--json]` | Local status: identity, key fingerprint, policy, scanner engine, last heartbeat/ingest, spool. Does not contact the API. |
| `scanner ensure [--no-upgrade] [--bundle FILE]` | Installs the bundled scanner engine if it is missing, upgrades an engine older than the bundled minimum (its configuration, custom signatures and ignore lists are kept; `--no-upgrade` fails instead), leaves a newer or equal one in place. Then applies the engine settings below, records the result in `scanner.json`, writes the engine location to `agent.toml` and checks that the engine's report list can be read. Safe to run repeatedly. |
| `uninstall --yes [--keep-scanner]` | Calls `POST /deregister` (`purge_scanner` = the engine will be removed), stops the service if present, removes the scanner engine **only if the agent installed it** (a non-empty quarantine is first copied to `/var/backups/towerhound/quarantine-<UTC time>`), then removes the agent files. An engine that was already on the server, and its quarantine, are left in place. |
| `version` | Version (and a warning for `dev` builds). |

Global flags: `--config-dir` (`/etc/towerhound`), `--state-dir` (`/var/lib/towerhound`), `--log-level`; environment
variables `TOWERHOUND_CONFIG_DIR`, `TOWERHOUND_STATE_DIR`, `TOWERHOUND_LOG_LEVEL`. Logs go to stderr (journald).

Exit codes: `0` success, `1` error, `2` usage error, **`78` server removed from the panel** (`agent_revoked`;
the systemd unit must carry `RestartPreventExitStatus=78`). To reconnect: `enroll --token … --reinstall`.

## Files

| Path | Contents |
|---|---|
| `/etc/towerhound/agent.key` (0600) | Base64 of the 32-byte Ed25519 seed |
| `/etc/towerhound/agent.toml` (0600) | `api_url`, `agent_id`, `proxy`, `channel`, `auto_update`, `scanner_dir`, `scanner_bin` (engine entry point; default `<scanner_dir>/scanner`) |
| `/etc/towerhound/policy.toml` | Optional local restriction (see below); never written by the agent |
| `/etc/systemd/system/towerhound-agent.service.d/10-scanner-engine.conf` | Written by `scanner ensure` on systemd hosts: `ReadWritePaths=` for the engine directory (the unit runs with `ProtectSystem=full`); removed by `uninstall` |
| `/var/lib/towerhound/scanner.json` (0600) | Written by `scanner ensure`: `installed_by_towerhound` (the engine was absent and the agent installed it; never reset by later runs), `version`, `bundle_sha256`, `ensured_at` |
| `/var/lib/towerhound/state.json` | Delivered reports, last list digest, seen command IDs (at-most-once execution) |
| `/var/lib/towerhound/spool/` | Gzip batches waiting to be sent (50 MiB limit), `rejected/` (7 days) |
| `/var/lib/towerhound/revoked` | Present if the identity was revoked; while it exists `run` exits with 78 |

## Command mode and `policy.toml`

Command mode is a per-server setting in the panel: **monitor + scan** (default: `scan_all`, `scan_recent`, `kill`)
or **managed** (quarantine/clean/restore are allowed as well). The API never sends destructive commands to a server
in monitor + scan mode.

`policy.toml` is optional and can only narrow permissions: even if the panel puts the server in managed mode, the
server's root user can disable actions here:

```toml
mode = "monitor"   # "monitor": monitor + scan only, whatever the panel says | "managed": no additional local restriction
allow = ["scan_all", "scan_recent", "kill", "quarantine", "clean", "restore"]
extra_scan_roots = []   # e.g. ["/srv/sites/"]; absolute, ending with "/"
```

- No file → no local restriction; heartbeat `policy` = `managed`, all six actions, `sha256: null`.
- File present → effective permissions = `allow` ∩ actions permitted by the mode.
- File present but invalid (unknown key/action, invalid root) → fail safe: `monitor`, with the error reported in the heartbeat.

## Scanner engine settings

`scanner ensure` writes these into the engine configuration on every run, also on an engine that was already
installed (decision: destructive actions only happen as an explicit user action from the panel):

| Setting | Value | Why |
|---|---|---|
| `quarantine_hits` | `0` | No automatic quarantine of scan hits |
| `quarantine_clean` | `0` | No automatic cleaning |
| `autoupdate_signatures` | `1` | Signature updates stay on (the engine's own update mechanism) |
| `autoupdate_version` | `0` | The engine must not replace itself: engine versions ship with signed agent releases |

The engine's own daily job stays in place: it updates signatures and scans recently changed files, detecting the
control panel's site directories itself; the agent collects those reports as well. Scan targets for commands come from
`internal/hostinfo` (cPanel `/home/<user>/`, Plesk `/var/www/vhosts/<domain>/`, DirectAdmin, plus `extra_scan_roots`).

Tested in clean Ubuntu 22.04, Ubuntu 24.04, Debian 12 and AlmaLinux 9 containers: fresh install and upgrade from an
older engine release, settings, a repeated run, a sample scan without automatic quarantine, and uninstall.

## systemd unit

`init/towerhound-agent.service` is the unit the installer puts in `/etc/systemd/system/`: `Restart=always`,
`RestartPreventExitStatus=78`, `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=full` (`/usr` and `/etc` read-only) and
write access only to `/var/lib/towerhound` and `/etc/towerhound`. The scanner engine writes inside its own directory
(sessions, reports, quarantine); `scanner ensure` adds that directory with the drop-in above, so the base unit does not
hard-code it. The engine's own monitor service is switched off after the agent installs the engine (an engine that
already had it enabled keeps it).

## Package layout

| Package | Responsibility |
|---|---|
| `cmd/towerhound-agent` | CLI |
| `internal/api` | Signed HTTPS client (§3), error model (§4), backoff |
| `internal/identity` | Ed25519 key file, fingerprint |
| `internal/engine` | Bundled scanner engine: pinned lock, embedded bundle (`engine` tag), safe extraction, `setup` contract |
| `internal/scanner` | Scanner engine invocation + `--json-report list/<SCANID>` parser → ingest documents, report chunking. Fixtures in `testdata/` (real engine output) |
| `internal/collector` | Collection, batch building (100 documents / 5 MiB / 64 MiB), spool, delivery, 413 splitting |
| `internal/command` | Command envelope verification (§6.2 steps 1–9), allow list, argument/path checks, argv builder |
| `internal/policy` | `policy.toml` |
| `internal/trust` | Embedded public keys (production / `dev`) |
| `internal/hostinfo` | Server inventory, control panel type, scan roots |
| `internal/state`, `internal/spool`, `internal/config` | Local state and files |
| `internal/agent` | `run` loops, enroll/status/uninstall; end-to-end test |
| `internal/mockapi`, `cmd/towerhound-mockapi` | Development only: mock API |

Section references (§) point to the TowerHound agent protocol.

## Out of scope (next steps)

- **Command execution** (planned: command executor): a verified command is not executed in this version; the result
  is reported as `failed` / `exec_error` ("no executor"). The argv builder and all checks are ready.
- **Publishing the scanner engine bundle** at the download location used by `scripts/fetch-engine.sh` and building
  releases with `-tags engine` (part of the release pipeline).
- **Install script, self-update** (planned: installer and self-update). Self-update will need write access to
  `/usr/local/bin` in the unit. The `update`
  suggestion in the heartbeat is only logged.
- Production command/release keys (added to `internal/trust/keys_prod.go` once the signing service and release key
  are in place).

## License

MIT (`LICENSE`). Rationale: the agent may later bundle third-party GPLv2 components; since MIT is compatible with
GPLv2, the combined distribution raises no license conflict (Apache-2.0 is incompatible with GPLv2 and would carry
that risk). MIT is also short and common for an open-source agent that runs on customer servers.

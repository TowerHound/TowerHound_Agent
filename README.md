# TowerHound agent

[Website](https://towerhound.com) · [Documentation](https://towerhound.com/docs) · [Security model](https://towerhound.com/docs/security-model)

The TowerHound agent (Go) runs on the customer's server. It collects malware scanner engine results,
sends them to the TowerHound API (`https://api.towerhound.com/agent/v1`) and verifies **signed** commands coming
from the panel.

> **Status: 0.x.** Installer, enrollment, heartbeat, signed self-update with rollback, signed command verification and
> execution, scan collection, server health metrics, port access rules, attack scoring and the list of known bad addresses work; `scanner ensure` installs the
> bundled scanner engine.

## Product principles

- **Outbound connections only.** The agent listens on no port, which a test enforces
  (`cmd/towerhound-agent/main_test.go`). It makes HTTPS requests to the API and downloads its signed updates from
  `https://get.towerhound.com` (TLS 1.2+, system CA store, `HTTPS_PROXY` / `proxy` in `agent.toml`). The scanner engine
  downloads its malware signatures over HTTPS from their provider; the agent's proxy setting does not cover that.
- **There is no generic command execution capability, and there never will be.** The agent accepts fifteen
  commands: six for scans and detections (`scan_all`, `scan_recent`, `kill`, `quarantine`, `clean`, `restore`), three for
  its own [port access rules](#port-access-rules-firewall) (`firewall_apply`, `firewall_confirm`, `firewall_rollback`),
  one for [attack scoring](#attack-scoring-and-blocking) (`ips_policy`), one for the
  [known bad addresses](#known-bad-addresses) (`ip_list`), one for
  [addresses blocked without root](#blocked-addresses-without-root-cpanel) (`site_blocks`) and three for
  [package updates](#package-updates) (`packages_plan`, `packages_apply`, `packages_rollback`). It invokes the engine without a shell, with a
  fixed argv and an absolute path. Actions such as "read file" or "run script" will not be accepted into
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
builds + an `ldd` check. CI produces **unsigned** artifacts; releases are built and signed with `scripts/release/` (see below).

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
| `setup ensure [--no-upgrade] [--refresh] [--set key=value]...` | Install the engine if it is missing, upgrade it if it is older than the bundled version, leave a newer or equal one in place (except for corrected files, see below), then write the settings into the engine configuration |
| `setup remove --quarantine-backup DIR` | Uninstall the engine; a non-empty quarantine is copied to `DIR` first |

With `--prefix DIR` (user mode) both work on an engine in `DIR` without root. `setup` marks that directory with
`.towerhound-setup`, and with `.towerhound-found` if there already was an engine that it had not installed; `uninstall`
reads the marks, so it also removes the engine of an install that failed halfway. `setup remove` ends the scans that
still run there and moves the quarantine to the backup directory.

`setup` prints progress on stderr and one JSON object as the last stdout line (`action`, `version`,
`previous_version`, `installed_by_bundle`, `engine_dir`, `engine_bin`, `settings_changed`, or `error`). Exit code 3
means "upgrade required but `--no-upgrade` was given".

A bundle can correct program files without a new engine version. `setup ensure` then also replaces those files in an
engine of the same version, whoever installed it, and keeps the replaced ones next to them as `*.before-towerhound`. The
corrected files need each other: if somebody changed one of them, or one cannot be replaced (`chattr +i`), all stay as they
are, and `scan_fix` in the result is `unknown`, which `scanner ensure` prints as a warning.

A scan that cannot write its temporary files, for example on a full disk, ends as `failed` with exit code 3 and never as
complete. The real-time check then uses the hits found so far and treats the other files as not checked.

A self-update replaces only the agent, so after the first heartbeat of a new version the running agent calls
`setup ensure --no-upgrade --refresh` once: it changes no settings and no schedule, installs no missing engine (`absent`),
and waits while a user install is in use (`busy`, tried again every 10 minutes).

### The `dev` build tag

A binary built with `-tags dev` embeds the **public** command/release keys from the agent protocol test vectors
(`cmd-test-1`, `rel-test-1`); `towerhound-agent version` says so explicitly. The production binary
embeds only the production public keys (`internal/trust/keys_prod.go`), so it rejects a command signed with any other
key with `unknown_key`.

## Install

```bash
curl -fsSL https://get.towerhound.com | sudo sh -s -- --token th_enr_...
```

The token comes from the panel (Servers > Add server; single use, valid for one hour). `scripts/install.sh` is what the
download host serves at its root. It:

1. downloads `agent/<channel>.json` (or `agent/<version>/release.json` with `--version`), the signed release envelope;
2. verifies the Ed25519 signature with the release keys embedded in the script (`RELEASE_KEYS`, the same keys as the
   binary), using OpenSSL 3, or python3 with the `cryptography` module where OpenSSL is 1.1 (EL8, Ubuntu 20.04);
3. downloads the binary for this machine and checks its size, SHA-256 and reported version against the signed manifest;
4. installs `/usr/local/bin/towerhound-agent`, writes the systemd unit (`towerhound-agent service install`), sets up the
   scanner engine (`scanner ensure`), enrolls with the token and starts the service, then waits for the first heartbeat.

Nothing is installed when a check fails. Running it again upgrades the binary in place and leaves an existing
enrollment alone (`--reinstall` enrolls again). Options: `--channel stable|beta`, `--version X.Y.Z`, `--proxy URL`,
`--check` (download and verify only, no root needed), `--uninstall [--keep-scanner]`. Requirements: Linux amd64/arm64
with systemd, curl or wget.

Uninstall: `curl -fsSL https://get.towerhound.com | sudo sh -s -- --uninstall` (or `towerhound-agent uninstall --yes`):
the server is removed from the panel, then the service, unit, binary, agent files and (if the agent installed it) the
scanner engine are removed.

### User mode (no root)

On shared hosting there is no root, no sudo and often no systemd. Run the same command without `sudo` as the hosting
account and the installer switches to user mode:

```bash
curl -fsSL https://get.towerhound.com | sh -s -- --token th_enr_...
```

| | System install (root) | User mode |
|---|---|---|
| Binary | `/usr/local/bin/towerhound-agent` | `~/.towerhound/bin/towerhound-agent` |
| Configuration / state | `/etc/towerhound`, `/var/lib/towerhound` | `~/.towerhound/etc`, `~/.towerhound/var` |
| Scanner engine | system-wide (setup without `--prefix`) | `~/.towerhound/scanner`, non-root engine mode; its daily job and signature update are entries in the account's crontab |
| Service | systemd unit | crontab entry: `towerhound-agent supervise` every minute |
| Real-time protection | whole file systems (fanotify) | the directories of the account one by one (inotify), see [below](#real-time-protection-without-root) |
| Scan roots | homes, Plesk vhosts, all sites, `extra_scan_roots` | the account's home directory and `extra_scan_roots` |
| Server identity | machine ID | machine ID + UID (each account on a server is its own server in the panel) |

`supervise` starts `run` in its own session when no agent holds `~/.towerhound/var/agent.lock`, so the agent is back
within a minute after a crash or a reboot; output goes to `~/.towerhound/var/agent.log` (rotated at 10 MiB). Self-update
works as on a system install: the new binary is swapped in and exec'd; if it has not completed a heartbeat after the
guard delay, the next `supervise` run starts the previous binary's `update guard`, which rolls back. The crontab line
falls back to the previous binary's `supervise` when the installed binary cannot run. Only files the account can read
are scanned. Requirements: the `crontab` command (cron jobs enabled for the account) and a home directory path made of
letters, digits and `. _ - /`. Uninstall works the same way without `sudo`.

There is no firewall to change without root. On a cPanel account single addresses can be blocked in the sites instead, see
[Blocked addresses without root](#blocked-addresses-without-root-cpanel).

## Releases and self-update

A release is a manifest (`internal/release`) listing the binaries with their URL, size and SHA-256, signed with an
offline release key: Ed25519 over `"towerhound-release-v1\n" || manifest bytes`. The envelope `release.json`
(`version`, `key_id`, `manifest`, `manifest_sig`) is what the installer downloads and what the API relays unchanged in
the heartbeat `update` field. Neither the download host nor the API can alter a release without the private key.

```bash
scripts/release/keygen.sh rel-2026-a /offline/rel-2026-a.pem        # once per key (primary + backup); prints the public key
# put the public keys into internal/trust/keys_prod.go and scripts/install.sh (a test checks they match), commit
scripts/release/build.sh 0.2.0 stable 0.1.0                          # dist/release/0.2.0: binaries (-tags engine) + manifest.json
scripts/release/sign.sh dist/release/0.2.0 /offline/rel-2026-a.pem rel-2026-a   # OpenSSL asks for the passphrase
```

Publishing (download host `https://get.towerhound.com`):

| Path | Content |
|---|---|
| `/` and `/install.sh` | `scripts/install.sh` |
| `/agent/<version>/` | `towerhound-agent-linux-amd64`, `towerhound-agent-linux-arm64`, `manifest.json`, `manifest.sig`, `release.json`, `SHA256SUMS` (never overwritten; a new build is a new version) |
| `/composer/<version>/composer.phar` | Composer for the package previews (`scripts/release/composer.sh`); its signed record goes to the API |
| `/agent/stable.json`, `/agent/beta.json` | copy of the channel's current `release.json` (what new installs get) |

Existing servers update when the release is published in the admin panel (Releases: paste `release.json`, pick the
rollout share). Self-update on the server (protocol §8.3–8.4, `internal/update`):

1. The agent verifies the envelope (embedded release key, local revocation list, product, version newer than its own,
   `min_from_version`), downloads its platform's binary to `towerhound-agent.new` and checks size, SHA-256 and that
   `towerhound-agent.new version` reports the signed version. `auto_update = false` in `agent.toml` reports `skipped`.
2. It records the pending update, keeps the running binary as `towerhound-agent.prev` (hard link), schedules a guard
   (a transient systemd timer, outside the agent's unit) and renames `.new` over the binary; then it exits and systemd
   starts the new version.
3. The new version confirms the update after its first successful heartbeat. If it has not done so 2.5 minutes after
   the swap, the guard (run by the previous binary) moves `.prev` back, restarts the service and reports `rolled_back`;
   that version is retried after a day, at most three times.

Every outcome is reported in the heartbeat as `agent.update.last_attempt` (`installed`, `rolled_back`, `failed` with
the reason, `skipped`) and shown by `towerhound-agent status`. A failed signature check is never installed.
`revoke_key_ids` in a manifest signed by another key adds those key IDs to `/var/lib/towerhound/revoked-keys`.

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
| `run` | Heartbeat (60 s), command polling (10 s), collection/ingest (30 s during an active scan, otherwise 5 min) and server health metrics (see below) loops. The API sets the intervals. |
| `status [--json]` | Local status: identity, key fingerprint, policy, scanner engine, last heartbeat/ingest, spool, monitoring plan and pending metric batches. Does not contact the API. |
| `scanner ensure [--no-upgrade] [--bundle FILE]` | Installs the bundled scanner engine if it is missing, upgrades an engine older than the bundled minimum (its configuration, custom signatures and ignore lists are kept; `--no-upgrade` fails instead), leaves a newer or equal one in place. Then applies the engine settings below, records the result in `scanner.json`, writes the engine location to `agent.toml` and checks that the engine's report list can be read. The raw setup output goes to `/var/lib/towerhound/scanner-setup.log`, not to the terminal. Safe to run repeatedly. |
| `service install` | Writes the embedded systemd unit to `/etc/systemd/system/towerhound-agent.service` and reloads systemd (the installer runs it). In user mode it writes the crontab entry instead. |
| `service restart` | Restarts the agent: `systemctl restart`, or in user mode stops the running agent and starts it again. |
| `supervise` | User mode only, run by the crontab entry every minute: rolls back an unconfirmed self-update when due and starts the agent if it is not running. |
| `update guard --version V` | Internal: run by the transient timer after a self-update; rolls back to `towerhound-agent.prev` if version V has not confirmed itself. |
| `firewall status [--json]` | Port access rules: confirmed and pending revision, rollback countdown, whether the `inet towerhound` table is loaded, restores after drift, host firewalls found; whether the [known bad addresses](#known-bad-addresses) are blocked, the date and the sources of the list. |
| `firewall off` / `firewall on` | Emergency switch: `off` removes the `inet towerhound` table and all blocked addresses (`inet towerhound_auto`, `inet towerhound_list`) and keeps them removed, whatever the panel says, until `on`. |
| `firewall guard --revision N --stage auto\|user` | Internal: run by the transient rollback timer; restores the last confirmed rule set if revision N is still unconfirmed. |
| `uninstall --yes [--keep-scanner]` | Calls `POST /deregister` (`purge_scanner` = the engine will be removed), stops the service if present, removes the scanner engine **only if the agent installed it** (in user mode also after a setup that failed halfway; a non-empty quarantine is first copied to `/var/backups/towerhound/quarantine-<UTC time>`), then removes the agent files, the systemd unit and the installed binary (including `.prev`). In user mode it first takes the [blocked addresses](#blocked-addresses-without-root-cpanel) out of the sites. An engine that was already on the server, and its quarantine, are left in place. |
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
| `/var/lib/towerhound/scanner.json` (0600) | Written by `scanner ensure`: `installed_by_towerhound` (the engine was absent and the agent installed it; never reset by later runs), `version`, `bundle_sha256`, `ensured_at`. The running agent updates the last three when it brings the engine up to the bundle of a new agent version |
| `/var/lib/towerhound/scanner-setup.log` (0600) | Raw output of the last `scanner ensure` / `uninstall` engine setup run; the error message points to it when setup fails |
| `/var/lib/towerhound/state.json` | Delivered reports, last list digest, seen command IDs (at-most-once execution) |
| `/var/lib/towerhound/spool/` | Gzip batches waiting to be sent (50 MiB limit), `rejected/` (7 days) |
| `/var/lib/towerhound/spool/metrics/` | Server health metric batches waiting to be sent (`<batch_id>.json.gz` 0600 + `.meta.json`); batches holding a sample older than 24 hours are dropped, then the oldest above 10 MiB |
| `/var/lib/towerhound/metrics-plan.json` (0600) | Monitoring plan as received from the API; without it the built-in defaults apply |
| `/run/towerhound-units/` (0700) | Input and output of the restricted processes the agent starts, while they run. SELinux does not let a service use pipes for that. Backups of Composer packages go through `/var/lib/towerhound/packages/units/` instead |
| `/var/lib/towerhound/apps/` (0600) | Checksums of the PHP files of each project, see [Checks of PHP projects](#checks-of-php-projects) |
| `/var/lib/towerhound/packages/` (0700) | [Package updates](#package-updates): the previews with Composer's output (7 days, 50 at most), the backups of updated projects (14 days, 3 per project, 10 GB at most), the count of the daily limit and the signed records of Composer versions |
| `/var/lib/towerhound-composer/` | The Composer program. Outside `/var/lib/towerhound`, which only root can enter: the owners of the sites run it |
| `/var/lib/towerhound/access-logs.json` (0600) | Site traffic: where each access log was read up to (device, inode, offset) and its detected format; removed when traffic is switched off |
| `/var/lib/towerhound/ssh-logins.json` (0600) | Failed SSH logins: where the journal or the authentication log was read up to; removed when switched off |
| `/var/lib/towerhound/ips-policy.json` (0600) | Attack scoring policy as received from the panel, bound to the agent ID |
| `/var/lib/towerhound/ips-state.json` (0600) | Attack scoring: the running decisions, those waiting for delivery, earlier offences (30 days), the circuit breaker; removed when the scoring is off. Not a list to load: nobody is blocked after a restart |
| `/var/lib/towerhound/ip-list-policy.json` (0600) | [Known bad addresses](#known-bad-addresses): the setting as received from the panel with the addresses it never applies to, bound to the agent ID |
| `/var/lib/towerhound/ip-list.json` (0600) | The signed list of known bad addresses; when it is switched off only the number of its version stays |
| `~/.towerhound/var/site-blocks-policy.json` (0600) | User mode, [blocked addresses](#blocked-addresses-without-root-cpanel): the setting as received from the panel, bound to the agent ID |
| `~/.towerhound/var/site-blocks.json` (0600) | User mode: the `.htaccess` files that hold a block, with the last result of each, and the token of the self-check |
| `/var/lib/towerhound/realtime.json` (0600) | [Real-time protection](#real-time-protection): the setting as received from the panel, bound to the agent ID, and the last state |
| `/var/lib/towerhound/realtime/` (0700) | File lists, copies of changed files and working directories of the running rounds, state of the catch-up scans |
| `/var/lib/towerhound/revoked` | Present if the identity was revoked; while it exists `run` exits with 78 |
| `/var/lib/towerhound/update.json` (+ `update.lock`) | Self-update state: pending update, last attempt, rolled back versions |
| `/var/lib/towerhound/revoked-keys` | Release key IDs revoked by a signed manifest (`revoke_key_ids`) |
| `/usr/local/bin/towerhound-agent` (`.prev`, `.new`) | Installed binary; `.prev` is the version before the last self-update |
| `/etc/systemd/system/towerhound-agent.service` | Written by `service install` |
| `/var/lib/towerhound/firewall/` (0700) | Port access rules: `state.json` (confirmed / pending revision, deadlines, undelivered events, drift counter), `rev-<N>.nft` (the rendered rule set of the confirmed and the pending revision), `geo/<CC>-<sha256>.txt` (country lists in use), `lock` |

## Server health metrics

The agent samples the server's health and sends it to `POST /agent/v1/metrics` (protocol §5.7, §14):

| Item | Contents | Source |
|---|---|---|
| `system` | CPU usage / iowait / steal % (deltas between two readings), core count, load 1/5/15, memory total/available, swap total/used, uptime | `/proc/stat`, `/sys/devices/system/cpu/online`, `/proc/loadavg`, `/proc/meminfo`, `/proc/uptime` |
| `filesystem` | Per mount point: total / used / available bytes, inodes total / used (null on btrfs) | `/proc/self/mountinfo` + `statfs` (5 s timeout). Disk file systems only (ext2/3/4, xfs, btrfs, zfs, f2fs, jfs, reiserfs); no tmpfs/overlay/squashfs/network file systems, nothing under `/proc`, `/sys`, `/dev`, `/run`, `/snap`, `/var/lib/docker`, `/var/lib/containers`, no second mount (bind mount) of a device |
| `interface` | Per interface: rx/tx bytes, packets, errors, drops (deltas; null on the first reading or when a counter went backwards) | `/proc/net/dev`; interfaces backed by a device and bond interfaces, without bond members, loopback and container/bridge plumbing (`veth*`, `docker*`, `br-*`, `virbr*`, `cni*`, `flannel*`, `cali*`). If nothing qualifies (OpenVZ, LXC): everything except loopback and that plumbing |
| `service` | Per systemd unit: `ActiveState`, `SubState` | Installed units from a built-in candidate list (web, database, PHP-FPM, mail, DNS, FTP, cron, firewall, control panel and the agent itself) plus the units the plan adds, listed every 10 minutes; states read with one `systemctl show` call. Without systemd the section is `null` |
| `ports` | Listening sockets (protocol, bound address, port, process name if readable) and, per listening TCP port, the inbound connections: count per state, number of distinct sources, the 5 remote addresses with the most connections | `/proc/net/tcp`, `tcp6`, `udp`, `udp6`; process names from `/proc/<pid>/fd` → `/proc/<pid>/comm` (all processes as root, only the agent user's own without root; the walk stops when every listener is named or after 2 s, and names are cached per socket). Unconnected UDP sockets on ephemeral ports (`ip_local_port_range`) are client sockets and are not listed. At most 256 listeners (exposed ones first) and 256 ports with connections |

**Monitoring plan.** The API sends the plan in the heartbeat response (`metrics_plan`) whenever its sha256 differs
from the agent's copy; the agent stores it in `metrics-plan.json` and sends its sha256 in every heartbeat. The plan
sets an interval per kind and per item (15, 30, 60, 120, 300, 600, 900, 1800 or 3600 s; lower bound 60 s for
filesystems, 15 s for the rest) or switches an item off. Values outside the list are rounded up to the next allowed
one. Without a plan: system 60 s, filesystem 300 s, interface 60 s, service 60 s, a batch every 300 s. Ports
(lower bound 60 s, default 300 s) are sampled only when the plan lists the `ports` kind, so an API that does not know
the section never receives it.

**Timing.** The sampler wakes on a 15-second UTC grid; an item with interval `n` is read when `observed_at % n == 0`,
so items with different intervals share a sample. A new plan applies from the next grid instant; samples taken
under the old plan are spooled at once. Every `send_interval` the samples become a gzipped batch (with the inventory
of all mount points, interfaces and units found) in `spool/metrics/`; a separate sender delivers it. The metrics
loops run independently of the heartbeat, command and ingest loops. A batch is resent with the same bytes; `413`
splits it in two with new batch IDs, `422` drops it and logs the field errors. On shutdown the samples not yet in a
batch are spooled.

**Missing items.** A unit added on the watch list that systemd does not know is reported with `active_state`
`unknown` (`sub_state` `not-found`), not as an error or as `inactive`. A mount point the plan names but the server
does not have (or one that disappears, or whose `statfs` times out) is skipped without an error; the inventory lists
only what is mounted, so the panel shows no data for it. Without systemd the services section is `null` (unknown).
Local switches in `policy.toml` are described under [Command mode and `policy.toml`](#command-mode-and-policytoml).

**Privacy.** Only counters, sizes and names are collected: no process list, command line, environment, user name or
UID, file content, connection list, MAC address or device path. The ports section adds the server's own listening
addresses and ports, the name of the listening process (no PID, command line or user), connection counts and, per
listening port, the 5 remote addresses with the most connections (no remote ports, no full connection list). Set
`ports = false` in `policy.toml` to switch the section off.

## Site traffic

When the plan lists the `traffic` kind (lower bound 60 s, default 300 s; switched on per server in the panel), the
agent reads the web server access logs where they are and sends a per-site summary in the metrics batches
(`samples[].traffic`, protocol §16). Raw log lines never leave the server.

**Where the logs come from.** Plesk (`/var/www/vhosts/system/<site>/logs/`: nginx `proxy_access*_log` when nginx
serves the site, otherwise Apache `access*_log`), cPanel (`domlogs`, ea-nginx `/var/log/nginx/domains/`), the nginx
configuration (`nginx -T`: `log_format` and `access_log` per `server_name`) and the Apache configuration
(`LogFormat`, `CustomLog` per `ServerName`, Debian and RHEL layouts). Without root only `~/access-logs/` (cPanel) is
read. A site with an nginx log is read only from it: nginx in front of Apache writes every request to both. The
format comes from the configuration; otherwise it is detected from the first lines (combined, common,
vhost_combined). A log in another format is listed as `unsupported_format` in the inventory (`access_logs`), with the
other states `ok`, `waiting` (no line yet) and `unreadable`. Logs are discovered again every 10 minutes.

**Reading.** Logs are polled every 10 s. A log seen for the first time is read from its end: the past is not sent.
The position (device, inode, offset) and the detected format are kept in `access-logs.json`, so a restart continues
where it stopped. Rotation by rename is followed through the open file, then the new file is read from its start;
copytruncate and Plesk's statistics run (which cut the live log) are detected by the file getting shorter. Lines
longer than 16 KiB are skipped and counted. At most 8 MiB is read per poll over all logs (about 4000 lines a second);
a log more than 256 MiB behind is skipped to its end and the gap is reported as `bytes_skipped`. Measured on one
Haswell core: about 5.6 µs per line (parse, classify, attack rules, counting), so 1000 requests a second cost about
0.6 % of a core; the read limit caps it at about 2.2 %. Memory is bounded per site (at most 512 tracked addresses,
1024 paths, 256 referer hosts and 512 attacking addresses, 1 KiB for the distinct-address estimate).

**What is sent per site and period.** Request, byte and query-string counts; per-minute requests, bytes and status
codes; methods; the estimated number of distinct visitors; the 10 busiest visitor addresses (full address, with
their 4xx/5xx, bytes and attack counts); the 20 most requested paths and the 10 paths with the most 404 and 5xx
answers; the 10 most frequent User-Agent classes (`browser`, `search_bot`, `ai_bot`, `seo_bot`, `social_bot`,
`monitor`, `scanner`, `scan_service`, `script`, `bot`, `empty`, `other`) with a family name (`Chrome`,
`Googlebot`, `sqlmap`, …); the 10 most frequent external referer hosts; attack rule counts and up to 50 attacking
addresses with their categories. Paths are masked before they are counted: UUIDs, long numbers, hex and random-looking
tokens and e-mail addresses become `{id}`, `{token}` or `{email}`, and a path is cut at 256 bytes.

**Attack rules.** The request target (URL-decoded up to three times) and the User-Agent are checked on the server
for SQL injection (`sqli`), cross-site scripting (`xss`), path traversal (`traversal`), PHP stream wrappers and
remote inclusion (`file_inclusion`), command and code injection including Log4Shell and Shellshock (`rce`), probes
for secrets, backups, admin tools and vulnerable devices (`probe`), known web shell names (`webshell`), attack tools
by their User-Agent (`scanner`) and login brute force (`brute_force`: 20 or more POSTs to a login endpoint such as
`wp-login.php` or `xmlrpc.php` from one address in one period). Only the category and the rule id leave the server,
never the payload. The rules see only what the log records: POST bodies and headers other than the User-Agent are
not logged, so attacks there are not detected.

**Visitor address behind a proxy.** If the connecting address is a Cloudflare edge (built-in list from
cloudflare.com/ips) or a trusted proxy (`trusted_proxies` in `policy.toml`), the visitor address is taken from the
logged `CF-Connecting-IP`, else from the address in `X-Forwarded-For` that the edge or the proxy itself appended. What
stands left of it was written by the visitor and is never used. The headers are believed only from those addresses;
anyone can send them directly. When the log records neither header, or no visitor can be told from it, requests
through the proxy are counted without an address and the site is reported with `proxy: cloudflare` and
`real_ip: missing`, so the panel can show how to log the real address (nginx `realip` / Apache `mod_remoteip`).
Servers where nginx or Apache already rewrite the address log the visitor directly (`real_ip: direct`).

**Privacy.** The query string, the raw User-Agent, the referer path and query, and the authenticated user name are
read only to classify the request; they never leave the server. Set `sources = false` under `[traffic]` in
`policy.toml` to send counts only, without any visitor address, or `enabled = false` to stop reading the logs.

## Attack scoring and blocking

The agent can judge from the access logs which visitor addresses attack the server. In the **observe** mode it only
reports which of them would be blocked. In the **block** mode it closes ports 80 and 443 to them for a limited time.
The panel switches either on per server with a signed `ips_policy` command (protocol §18); without one it is off. The
panel offers blocking only after a week of observing, and only for servers in managed mode.

- **Needs site traffic.** The scoring reads the same requests as the traffic summary, so it only runs while the plan
  samples `traffic`, and a site's visitor address must be in its log (see "Visitor address behind a proxy").
- **Evidence.** Requests that fire an attack rule are collected per address for 10 minutes. Every rule counts once per
  site and path, for at most 3 paths (web shells, command injection, attack tools: 40 points), 2 paths (SQL injection,
  XSS, traversal, file inclusion: 25 points) or 4 paths (looking for configuration and backup files: 10 points). An
  address would be blocked from 100 points and at least 3 different attack requests, or with 20 login attempts.
  Repeating one request adds nothing, one request is never enough, and looking for configuration or backup files alone
  never reaches the threshold. The numbers come with the policy; the agent refuses values that would let a single
  request decide.
- **IPv6** visitors are judged per /64 network: whoever has one address of it has all of them. An exempt address
  exempts its /64.
- **Duration.** 1 hour, 24 hours for the second time, 7 days from the third; after 30 quiet days it starts over.
  Requests that arrive during that time are counted as "would have been stopped".
- **Never scored.** Loopback, private, link-local and shared (`100.64.0.0/10`) networks, NAT64 (`64:ff9b::/96`), Cloudflare, the server's own
  addresses, and what the policy lists: addresses the account's users open the panel from, search engine crawlers by
  their published address lists (the User-Agent is not trusted) and the allow list kept in the panel.
- **What is sent.** With the heartbeat, per decision: the address, start, end and score, request counts, up to 5 sites
  and up to 10 rules with the masked path they fired on. No query string, User-Agent or raw log line.
- **Switches.** `[ips] enabled = false` in `policy.toml` keeps it off whatever the panel says. It is also off with
  `[traffic] enabled = false`, `[metrics] enabled = false` or `[traffic] sources = false` (no visitor address may leave
  the server).
- **Limits.** 20,000 scored addresses with 100,000 pieces of evidence together (those seen longest ago make room), 5,000
  running and 1,000 ended decisions; decisions that do not fit are counted as dropped.

## Projects and packages

When the API asks for it (heartbeat response `apps`, protocol §19), the agent lists the PHP and Node.js projects on the
server and the versions of their packages every few hours, so the panel can show known vulnerabilities.

| Type | Recognized by | Versions from |
|---|---|---|
| `laravel`, `codeigniter4`, `codeigniter3`, `composer` | the framework among the packages, otherwise `composer` | `vendor/composer/installed.json` (what is installed), else `composer.lock` |
| `codeigniter3`, `codeigniter4` without Composer | `system/core/CodeIgniter.php`, `system/CodeIgniter.php` | the version constant in that file |
| `npm` | a lock file; the first one present counts | `pnpm-lock.yaml`, `yarn.lock` (classic and newer), `package-lock.json` |

- **What is sent.** The project's path and type, the package names and versions, and whether a package is used for
  development only. No file content, project name, URL or author. Branches (`dev-main`), links and repository URLs are left out.
- **Development packages.** The mark comes from `composer.lock`, `installed.json` (Composer 2), `package-lock.json` and
  `pnpm-lock.yaml`. `yarn.lock` does not tell, so its packages are never marked; neither is a package in doubt.
- **The inventory only reads files.** No `composer`, `npm`, `git` or any other command runs: started as root inside a customer's
  directory they would execute that customer's configuration. A test proves that the code has no way to start a process.
- **No symbolic link is followed** below a scan root, also not one that is swapped in during the scan. Where a deployment
  tool keeps `releases/` next to a link `current`, the link is read, and only the release it names is listed, as
  `<site>/current`.
- **Where it looks.** The scan roots (homes, sites, `extra_scan_roots`), 6 levels deep. Not entered: hidden directories,
  `node_modules`, `vendor`, WordPress core and `wp-content` (plugins bundle packages the site owner cannot update), mail,
  and mounts without a local disk (network, FUSE).
- **`extra_scan_roots` may be links themselves,** and are followed. Do not name a directory there whose parent a customer
  can write to: the customer could replace it with a link to another account.
- **Limits.** 20,000 directories and 5 minutes per root, 300,000 directories and 30 minutes in total, 16 MiB per file,
  10,000 packages per project, 2,000 projects and 300,000 packages in total. A lock file with a
  line or key over 64 KiB is refused. One root gets at most half of what is left of the totals, and each scan starts with
  another one, so that one account cannot keep the others out. The walk rests about half of the time. When a limit is
  reached or a file cannot be read, the snapshot is marked incomplete. A project the API does not accept (over 2 MiB
  compressed, for example) is left out in the same way; the others are still sent.
- **Switches.** `[apps]` in `policy.toml`: `enabled = false`, `settings = false`, `files = false`, `exclude_paths`,
  `exclude_packages`. They apply within minutes. Switching the inventory off is reported in the heartbeat, so that the API
  deletes what it has stored.

### Package updates

Off by default and switched on per server in the panel. A signed `packages_plan` command asks which Composer packages of a
project would move to which version (protocol §24): those with a known vulnerability (`fix`), named ones (`update`), all
within `composer.json` (`all`), or what `composer install` would do (`install`). It is a preview: **no file of the project
changes.** `packages_apply` then makes exactly the changes of a preview, and `packages_rollback` takes them back, see
[Making an update](#making-an-update).

- **Composer never runs as root.** The agent reads the project, chooses user and PHP version, and starts a transient systemd
  service, `towerhound-packages-*`. In there this same binary runs as the owner of the project and calls Composer with a copy of
  `composer.json` and `composer.lock` in memory, with `--no-plugins --no-scripts`. A test proves that the root side starts
  nothing but systemd.
- **The process gains nothing.** Code of the project could run in it: these two options have been bypassed before. So it
  has no privileges, the disk is read-only but for one directory of the project while an update is made, also by way of other processes of the same user (a user namespace of its own), unix sockets are closed (`docker.sock`, MySQL, Redis), and so are private networks,
  the metadata address of clouds and the server's own addresses. It gets 1.5 GB of memory, one CPU, 64 processes and
  15 minutes.
- **It checks these limits itself** before it starts Composer, one by one, because systemd accepts settings it cannot enforce.
  If one does not hold, nothing starts (`sandbox_unavailable`).
- **DNS.** A DNS server in a private network or at a loopback address is opened for port 53 only, by a rule in a table of its
  own, `inet towerhound_packages`. It exists while Composer runs and does not depend on `firewall off`.
- **The owner** is the user all of project directory, `composer.json`, `composer.lock` and `vendor` belong to; it never comes
  from the panel. Refused are root, system accounts, `nobody`, mixed owners, and a user of the web server unless the configuration of
  nginx and Apache shows that there is one site only.
- **PHP** is the version of the site's PHP-FPM pool. Without a clear answer a person chooses in the panel; only the version
  is sent, never a path.
- **Composer** comes from `https://get.towerhound.com` with a record signed by the offline release key, never from the server.
  Its digest is checked before every run. A second signed record says which versions must not run any more; it is renewed daily,
  and after 7 days without a new one nothing runs. 2.11.4 is the oldest version in any case.
- **Policy.** Versions with a known vulnerability and malicious packages are blocked, and except for `fix` a version
  has to be 3 days old.
- **What is sent.** Names, old and new versions, and how the project is deployed. Composer's output stays on the server, in
  `/var/lib/towerhound/packages/<id>/output.log`, readable for root only. All previews together take 256 MB at most.
- **Limits for the files of a project.** `composer.json` 1 MB with 1,000 plugins and 1,000 repositories, `composer.lock` 16 MB with
  10,000 packages, and 10 seconds to read them.
- **Not managed:** projects that need a Composer plugin, take packages from a directory of the server, have their own
  `vendor-dir`, or run on PHP older than 7.2.5; servers without systemd 239 or cgroup v2; installs without root.
- **Switches.** `[packages] enabled = false` in `policy.toml` refuses the command whatever the panel says, without a restart;
  so do `mode = "monitor"` and `[apps] enabled = false`. An `allow` list without `packages_apply` leaves only the previews.
  Your own Composer repository in a private network needs its address in `allow_hosts`.

#### Making an update

The new `vendor` directory is made completely beside the old one and then takes its place in one step. Until then the site
runs on the old one, and afterwards the agent looks whether the site still works.

1. **The preview still holds.** It is an hour old at most, and project directory, owner, `composer.json` and `composer.lock` are
   the same as then; otherwise `plan_stale`. A project that a deployment brings to the server (git, `releases/`, a `REVISION`
   file, Plesk Git) is never changed (`deployed_by_git`).
2. **Daily limit.** 20 updates per server and 5 per project in 24 hours. These numbers are in the program: neither the API nor the
   panel can change them, and the clock is the server's own. If the count cannot be read or stored, there is no update.
3. **Backup** of `vendor`, `composer.json` and `composer.lock` to `/var/lib/towerhound/packages/changes/<id>/`, readable for root only,
   at most 1 GB, and 5 GB stay free there. Root stores what the process as the owner sends and never opens it. If `vendor`
   has packages Composer did not install, or files of another user, the update stops here (`vendor_modified`, `owner_mismatch`).
   So it does when a PHP file, a link or a file above 64 KB lies at the top of `vendor`; smaller files of another kind, such as `.htaccess`, are taken over.
4. **New packages.** Composer fills a directory with a random name, `.th-<32 hex digits>`, and can write to nothing else, not even to the
   project. If the web server hands out the project directory itself (CodeIgniter 3), that directory is made above the document root
   and comes into the project only when every file is there. Without such a place, or with SELinux, an
   `.htaccess` file closes it, which nginx alone does not read; then the random name is what protects it.
5. **Swap.** In a process without network and without Composer: `vendor` and the new directory change places with one system call,
   then `composer.lock` is replaced. `vendor` keeps its permissions and files such as `vendor/.htaccess`. With Laravel the two
   files `bootstrap/cache/packages.php` and `services.php` are deleted; Laravel makes them again.
   PHP-FPM still has the old autoloader in OPcache then, for `opcache.revalidate_freq`, which is 2 seconds unless it was changed. A
   request in that time can end in an error when a package moved its classes. The next step allows for that.
6. **Does the site work?** The agent asks this server's own web server for the home page of the sites of the project, and for one more address if
   the panel names one, before and after. If a page that worked answers with a status of 500 or more or not at all, twice
   or at the last of three attempts, the old packages are put back at once (`health_failed_rolled_back`). This is not
   counted in the daily limit and never refused. **Only these pages are checked**: a working home page does not prove that everything works.
7. **Cleaning up.** A process as the owner deletes the old directory. Root never deletes in a project.

If the earlier packages cannot be put back (`rollback_failed`), for example because somebody changed `composer.lock` meanwhile, they
stay in `.th-<32 hex digits>` in the project. The agent tries again when it starts, or before the next update of the project, but only
within 24 hours and only while the site does not work, the address named in the panel included: later it would undo what a person repaired.

If the agent or the server stops in between, the next start finishes the update or takes it back, depending on how far it
was. `packages_rollback` puts the backup in place by the same steps and checks; it needs the `composer.lock` the update made, and
counts in the daily limit. Like an update it stops when something in `vendor` would be lost. Backups stay for 14 days, the last 3 of each project.

What the agent does not do: it runs no `artisan` command and no database migration, restarts neither PHP nor queue workers
and changes neither `composer.json` nor the versions it allows. Where OPcache does not look for changed files
(`opcache.validate_timestamps=0`), PHP has to be restarted by hand, and the check says nothing until then.

### Checks of PHP projects

After the walk the agent checks every PHP project it found (protocol §19.5). The results travel with the inventory.

| Check | How | Switch |
|---|---|---|
| Debug mode | One switch per framework: `APP_DEBUG` (Laravel; of the cached configuration if there is one), `CI_ENVIRONMENT` (CodeIgniter 4), the default of `ENVIRONMENT` in `index.php` and `CI_ENV` in `.htaccess` (CodeIgniter 3) | `settings` |
| Readable from the web | Asks this server's own web server for `.env` and for one file in `storage/`, `writable/` or `application/`, and compares the answer with the file on disk | `settings` |
| CodeIgniter 3 core | PHP files in `system/` against built-in checksums of the official 3.0.0 to 3.1.13 releases | `files` |
| Changed PHP files | PHP files that are new or different although nothing was deployed | `files` |

- **No value from `.env` is sent, stored or logged.** The switch leaves the reading function as on, off or unknown. The
  start of `.env` is compared with the web server's answer in memory; only "readable: yes or no" remains.
- **The requests stay on this server.** Host names, document roots and addresses come from the nginx (`nginx -T`) and
  Apache configuration, ports 80 and 443 only. An address that is not one of this server's own is not asked, redirects are
  not followed, and no PHP file is requested. They show up in the access logs as `towerhound-agent/… check/…`; the
  traffic summary and the attack detection leave them out. The name alone is not enough for that: the line must come from
  one of this server's own addresses and belong to a request the agent really made. In user mode the configuration is not
  readable, so this check gives no answer.
- **"Not readable" needs every answer.** One site that hands out the file is enough for "readable". "Not readable" is
  reported only when every host name whose document root covers the project has said so, on every port. Otherwise the check
  gives no answer and the earlier result stands: a site that fails or takes longer than 5 seconds, more than 20 host names
  for one project, or more than 30 seconds in total.
- **Links in a document root** are followed only to something that belongs to the owner of the link, like
  `SymLinksIfOwnerMatch` of Apache. An account can otherwise point its site at the directories of the others.
- **What counts as a deployment.** A change of `composer.lock`, `vendor/composer/installed.json`, a Node.js lock file, the
  framework version, the git commit that is checked out (also of a parent directory), the directory in `releases/`, or
  `REVISION`. The files found then are the new reference. Files that changed in the last 30 minutes wait for the next scan,
  because the deployment may still be running. They wait once: when the scan before has already waited, everything is
  reported at once.
- **A deployment does not clear a finding.** A file that was reported and is still there unchanged stays in the list, also
  when somebody puts a lock file next to it, so that its directory becomes a project of its own. A difference in the
  CodeIgniter 3 core stays until the files are compared again; a version number that does not exist does not clear it.
- **Without git, `releases/` or `REVISION`** an upload cannot be told from tampering. Changes in the project's own code are
  then marked as such (`deploys: false`); `vendor/` and `system/` are judged as usual.
- **Not watched:** directories the application writes to (`storage`, `writable`, `cache`, `logs`, `tmp`, `var`, …),
  `node_modules`, hidden directories, WordPress, Composer's class lists, and what is more than 40 directories deep. The
  malware scan covers them.
- **Limits of the method.** The first scan takes the files as they are. A change that falls between the same two scans
  as a deployment is not noticed, and somebody who can write to the project can also imitate a deployment or change the
  project so that it is taken for another one. It finds forgotten edits and simple break-ins; it does not replace the
  malware scan.
- **Storage.** Checksums are kept in `/var/lib/towerhound/apps/` (mode 0600), up to 60,000 PHP files and directories per
  project and 2 million files in total. The room does not depend on the file names: at most 4 MB per project and 160 MB
  for all of them, and one account gets at most half of what is left. A file is read again only when its size, times or
  inode changed. The checks take at most 30 minutes and rest half of the time.

## System packages and restarts

When the API asks for it (heartbeat response `system`, protocol §25), the agent lists the packages of the operating system every few
hours, the updates the package manager already knows, and whether a restart waits, so the panel can show them. It only
looks: it downloads no lists, installs nothing and restarts nothing.

| | Debian, Ubuntu | AlmaLinux, RHEL, Rocky, CloudLinux (8 and newer) |
|---|---|---|
| Installed | `/var/lib/dpkg/status` | `rpm -qa` |
| Updates | `apt-cache policy` | `dnf -C repoquery --upgrades` |
| Age of the lists | when apt last fetched or confirmed the `InRelease` file | `dnf -C -v repolist` |

- **No trace on the server.** The package managers run in a transient systemd service, `towerhound-system-*`: this same
  binary, with a read-only disk, no network, none of root's privileges, no view of home directories, password hashes, SSH keys
  and the agent's own files, 1.5 GB of memory at most and the lowest priority. They
  get their caches as links in memory. They take no lock, so they neither wait for an update that runs nor hold one up.
- **The lists are as old as the server lets them get.** The agent does not refresh them. The panel gets the time of the last
  refresh per repository and says so when it is long ago; an old list that names no update proves nothing. A configured
  repository whose list never arrived is reported too (`apt-get update --print-uris` names them without fetching anything).
- **Cost.** About 2 seconds of CPU and 70 MB of memory for 930 packages with apt; about 15 seconds and 190 MB with dnf, which starts four
  times.
- **Restart.** The running kernel is compared with the newest installed one of the same flavor. A kernel the packages do not
  know (of the provider, for example) or a container is reported as such. `/run/reboot-required` and updates of libc, D-Bus and
  systemd since the last boot count too. Services that still use a library file that was replaced are listed by name; which
  file it is stays on the server. A process with an extremely long memory map is passed over and its service logged.
- **What is sent.** Package names, versions and architectures; the names of repositories, never their addresses. A name is
  sent only if it is known not to be part of an address: for apt what the Release file says, for dnf an id that `repolist` shows and
  that was not made out of the address. Every other one is sent as `custom`.
  Also PHP versions with the sites that use them, and whether automatic updates are on.
- **Not visible:** programs compiled by hand, `/usr/local`, `/opt` without a package, and what runs in containers.
- **Not available** without root, without systemd 239, and with other package managers.
- **When.** At the interval of the API, and a few minutes after packages changed on the server.
- **Switches.** `[system] enabled = false` in `policy.toml` stops it within a minute and makes the API delete what it has.
  Packages in `exclude` are listed as held. `[metrics] services = false` and `exclude_services` keep services out of
  it, `[traffic] exclude_sites` sites.

## Failed SSH logins

When the plan lists the `ssh` kind (lower bound 60 s, default 300 s), the agent counts failed SSH logins per remote
address and sends the counts with the metrics (`samples[].ssh`, protocol §20). It only observes: nothing is blocked.

- **Source.** The systemd journal (`journalctl`, only entries logged by root under the names `sshd`, `sshd-session` and
  `sshd-auth`), else `/var/log/auth.log` (Debian, Ubuntu) or `/var/log/secure` (RHEL, AlmaLinux, Rocky Linux). It is read
  once a minute from where it stopped; the first time it starts at that moment, the past is not sent. Without root the
  records are usually not readable; the panel then says so.
- **What counts.** Every rejected password. A connection that named a user and ended without one, as on servers that
  only take keys, counts once. The steps of an ordinary login (`Failed none`, `Failed publickey`) do not count.
- **What is sent.** Per period: the number of attempts and of addresses, and for the 50 busiest addresses the count with
  the first and last time. **User names, successful logins and log lines never leave the server.** The user name is
  chosen by whoever connects, so the address is taken only from the place where sshd writes it.
- **fail2ban.** If fail2ban runs, the agent says so and whether a jail watches SSH (`fail2ban-client status`, read-only).
- **Switch.** `[ssh] enabled = false` in `policy.toml` stops the reading whatever the panel says; the panel is told only
  that it is switched off. `[metrics] enabled = false` stops it as well.

## Command execution

A command that passes every check (§6.2 steps 1–10) is recorded as `started` in `state.json` (fsync) before anything
runs, reported as `running`, executed, and its terminal result is stored before it is sent, so a redelivered command is
never run twice.

- The engine is started by absolute path, without a shell, with `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LANG=C`,
  `LC_ALL=C`, in its own process group. Per-action timeouts: scans 5 min (they start in the background), `kill` 2 min,
  `quarantine` 10 min, `clean` 30 min, `restore` 10 min; on timeout the group gets SIGTERM, then SIGKILL after 10 s.
- Under systemd the command runs in its own transient scope (`towerhound-command-<id>`): it keeps the agent's sandbox,
  but a background scan or a quarantine is not killed when the agent restarts (e.g. after a self-update). If the
  agent restarts while a command runs, the result is reported as `failed` / `agent_restarted`.
- Scans run behind everything else on the server: all their processes have nice 19, which also gives them the lowest
  best-effort disk priority, and under systemd 232 or newer the scope has `CPUWeight=10` and `IOWeight=10` (a normal
  service has 100). A scan still uses the CPU nobody else wants; the number of workers stays the engine's own setting.
  The other commands keep the normal priority.
- The engine's own daily scan gets the same: at start, every 6 hours and on `scanner ensure` the agent writes a marked
  block to the file the engine keeps for settings of its daily job. Other lines in that file stay as they are. The block
  stays if the agent is removed and the engine is kept. In user mode the daily job itself starts its scan with low
  priority.
- **A file in the quarantine stays there until somebody decides about it.** The engine's daily job would delete it after
  21 days; the same block keeps it from doing so, also while the agent is stopped. Temporary files and scan reports are
  still deleted after that time (or the number of days set on the server). In user mode the job never touched the
  quarantine.
- `quarantine` and `clean` need the report of the scan, and a file can wait longer than 21 days for a decision. Every 6
  hours the agent therefore renews the modification time of the reports that are still needed: for each detected file
  that is in its place or in the quarantine the latest report that has it. If the agent does not run for weeks, such a
  report can be deleted; the command then answers `not_in_report` and the file has to be scanned again.
- `restore` of a file that is not in the quarantine any more runs nothing and answers `missing`.
- File names are bytes, and JSON cannot carry those that are not UTF-8. They are sent as `\xHH`, for example `b\xFC.php`; a
  backslash in front of such digits in a name is sent as `\x5C`. So every file has a name of its own in the panel, and it
  is restored under the exact name it had. Detections from version 0.1.24 and earlier have U+FFFD there. They can still be
  treated, unless several files fit.
- `quarantine` and `clean` are about **one file**. The command names it and the scan that detected it; a file the report
  of that scan does not have is refused (`not_in_report`), so the API cannot make the agent touch any other file. The
  engine itself only knows "all files of a scan", so the agent writes a list with this one file for it and removes the
  list afterwards. Other detections of the scan stay where they are. The older form of the two commands, with a scan
  only, is refused (`invalid_args`).
- `clean` works on a private copy. The original moves to the quarantine and the cleaned copy takes its place, with the
  same owner and permissions, only if the engine has removed the code and finds nothing in the result. Otherwise the file
  is not touched (`unchanged`); the engine has cleaning rules for a few signatures only. The original can be restored.
- The result carries the last 64 KiB of combined output and an action-specific `result`: the started scan's ID for
  scans (looked up in the list output for up to 15 s), and the per-file outcome (`quarantined`, `cleaned`,
  `restored`, `unchanged`, `missing`) for `quarantine`, `clean` and `restore`. Engine output is sent to the API only;
  it is not written to the agent log.

### Who is blocked

Reaching the threshold is not enough. A line in an access log can carry an address that was never there, and a visitor
can send requests they know nothing about, so an address is only blocked for evidence that shows both:

- **The address connected itself.** The web server must log the address of the connection. As soon as it takes the
  visitor's address from a header (`set_real_ip_from` in nginx, `RemoteIPHeader` in Apache), whoever connects from a
  trusted network chooses the address in the log: Cloudflare's networks are open to everybody, and this server itself to
  every hosting account on it. Such decisions are listed as `held_by: proxy`. The same goes for a log a hosting account
  can write to, and for Apache or LiteSpeed logs behind another web server.
- **It wanted the request.** An image, a link, a form or a script on another site can make its visitor's browser request
  any address here. Only requests such a page cannot cause count: with a request target no browser sends (`../` in the
  path, raw quotes or angle brackets), and logins sent from the site's own login page. The User-Agent proves nothing: a
  script can choose it in Firefox. Everything else is listed as `held_by: page`.

This lets many attackers through, on purpose: blocking a visitor who did nothing is worse. Two things it cannot tell: a
service that requests addresses for others (web hooks, monitoring) and does not clean them up can be made to look like an
attacker, and a site can make its own visitors log in to itself over and over, which is why blocks for logins alone have
limits (see below). Observing decides alike, so the list shows beforehand who would be blocked. An address that is a proxy
or a load balancer in front of the server belongs into the allow list or into `trusted_proxies`: all its visitors share
it.

### How they are blocked

- **A table of its own**, `inet towerhound_auto`, that has nothing to do with the port access rules and their revisions.
  It can close TCP 80 and 443 and UDP 443 and nothing else. A port of these on which something else than a web server
  answers (SSH, a hosting panel, a VPN, `sslh`, HAProxy, a program the agent cannot name) is left out, and so is one that
  nginx passes on without looking into it (`stream`). Connections that are already open are cut too.
- **Time.** While blocking is on, the logs are read every 5 seconds. The entries end by themselves in the kernel, and
  every entry has to be confirmed by the agent at least every 15 minutes: if the agent hangs or is killed, everybody is
  let in again.
- **Circuit breaker.** After 50 new addresses in 10 minutes, or 1,000 at once, no further address is blocked until
  somebody starts blocking again in the panel. The addresses blocked until then stay blocked for their time. An IPv6
  /48 counts as one address, and no more than 50 of its /64 are blocked. The numbers come with the policy.
- **Limits for logins.** Addresses blocked for logins alone do not count for the circuit breaker, so that no site can open
  it with its own visitors. They have limits of their own: 10 new ones in 10 minutes because of one site, 50 because of
  all sites, and 500 at once. Above that they are listed as `held_by: logins`, and everything else goes on.
- **No API, no blocking.** If the API did not answer for 5 minutes the list is emptied, and nobody is blocked until it
  answers again.
- **Restarts.** The list is empty when the agent starts and when it stops. Only a new attack blocks an address again.
- **Switches.** `towerhound-agent firewall off` lets everybody in at once. Blocking also needs the permission
  `firewall_apply` in `policy.toml` and `[firewall] enabled`; see [Port access rules](#port-access-rules-firewall) for the
  requirements.

## Known bad addresses

Optional, off by default and switched on per server in the panel (part of the paid plans) with a signed `ip_list` command
(protocol §21): the agent blocks the addresses of a list that TowerHound collects from public sources. The list is the one
WordPress sites with the TowerHound plugin can use.

- **Signed.** The agent downloads the list from the API and checks its signature against a public key in the binary, its
  format and its version: an older list than the last one is refused. A new one is loaded within minutes of its release.
- **A table of its own**, `inet towerhound_list`, that has nothing to do with the port access rules and their revisions. It
  closes every TCP and UDP port of this server to the listed addresses, SSH included. Requests that come through a proxy
  or a CDN carry its address, not the visitor's, so the list does not stop those visitors. Ports that Docker publishes are
  not covered: the kernel forwards that traffic to the container.
- **Always passes:** TCP connections that are already open, answers to the server's own connections, loopback, the addresses
  of this server, those the users of the panel opened it from in the last 30 days, the allow list of the server in the
  panel, and `trusted_proxies` in `policy.toml`. Cloudflare is never on the list; enter any other proxy, CDN or load
  balancer in front of the server there, or a listed one would take all of its visitors with it. An address
  or CIDR block that a port access rule allows on a port keeps its access to that port.
- **Never for good.** The kernel applies the list for 15 minutes after the agent last confirmed it: if the agent hangs or is
  killed, everybody is let in again. The same happens when the API did not answer for 15 minutes or says that it has no
  list for this server (the plan ended), when the agent stops, and when the list is older than 30 days.
- **Locked out?** Opening the panel from the listed address lets it in, within 15 minutes; so does an entry in the allow list,
  at once. On the server's console `towerhound-agent firewall off` removes every table.
- **Size.** 5,000 single addresses take about 2 MB of kernel memory and 100,000, the most the agent loads, 37 MB. While it loads
  them, `nft` needs 32 and 83 MB for a moment. (Debian 12, kernel 6.1, nft 1.0.6)
- **Sources.** `towerhound-agent firewall status` and the panel name them with their licences.

It needs what the [port access rules](#port-access-rules-firewall) need, the permission `firewall_apply` in `policy.toml` and
`[firewall] enabled`.

## Blocked addresses without root (cPanel)

Optional, off by default. On a cPanel account the agent runs in without root ([user mode](#user-mode-no-root)) it blocks the
addresses and networks a person entered in the panel, 200 at most, with a signed `site_blocks` command (protocol §23). It
does so for the **sites** only: ports, the firewall, SSH, mail and the panel of the host are out of reach for an account.

The agent keeps a marked block at the top of the `.htaccess` in the document root of every site of the account:

```apache
# BEGIN addresses blocked by TowerHound
# Written by the TowerHound agent. Change the addresses in the TowerHound panel, not here.
<If "(req_novary('X-TowerHound-Check') == '…' && (…)) || -R '203.0.113.7' || -R '198.51.100.0/24'">
<IfModule mod_access_compat.c>
Satisfy All
</IfModule>
Require all denied
</If>
# END addresses blocked by TowerHound
```

- **Nobody else notices.** The web server applies `<If>` last and only to the visitors it matches. `Deny from` and
  `Require not ip` depend on the rules around them: they can fail to block, or open a folder that was closed
  (`internal/siteblock/block_apache_test.go` shows the latter on a real Apache).
- **Your rules stay.** Nothing outside the marks is changed, and removing the last address gives the file back byte for byte;
  a file the agent created is deleted. The file is replaced in one step, keeps its permissions, and is left alone when it is
  a link, belongs to somebody else, changed in the meantime, or when the lines between the marks were edited. When the block
  cannot be taken out for one of these reasons, the panel names the site.
- **Limits.** 200 addresses and 300 sites; the panel names the sites beyond that. Addresses of Cloudflare are refused, because
  every visitor of a site behind it comes from one.
- **Checked.** The agent first tries the block in a folder of its own (`towerhound-check-…`, gone after a moment), then in the
  site, with requests to this server that count as blocked because they carry a random token. The panel says "checked" only
  when HTTP and HTTPS both refuse. A site that does not answer on this server is not touched. If the web server ignores the
  block or the site does not work with it, the block is taken out again, or the list before is put back when that one worked.
- **Kept under load.** A site under attack answers with errors that have nothing to do with the block. So the block is only to
  blame when the page never answers as before while it is there and always does without it, for a site that already had a
  block twice in a row. To find that out the block is lifted for a few seconds. Otherwise it stays, and the agent checks again
  after ten minutes. A block that was found to do harm is tried again after ten minutes as well, and only once a day when the
  result is the same.
- **When.** A change in the panel arrives with the next command, usually within seconds, and applies as soon as the file is
  written. Every five minutes the agent looks whether a site has replaced its file, every 30 minutes for new sites.
- **Stays** while the agent is stopped or the API cannot be reached, like the port access rules. The agent takes the block out
  when it is switched off in the panel, when `policy.toml` says `[firewall] enabled = false` or does not permit
  `firewall_apply`, when the server is removed from the panel, and on `uninstall`.
- **Behind a proxy or CDN** the web server sees the proxy's address, unless the host restores the visitor's. Pages a cache in
  front of the web server hands out are not covered either.

Not available without root, on purpose:

- **Known bad addresses.** The web server reads `.htaccess` again for every request. The list has thousands of ranges; 5,000 of
  them made a request about 12 ms slower in a test with Apache 2.4.66, 200 less than 1 ms.
- **Automatic blocking.** [Attack scoring](#attack-scoring-and-blocking) can list the attacking addresses, but it does not
  block them. The agent cannot read the configuration of the web server and so cannot tell a visitor's address from that of
  a proxy, and on shared hosts the lines of the access log can arrive hours late.

## Real-time protection

Files that are written or moved into the sites are scanned within about a minute. The panel switches it on per server; the
heartbeat response repeats the setting, so it also ends with the plan. As root it needs systemd; without root it works
differently in some points, see [Real-time protection without root](#real-time-protection-without-root).

How it works (`internal/realtime`):

1. **Watching.** The kernel reports changed files (fanotify, whole file systems, so the number of directories does not
   matter). Nothing runs while the disk is quiet.
   - *Full mode* (Linux 5.9 or later): written and moved files by directory and name. A directory that is moved into a
     site is read as a whole.
   - *Limited mode* (older kernels, e.g. version 8 of the enterprise distributions): written files only. They are kept open
     until the window ends, so a file that is uploaded elsewhere and then moved into place is found where it ends up. An
     existing directory that is moved into a site is not seen; the weekly full scan finds it.
   - Files are scanned whoever owns them, also those that root copied into a site. The directories of the agent and of the
     engine are never watched, so nothing they write starts a round.
   - Watched are the scan roots without mail, logs, statistics and the private directories of the accounts. In cache,
     session and temporary directories of a site only files that a web server or a shell may run are scanned.
2. **Checking.** Changes are collected for 15 seconds and checked in a round that leaves no record. An account with more
   than 100 changed files goes through a queue of its own, so that a restore does not hold up an upload elsewhere. The
   agent applies the limits of the daily scan itself: no files above 2 MB, and the engine's lists of ignored
   paths and name endings. An ignored path of the server itself (e.g. `/usr/local/tool`) covers only that place, not a
   directory of a site with the same path in its own. The engine reads copies (`/var/lib/towerhound/realtime/*/files`, at most 256 MB at a time, gone
   after the round). After a failed round its accounts go on one by one, apart from all others for an hour; a file the
   engine cannot check makes the state `error` for half an hour.
   An account is a home directory, a domain or a directory in `/var/www`. If it belongs to root (e.g. `/var/www/clients`
   with one directory per customer) or comes from `extra_scan_roots`, each customer in it is an account of its own, named
   after the user of its topmost directory, leaving out those of root and of the owner of the whole:
   `/var/www/clients//5001`. Ids lent to a user in `/etc/subuid` count as that user; without a user in `/etc/passwd` the
   directory itself is the name: `/var/www/clients//./client1/web1`. Files that another user writes there count
   separately: `/var/www/clients//5001//33`. Sites that all belong to one user cannot be told apart. If the directories of
   the customers are in one that belongs to a further user, their files are queued and reported separately, but catch-up
   scans and directories moved as a whole read all of them as one.
3. **Reporting.** Only files with hits are scanned again on record, one scan per account. That scan reaches the panel like
   every other one and can be used to quarantine; nothing is ever quarantined by itself. An account gets ten such scans at
   once, then one every 15 minutes. The agent reads the record of each scan: a file that is missing in it, because it
   changed meanwhile, is checked again up to three times. The heartbeat names the files with malware that no record has:
   those still in place, all of an account where this happens three times within a day, and files whose name the engine
   cannot record (a line break or invalid UTF-8).
4. **Making up.** After a start of the agent, an overflow of the kernel's queue, too many open or queued files, or a
   failing engine, the files that changed in the last day are queued and checked in the same way (at most once an hour).
   This is done account by account and, when only one account missed something, for this one only. If an account cannot be
   read as a whole, the others go on, the state is `error` and the account is tried again.

Each run of the scanner engine is a transient systemd service (`towerhound-realtime-*`): at most 512 MB, no network for
the checks, the sites read-only, its own temporary directory. When the protection is switched on for the first time, two
engine settings are written once: the daily scan covers two days instead of one (a longer period stays) and hits of checks
send no daily mail. They stay when it is switched off.

If the engine's own file monitor runs, the engine skips its daily scan. The agent reports that and scans the files of the
last two days itself, once a day.

Known limits: a file that is kept open for writing is seen when it is closed; a hard link to an existing file raises no
event; network file systems cannot be watched and are reported.

`towerhound-agent status` shows the state: `on`, `limited`, `unsupported` or `error` with a reason (`kernel`,
`not_permitted`, `file_system`, `systemd_missing`, `no_sites`, `scanner_missing`, `scan_failing`, `watch_limit`, `failed`).

### Real-time protection without root

An account without root cannot watch a whole file system. In [user mode](#user-mode-no-root) the agent puts a watch on every
directory of the home directory instead (inotify). Queues, rounds, reports and catch-up scans are the ones described above.

- **Watched** is the home directory without mail, logs, statistics, the trash, its top-level `tmp` and the files of the agent
  itself; `extra_scan_roots` come in addition. New directories get their watch as soon as they appear, and the files that were
  in them before are checked too. Moved files and directories are seen, also on older kernels, and so are new
  hard links; what is written later under a name outside the watched directories raises no event.
- **Limit.** The kernel allows a user a number of watches (`fs.inotify.max_user_watches`). The agent takes at most 90 % of it and
  never more than 100,000, starting with the upper directories. If that is not enough, the state is `error (watch_limit)`: the
  heartbeat says how many directories are left out and names the first 20, the others stay watched, and the agent tries again
  every ten minutes.
- **Lost events.** After an overflow of the kernel's queue the agent reads the whole tree again and checks the files changed
  in the last day. If the home directory itself disappears, the state is `error` until it can be watched again.
- **Rounds.** There is no systemd to limit them. The engine runs as a child process with a low priority, one run at a time, and
  a run that takes too long is killed with everything it started. It works in a directory of links to the installed engine with
  temporary files of its own (`~/.towerhound/var/realtime/*/engine`), so it does not get in the way of the daily scan.
- **Not watched** are directories the account cannot read and network file systems; both are reported. A directory
  that can be read again is watched within minutes, and a changed file that could not be read is checked once it can be.
- If the agent stops, nothing is watched until `supervise` has started it again (within a minute); the next catch-up scan
  checks the files changed meanwhile.

## Port access rules (firewall)

The panel can allow or block an IP address, a CIDR block or a country per port (TCP, UDP or both). Rule sets arrive
as signed `firewall_apply` commands; the agent never opens a port and never touches another tool's rules.

- **Own table only.** The rules live in one nftables table, `inet towerhound`. Its input chain runs at
  priority -5, in front of the iptables-nft filter chains (Plesk Firewall, ufw, firewalld, CSF, fail2ban and Docker keep
  their own tables and chains). A packet must be accepted by every base chain on the hook, so these rules can only
  restrict further: a port the host firewall closes stays closed. The table is replaced in a single `nft -f` transaction.
- **Always passes:** replies to connections that are already open (`ct state established,related`; an open SSH
  session is not cut and the agent's own connection to the API keeps working), loopback, IPv6 neighbour discovery.
- **Order.** The group of the port is checked first, then the all-ports group. Within a group a single address beats a
  CIDR block (longer prefix first), a CIDR block beats a country, and allow wins on a tie; the agent flattens this into
  disjoint allow and deny interval sets. Not listed: an allowlist group drops, a denylist group hands over to the next
  group and finally to the host firewall. Rules with an end time are dropped by the agent when they expire (the table is
  rebuilt).
- **Confirm or roll back.** Before loading a rule set the agent schedules transient systemd timers
  (`towerhound-firewall-guard-<revision>-auto|user-…`); if they cannot be scheduled nothing changes. The new rules are
  kept only if a heartbeat that started after the load reaches the API within `auto_timeout` (60 s), and, for changes to
  SSH, the hosting panel or all ports, if the user confirms them in the panel within `confirm_timeout` (300 s).
  Otherwise the last confirmed rule set is loaded again (or the table removed). The timers run outside the agent's unit:
  a stopped, killed or crashed agent cannot leave unconfirmed rules behind.
- **Reboots.** nftables rules do not survive a reboot. On start the agent loads the last confirmed rule set; a pending
  one is loaded again only if the machine did not reboot and its window has not ended. If the agent does not start,
  there are no TowerHound rules.
- **Drift.** Every minute the input chain of the table is compared with what was loaded; if something removed the table
  or changed the chain (`nft flush ruleset`, a firewall tool flushing everything) the rule set is loaded again and
  reported. Set elements are not compared: listing them takes about half a second with large country sets.
- **Countries.** Only the lists of the countries the rules name are downloaded, and each must match the SHA-256 in the
  signed command.
- **Switches.** `towerhound-agent firewall off` (until `firewall on`) and `[firewall] enabled = false` in `policy.toml`
  remove the table whatever the panel says. `firewall_apply` is also off in monitor mode and when an `allow` list in
  `policy.toml` does not name it.
- **Requirements.** Root install, `nft` (nftables), Linux 4.10 or newer, systemd. Otherwise the heartbeat reports
  why (`user_mode`, `nft_missing`, `kernel_too_old`, `systemd_missing`, `nf_tables_unavailable`).

## Command mode and `policy.toml`

Command mode is a per-server setting in the panel: **monitor + scan** (default: `scan_all`, `scan_recent`, `kill`)
or **managed** (quarantine/clean/restore are allowed as well). The API never sends destructive commands to a server
in monitor + scan mode.

`policy.toml` is optional and can only narrow permissions: even if the panel puts the server in managed mode, the
server's root user can disable actions here:

```toml
mode = "monitor"   # "monitor": monitor + scan only, whatever the panel says | "managed": no additional local restriction
allow = ["scan_all", "scan_recent", "kill", "quarantine", "clean", "restore", "firewall_apply", "packages_plan", "packages_apply", "packages_rollback"]
extra_scan_roots = []   # e.g. ["/srv/sites/"]; absolute, ending with "/"

[metrics]
enabled = true          # false: no server health metrics are collected or sent
services = true         # false: no service states are read
exclude_services = []   # unit names or glob patterns never read, e.g. ["custom-app.service", "php*-fpm.service"]
ports = true            # false: no open ports or connection counts are read

[traffic]
enabled = true          # false: access logs are not read
sources = true          # false: no visitor addresses are sent (busiest addresses, attackers)
exclude_sites = []      # site names or glob patterns never read, e.g. ["staging.example.com", "*.test"]
trusted_proxies = []    # your own reverse proxies or load balancers, e.g. ["10.0.0.0/8"]; their X-Forwarded-For is used
                        # and they are never blocked as a known bad address

[ssh]
enabled = true          # false: failed SSH logins are not read (agents before this feature refuse this section)

[firewall]
enabled = true          # false: no port access rules are loaded and no address is blocked; the TowerHound tables are removed

[ips]
enabled = true          # false: no attack scoring, whatever the panel says (agents before the scoring refuse this section)

[realtime]
enabled = true          # false: no files are watched, whatever the panel says (agents before real-time protection refuse
                        # this section)

[apps]
enabled = true          # false: no project files are read (agents before the inventory refuse this section)
settings = true         # false: .env and other settings are not read, the web server is not asked for private files
files = true            # false: PHP files are not compared with the official release or with the last deployment
exclude_paths = []      # directories or glob patterns never entered, e.g. ["/home/bob/private", "/var/www/vhosts/*.test"]
exclude_packages = []   # package names or glob patterns never sent, e.g. ["acme/*", "@acme/*"]

[packages]
enabled = true          # false: no package update is previewed or made, whatever the panel says (agents before this feature refuse
                        # this section)
allow_hosts = []        # addresses or networks of your own Composer repositories, e.g. ["10.0.0.5"]

[system]
enabled = true          # false: no system packages are read (agents before this inventory refuse this section)
exclude = []            # packages you never want updated, names or glob patterns, e.g. ["mariadb-server*", "docker-ce"]
```

- No file → no local restriction; heartbeat `policy` = `managed`, every action, `sha256: null`; metrics as the panel's watch list says.
- `firewall_apply` (port access rules, and blocking attacking and known bad addresses) is treated like the file-changing actions: not in monitor mode, and not when an
  `allow` list leaves it out (a file written before port access rules existed lists six actions, so they stay off
  until it is added). Rolling back pending rules is always allowed.
- `packages_plan` changes nothing but starts a process, so it is not permitted in monitor mode either, and not when an `allow`
  list leaves it out. `packages_apply` and `packages_rollback` change files and follow the same rule, each by its own name.
- File present → effective permissions = `allow` ∩ actions permitted by the mode.
- `[metrics]` can only switch things off; the watch list in the panel still decides what is sampled and how often. The
  agent reads it at every heartbeat (within a minute). With `enabled = false` nothing is sampled and nothing is sent,
  not even batches spooled earlier (they expire after 24 hours). With `services = false` or a matching
  `exclude_services` pattern the units are left out of the samples and of the inventory, so the panel drops their
  stored states. With `ports = false` no ports section is sampled.
- `[traffic]` works the same way for site traffic: `enabled = false` stops reading the access logs (the stored
  positions are dropped, so switching it on again starts at the end of the logs), `sources = false` removes every
  visitor address from the summary, `exclude_sites` skips sites, `trusted_proxies` names your own proxies.
- `[ssh]` `enabled = false` stops reading failed SSH logins; nothing read before that is sent any more, except batches
  that were already waiting for delivery.
- `[realtime]` `enabled = false`, or an `allow` list without `scan_recent`, keeps real-time protection off.
- File present but invalid (unknown key/action, invalid root or pattern) → fail safe: `monitor`, no health metrics,
  no project and no system inventory, with the error reported in the heartbeat.

## Scanner engine settings

`scanner ensure` writes these into the engine configuration on every run, also on an engine that was already
installed (decision: destructive actions only happen as an explicit user action from the panel):

| Setting | Value | Why |
|---|---|---|
| `quarantine_hits` | `0` | No automatic quarantine of scan hits |
| `quarantine_clean` | `0` | No automatic cleaning |
| `autoupdate_signatures` | `1` | Signature updates stay on (the engine's own update mechanism) |
| `autoupdate_version` | `0` | The engine must not replace itself: engine versions ship with signed agent releases |
| `scan_ignore_root` | `0` | Files that belong to root are scanned like all others, see below |

What an administrator copies into a site (a restored backup, `cp`, `git pull`) belongs to root and can be infected like
everything else there. After an update the running agent writes `scan_ignore_root` once into an engine that an earlier
version set up. Files of the server lie next to the sites, too, and are left out by their place instead of their owner.
The agent keeps lines for them in the engine's `ignore_paths`, marked `# written by TowerHound` and brought up to date with
every heartbeat; other lines in the file stay as they are:

- **Logs** in the log directory of a domain or an account (e.g. `/var/www/vhosts/<domain>/logs`), whose lines quote attacks.
  Only files with the name of a log are left out; a script in there is scanned, and so is a `logs` directory within a site.
- **Directories of the control panel:** `/var/www/vhosts/system` and `chroot`, `/home*/virtfs` and the like.
- **System programs of a restricted shell** (`usr`, `bin`, `lib` and so on next to the document root), only if there is a
  device file in `dev` and nobody but root can write to the directory. An application with a `lib` directory is scanned.

Without root the scans cover the files of root that the account may read; the others are left out without an error.

The engine's own daily job stays in place: it updates signatures and scans recently changed files, detecting the
control panel's site directories itself; the agent collects those reports as well. Scan targets for commands come from
`internal/hostinfo` (cPanel `/home/<user>/`, Plesk `/var/www/vhosts/<domain>/`, DirectAdmin, plus `extra_scan_roots`).
`/var/www/` and each `/home*/` that holds user homes are reported too, so every site can be scanned in one command;
a scan path must resolve inside one of these roots (never `/` or a system directory).

Tested in clean Ubuntu 22.04, Ubuntu 24.04, Debian 12 and AlmaLinux 9 containers: fresh install and upgrade from an
older engine release, settings, a repeated run, a sample scan without automatic quarantine, and uninstall.

## systemd unit

`init/towerhound-agent.service` is the unit that ends up in `/etc/systemd/system/`: `Restart=always`,
`RestartPreventExitStatus=78`, `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=full` (`/usr` and `/etc` read-only) and
write access only to `/var/lib/towerhound`, `/etc/towerhound` and `/usr/local/bin` (self-update swaps the binary there).
The unit is embedded in the binary (`assets.go`) and written by `towerhound-agent service install`. The scanner
engine writes inside its own directory (sessions, reports, quarantine); `scanner ensure` adds that directory with the drop-in above, so the base unit does not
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
| `internal/command` | Command envelope verification (§6.2 steps 1–9), allow list, argument/path checks, argv builder, executor (§6.2 step 11, §6.4 results) |
| `internal/policy` | `policy.toml` |
| `internal/accesslog` | Access log discovery, follower (rotation, truncation), nginx/Apache formats, per-site aggregation, attack rules, Cloudflare visitor address |
| `internal/apps` | Projects and their package versions: bounded walk without links or processes, lock file parsers; checks of settings, web access and changed PHP files |
| `internal/firewall` | Port access rules: rule set validation, priority flattening into interval sets, nft rendering, apply / confirm / rollback with systemd timers, drift repair, country lists, host firewall detection; the tables of the automatically blocked and of the known bad addresses |
| `internal/ips` | Attack scoring: policy, evidence per address, decisions, circuit breaker |
| `internal/packages` | Previews of package updates: owner, PHP version, signed Composer records, the restricted process and its self-check |
| `internal/system` | Packages of the operating system, their updates, waiting restarts, PHP versions: the restricted process, apt and dnf readers, services with replaced libraries |
| `internal/realtime` | Real-time protection: kernel events (fanotify, or inotify without root), moved directories, queues, rounds of the scanner engine, catch-up scans |
| `internal/iplist` | The list of known bad addresses: signature, format, setting from the panel |
| `internal/siteblock` | Addresses blocked in the `.htaccess` files of a cPanel account without root: the block, safe replacement of the file, the sites, the self-check |
| `internal/trust` | Embedded public keys (production / `dev`) |
| `internal/release` | Release manifest, envelope and signature check (§8), semver ordering |
| `internal/update` | Self-update: download, checks, `.new`/`.prev` swap, rollback guard (systemd transient timer) |
| `internal/supervise` | User mode service: crontab entry, run lock, detached start/stop, update guard, log rotation |
| `cmd/towerhound-release`, `scripts/release/` | Release tooling: manifest, seal, verify; key generation, build and OpenSSL signing |
| `scripts/install.sh`, `test/install/` | Installer; systemd container test (install, update, rollback, uninstall) |
| `internal/hostinfo` | Server inventory, control panel type, scan roots |
| `internal/metrics` | Server health metrics: `/proc`/`statfs`/`systemctl` readers, open ports (`/proc/net`), monitoring plan, grid sampler, metrics spool and delivery |
| `internal/state`, `internal/spool`, `internal/config` | Local state and files |
| `internal/agent` | `run` loops, enroll/status/uninstall; end-to-end test |
| `internal/mockapi`, `cmd/towerhound-mockapi` | Development only: mock API |

Section references (§) point to the TowerHound agent protocol.

## License

MIT (`LICENSE`). Rationale: the agent may later bundle third-party GPLv2 components; since MIT is compatible with
GPLv2, the combined distribution raises no license conflict (Apache-2.0 is incompatible with GPLv2 and would carry
that risk). MIT is also short and common for an open-source agent that runs on customer servers.

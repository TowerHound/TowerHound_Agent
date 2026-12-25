// Package update is the agent's self-update (agent protocol §8.3–8.4).
//
// The API only carries the signed release envelope in the heartbeat response; the agent trusts nothing in it until
// the manifest signature verifies with a release key embedded in the binary. Installation:
//
//  1. download the artifact for this platform to <bin>.new, check size and SHA-256, run `<bin>.new version`;
//  2. record the pending update, hard-link the running binary to <bin>.prev;
//  3. schedule the guard: a transient systemd timer that runs `<bin>.prev update guard` after GuardDelay,
//     outside the agent's own unit so it survives the restart;
//  4. rename <bin>.new over <bin> (atomic) and exit; systemd (Restart=always) starts the new binary.
//
// The new binary confirms the update after its first successful heartbeat. If it has not done so when the guard
// fires, the guard (the previous, known-good binary) renames <bin>.prev back over <bin>, records rolled_back and
// restarts the service. A rolled back version is not offered again for a day, and at most MaxRollbacks times.
package update

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/config"
	"github.com/TowerHound/TowerHound_Agent/internal/release"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

// Defaults and timings.
const (
	// DefaultBinPath is the installed binary of a system (root) install; see InstalledBinPath.
	DefaultBinPath = "/usr/local/bin/towerhound-agent"
	ServiceUnit    = "towerhound-agent.service"
	// ConfirmWindow is how long the new version has to complete a heartbeat (§8.4: 2 minutes).
	ConfirmWindow = 2 * time.Minute
	// GuardDelay adds the unit's RestartSec (10 s) and start-up time to the confirm window.
	GuardDelay = ConfirmWindow + 30*time.Second
	// RetryTransient is the wait before the same envelope is tried again after a download/install error.
	RetryTransient = time.Hour
	// RetryRolledBack is the wait before a rolled back version is tried again.
	RetryRolledBack = 24 * time.Hour
	// MaxRollbacks stops retrying a version that keeps failing.
	MaxRollbacks = 3
)

// Attempt results (heartbeat agent.update.last_attempt.result).
const (
	ResultInstalled  = "installed"
	ResultRolledBack = "rolled_back"
	ResultFailed     = "failed"
	ResultSkipped    = "skipped"
)

// InstalledBinPath is where the installer puts the agent: DefaultBinPath, or ~/.towerhound/bin/towerhound-agent in
// user mode.
func InstalledBinPath() string {
	if config.UserMode() {
		return filepath.Join(config.UserBaseDir(), "bin", "towerhound-agent")
	}
	return DefaultBinPath
}

// Service is the init system interface the updater needs.
type Service interface {
	// Managed reports whether this process runs as the systemd service, so that exiting restarts it.
	Managed() bool
	// ScheduleGuard runs argv once after delay in its own transient unit.
	ScheduleGuard(ctx context.Context, unit string, delay time.Duration, argv []string) error
	// Restart restarts the agent service.
	Restart(ctx context.Context) error
}

// Updater handles release offers for the running agent.
type Updater struct {
	StateDir   string
	BinPath    string // InstalledBinPath() if empty
	Keys       trust.KeySet
	Current    string // running version
	AutoUpdate bool
	HTTP       *http.Client
	Service    Service
	// GuardArgs are the global flags passed to the guard (--config-dir/--state-dir).
	GuardArgs []string
	Log       *slog.Logger
	Now       func() time.Time
	// Executable returns the running binary's path (os.Executable if nil; tests override it).
	Executable func() (string, error)
}

func (u *Updater) bin() string {
	if u.BinPath == "" {
		return InstalledBinPath()
	}
	return u.BinPath
}

func (u *Updater) now() time.Time {
	if u.Now != nil {
		return u.Now()
	}
	return time.Now()
}

func (u *Updater) log() *slog.Logger {
	if u.Log != nil {
		return u.Log
	}
	return slog.Default()
}

// Report returns heartbeat agent.update.last_attempt. While this binary is the pending update it reports
// "installed"; Confirm makes that permanent once the heartbeat succeeds.
func (u *Updater) Report() *api.UpdateAttempt {
	st := ReadState(u.StateDir)
	if p := st.Pending; p != nil && p.Version == u.Current {
		return &api.UpdateAttempt{Version: p.Version, At: p.InstalledAt, Result: ResultInstalled}
	}
	return st.LastAttempt
}

// Confirm is called after a successful heartbeat: if this binary is the pending update, the update is complete.
func (u *Updater) Confirm() {
	confirmed := false
	_ = withState(u.StateDir, func(st *State) bool {
		p := st.Pending
		if p == nil || p.Version != u.Current {
			return false
		}
		st.LastAttempt = &api.UpdateAttempt{Version: p.Version, At: p.InstalledAt, Result: ResultInstalled}
		st.Pending = nil
		delete(st.RolledBack, p.Version)
		confirmed = true
		return true
	})
	if confirmed {
		u.log().Info("update confirmed by a successful heartbeat", "version", u.Current)
	}
}

// Startup reconciles a pending update when the agent starts.
func (u *Updater) Startup(ctx context.Context) {
	var reschedule *Pending
	_ = withState(u.StateDir, func(st *State) bool {
		p := st.Pending
		if p == nil {
			return false
		}
		if p.Version != u.Current {
			msg := fmt.Sprintf("the updated binary did not start (running %s)", u.Current)
			u.log().Error("update failed", "version", p.Version, "err", msg)
			st.LastAttempt = attempt(p.Version, u.now(), ResultFailed, msg)
			st.Pending = nil
			return true
		}
		if u.now().Sub(time.Unix(p.InstalledAt, 0)) > GuardDelay {
			// The guard should have fired already; the timer is lost after a reboot. Schedule a new one.
			cp := *p
			reschedule = &cp
		}
		return false
	})
	if reschedule != nil && u.Service != nil && u.Service.Managed() {
		unit := guardUnit(reschedule.Version, u.now())
		if err := u.Service.ScheduleGuard(ctx, unit, ConfirmWindow, u.guardArgv(reschedule.Version)); err != nil {
			u.log().Warn("cannot reschedule the update guard", "err", err)
		}
	}
}

func attempt(version string, at time.Time, result, msg string) *api.UpdateAttempt {
	a := &api.UpdateAttempt{Version: version, At: at.Unix(), Result: result}
	if msg != "" {
		a.Error = &msg
	}
	return a
}

func guardUnit(version string, at time.Time) string {
	v := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(version))
	return fmt.Sprintf("towerhound-agent-update-guard-%s-%d", v, at.Unix())
}

func (u *Updater) guardArgv(version string) []string {
	argv := []string{u.bin() + ".prev"}
	argv = append(argv, u.GuardArgs...)
	return append(argv, "update", "guard", "--version", version, "--bin", u.bin())
}

// outcome is how an offer ended: the attempt to report (nil: nothing to report) and when to look at the same
// envelope again (zero: never).
type outcome struct {
	attempt *api.UpdateAttempt
	retryAt time.Time
	restart bool
}

// Offer handles heartbeat `update`. It returns true when a new binary is in place and the agent must exit so that
// systemd starts it.
func (u *Updater) Offer(ctx context.Context, raw json.RawMessage) bool {
	if len(raw) == 0 || string(raw) == "null" {
		return false
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	now := u.now()
	busy := false
	var rolledBack map[string]*Failure
	_ = withState(u.StateDir, func(st *State) bool {
		if st.Pending != nil {
			busy = true
		} else if o := st.LastOffer; o != nil && o.Digest == digest && (o.RetryAt == 0 || now.Unix() < o.RetryAt) {
			busy = true
		}
		rolledBack = st.RolledBack
		return false
	})
	if busy {
		return false
	}
	out := u.offer(ctx, raw, now, rolledBack)
	_ = withState(u.StateDir, func(st *State) bool {
		st.LastOffer = &Offer{Digest: digest}
		if out.restart {
			// Pending blocks new offers until the update is confirmed; after a rollback RolledBack decides.
			st.LastOffer = nil
		} else if !out.retryAt.IsZero() {
			st.LastOffer.RetryAt = out.retryAt.Unix()
		}
		if out.attempt != nil {
			st.LastAttempt = out.attempt
		}
		return true
	})
	return out.restart
}

func (u *Updater) offer(ctx context.Context, raw json.RawMessage, now time.Time, rolledBack map[string]*Failure) outcome {
	log := u.log()
	var env release.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		log.Error("update offer rejected: invalid envelope", "err", err)
		return outcome{attempt: attempt(env.Version, now, ResultFailed, "invalid update envelope: "+err.Error())}
	}
	m, _, err := release.Verify(env, u.Keys, readRevoked(u.StateDir))
	if err != nil {
		// Possibly a security event: report it, never install.
		log.Error("update offer rejected: manifest verification failed", "offered_version", env.Version, "key_id", env.KeyID, "err", err)
		return outcome{attempt: attempt(env.Version, now, ResultFailed, err.Error())}
	}
	if release.CompareStrings(m.Version, u.Current) <= 0 {
		log.Debug("update offer ignored: not newer than the running version", "offered", m.Version, "running", u.Current)
		return outcome{}
	}
	if m.MinFromVersion != "" && release.CompareStrings(u.Current, m.MinFromVersion) < 0 {
		msg := fmt.Sprintf("version %s cannot update directly from %s (min_from_version %s); reinstall with the installer", m.Version, u.Current, m.MinFromVersion)
		log.Warn("update not possible", "err", msg)
		return outcome{attempt: attempt(m.Version, now, ResultFailed, msg)}
	}
	if f := rolledBack[m.Version]; f != nil {
		if f.Count >= MaxRollbacks {
			return outcome{}
		}
		if retry := time.Unix(f.At, 0).Add(RetryRolledBack); now.Before(retry) {
			return outcome{retryAt: retry}
		}
	}
	if !u.AutoUpdate {
		log.Info("update available; auto_update is off in agent.toml", "version", m.Version)
		return outcome{attempt: attempt(m.Version, now, ResultSkipped, "auto_update is disabled in agent.toml")}
	}
	art, ok := m.Artifacts[release.Platform()]
	if !ok {
		msg := "the release has no artifact for " + release.Platform()
		log.Warn("update not possible", "version", m.Version, "err", msg)
		return outcome{attempt: attempt(m.Version, now, ResultFailed, msg)}
	}
	if err := u.preflight(); err != nil {
		log.Warn("update not possible", "version", m.Version, "err", err)
		return outcome{attempt: attempt(m.Version, now, ResultFailed, err.Error()), retryAt: now.Add(RetryRolledBack)}
	}
	log.Info("installing update", "version", m.Version, "from", u.Current, "url", art.URL)
	if err := u.download(ctx, art, m.Version); err != nil {
		_ = os.Remove(u.bin() + ".new")
		log.Warn("update download failed", "version", m.Version, "err", err)
		return outcome{attempt: attempt(m.Version, now, ResultFailed, err.Error()), retryAt: now.Add(RetryTransient)}
	}
	u.applyRevocations(env.KeyID, m.RevokeKeyIDs)
	if err := u.install(ctx, m.Version, now); err != nil {
		log.Error("update install failed", "version", m.Version, "err", err)
		return outcome{attempt: attempt(m.Version, now, ResultFailed, err.Error()), retryAt: now.Add(RetryTransient)}
	}
	log.Info("update installed; restarting into the new version", "version", m.Version, "guard_in", GuardDelay)
	return outcome{restart: true}
}

// preflight checks that a restart will pick up the new binary and that a guard can roll it back.
func (u *Updater) preflight() error {
	if u.Service == nil || !u.Service.Managed() {
		return errors.New("self-update needs the agent to run as its service (the towerhound-agent systemd unit, or the crontab entry in user mode)")
	}
	executable := u.Executable
	if executable == nil {
		executable = os.Executable
	}
	exe, err := executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	want, _ := filepath.EvalSymlinks(u.bin())
	if exe != want {
		return fmt.Errorf("the running binary is %s, not %s; self-update only replaces the installed binary", exe, u.bin())
	}
	return nil
}

func (u *Updater) download(ctx context.Context, art release.Artifact, version string) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, art.URL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "towerhound-agent/"+u.Current+" (linux; update)")
	resp, err := u.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: HTTP %d from %s", resp.StatusCode, art.URL)
	}
	tmp := u.bin() + ".new"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, art.Size+1))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	if n != art.Size {
		return fmt.Errorf("download: got %d bytes, the signed manifest says %d", n, art.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != art.SHA256 {
		return fmt.Errorf("download: SHA-256 %s does not match the signed manifest", got)
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	// The binary must run on this machine and report the signed version.
	vctx, vcancel := context.WithTimeout(ctx, 20*time.Second)
	defer vcancel()
	out, err := runVersion(vctx, tmp)
	if err != nil {
		return fmt.Errorf("new binary does not run: %w", err)
	}
	if !strings.HasPrefix(string(out), "towerhound-agent/"+version+" ") {
		return fmt.Errorf("new binary reports %q, expected version %s", strings.TrimSpace(string(out)), version)
	}
	return nil
}

// runVersion runs `<bin> version` on a binary that was just written. A process the agent starts at the same moment
// (a scan, a systemctl call) holds a copy of the file's write descriptor between its fork and its exec, and until
// then the kernel refuses to run the file with ETXTBSY; that clears by itself, so it is tried again until ctx ends.
func runVersion(ctx context.Context, bin string) ([]byte, error) {
	for wait := 10 * time.Millisecond; ; wait = min(2*wait, time.Second) {
		out, err := exec.CommandContext(ctx, bin, "version").Output()
		if !errors.Is(err, syscall.ETXTBSY) {
			return out, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(wait):
		}
	}
}

// applyRevocations implements §8.3 step 6: key IDs revoked by a manifest signed with another key are added to the
// local revocation list.
func (u *Updater) applyRevocations(signer string, ids []string) {
	existing := readRevoked(u.StateDir)
	var add []string
	for _, id := range ids {
		if id != "" && id != signer && !existing[id] && !strings.ContainsAny(id, "\n\r") {
			add = append(add, id)
		}
	}
	if len(add) == 0 {
		return
	}
	f, err := os.OpenFile(RevokedKeysFile(u.StateDir), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		u.log().Error("cannot write the release key revocation list", "err", err)
		return
	}
	defer f.Close()
	for _, id := range add {
		fmt.Fprintln(f, id)
	}
	_ = f.Sync()
	u.log().Warn("release keys revoked by a signed manifest", "key_ids", add, "signed_by", signer)
}

// install swaps the verified <bin>.new into place (steps 2–4 in the package comment).
func (u *Updater) install(ctx context.Context, version string, now time.Time) error {
	bin, prev, next := u.bin(), u.bin()+".prev", u.bin()+".new"
	unit := guardUnit(version, now)
	if err := withState(u.StateDir, func(st *State) bool {
		st.Pending = &Pending{Version: version, FromVersion: u.Current, InstalledAt: now.Unix(), GuardUnit: unit}
		return true
	}); err != nil {
		return err
	}
	clear := func() {
		_ = withState(u.StateDir, func(st *State) bool { st.Pending = nil; return true })
		_ = os.Remove(next)
	}
	_ = os.Remove(prev + ".tmp")
	if err := os.Link(bin, prev+".tmp"); err != nil {
		clear()
		return fmt.Errorf("cannot keep the previous binary: %w", err)
	}
	if err := os.Rename(prev+".tmp", prev); err != nil {
		clear()
		return fmt.Errorf("cannot keep the previous binary: %w", err)
	}
	if err := u.Service.ScheduleGuard(ctx, unit, GuardDelay, u.guardArgv(version)); err != nil {
		clear()
		return fmt.Errorf("cannot schedule the rollback guard: %w", err)
	}
	if err := os.Rename(next, bin); err != nil {
		clear() // the guard finds nothing pending and exits
		return fmt.Errorf("cannot replace the binary: %w", err)
	}
	_ = syncDir(filepath.Dir(bin))
	return nil
}

// Guard is `update guard`: run by the previous binary after GuardDelay. If the update to version is still not
// confirmed, the previous binary is put back and the service restarted.
func Guard(ctx context.Context, stateDir, bin, version string, svc Service, log *slog.Logger, now time.Time) error {
	prev := bin + ".prev"
	var rolled bool
	var gerr error
	err := withState(stateDir, func(st *State) bool {
		p := st.Pending
		if p == nil || p.Version != version {
			log.Info("update guard: nothing to do (update confirmed or cancelled)", "version", version)
			return false
		}
		msg := fmt.Sprintf("version %s did not complete a heartbeat within %s", version, ConfirmWindow)
		if err := os.Rename(prev, bin); err != nil {
			gerr = fmt.Errorf("cannot roll back: %w", err)
			st.LastAttempt = attempt(version, now, ResultFailed, msg+"; rollback failed: "+err.Error())
			st.Pending = nil
			return true
		}
		_ = syncDir(filepath.Dir(bin))
		st.LastAttempt = attempt(version, now, ResultRolledBack, msg)
		if st.RolledBack == nil {
			st.RolledBack = map[string]*Failure{}
		}
		f := st.RolledBack[version]
		if f == nil {
			f = &Failure{}
			st.RolledBack[version] = f
		}
		f.Count++
		f.At = now.Unix()
		st.Pending = nil
		rolled = true
		return true
	})
	if err != nil {
		return err
	}
	if gerr != nil {
		log.Error("update guard", "version", version, "err", gerr)
		return gerr
	}
	if !rolled {
		return nil
	}
	log.Warn("update rolled back to the previous binary", "version", version)
	if svc != nil {
		return svc.Restart(ctx)
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// NewHTTPClient builds the download client: system CA store, TLS 1.2+, agent.toml proxy or HTTPS_PROXY.
func NewHTTPClient(proxy string) (*http.Client, error) {
	p := http.ProxyFromEnvironment
	if proxy != "" {
		pu, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("cannot parse proxy: %w", err)
		}
		p = http.ProxyURL(pu)
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:               p,
			DialContext:         (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout: 15 * time.Second,
		},
		// Redirects stay on https (the artifact host may redirect to its storage).
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || len(via) >= 5 {
				return errors.New("refusing redirect")
			}
			return nil
		},
	}, nil
}

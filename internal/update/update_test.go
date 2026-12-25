package update

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/release"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

type fakeService struct {
	managed  bool
	guards   [][]string
	units    []string
	restarts int
	guardErr error
}

func (f *fakeService) Managed() bool { return f.managed }
func (f *fakeService) ScheduleGuard(_ context.Context, unit string, _ time.Duration, argv []string) error {
	if f.guardErr != nil {
		return f.guardErr
	}
	f.units = append(f.units, unit)
	f.guards = append(f.guards, argv)
	return nil
}
func (f *fakeService) Restart(context.Context) error { f.restarts++; return nil }

type lab struct {
	t       *testing.T
	dir     string
	bin     string
	keyA    ed25519.PrivateKey
	keyB    ed25519.PrivateKey
	keys    trust.KeySet
	srv     *httptest.Server
	files   map[string][]byte
	hits    atomic.Int32
	svc     *fakeService
	now     time.Time
	current string
}

func script(version string) []byte {
	return []byte(fmt.Sprintf("#!/bin/sh\necho \"towerhound-agent/%s (linux; test)\"\n", version))
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{t: t, dir: t.TempDir(), files: map[string][]byte{}, svc: &fakeService{managed: true},
		now: time.Unix(1_800_000_000, 0), current: "0.1.0"}
	l.bin = filepath.Join(l.dir, "bin", "towerhound-agent")
	if err := os.MkdirAll(filepath.Dir(l.bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(l.bin, script("0.1.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	l.keyA = ed25519.NewKeyFromSeed(make([]byte, 32))
	seedB := make([]byte, 32)
	seedB[0] = 1
	l.keyB = ed25519.NewKeyFromSeed(seedB)
	l.keys = trust.KeySet{"rel-a": l.keyA.Public().(ed25519.PublicKey), "rel-b": l.keyB.Public().(ed25519.PublicKey)}
	l.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.hits.Add(1)
		b, ok := l.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	t.Cleanup(l.srv.Close)
	return l
}

func (l *lab) updater() *Updater {
	return &Updater{
		StateDir: filepath.Join(l.dir, "state"), BinPath: l.bin, Keys: l.keys, Current: l.current, AutoUpdate: true,
		HTTP: l.srv.Client(), Service: l.svc, GuardArgs: []string{"--state-dir", filepath.Join(l.dir, "state")},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return l.now },
		Executable: func() (string, error) { return l.bin, nil },
	}
}

// publish serves body for version and returns an envelope signed with key (manifest edited by edit, if set).
func (l *lab) publish(version string, body []byte, key ed25519.PrivateKey, keyID string, edit func(*release.Manifest)) json.RawMessage {
	l.t.Helper()
	path := "/agent/" + version + "/towerhound-agent-" + release.Platform()
	l.files[path] = body
	sum := sha256.Sum256(body)
	m := release.Manifest{V: 1, Product: release.Product, Version: version, Channel: "stable", ReleasedAt: l.now.Unix(),
		ScannerVersion: "2.0.1", MinFromVersion: "0.1.0",
		Artifacts: map[string]release.Artifact{release.Platform(): {URL: l.srv.URL + path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body))}}}
	if edit != nil {
		edit(&m)
	}
	mb, err := release.Encode(m)
	if err != nil {
		l.t.Fatal(err)
	}
	env, err := release.Seal(key, keyID, mb)
	if err != nil {
		l.t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	return raw
}

func (l *lab) binContent() string {
	b, _ := os.ReadFile(l.bin)
	return string(b)
}

func (l *lab) state() State { return ReadState(filepath.Join(l.dir, "state")) }

func TestUpdateConfirmed(t *testing.T) {
	l := newLab(t)
	env := l.publish("0.2.0", script("0.2.0"), l.keyA, "rel-a", nil)
	u := l.updater()
	if !u.Offer(context.Background(), env) {
		t.Fatalf("expected restart; state %+v", l.state())
	}
	if !strings.Contains(l.binContent(), "0.2.0") {
		t.Fatal("binary was not replaced")
	}
	if b, _ := os.ReadFile(l.bin + ".prev"); !strings.Contains(string(b), "0.1.0") {
		t.Fatal(".prev does not hold the previous binary")
	}
	if _, err := os.Stat(l.bin + ".new"); !os.IsNotExist(err) {
		t.Fatal(".new left behind")
	}
	st := l.state()
	if st.Pending == nil || st.Pending.Version != "0.2.0" || st.Pending.FromVersion != "0.1.0" {
		t.Fatalf("pending = %+v", st.Pending)
	}
	if len(l.svc.guards) != 1 {
		t.Fatalf("guards = %v", l.svc.guards)
	}
	g := l.svc.guards[0]
	if g[0] != l.bin+".prev" || !slices.Contains(g, "guard") || !slices.Contains(g, "0.2.0") || !slices.Contains(g, filepath.Join(l.dir, "state")) {
		t.Fatalf("guard argv = %v", g)
	}
	// The same offer while pending does nothing.
	if u.Offer(context.Background(), env) {
		t.Fatal("second offer while pending must not restart")
	}

	// The new binary starts, reports installed and confirms after its heartbeat.
	l.current = "0.2.0"
	nu := l.updater()
	nu.Startup(context.Background())
	if a := nu.Report(); a == nil || a.Result != ResultInstalled || a.Version != "0.2.0" {
		t.Fatalf("report before confirm = %+v", a)
	}
	nu.Confirm()
	st = l.state()
	if st.Pending != nil || st.LastAttempt == nil || st.LastAttempt.Result != ResultInstalled {
		t.Fatalf("after confirm: %+v", st)
	}
	// The guard fires later and leaves everything alone.
	if err := Guard(context.Background(), filepath.Join(l.dir, "state"), l.bin, "0.2.0", l.svc, nu.log(), l.now.Add(GuardDelay)); err != nil {
		t.Fatal(err)
	}
	if l.svc.restarts != 0 || !strings.Contains(l.binContent(), "0.2.0") {
		t.Fatal("guard touched a confirmed update")
	}
	// The running version is not offered again.
	hits := l.hits.Load()
	if nu.Offer(context.Background(), env) || l.hits.Load() != hits {
		t.Fatal("an offer of the running version must be ignored without a download")
	}
}

func TestUpdateRolledBack(t *testing.T) {
	l := newLab(t)
	env := l.publish("0.2.0", script("0.2.0"), l.keyA, "rel-a", nil)
	u := l.updater()
	if !u.Offer(context.Background(), env) {
		t.Fatal("expected restart")
	}
	// No heartbeat from 0.2.0: the guard puts 0.1.0 back.
	if err := Guard(context.Background(), filepath.Join(l.dir, "state"), l.bin, "0.2.0", l.svc, u.log(), l.now.Add(GuardDelay)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(l.binContent(), "0.1.0") || l.svc.restarts != 1 {
		t.Fatalf("rollback: bin=%q restarts=%d", l.binContent(), l.svc.restarts)
	}
	if _, err := os.Stat(l.bin + ".prev"); !os.IsNotExist(err) {
		t.Fatal(".prev should have been moved back")
	}
	st := l.state()
	if st.Pending != nil || st.LastAttempt == nil || st.LastAttempt.Result != ResultRolledBack || st.LastAttempt.Error == nil {
		t.Fatalf("after rollback: %+v", st)
	}
	// The restored binary reports rolled_back and does not retry the same version within a day.
	u.Startup(context.Background())
	if a := u.Report(); a.Result != ResultRolledBack {
		t.Fatalf("report = %+v", a)
	}
	hits := l.hits.Load()
	if u.Offer(context.Background(), env) || l.hits.Load() != hits {
		t.Fatal("rolled back version retried too early")
	}
	l.now = l.now.Add(GuardDelay + RetryRolledBack + time.Minute)
	if !u.Offer(context.Background(), env) {
		t.Fatalf("rolled back version should be retried after a day: %+v %+v", l.state().LastAttempt, l.state().LastOffer)
	}
}

func TestUpdateRejected(t *testing.T) {
	l := newLab(t)
	good := l.publish("0.2.0", script("0.2.0"), l.keyA, "rel-a", nil)
	foreign := ed25519.NewKeyFromSeed([]byte(strings.Repeat("x", 32)))

	cases := map[string]struct {
		env  func() json.RawMessage
		want string
	}{
		"unknown signer": {func() json.RawMessage { return l.publish("0.2.0", script("0.2.0"), foreign, "rel-a", nil) }, "does not verify"},
		"unknown key id": {func() json.RawMessage { return l.publish("0.2.0", script("0.2.0"), l.keyA, "rel-x", nil) }, "not embedded"},
		"tampered": {func() json.RawMessage {
			var e release.Envelope
			json.Unmarshal(good, &e)
			// Flip a bit instead of overwriting a character: the signature changes on every run (fresh keys), and
			// writing a fixed character left it intact whenever that character was already there.
			sig, _ := base64.StdEncoding.DecodeString(e.ManifestSig)
			sig[7] ^= 0x01
			e.ManifestSig = base64.StdEncoding.EncodeToString(sig)
			b, _ := json.Marshal(e)
			return b
		}, "signature"},
		"garbage": {func() json.RawMessage { return json.RawMessage(`{"key_id":1}`) }, "invalid update envelope"},
		"wrong content": {func() json.RawMessage {
			return l.publish("0.2.0", script("0.2.0"), l.keyA, "rel-a", func(m *release.Manifest) {
				a := m.Artifacts[release.Platform()]
				a.SHA256 = strings.Repeat("0", 64)
				m.Artifacts[release.Platform()] = a
			})
		}, "SHA-256"},
		"wrong version": {func() json.RawMessage { return l.publish("0.3.0", script("0.4.0"), l.keyA, "rel-a", nil) }, "expected version 0.3.0"},
		"min_from": {func() json.RawMessage {
			return l.publish("0.2.0", script("0.2.0"), l.keyA, "rel-a", func(m *release.Manifest) { m.MinFromVersion = "0.1.5" })
		}, "min_from_version"},
		"no platform": {func() json.RawMessage {
			return l.publish("0.2.0", script("0.2.0"), l.keyA, "rel-a", func(m *release.Manifest) {
				m.Artifacts = map[string]release.Artifact{"linux-s390x": m.Artifacts[release.Platform()]}
			})
		}, "no artifact"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			l.svc.guards = nil
			os.RemoveAll(filepath.Join(l.dir, "state"))
			u := l.updater()
			env := c.env()
			if u.Offer(context.Background(), env) {
				t.Fatal("must not restart")
			}
			st := l.state()
			if st.LastAttempt == nil || st.LastAttempt.Result != ResultFailed || st.LastAttempt.Error == nil || !strings.Contains(*st.LastAttempt.Error, c.want) {
				t.Fatalf("last_attempt = %+v, want error containing %q", st.LastAttempt, c.want)
			}
			if !strings.Contains(l.binContent(), "0.1.0") || len(l.svc.guards) != 0 {
				t.Fatal("binary changed or guard scheduled")
			}
			if _, err := os.Stat(l.bin + ".new"); !os.IsNotExist(err) {
				t.Fatal(".new left behind")
			}
		})
	}
}

func TestUpdateSkippedAndRetries(t *testing.T) {
	l := newLab(t)
	env := l.publish("0.2.0", script("0.2.0"), l.keyA, "rel-a", nil)

	u := l.updater()
	u.AutoUpdate = false
	if u.Offer(context.Background(), env) || l.state().LastAttempt.Result != ResultSkipped || l.hits.Load() != 0 {
		t.Fatalf("auto_update=false: %+v", l.state().LastAttempt)
	}

	os.RemoveAll(filepath.Join(l.dir, "state"))
	l.svc.managed = false
	u = l.updater()
	if u.Offer(context.Background(), env) || !strings.Contains(*l.state().LastAttempt.Error, "run as its service") {
		t.Fatalf("unmanaged: %+v", l.state().LastAttempt)
	}
	l.svc.managed = true

	// A download error is retried after RetryTransient, not on every heartbeat.
	os.RemoveAll(filepath.Join(l.dir, "state"))
	path := "/agent/0.2.0/towerhound-agent-" + release.Platform()
	body := l.files[path]
	delete(l.files, path)
	u = l.updater()
	if u.Offer(context.Background(), env) {
		t.Fatal("download error must not restart")
	}
	hits := l.hits.Load()
	l.files[path] = body
	if u.Offer(context.Background(), env) || l.hits.Load() != hits {
		t.Fatal("retried before RetryTransient")
	}
	l.now = l.now.Add(RetryTransient + time.Second)
	if !u.Offer(context.Background(), env) {
		t.Fatalf("retry after RetryTransient failed: %+v", l.state().LastAttempt)
	}
}

// A new binary that is still open for writing somewhere (a process forked during the download) is tried again.
func TestRunVersionWaitsForTextFileBusy(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "agent.new")
	if err := os.WriteFile(bin, script("0.2.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(bin, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := runVersion(ctx, bin); !errors.Is(err, syscall.ETXTBSY) {
		t.Fatalf("file open for writing: err = %v, want ETXTBSY", err)
	}

	time.AfterFunc(100*time.Millisecond, func() { f.Close() })
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := runVersion(ctx, bin)
	if err != nil || !strings.HasPrefix(string(out), "towerhound-agent/0.2.0 ") {
		t.Fatalf("after the file was closed: %q, %v", out, err)
	}
}

func TestGuardScheduleFailureLeavesBinary(t *testing.T) {
	l := newLab(t)
	l.svc.guardErr = fmt.Errorf("no bus")
	env := l.publish("0.2.0", script("0.2.0"), l.keyA, "rel-a", nil)
	u := l.updater()
	if u.Offer(context.Background(), env) {
		t.Fatal("must not restart without a guard")
	}
	st := l.state()
	if st.Pending != nil || !strings.Contains(*st.LastAttempt.Error, "rollback guard") || !strings.Contains(l.binContent(), "0.1.0") {
		t.Fatalf("state %+v bin %q", st, l.binContent())
	}
}

func TestRevokeKeyIDs(t *testing.T) {
	l := newLab(t)
	// Key B is compromised: a release signed with A revokes it.
	envA := l.publish("0.2.0", script("0.2.0"), l.keyA, "rel-a", func(m *release.Manifest) { m.RevokeKeyIDs = []string{"rel-b", "rel-a"} })
	u := l.updater()
	if !u.Offer(context.Background(), envA) {
		t.Fatalf("offer failed: %+v", l.state().LastAttempt)
	}
	b, _ := os.ReadFile(RevokedKeysFile(filepath.Join(l.dir, "state")))
	if strings.TrimSpace(string(b)) != "rel-b" {
		t.Fatalf("revoked-keys = %q (the signing key itself must not be revoked)", b)
	}
	l.current = "0.2.0"
	nu := l.updater()
	nu.Confirm()
	envB := l.publish("0.3.0", script("0.3.0"), l.keyB, "rel-b", nil)
	if nu.Offer(context.Background(), envB) || !strings.Contains(*l.state().LastAttempt.Error, "revoked") {
		t.Fatalf("revoked key accepted: %+v", l.state().LastAttempt)
	}
}

func TestStartupWithForeignPending(t *testing.T) {
	l := newLab(t)
	env := l.publish("0.2.0", script("0.2.0"), l.keyA, "rel-a", nil)
	u := l.updater()
	if !u.Offer(context.Background(), env) {
		t.Fatal("expected restart")
	}
	// The old version came back up instead (e.g. the binary was restored by hand).
	u.Startup(context.Background())
	st := l.state()
	if st.Pending != nil || st.LastAttempt.Result != ResultFailed {
		t.Fatalf("state %+v", st)
	}

	// After a reboot the new version reschedules the lost guard.
	l2 := newLab(t)
	env = l2.publish("0.2.0", script("0.2.0"), l2.keyA, "rel-a", nil)
	if !l2.updater().Offer(context.Background(), env) {
		t.Fatal("expected restart")
	}
	l2.current = "0.2.0"
	l2.now = l2.now.Add(time.Hour)
	l2.updater().Startup(context.Background())
	if len(l2.svc.guards) != 2 || l2.svc.units[0] == l2.svc.units[1] {
		t.Fatalf("guard not rescheduled: %v", l2.svc.units)
	}
}

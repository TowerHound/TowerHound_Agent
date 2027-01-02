package command

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
	"github.com/TowerHound/TowerHound_Agent/internal/scanner"
	"github.com/TowerHound/TowerHound_Agent/internal/trust"
)

const agentID = "01JF8Q3T5V7X9Z1B3D5F7H9K2M"

type vectorFile struct {
	Command struct {
		PayloadJSON string              `json:"payload_json"`
		Envelope    api.CommandEnvelope `json:"envelope"`
	} `json:"command"`
	Keys struct {
		Command struct {
			KeyID     string `json:"key_id"`
			PublicKey string `json:"public_key"`
			SeedHex   string `json:"seed_hex"`
		} `json:"command"`
	} `json:"keys"`
}

func vectors(t *testing.T) (vectorFile, trust.KeySet, ed25519.PrivateKey) {
	t.Helper()
	b, err := os.ReadFile("../api/testdata/test-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectorFile
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(v.Keys.Command.PublicKey)
	seed, _ := hex.DecodeString(v.Keys.Command.SeedHex)
	return v, trust.KeySet{v.Keys.Command.KeyID: pub}, ed25519.NewKeyFromSeed(seed)
}

func sign(priv ed25519.PrivateKey, keyID string, payload map[string]any) *api.CommandEnvelope {
	b, _ := json.Marshal(payload)
	sig := ed25519.Sign(priv, append([]byte(SignedPrefix), b...))
	return &api.CommandEnvelope{ID: payload["id"].(string), KeyID: keyID, Payload: base64.StdEncoding.EncodeToString(b), Sig: base64.StdEncoding.EncodeToString(sig)}
}

func payload(action string, args any) map[string]any {
	return map[string]any{"v": 1, "id": "01JF9A2C4E6G8J0K2M4P6R8T0V", "agent_id": agentID, "action": action,
		"args": args, "issued_at": 1796503000, "expires_at": 1796503900}
}

var now = time.Unix(1796503100, 0)

func TestProtocolVectorEnvelopeVerifies(t *testing.T) {
	v, keys, _ := vectors(t)
	p, rj := VerifyEnvelope(&v.Command.Envelope, keys, agentID, time.Unix(1796503000, 0))
	if rj != nil {
		t.Fatal(rj)
	}
	if p.Action != "quarantine" || p.RequestedBy == nil || p.RequestedBy.Name != "Jane Doe" {
		t.Fatalf("%+v", p)
	}
	// The production build embeds no keys, so unknown_key (safe default).
	if !trust.Dev {
		if _, rj := VerifyEnvelope(&v.Command.Envelope, trust.CommandKeys, agentID, now); rj == nil || rj.Code != CodeUnknownKey {
			t.Fatalf("production key set: %v", rj)
		}
	}
}

func TestEnvelopeRejections(t *testing.T) {
	v, keys, priv := vectors(t)
	tampered := v.Command.Envelope
	raw, _ := base64.StdEncoding.DecodeString(tampered.Payload)
	raw[len(raw)-3] ^= 1
	tampered.Payload = base64.StdEncoding.EncodeToString(raw)

	other := payload("kill", map[string]any{"scan_id": "261205-2034.1737497"})
	other["agent_id"] = "01JF8Q3T5V7X9Z1B3D5F7H9K2N"
	expired := payload("kill", map[string]any{"scan_id": "261205-2034.1737497"})
	expired["expires_at"] = 1796503050
	early := payload("kill", map[string]any{"scan_id": "261205-2034.1737497"})
	early["issued_at"], early["expires_at"] = 1796503500, 1796504000
	long := payload("kill", map[string]any{"scan_id": "261205-2034.1737497"})
	long["expires_at"] = 1796503000 + 3601
	mismatch := sign(priv, "cmd-test-1", payload("kill", map[string]any{"scan_id": "261205-2034.1737497"}))
	mismatch.ID = "01JF9A2C4E6G8J0K2M4P6R8T0W"
	unknownKey := v.Command.Envelope
	unknownKey.KeyID = "cmd-2099-01"

	cases := map[string]struct {
		env  *api.CommandEnvelope
		code string
	}{
		"unknown key":          {&unknownKey, CodeUnknownKey},
		"tampered payload":     {&tampered, CodeBadSignature},
		"other agent":          {sign(priv, "cmd-test-1", other), CodeWrongAgent},
		"expired":              {sign(priv, "cmd-test-1", expired), CodeExpired},
		"not yet valid":        {sign(priv, "cmd-test-1", early), CodeNotYetValid},
		"lifetime over 3600 s": {sign(priv, "cmd-test-1", long), CodeExpired},
		"envelope id mismatch": {mismatch, CodeInvalidEnvelope},
	}
	for name, c := range cases {
		_, rj := VerifyEnvelope(c.env, keys, agentID, now)
		if rj == nil || rj.Code != c.code {
			t.Errorf("%s: %v, want %s", name, rj, c.code)
		}
	}
}

func mkdirs(t *testing.T, root string, dirs ...string) {
	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckActionsPolicyAndArgv(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "home/alice/public_html", "var/www/vhosts/example.com/httpdocs")
	managed, _ := policy.Parse([]byte(`mode = "managed"`))
	monitor, _ := policy.Parse([]byte(policy.ExampleFile))
	m := Checker{Policy: managed, Root: root}
	mon := Checker{Policy: monitor, Root: root}

	check := func(c Checker, action string, args any) (*Validated, *Rejection) {
		b, _ := json.Marshal(args)
		return c.Check(&Payload{V: 1, ID: "01JF9A2C4E6G8J0K2M4P6R8T0V", Action: action, Args: b})
	}
	sid := map[string]any{"scan_id": "261205-2034.1737497"}
	one := func(change map[string]any) map[string]any {
		a := map[string]any{"finding_id": "01JF9A2C4E6G8J0K2M4P6R8T0W", "scan_id": "261205-2034.1737497", "file": "/home/alice/a b.php"}
		for k, v := range change {
			if a[k] = v; v == nil {
				delete(a, k)
			}
		}
		return a
	}

	if _, rj := check(mon, "quarantine", one(nil)); rj == nil || rj.Code != CodePolicyDenied {
		t.Fatalf("quarantine in monitor mode: %v", rj)
	}
	if v, rj := check(m, "quarantine", one(nil)); rj != nil || v.File != "/home/alice/a b.php" || v.ScanID != "261205-2034.1737497" ||
		!slices.Equal(v.Argv, []string{"scanner", "-co", "quarantine_clean=0", "-q", "towerhound.01JF9A2C4E6G8J0K2M4P6R8T0V"}) {
		t.Fatalf("managed quarantine: %v %v", v, rj)
	}
	if v, rj := check(m, "clean", one(nil)); rj != nil || v.File != "/home/alice/a b.php" ||
		!slices.Equal(v.Argv, []string{"scanner", "-co", "quarantine_hits=1,quarantine_clean=1", "-n", "towerhound.01JF9A2C4E6G8J0K2M4P6R8T0V"}) {
		t.Fatalf("clean: %v %v", v, rj)
	}
	for _, action := range []string{"quarantine", "clean"} {
		for name, args := range map[string]any{
			"all files of a scan": sid,
			"no file":             one(map[string]any{"file": nil}),
			"no scan":             one(map[string]any{"scan_id": nil}),
			"no finding":          one(map[string]any{"finding_id": nil}),
			"bad finding":         one(map[string]any{"finding_id": "x"}),
			"bad scan":            one(map[string]any{"scan_id": "../x"}),
			"relative file":       one(map[string]any{"file": "a.php"}),
			"two lines":           one(map[string]any{"file": "/home/alice/a.php\n{HEX}x\t/etc/passwd"}),
			"tab":                 one(map[string]any{"file": "/home/alice/a\tb.php"}),
			"several files":       one(map[string]any{"files": []string{"/home/alice/a.php"}}),
		} {
			if _, rj := check(m, action, args); rj == nil || rj.Code != CodeInvalidArgs {
				t.Errorf("%s with %s: %v, want %s", action, name, rj, CodeInvalidArgs)
			}
		}
	}
	if v, rj := check(mon, "kill", sid); rj != nil || !slices.Equal(v.Argv, []string{"scanner", "--kill", "261205-2034.1737497"}) {
		t.Fatalf("kill must be permitted in monitor mode: %v %v", v, rj)
	}
	if v, rj := check(mon, "scan_all", map[string]any{"path": "/var/www/vhosts/example.com/"}); rj != nil || !slices.Equal(v.Argv, []string{"scanner", "-b", "-a", "/var/www/vhosts/example.com/"}) {
		t.Fatalf("scan_all: %v %v", v, rj)
	}
	if v, rj := check(mon, "scan_recent", map[string]any{"path": "/home/alice/public_html/", "days": 7}); rj != nil || !slices.Equal(v.Argv, []string{"scanner", "-b", "-r", "/home/alice/public_html/", "7"}) {
		t.Fatalf("scan_recent: %v %v", v, rj)
	}
	bad := map[string]struct {
		action string
		args   any
		code   string
	}{
		"arbitrary command":  {"exec", map[string]any{"cmd": "id"}, CodeUnknownAction},
		"extra field":        {"kill", map[string]any{"scan_id": "261205-2034.1737497", "flags": "-x"}, CodeInvalidArgs},
		"not a SCANID":       {"kill", map[string]any{"scan_id": "-a /"}, CodeInvalidArgs},
		"days in scan_all":   {"scan_all", map[string]any{"path": "/home/alice/", "days": 3}, CodeInvalidArgs},
		"days out of range":  {"scan_recent", map[string]any{"path": "/home/alice/", "days": 366}, CodeInvalidArgs},
		"days missing":       {"scan_recent", map[string]any{"path": "/home/alice/"}, CodeInvalidArgs},
		"restore finding_id": {"restore", map[string]any{"finding_id": "x", "file": "/a", "quarantine_path": "/b"}, CodeInvalidArgs},
	}
	for name, c := range bad {
		if _, rj := check(m, c.action, c.args); rj == nil || rj.Code != c.code {
			t.Errorf("%s: %v, want %s", name, rj, c.code)
		}
	}
}

func TestScanPathRules(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "home/alice/public_html", "home/bob", "home2/carol", "var/www/vhosts/example.com/httpdocs",
		"var/www/vhosts/xn--maaza-zua.com.tr", "var/www/vhosts/default", "srv/sites/a", "etc", "var/lib")
	os.WriteFile(filepath.Join(root, "home/alice/file.php"), []byte("x"), 0o644)
	os.Symlink(filepath.Join(root, "home/bob"), filepath.Join(root, "home/alice/to-bob"))
	os.Symlink(filepath.Join(root, "etc"), filepath.Join(root, "home/alice/to-etc"))
	os.Symlink("public_html", filepath.Join(root, "home/alice/www"))
	pol, _ := policy.Parse([]byte(`extra_scan_roots = ["/srv/sites/"]`))
	c := Checker{Policy: pol, Root: root}

	ok := map[string]string{
		"/home/alice/":                          "/home/alice/",
		"/home/alice/public_html/":              "/home/alice/public_html/",
		"/home/alice/www/":                      "/home/alice/public_html/", // a link inside its own root is resolved
		"/home2/carol/":                         "/home2/carol/",
		"/var/www/vhosts/example.com/":          "/var/www/vhosts/example.com/",
		"/var/www/vhosts/example.com/httpdocs/": "/var/www/vhosts/example.com/httpdocs/",
		"/var/www/vhosts/xn--maaza-zua.com.tr/": "/var/www/vhosts/xn--maaza-zua.com.tr/",
		"/srv/sites/a/":                         "/srv/sites/a/",
		// every site or home on the server in one scan
		"/home/":                   "/home/",
		"/home2/":                  "/home2/",
		"/var/www/":                "/var/www/",
		"/var/www/vhosts/":         "/var/www/vhosts/",
		"/home/alice/to-bob/":      "/home/bob/",               // a link to another home stays inside /home/
		"/var/www/vhosts/default/": "/var/www/vhosts/default/", // not a domain name, but inside /var/www/
	}
	for in, want := range ok {
		got, rj := c.ScanPath(in)
		if rj != nil || got != want {
			t.Errorf("%s -> %q %v, want %s", in, got, rj, want)
		}
	}
	notAllowed := []string{
		"/", "/etc/", "/srv/", "/var/", "/var/lib/",
		"/home/alice/to-etc/",   // symlink to a system directory
		"/home/Alice/",          // does not match the user pattern (and does not exist)
		"/home/alice/missing/",  // does not exist
		"/home/alice/file.php/", // not a directory
	}
	for _, in := range notAllowed {
		if _, rj := c.ScanPath(in); rj == nil || (rj.Code != CodePathNotAllowed && rj.Code != CodeInvalidArgs) {
			t.Errorf("%s was accepted: %v", in, rj)
		}
	}
	for _, in := range []string{"home/alice/", "/home/alice", "/home//alice/", "/home/alice/../bob/", "/home/alice/./", "/home/alice/\n/"} {
		if _, rj := c.ScanPath(in); rj == nil || rj.Code != CodeInvalidArgs {
			t.Errorf("%q should fail the format check: %v", in, rj)
		}
	}
}

// User mode: the user's home replaces the built-in roots; extra_scan_roots still apply.
func TestScanPathUserMode(t *testing.T) {
	root := t.TempDir()
	mkdirs(t, root, "home/alice/public_html", "home/bob", "var/www/vhosts/example.com", "srv/sites/a")
	os.Symlink(filepath.Join(root, "home/bob"), filepath.Join(root, "home/alice/to-bob"))
	pol, _ := policy.Parse([]byte(`extra_scan_roots = ["/srv/sites/"]`))
	c := Checker{Policy: pol, Root: root, Home: "/home/alice"}
	for _, in := range []string{"/home/alice/", "/home/alice/public_html/", "/srv/sites/a/"} {
		if got, rj := c.ScanPath(in); rj != nil || got != in {
			t.Errorf("%s -> %q %v", in, got, rj)
		}
	}
	for _, in := range []string{"/home/", "/home/bob/", "/home/alice/to-bob/", "/var/www/", "/var/www/vhosts/example.com/"} {
		if _, rj := c.ScanPath(in); rj == nil || rj.Code != CodePathNotAllowed {
			t.Errorf("%s was accepted in user mode: %v", in, rj)
		}
	}
}

func TestRestoreTarget(t *testing.T) {
	root := t.TempDir()
	q := "usr/local/towerhound/scanner/quarantine"
	mkdirs(t, root, q, "tmp")
	orig := `/var/www/vhosts/shop.example.net/httpdocs/wp-includes/class wp "quoté":v2.php`
	qf := filepath.Join(root, q, "class.php.424424")
	os.WriteFile(qf, []byte("x"), 0o600)
	os.WriteFile(qf+".info", []byte("# owner:group:mode:size(b):md5:atime(epoch):mtime(epoch):ctime(epoch):file(path)\n"+
		"examplecom:psacln:644:98:65fafc40ca7fca7bd333aa86e055f7d4:1796502853:1796502853:1796502853:"+orig+"\n"), 0o600)
	os.WriteFile(filepath.Join(root, "tmp/evil"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(root, "tmp/evil.info"), []byte("a:b:c:d:e:f:g:h:"+orig+"\n"), 0o600)
	c := Checker{Root: root, ScannerDir: "/usr/local/towerhound/scanner"}

	got, rj := c.RestoreTarget(orig, "/usr/local/towerhound/scanner/quarantine/class.php.424424")
	if rj != nil || got != "/usr/local/towerhound/scanner/quarantine/class.php.424424" {
		t.Fatalf("%q %v", got, rj)
	}
	if _, rj := c.RestoreTarget("/var/www/vhosts/other.com/x.php", "/usr/local/towerhound/scanner/quarantine/class.php.424424"); rj == nil {
		t.Fatal("accepted although the path in .info differs")
	}
	if _, rj := c.RestoreTarget(orig, "/tmp/evil"); rj == nil {
		t.Fatal("file outside quarantine was accepted")
	}
	if _, rj := c.RestoreTarget(orig, "/usr/local/towerhound/scanner/quarantine/../../../../tmp/evil"); rj == nil {
		t.Fatal("escaped quarantine with ../")
	}
}

func TestRestoreOfAFileThatIsGone(t *testing.T) {
	root := t.TempDir()
	dir := "/usr/local/towerhound/scanner/quarantine"
	mkdirs(t, root, dir+"/sub", "tmp")
	os.WriteFile(filepath.Join(root, dir, "no-info.php.1"), nil, 0o600)
	pol, _ := policy.Parse([]byte(`mode = "managed"`))
	c := Checker{Root: root, ScannerDir: "/usr/local/towerhound/scanner", Policy: pol}
	const file = "/home/alice/a b.php"
	check := func(path string) (*Validated, *Rejection) {
		args, _ := json.Marshal(map[string]any{"finding_id": "01JF9A2C4E6G8J0K2M4P6R8T0W", "file": file, "quarantine_path": path})
		return c.Check(&Payload{V: 1, Action: "restore", Args: args})
	}
	v, rj := check(dir + "/a b.php.77")
	if rj != nil || !v.Gone {
		t.Fatalf("%+v %v", v, rj)
	}
	x := &Executor{Root: root, Runner: nil} // nothing is run
	o := x.Execute(context.Background(), testCommand, v)
	want := Affected{File: file, Status: StatusMissing, QuarantinePath: dir + "/a b.php.77"}
	if got := affected(t, o); o.Failure != nil || o.ExitCode != nil || len(got) != 1 || got[0] != want {
		t.Fatalf("%+v %v", got, o.Failure)
	}
	for _, path := range []string{dir + "/no-info.php.1", dir + "/sub/a.php.1", "/tmp/a.php.1", dir + "/../../a.php.1", dir + "/sub/../a.php.1", dir} {
		if v, rj := check(path); rj == nil {
			t.Errorf("%s: %+v", path, v)
		}
	}
	os.Rename(filepath.Join(root, dir), filepath.Join(root, dir+".away"))
	if v, rj := check(dir + "/a b.php.77"); rj == nil {
		t.Errorf("without the quarantine directory: %+v", v)
	}
}

// Names with bytes that are not UTF-8 are known to the API in their printable form only.
func TestRestoreTargetWithUnprintableName(t *testing.T) {
	const site, quarantine = "/home/alice/", "/usr/local/towerhound/scanner/quarantine/"
	root := t.TempDir()
	mkdirs(t, root, quarantine)
	add := func(name, orig string) {
		os.WriteFile(filepath.Join(root, quarantine, name), []byte("x"), 0o600)
		os.WriteFile(filepath.Join(root, quarantine, name+".info"), []byte("a:b:644:1:h:1:1:1:"+orig+"\n"), 0o600)
	}
	// The last one is valid: its name has the characters that stand for the byte in the first one.
	names := []string{"caf\xe9.php", "caf\xe8.php", "caf\xe9\xe8.php", `caf\xE9.php`}
	for _, n := range names {
		add(n+".12", site+n)
	}
	pol, _ := policy.Parse([]byte(`mode = "managed"`))
	c := Checker{Root: root, ScannerDir: "/usr/local/towerhound/scanner", Policy: pol}
	restore := func(file, quarantined string) (*Validated, *Rejection) {
		args, _ := json.Marshal(map[string]any{"finding_id": "01JF9A2C4E6G8J0K2M4P6R8T0W", "file": file, "quarantine_path": quarantined})
		return c.Check(&Payload{V: 1, Action: "restore", Args: args})
	}
	for _, n := range names {
		v, rj := restore(scanner.Printable(site+n), scanner.Printable(quarantine+n+".12"))
		if rj != nil || v.File != site+n || v.Argv[2] != quarantine+n+".12" {
			t.Errorf("%q: %+v %v", n, v, rj)
		}
	}
	if v, rj := restore(scanner.Printable(site+names[1]), scanner.Printable(quarantine+names[0]+".12")); rj == nil {
		t.Errorf("accepted for another file: %+v", v)
	}

	// Records from agents that wrote U+FFFD.
	if v, rj := restore(site+"caf\uFFFD.php", quarantine+"caf\uFFFD.php.12"); rj == nil {
		t.Errorf("accepted although several files have this name: %+v", v)
	}
	add("old\xe9.php.12", site+"old\xe9.php")
	if v, rj := restore(site+"old\uFFFD.php", quarantine+"old\uFFFD.php.12"); rj != nil || v.File != site+"old\xe9.php" || v.Argv[2] != quarantine+"old\xe9.php.12" {
		t.Errorf("%+v %v", v, rj)
	}
	if v, rj := restore(site+"other\uFFFD.php", quarantine+"old\uFFFD.php.12"); rj == nil {
		t.Errorf("accepted for another file: %+v", v)
	}
	add(`lit\xE9.php.12`, site+`lit\xE9.php`) // valid UTF-8, sent as it was
	if v, rj := restore(site+`lit\xE9.php`, quarantine+`lit\xE9.php.12`); rj != nil || v.File != site+`lit\xE9.php` {
		t.Errorf("%+v %v", v, rj)
	}

	// What stands for a byte never leads out of the quarantine.
	os.WriteFile(filepath.Join(root, "evil\xe9.php"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(root, "evil\xe9.php.info"), []byte("a:b:644:1:h:1:1:1:/home/alice/evil\xe9.php\n"), 0o600)
	os.Symlink(filepath.Join(root, "evil\xe9.php"), filepath.Join(root, quarantine, "link\xe9.php.12"))
	for _, q := range []string{`/evil\xE9.php`, quarantine + `../../../../../evil\xE9.php`, quarantine + `\x2E\x2E\x2F\x2E\x2E\x2Fevil\xE9.php`, quarantine + `link\xE9.php.12`} {
		if v, rj := restore(site+`evil\xE9.php`, q); rj == nil && !v.Gone {
			t.Errorf("accepted %s: %+v", q, v)
		}
	}
}

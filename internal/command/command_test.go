package command

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/policy"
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

func TestPackagesArgs(t *testing.T) {
	c := Checker{Policy: policy.Load("/nonexistent")}
	check := func(args string) (*Validated, *Rejection) {
		return c.Check(&Payload{V: 1, Action: policy.PackagesPlan, Args: json.RawMessage(args)})
	}
	v, rj := check(`{"path":"/home/bob/my shop 100%","operation":"fix","packages":["laravel/framework","acme/a--b"],"php":"8.3","minor":true}`)
	if rj != nil || v.Packages.Path != "/home/bob/my shop 100%" || v.Packages.PHP != "8.3" || !v.Packages.Minor || len(v.Packages.Packages) != 2 || !slices.Equal(v.Argv, []string{"packages", "fix"}) {
		t.Fatalf("%+v %v", v, rj)
	}
	if _, rj := check(`{"path":"/home/bob/shop","operation":"all","packages":[]}`); rj != nil {
		t.Fatal(rj)
	}
	many := strings.Repeat(`"a/b",`, 201)
	for _, bad := range []string{
		`{}`, `{"path":"/home/bob","operation":"fix"}`, `{"path":"/home/bob","operation":"fix","packages":[]}`, `{"path":"/home/bob","operation":"all","packages":["a/b"]}`,
		`{"path":"/home/bob","operation":"require","packages":["a/b"]}`, `{"path":"home/bob","operation":"all","packages":[]}`, `{"path":"/","operation":"all","packages":[]}`,
		`{"path":"/home/bob/../eve","operation":"all","packages":[]}`, `{"path":"/home/bob/","operation":"all","packages":[]}`, `{"path":"/home/bob\n/etc","operation":"all","packages":[]}`,
		`{"path":"/home/bob","operation":"fix","packages":["psr/log:3.0.0"]}`, `{"path":"/home/bob","operation":"fix","packages":["--working-dir=/tmp"]}`,
		`{"path":"/home/bob","operation":"fix","packages":["psr/*"]}`, `{"path":"/home/bob","operation":"fix","packages":["psr/log\n"]}`,
		`{"path":"/home/bob","operation":"fix","packages":["a/b","a/b"]}`, `{"path":"/home/bob","operation":"fix","packages":[` + strings.TrimSuffix(many, ",") + `]}`,
		`{"path":"/home/bob","operation":"all","packages":[],"php":"/usr/bin/php"}`, `{"path":"/home/bob","operation":"all","packages":[],"user":"root"}`,
	} {
		if v, rj := check(bad); rj == nil || rj.Code != CodeInvalidArgs {
			t.Errorf("%.120s: %+v %v", bad, v, rj)
		}
	}
	for _, file := range []string{`mode = "monitor"`, "[packages]\nenabled = false"} {
		pol, err := policy.Parse([]byte(file))
		if err != nil {
			t.Fatal(err)
		}
		c := Checker{Policy: pol}
		if _, rj := c.Check(&Payload{V: 1, Action: policy.PackagesPlan, Args: json.RawMessage(`{"path":"/home/bob","operation":"all","packages":[]}`)}); rj == nil || rj.Code != CodePolicyDenied {
			t.Errorf("%s: %v", file, rj)
		}
	}
}

// Names with bytes that are not UTF-8 are known to the API in their printable form only.
func TestRestoreTargetWithUnprintableName(t *testing.T) {
	root := t.TempDir()
	dir := "/usr/local/towerhound/scanner/quarantine/"
	mkdirs(t, root, dir)
	add := func(name, orig string) {
		os.WriteFile(filepath.Join(root, dir, name), []byte("x"), 0o600)
		os.WriteFile(filepath.Join(root, dir, name+".info"), []byte("a:b:644:1:h:1:1:1:"+orig+"\n"), 0o600)
	}
	add("caf\xe9.php.12", "/home/alice/caf\xe9.php")
	add("plain.php.13", "/home/alice/plain.php")
	c := Checker{Root: root, ScannerDir: "/usr/local/towerhound/scanner"}
	args, _ := json.Marshal(map[string]any{"finding_id": "01JF9A2C4E6G8J0K2M4P6R8T0W", "file": "/home/alice/caf\uFFFD.php", "quarantine_path": dir + "caf\uFFFD.php.12"})
	restore := func() (*Validated, *Rejection) {
		pol, _ := policy.Parse([]byte(`mode = "managed"`))
		c.Policy = pol
		return c.Check(&Payload{V: 1, Action: "restore", Args: args})
	}
	if v, rj := restore(); rj != nil || v.File != "/home/alice/caf\xe9.php" || v.Argv[2] != dir+"caf\xe9.php.12" {
		t.Fatalf("%+v %v", v, rj)
	}
	if _, rj := c.RestoreTarget("/home/alice/other\uFFFD.php", dir+"caf\uFFFD.php.12"); rj == nil {
		t.Fatal("accepted for another file")
	}
	add("caf\xe8.php.12", "/home/alice/caf\xe8.php")
	if _, rj := restore(); rj == nil {
		t.Fatal("accepted although two files have this name")
	}
}

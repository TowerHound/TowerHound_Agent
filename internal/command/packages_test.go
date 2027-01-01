package command

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/TowerHound/TowerHound_Agent/internal/policy"
)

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

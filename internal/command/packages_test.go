package command

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/TowerHound/TowerHound_Agent/internal/policy"
)

const planID = "01ARZ3NDEKTSV4RRFFQ69G5FAV"

var planDigest = strings.Repeat("0a", 32)

func TestPackagesApplyArgs(t *testing.T) {
	c := Checker{Policy: policy.Load("/nonexistent")}
	check := func(action, args string) (*Validated, *Rejection) {
		return c.Check(&Payload{V: 1, Action: action, Args: json.RawMessage(args)})
	}
	v, rj := check(policy.PackagesApply, `{"plan_id":"`+planID+`","digest":"`+planDigest+`","check":"/login?x=1"}`)
	if rj != nil || v.Apply.PlanID != planID || v.Apply.Digest != planDigest || v.Apply.Check != "/login?x=1" || !slices.Equal(v.Argv, []string{"packages", "apply"}) {
		t.Fatalf("%+v %v", v, rj)
	}
	v, rj = check(policy.PackagesRollback, `{"change_id":"`+planID+`"}`)
	if rj != nil || v.Rollback.ChangeID != planID || v.Rollback.Check != "" {
		t.Fatalf("%+v %v", v, rj)
	}
	for _, bad := range []string{`{}`, `{"plan_id":"` + planID + `"}`, `{"plan_id":"../x","digest":"` + planDigest + `"}`, `{"plan_id":"` + planID + `","digest":"x"}`,
		`{"plan_id":"` + planID + `","digest":"` + planDigest + `","check":"https://evil.example/"}`, `{"plan_id":"` + planID + `","digest":"` + planDigest + `","check":"//evil.example/"}`,
		`{"plan_id":"` + planID + `","digest":"` + planDigest + `","force":true}`} {
		if _, rj := check(policy.PackagesApply, bad); rj == nil || rj.Code != CodeInvalidArgs {
			t.Errorf("apply %s: %v", bad, rj)
		}
	}
	for _, bad := range []string{`{}`, `{"change_id":"../../etc"}`, `{"change_id":"` + planID + `","check":"x"}`, `{"change_id":"` + planID + `","path":"/home/bob"}`} {
		if _, rj := check(policy.PackagesRollback, bad); rj == nil || rj.Code != CodeInvalidArgs {
			t.Errorf("rollback %s: %v", bad, rj)
		}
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
		for action, args := range map[string]string{policy.PackagesApply: `{"plan_id":"` + planID + `","digest":"` + planDigest + `"}`, policy.PackagesRollback: `{"change_id":"` + planID + `"}`} {
			if _, rj := c.Check(&Payload{V: 1, Action: action, Args: json.RawMessage(args)}); rj == nil || rj.Code != CodePolicyDenied {
				t.Errorf("%s: %s: %v", file, action, rj)
			}
		}
		if _, rj := c.Check(&Payload{V: 1, Action: policy.PackagesPlan, Args: json.RawMessage(`{"path":"/home/bob","operation":"all","packages":[]}`)}); rj == nil || rj.Code != CodePolicyDenied {
			t.Errorf("%s: %v", file, rj)
		}
	}
}

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/agent"
	"github.com/TowerHound/TowerHound_Agent/internal/api"
	"github.com/TowerHound/TowerHound_Agent/internal/iplist"
)

func TestStatusSaysWhetherTheListApplies(t *testing.T) {
	list := agent.IPListLocal{Enabled: true, Applies: true, Version: 5, IssuedAt: time.Now().Unix(), Ranges: 7,
		Sources: []iplist.Source{{Name: "Example", URL: "https://list.example", Notice: "CC BY 4.0"}}}
	lifted := list
	lifted.Applies = false
	for want, l := range map[string]agent.IPListLocal{
		"on, list of": list, "not blocked right now": lifted, "no list was received": {Enabled: true}, ": off": {},
	} {
		var out strings.Builder
		printIPList(&out, &api.FirewallInfo{}, l)
		if !strings.Contains(out.String(), want) || l.Version > 0 && !strings.Contains(out.String(), "CC BY 4.0") {
			t.Errorf("want %q:\n%s", want, out.String())
		}
	}
}

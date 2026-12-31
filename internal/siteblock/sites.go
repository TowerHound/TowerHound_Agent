package siteblock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"time"
)

// UAPI is cPanel's command for the account it runs in.
const UAPI = "/usr/bin/uapi"

// maxSites is the most document roots that are managed; the others are reported as skipped.
const maxSites = 300

// Site is a document root of the account and one of the domains it answers for.
type Site struct {
	Domain string
	Root   string
	Addr   netip.Addr // where the web server answers for it; may be invalid
}

// CPanelSites asks cPanel for the sites of the account. It is a question only; the command and its arguments are fixed.
func CPanelSites(ctx context.Context) ([]Site, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, UAPI, "--output=json", "DomainInfo", "domains_data", "format=hash")
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("uapi: %w", err)
	}
	return parseSites(out)
}

type cpanelDomain struct {
	Domain       string `json:"domain"`
	DocumentRoot string `json:"documentroot"`
	IP           string `json:"ip"`
}

// parseSites reads the answer of DomainInfo::domains_data, grouped by kind of domain or as one list. Parked domains are
// left out: they answer from the document root of another one.
func parseSites(b []byte) ([]Site, error) {
	var answer struct {
		Result struct {
			Status int             `json:"status"`
			Data   json.RawMessage `json:"data"`
		} `json:"result"`
	}
	if err := json.Unmarshal(b, &answer); err != nil {
		return nil, fmt.Errorf("uapi: %w", err)
	}
	if answer.Result.Status != 1 {
		return nil, errors.New("uapi: the list of domains was refused")
	}
	var all []cpanelDomain
	if json.Unmarshal(answer.Result.Data, &all) != nil {
		var groups map[string]json.RawMessage
		if err := json.Unmarshal(answer.Result.Data, &groups); err != nil {
			return nil, errors.New("uapi: the list of domains cannot be read")
		}
		all = nil
		for _, key := range []string{"main_domain", "addon_domains", "sub_domains"} {
			var one cpanelDomain
			var many []cpanelDomain
			if json.Unmarshal(groups[key], &many) == nil {
				all = append(all, many...)
			} else if json.Unmarshal(groups[key], &one) == nil {
				all = append(all, one)
			}
		}
	}
	var out []Site
	seen := map[string]bool{}
	for _, d := range all {
		root := filepath.Clean(d.DocumentRoot)
		if d.Domain == "" || !filepath.IsAbs(root) || seen[root] {
			continue
		}
		seen[root] = true
		addr, _ := netip.ParseAddr(d.IP)
		out = append(out, Site{Domain: d.Domain, Root: root, Addr: addr})
	}
	if len(out) == 0 {
		return nil, errors.New("uapi: no site with a document root")
	}
	return out, nil
}

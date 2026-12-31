// Package siteblock blocks addresses for the sites of a hosting account without root (agent protocol §23): it keeps a
// marked block at the top of the .htaccess file in each document root.
//
// The block is an <If> section. The web server merges those last and only for the visitors they match, so nothing changes
// for anybody else: whatever the site allows or denies stays as it is. "Deny from" and "Require not ip" do not have that
// property, both can open a directory that was closed (block_apache_test.go shows it).
//
// Nothing outside the markers is ever changed, and taking the block out gives the file back byte for byte.
package siteblock

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"

	"github.com/TowerHound/TowerHound_Agent/internal/accesslog"
)

const (
	// MaxAddresses is the most entries a block holds: the web server reads the file again for every request.
	MaxAddresses = 200
	// perSection keeps the lines far below the web server's limit of 8 KiB.
	perSection = 40

	beginMark   = "# BEGIN addresses blocked by TowerHound"
	endMark     = "# END addresses blocked by TowerHound"
	hint        = "# Written by the TowerHound agent. Change the addresses in the TowerHound panel, not here."
	createdMark = "# The agent created this file and removes it with the last blocked address."

	// checkHeader carries the token of this installation. A request with it is treated like one of a blocked address: that
	// is how the agent finds out whether the block works on a site.
	checkHeader = "X-TowerHound-Check"
	// anyAddress is true for every visitor, but only where the web server can compare addresses at all: a check must not
	// succeed where the entries would never match. Apache refuses a mask of 0 bits.
	anyAddress = "-R '0.0.0.0/1' || -R '128.0.0.0/1' || -R '::/1' || -R '8000::/1'"
)

// Policy is the args object of the site_blocks command.
type Policy struct {
	// Version identifies the setting (sha256 computed by the API); the agent reports it back in the heartbeat.
	Version   string   `json:"version"`
	Enabled   bool     `json:"enabled"`
	Addresses []string `json:"addresses"`
}

var versionPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// ParsePolicy decodes and validates site_blocks args. Unknown fields are rejected (protocol §6.4).
func ParsePolicy(raw []byte) (*Policy, error) {
	var p struct {
		Policy
		Enabled   *bool     `json:"enabled"`
		Addresses *[]string `json:"addresses"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("args: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("args: extra data")
	}
	switch {
	case !versionPattern.MatchString(p.Version):
		return nil, errors.New("version must be a sha256")
	case p.Enabled == nil:
		return nil, errors.New("enabled must be true or false")
	case p.Addresses == nil:
		return nil, errors.New("addresses must be a list")
	case len(*p.Addresses) > MaxAddresses:
		return nil, fmt.Errorf("at most %d addresses", MaxAddresses)
	case !*p.Enabled && len(*p.Addresses) > 0:
		return nil, errors.New("addresses must be empty while enabled is false")
	}
	p.Policy.Enabled, p.Policy.Addresses = *p.Enabled, *p.Addresses
	for _, s := range p.Policy.Addresses {
		if err := checkAddress(s); err != nil {
			return nil, err
		}
	}
	return &p.Policy, nil
}

// checkAddress accepts a public address or network in its canonical form. The text goes into a configuration file, so
// nothing but what netip itself would write gets through.
func checkAddress(s string) error {
	var a netip.Addr
	var bits int
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Masked().String() != s {
			return fmt.Errorf("%q is not in canonical form", s)
		}
		a, bits = p.Addr(), p.Bits()
	} else if a, err = netip.ParseAddr(s); err == nil {
		if a.Zone() != "" || a.String() != s {
			return fmt.Errorf("%q is not in canonical form", s)
		}
		bits = a.BitLen()
	} else {
		return fmt.Errorf("%q is not an address or network", s)
	}
	// A stolen key must not be enough to close the sites to everybody.
	if least := map[bool]int{true: 16, false: 32}[a.Is4()]; bits < least {
		return fmt.Errorf("%s is too large, at least /%d", s, least)
	}
	if a.Is4In6() || !a.IsGlobalUnicast() || a.IsPrivate() {
		return fmt.Errorf("%s is not public", s)
	}
	// Behind Cloudflare every visitor comes from one of these, and the agent would not notice: it asks from this server.
	if accesslog.OverlapsCloudflare(netip.PrefixFrom(a, bits)) {
		return fmt.Errorf("%s belongs to Cloudflare", s)
	}
	return nil
}

// render returns the block for the addresses, with a line break at its end.
func render(addresses []string, token string, created bool) []byte {
	var b bytes.Buffer
	b.WriteString(beginMark + "\n" + hint + "\n")
	if created {
		b.WriteString(createdMark + "\n")
	}
	for i := 0; i < len(addresses); i += perSection {
		var match []string
		if i == 0 {
			// novary: %{HTTP:…} would add the header to "Vary" of every answer, for visitors and caches to see.
			match = append(match, fmt.Sprintf("(req_novary('%s') == '%s' && (%s))", checkHeader, token, anyAddress))
		}
		for _, a := range addresses[i:min(i+perSection, len(addresses))] {
			match = append(match, "-R '"+a+"'")
		}
		// Satisfy: with "Satisfy Any" an "Allow from all" of the site would be enough to get in.
		fmt.Fprintf(&b, "<If \"%s\">\n<IfModule mod_access_compat.c>\nSatisfy All\n</IfModule>\nRequire all denied\n</If>\n", strings.Join(match, " || "))
	}
	b.WriteString(endMark + "\n")
	return b.Bytes()
}

// errDamaged: somebody changed the markers. Guessing where the block ends could delete lines of the site.
var errDamaged = errors.New("the TowerHound block was changed by hand")

// ownLine reports whether render writes a line like this between the marks. A release that changes render has to keep
// knowing the lines of the ones before it.
func ownLine(s string) bool {
	switch s {
	case hint, createdMark, "<IfModule mod_access_compat.c>", "Satisfy All", "</IfModule>", "Require all denied", "</If>":
		return true
	}
	return strings.HasPrefix(s, `<If "-R '`) || strings.HasPrefix(s, `<If "(req_novary('`+checkHeader+`')`)
}

// strip returns the content without the block. created: the agent made the file.
func strip(content []byte) (rest []byte, found, created bool, err error) {
	inside := false
	for line := range bytes.Lines(content) {
		text := string(bytes.TrimRight(line, "\r\n"))
		switch {
		case text == beginMark:
			if inside {
				return nil, true, false, errDamaged
			}
			inside, found = true, true
		case !inside:
			rest = append(rest, line...)
		case text == endMark:
			inside = false
		case !ownLine(text):
			return nil, true, false, errDamaged
		case text == createdMark:
			created = true
		}
	}
	if inside {
		return nil, true, false, errDamaged
	}
	return rest, found, created, nil
}

package siteblock

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
)

const (
	probeTimeout = 10 * time.Second
	// movedToTLS is what ask returns for a redirect to the HTTPS side of the same site: nobody gets a page there.
	movedToTLS = 1
	// maxGuessed is how many addresses are asked when cPanel does not name one of this machine.
	maxGuessed = 3
)

// Endpoint is where the web server of this machine answers.
type Endpoint struct {
	Addr netip.AddrPort
	TLS  bool
}

// endpoints lists where a site may answer. Only addresses of this machine are asked.
func endpoints(s Site) []Endpoint {
	var out []Endpoint
	for _, a := range pickAddrs(apps.OwnAddrs(), s.Addr.Unmap()) {
		out = append(out, Endpoint{netip.AddrPortFrom(a, 443), true}, Endpoint{netip.AddrPortFrom(a, 80), false})
	}
	return out
}

// pickAddrs returns the address of the site when it is one of this machine, else the first IPv4 addresses of the machine:
// always the same ones, so that two answers can be compared.
func pickAddrs(own map[netip.Addr]bool, site netip.Addr) []netip.Addr {
	if own[site] {
		return []netip.Addr{site}
	}
	var out []netip.Addr
	for a := range own {
		if a.Is4() && !a.IsLoopback() {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return out[:min(len(out), maxGuessed)]
}

// ask requests a page and returns the status of the answer; without a page it asks for one that does not exist. With the
// token the request counts as one of a blocked address.
func ask(ctx context.Context, userAgent, domain string, e Endpoint, page, token string) (int, error) {
	domain = strings.Replace(domain, "*", "towerhound-check", 1) // a wildcard subdomain: any name will do, but not "*"
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	if page == "" {
		page = trialPrefix + randomHex(8)
	}
	scheme := "http"
	if e.TLS {
		scheme = "https"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+domain+"/"+page, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", userAgent)
	if token != "" {
		req.Header.Set(checkHeader, token)
	}
	tr := &http.Transport{ // no proxy
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", e.Addr.String())
		},
		// The connection stays on this machine, and the certificate may be one that only a CDN accepts.
		TLSClientConfig:        &tls.Config{ServerName: domain, InsecureSkipVerify: true}, // #nosec G402
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer tr.CloseIdleConnections()
	res, err := tr.RoundTrip(req) // follows no redirect
	if err != nil {
		return 0, err
	}
	_ = res.Body.Close()
	if to, err := url.Parse(res.Header.Get("Location")); err == nil && !e.TLS && res.StatusCode/100 == 3 && to.Scheme == "https" &&
		strings.EqualFold(strings.TrimPrefix(to.Hostname(), "www."), strings.TrimPrefix(domain, "www.")) {
		return movedToTLS, nil
	}
	return res.StatusCode, nil
}

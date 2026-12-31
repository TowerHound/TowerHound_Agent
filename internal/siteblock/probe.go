package siteblock

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/apps"
)

const probeTimeout = 10 * time.Second

// Endpoint is where the web server of this machine answers.
type Endpoint struct {
	Addr netip.AddrPort
	TLS  bool
}

// endpoints lists where a site may answer. Only addresses of this machine are asked.
func endpoints(s Site) []Endpoint {
	own := apps.OwnAddrs()
	var addrs []netip.Addr
	if own[s.Addr.Unmap()] {
		addrs = append(addrs, s.Addr.Unmap())
	} else {
		for a := range own {
			if a.Is4() && !a.IsLoopback() && len(addrs) < 3 {
				addrs = append(addrs, a)
			}
		}
	}
	var out []Endpoint
	for _, a := range addrs {
		out = append(out, Endpoint{netip.AddrPortFrom(a, 443), true}, Endpoint{netip.AddrPortFrom(a, 80), false})
	}
	return out
}

// ask requests a page and returns the status of the answer; without a page it asks for one that does not exist. With the
// token the request counts as one of a blocked address.
func ask(ctx context.Context, userAgent, domain string, e Endpoint, page, token string) (int, error) {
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
	return res.StatusCode, nil
}

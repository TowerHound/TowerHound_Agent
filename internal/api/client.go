// Package api is the signed, outbound-only HTTPS client for the TowerHound API (/agent/v1).
// It implements the agent protocol. The agent never listens on any port; all traffic goes out through here.
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TowerHound/TowerHound_Agent/internal/version"
)

// Timeouts (protocol §1).
const (
	ConnectTimeout = 10 * time.Second
	DefaultTimeout = 30 * time.Second
	IngestTimeout  = 120 * time.Second

	maxResponseBytes = 4 << 20
	// maxGeoBytes bounds a country list (protocol §17.5); the largest is about 1 MiB.
	maxGeoBytes = 16 << 20
	// maxIPListBytes leaves room for a list of 3 MiB in base64 (protocol §21.3).
	maxIPListBytes = 8 << 20
)

// Options configures the client.
type Options struct {
	BaseURL string // https://api.towerhound.com/agent/v1
	Signer  Signer
	AgentID string // empty before enrollment
	Proxy   string // proxy from agent.toml; if empty, the HTTPS_PROXY environment variable
	RootCAs *x509.CertPool
	Logger  *slog.Logger
	// Now and Nonce allow tests to pin these values.
	Now   func() time.Time
	Nonce func() string
}

// Client is the signing client; it is safe for concurrent use.
type Client struct {
	base   *url.URL
	http   *http.Client
	signer Signer
	log    *slog.Logger
	now    func() time.Time
	nonce  func() string

	mu      sync.RWMutex
	agentID string
	offset  atomic.Int64 // seconds; server_time - local clock (§3.4)
}

// New builds the client. Only https:// is accepted.
func New(o Options) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(o.BaseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("api: cannot parse api_url: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("api: api_url must start with https:// (%q)", o.BaseURL)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, fmt.Errorf("api: api_url must not contain a query, fragment or user info")
	}
	if o.Signer == nil {
		return nil, errors.New("api: no signing key")
	}
	proxy := http.ProxyFromEnvironment
	if o.Proxy != "" {
		pu, err := url.Parse(o.Proxy)
		if err != nil {
			return nil, fmt.Errorf("api: cannot parse proxy: %w", err)
		}
		proxy = http.ProxyURL(pu)
	}
	tr := &http.Transport{
		Proxy:                 proxy,
		DialContext:           (&net.Dialer{Timeout: ConnectTimeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: o.RootCAs},
		TLSHandshakeTimeout:   ConnectTimeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
		// Responses are not compressed; the agent does not send Accept-Encoding (§1).
		DisableCompression: true,
	}
	c := &Client{
		base:    u,
		http:    &http.Client{Transport: tr, CheckRedirect: noRedirect},
		signer:  o.Signer,
		log:     o.Logger,
		now:     o.Now,
		nonce:   o.Nonce,
		agentID: o.AgentID,
	}
	if c.log == nil {
		c.log = slog.Default()
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.nonce == nil {
		c.nonce = NewNonce
	}
	return c, nil
}

// Redirects are not followed: the signature is bound to the request-target, and a POST loses its meaning after a 301.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// SetAgentID sets the identity after enrollment.
func (c *Client) SetAgentID(id string) {
	c.mu.Lock()
	c.agentID = id
	c.mu.Unlock()
}

// AgentID returns the current identity.
func (c *Client) AgentID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.agentID
}

// ClockOffset returns the §3.4 offset (seconds).
func (c *Client) ClockOffset() int64 { return c.offset.Load() }

// Now returns the offset-corrected time; command expires_at checks use it too.
func (c *Client) Now() time.Time {
	return c.now().Add(time.Duration(c.offset.Load()) * time.Second)
}

// Response is a raw response.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

type request struct {
	method  string
	path    string // relative to the base path, e.g. "/heartbeat", "/commands/next?wait=0"
	body    []byte
	gzipped bool
	timeout time.Duration
	// maxBytes overrides the response size limit.
	maxBytes int64
}

// do signs and sends the request. Per the protocol it retries once on clock_skew and replayed_request.
// Non-2xx responses are returned as *Error.
func (c *Client) do(ctx context.Context, r request) (*Response, error) {
	skewRetried, replayRetried := false, false
	for {
		resp, err := c.send(ctx, r)
		if err != nil {
			return nil, err
		}
		if resp.Status >= 200 && resp.Status < 300 {
			return resp, nil
		}
		apiErr := parseError(resp.Status, resp.Header, resp.Body)
		switch {
		case apiErr.Code == CodeClockSkew && apiErr.ServerTime > 0 && !skewRetried:
			skewRetried = true
			off := apiErr.ServerTime - c.now().Unix()
			c.offset.Store(off)
			if off > 60 || off < -60 {
				c.log.Warn("server clock differs from API clock; correcting request timestamps", "offset_seconds", off)
			}
			continue
		case apiErr.Code == CodeReplayedRequest && !replayRetried:
			replayRetried = true
			continue
		}
		return resp, apiErr
	}
}

func (c *Client) send(ctx context.Context, r request) (*Response, error) {
	if r.timeout == 0 {
		r.timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	target := c.base.Path + r.path
	full := c.base.Scheme + "://" + c.base.Host + target
	var body io.Reader
	if r.body != nil {
		body = bytes.NewReader(r.body)
	}
	req, err := http.NewRequestWithContext(ctx, r.method, full, body)
	if err != nil {
		return nil, err
	}
	// The signed request-target must match what goes on the wire.
	if got := req.URL.RequestURI(); got != target {
		return nil, fmt.Errorf("api: request-target %q would have been sent on the wire as %q", target, got)
	}
	ts := c.Now().Unix()
	for k, v := range SignedHeaders(c.signer, r.method, target, c.AgentID(), ts, c.nonce(), r.body) {
		req.Header.Set(k, v)
	}
	req.Header.Set("User-Agent", version.UserAgent())
	if r.body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		if r.gzipped {
			req.Header.Set("Content-Encoding", "gzip")
		}
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	limit := int64(maxResponseBytes)
	if r.maxBytes > 0 {
		limit = r.maxBytes
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err == nil && int64(len(b)) > limit {
		return nil, fmt.Errorf("api: %s response is larger than %d bytes", r.path, limit)
	}
	if err != nil {
		return nil, err
	}
	return &Response{Status: res.StatusCode, Header: res.Header, Body: b}, nil
}

func (c *Client) postJSON(ctx context.Context, path string, in, out any, timeout time.Duration) (*Response, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(ctx, request{method: http.MethodPost, path: path, body: b, timeout: timeout})
	if err != nil {
		return resp, err
	}
	if out != nil {
		if err := json.Unmarshal(resp.Body, out); err != nil {
			return resp, fmt.Errorf("api: cannot decode %s response: %w", path, err)
		}
	}
	return resp, nil
}

// Enroll calls POST /enroll. The client's AgentID must be empty (the signature is verified with the public key in the body).
func (c *Client) Enroll(ctx context.Context, req EnrollRequest) (*EnrollResponse, error) {
	if c.AgentID() != "" {
		return nil, errors.New("api: enroll must be signed without an agent_id")
	}
	req.V = 1
	var out EnrollResponse
	if _, err := c.postJSON(ctx, "/enroll", req, &out, DefaultTimeout); err != nil {
		return nil, err
	}
	return &out, nil
}

// Heartbeat calls POST /heartbeat.
func (c *Client) Heartbeat(ctx context.Context, req HeartbeatRequest) (*HeartbeatResponse, error) {
	req.V = 1
	var out HeartbeatResponse
	if _, err := c.postJSON(ctx, "/heartbeat", req, &out, DefaultTimeout); err != nil {
		return nil, err
	}
	return &out, nil
}

// NextCommand calls GET /commands/next?wait=N; returns nil if no command is pending (204).
func (c *Client) NextCommand(ctx context.Context, wait int) (*CommandEnvelope, error) {
	wait = min(max(wait, 0), 25)
	resp, err := c.do(ctx, request{
		method:  http.MethodGet,
		path:    fmt.Sprintf("/commands/next?wait=%d", wait),
		timeout: time.Duration(wait+15) * time.Second,
	})
	if err != nil {
		return nil, err
	}
	if resp.Status == http.StatusNoContent {
		return nil, nil
	}
	var out struct {
		Command *CommandEnvelope `json:"command"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("api: cannot decode commands/next response: %w", err)
	}
	return out.Command, nil
}

// SendResult calls POST /commands/{id}/result.
func (c *Client) SendResult(ctx context.Context, id string, res CommandResult) error {
	res.V = 1
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	return c.SendResultRaw(ctx, id, b)
}

// SendResultRaw resends a result body stored in local state as-is (§6.2 step 6).
func (c *Client) SendResultRaw(ctx context.Context, id string, body []byte) error {
	_, err := c.do(ctx, request{method: http.MethodPost, path: "/commands/" + url.PathEscape(id) + "/result", body: body})
	return err
}

// Ingest calls POST /ingest; the body is the already gzipped batch bytes (identical to the spooled copy).
func (c *Client) Ingest(ctx context.Context, gz []byte) (*IngestResponse, error) {
	resp, err := c.do(ctx, request{method: http.MethodPost, path: "/ingest", body: gz, gzipped: true, timeout: IngestTimeout})
	if err != nil {
		return nil, err
	}
	var out IngestResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("api: cannot decode ingest response: %w", err)
	}
	return &out, nil
}

// Metrics calls POST /metrics; the body is the already gzipped batch bytes (identical to the spooled copy).
func (c *Client) Metrics(ctx context.Context, gz []byte) (*MetricsResponse, error) {
	resp, err := c.do(ctx, request{method: http.MethodPost, path: "/metrics", body: gz, gzipped: true})
	if err != nil {
		return nil, err
	}
	var out MetricsResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("api: cannot decode metrics response: %w", err)
	}
	return &out, nil
}

// Apps calls POST /apps with one gzipped part of a project snapshot (protocol §19.3).
func (c *Client) Apps(ctx context.Context, gz []byte) error {
	_, err := c.do(ctx, request{method: http.MethodPost, path: "/apps", body: gz, gzipped: true, timeout: IngestTimeout})
	return err
}

// System calls POST /system with the gzipped snapshot of the operating system (protocol §25.3).
func (c *Client) System(ctx context.Context, gz []byte) error {
	_, err := c.do(ctx, request{method: http.MethodPost, path: "/system", body: gz, gzipped: true, timeout: IngestTimeout})
	return err
}

// Deregister calls POST /deregister.
func (c *Client) Deregister(ctx context.Context, reason string, purgeScanner bool) error {
	_, err := c.postJSON(ctx, "/deregister", DeregisterRequest{V: 1, Reason: reason, PurgeScanner: purgeScanner}, nil, DefaultTimeout)
	return err
}

// FirewallGeo calls GET /firewall/geo/{version}/{cc} and returns the country list (protocol §17.5). The caller checks
// it against the digest in the signed command.
func (c *Client) FirewallGeo(ctx context.Context, version, cc string) ([]byte, error) {
	resp, err := c.do(ctx, request{
		method:   http.MethodGet,
		path:     "/firewall/geo/" + url.PathEscape(version) + "/" + url.PathEscape(cc),
		timeout:  2 * time.Minute,
		maxBytes: maxGeoBytes,
	})
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

// Composer calls GET /packages/composer and returns the signed records of Composer versions into out (protocol §24.5). The
// caller checks their signatures.
func (c *Client) Composer(ctx context.Context, out any) error {
	resp, err := c.do(ctx, request{method: http.MethodGet, path: "/packages/composer", timeout: DefaultTimeout})
	if err != nil {
		return err
	}
	if err := json.Unmarshal(resp.Body, out); err != nil {
		return fmt.Errorf("api: /packages/composer response: %w", err)
	}
	return nil
}

// IPList calls GET /firewall/ip-list and returns the newest list of known bad addresses, if it is newer than version
// (protocol §21.3). The caller checks its signature.
func (c *Client) IPList(ctx context.Context, version int64) (*IPListAnswer, error) {
	resp, err := c.do(ctx, request{
		method:   http.MethodGet,
		path:     "/firewall/ip-list?version=" + strconv.FormatInt(version, 10),
		timeout:  2 * time.Minute,
		maxBytes: maxIPListBytes,
	})
	if err != nil {
		return nil, err
	}
	var out IPListAnswer
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, fmt.Errorf("api: /firewall/ip-list response: %w", err)
	}
	return &out, nil
}

// Package accesslog reads web server access logs where they are (nginx, Apache, Plesk, cPanel), and turns them into
// per-site traffic summaries and attack counts (protocol §16). Raw lines never leave the host: the query string, the
// raw User-Agent, the referer path and the authenticated user name are read only to classify the request.
package accesslog

import (
	"errors"
	"fmt"
	"strings"
)

// field is a value the parser extracts from a log line.
type field int

const (
	fSkip      field = iota // a value the summaries do not use
	fPeer                   // the connecting address (%a, %h, $remote_addr)
	fTime                   // [02/Jan/2006:15:04:05 -0700] (Apache %t) or the same text without brackets ($time_local)
	fTimeISO                // 2006-01-02T15:04:05-07:00 ($time_iso8601)
	fRequest                // "GET /path?q HTTP/1.1"
	fStatus                 // final status
	fBytes                  // response bytes ("-" = 0)
	fReferer                // Referer header
	fUserAgent              // User-Agent header
	fHost                   // virtual host or Host header
	fCFIP                   // CF-Connecting-IP header
	fXFF                    // X-Forwarded-For header
	fXFFPeer                // the same with the connecting address appended ($proxy_add_x_forwarded_for)
	fMethod                 // request method alone (%m, $request_method)
	fURI                    // request target alone ($request_uri)
)

// token is a literal run or a field.
type token struct {
	lit   string
	field field
	isLit bool
}

// Format is a compiled log format.
type Format struct {
	Name   string
	tokens []token
	has    map[field]bool
}

// Has reports whether the format records a field.
func (f *Format) Has(x field) bool { return f.has[x] }

// HasRealIPHeader reports whether the format records the client address sent by a proxy.
func (f *Format) HasRealIPHeader() bool { return f.has[fCFIP] || f.has[fXFF] || f.has[fXFFPeer] }

var errNoRequest = errors.New("log format records neither the request line nor the method and target")

func compile(name string, toks []token) (*Format, error) {
	f := &Format{Name: name, has: map[field]bool{}}
	for _, t := range toks {
		if t.isLit {
			if t.lit == "" {
				continue
			}
			if n := len(f.tokens); n > 0 && f.tokens[n-1].isLit {
				f.tokens[n-1].lit += t.lit
				continue
			}
		} else {
			f.has[t.field] = true
		}
		f.tokens = append(f.tokens, t)
	}
	if !f.has[fPeer] {
		return nil, errors.New("log format does not record the client address")
	}
	if !f.has[fStatus] {
		return nil, errors.New("log format does not record the status")
	}
	if !f.has[fRequest] && !(f.has[fMethod] && f.has[fURI]) {
		return nil, errNoRequest
	}
	return f, nil
}

// ApacheFormat compiles an Apache LogFormat string (mod_log_config).
func ApacheFormat(name, s string) (*Format, error) {
	var toks []token
	var lit strings.Builder
	flush := func() {
		toks = append(toks, token{lit: lit.String(), isLit: true})
		lit.Reset()
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
			i++
			lit.WriteByte(s[i]) // the format as written in the configuration file
			continue
		}
		if c != '%' {
			lit.WriteByte(c)
			continue
		}
		i++
		if i >= len(s) {
			return nil, fmt.Errorf("log format %q ends with %%", s)
		}
		if s[i] == '%' {
			lit.WriteByte('%')
			continue
		}
		// modifiers: <, >, status-code conditions (!200,304)
		for i < len(s) && (s[i] == '<' || s[i] == '>' || s[i] == '!' || s[i] == ',' || (s[i] >= '0' && s[i] <= '9')) {
			i++
		}
		arg := ""
		if i < len(s) && s[i] == '{' {
			end := strings.IndexByte(s[i:], '}')
			if end < 0 {
				return nil, fmt.Errorf("log format %q has an unclosed %%{", s)
			}
			arg = strings.ToLower(s[i+1 : i+end])
			i += end + 1
		}
		if i >= len(s) {
			return nil, fmt.Errorf("log format %q ends inside a directive", s)
		}
		flush()
		toks = append(toks, token{field: apacheField(s[i], arg)})
	}
	flush()
	return compile(name, toks)
}

func apacheField(c byte, arg string) field {
	switch c {
	case 'a', 'h':
		if arg == "" || arg == "c" {
			return fPeer
		}
	case 't':
		if arg == "" {
			return fTime
		}
	case 'r':
		return fRequest
	case 's':
		return fStatus
	case 'b', 'B', 'O':
		return fBytes
	case 'v', 'V':
		return fHost
	case 'm':
		return fMethod
	case 'i':
		switch arg {
		case "referer":
			return fReferer
		case "user-agent":
			return fUserAgent
		case "host":
			return fHost
		case "cf-connecting-ip":
			return fCFIP
		case "x-forwarded-for":
			return fXFF
		}
	}
	return fSkip
}

// NginxFormat compiles an nginx log_format string.
func NginxFormat(name, s string) (*Format, error) {
	var toks []token
	var lit strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '$' {
			lit.WriteByte(c)
			continue
		}
		j := i + 1
		var v string
		if j < len(s) && s[j] == '{' {
			end := strings.IndexByte(s[j:], '}')
			if end < 0 {
				return nil, fmt.Errorf("log format %q has an unclosed ${", s)
			}
			v = s[j+1 : j+end]
			i = j + end
		} else {
			for j < len(s) && (s[j] == '_' || (s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9')) {
				j++
			}
			v = s[i+1 : j]
			i = j - 1
		}
		if v == "" {
			lit.WriteByte('$')
			continue
		}
		toks = append(toks, token{lit: lit.String(), isLit: true})
		lit.Reset()
		toks = append(toks, token{field: nginxField(strings.ToLower(v))})
	}
	toks = append(toks, token{lit: lit.String(), isLit: true})
	return compile(name, toks)
}

func nginxField(v string) field {
	switch v {
	case "remote_addr": // ($realip_remote_addr is the proxy's own address before the realip module rewrote it)
		return fPeer
	case "time_local":
		return fTime
	case "time_iso8601":
		return fTimeISO
	case "request":
		return fRequest
	case "status":
		return fStatus
	case "body_bytes_sent", "bytes_sent":
		return fBytes
	case "http_referer":
		return fReferer
	case "http_user_agent":
		return fUserAgent
	case "host", "server_name", "http_host":
		return fHost
	case "http_cf_connecting_ip":
		return fCFIP
	case "http_x_forwarded_for":
		return fXFF
	case "proxy_add_x_forwarded_for":
		return fXFFPeer
	case "request_method":
		return fMethod
	case "request_uri":
		return fURI
	}
	return fSkip
}

// Well-known formats, tried in this order when a log's format is not known from the configuration.
const (
	apacheCombined      = `%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"`
	apacheCommon        = `%h %l %u %t "%r" %>s %b`
	apacheVhostCombined = `%v:%p %h %l %u %t "%r" %>s %O "%{Referer}i" "%{User-Agent}i"`
	nginxCombined       = `$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`
)

// KnownFormats returns the formats a log is tested against when its configuration is not readable. Combined covers
// Apache combined, nginx combined, Plesk's plesklog and cPanel's domlogs (the same fields in the same places).
func KnownFormats() []*Format {
	out := []*Format{}
	for _, c := range []struct{ name, apache, nginx string }{
		{name: "combined", apache: apacheCombined},
		{name: "vhost_combined", apache: apacheVhostCombined},
		{name: "common", apache: apacheCommon},
	} {
		f, err := ApacheFormat(c.name, c.apache)
		if err != nil {
			panic(err)
		}
		out = append(out, f)
	}
	return out
}

// NginxDefault is nginx's predefined "combined" format, used by access_log lines without a format name.
func NginxDefault() *Format {
	f, err := NginxFormat("combined", nginxCombined)
	if err != nil {
		panic(err)
	}
	return f
}

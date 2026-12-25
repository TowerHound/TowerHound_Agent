package accesslog

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Entry is one parsed request. The strings point into a scratch buffer and are only valid until the next Parse call
// on the same Parser.
type Entry struct {
	Time      time.Time // zero when the format has no time
	Peer      string    // connecting address as logged
	CFIP      string    // CF-Connecting-IP as logged ("" = not logged, "-" = not sent)
	XFF       string    // X-Forwarded-For as logged
	Host      string
	Method    string
	Target    string // request target: path + query, as sent
	Proto     string
	BadReq    bool // the request line is not "METHOD target PROTO" (binary probes, TLS on the plain port, …)
	Status    int
	Bytes     int64
	Referer   string
	UserAgent string

	// Set by the Runner, not by Parse: what is known about the log the line comes from.
	direct   bool // Peer is the address that connected
	uaLogged bool // the format records the User-Agent
	siteLog  bool // the log belongs to one configured site
}

var (
	errNoMatch  = errors.New("line does not match the log format")
	errBadValue = errors.New("line has an unreadable value")
)

// Parser parses the lines of one format. Not safe for concurrent use.
type Parser struct {
	f       *Format
	lastTS  string
	lastT   time.Time
	scratch []byte
}

// NewParser returns a parser for the format.
func NewParser(f *Format) *Parser { return &Parser{f: f} }

// Format returns the parser's format.
func (p *Parser) Format() *Format { return p.f }

// Parse reads a line (without the trailing newline) into e.
func (p *Parser) Parse(line []byte, e *Entry) error {
	*e = Entry{}
	p.scratch = append(p.scratch[:0], line...)
	s := p.scratch
	pos := 0
	toks := p.f.tokens
	for i, t := range toks {
		if t.isLit {
			if !bytes.HasPrefix(s[pos:], []byte(t.lit)) {
				return errNoMatch
			}
			pos += len(t.lit)
			continue
		}
		var v []byte
		var next string
		if i+1 < len(toks) {
			next = toks[i+1].lit
		}
		quoted := i > 0 && strings.HasSuffix(toks[i-1].lit, `"`) && strings.HasPrefix(next, `"`)
		switch {
		case t.field == fTime && pos < len(s) && s[pos] == '[':
			end := bytes.IndexByte(s[pos:], ']')
			if end < 0 {
				return errNoMatch
			}
			v = s[pos+1 : pos+end]
			pos += end + 1
		case quoted:
			end := closingQuote(s[pos:])
			if end < 0 {
				return errNoMatch
			}
			v = s[pos : pos+end]
			pos += end
		case next == "":
			v = s[pos:]
			pos = len(s)
		default:
			end := bytes.Index(s[pos:], []byte(next))
			if end < 0 {
				return errNoMatch
			}
			v = s[pos : pos+end]
			pos += end
		}
		if err := p.set(e, t.field, v); err != nil {
			return err
		}
	}
	if e.Method == "" && e.Target == "" && !e.BadReq {
		return errNoMatch
	}
	return nil
}

// closingQuote returns the index of the first unescaped double quote.
func closingQuote(b []byte) int {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

func (p *Parser) set(e *Entry, f field, v []byte) error {
	switch f {
	case fPeer:
		e.Peer = string(v)
	case fTime, fTimeISO:
		t, err := p.time(f, v)
		if err != nil {
			return errBadValue
		}
		e.Time = t
	case fRequest:
		parseRequest(e, v)
	case fStatus:
		n, err := strconv.Atoi(string(v))
		if err != nil || n < 100 || n > 999 {
			return errBadValue
		}
		e.Status = n
	case fBytes:
		if len(v) == 1 && v[0] == '-' {
			return nil
		}
		n, err := strconv.ParseInt(string(v), 10, 64)
		if err != nil || n < 0 {
			return errBadValue
		}
		e.Bytes = n
	case fReferer:
		e.Referer = unescape(v)
	case fUserAgent:
		e.UserAgent = unescape(v)
	case fHost:
		e.Host = string(v)
	case fCFIP:
		e.CFIP = string(v)
	case fXFF:
		e.XFF = string(v)
	case fXFFPeer:
		// The last entry is the connecting address, added by this web server; the header is what stands before it.
		e.XFF = string(v[:max(bytes.LastIndexByte(v, ','), 0)])
	case fMethod:
		e.Method = string(v)
	case fURI:
		e.Target = unescape(v)
	}
	return nil
}

func parseRequest(e *Entry, v []byte) {
	s := unescape(v)
	m, rest, ok := strings.Cut(s, " ")
	if !ok || !validMethod(m) {
		e.BadReq = true
		return
	}
	target, proto, ok := strings.Cut(rest, " ")
	if !ok {
		proto = "" // HTTP/0.9 style
	}
	if target == "" || strings.Contains(proto, " ") {
		e.BadReq = true
		return
	}
	e.Method, e.Target, e.Proto = m, target, proto
}

func validMethod(m string) bool {
	if m == "" || len(m) > 16 {
		return false
	}
	for i := 0; i < len(m); i++ {
		if c := m[i]; c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

// unescape undoes the escaping both servers apply inside quoted values (\" \\ \xHH).
func unescape(v []byte) string {
	if bytes.IndexByte(v, '\\') < 0 {
		return string(v)
	}
	out := make([]byte, 0, len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c != '\\' || i+1 >= len(v) {
			out = append(out, c)
			continue
		}
		switch n := v[i+1]; n {
		case '"', '\\':
			out = append(out, n)
			i++
		case 'x':
			if i+3 < len(v) {
				if b, err := strconv.ParseUint(string(v[i+2:i+4]), 16, 8); err == nil {
					out = append(out, byte(b))
					i += 3
					continue
				}
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return string(out)
}

const (
	clfLayout = "02/Jan/2006:15:04:05 -0700"
	isoLayout = "2006-01-02T15:04:05-07:00"
)

// time parses a timestamp; consecutive lines share their second, so the last result is reused.
func (p *Parser) time(f field, v []byte) (time.Time, error) {
	if string(v) == p.lastTS {
		return p.lastT, nil
	}
	layout := clfLayout
	if f == fTimeISO {
		layout = isoLayout
	}
	t, err := time.Parse(layout, string(v))
	if err != nil {
		return time.Time{}, err
	}
	p.lastTS, p.lastT = string(v), t
	return t, nil
}

// Detect returns the first format that reads at least 90 % of the sample lines (and at least one), or nil.
func Detect(lines [][]byte, candidates []*Format) *Format {
	var best *Format
	bestOK := 0
	for _, f := range candidates {
		p := NewParser(f)
		var e Entry
		ok, n := 0, 0
		for _, l := range lines {
			if len(bytes.TrimSpace(l)) == 0 {
				continue
			}
			n++
			if p.Parse(l, &e) == nil {
				ok++
			}
		}
		if n > 0 && ok*10 >= n*9 && ok > bestOK {
			best, bestOK = f, ok
		}
	}
	return best
}

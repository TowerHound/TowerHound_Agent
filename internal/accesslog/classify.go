package accesslog

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

// MaxPathLen is the longest path reported; longer paths are cut (on a rune boundary) and end in "…".
const MaxPathLen = 256

// SplitTarget separates the path from the query string. An absolute-form target (proxy requests) keeps only its
// path.
func SplitTarget(target string) (path string, hasQuery bool) {
	if i := strings.IndexByte(target, '#'); i >= 0 {
		target = target[:i]
	}
	path, _, hasQuery = strings.Cut(target, "?")
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		rest := path[strings.Index(path, "//")+2:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			path = rest[i:]
		} else {
			path = "/"
		}
	}
	return path, hasQuery
}

// MaskPath replaces the path segments that look like identifiers or secrets, so tokens in links (password reset,
// download keys, e-mail addresses) never leave the host, and cuts the result to MaxPathLen.
func MaskPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") && p != "*" {
		p = "/" + p
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if m := maskSegment(s); m != "" {
			segs[i] = m
		}
	}
	p = strings.Join(segs, "/")
	if !utf8.ValidString(p) {
		p = strings.ToValidUTF8(p, "�")
	}
	if len(p) > MaxPathLen {
		cut := MaxPathLen - len("…")
		for cut > 0 && !utf8.RuneStart(p[cut]) {
			cut--
		}
		p = p[:cut] + "…"
	}
	return p
}

func maskSegment(s string) string {
	if len(s) < 6 {
		return ""
	}
	// Keep a file extension: /files/<token>.pdf → /files/{token}.pdf
	base, ext := s, ""
	if i := strings.LastIndexByte(s, '.'); i > 0 && len(s)-i <= 6 {
		base, ext = s[:i], s[i:]
	}
	switch {
	case strings.Contains(s, "@") || strings.Contains(strings.ToLower(s), "%40"):
		return "{email}"
	case isUUID(base):
		return "{id}" + ext
	case allDigits(base) && len(base) >= 6:
		return "{id}" + ext
	case len(base) >= 16 && allHex(base):
		return "{token}" + ext
	case len(base) >= 20 && (looksRandom(base) || singleCaseToken(base)):
		return "{token}" + ext
	}
	return ""
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !isHex(c) {
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func allHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isHex(s[i]) {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// looksRandom: base64/base64url text with digits and both letter cases, no word separators (slugs like
// "how-to-secure-a-server" use '-' between words and are kept).
func looksRandom(s string) bool {
	var digit, upper, lower, sep int
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			digit++
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		case c == '-' || c == '_':
			sep++
		case c == '=' || c == '+' || c == '%':
		default:
			return false
		}
	}
	return digit > 0 && upper > 0 && lower > 0 && sep*8 <= len(s)
}

// singleCaseToken: letters and digits only, with digits in at least two places. This finds tokens in a single letter
// case; a long word with a number at its end ("donaudampfschifffahrt2026") is kept.
func singleCaseToken(s string) bool {
	groups, inDigits := 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		digit := c >= '0' && c <= '9'
		if !digit && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
		if digit && !inDigits {
			groups++
		}
		inDigits = digit
	}
	return groups >= 2
}

// User-agent classes (protocol §16.3).
const (
	UABrowser  = "browser"
	UASearch   = "search_bot"
	UAAI       = "ai_bot"
	UASEO      = "seo_bot"
	UASocial   = "social_bot"
	UAMonitor  = "monitor"
	UAScanner  = "scanner" // attack and vulnerability scanning tools
	UAResearch = "scan_service"
	UAScript   = "script"
	UABot      = "bot"
	UAEmpty    = "empty"
	UAOther    = "other"
)

type uaRule struct{ needle, class, family string }

// uaRules are checked in order against the lower-cased User-Agent; the first match wins.
var uaRules = []uaRule{
	// attack tools first: they often pretend to be something else after their own name
	{"sqlmap", UAScanner, "sqlmap"}, {"nikto", UAScanner, "Nikto"}, {"nuclei", UAScanner, "Nuclei"},
	{"wpscan", UAScanner, "WPScan"}, {"masscan", UAScanner, "masscan"}, {"nmap", UAScanner, "Nmap"},
	{"acunetix", UAScanner, "Acunetix"}, {"netsparker", UAScanner, "Netsparker"}, {"dirbuster", UAScanner, "DirBuster"},
	{"gobuster", UAScanner, "gobuster"}, {"feroxbuster", UAScanner, "feroxbuster"}, {"fuzz faster u fool", UAScanner, "ffuf"},
	{"wfuzz", UAScanner, "wfuzz"}, {"hydra", UAScanner, "Hydra"}, {"zgrab", UAResearch, "zgrab"},
	{"jorgee", UAScanner, "Jorgee"}, {"openvas", UAScanner, "OpenVAS"}, {"whatweb", UAScanner, "WhatWeb"},
	{"censysinspect", UAResearch, "Censys"}, {"expanse", UAResearch, "Expanse"}, {"internetmeasurement", UAResearch, "InternetMeasurement"},
	{"shodan", UAResearch, "Shodan"},
	// AI crawlers and assistants
	{"gptbot", UAAI, "GPTBot"}, {"chatgpt-user", UAAI, "ChatGPT-User"}, {"oai-searchbot", UAAI, "OAI-SearchBot"},
	{"claudebot", UAAI, "ClaudeBot"}, {"claude-user", UAAI, "Claude-User"}, {"claude-searchbot", UAAI, "Claude-SearchBot"},
	{"anthropic-ai", UAAI, "anthropic-ai"}, {"perplexitybot", UAAI, "PerplexityBot"}, {"perplexity-user", UAAI, "Perplexity-User"},
	{"ccbot", UAAI, "CCBot"}, {"bytespider", UAAI, "Bytespider"}, {"amazonbot", UAAI, "Amazonbot"},
	{"meta-externalagent", UAAI, "meta-externalagent"}, {"cohere-ai", UAAI, "cohere-ai"}, {"diffbot", UAAI, "Diffbot"},
	{"google-cloudvertexbot", UAAI, "Google-CloudVertexBot"}, {"mistralai-user", UAAI, "MistralAI-User"},
	// search engines
	{"googlebot", UASearch, "Googlebot"}, {"google-inspectiontool", UASearch, "Googlebot"}, {"bingbot", UASearch, "bingbot"},
	{"yandexbot", UASearch, "YandexBot"}, {"yandex.com/bots", UASearch, "YandexBot"}, {"baiduspider", UASearch, "Baiduspider"},
	{"duckduckbot", UASearch, "DuckDuckBot"}, {"applebot", UASearch, "Applebot"}, {"yahoo! slurp", UASearch, "Slurp"},
	{"seznambot", UASearch, "SeznamBot"}, {"petalbot", UASearch, "PetalBot"}, {"sogou", UASearch, "Sogou"},
	{"qwantbot", UASearch, "Qwantbot"}, {"naverbot", UASearch, "Yeti"}, {"yeti/", UASearch, "Yeti"},
	// SEO tools
	{"ahrefsbot", UASEO, "AhrefsBot"}, {"semrushbot", UASEO, "SemrushBot"}, {"mj12bot", UASEO, "MJ12bot"},
	{"dotbot", UASEO, "DotBot"}, {"blexbot", UASEO, "BLEXBot"}, {"dataforseobot", UASEO, "DataForSeoBot"},
	{"serpstatbot", UASEO, "serpstatbot"}, {"barkrowler", UASEO, "Barkrowler"}, {"screaming frog", UASEO, "Screaming Frog"},
	// link previews
	{"facebookexternalhit", UASocial, "facebookexternalhit"}, {"twitterbot", UASocial, "Twitterbot"},
	{"linkedinbot", UASocial, "LinkedInBot"}, {"slackbot", UASocial, "Slackbot"}, {"telegrambot", UASocial, "TelegramBot"},
	{"whatsapp", UASocial, "WhatsApp"}, {"discordbot", UASocial, "Discordbot"}, {"pinterest", UASocial, "Pinterest"},
	// uptime monitors
	{"uptimerobot", UAMonitor, "UptimeRobot"}, {"pingdom", UAMonitor, "Pingdom"}, {"statuscake", UAMonitor, "StatusCake"},
	{"site24x7", UAMonitor, "Site24x7"}, {"betteruptime", UAMonitor, "Better Stack"}, {"better stack", UAMonitor, "Better Stack"},
	{"wordpress/", UAMonitor, "WordPress"}, // wp-cron and loopback requests
	// libraries and command line tools
	{"curl/", UAScript, "curl"}, {"wget/", UAScript, "Wget"}, {"python-requests", UAScript, "python-requests"},
	{"python-urllib", UAScript, "python-urllib"}, {"aiohttp", UAScript, "aiohttp"}, {"python-httpx", UAScript, "httpx"},
	{"go-http-client", UAScript, "Go-http-client"}, {"okhttp", UAScript, "okhttp"}, {"java/", UAScript, "Java"},
	{"apache-httpclient", UAScript, "Apache-HttpClient"}, {"libwww-perl", UAScript, "libwww-perl"},
	{"guzzlehttp", UAScript, "Guzzle"}, {"axios/", UAScript, "axios"}, {"node-fetch", UAScript, "node-fetch"},
	{"headlesschrome", UAScript, "HeadlessChrome"}, {"phantomjs", UAScript, "PhantomJS"}, {"scrapy", UAScript, "Scrapy"},
	// browsers (order matters: Edge and Opera also say Chrome, Chrome also says Safari)
	{"edg/", UABrowser, "Edge"}, {"opr/", UABrowser, "Opera"}, {"samsungbrowser", UABrowser, "Samsung Internet"},
	{"yabrowser", UABrowser, "Yandex Browser"}, {"firefox/", UABrowser, "Firefox"}, {"fxios", UABrowser, "Firefox"},
	{"crios", UABrowser, "Chrome"}, {"chrome/", UABrowser, "Chrome"}, {"safari/", UABrowser, "Safari"},
}

// ClassifyUA returns the class and family name of a User-Agent. The raw string is not kept.
func ClassifyUA(ua string) (class, family string) {
	ua = strings.TrimSpace(ua)
	if ua == "" || ua == "-" {
		return UAEmpty, "empty"
	}
	l := strings.ToLower(ua)
	for _, r := range uaRules {
		if strings.Contains(l, r.needle) {
			return r.class, r.family
		}
	}
	if strings.Contains(l, "bot") || strings.Contains(l, "crawler") || strings.Contains(l, "spider") {
		return UABot, "other"
	}
	if strings.HasPrefix(l, "mozilla/") {
		return UABrowser, "other"
	}
	return UAOther, "other"
}

// refererHost returns the host of a referer ("" for none or a malformed value).
func refererHost(ref string) string {
	if ref == "" || ref == "-" {
		return ""
	}
	u, err := url.Parse(ref)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// RefererHost returns the host of an external referer ("" for none, a malformed value or a link from the site
// itself). The path and the query string are dropped.
func RefererHost(ref, site string) string {
	h := refererHost(ref)
	if h == site || strings.TrimPrefix(h, "www.") == strings.TrimPrefix(site, "www.") {
		return ""
	}
	return h
}

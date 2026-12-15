package accesslog

import (
	"net/url"
	"regexp"
	"strings"
)

// Attack categories (protocol §16.4). The request line is inspected on the host; only the category and the rule id
// leave it, never the payload.
const (
	AttackSQLi       = "sqli"           // SQL injection
	AttackXSS        = "xss"            // cross-site scripting
	AttackTraversal  = "traversal"      // path traversal, reading system files
	AttackInclusion  = "file_inclusion" // PHP stream wrappers, remote file inclusion
	AttackRCE        = "rce"            // command or code injection
	AttackProbe      = "probe"          // looking for secrets, backups, admin tools and known vulnerable files
	AttackWebshell   = "webshell"       // looking for a known web shell
	AttackScanner    = "scanner"        // a known attack tool by its User-Agent
	AttackBruteForce = "brute_force"    // many login attempts from one address
)

// Match is one rule that fired.
type Match struct {
	Category string
	Rule     string
}

type rule struct {
	id string
	re *regexp.Regexp
}

type ruleSet struct {
	category string
	keys     []string // the expressions run only when one of these substrings is present (most traffic has none)
	pathOnly bool     // run on the path without the query string
	rules    []rule
}

// match returns the id of the first rule that fires on v ("" for none).
func (s ruleSet) match(v string) string {
	worth := false
	for _, k := range s.keys {
		if strings.Contains(v, k) {
			worth = true
			break
		}
	}
	if !worth {
		return ""
	}
	for _, r := range s.rules {
		if r.re.MatchString(v) {
			return r.id
		}
	}
	return ""
}

func pathOnlySet(s ruleSet) ruleSet {
	s.pathOnly = true
	return s
}

func rs(category string, keys []string, pairs ...string) ruleSet {
	out := ruleSet{category: category, keys: keys}
	for i := 0; i+1 < len(pairs); i += 2 {
		out.rules = append(out.rules, rule{id: pairs[i], re: regexp.MustCompile(pairs[i+1])})
	}
	return out
}

var (
	sqliKeys = []string{"select", "sleep", "benchmark", "waitfor", "extractvalue", "updatexml", "exp(", "convert(",
		"information_schema", "mysql.user", "sys.", "@@", "pg_", "load_file", "outfile", "dumpfile", "'", "\"", "`", ";", ")"}
	xssKeys       = []string{"<", "javascript", "vbscript", "data:", "document.", "alert", "prompt", "confirm", "fromcharcode"}
	traversalKeys = []string{"..", "/etc/", "/proc/", ".ini", "\\windows"}
	inclusionKeys = []string{"://", "base64-"}
	rceKeys       = []string{"${", "#{", "{{", ";", "|", "&&", "`", "$(", "/bin/", "/usr/bin/", "cmd", "powershell", "<?",
		"eval", "assert", "system", "exec", "passthru", "popen", "proc_open", "base64_decode", "call_user_func",
		"allow_url_include", "auto_prepend_file", "cgi.force_redirect", "phpunit"}
	probeKeys = []string{"/.", "config", "settings", "database", "db.", ".sql", ".bak", ".zip", ".tar", ".tgz", ".rar",
		".7z", "phpmyadmin", "pma", "myadmin", "adminer", "dbadmin", "phpinfo", "info.php", "server-", "boaform", "hnap1",
		"cgi-bin", "goform", "setup.cgi", "shell", "actuator", "solr", "owa/", "ecp/", "autodiscover", "remote/",
		"global-protect", "dana-na", "vpn/", "_profiler", "_debugbar", "telescope", "__debug__", ".axd", "debug/default",
		"console"}
	webshellKeys = []string{"wso", "alfa", "c99", "r57", "b374k", "xleet", "marijuana", "priv8", "indoxploit",
		"leafmailer", "l0gin", "shell", "cmd", "/up"}
	uaRCEKeys  = []string{"()", "${", "<?", "eval", "system", "base64_decode"}
	uaSQLiKeys = []string{"sleep", "waitfor", "union"}
	uaXSSKeys  = []string{"<"}
)

// targetRules run on the URL-decoded, lower-cased request target.
var targetRules = []ruleSet{
	rs(AttackSQLi, sqliKeys,
		"sqli-union", `\bunion\b[\s/*+(]+(all[\s/*+]+)?\(?\s*select\b`,
		"sqli-tautology", `['"\x60)]\s*(or|and|\|\||&&)\s*['"(]?\s*(\d+|'[^']*'|"[^"]*")\s*(=|<>|!=|like)\s*['"(]?\s*(\d+|'[^']*'|"[^"]*")`,
		"sqli-time", `\b(sleep|pg_sleep)\s*\(\s*\d|\bbenchmark\s*\(\s*\d|\bwaitfor\s+delay\b`,
		"sqli-error", `\b(extractvalue|updatexml)\s*\(|\bexp\s*\(\s*~|\bconvert\s*\(\s*int\b`,
		"sqli-schema", `\binformation_schema\b|\bmysql\.user\b|\bsys\.(tables|objects)\b|@@(version|datadir)\b|\bpg_catalog\b`,
		"sqli-stacked", `;\s*(drop|delete|insert|update|truncate|alter|create|exec|shutdown)\s+\w`,
		"sqli-file", `\bload_file\s*\(|\binto\s+(out|dump)file\b`,
		"sqli-comment", `['"]\s*(--|#|/\*)`,
		"sqli-select", `\bselect\b[\s/*+(]+[\w*@,'" ().]{1,80}[\s/*+)]+from\b`,
	),
	rs(AttackXSS, xssKeys,
		"xss-script", `<\s*/?\s*script\b`,
		"xss-handler", `<[^>]*\bon(error|load|mouseover|focus|click|toggle|begin|animationstart|pointerover)\s*=`,
		"xss-uri", `(javascript|vbscript)\s*:|data\s*:\s*text/html`,
		"xss-tag", `<\s*(iframe|svg|object|embed|img|body|details|math|base|meta)\b[^>]*>?`,
		"xss-sink", `\bdocument\.(cookie|domain|write)\b|\b(alert|prompt|confirm)\s*[(\x60]|string\.fromcharcode\b`,
	),
	rs(AttackTraversal, traversalKeys,
		"traversal-dots", `(\.\.[/\\]){2,}|[/\\]\.\.[/\\]`,
		"traversal-unix", `/etc/(passwd|shadow|group|hosts)\b|/proc/self/(environ|cmdline|fd)`,
		"traversal-windows", `\b(win|boot|system)\.ini\b|\\windows\\`,
	),
	rs(AttackInclusion, inclusionKeys,
		"inclusion-wrapper", `\b(php|phar|zip|data|expect|glob|zlib|compress\.zlib)://`,
		"inclusion-filter", `php://filter|convert\.base64-(en|de)code`,
		"inclusion-remote", `=\s*(https?|ftp)://[^&]*\.(txt|php|jpg)\?`,
	),
	rs(AttackRCE, rceKeys,
		"rce-jndi", `\$\{\s*(jndi|lower|upper|env|sys|date|::-)`,
		"rce-shell", `(;|\||&&|\x60|\$\()\s*(cat|id|uname|whoami|wget|curl|bash|sh|nc|ncat|python[0-9.]*|perl|php|chmod|rm|echo)\b`,
		"rce-binary", `/bin/(ba)?sh\b|/usr/bin/(wget|curl|python|perl)\b|\bcmd(\.exe)?\s*/c\b|\bpowershell\b`,
		"rce-php", `<\?php|\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|base64_decode|call_user_func)\s*\(`,
		"rce-phpcgi", `allow_url_include|auto_prepend_file|-d\s+cgi\.force_redirect`,
		"rce-template", `\{\{\s*[\d"']+\s*\*\s*[\d"']+\s*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|#\{\s*\d+\s*\*`,
		"rce-phpunit", `/vendor/phpunit/.*/eval-stdin\.php`,
	),
	rs(AttackProbe, probeKeys,
		"probe-dotfile", `/\.(env|git|svn|hg|bzr|aws|ssh|docker|kube|npmrc|ds_store|htpasswd|bash_history|vscode|idea)(/|$|\.)`,
		"probe-config", `/(wp-config|configuration|config|settings|local\.settings|database|db)\.(php|inc|ini|yml|yaml|json)[~.](bak|old|orig|save|swp|txt|tmp|dist|copy|\d)|/wp-config\.php[~.]|/\.?(wp-config|config)\.php\.(bak|old|save|swp|txt)`,
		"probe-backup", `/[\w.-]*(backup|dump|db|database|site|www|htdocs|public_html|wordpress)[\w.-]*\.(sql|sql\.gz|zip|tar|tar\.gz|tgz|rar|7z|bak)$`,
		"probe-admin", `/(phpmyadmin|pma|myadmin|adminer|mysqladmin|dbadmin|phpinfo|info)\.php$|/(phpmyadmin|pma|myadmin|adminer)/|/server-(status|info)$`,
		"probe-device", `/(boaform|hnap1|cgi-bin/(luci|mainfunction|.*\.(cgi|sh))|goform|setup\.cgi|shell\?|actuator/(env|heapdump|gateway)|solr/admin|owa/auth|ecp/|autodiscover/autodiscover\.json|remote/(fgt_lang|login)|global-protect|dana-na|vpn/)`,
		"probe-debug", `/(_profiler|_debugbar|telescope|__debug__|elmah\.axd|trace\.axd|debug/default/view|console)(/|$)`,
	),
	pathOnlySet(rs(AttackWebshell, webshellKeys,
		"webshell-name", `/(wso|wso2|alfa|alfa-rex|c99|r57|b374k|xleet|wp-xleet|marijuana|priv8|indoxploit|leafmailer|wp-l0gin|shell|cmd|webshell|wp-content/(plugins|uploads|themes)/([\w.-]+/)*(up|shell|cmd|xleet|wso|alfa))\d*\.php\d?$`,
		"webshell-data", `/(alfa_data|alfacgiapi|\.well-known/(cmd|shell|up)[\w-]*\.php)`,
	)),
}

// uaAttackRules run on the lower-cased User-Agent (payloads are often sent there too).
var uaAttackRules = []ruleSet{
	rs(AttackRCE, uaRCEKeys,
		"rce-shellshock", `\(\s*\)\s*\{`,
		"rce-jndi", `\$\{\s*(jndi|lower|upper|env|sys|date|::-)`,
		"rce-php", `<\?php|\b(eval|system|base64_decode)\s*\(`,
	),
	rs(AttackSQLi, uaSQLiKeys,
		"sqli-time", `\b(sleep|pg_sleep)\s*\(\s*\d|\bwaitfor\s+delay\b`,
		"sqli-union", `\bunion\b[\s/*+(]+(all[\s/*+]+)?select\b`,
	),
	rs(AttackXSS, uaXSSKeys,
		"xss-script", `<\s*/?\s*script\b`,
	),
}

// decode URL-decodes up to three times (double encoding is a common filter bypass) and lower-cases the result.
func decode(s string) string {
	for range 3 {
		if !strings.ContainsAny(s, "%+") {
			break
		}
		d, err := url.QueryUnescape(s)
		if err != nil {
			d = lenientUnescape(s)
		}
		if d == s {
			break
		}
		s = d
	}
	return strings.ToLower(s)
}

// lenientUnescape decodes the valid %XX sequences and leaves the rest (QueryUnescape rejects the whole string).
func lenientUnescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
		case c == '+':
			b.WriteByte(' ')
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

// DetectAttacks returns the rules a request fires, at most one per category. uaClass and uaFamily come from
// ClassifyUA.
func DetectAttacks(target, ua, uaClass, uaFamily string, out []Match) []Match {
	out = out[:0]
	if uaClass == UAScanner {
		out = append(out, Match{Category: AttackScanner, Rule: "scanner-" + strings.ToLower(uaFamily)})
	}
	out = append(out, detectTarget(target)...)
	return mergeUA(out, detectUA(ua))
}

// detectTarget runs the request target rules.
func detectTarget(target string) []Match {
	var out []Match
	d := decode(target)
	dp, _, _ := strings.Cut(d, "?")
	for _, set := range targetRules {
		v := d
		if set.pathOnly {
			v = dp
		}
		if id := set.match(v); id != "" {
			out = append(out, Match{Category: set.category, Rule: id})
		}
	}
	return out
}

// detectUA runs the User-Agent rules.
func detectUA(ua string) []Match {
	if ua == "" || ua == "-" {
		return nil
	}
	var out []Match
	l := strings.ToLower(ua)
	for _, set := range uaAttackRules {
		if id := set.match(l); id != "" {
			out = append(out, Match{Category: set.category, Rule: id + "-ua"})
		}
	}
	return out
}

// mergeUA adds the User-Agent matches of categories the request did not already fire.
func mergeUA(out, ua []Match) []Match {
	for _, m := range ua {
		dup := false
		for _, x := range out {
			if x.Category == m.Category {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, m)
		}
	}
	return out
}

// loginPaths are the login endpoints counted for brute-force detection (POST only).
var loginPaths = []string{"/wp-login.php", "/xmlrpc.php", "/administrator/index.php", "/user/login", "/admin/login",
	"/login", "/signin", "/auth/login", "/wp-admin/admin-ajax.php?action=login"}

// IsLoginAttempt reports whether the request is a POST to a known login endpoint.
func IsLoginAttempt(method, path string) bool {
	if method != "POST" {
		return false
	}
	p := strings.ToLower(path)
	for _, l := range loginPaths {
		if p == l || strings.HasSuffix(p, l) {
			return true
		}
	}
	return false
}

package apps

import (
	"bytes"
	"regexp"
	"strings"
)

// Limits of the settings files.
const (
	maxEnvBytes    = 256 << 10
	maxCacheBytes  = 4 << 20
	maxPublicBytes = 64 << 10 // index.php, .htaccess
)

// debugMode reports whether a framework project shows its errors to visitors; nil when that cannot be told.
//
// The files hold passwords and keys. Only the switch named here is looked at, it leaves this function as true or false,
// and no error or log line carries any of the content.
func debugMode(dirFD int, typ string) *bool {
	switch typ {
	case TypeLaravel:
		// With a cached configuration Laravel does not read .env at all.
		if b, err := readFile(dirFD, "bootstrap/cache/config.php", maxCacheBytes); err == nil {
			defer clear(b)
			return cachedDebug(b)
		}
		if v, ok := envSwitch(dirFD, "APP_DEBUG", true); ok {
			return new(laravelTrue(v))
		}
	case TypeCodeIgniter4:
		if v, ok := envSwitch(dirFD, "CI_ENVIRONMENT", false); ok {
			return new(v == "development")
		}
	case TypeCodeIgniter3:
		return ci3Debug(dirFD)
	}
	return nil
}

// envSwitch reads one setting of .env in lower case, "" when it is not set; false without a readable .env. Where a
// setting is written twice Laravel uses the last one, CodeIgniter the first.
func envSwitch(dirFD int, key string, lastWins bool) (string, bool) {
	b, err := readFile(dirFD, ".env", maxEnvBytes)
	if err != nil {
		return "", false
	}
	defer clear(b)
	value := ""
	for line := range bytes.Lines(b) {
		line = bytes.TrimSpace(line)
		if rest, ok := bytes.CutPrefix(line, []byte("export ")); ok {
			line = bytes.TrimSpace(rest)
		}
		name, v, ok := bytes.Cut(line, []byte("="))
		if !ok || string(bytes.TrimSpace(name)) != key {
			continue
		}
		v = bytes.TrimSpace(v)
		if len(v) > 0 && (v[0] == '"' || v[0] == '\'') {
			v, _, _ = bytes.Cut(v[1:], v[:1])
		} else {
			v, _, _ = bytes.Cut(v, []byte(" #"))
		}
		value = strings.ToLower(string(bytes.TrimSpace(v)))
		if !lastWins {
			break
		}
	}
	return value, true
}

// laravelTrue is (bool) env(…).
func laravelTrue(v string) bool {
	switch v {
	case "", "false", "(false)", "null", "(null)", "empty", "(empty)", "0":
		return false
	}
	return true
}

// cachedDebug reads app.debug of bootstrap/cache/config.php, which "php artisan config:cache" writes with var_export().
func cachedDebug(b []byte) *bool {
	in := false
	for line := range bytes.Lines(b) {
		switch line = bytes.TrimRight(line, "\r\n "); {
		case bytes.Equal(line, []byte("  'app' =>")):
			in = true
		case in && bytes.Equal(line, []byte("  ),")):
			return nil
		case in && bytes.HasPrefix(line, []byte("    'debug' => ")):
			return new(string(line) != "    'debug' => false,")
		}
	}
	return nil
}

var (
	ci3Environment = regexp.MustCompile(`(?m)^\s*define\(\s*['"]ENVIRONMENT['"]\s*,(?:[^;]*?[:?])?\s*['"]([A-Za-z]+)['"]\s*\)\s*;`)
	ci3SetEnv      = regexp.MustCompile(`(?mi)^\s*SetEnv\s+CI_ENV\s+["']?([a-z]+)`)
)

// ci3Debug reads the environment CodeIgniter 3 falls back to in index.php, and CI_ENV in .htaccess. The web server's
// own configuration can set CI_ENV as well; that is not seen here.
func ci3Debug(dirFD int) *bool {
	for _, dir := range []string{"", "public/"} {
		b, err := readFile(dirFD, dir+"index.php", maxPublicBytes)
		if err != nil {
			continue
		}
		found := ci3Environment.FindAllSubmatch(b, -1)
		if len(found) == 0 {
			continue
		}
		env := string(found[0][1])
		for _, m := range found[1:] {
			if string(m[1]) != env {
				return nil // decided while it runs, by host name for example
			}
		}
		if bytes.Contains(b, []byte("CI_ENV")) {
			if h, err := readFile(dirFD, dir+".htaccess", maxPublicBytes); err == nil {
				if m := ci3SetEnv.FindSubmatch(h); m != nil {
					env = string(m[1])
				}
			}
		}
		return new(env == "development")
	}
	return nil
}

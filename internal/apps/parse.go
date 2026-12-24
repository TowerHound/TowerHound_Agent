package apps

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
)

// The JSON files are read as a token stream, one package at a time: a hostile file costs no more memory than its size.

var errFormat = errors.New("unexpected format")

// maxNesting bounds the nested "dependencies" of an old package-lock.json.
const maxNesting = 100

func expect(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != want {
		return errFormat
	}
	return nil
}

// eachKey calls fn for every key of the object that comes next; fn must consume the value.
func eachKey(dec *json.Decoder, fn func(key string) error) error {
	if err := expect(dec, '{'); err != nil {
		return err
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := tok.(string)
		if !ok {
			return errFormat
		}
		if err := fn(key); err != nil {
			return err
		}
	}
	return expect(dec, '}')
}

func skipValue(dec *json.Decoder) error {
	var v json.RawMessage
	return dec.Decode(&v)
}

// parseComposer reads composer.lock and vendor/composer/installed.json (an object since Composer 2, a list before).
func parseComposer(b []byte, set *packageSet) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	list := func() error {
		if err := expect(dec, '['); err != nil {
			return err
		}
		for dec.More() {
			var p struct{ Name, Version string }
			if err := dec.Decode(&p); err != nil {
				return err
			}
			set.add(strings.ToLower(p.Name), p.Version)
		}
		return expect(dec, ']')
	}
	if t := bytes.TrimLeft(b, " \t\r\n"); len(t) > 0 && t[0] == '[' {
		return list()
	}
	found := false
	err := eachKey(dec, func(key string) error {
		if key == "packages" || key == "packages-dev" {
			found = true
			return list()
		}
		return skipValue(dec)
	})
	if err == nil && !found {
		err = errFormat
	}
	return err
}

// parseNPM reads package-lock.json: "packages" (npm 7 and newer) or the nested "dependencies" of older versions.
func parseNPM(b []byte, set *packageSet) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	hasPackages, found := bytes.Contains(b, []byte(`"node_modules/`)), false
	err := eachKey(dec, func(key string) error {
		switch {
		case key == "packages":
			found = true
			return eachKey(dec, func(at string) error {
				var p struct {
					Name, Version string
					Link          bool
				}
				if err := dec.Decode(&p); err != nil {
					return err
				}
				// Keys are install locations; anything outside node_modules is the project's own code.
				i := strings.LastIndex(at, "node_modules/")
				if i < 0 || p.Link {
					return nil
				}
				if p.Name == "" { // set for aliases only
					p.Name = at[i+len("node_modules/"):]
				}
				set.add(p.Name, p.Version)
				return nil
			})
		case key == "dependencies" && !hasPackages:
			found = true
			return npmDependencies(dec, set, 0)
		case key == "lockfileVersion":
			found = true // a project without dependencies
		}
		return skipValue(dec)
	})
	if err == nil && !found {
		err = errFormat
	}
	return err
}

func npmDependencies(dec *json.Decoder, set *packageSet, depth int) error {
	if depth > maxNesting {
		return errFormat
	}
	return eachKey(dec, func(name string) error {
		return eachKey(dec, func(key string) error {
			switch key {
			case "version":
				var v string
				if err := dec.Decode(&v); err != nil {
					return err
				}
				if real, ok := strings.CutPrefix(v, "npm:"); ok { // alias: npm:<name>@<version>
					n, ver := splitSpec(real)
					set.add(n, ver)
				} else {
					set.add(name, v)
				}
				return nil
			case "dependencies":
				return npmDependencies(dec, set, depth+1)
			}
			return skipValue(dec)
		})
	})
}

// splitSpec splits "<name>@<rest>"; the name may start with a scope's @.
func splitSpec(s string) (name, rest string) {
	if len(s) < 2 {
		return s, ""
	}
	if i := strings.IndexByte(s[1:], '@'); i >= 0 {
		return s[:i+1], s[i+2:]
	}
	return s, ""
}

func unquote(s string) string { return strings.Trim(strings.TrimSpace(s), `"'`) }

// parseYarn reads yarn.lock, both the classic format and that of Yarn 2 and newer. Both are entries of the form
//
//	"name@range", "name@other-range":
//	  version "1.2.3"        (classic)   version: 1.2.3          (newer)
//	                                     resolution: "name@npm:1.2.3"
func parseYarn(b []byte, set *packageSet) error {
	var key, version, resolution string
	found := false
	flush := func() {
		if key == "" || version == "" {
			return
		}
		name, rng := splitSpec(unquote(strings.SplitN(key, ",", 2)[0]))
		if resolution != "" {
			name, rng = splitSpec(resolution)
			if !strings.HasPrefix(rng, "npm:") && !strings.HasPrefix(rng, "patch:") {
				return // the project's own workspaces, links, files, repositories
			}
		} else if real, ok := strings.CutPrefix(rng, "npm:"); ok {
			name, _ = splitSpec(real) // alias
		} else if strings.HasPrefix(rng, "file:") || strings.HasPrefix(rng, "link:") || strings.HasPrefix(rng, ".") || strings.HasPrefix(rng, "/") {
			return
		}
		set.add(name, version)
	}
	for line := range bytes.Lines(b) {
		l := strings.TrimRight(string(line), " \r\n")
		switch {
		case strings.HasPrefix(l, "# yarn lockfile") || l == "__metadata:":
			found = true
			flush()
			key = ""
		case l == "" || l[0] == '#':
		case l[0] != ' ':
			flush()
			key, version, resolution = "", "", ""
			if k, ok := strings.CutSuffix(l, ":"); ok {
				key = k
			}
		case len(l) > 2 && l[1] == ' ' && l[2] != ' ':
			if v, ok := strings.CutPrefix(l, "  version"); ok {
				version = unquote(strings.TrimPrefix(v, ":"))
			} else if v, ok := strings.CutPrefix(l, "  resolution:"); ok {
				resolution = unquote(v)
			}
		}
	}
	flush()
	if !found {
		return errFormat
	}
	return nil
}

// parsePnpm reads the keys of the "packages" section of pnpm-lock.yaml:
//
//	/@scope/name/1.2.3_peer@1.0.0:    lockfile version 5
//	/@scope/name@1.2.3(peer@1.0.0):   6
//	'@scope/name@1.2.3':              9
func parsePnpm(b []byte, set *packageSet) error {
	major, inPackages := 0, false
	for line := range bytes.Lines(b) {
		l := strings.TrimRight(string(line), " \r\n")
		if l == "" || l[0] == '#' {
			continue
		}
		if l[0] != ' ' {
			inPackages = l == "packages:"
			if v, ok := strings.CutPrefix(l, "lockfileVersion:"); ok {
				v, _, _ = strings.Cut(unquote(v), ".")
				major, _ = strconv.Atoi(v)
			}
			continue
		}
		if !inPackages || len(l) < 4 || l[1] != ' ' || l[2] == ' ' {
			continue
		}
		key := strings.TrimPrefix(l[2:], "? ") // YAML writes very long keys as "? key"
		key = strings.TrimPrefix(unquote(strings.TrimSuffix(key, ":")), "/")
		key, _, _ = strings.Cut(key, "(")
		if major >= 6 {
			set.add(splitSpec(key))
			continue
		}
		parts := strings.Split(key, "/")
		n := 1
		if strings.HasPrefix(key, "@") {
			n = 2
		}
		if len(parts) > n {
			version, _, _ := strings.Cut(parts[n], "_")
			set.add(strings.Join(parts[:n], "/"), version)
		}
	}
	if major < 5 {
		return errFormat
	}
	return nil
}

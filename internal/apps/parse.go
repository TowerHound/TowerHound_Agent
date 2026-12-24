package apps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"slices"
	"strconv"
	"strings"
)

// The JSON files are read as a token stream, one package at a time: a hostile file costs no more memory than its size.
// Every parser stops when its context is done.

var errFormat = errors.New("unexpected format")

// maxLine bounds a line of a YAML-like file and a key of a JSON file. Real ones have a few hundred bytes; a file with a
// longer one is refused, because work and memory per entry grow with it.
const maxLine = 64 << 10

// lines yields the lines of b without the spaces at their end. It ends early, with *err set, at a line that is too long
// or when ctx is done.
func lines(ctx context.Context, b []byte, err *error) iter.Seq[string] {
	return func(yield func(string) bool) {
		n := 0
		for line := range bytes.Lines(b) {
			if len(line) > maxLine {
				*err = errFormat
				return
			}
			if n++; n%1024 == 0 && ctx.Err() != nil {
				*err = ctx.Err()
				return
			}
			if !yield(strings.TrimRight(string(line), " \r\n")) {
				return
			}
		}
	}
}

// ctxReader fails when ctx is done.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	// In small steps, so that the check comes often enough.
	return r.r.Read(p[:min(len(p), 64<<10)])
}

func newDecoder(ctx context.Context, b []byte) *json.Decoder {
	return json.NewDecoder(ctxReader{ctx, bytes.NewReader(b)})
}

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
		if !ok || len(key) > maxLine {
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
func parseComposer(ctx context.Context, b []byte, set *packageSet) error {
	dec := newDecoder(ctx, b)
	list := func(dev bool) error {
		if err := expect(dec, '['); err != nil {
			return err
		}
		for dec.More() {
			var p struct{ Name, Version string }
			if err := dec.Decode(&p); err != nil {
				return err
			}
			set.add(strings.ToLower(p.Name), p.Version, dev)
		}
		return expect(dec, ']')
	}
	if t := bytes.TrimLeft(b, " \t\r\n"); len(t) > 0 && t[0] == '[' {
		return list(false)
	}
	found, devNames := false, map[string]bool{}
	err := eachKey(dec, func(key string) error {
		switch key {
		case "packages", "packages-dev":
			found = true
			return list(key == "packages-dev")
		case "dev-package-names": // installed.json; Composer writes it after the packages
			if err := expect(dec, '['); err != nil {
				return err
			}
			for dec.More() {
				var name string
				if err := dec.Decode(&name); err != nil {
					return err
				}
				if name = strings.ToLower(name); set.names[name] {
					devNames[name] = true
				}
			}
			return expect(dec, ']')
		}
		return skipValue(dec)
	})
	for p := range set.pkgs {
		if devNames[p.Name] {
			set.pkgs[p] = true
		}
	}
	if err == nil && !found {
		err = errFormat
	}
	return err
}

// parseNPM reads package-lock.json: "packages" (npm 7 and newer) or the nested "dependencies" of older versions.
func parseNPM(ctx context.Context, b []byte, set *packageSet) error {
	dec := newDecoder(ctx, b)
	hasPackages, found := bytes.Contains(b, []byte(`"node_modules/`)), false
	err := eachKey(dec, func(key string) error {
		switch {
		case key == "packages":
			found = true
			return eachKey(dec, func(at string) error {
				var p struct {
					Name, Version string
					Link, Dev     bool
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
				set.add(p.Name, p.Version, p.Dev)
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
		var version string
		var dev bool
		err := eachKey(dec, func(key string) error {
			switch key {
			case "version":
				return dec.Decode(&version)
			case "dev":
				return dec.Decode(&dev)
			case "dependencies":
				return npmDependencies(dec, set, depth+1)
			}
			return skipValue(dec)
		})
		if real, ok := strings.CutPrefix(version, "npm:"); ok { // alias: npm:<name>@<version>
			name, version = splitSpec(real)
		}
		set.add(name, version, dev)
		return err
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
//
// Neither tells which packages are for development only.
func parseYarn(ctx context.Context, b []byte, set *packageSet) (err error) {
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
		set.add(name, version, false)
	}
	for l := range lines(ctx, b, &err) {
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
	if err != nil {
		return err
	}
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
//
// Up to version 6 "dev: true" below the key marks a package for development only; since 9 pnpmGraph finds these.
func parsePnpm(ctx context.Context, b []byte, set *packageSet) (err error) {
	major, section := 0, ""
	var name, version string
	var dev bool
	var graph pnpmGraph
	flush := func() {
		set.add(name, version, dev)
		name, version, dev = "", "", false
	}
	for l := range lines(ctx, b, &err) {
		if l == "" || l[0] == '#' {
			continue
		}
		if l[0] != ' ' {
			section = l
			if v, ok := strings.CutPrefix(l, "lockfileVersion:"); ok {
				v, _, _ = strings.Cut(unquote(v), ".")
				major, _ = strconv.Atoi(v)
			}
			continue
		}
		// YAML writes very long keys as "? key", followed by ": " and the first line of the value.
		if v, ok := strings.CutPrefix(l, "  : "); ok {
			l = "    " + v
		}
		if major >= 9 && (section == "importers:" || section == "snapshots:") {
			graph.line(section, l)
		}
		if section != "packages:" {
			continue
		}
		if l == "    dev: true" {
			dev = true
		}
		if len(l) < 4 || l[1] != ' ' || l[2] == ' ' {
			continue
		}
		flush()
		key, _, _ := strings.Cut(strings.TrimPrefix(yamlKey(l), "/"), "(")
		if major >= 6 {
			name, version = splitSpec(key)
			continue
		}
		n := 1
		if strings.HasPrefix(key, "@") {
			n = 2
		}
		parts := strings.SplitN(key, "/", n+2)
		if len(parts) > n {
			name = strings.Join(parts[:n], "/")
			version, _, _ = strings.Cut(parts[n], "_")
		}
	}
	flush()
	if err != nil {
		return err
	}
	if major < 5 {
		return errFormat
	}
	for p := range graph.devOnly(ctx) {
		if _, ok := set.pkgs[p]; ok {
			set.pkgs[p] = true
		}
	}
	return ctx.Err()
}

// yamlKey returns the key of a line that holds nothing else, or an empty value.
func yamlKey(l string) string {
	l = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(l), "? "), " {}")
	return unquote(strings.TrimSuffix(l, ":"))
}

// maxPnpmGraph bounds the entries of a pnpmGraph; large monorepos have some ten thousand.
const maxPnpmGraph = 200_000

// pnpmGraph finds the packages that only devDependencies lead to in a pnpm-lock.yaml of version 9:
//
//	importers:                    snapshots:
//	  packages/app:                 vue@3.4.0(typescript@5.3.0):
//	    dependencies:                 dependencies:
//	      vue:                          '@vue/shared': 3.4.0
//	        version: 3.4.0(typescript@5.3.0)
type pnpmGraph struct {
	size       int
	node, kind string               // the snapshot and the kind of dependencies being read
	name       string               // the importer's dependency being read
	prod, dev  []pnpmDep            // what the importers depend on
	deps       map[string][]pnpmDep // snapshot → what it depends on
}

type pnpmDep struct{ name, version string }

func (g *pnpmGraph) line(section, l string) {
	if g.size > maxPnpmGraph {
		return
	}
	if g.deps == nil {
		g.deps = map[string][]pnpmDep{}
	}
	switch indent := len(l) - len(strings.TrimLeft(l, " ")); {
	case indent == 2:
		g.node, g.kind, g.name = yamlKey(l), "", ""
		if section == "snapshots:" {
			g.size++
			if _, ok := g.deps[g.node]; !ok {
				g.deps[g.node] = nil
			}
		}
	case indent == 4:
		g.kind, g.name = yamlKey(l), ""
	case g.kind != "dependencies" && g.kind != "optionalDependencies" && g.kind != "devDependencies":
	case indent == 6 && section == "importers:":
		g.name = yamlKey(l)
	case indent == 6:
		name, version, _ := strings.Cut(l, ": ")
		g.size++
		g.deps[g.node] = append(g.deps[g.node], pnpmDep{unquote(name), unquote(version)})
	case indent == 8 && section == "importers:":
		if v, ok := strings.CutPrefix(l, "        version: "); ok && g.name != "" {
			g.size++
			if d := (pnpmDep{g.name, unquote(v)}); g.kind == "devDependencies" {
				g.dev = append(g.dev, d)
			} else {
				g.prod = append(g.prod, d)
			}
			g.name = "" // one version per name
		}
	}
}

// devOnly returns the packages for development only. It returns none when a production dependency cannot be followed:
// a package wrongly marked would hide its vulnerabilities, one wrongly not marked is only listed too often.
func (g *pnpmGraph) devOnly(ctx context.Context) map[Package]bool {
	if g.size > maxPnpmGraph {
		return nil
	}
	seen, out := map[string]bool{}, map[Package]bool{}
	walk := func(todo []pnpmDep, visit func(Package)) (complete bool) {
		complete = true
		for n := 1; len(todo) > 0; n++ {
			if n%1024 == 0 && ctx.Err() != nil {
				return false
			}
			d := todo[len(todo)-1]
			todo = todo[:len(todo)-1]
			if strings.HasPrefix(d.version, "link:") {
				continue // another importer
			}
			key := d.name + "@" + d.version
			if _, ok := g.deps[key]; !ok {
				key = d.version // alias: the version is the full key
			}
			next, ok := g.deps[key]
			if !ok {
				complete = false
				continue
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			base, _, _ := strings.Cut(key, "(")
			name, version := splitSpec(base)
			visit(Package{Name: name, Version: version})
			todo = append(todo, next...)
		}
		return complete
	}
	prod := map[Package]bool{}
	if !walk(slices.Clone(g.prod), func(p Package) { prod[p] = true }) {
		return nil
	}
	walk(slices.Clone(g.dev), func(p Package) {
		if !prod[p] {
			out[p] = true
		}
	})
	return out
}

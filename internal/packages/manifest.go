package packages

import (
	"bytes"
	"context"
	"encoding/json"
	"path"
	"slices"
	"strings"
)

// harmlessPlugins are Composer plugins a project works without: what they set up is for development or has a fallback.
// Any other plugin a project allows would leave it broken, since plugins are never run.
var harmlessPlugins = []string{
	"pestphp/pest-plugin", "php-http/discovery", "phpstan/extension-installer", "dealerdirect/phpcodesniffer-composer-installer",
}

// cooldown is how old a version has to be unless it closes a vulnerability.
const cooldown = "3 days"

// dropConfig are settings of a project that would change where Composer writes, or switch off its own safeguards. Of these
// only policy is part of the content hash in composer.lock (see keepHash).
var dropConfig = []string{
	"policy", "audit", "vendor-dir", "bin-dir", "data-dir", "cache-dir", "cache-files-dir", "cache-repo-dir", "cache-vcs-dir", "home",
	"process-timeout", "store-auths", "bin-compat", "archive-dir", "disable-tls", "secure-http", "cafile", "capath", "bump-after-update", "lock",
	"update-with-minimal-changes", "allow-plugins", "notify-on-install", "discard-changes", "gitlab-protocol",
}

// maxEntries is the most plugins and repositories composer.json may list.
const maxEntries = 1000

// prepareManifest checks composer.json and returns the copy Composer gets. lock names the packages of composer.lock.
func prepareManifest(ctx context.Context, raw []byte, lock *Lock) ([]byte, *Error) {
	bad := func(why string) ([]byte, *Error) { return nil, fail(CodeUnsupported, "composer.json %s", why) }
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil || doc == nil {
		return bad("is not valid JSON")
	}
	config := map[string]json.RawMessage{}
	// PHP writes an empty object as [].
	if c := bytes.TrimSpace(doc["config"]); len(c) > 0 && c[0] != '[' {
		if err := json.Unmarshal(c, &config); err != nil || config == nil {
			return bad("has an invalid config")
		}
	}
	var dir string
	if v, ok := config["vendor-dir"]; ok && (json.Unmarshal(v, &dir) != nil || path.Clean(dir) != "vendor") {
		return bad("keeps its packages in another directory than vendor")
	}
	if e := checkPlugins(ctx, config["allow-plugins"], lock); e != nil {
		return nil, e
	}
	if e := checkRepositories(doc["repositories"]); e != nil {
		return nil, e
	}
	for _, k := range dropConfig {
		delete(config, k)
	}
	config["allow-plugins"] = json.RawMessage("false")
	doc["config"], _ = json.Marshal(config)
	delete(doc, "scripts")
	out, err := json.Marshal(doc)
	if err != nil {
		return bad("is not valid JSON")
	}
	return out, nil
}

// composerConfig is the configuration of Composer's own directory. It holds the policy and not composer.json: there it would
// be part of the content hash in the new composer.lock.
func composerConfig(op string, lock *Lock) []byte {
	policy := map[string]any{
		"advisories": map[string]any{"block": true}, "malware": map[string]any{"block": true, "block-scope": "all"},
		// Composer would otherwise go on without a repository or a list it cannot reach.
		"ignore-unreachable": false,
	}
	if op == OpUpdate || op == OpAll {
		wait := map[string]any{"period": cooldown}
		// A private repository often does not say when a version was published, and Composer then refuses all of it.
		if own := lock.private(); len(own) > 0 {
			ignore := map[string]string{}
			for _, name := range own {
				ignore[name] = "not from packagist.org"
			}
			wait["ignore"] = ignore
		}
		policy["cooldown"] = wait
	}
	out, _ := json.Marshal(map[string]any{"config": map[string]any{"policy": policy}})
	return out
}

// checkPlugins refuses a project that needs a plugin. Only an installed one counts: many projects list plugins they no
// longer have.
func checkPlugins(ctx context.Context, raw json.RawMessage, lock *Lock) *Error {
	// A project from before Composer 2.2 has no list; its plugins were all run.
	allowed := func(string) bool { return len(raw) == 0 }
	var all bool
	var list map[string]bool
	if json.Unmarshal(raw, &all) == nil {
		allowed = func(string) bool { return all }
	} else if json.Unmarshal(raw, &list) == nil {
		if len(list) > maxEntries {
			return fail(CodeTooLarge, "composer.json lists more than %d plugins", maxEntries)
		}
		allowed = func(name string) bool {
			for pattern, on := range list {
				if ok, _ := path.Match(strings.ToLower(pattern), name); ok && on {
					return true
				}
			}
			return false
		}
	}
	var need []string
	for name, p := range lock.Packages {
		if ctx.Err() != nil {
			return errSlow()
		}
		if p.Type == "composer-plugin" && !slices.Contains(harmlessPlugins, name) && allowed(name) {
			need = append(need, name)
		}
	}
	if len(need) == 0 {
		return nil
	}
	slices.Sort(need)
	return &Error{Code: CodePluginRequired, Message: "the project needs a Composer plugin, and plugins are never run", Packages: need}
}

// checkRepositories refuses packages that come from a directory of the server.
func checkRepositories(raw json.RawMessage) *Error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		var named map[string]json.RawMessage
		if json.Unmarshal(raw, &named) != nil {
			return fail(CodeUnsupported, "composer.json has invalid repositories")
		}
		for _, r := range named {
			list = append(list, r)
		}
	}
	if len(list) > maxEntries {
		return fail(CodeTooLarge, "composer.json lists more than %d repositories", maxEntries)
	}
	for _, r := range list {
		var repo struct {
			Type string          `json:"type"`
			URL  json.RawMessage `json:"url"`
		}
		if json.Unmarshal(r, &repo) != nil {
			continue // "packagist.org": false
		}
		var url string
		_ = json.Unmarshal(repo.URL, &url)
		local := url != "" && !strings.Contains(url, "://") && !strings.HasPrefix(url, "git@") || strings.HasPrefix(strings.ToLower(url), "file:")
		if t := strings.ToLower(repo.Type); t == "path" || t == "artifact" || local {
			return fail(CodeUnsupported, "the project takes packages from a directory of the server (repository type %q)", t)
		}
	}
	return nil
}

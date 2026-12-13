package trust

import (
	"maps"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestProductionBuildHasNoTestKeys(t *testing.T) {
	if Dev {
		t.Skip("dev build")
	}
	if _, ok := CommandKeys["cmd-test-1"]; ok {
		t.Fatal("production binary contains a test command key")
	}
	if _, ok := ReleaseKeys["rel-test-1"]; ok {
		t.Fatal("production binary contains a test release key")
	}
}

// The installer verifies the release signature itself before the agent exists on the machine; it must trust exactly
// the release keys embedded in the production binary.
func TestInstallerReleaseKeysMatchBinary(t *testing.T) {
	if Dev {
		t.Skip("dev build")
	}
	b, err := os.ReadFile("../../scripts/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^RELEASE_KEYS="([^"]*)"$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("scripts/install.sh has no RELEASE_KEYS line")
	}
	got := map[string]string{}
	for _, pair := range strings.Fields(string(m[1])) {
		id, key, ok := strings.Cut(pair, "=")
		if !ok {
			t.Fatalf("RELEASE_KEYS entry %q is not key_id=base64", pair)
		}
		got[id] = key
	}
	if !maps.Equal(got, releaseKeys) {
		t.Fatalf("scripts/install.sh RELEASE_KEYS %v differ from keys_prod.go releaseKeys %v", got, releaseKeys)
	}
}

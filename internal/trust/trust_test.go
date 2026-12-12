package trust

import "testing"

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

package state

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPersistAndChunks(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	st.Update(func(s *State) {
		if s.MarkChunkDelivered("261205-2034.1737497", 0, 2, 100) {
			t.Fatal("delivering one chunk must not complete the report")
		}
		if !s.MarkChunkDelivered("261205-2034.1737497", 1, 2, 101) {
			t.Fatal("delivering both chunks must complete the report")
		}
		s.Commands["01JF9A2C4E6G8J0K2M4P6R8T0V"] = &Command{Status: "finished", At: 5}
	})
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", fi.Mode().Perm())
	}
	st2, _ := Open(p)
	st2.View(func(s State) {
		if s.ReportsSent["261205-2034.1737497"] != 101 || len(s.PartialChunks) != 0 || s.Commands["01JF9A2C4E6G8J0K2M4P6R8T0V"] == nil {
			t.Fatalf("%+v", s)
		}
	})
}

func TestPruneAndCorruptFile(t *testing.T) {
	now := time.Unix(1796503000, 0)
	s := State{ReportsSent: map[string]int64{"old": now.Add(-121 * 24 * time.Hour).Unix(), "new": now.Unix()}, Commands: map[string]*Command{}}
	for i := 0; i < MaxCommands+5; i++ {
		s.Commands[string(rune(0x4e00+i))] = &Command{At: now.Unix() - int64(MaxCommands+5-i)}
	}
	s.Commands["old"] = &Command{At: now.Add(-31 * 24 * time.Hour).Unix()}
	s.Prune(now)
	if _, ok := s.ReportsSent["old"]; ok || len(s.ReportsSent) != 1 {
		t.Fatal("report older than 120 days was not dropped")
	}
	if len(s.Commands) != MaxCommands || s.Commands["old"] != nil {
		t.Fatalf("command count %d", len(s.Commands))
	}
	p := filepath.Join(t.TempDir(), "state.json")
	os.WriteFile(p, []byte("{corrupt"), 0o600)
	st, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	st.View(func(s State) {
		if s.ReportsSent == nil {
			t.Fatal("empty state was not initialized")
		}
	})
	if _, err := os.Stat(p + ".corrupt"); err != nil {
		t.Fatal("corrupt file was not backed up")
	}
}

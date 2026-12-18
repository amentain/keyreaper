package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/state"
)

func TestParseAge(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"30d": 30 * 24 * time.Hour, "2w": 14 * 24 * time.Hour, "36h": 36 * time.Hour, "0d": 0, "1.5d": 36 * time.Hour,
	} {
		if got, err := parseAge(in); err != nil || got != want {
			t.Errorf("parseAge(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "30", "d", "-3d", "-1h", "month"} {
		if _, err := parseAge(in); err == nil {
			t.Errorf("parseAge(%q): want an error", in)
		}
	}
}

func TestSelectBackups(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	var all []remote.Backup // 1, 10, 20, 40, 60 days old
	for _, d := range []int{1, 10, 20, 40, 60} {
		all = append(all, remote.Backup{Path: fmt.Sprint(d), Time: now.AddDate(0, 0, -d)})
	}
	day := 24 * time.Hour
	for _, c := range []struct {
		o      pruneOpts
		pinned string
		remove string
		pins   int
	}{
		{pruneOpts{keep: 3, older: -1}, "", "40 60", 0},
		{pruneOpts{keep: -1, older: 30 * day}, "", "40 60", 0},
		{pruneOpts{keep: 1, older: 15 * day}, "", "20 40 60", 0}, // both limits must let it go
		{pruneOpts{keep: 4, older: 5 * day}, "", "60", 0},
		{pruneOpts{keep: 0, older: -1}, "", "1 10 20 40 60", 0},
		{pruneOpts{keep: 0, older: -1}, "40", "1 10 20 60", 1},
		{pruneOpts{keep: 5, older: -1}, "40", "", 0}, // kept anyway: not counted as pinned
	} {
		remove, kept, pins := selectBackups(all, c.o, now, map[string]bool{c.pinned: true})
		var got []string
		for _, b := range remove {
			got = append(got, b.Path)
		}
		if strings.Join(got, " ") != c.remove || kept != len(all)-len(remove) || pins != c.pins {
			t.Errorf("%+v pinned %q: remove %v, kept %d, pinned %d; want remove %q, pinned %d", c.o, c.pinned, got, kept, pins, c.remove, c.pins)
		}
	}
}

// One host, one user with a key file and four backups. The latest journal
// is for the second-oldest backup (as if later backups came from another
// machine), an older journal for the oldest.
func TestPruneKeepsRollbackWorking(t *testing.T) {
	t.Setenv("KEYREAPER_STATE", t.TempDir())
	ctx := context.Background()
	root := t.TempDir()
	file := filepath.Join(root, "home/alice/.ssh/authorized_keys")
	os.MkdirAll(filepath.Dir(file), 0o700)
	os.WriteFile(file, []byte("current\n"), 0o600)
	ts := []string{"20260901T000000Z", "20261001T000000Z", "20261101T000000Z", "20261201T000000Z"}
	bak := func(i int) string { return file + ".keyreaper." + ts[i] }
	for i := range ts {
		os.WriteFile(bak(i), []byte(ts[i]+"\n"), 0o600)
	}
	os.WriteFile(file+".keyreaper.tmp.42", []byte("x"), 0o600) // not a backup
	passwd := filepath.Join(root, "passwd")
	os.WriteFile(passwd, []byte(fmt.Sprintf("alice:x:%d:%d::%s/home/alice:/bin/sh\n", os.Getuid(), os.Getgid(), root)), 0o644)
	old := &state.Journal{Host: "web-1", Time: ts[0], Files: []state.JournalEntry{{Path: file, Backup: bak(0)}}}
	last := &state.Journal{Host: "web-1", Time: ts[1], Files: []state.JournalEntry{{Path: file, Backup: bak(1)}}}
	for _, j := range []*state.Journal{old, last} {
		if err := state.SaveJournal(j); err != nil {
			t.Fatal(err)
		}
	}
	r := remote.Local{Env: []string{"KR_PASSWD=" + passwd}}
	a := &app{cfg: &config.Config{Inventory: config.Inventory{Parallel: 1}}, local: true, hosts: []string{"web-1"},
		dial: func(string) remote.Runner { return r }}
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	state4 := func() string {
		s := ""
		for i := range ts {
			if exists(bak(i)) {
				s += fmt.Sprint(i)
			}
		}
		return s
	}
	asked := 0
	confirm := func(yes bool) func(int, int) bool {
		return func(backups, hosts int) bool { asked = backups*10 + hosts; return yes }
	}

	// Dry run and a refused confirmation change nothing.
	if code, err := a.prune(ctx, pruneOpts{keep: 1, older: -1}, now, true, confirm(true)); code != 0 || err != nil || asked != 0 {
		t.Fatalf("dry run: %d, %v, asked %d", code, err, asked)
	}
	if code, err := a.prune(ctx, pruneOpts{keep: 1, older: -1}, now, false, confirm(false)); code != 1 || err == nil || asked != 21 {
		t.Fatalf("refused: %d, %v, asked %d", code, err, asked)
	}
	if state4() != "0123" {
		t.Fatalf("backups left: %s", state4())
	}

	// --keep 1: the newest stays, and so does the one the last apply left.
	if code, err := a.prune(ctx, pruneOpts{keep: 1, older: -1}, now, false, confirm(true)); code != 0 || err != nil {
		t.Fatalf("prune: %d, %v", code, err)
	}
	if state4() != "13" {
		t.Fatalf("backups left: %s, want 1 (last apply) and 3 (newest)", state4())
	}
	if !exists(file+".keyreaper.tmp.42") || !exists(file) {
		t.Fatal("prune removed something that is not a backup")
	}
	// Nothing left to do: no question asked.
	asked = 0
	if code, err := a.prune(ctx, pruneOpts{keep: 1, older: -1}, now, false, confirm(true)); code != 0 || err != nil || asked != 0 {
		t.Fatalf("second prune: %d, %v, asked %d", code, err, asked)
	}

	// Rollback of the pruned apply restores nothing and says why.
	if _, err := rollbackFiles(ctx, r, old); err == nil || !strings.Contains(err.Error(), "prune") {
		t.Fatalf("rollback of a pruned apply: %v", err)
	}
	if data, _ := os.ReadFile(file); string(data) != "current\n" {
		t.Fatalf("file touched: %q", data)
	}
	// Rollback of the last apply still works.
	j, err := state.LoadJournal("web-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rollbackFiles(ctx, r, j); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(file); string(data) != ts[1]+"\n" {
		t.Fatalf("restored %q", data)
	}
}

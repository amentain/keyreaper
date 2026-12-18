package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/state"
)

func TestUsesDoas(t *testing.T) {
	inv := config.Inventory{Sudo: true, Doas: []string{"bsd-*", "fw"}}
	for host, want := range map[string]bool{"bsd-1": true, "fw": true, "web-1": false, "fw2": false} {
		if got := usesDoas(inv, host); got != want {
			t.Errorf("usesDoas(%s) = %v, want %v", host, got, want)
		}
	}
	if usesDoas(config.Inventory{Sudo: true}, "bsd-1") {
		t.Error("doas without inventory.doas")
	}
}

// Three hosts, two applies. The first changed web-1, web-2 and db-1, the
// second only web-1 (and created a file there); web-3 failed its second
// apply half-way, so it is in the second run too.
func TestRollbackMany(t *testing.T) {
	t.Setenv("KEYREAPER_STATE", t.TempDir())
	ctx := context.Background()
	root := t.TempDir()
	const run1, run2 = "20261201T000000Z", "20261210T000000Z"
	file := func(host string) string { return filepath.Join(root, host, "authorized_keys") }
	write := func(p, s string) {
		t.Helper()
		os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) string { data, _ := os.ReadFile(p); return string(data) }
	save := func(host, ts string, files ...state.JournalEntry) {
		t.Helper()
		if err := state.SaveJournal(&state.Journal{Host: host, Time: ts, Files: files}); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range []string{"web-1", "web-2", "db-1"} {
		write(file(h), "after "+run1+"\n")
		write(file(h)+".keyreaper."+run1, "before "+run1+"\n")
		save(h, run1, state.JournalEntry{Path: file(h), Backup: file(h) + ".keyreaper." + run1})
	}
	write(file("web-1"), "after "+run2+"\n")
	write(file("web-1")+".keyreaper."+run2, "after "+run1+"\n")
	save("web-1", run2, state.JournalEntry{Path: file("web-1"), Backup: file("web-1") + ".keyreaper." + run2})
	// web-3: the backup the journal names is gone.
	write(file("web-3"), "after "+run2+"\n")
	save("web-3", run2, state.JournalEntry{Path: file("web-3"), Backup: file("web-3") + ".keyreaper." + run2})

	runs, err := state.JournalRuns()
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 4 || strings.Join(runs["web-1"], " ") != run1+" "+run2 {
		t.Fatalf("JournalRuns: %v", runs)
	}
	pick := func(limit, group []string, ts string) (string, string, int, error) {
		run, targets, skipped, err := rollbackTargets(runs, limit, group, ts, state.LoadJournal)
		var hosts []string
		for _, tg := range targets {
			h := tg.j.Host
			if tg.later != "" {
				h += "(later " + tg.later + ")"
			}
			hosts = append(hosts, h)
		}
		return run, strings.Join(hosts, " "), skipped, err
	}
	for _, c := range []struct {
		limit, group []string
		ts           string
		run, hosts   string
		skipped      int
	}{
		{nil, nil, "", run2, "web-1 web-3", 2},                                     // --all: the last apply
		{[]string{"db-*", "web-2"}, nil, "", run1, "db-1 web-2", 0},                // the last apply on these hosts
		{nil, []string{"web-*"}, run1, run1, "web-1(later " + run2 + ") web-2", 1}, // --group web --ts
		{[]string{"web-*"}, []string{"*-1"}, "", run2, "web-1", 0},                 // both: hosts in both
		{[]string{"web-2"}, nil, "", run1, "web-2", 0},
	} {
		run, hosts, skipped, err := pick(c.limit, c.group, c.ts)
		if err != nil || run != c.run || hosts != c.hosts || skipped != c.skipped {
			t.Errorf("limit %v group %v ts %q: run %s, hosts %q, skipped %d, %v; want %s, %q, %d",
				c.limit, c.group, c.ts, run, hosts, skipped, err, c.run, c.hosts, c.skipped)
		}
	}
	if _, _, _, err := pick([]string{"mail-*"}, nil, ""); err == nil {
		t.Error("no journals for the hosts: want an error")
	}
	if _, _, _, err := pick(nil, nil, "20200101T000000Z"); err == nil {
		t.Error("no such apply: want an error")
	}

	a := &app{cfg: &config.Config{Inventory: config.Inventory{Parallel: 2}}, local: true,
		dial: func(string) remote.Runner { return remote.Local{} }}
	asked := 0
	confirm := func(yes bool) func(int) bool { return func(hosts int) bool { asked = hosts; return yes } }
	_, targets, skipped, err := rollbackTargets(runs, nil, nil, "", state.LoadJournal)
	if err != nil {
		t.Fatal(err)
	}

	// Dry run and a refused confirmation change nothing.
	if code, err := a.rollbackMany(ctx, run2, targets, skipped, true, confirm(true)); code != 0 || err != nil || asked != 0 {
		t.Fatalf("dry run: %d, %v, asked %d", code, err, asked)
	}
	if code, err := a.rollbackMany(ctx, run2, targets, skipped, false, confirm(false)); code != 1 || err == nil || asked != 2 {
		t.Fatalf("refused: %d, %v, asked %d", code, err, asked)
	}
	if got := read(file("web-1")); got != "after "+run2+"\n" {
		t.Fatalf("web-1 touched: %q", got)
	}

	// The last apply: web-1 is restored, web-3 fails without stopping it,
	// hosts of the earlier apply stay as they are.
	code, err := a.rollbackMany(ctx, run2, targets, skipped, false, confirm(true))
	if code != 3 || err == nil || !strings.Contains(err.Error(), "1 of 2") {
		t.Fatalf("rollback: %d, %v", code, err)
	}
	for h, want := range map[string]string{"web-1": "after " + run1, "web-2": "after " + run1, "db-1": "after " + run1, "web-3": "after " + run2} {
		if got := read(file(h)); got != want+"\n" {
			t.Errorf("%s: %q, want %q", h, got, want)
		}
	}

	// --ts with the earlier apply undoes it on all three hosts.
	run, targets, skipped, err := rollbackTargets(runs, nil, nil, run1, state.LoadJournal)
	if err != nil {
		t.Fatal(err)
	}
	if code, err := a.rollbackMany(ctx, run, targets, skipped, false, confirm(true)); code != 0 || err != nil || asked != 3 {
		t.Fatalf("rollback --ts: %d, %v, asked %d", code, err, asked)
	}
	for _, h := range []string{"web-1", "web-2", "db-1"} {
		if got := read(file(h)); got != "before "+run1+"\n" {
			t.Errorf("%s: %q", h, got)
		}
	}
}

func TestRollbackUsage(t *testing.T) {
	t.Setenv("KEYREAPER_CONFIG", "/nonexistent/config.yml")
	t.Setenv("KEYREAPER_STATE", t.TempDir())
	for _, args := range [][]string{{}, {"a", "b"}, {"--all", "web-1"}, {"--limit", "web-*", "web-1"}, {"--all", "--local"}} {
		if code, err := cmdRollback(context.Background(), args); code != 2 || err == nil {
			t.Errorf("rollback %v: %d, %v; want a usage error", args, code, err)
		}
	}
}

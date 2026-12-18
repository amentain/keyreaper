package remote_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/amentain/keyreaper/internal/remote"
)

func TestBackups(t *testing.T) {
	ctx := context.Background()
	r := remote.Local{}
	dir := t.TempDir()
	f := filepath.Join(dir, "it's [a] file")
	other := filepath.Join(dir, "other")
	touch := func(p string) {
		t.Helper()
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	touch(f)
	for _, s := range []string{
		".keyreaper.20261101T000000Z", ".keyreaper.20261203T101500Z", ".keyreaper.20261115T000000Z",
		".keyreaper.tmp.123", ".keyreaper.2026Z", ".keyreaper.20261101T000000Z.old", ".bak",
	} {
		touch(f + s)
	}
	os.Symlink(f, f+".keyreaper.20270101T000000Z")
	os.Mkdir(f+".keyreaper.20270102T000000Z", 0o700)

	got, err := remote.ListBackups(ctx, r, []string{f, other})
	if err != nil {
		t.Fatal(err)
	}
	b := got[f]
	if len(got) != 1 || len(b) != 3 {
		t.Fatalf("want 3 backups of one file, got %v", got)
	}
	for i, ts := range []string{"20261203T101500Z", "20261115T000000Z", "20261101T000000Z"} {
		if b[i].Path != f+".keyreaper."+ts || b[i].Time.UTC().Format(remote.BackupTimeFormat) != ts {
			t.Fatalf("backup %d: %+v, want %s", i, b[i], ts)
		}
	}

	if _, err := remote.RemoveBackups(ctx, r, []string{b[2].Path, f}); err == nil {
		t.Fatal("removing the file itself must be refused")
	}
	if _, err := os.Stat(b[2].Path); err != nil {
		t.Fatal("nothing may be removed when a path is refused")
	}
	n, err := remote.RemoveBackups(ctx, r, []string{b[1].Path, b[2].Path})
	if err != nil || n != 2 {
		t.Fatalf("removed %d, %v", n, err)
	}
	missing, err := remote.MissingBackups(ctx, r, []string{b[0].Path, b[1].Path, b[2].Path})
	if err != nil || len(missing) != 2 || missing[0] != b[1].Path || missing[1] != b[2].Path {
		t.Fatalf("missing %v, %v", missing, err)
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal(err)
	}
}

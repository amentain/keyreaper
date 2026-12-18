package remote_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/remote"
)

func setup(t *testing.T) (remote.Local, string) {
	t.Helper()
	root := t.TempDir()
	mk := func(rel, content string, mode os.FileMode) {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
	}
	mk("home/alice/.ssh/authorized_keys", "from=\"10.0.0.1\" ssh-ed25519 AAAA alice\n# c\nlast line no newline", 0o600)
	mk("home/bob/.ssh/authorized_keys2", "ssh-rsa BBBB bob\n\n", 0o644)
	mk("home/carol/.ssh/authorized_keys", "", 0o600)
	os.MkdirAll(filepath.Join(root, "home/dave"), 0o700) // no keys
	passwd := fmt.Sprintf(`alice:x:1001:1001::%[1]s/home/alice:/bin/sh
bob:x:1002:1002::%[1]s/home/bob:/usr/sbin/nologin
carol:x:1003:1003::%[1]s/home/carol:/bin/sh
alias:x:1004:1004::%[1]s/home/alice:/bin/sh
dave:x:1005:1005::%[1]s/home/dave:/bin/sh
ghost:x:1006:1006::%[1]s/home/ghost:/bin/sh
`, root)
	mk("passwd", passwd, 0o644)
	return remote.Local{Env: []string{"KR_PASSWD=" + filepath.Join(root, "passwd")}}, root
}

func TestFetch(t *testing.T) {
	r, root := setup(t)
	hd, err := remote.Fetch(context.Background(), r, "")
	if err != nil {
		t.Fatal(err)
	}
	if hd.LoginUser == "" || hd.OS == "" || hd.AKF == "" {
		t.Fatalf("meta: %+v", hd)
	}
	got := map[string]remote.File{}
	for _, f := range hd.Files {
		got[strings.TrimPrefix(f.Path, root)] = f
	}
	if len(hd.Files) != 3 {
		t.Fatalf("want 3 files (alias home de-duplicated), got %d: %v", len(hd.Files), got)
	}
	a := got["/home/alice/.ssh/authorized_keys"]
	if a.User != "alice" || a.Mode != "600" || a.Content != "from=\"10.0.0.1\" ssh-ed25519 AAAA alice\n# c\nlast line no newline" {
		t.Fatalf("alice: %+v %q", a, a.Content)
	}
	if b := got["/home/bob/.ssh/authorized_keys2"]; b.Content != "ssh-rsa BBBB bob\n\n" || b.Mode != "644" {
		t.Fatalf("bob: %q %s", b.Content, b.Mode)
	}
	if c, ok := got["/home/carol/.ssh/authorized_keys"]; !ok || c.Content != "" {
		t.Fatalf("carol: %q", c.Content)
	}
}

func TestWriteBackupRestore(t *testing.T) {
	r, root := setup(t)
	ctx := context.Background()
	hd, _ := remote.Fetch(ctx, r, "")
	var bob remote.File
	for _, f := range hd.Files {
		if f.User == "bob" {
			bob = f
		}
	}
	bak, err := remote.WriteFile(ctx, r, bob, "ssh-ed25519 CCCC new\n", "20261203T000000Z")
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(bob.Path)
	if string(data) != "ssh-ed25519 CCCC new\n" {
		t.Fatalf("written %q", data)
	}
	if st, _ := os.Stat(bob.Path); st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %v", st.Mode())
	}
	if old, _ := os.ReadFile(bak); string(old) != "ssh-rsa BBBB bob\n\n" {
		t.Fatalf("backup %q", old)
	}
	// Stale plan: file changed since fetch -> refuse.
	if _, err := remote.WriteFile(ctx, r, bob, "x\n", "20261203T000001Z"); err == nil || !strings.Contains(err.Error(), "changed since scan") {
		t.Fatalf("expected stale error, got %v", err)
	}
	if err := remote.Restore(ctx, r, bob.Path, bak); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(bob.Path); string(data) != "ssh-rsa BBBB bob\n\n" {
		t.Fatalf("restored %q", data)
	}
	// Writing an empty file (everything reaped) works too.
	hd, _ = remote.Fetch(ctx, r, "")
	for _, f := range hd.Files {
		if f.User == "alice" {
			if _, err := remote.WriteFile(ctx, r, f, "", "20261203T000002Z"); err != nil {
				t.Fatal(err)
			}
			if data, _ := os.ReadFile(f.Path); len(data) != 0 {
				t.Fatalf("want empty, got %q", data)
			}
		}
	}
	_ = root
}

func TestPathWithQuote(t *testing.T) {
	r := remote.Local{}
	dir := t.TempDir()
	p := filepath.Join(dir, "it's keys")
	os.WriteFile(p, []byte("a\n"), 0o600)
	f := remote.File{Path: p, UID: os.Getuid(), GID: os.Getgid(), Mode: "600", Content: "a\n"}
	if _, err := remote.WriteFile(context.Background(), r, f, "b\n", "T"); err != nil {
		t.Fatal(err)
	}
	if d, _ := os.ReadFile(p); string(d) != "b\n" {
		t.Fatalf("%q", d)
	}
}

func TestNoFileAndCreate(t *testing.T) {
	r, root := setup(t)
	ctx := context.Background()
	hd, err := remote.Fetch(ctx, r, "")
	if err != nil {
		t.Fatal(err)
	}
	var dave *remote.File
	for i, f := range hd.NoFile {
		switch f.User {
		case "dave":
			dave = &hd.NoFile[i]
		case "alice", "alias", "bob", "carol", "ghost":
			t.Errorf("%s must not be in NoFile: %+v", f.User, f)
		}
	}
	if dave == nil {
		t.Fatalf("dave (home, no keys) missing from NoFile: %+v", hd.NoFile)
	}
	if dave.Path != root+"/home/dave/.ssh/authorized_keys" || dave.UID != 1005 || dave.GID != 1005 || !dave.Missing {
		t.Fatalf("dave: %+v", dave)
	}

	f := *dave
	f.UID, f.GID = os.Getuid(), os.Getgid()
	dir, hash, err := remote.CreateFile(ctx, r, f, "ssh-ed25519 CCCC new")
	if err != nil {
		t.Fatal(err)
	}
	if dir != root+"/home/dave/.ssh" {
		t.Fatalf("created dir %q", dir)
	}
	if st, _ := os.Stat(dir); st == nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st)
	}
	if st, _ := os.Stat(f.Path); st == nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", st)
	}
	if d, _ := os.ReadFile(f.Path); string(d) != "ssh-ed25519 CCCC new\n" {
		t.Fatalf("content %q", d)
	}
	// It exists now: a second create is refused.
	if _, _, err := remote.CreateFile(ctx, r, f, "x"); err == nil || !strings.Contains(err.Error(), "appeared since scan") {
		t.Fatalf("want refusal, got %v", err)
	}
	// Someone edited it: undo refuses to delete their keys.
	os.WriteFile(f.Path, []byte("ssh-ed25519 CCCC new\nssh-ed25519 DDDD theirs\n"), 0o600)
	if err := remote.RemoveCreated(ctx, r, f.Path, hash, dir); err == nil || !strings.Contains(err.Error(), "changed since apply") {
		t.Fatalf("want refusal, got %v", err)
	}
	os.WriteFile(f.Path, []byte("ssh-ed25519 CCCC new\n"), 0o600)
	if err := remote.RemoveCreated(ctx, r, f.Path, hash, dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("dir must be gone: %v", err)
	}
	// Removing again is fine (rollback after a partial undo).
	if err := remote.RemoveCreated(ctx, r, f.Path, hash, dir); err != nil {
		t.Fatal(err)
	}
	// Outside a .ssh directory, a missing parent is not made.
	g := remote.File{Path: root + "/etc/keys/dave", UID: os.Getuid(), GID: os.Getgid(), Missing: true}
	if _, _, err := remote.CreateFile(ctx, r, g, "x"); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("want refusal, got %v", err)
	}
}

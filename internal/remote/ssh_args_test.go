package remote_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/remote"
)

// A host that looks like an option (say, a stray line in hosts.txt) must
// reach ssh after "--", so ssh takes it for a destination and not a flag.
func TestSSHDestAfterDoubleDash(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "argv")
	fake := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done >>\"$KR_ARGV\"\necho ---- >>\"$KR_ARGV\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("KR_ARGV", log)

	const dest = "-oProxyCommand=touch /tmp/pwned"
	s := &remote.SSH{Dest: dest, User: "root", ControlDir: dir}
	ctx := context.Background()
	s.Run(ctx, "true")
	s.VerifyFresh(ctx)
	s.RouterOS = true
	s.VerifyFresh(ctx)
	s.Exec(ctx, ":put 1")
	s.LoginName(ctx)
	s.Close()

	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Split(strings.TrimSuffix(string(raw), "----\n"), "----\n")
	if len(calls) < 6 {
		t.Fatalf("expected 6 ssh calls, got %d:\n%s", len(calls), raw)
	}
	for i, c := range calls {
		args := strings.Split(strings.TrimSuffix(c, "\n"), "\n")
		ok := false
		for j, a := range args {
			if a == dest {
				ok = j > 0 && args[j-1] == "--"
				break
			}
		}
		if !ok {
			t.Errorf("call %d: destination not right after \"--\": %q", i, args)
		}
	}
}

// With Doas the script and the login test run through "doas -n", even
// when Sudo is set too; with Sudo alone through "sudo -n".
func TestSSHBecome(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "argv")
	fake := "#!/bin/sh\nprintf '%s\\n' \"$*\" >>\"$KR_ARGV\"\n"
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("KR_ARGV", log)
	ctx := context.Background()
	for _, c := range []struct {
		s    remote.SSH
		want [2]string // how Run and VerifyFresh end
	}{
		{remote.SSH{}, [2]string{"-- bsd-1 sh -s", "-- bsd-1 true"}},
		{remote.SSH{Sudo: true}, [2]string{"-- bsd-1 sudo -n sh -s", "-- bsd-1 sudo -n true"}},
		{remote.SSH{Doas: true}, [2]string{"-- bsd-1 doas -n sh -s", "-- bsd-1 doas -n true"}},
		{remote.SSH{Sudo: true, Doas: true}, [2]string{"-- bsd-1 doas -n sh -s", "-- bsd-1 doas -n true"}},
	} {
		os.Remove(log)
		s := c.s
		s.Dest, s.ControlDir = "bsd-1", dir
		s.Run(ctx, "true")
		s.VerifyFresh(ctx)
		raw, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		calls := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(calls) != 2 || !strings.HasSuffix(calls[0], c.want[0]) || !strings.HasSuffix(calls[1], c.want[1]) {
			t.Errorf("sudo=%v doas=%v: ssh called with %q, want endings %q", c.s.Sudo, c.s.Doas, calls, c.want)
		}
	}
}

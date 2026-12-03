package localkeys

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/testkeys"
)

func script(t *testing.T, dir, name, body string) string {
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUsable(t *testing.T) {
	dir := t.TempDir()
	line := testkeys.Ed25519("me@new")
	pub, _ := sshkey.ParseAuthorizedKey(line)
	key := filepath.Join(dir, "id_ed25519")
	os.WriteFile(key, []byte("private"), 0o600)
	defer func(a, k string) { Agent, Keygen = a, k }(Agent, Keygen)
	ctx := context.Background()

	// In the agent: fine, passphrase or not.
	Agent = script(t, dir, "agent-has", "echo '"+testkeys.Ed25519("other")+"'; echo '"+line+"'")
	Keygen = script(t, dir, "keygen-pass", "exit 1")
	if err := Usable(ctx, key, pub); err != nil {
		t.Fatal(err)
	}
	// Not in the agent (or no agent), no passphrase: fine.
	Agent = script(t, dir, "agent-none", "echo 'Could not open a connection to your authentication agent.' >&2; exit 2")
	Keygen = script(t, dir, "keygen-ok", `[ "$2" = "-P" ] && [ "$3" = "" ] || exit 9; echo "`+line+`"`)
	if err := Usable(ctx, key, pub); err != nil {
		t.Fatal(err)
	}
	// Passphrase and not in the agent: say how to fix it.
	Keygen = script(t, dir, "keygen-pass2", "exit 1")
	if err := Usable(ctx, key, pub); err == nil || !strings.Contains(err.Error(), "ssh-add "+key) {
		t.Fatalf("got %v", err)
	}
}

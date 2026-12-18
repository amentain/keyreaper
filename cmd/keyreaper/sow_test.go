//go:build !noyaml

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/localkeys"
	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/testkeys"
)

func TestSow(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("KEYREAPER_CONFIG", "")
	t.Chdir(t.TempDir()) // no ./keyreaper.yaml
	ssh := filepath.Join(home, ".ssh")
	os.MkdirAll(ssh, 0o700)
	ctx := context.Background()

	// Fake ssh-keygen: writes the -f file and its .pub.
	newK := testkeys.Ed25519("me@new")
	fake := filepath.Join(t.TempDir(), "ssh-keygen")
	os.WriteFile(fake, []byte(`#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = -f ] && f=$2; shift; done
echo private > "$f"; echo "`+newK+`" > "$f.pub"
`), 0o755)
	localkeys.Keygen = fake

	if err := cmdSow(ctx, nil); err != nil { // nothing to do
		t.Fatal(err)
	}
	if _, err := os.Stat(config.DefaultPath()); err == nil {
		t.Fatal("config written with no legacy keys")
	}

	oldK := testkeys.RSA(1024, "me@old")
	os.WriteFile(filepath.Join(ssh, "id_rsa"), []byte("private"), 0o600)
	os.WriteFile(filepath.Join(ssh, "id_rsa.pub"), []byte(oldK+"\n"), 0o644)
	if err := cmdSow(ctx, []string{"-n"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(ssh, "id_ed25519")); err == nil {
		t.Fatal("-n generated a key")
	}
	if err := cmdSow(ctx, nil); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(home, ".config", "keyreaper", "config.yml")
	cfg, err := config.Load(want)
	if err != nil {
		t.Fatal(err)
	}
	// The new key is registered by name and the rule refers to the name.
	if len(cfg.Replace) != 1 || !strings.HasPrefix(cfg.Replace[0].New[0], "id_ed25519@") || !strings.HasPrefix(cfg.Replace[0].Name, "sow@") {
		t.Fatalf("%+v", cfg.Replace)
	}
	reg, _ := registry.Build(ctx, cfg, registry.BuildOptions{})
	rules, err := plan.Compile(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	if p := rules.File(oldK + "\n"); !strings.Contains(p.New, newK) {
		t.Fatalf("the name must resolve to the new key: %q", p.New)
	}
	if cfg.Inventory.VerifyIdentity != filepath.Join(ssh, "id_ed25519") {
		t.Fatalf("verify_identity %q", cfg.Inventory.VerifyIdentity)
	}
	before, _ := os.ReadFile(want)
	// Second run reuses the key and leaves the config alone.
	os.Remove(fake)
	if err := cmdSow(ctx, nil); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(want)
	if string(before) != string(after) {
		t.Fatalf("second run changed the config:\n%s", after)
	}
}

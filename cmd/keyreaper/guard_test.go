package main

import (
	"context"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/testkeys"
)

func TestLockoutGuard(t *testing.T) {
	oldK, newK := testkeys.RSA(2048, "me@old"), testkeys.Ed25519("me@new")
	fp := func(s string) string { k, _ := sshkey.ParseAuthorizedKey(s); return k.SHA256() }
	cfg := &config.Config{Reap: []config.ReapRule{{Type: "rsa"}}}
	reg, _ := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	rules, err := plan.Compile(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	hd := &remote.HostData{LoginUser: "root"}
	files := func(content string) []filePlan {
		return []filePlan{{file: remote.File{User: "root"}, plan: rules.File(content)}}
	}

	a := &app{verifFP: fp(oldK)} // logging in with the key we are about to reap
	if blocked, _ := a.lockoutGuard(hd, files(oldK+"\n"), nil, nil); !strings.Contains(blocked, "lock keyreaper out") {
		t.Fatalf("must block, got %q", blocked)
	}
	a = &app{verifFP: fp(newK)} // verify with the new key, which stays
	if blocked, _ := a.lockoutGuard(hd, files(oldK+"\n"+newK+"\n"), nil, nil); blocked != "" {
		t.Fatalf("must pass, got %q", blocked)
	}
	// Key lives in another user's file only: cannot judge, warn and rely on the login test.
	if blocked, notes := a.lockoutGuard(hd, []filePlan{{file: remote.File{User: "bob"}, plan: rules.File(newK + "\n")}}, nil, nil); blocked != "" || len(notes) != 1 {
		t.Fatalf("%q %v", blocked, notes)
	}
}

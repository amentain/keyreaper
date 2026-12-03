package plan_test

import (
	"context"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/testkeys"
)

func compile(cfg *config.Config, extra func(*registry.Registry)) (*plan.Rules, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	reg, _ := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	if extra != nil {
		extra(reg)
	}
	return plan.Compile(cfg, reg)
}

func TestReplaceNewByName(t *testing.T) {
	oldK, newK := testkeys.RSA(2048, "me@old"), testkeys.Ed25519("me@new")
	noComment := strings.Join(strings.Fields(testkeys.Ed25519(""))[:2], " ")
	cfg := &config.Config{
		Registry: config.Registry{Keys: []config.RegKey{
			{Name: "old", Key: oldK},
			{Name: "mbp", Key: newK},
			{Name: "bare", Key: noComment},
			{Name: "fp-only", Fingerprint: fp(testkeys.Ed25519("x"))},
		}},
		Replace: []config.ReplaceRule{{Name: "r", Old: []string{"old"}, New: []string{"mbp"}}},
	}
	r, err := compile(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := r.File(`from="10.0.0.1" ` + oldK + "\n")
	if p.New != `from="10.0.0.1" `+newK+"\n" {
		t.Fatalf("%q", p.New)
	}

	// A key registered without comment gets the name as its comment.
	cfg.Replace[0].New = []string{"bare"}
	r, _ = compile(cfg, nil)
	if p := r.File(oldK + "\n"); p.New != noComment+" bare\n" {
		t.Fatalf("%q", p.New)
	}

	// Several keys under one name (a GitHub user): all of them are added.
	gh1, gh2 := testkeys.Ed25519(""), testkeys.ECDSA256("")
	cfg.Replace[0].New = []string{"me@github"}
	r, err = compile(cfg, func(reg *registry.Registry) {
		for _, l := range []string{gh1, gh2} {
			k, _ := sshkey.ParseAuthorizedKey(l)
			reg.Add("me@github", "github:me", k, "")
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if p := r.File(oldK + "\n"); strings.Count(p.New, "\n") != 2 || !strings.Contains(p.New, strings.Fields(gh2)[1]) {
		t.Fatalf("%q", p.New)
	}

	cfg.Reap = []config.ReapRule{{Type: "rsa"}}
	for _, c := range []struct{ new, want string }{
		{"nobody", "unknown registry name"},
		{"fp-only", "known only by fingerprint"},
		{"old", "would itself be reaped by reap[0]"},
		{oldK, "would itself be reaped by reap[0]"},
	} {
		cfg.Replace[0].New = []string{c.new}
		if _, err := compile(cfg, nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("new: [%s]: want %q, got %v", c.new, c.want, err)
		}
	}
	// ...unless the reap rule excepts it, by name or as a key line.
	cfg.Reap[0].Except = []string{"old"}
	for _, n := range []string{"old", oldK} {
		cfg.Replace[0].New = []string{n}
		if _, err := compile(cfg, nil); err != nil {
			t.Errorf("new: [%s] is excepted: %v", n, err)
		}
	}
	cfg.Reap = nil
	// A key line with a typo is still a key error, not an unknown name.
	cfg.Replace[0].New = []string{"ssh-ed25519 AAAA!broken me"}
	if _, err := compile(cfg, nil); err == nil || strings.Contains(err.Error(), "registry name") {
		t.Fatalf("got %v", err)
	}
}

package plan_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/testkeys"
)

func compileGrant(t *testing.T, cfg *config.Config) (*plan.Rules, error) {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	reg, _ := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	return plan.Compile(cfg, reg)
}

func TestGrantMatchesGroupsAndHosts(t *testing.T) {
	alice := testkeys.Ed25519("alice@laptop")
	cfg := &config.Config{
		Inventory: config.Inventory{Groups: map[string][]string{"web": {"web-*", "lb-01"}}},
		Registry:  config.Registry{Keys: []config.RegKey{{Name: "alice", Key: alice}}},
		Grant: []config.GrantRule{
			{Name: "alice-web", Keys: []string{"alice"}, Groups: []string{"web"}, Users: []string{"deploy"}, Options: `from="10.0.0.0/8",no-pty`},
			{Keys: []string{testkeys.Ed25519("ci")}, Hosts: []string{"db-*"}},
		},
	}
	r, err := compileGrant(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]string{"web-3": "alice-web", "lb-01": "alice-web", "db-1": "grant[1]", "lb-02": ""} {
		var got []string
		for _, g := range r.Grants(host) {
			got = append(got, g.Rule)
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%s: got %v, want %q", host, got, want)
		}
	}
	g := r.Grants("web-1")[0]
	if g.Line(0) != `from="10.0.0.0/8",no-pty `+alice {
		t.Fatalf("line %q", g.Line(0))
	}
	// Appending keeps the file as it is and fixes a missing final newline.
	p := r.File("ssh-ed25519 AAAA x")
	r.GrantFile(&p, g, 0)
	if p.New != "ssh-ed25519 AAAA x\n"+g.Line(0)+"\n" || !p.Changed() || !p.ContainsFP(fp(alice)) {
		t.Fatalf("got %q", p.New)
	}
	if actions(p) != "add:alice" || p.Changes[0].Detail != "grant alice-web" {
		t.Fatalf("%s %+v", actions(p), p.Changes)
	}
}

func TestGrantExpires(t *testing.T) {
	alice := testkeys.Ed25519("alice@laptop")
	cfg := &config.Config{
		Registry: config.Registry{Keys: []config.RegKey{{Name: "alice", Key: alice}}},
		Grant: []config.GrantRule{
			{Name: "tmp", Keys: []string{"alice"}, Hosts: []string{"a"}, Expires: "2027-01-31"},
			{Name: "tmp-opts", Keys: []string{"alice"}, Hosts: []string{"b"}, Options: "no-pty", Expires: "2027-01-31 18:00Z"},
			{Name: "by-hand", Keys: []string{"alice"}, Hosts: []string{"c"}, Options: `expiry-time="20270131"`},
			{Name: "forever", Keys: []string{"alice"}, Hosts: []string{"d"}, Options: "no-pty"},
		},
	}
	r, err := compileGrant(t, cfg)
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time { tm, _ := time.Parse(time.RFC3339, s); return tm }
	for host, want := range map[string]struct {
		line              string
		expires           string
		expiring, expired bool
	}{
		"a": {`expiry-time="20270131" ` + alice, "2027-01-31", true, true},
		"b": {`no-pty,expiry-time="202701311800Z" ` + alice, "2027-01-31 18:00Z", true, true},
		// Written by hand: expiring (dropbear cannot), but never skipped as expired.
		"c": {`expiry-time="20270131" ` + alice, "", true, false},
		"d": {`no-pty ` + alice, "", false, false},
	} {
		g := r.Grants(host)[0]
		if g.Line(0) != want.line || g.Expires != want.expires || g.Expiring != want.expiring ||
			g.Expired(at("2027-01-31T20:00:00Z")) != want.expired || g.Expired(at("2027-01-30T00:00:00Z")) {
			t.Errorf("%s: %q %+v", host, g.Line(0), g)
		}
	}
	g := r.Grants("a")[0]
	p := r.File(alice + " # elsewhere\n")
	if !p.Permanent(fp(alice)) {
		t.Fatal("a plain line is permanent")
	}
	p = r.File("")
	r.GrantFile(&p, g, 0)
	if p.Permanent(fp(alice)) || !p.ContainsFP(fp(alice)) || p.Changes[0].Detail != "grant tmp, expires 2027-01-31" {
		t.Fatalf("%q %+v", p.New, p.Changes)
	}
}

func TestGrantErrors(t *testing.T) {
	rsa := testkeys.RSA(2048, "old")
	ed := testkeys.Ed25519("new")
	groups := map[string][]string{"web": {"web-*"}}
	for name, tc := range map[string]struct {
		cfg  config.Config
		want string
	}{
		"no hosts":      {config.Config{Grant: []config.GrantRule{{Keys: []string{ed}}}}, "set groups or hosts"},
		"no keys":       {config.Config{Grant: []config.GrantRule{{Hosts: []string{"*"}}}}, "keys must be non-empty"},
		"unknown group": {config.Config{Grant: []config.GrantRule{{Keys: []string{ed}, Groups: []string{"db"}}}}, `unknown group "db"`},
		"unknown name":  {config.Config{Grant: []config.GrantRule{{Keys: []string{"bob"}, Hosts: []string{"*"}}}}, `unknown registry name "bob"`},
		"reaped": {config.Config{Reap: []config.ReapRule{{Type: "rsa"}},
			Grant: []config.GrantRule{{Keys: []string{rsa}, Hosts: []string{"*"}}}}, "would itself be reaped"},
		"replaced": {config.Config{
			Registry: config.Registry{Keys: []config.RegKey{{Name: "old", Key: rsa}}},
			Replace:  []config.ReplaceRule{{Name: "swap", Old: []string{"old"}, New: []string{ed}}},
			Grant:    []config.GrantRule{{Keys: []string{"old"}, Hosts: []string{"*"}}}}, "old key of replace rule swap"},
		"bad options": {config.Config{Inventory: config.Inventory{Groups: groups},
			Grant: []config.GrantRule{{Keys: []string{ed}, Groups: []string{"web"}, Options: `from="10.0.0.1" no-pty`}}}, "bad options"},
		"bad expires": {config.Config{Grant: []config.GrantRule{{Keys: []string{ed}, Hosts: []string{"*"}, Expires: "soon"}}}, `bad expires "soon"`},
		"expires twice": {config.Config{Grant: []config.GrantRule{{Keys: []string{ed}, Hosts: []string{"*"},
			Options: `no-pty,expiry-time="20270131"`, Expires: "2027-01-31"}}}, "set expires or expiry-time in options, not both"},
		"fingerprint only": {config.Config{
			Registry: config.Registry{Keys: []config.RegKey{{Name: "fp", Fingerprint: fp(ed)}}},
			Grant:    []config.GrantRule{{Keys: []string{"fp"}, Hosts: []string{"*"}}}}, "known only by fingerprint"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := compileGrant(t, &tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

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

type fixture struct {
	oldRSA, newEd, newEd2, weakRSA, strongRSA, ca, stranger string
}

func newFixture() fixture {
	return fixture{
		oldRSA:    testkeys.RSA(2048, "xeenon@old"),
		newEd:     testkeys.Ed25519("xeenon@mbp"),
		newEd2:    testkeys.Ed25519("xeenon@yubikey"),
		weakRSA:   testkeys.RSA(1024, "bob@legacy"),
		strongRSA: testkeys.RSA(3072, "ci-legacy"),
		ca:        testkeys.RSA(2048, "corp-ca"),
		stranger:  testkeys.Ed25519("who@knows"),
	}
}

func fp(line string) string {
	k, err := sshkey.ParseAuthorizedKey(line)
	if err != nil {
		panic(err)
	}
	return k.SHA256()
}

func rules(t *testing.T, f fixture, mutate func(*config.Config)) *plan.Rules {
	t.Helper()
	cfg := &config.Config{
		Registry: config.Registry{Keys: []config.RegKey{
			{Name: "xeenon-old-rsa", Key: f.oldRSA},
			{Name: "ci-legacy", Fingerprint: fp(f.strongRSA)},
		}},
		Reap: []config.ReapRule{
			{Type: "ssh-dss"},
			{Type: "rsa", MaxBits: 3071},
		},
		Replace: []config.ReplaceRule{
			{Name: "xeenon-migration", Old: []string{"xeenon-old-rsa"}, New: []string{f.newEd, f.newEd2}},
		},
	}
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	reg, warns := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	if len(warns) > 0 {
		t.Fatal(warns)
	}
	r, err := plan.Compile(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func actions(p plan.FilePlan) string {
	var s []string
	for _, c := range p.Changes {
		s = append(s, string(c.Action)+":"+c.Name)
	}
	return strings.Join(s, " ")
}

func TestReplaceKeepsOptionsAndPosition(t *testing.T) {
	f := newFixture()
	r := rules(t, f, nil)
	in := "# managed by hand\n" +
		`from="10.0.0.0/8",no-pty ` + f.oldRSA + "\n" +
		f.stranger + "\n"
	p := r.File(in)
	want := "# managed by hand\n" +
		`from="10.0.0.0/8",no-pty ` + f.newEd + "\n" +
		`from="10.0.0.0/8",no-pty ` + f.newEd2 + "\n" +
		f.stranger + "\n"
	if p.New != want {
		t.Fatalf("got:\n%s\nwant:\n%s", p.New, want)
	}
	if got := actions(p); got != "replace:xeenon-old-rsa add:xeenon@mbp add:xeenon@yubikey" {
		t.Fatal(got)
	}
}

func TestReplaceDoesNotDuplicateExistingNewKey(t *testing.T) {
	f := newFixture()
	r := rules(t, f, nil)
	p := r.File(f.newEd + "\n" + f.oldRSA + "\n")
	if strings.Count(p.New, strings.Fields(f.newEd)[1]) != 1 {
		t.Fatalf("new key duplicated:\n%s", p.New)
	}
	if !p.ContainsFP(fp(f.newEd2)) || p.ContainsFP(fp(f.oldRSA)) {
		t.Fatalf("bad result:\n%s", p.New)
	}
}

func TestReapByTypeBitsAndExcept(t *testing.T) {
	f := newFixture()
	r := rules(t, f, func(c *config.Config) {
		c.Reap = append(c.Reap, config.ReapRule{Type: "rsa", Except: []string{"ci-legacy"}, Reason: "all RSA must go"})
	})
	p := r.File(f.weakRSA + "\n" + f.strongRSA + "\n" + f.stranger + "\n")
	if p.ContainsFP(fp(f.weakRSA)) {
		t.Fatal("1024-bit RSA must be reaped")
	}
	if !p.ContainsFP(fp(f.strongRSA)) {
		t.Fatal("excepted key must stay")
	}
	if !p.ContainsFP(fp(f.stranger)) {
		t.Fatal("unknown keys are never touched")
	}
}

func TestCertAuthorityProtectedFromTypeRules(t *testing.T) {
	f := newFixture()
	r := rules(t, f, nil)
	line := `cert-authority,principals="ops" ` + f.ca
	p := r.File(line + "\n")
	if p.Changed() {
		t.Fatal("CA line must not be removed by a type rule")
	}
	if actions(p) != "protected:?" {
		t.Fatal(actions(p))
	}
	// ...but an explicit fingerprint rule does remove it.
	r = rules(t, f, func(c *config.Config) {
		c.Reap = append([]config.ReapRule{{Fingerprint: fp(f.ca)}}, c.Reap...)
	})
	if p := r.File(line + "\n"); p.ContainsFP(fp(f.ca)) {
		t.Fatal("explicit fingerprint rule must reap the CA")
	}
}

func TestUntouchedFileIsByteIdentical(t *testing.T) {
	f := newFixture()
	r := rules(t, f, nil)
	in := f.stranger + "\r\n\n  # weird spacing\n" + f.newEd // no trailing newline
	if p := r.File(in); p.Changed() || p.New != in {
		t.Fatalf("file without matches must stay byte-identical")
	}
	in = "garbage line\n" + f.weakRSA + "\n"
	p := r.File(in)
	if !strings.HasPrefix(p.New, "garbage line\n") || len(p.Warnings) != 1 {
		t.Fatalf("garbage must be kept and warned: %q %v", p.New, p.Warnings)
	}
}

func TestEverythingReapedGivesEmptyFile(t *testing.T) {
	f := newFixture()
	r := rules(t, f, nil)
	if p := r.File(f.weakRSA + "\n"); p.New != "" {
		t.Fatalf("%q", p.New)
	}
}

func TestUnknownNameIsAnError(t *testing.T) {
	f := newFixture()
	cfg := &config.Config{Reap: []config.ReapRule{{Name: "typo-name"}}}
	reg, _ := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	if _, err := plan.Compile(cfg, reg); err == nil {
		t.Fatal("unknown name must fail compile")
	}
	_ = f
}

func TestNewKeyThatWouldBeReapedIsInvalid(t *testing.T) {
	f := newFixture()
	cfg := &config.Config{
		Reap:    []config.ReapRule{{Type: "rsa"}},
		Replace: []config.ReplaceRule{{Old: []string{fp(f.oldRSA)}, New: []string{f.strongRSA}}},
	}
	reg, _ := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	if _, err := plan.Compile(cfg, reg); err == nil || !strings.Contains(err.Error(), "would itself be reaped") {
		t.Fatalf("expected compile error, got %v", err)
	}
}

func TestUnusedDays(t *testing.T) {
	f := newFixture()
	idle := func(days int) plan.Env { return plan.Env{Idle: func(*sshkey.Key) int { return days }} }
	line := func(s string) sshkey.Line { return sshkey.ParseLine(s) }
	r := rules(t, f, func(c *config.Config) {
		c.Reap = []config.ReapRule{{Type: "rsa", UnusedDays: 90}, {UnusedDays: 365, Except: []string{"ci-legacy"}}}
		c.Replace = nil
		c.Grant = []config.GrantRule{{Keys: []string{f.newEd}, Hosts: []string{"*"}}}
	})
	for _, c := range []struct {
		name, key string
		env       plan.Env
		want      plan.Action
		detail    string
	}{
		{"no login history: never", f.oldRSA, plan.Env{}, plan.Keep, ""},
		{"history unknown for this key", f.oldRSA, idle(-1), plan.Keep, ""},
		{"not idle long enough", f.oldRSA, idle(89), plan.Keep, ""},
		{"type and idle", f.oldRSA, idle(90), plan.Reap, "type rsa, no login for 90+ days"},
		{"other type, first rule passes", f.stranger, idle(364), plan.Unknown, ""},
		{"any key idle for a year", f.stranger, idle(400), plan.Reap, "no login for 400+ days"},
		{"except", f.strongRSA, idle(80), plan.Keep, ""},
		{"a key that a grant rule adds has no logins yet", f.newEd, idle(400), plan.Keep, ""},
		{"a CA is reported, not reaped", "cert-authority " + f.stranger, idle(400), plan.Protected,
			"cert-authority matched by no login for 400+ days; reap it by fingerprint if you mean it"},
	} {
		if act, detail := r.ClassifyIn(line(c.key), c.env); act != c.want || detail != c.detail {
			t.Errorf("%s: %s %q, want %s %q", c.name, act, detail, c.want, c.detail)
		}
	}
	if r.MaxUnusedDays() != 365 {
		t.Error(r.MaxUnusedDays())
	}
	// Only keys idle long enough leave the file.
	env := plan.Env{Idle: func(k *sshkey.Key) int {
		if k.SHA256() == fp(f.oldRSA) {
			return 120
		}
		return 3
	}}
	p := r.FileIn(f.oldRSA+"\n"+f.weakRSA+"\n", env)
	if p.New != f.weakRSA+"\n" {
		t.Fatalf("got:\n%s", p.New)
	}
	if r.File(f.oldRSA + "\n").Changed() {
		t.Fatal("without login history an unused_days rule changes nothing")
	}
}

// A replace rule may bring in a key that only an unused_days rule could
// remove: that is not a config error, the rule leaves such keys alone.
func TestUnusedDaysDoesNotConflictWithNewKeys(t *testing.T) {
	f := newFixture()
	r := rules(t, f, func(c *config.Config) { c.Reap = []config.ReapRule{{Type: "ed25519", UnusedDays: 30}} })
	env := plan.Env{Idle: func(*sshkey.Key) int { return 500 }}
	p := r.FileIn(f.oldRSA+"\n"+f.stranger+"\n", env)
	if p.New != f.newEd+"\n"+f.newEd2+"\n" {
		t.Fatalf("got:\n%s", p.New)
	}
}

func TestAllowlist(t *testing.T) {
	f := newFixture()
	r := rules(t, f, func(c *config.Config) {
		c.Inventory.Groups = map[string][]string{"db": {"db-*"}}
		c.Allowlist = config.Allowlist{Groups: []string{"db"}, Hosts: []string{"bastion"}}
	})
	for host, want := range map[string]bool{"db-1": true, "bastion": true, "web-1": false, "local": false} {
		if r.Strict(host) != want {
			t.Errorf("Strict(%s) = %v", host, !want)
		}
	}
	f.ca = testkeys.Ed25519("corp-ca") // not RSA: no type rule of the fixture matches it
	in := "# keep me\n" + f.strongRSA + "\n" + f.stranger + "\nnot a key\ncert-authority " + f.ca + "\n"
	loose := r.FileIn(in, plan.Env{})
	if loose.Changed() || len(loose.Unknown) != 2 || loose.Unknown[0].FP != fp(f.stranger) || loose.Unknown[0].Detail != "who@knows" {
		t.Fatalf("not strict: changed %v, unknown %+v", loose.Changed(), loose.Unknown)
	}
	strict := r.FileIn(in, plan.Env{Strict: true})
	// The named key, the comment and the junk line stay; an unknown CA is
	// reported, not removed.
	if strict.New != "# keep me\n"+f.strongRSA+"\nnot a key\ncert-authority "+f.ca+"\n" {
		t.Fatalf("got:\n%s", strict.New)
	}
	if len(strict.Unknown) != 0 || len(strict.Changes) != 2 ||
		strict.Changes[0].Action != plan.Reap || strict.Changes[0].Detail != plan.AllowlistDetail ||
		strict.Changes[1].Action != plan.Protected {
		t.Fatalf("changes %+v, unknown %+v", strict.Changes, strict.Unknown)
	}
	// RouterOS 6 does not say which key it holds: never removed blindly.
	blind := sshkey.FromFingerprint("ssh-rsa", 0, "", "")
	known, _ := sshkey.ParseAuthorizedKey(f.stranger)
	sp := r.SetIn([]*sshkey.Key{blind, known}, plan.Env{Strict: true})
	if len(sp.Remove) != 1 || sp.Remove[0] != 1 || len(sp.Unknown) != 1 {
		t.Fatalf("set: %+v", sp)
	}
	r.DisableAllowlist("offline")
	if r.Strict("db-1") || r.AllowlistOff() != "offline" {
		t.Fatal("disabled allowlist must not apply")
	}
}

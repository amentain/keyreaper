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

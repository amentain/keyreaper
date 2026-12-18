package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/state"
	"github.com/amentain/keyreaper/internal/testkeys"
)

type failVerify struct{ remote.Local }

func (failVerify) VerifyFresh(context.Context) error { return errors.New("permission denied") }

type grantFixture struct {
	a                  *app
	root               string
	mine, ci, deploy   string
	aliceFile, bobFile string
}

// newGrant: alice has a key file with her own key and the CI key, bob has
// a home but no key file. A grant gives the deploy and CI keys to alice,
// bob and carol (who does not exist) on the "web" group.
func newGrant(t *testing.T, verify bool) *grantFixture {
	t.Setenv("KEYREAPER_STATE", t.TempDir())
	f := &grantFixture{root: t.TempDir(), mine: testkeys.Ed25519("alice@laptop"),
		ci: testkeys.Ed25519("ci"), deploy: testkeys.Ed25519("deploy@ops")}
	f.aliceFile = filepath.Join(f.root, "home/alice/.ssh/authorized_keys")
	f.bobFile = filepath.Join(f.root, "home/bob/.ssh/authorized_keys")
	os.MkdirAll(filepath.Dir(f.aliceFile), 0o700)
	os.MkdirAll(filepath.Join(f.root, "home/bob"), 0o755)
	os.WriteFile(f.aliceFile, []byte(f.mine+"\n"+f.ci+"\n"), 0o600)
	passwd := fmt.Sprintf("alice:x:%[2]d:%[3]d::%[1]s/home/alice:/bin/sh\nbob:x:%[2]d:%[3]d::%[1]s/home/bob:/bin/sh\n",
		f.root, os.Getuid(), os.Getgid())
	os.WriteFile(filepath.Join(f.root, "passwd"), []byte(passwd), 0o644)

	cfg := &config.Config{
		Inventory: config.Inventory{Parallel: 1, Groups: map[string][]string{"web": {"web-*"}}},
		Registry:  config.Registry{Keys: []config.RegKey{{Name: "deploy", Key: f.deploy}}},
		Grant: []config.GrantRule{{Name: "ops-web", Keys: []string{"deploy", f.ci}, Groups: []string{"web"},
			Users: []string{"alice", "bob", "carol"}, Options: `from="10.0.0.0/8"`}},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	reg, _ := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	rules, err := plan.Compile(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	env := []string{"KR_PASSWD=" + filepath.Join(f.root, "passwd")}
	f.a = &app{cfg: cfg, reg: reg, rules: rules, local: true, hosts: []string{"web-1", "db-1"},
		dial: func(string) remote.Runner {
			if verify {
				return remote.Local{Env: env}
			}
			return failVerify{remote.Local{Env: env}}
		}}
	return f
}

func (f *grantFixture) plans(t *testing.T) map[string]hostPlan {
	t.Helper()
	out := map[string]hostPlan{}
	for _, fe := range f.a.fetchAll(context.Background()) {
		if fe.err != nil {
			t.Fatal(fe.err)
		}
		out[fe.host] = f.a.planHost(fe)
	}
	return out
}

func read(p string) string { d, _ := os.ReadFile(p); return string(d) }

func TestGrantPlanApplyRollback(t *testing.T) {
	f := newGrant(t, true)
	plans := f.plans(t)
	if db := plans["db-1"]; db.changes() {
		t.Fatalf("db-1 is not in the group: %+v", db.files)
	}
	web := plans["web-1"]
	if web.blocked != "" || len(web.files) != 2 {
		t.Fatalf("blocked %q, files %+v", web.blocked, web.files)
	}
	if !strings.Contains(strings.Join(web.notes, "\n"), "no user carol") {
		t.Fatalf("notes %v", web.notes)
	}
	opt := `from="10.0.0.0/8" `
	wantAlice := f.mine + "\n" + f.ci + "\n" + opt + f.deploy + "\n" // ci is there already
	wantBob := opt + f.deploy + "\n" + opt + f.ci + "\n"
	for _, fp := range web.files {
		switch fp.file.User {
		case "alice":
			if fp.file.Missing || fp.plan.New != wantAlice {
				t.Fatalf("alice: %+v\n%s", fp.file, fp.plan.New)
			}
		case "bob":
			if !fp.file.Missing || fp.file.Path != f.bobFile || fp.plan.New != wantBob {
				t.Fatalf("bob: %+v\n%s", fp.file, fp.plan.New)
			}
		}
	}

	res := f.a.applyHost(context.Background(), web, "20261218T000000Z")
	if !strings.HasPrefix(res, "ok") {
		t.Fatal(res)
	}
	if read(f.aliceFile) != wantAlice || read(f.bobFile) != wantBob {
		t.Fatalf("alice:\n%s\nbob:\n%s", read(f.aliceFile), read(f.bobFile))
	}
	// Applied: a new plan has nothing left to do.
	if again := f.plans(t)["web-1"]; again.changes() {
		t.Fatalf("second plan not empty: %+v", again.files)
	}

	j, err := state.LoadJournal("web-1", "")
	if err != nil {
		t.Fatal(err)
	}
	for i := len(j.Files) - 1; i >= 0; i-- {
		if err := undoFile(context.Background(), f.a.runner("web-1"), j.Files[i]); err != nil {
			t.Fatal(err)
		}
	}
	if read(f.aliceFile) != f.mine+"\n"+f.ci+"\n" {
		t.Fatalf("alice not restored:\n%s", read(f.aliceFile))
	}
	if _, err := os.Stat(filepath.Dir(f.bobFile)); !os.IsNotExist(err) {
		t.Fatalf("bob's .ssh must be gone: %v", err)
	}
}

func TestGrantLoginTestFailureRollsBack(t *testing.T) {
	f := newGrant(t, false)
	f.a.local = false // let the login test run
	web := f.plans(t)["web-1"]
	res := f.a.applyHost(context.Background(), web, "20261218T000000Z")
	if !strings.Contains(res, "login test failed") || !strings.HasSuffix(res, "rolled back") {
		t.Fatal(res)
	}
	if read(f.aliceFile) != f.mine+"\n"+f.ci+"\n" {
		t.Fatalf("alice not restored:\n%s", read(f.aliceFile))
	}
	if _, err := os.Stat(filepath.Dir(f.bobFile)); !os.IsNotExist(err) {
		t.Fatalf("bob's .ssh must be gone: %v", err)
	}
}

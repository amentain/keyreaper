package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// recompile makes the fixture plan with its (changed) config.
func (f *grantFixture) recompile(t *testing.T) {
	t.Helper()
	if err := f.a.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	rules, err := plan.Compile(f.a.cfg, f.a.reg)
	if err != nil {
		t.Fatal(err)
	}
	f.a.rules = rules
}

func setNow(t *testing.T, s string) {
	t.Helper()
	now, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatal(err)
	}
	old := timeNow
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = old })
}

func TestGrantExpires(t *testing.T) {
	f := newGrant(t, true)
	f.a.cfg.Grant[0].Expires = "2027-01-31"
	f.recompile(t)
	setNow(t, "2026-12-18T12:00:00Z")
	web := f.plans(t)["web-1"]
	if web.blocked != "" || len(web.files) != 2 {
		t.Fatalf("blocked %q, files %+v", web.blocked, web.files)
	}
	opt := `from="10.0.0.0/8",expiry-time="20270131" `
	// alice has the CI key already, without an expiry time: it is left
	// alone, and plan says that it will not expire.
	wantAlice := f.mine + "\n" + f.ci + "\n" + opt + f.deploy + "\n"
	wantBob := opt + f.deploy + "\n" + opt + f.ci + "\n"
	notes := strings.Join(web.notes, "\n")
	if !strings.Contains(notes, "grant ops-web expires (2027-01-31), but alice already has key") || strings.Contains(notes, "but bob") {
		t.Fatalf("notes %v", web.notes)
	}
	if res := f.a.applyHost(context.Background(), web, "20261218T000000Z"); !strings.HasPrefix(res, "ok") {
		t.Fatal(res)
	}
	if read(f.aliceFile) != wantAlice || read(f.bobFile) != wantBob {
		t.Fatalf("alice:\n%s\nbob:\n%s", read(f.aliceFile), read(f.bobFile))
	}
	// Applied: nothing left to do, and the keys that do expire raise no note.
	again := f.plans(t)["web-1"]
	if again.changes() || strings.Count(strings.Join(again.notes, "\n"), "without an expiry time") != 1 {
		t.Fatalf("second plan: %+v, notes %v", again.files, again.notes)
	}
}

// Once the time is over the rule adds nothing: a key rolled out now would
// be dead on arrival.
func TestGrantExpired(t *testing.T) {
	f := newGrant(t, true)
	f.a.cfg.Grant[0].Expires = "2027-01-31"
	f.recompile(t)
	setNow(t, "2027-02-01T00:00:00Z")
	web := f.plans(t)["web-1"]
	if web.changes() || web.blocked != "" {
		t.Fatalf("blocked %q, files %+v", web.blocked, web.files)
	}
	if n := strings.Join(web.notes, "\n"); !strings.Contains(n, "grant ops-web expired (2027-01-31)") || strings.Contains(n, "carol") {
		t.Fatalf("notes %v", web.notes)
	}
	if db := f.plans(t)["db-1"]; strings.Contains(strings.Join(db.notes, "\n"), "expired") {
		t.Fatalf("db-1 is not in the group: %v", db.notes)
	}
}

// dropbear ignores expiry-time (or the whole line): a grant that expires
// blocks the host, with expires or with the option written by hand.
func TestGrantExpiresBlocksDropbear(t *testing.T) {
	t.Setenv("KEYREAPER_STATE", t.TempDir())
	root := t.TempDir()
	bin, db, home := filepath.Join(root, "bin"), filepath.Join(root, "dropbear"), filepath.Join(root, "root")
	for _, d := range []string{bin, db, filepath.Join(home, ".ssh")} {
		os.MkdirAll(d, 0o700)
	}
	mine := testkeys.Ed25519("me@laptop")
	os.WriteFile(filepath.Join(bin, "dropbear"), []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(filepath.Join(db, "authorized_keys"), []byte(mine+"\n"), 0o600)
	os.WriteFile(filepath.Join(root, "passwd"), []byte("root:x:0:0::"+home+":/bin/ash\n"), 0o644)
	env := []string{"PATH=" + bin + ":" + os.Getenv("PATH"), "KR_SSHD=" + filepath.Join(root, "no-sshd"),
		"KR_DROPBEAR=" + db, "KR_PASSWD=" + filepath.Join(root, "passwd")}
	setNow(t, "2026-12-18T12:00:00Z")

	for name, tc := range map[string]struct {
		rule config.GrantRule
		want string
	}{
		"expires":  {config.GrantRule{Expires: "2027-01-31"}, "grant tmp expires (2027-01-31), which dropbear cannot do"},
		"by hand":  {config.GrantRule{Options: `expiry-time="20270131"`}, "grant tmp expires (expiry-time in options), which dropbear cannot do"},
		"no limit": {config.GrantRule{Options: "no-pty"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			tc.rule.Name, tc.rule.Keys, tc.rule.Hosts, tc.rule.Users = "tmp", []string{testkeys.Ed25519("guest")}, []string{"ap-*"}, []string{"root"}
			cfg := &config.Config{Inventory: config.Inventory{Parallel: 1}, Grant: []config.GrantRule{tc.rule}}
			if err := cfg.Validate(); err != nil {
				t.Fatal(err)
			}
			reg, _ := registry.Build(context.Background(), cfg, registry.BuildOptions{})
			rules, err := plan.Compile(cfg, reg)
			if err != nil {
				t.Fatal(err)
			}
			a := &app{cfg: cfg, reg: reg, rules: rules, local: true, hosts: []string{"ap-1"},
				dial: func(string) remote.Runner { return remote.Local{Env: env} }}
			fe := a.fetchAll(context.Background())[0]
			if fe.err != nil || fe.data.AKFSource != "dropbear" {
				t.Fatalf("%v %+v", fe.err, fe.data)
			}
			hp := a.planHost(fe)
			if hp.blocked != tc.want || hp.changes() != (tc.want == "") {
				t.Fatalf("blocked %q, files %+v", hp.blocked, hp.files)
			}
		})
	}
}

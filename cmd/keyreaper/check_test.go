package main

import (
	"bytes"
	"context"
	"encoding/json"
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
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/testkeys"
)

// driftFixture: one user, alice, whose key file holds a key she uses, a
// key nobody has used for as long as the logs go back, and a stranger's
// key that is in no registry. The same machine plays web-1 and db-1.
type driftFixture struct {
	a                     *app
	root, file            string
	used, idle, stranger  string
	usedFP, idleFP, strFP string
}

func fpLine(t *testing.T, line string) string {
	t.Helper()
	k, err := sshkey.ParseAuthorizedKey(line)
	if err != nil {
		t.Fatal(err)
	}
	return k.SHA256()
}

// newDrift builds the fixture. logDays is how far back the sshd log goes,
// fileDays how long ago the key file last changed.
func newDrift(t *testing.T, logDays, fileDays int, mutate func(*config.Config)) *driftFixture {
	t.Helper()
	t.Setenv("KEYREAPER_STATE", t.TempDir())
	f := &driftFixture{root: t.TempDir(), used: testkeys.Ed25519("alice@laptop"),
		idle: testkeys.Ed25519("alice@old-laptop"), stranger: testkeys.Ed25519("who@knows")}
	f.usedFP, f.idleFP, f.strFP = fpLine(t, f.used), fpLine(t, f.idle), fpLine(t, f.stranger)
	f.file = filepath.Join(f.root, "home/alice/.ssh/authorized_keys")
	os.MkdirAll(filepath.Dir(f.file), 0o700)
	os.WriteFile(f.file, []byte(f.used+"\n"+f.idle+"\n"+f.stranger+"\n"), 0o600)
	now := time.Now()
	day := 24*time.Hour + time.Minute
	os.Chtimes(f.file, now, now.Add(-time.Duration(fileDays)*day))
	passwd := fmt.Sprintf("alice:x:%d:%d::%s/home/alice:/bin/sh\n", os.Getuid(), os.Getgid(), f.root)
	os.WriteFile(filepath.Join(f.root, "passwd"), []byte(passwd), 0o644)
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000-07:00") }
	log := stamp(now.Add(-time.Duration(logDays)*day)) + " web-1 systemd[1]: Started.\n" +
		stamp(now.Add(-time.Hour)) + " web-1 sshd[1]: Accepted publickey for alice from 10.0.0.9 port 1022 ssh2: ED25519 " + f.usedFP + "\n"
	os.WriteFile(filepath.Join(f.root, "auth.log"), []byte(log), 0o600)

	cfg := &config.Config{
		Inventory: config.Inventory{Parallel: 1, Groups: map[string][]string{"web": {"web-*"}}},
		Registry: config.Registry{Keys: []config.RegKey{
			{Name: "alice", Key: f.used}, {Name: "alice-old", Key: f.idle}}},
	}
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	reg, _ := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	rules, err := plan.Compile(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	env := []string{"KR_PASSWD=" + filepath.Join(f.root, "passwd"), "KR_AUTHLOG=" + filepath.Join(f.root, "auth.log*")}
	f.a = &app{cfg: cfg, reg: reg, rules: rules, local: true, hosts: []string{"web-1", "db-1"},
		logins: rules.MaxUnusedDays() > 0,
		dial:   func(string) remote.Runner { return remote.Local{Env: env} }}
	return f
}

func (f *driftFixture) plans(t *testing.T) []hostPlan {
	t.Helper()
	var out []hostPlan
	for _, fe := range f.a.fetchAll(context.Background()) {
		if fe.err != nil {
			t.Fatal(fe.err)
		}
		out = append(out, f.a.planHost(fe))
	}
	return out
}

func changesOf(hp hostPlan) string {
	var s []string
	for _, c := range hp.allChanges() {
		s = append(s, string(c.Action)+":"+c.Name+":"+c.Detail)
	}
	return strings.Join(s, " ")
}

func unused(days int) func(*config.Config) {
	return func(c *config.Config) { c.Reap = []config.ReapRule{{UnusedDays: days}} }
}

func TestUnusedDaysReapsOnlyProvablyIdleKeys(t *testing.T) {
	// 200 days of logs, a file untouched for 300: the key without a login
	// goes, the one used an hour ago stays. The stranger's key is as idle,
	// and goes too: the rule has no selector besides the idle time.
	f := newDrift(t, 200, 300, unused(90))
	web := f.plans(t)[0]
	if got := changesOf(web); got != "reap:alice-old:no login for 200+ days reap:?:no login for 200+ days" {
		t.Fatal(got)
	}
	if strings.Contains(strings.Join(f.a.runNotes(f.plans(t)), "\n"), "unused_days") {
		t.Fatal("logs are long enough, no note expected")
	}
	res := f.a.applyHost(context.Background(), web, "20261218T000000Z")
	if !strings.HasPrefix(res, "ok") || read(f.file) != f.used+"\n" {
		t.Fatalf("%s\n%s", res, read(f.file))
	}
}

func TestUnusedDaysNarrowsAnotherSelector(t *testing.T) {
	f := newDrift(t, 200, 300, func(c *config.Config) {
		c.Reap = []config.ReapRule{{Name: "alice-old", UnusedDays: 90, Reason: "retired"}, {Name: "alice", UnusedDays: 90}}
	})
	if got := changesOf(f.plans(t)[0]); got != "reap:alice-old:retired, no login for 200+ days" {
		t.Fatal(got)
	}
}

func TestUnusedDaysNeedsLogsThatGoBackFarEnough(t *testing.T) {
	f := newDrift(t, 30, 300, unused(90))
	plans := f.plans(t)
	if plans[0].changes() {
		t.Fatalf("30 days of logs cannot prove 90 idle days: %s", changesOf(plans[0]))
	}
	notes := strings.Join(f.a.runNotes(plans), "\n")
	if !strings.Contains(notes, "on 2 hosts") || !strings.Contains(notes, "web-1 (/var/log, 30 days)") {
		t.Fatal(notes)
	}
}

func TestUnusedDaysWaitsForARecentlyChangedFile(t *testing.T) {
	// The key may have been added by the change 10 days ago.
	f := newDrift(t, 200, 10, unused(90))
	web := f.plans(t)[0]
	if web.changes() {
		t.Fatalf("file changed 10 days ago: %s", changesOf(web))
	}
	if n := strings.Join(web.notes, "\n"); !strings.Contains(n, "changed 10 days ago") {
		t.Fatal(n)
	}
}

func TestUnusedDaysWithoutLogs(t *testing.T) {
	f := newDrift(t, 200, 300, unused(90))
	os.Remove(filepath.Join(f.root, "auth.log"))
	plans := f.plans(t)
	if plans[0].changes() {
		t.Fatal(changesOf(plans[0]))
	}
	if notes := strings.Join(f.a.runNotes(plans), "\n"); !strings.Contains(notes, "no sshd logs found") {
		t.Fatal(notes)
	}
}

func allowWeb(c *config.Config) { c.Allowlist = config.Allowlist{Groups: []string{"web"}} }

func TestAllowlistReapsUnknownKeysOnStrictHostsOnly(t *testing.T) {
	f := newDrift(t, 200, 300, allowWeb)
	plans := f.plans(t)
	web, db := plans[0], plans[1]
	if got := changesOf(web); got != "reap:?:"+plan.AllowlistDetail {
		t.Fatal(got)
	}
	if len(web.unknown) != 0 {
		t.Fatalf("a key to reap is not listed as unknown: %+v", web.unknown)
	}
	if db.changes() || len(db.unknown) != 1 || db.unknown[0].keys[0].FP != f.strFP {
		t.Fatalf("db-1 is not strict: %s, unknown %+v", changesOf(db), db.unknown)
	}
	// A registry with holes: the allowlist is off, and says so.
	f.a.rules.DisableAllowlist("--offline")
	plans = f.plans(t)
	if plans[0].changes() || len(plans[0].unknown) != 1 {
		t.Fatalf("allowlist must be off: %s", changesOf(plans[0]))
	}
	if n := f.a.runNotes(plans); len(n) != 1 || !strings.Contains(n[0], "allowlist not enforced: --offline") {
		t.Fatal(n)
	}
}

func TestAllowlistProtectsAnUnknownCA(t *testing.T) {
	f := newDrift(t, 200, 300, allowWeb)
	os.WriteFile(f.file, []byte(f.used+"\ncert-authority "+f.stranger+"\n"), 0o600)
	web := f.plans(t)[0]
	if web.changes() || len(web.kept) != 1 || web.kept[0].plan.Changes[0].Action != plan.Protected {
		t.Fatalf("changes %q, kept %+v", changesOf(web), web.kept)
	}
}

func TestCheck(t *testing.T) {
	text := func(f *driftFixture, plans []hostPlan, ignore bool) (string, int) {
		doc := f.a.planDoc(plans)
		var b bytes.Buffer
		printCheck(&b, doc, ignore)
		return b.String(), f.a.checkCode(doc, ignore)
	}
	// A stranger's key on both hosts: drift, unless unknown keys are ignored.
	f := newDrift(t, 200, 300, nil)
	plans := f.plans(t)
	out, code := text(f, plans, false)
	want := fmt.Sprintf("web-1: %s [alice]: unknown ed25519 %s ? (comment: who@knows)\n", f.file, f.strFP)
	if code != exitDrift || !strings.HasPrefix(out, want) ||
		!strings.HasSuffix(out, "check: 0 keys to change, 0 protected CA keys, 2 unknown keys on 2 hosts; 0 hosts unreachable.\n") {
		t.Fatalf("code %d\n%s", code, out)
	}
	if out, code := text(f, plans, true); code != 0 || out != "" {
		t.Fatalf("--ignore-unknown: code %d, %q", code, out)
	}
	// Nothing found, but a host that could not be read is not a clean bill.
	plans[1] = hostPlan{fetched: fetched{host: "db-1", err: errors.New("connection refused")}}
	if out, code := text(f, plans, true); code != exitUnchecked || !strings.HasPrefix(out, "db-1: unreachable: connection refused\n") {
		t.Fatalf("code %d\n%s", code, out)
	}

	// A key under a reap rule is back: drift even with --ignore-unknown.
	f = newDrift(t, 200, 300, func(c *config.Config) { c.Reap = []config.ReapRule{{Name: "alice-old", Reason: "left"}} })
	out, code = text(f, f.plans(t), true)
	want = fmt.Sprintf("web-1: %s [alice]: reap ed25519 %s alice-old (left)\n", f.file, f.idleFP)
	if code != exitDrift || !strings.HasPrefix(out, want) || !strings.Contains(out, "check: 2 keys to change") {
		t.Fatalf("code %d\n%s", code, out)
	}

	// A clean fleet says nothing.
	f = newDrift(t, 200, 300, nil)
	os.WriteFile(f.file, []byte(f.used+"\n"+f.idle+"\n"), 0o600)
	if out, code := text(f, f.plans(t), false); code != 0 || out != "" {
		t.Fatalf("clean: code %d, %q", code, out)
	}
}

func TestPlanJSON(t *testing.T) {
	f := newDrift(t, 200, 300, func(c *config.Config) {
		c.Reap = []config.ReapRule{{Name: "alice-old", UnusedDays: 90}}
	})
	plans := f.plans(t)
	plans = append(plans, hostPlan{fetched: fetched{host: "gone", err: errors.New("no route")}})
	var b bytes.Buffer
	if err := writeJSON(&b, f.a.planDoc(plans)); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Hosts []struct {
			Host, Error, Login, Logs string
			LogDays                  int `json:"log_days"`
			Changes, Unknown         []map[string]any
		}
		Summary map[string]int
	}
	if err := json.Unmarshal(b.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, b.String())
	}
	web, gone := doc.Hosts[0], doc.Hosts[2]
	if web.Host != "web-1" || web.Logs != "/var/log" || web.LogDays != 200 || len(web.Changes) != 1 || len(web.Unknown) != 1 {
		t.Fatalf("%s", b.String())
	}
	c := web.Changes[0]
	if c["path"] != f.file || c["user"] != "alice" || c["action"] != "reap" || c["line"] != 2.0 ||
		c["fingerprint"] != f.idleFP || c["name"] != "alice-old" || c["detail"] != "listed: alice-old, no login for 200+ days" {
		t.Fatalf("%v", c)
	}
	if u := web.Unknown[0]; u["action"] != "unknown" || u["fingerprint"] != f.strFP || u["detail"] != "who@knows" {
		t.Fatalf("%v", u)
	}
	if gone.Error != "no route" || gone.Changes == nil || gone.Unknown == nil {
		t.Fatalf("unreachable host: %+v", gone)
	}
	want := map[string]int{"hosts": 2, "files": 2, "removed": 2, "added": 0, "blocked": 0, "unreachable": 1,
		"pending": 2, "protected": 0, "unknown": 2}
	if fmt.Sprint(doc.Summary) != fmt.Sprint(want) {
		t.Fatalf("summary %v, want %v", doc.Summary, want)
	}
}

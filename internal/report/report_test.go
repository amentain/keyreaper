package report_test

import (
	"bytes"
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/report"
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/state"
	"github.com/amentain/keyreaper/internal/testkeys"
)

func parse(t *testing.T, line string) *sshkey.Key {
	t.Helper()
	k, err := sshkey.ParseAuthorizedKey(line)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// rec is the record scan would store for a key line found on host for user.
func rec(t *testing.T, host, user, line string, options ...string) state.KeyRecord {
	t.Helper()
	k := parse(t, line)
	return state.KeyRecord{
		Host: host, User: user, Path: "/home/" + user + "/.ssh/authorized_keys",
		FP: k.SHA256(), MD5: k.MD5(), Label: k.Label(), Key: k.Marshal(),
		Comment: k.Comment, Options: options,
	}
}

func compile(t *testing.T, cfg *config.Config) (*plan.Rules, *registry.Registry) {
	t.Helper()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	reg, warns := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	if len(warns) != 0 {
		t.Fatalf("registry warnings: %q", warns)
	}
	rules, err := plan.Compile(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	return rules, reg
}

func byFP(rows []*report.Row) map[string]*report.Row {
	m := map[string]*report.Row{}
	for _, r := range rows {
		m[r.FP] = r
	}
	return m
}

func TestAggregateGroupsByFingerprint(t *testing.T) {
	alice := testkeys.Ed25519("")
	rules, reg := compile(t, &config.Config{
		Registry: config.Registry{Keys: []config.RegKey{{Name: "alice", Key: alice}}},
	})
	snap := &state.Snapshot{Keys: []state.KeyRecord{
		rec(t, "web2", "root", alice+" alice@laptop"),
		rec(t, "web1", "root", alice+" alice@laptop"),
		rec(t, "web1", "deploy", alice+" alice@old-laptop"),
		rec(t, "web1", "deploy", alice), // twice in one file, no comment
	}}
	rows := report.Aggregate(snap, rules, reg)
	if len(rows) != 1 {
		t.Fatalf("%d rows, want 1", len(rows))
	}
	want := &report.Row{
		FP: parse(t, alice).SHA256(), Label: "ed25519", Name: "alice", Source: "config",
		Status:   plan.Keep,
		Hosts:    []string{"web1", "web2"},
		Users:    []string{"deploy", "root"},
		Comments: []string{"alice@laptop", "alice@old-laptop"},
	}
	if !reflect.DeepEqual(rows[0], want) {
		t.Errorf("row = %+v\nwant  %+v", rows[0], want)
	}
	if rows[0].DisplayName() != "alice" {
		t.Errorf("DisplayName = %q", rows[0].DisplayName())
	}
}

func TestAggregateStatusAndOrder(t *testing.T) {
	old := testkeys.RSA(2048, "alice@old")
	newKey := testkeys.Ed25519("alice@new")
	weak := testkeys.RSA(1024, "bob@legacy")
	ca := testkeys.RSA(1024, "corp-ca")
	stranger := testkeys.Ed25519("who@knows")
	stranger2 := testkeys.Ed25519("")
	known := testkeys.Ed25519("")
	rules, reg := compile(t, &config.Config{
		Registry: config.Registry{Keys: []config.RegKey{
			{Name: "alice-old", Key: old},
			{Name: "carol", Key: known},
			{Name: "corp-ca", Key: ca},
		}},
		Reap:    []config.ReapRule{{Type: "rsa", MaxBits: 2047, Reason: "weak RSA"}},
		Replace: []config.ReplaceRule{{Name: "alice-migration", Old: []string{"alice-old"}, New: []string{newKey}}},
	})
	snap := &state.Snapshot{Keys: []state.KeyRecord{
		rec(t, "web1", "root", known),
		rec(t, "web1", "root", stranger2),
		rec(t, "web1", "root", stranger),
		rec(t, "web2", "root", stranger),
		rec(t, "web1", "root", ca, "cert-authority"),
		rec(t, "web1", "root", weak),
		rec(t, "web1", "root", old),
	}}
	rows := report.Aggregate(snap, rules, reg)

	var got []string
	for _, r := range rows {
		got = append(got, string(r.Status)+" "+r.DisplayName())
	}
	// Most urgent first; among equals, the key on more hosts first.
	want := []string{
		"replace alice-old",
		"reap ?" + " (comment: bob@legacy)",
		"protected corp-ca",
		"unknown ? (comment: who@knows)",
		"unknown ?",
		"keep carol",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rows:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}

	m := byFP(rows)
	if r := m[parse(t, old).SHA256()]; r.Detail != "alice-migration" {
		t.Errorf("replace detail = %q, want the rule name", r.Detail)
	}
	if r := m[parse(t, weak).SHA256()]; r.Detail != "weak RSA" || r.Label != "rsa-1024" {
		t.Errorf("reap row = %+v", r)
	}
	if r := m[parse(t, ca).SHA256()]; !strings.Contains(r.Detail, "cert-authority") {
		t.Errorf("protected detail = %q", r.Detail)
	}
}

func TestAggregateWorstStatusWins(t *testing.T) {
	// The same weak key is a plain key on one host (reap) and a
	// cert-authority on another (protected): the row shows the more
	// urgent status whatever order the hosts were scanned in.
	weak := testkeys.RSA(1024, "")
	cfg := &config.Config{
		Registry: config.Registry{Keys: []config.RegKey{{Name: "legacy", Key: weak}}},
		Reap:     []config.ReapRule{{Type: "rsa", MaxBits: 2047, Reason: "weak RSA"}},
	}
	rules, reg := compile(t, cfg)
	plain := rec(t, "web1", "root", weak)
	asCA := rec(t, "web2", "root", weak, "cert-authority")
	for _, keys := range [][]state.KeyRecord{{plain, asCA}, {asCA, plain}} {
		rows := report.Aggregate(&state.Snapshot{Keys: keys}, rules, reg)
		if len(rows) != 1 || rows[0].Status != plan.Reap || rows[0].Detail != "weak RSA" {
			t.Errorf("rows = %+v, want one reap row", rows[0])
		}
	}
}

func TestAggregateRouterOSAndBrokenRecords(t *testing.T) {
	onRouter := parse(t, testkeys.RSA(2048, ""))
	alice := testkeys.Ed25519("")
	rules, reg := compile(t, &config.Config{
		Registry: config.Registry{Keys: []config.RegKey{
			{Name: "router-admin", Fingerprint: onRouter.SHA256()},
			{Name: "alice", Key: alice},
		}},
		Reap: []config.ReapRule{{Type: "rsa", MaxBits: 1024}},
	})
	snap := &state.Snapshot{Keys: []state.KeyRecord{
		// RouterOS gives only the fingerprint, type and size.
		{Host: "mt1", User: "admin", FP: onRouter.SHA256(), Label: "rsa-2048", Wire: "ssh-rsa", Bits: 2048, Comment: "admin@pc"},
		{Host: "mt2", User: "admin", FP: "SHA256:" + strings.Repeat("A", 43), Label: "rsa-1024", Wire: "ssh-rsa", Bits: 1024},
		// Records that cannot be identified are left out.
		{Host: "web1", User: "root", FP: "SHA256:" + strings.Repeat("B", 43), Key: "ssh-ed25519 garbage"},
		{Host: "web1", User: "root"},
		rec(t, "web1", "root", alice),
	}}
	rows := report.Aggregate(snap, rules, reg)
	if len(rows) != 3 {
		t.Fatalf("%d rows, want 3: %+v", len(rows), rows)
	}
	m := byFP(rows)
	if r := m[onRouter.SHA256()]; r == nil || r.Name != "router-admin" || r.Status != plan.Keep ||
		!reflect.DeepEqual(r.Hosts, []string{"mt1"}) || !reflect.DeepEqual(r.Comments, []string{"admin@pc"}) {
		t.Errorf("fingerprint-only key = %+v", r)
	}
	// Type rules work on a fingerprint-only key too.
	if r := m["SHA256:"+strings.Repeat("A", 43)]; r == nil || r.Status != plan.Reap || r.Name != "" {
		t.Errorf("weak RouterOS key = %+v", r)
	}
}

func TestAggregateEmpty(t *testing.T) {
	rules, reg := compile(t, &config.Config{})
	if rows := report.Aggregate(&state.Snapshot{}, rules, reg); len(rows) != 0 {
		t.Errorf("rows = %+v", rows)
	}
}

func TestHints(t *testing.T) {
	alice := testkeys.Ed25519("")
	bob := testkeys.Ed25519("")
	twin := testkeys.Ed25519("")    // on the same 5 hosts as alice
	near := testkeys.Ed25519("")    // on 4 of alice's 5 hosts: 80%
	far := testkeys.Ed25519("")     // on 3 of alice's 5 hosts: 60%
	fewHost := testkeys.Ed25519("") // same hosts as bob, but only two
	rules, reg := compile(t, &config.Config{
		Registry: config.Registry{Keys: []config.RegKey{
			{Name: "alice", Key: alice},
			{Name: "bob", Key: bob},
		}},
	})
	var keys []state.KeyRecord
	on := func(line string, hosts ...string) {
		for _, h := range hosts {
			keys = append(keys, rec(t, h, "root", line))
		}
	}
	on(alice, "h1", "h2", "h3", "h4", "h5")
	on(twin, "h1", "h2", "h3", "h4", "h5")
	on(near, "h1", "h2", "h3", "h4")
	on(far, "h1", "h2", "h3")
	on(bob, "b1", "b2")
	on(fewHost, "b1", "b2")

	m := byFP(report.Aggregate(&state.Snapshot{Keys: keys}, rules, reg))
	hint := func(line string) string { return m[parse(t, line).SHA256()].Hint }

	if got := hint(twin); got != "same hosts as alice (100%)" {
		t.Errorf("twin hint = %q", got)
	}
	if got := hint(near); got != "same hosts as alice (80%)" {
		t.Errorf("near hint = %q", got)
	}
	if got := hint(far); got != "" {
		t.Errorf("60%% overlap should give no hint, got %q", got)
	}
	if got := hint(fewHost); got != "" {
		t.Errorf("a key on fewer than 3 hosts should give no hint, got %q", got)
	}
	if got := hint(alice); got != "" {
		t.Errorf("a named key needs no hint, got %q", got)
	}
	// A hint is a clue, never a name.
	r := m[parse(t, twin).SHA256()]
	if r.Name != "" || r.Status != plan.Unknown || r.DisplayName() != "? ~ same hosts as alice (100%)" {
		t.Errorf("twin = %+v, DisplayName %q", r, r.DisplayName())
	}
}

func TestDisplayName(t *testing.T) {
	for _, c := range []struct {
		row  report.Row
		want string
	}{
		{report.Row{Name: "alice", Comments: []string{"x"}, Hint: "y"}, "alice"},
		{report.Row{}, "?"},
		{report.Row{Comments: []string{"a@b", "c@d"}}, "? (comment: a@b, c@d)"},
		{report.Row{Hint: "same hosts as bob (90%)"}, "? ~ same hosts as bob (90%)"},
		{report.Row{Comments: []string{"a@b"}, Hint: "same hosts as bob (90%)"}, "? (comment: a@b) ~ same hosts as bob (90%)"},
	} {
		if got := c.row.DisplayName(); got != c.want {
			t.Errorf("DisplayName(%+v) = %q, want %q", c.row, got, c.want)
		}
	}
}

func TestPrintTable(t *testing.T) {
	month := 34
	rows := []*report.Row{
		{FP: "SHA256:replace", Label: "rsa-2048", Name: "alice-old", Status: plan.Replace, Detail: "rule alice-migration",
			Hosts: []string{"h1", "h2", "h3"}, Users: []string{"root"}, LastLogin: "2026-11-30T08:15:00Z", LogDays: &month},
		{FP: "SHA256:reap", Label: "rsa-1024", Status: plan.Reap, Detail: "weak RSA", LogDays: &month,
			Hosts: []string{"h1"}, Users: []string{"a", "b", "c", "d", "e"}, Comments: []string{"bob@legacy"}},
		{FP: "SHA256:ca", Label: "rsa-1024", Name: "corp-ca", Status: plan.Protected, Detail: "long explanation",
			Hosts: []string{"h1"}, Users: []string{"a", "b", "c"}},
		{FP: "SHA256:unknown", Label: "ed25519", Status: plan.Unknown, Hosts: []string{"h1"}, Users: []string{"root"}},
		{FP: "SHA256:keep", Label: "ed25519", Name: "carol", Status: plan.Keep, Hosts: []string{"h1", "h2"}, Users: []string{"root", "deploy"}},
	}
	var buf bytes.Buffer
	report.PrintTable(&buf, rows)
	// Cells that hold a single space, which the column split below would break.
	out := strings.NewReplacer("LAST LOGIN", "LAST_LOGIN", "none in 34d", "none_in_34d").Replace(buf.String())

	var got [][]string
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		// Columns are separated by at least two spaces.
		var cols []string
		for _, c := range strings.Split(line, "  ") {
			if c = strings.TrimSpace(c); c != "" {
				cols = append(cols, c)
			}
		}
		got = append(got, cols)
	}
	want := [][]string{
		{"FINGERPRINT", "TYPE", "NAME", "HOSTS", "USERS", "LAST_LOGIN", "STATUS"},
		{"SHA256:replace", "rsa-2048", "alice-old", "3", "root", "2026-11-30", "→ replace (alice-migration)"},
		{"SHA256:reap", "rsa-1024", "? (comment: bob@legacy)", "1", "a,b,c,+2", "none_in_34d", "✗ reap (weak RSA)"},
		{"SHA256:ca", "rsa-1024", "corp-ca", "1", "a,b,c", "?", "! protected CA"},
		{"SHA256:unknown", "ed25519", "?", "1", "root", "?", "unknown"},
		{"SHA256:keep", "ed25519", "carol", "2", "root,deploy", "?", "ok"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("table:\n%s\nparsed as %q\nwant      %q", buf.String(), got, want)
	}
}

func TestPrintTableEmpty(t *testing.T) {
	var buf bytes.Buffer
	report.PrintTable(&buf, nil)
	if got := strings.Join(strings.Fields(buf.String()), " "); got != "FINGERPRINT TYPE NAME HOSTS USERS LAST LOGIN STATUS" {
		t.Errorf("empty table = %q", buf.String())
	}
}

func TestRowJSON(t *testing.T) {
	// `scan --json` prints rows: the field names are an interface.
	full, err := json.Marshal(report.Row{
		FP: "SHA256:x", Label: "ed25519", Name: "alice", Source: "config", Status: plan.Reap,
		Detail: "d", Hint: "h", Hosts: []string{"h1"}, Users: []string{"root"}, Comments: []string{"c"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"fingerprint":"SHA256:x","type":"ed25519","name":"alice","source":"config","status":"reap",` +
		`"detail":"d","hint":"h","hosts":["h1"],"users":["root"],"comments":["c"]}`
	if string(full) != want {
		t.Errorf("row JSON = %s\nwant       %s", full, want)
	}
	bare, err := json.Marshal(report.Row{FP: "SHA256:x", Label: "ed25519", Status: plan.Unknown, Hosts: []string{}, Users: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	want = `{"fingerprint":"SHA256:x","type":"ed25519","status":"unknown","hosts":[],"users":[]}`
	if string(bare) != want {
		t.Errorf("bare row JSON = %s\nwant            %s", bare, want)
	}
}

// Last login and the unused_days status come from what scan recorded per
// occurrence; the allowlist from the host.
func TestAggregateLastLoginAndStrictHosts(t *testing.T) {
	used, idle, stranger := testkeys.Ed25519("alice"), testkeys.Ed25519("alice-old"), testkeys.Ed25519("who@knows")
	rules, reg := compile(t, &config.Config{
		Inventory: config.Inventory{Groups: map[string][]string{"db": {"db-*"}}},
		Registry:  config.Registry{Keys: []config.RegKey{{Name: "alice", Key: used}, {Name: "alice-old", Key: idle}}},
		Reap:      []config.ReapRule{{Name: "alice-old", UnusedDays: 90}},
		Allowlist: config.Allowlist{Groups: []string{"db"}},
	})
	days := func(n int) *int { return &n }
	login := func(r state.KeyRecord, last string, idle *int) state.KeyRecord {
		r.LastLogin, r.Idle = last, idle
		return r
	}
	snap := &state.Snapshot{
		Hosts: []state.HostRecord{{Host: "web-1", Logs: "journal", LogDays: 200}, {Host: "web-2", Logs: "/var/log", LogDays: 34}, {Host: "db-1"}},
		Keys: []state.KeyRecord{
			login(rec(t, "web-1", "root", used), "2026-11-30T08:15:00Z", days(18)),
			login(rec(t, "web-2", "root", used), "2026-12-17T10:00:00Z", days(1)),
			login(rec(t, "web-1", "root", idle), "", days(200)),
			login(rec(t, "web-2", "root", idle), "", days(34)),
			rec(t, "db-1", "root", idle),
			rec(t, "web-1", "root", stranger),
			rec(t, "db-1", "root", stranger),
		},
	}
	m := byFP(report.Aggregate(snap, rules, reg))
	if r := m[parse(t, used).SHA256()]; r.LastLogin != "2026-12-17T10:00:00Z" || r.LastLoginText() != "2026-12-17" || r.Status != plan.Keep {
		t.Errorf("used = %+v", r)
	}
	// Idle long enough on web-1 only; the shortest log history is shown.
	if r := m[parse(t, idle).SHA256()]; r.Status != plan.Reap || r.Detail != "listed: alice-old, no login for 200+ days" || r.LastLoginText() != "none in 34d" {
		t.Errorf("idle = %+v, %q", r, r.LastLoginText())
	}
	// Unknown on web-1, reaped on the strict db-1: the worse status wins.
	if r := m[parse(t, stranger).SHA256()]; r.Status != plan.Reap || r.Detail != plan.AllowlistDetail || r.LastLoginText() != "none in 200d" {
		t.Errorf("stranger = %+v, %q", r, r.LastLoginText())
	}
}

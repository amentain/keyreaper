package main

import (
	"context"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/fakeros"
	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/state"
	"github.com/amentain/keyreaper/internal/testkeys"
)

type rosFixture struct {
	a         *app
	d         *fakeros.Device
	old, new_ string
	other     string
}

func fpOf(line string) string { k, _ := sshkey.ParseAuthorizedKey(line); return k.SHA256() }

// newROS: a MikroTik where admin logs in with an RSA key that a sow-style
// replace rule swaps for ed25519; "backup" has an unrelated key.
func newROS(t *testing.T, version string) *rosFixture {
	t.Setenv("KEYREAPER_STATE", t.TempDir())
	f := &rosFixture{old: testkeys.RSA(2048, "me@old"), new_: testkeys.Ed25519("me@new"), other: testkeys.Ed25519("backup")}
	f.d = &fakeros.Device{Version: version, Login: "admin", VerifyFP: fpOf(f.new_)}
	f.d.Add("admin", f.old)
	f.d.Add("backup", f.other)
	f.d.Add("admin", f.other)
	cfg := &config.Config{
		Inventory: config.Inventory{Parallel: 1},
		Registry:  config.Registry{Keys: []config.RegKey{{Name: "id_rsa@me", Key: f.old}}},
		Replace:   []config.ReplaceRule{{Name: "sow@me", Old: []string{"id_rsa@me"}, New: []string{f.new_}}},
	}
	reg, _ := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	rules, err := plan.Compile(cfg, reg)
	if err != nil {
		t.Fatal(err)
	}
	f.a = &app{cfg: cfg, reg: reg, rules: rules, hosts: []string{"mt"}, verifFP: fpOf(f.new_),
		dial: func(string) remote.Runner { return f.d }}
	return f
}

func (f *rosFixture) plan(t *testing.T) hostPlan {
	t.Helper()
	fe := f.a.fetchAll(context.Background())[0]
	if fe.err != nil {
		t.Fatal(fe.err)
	}
	return f.a.planHost(fe)
}

func (f *rosFixture) lines(user string) []string {
	var out []string
	for _, k := range f.d.Keys {
		if k.User == user {
			out = append(out, k.Line)
		}
	}
	return out
}

func TestRouterOSApplyAndRollback(t *testing.T) {
	for _, hide := range []bool{false, true} {
		t.Run(map[bool]string{false: "key shown", true: "fingerprint only"}[hide], func(t *testing.T) {
			testRouterOSApplyAndRollback(t, hide)
		})
	}
}

// With the key hidden, rollback gets the old key's text from the registry.
func testRouterOSApplyAndRollback(t *testing.T, hide bool) {
	f := newROS(t, "7.25.2")
	f.d.HideKey = hide
	hp := f.plan(t)
	if !strings.Contains(strings.Join(hp.notes, "\n"), "insecure RSA public exponent") {
		t.Fatalf("RouterOS' about= must show up in the notes: %v", hp.notes)
	}
	if hp.blocked != "" || len(hp.ros) != 1 || hp.ros[0].user != "admin" {
		t.Fatalf("blocked=%q ros=%+v notes=%v", hp.blocked, hp.ros, hp.notes)
	}
	res := f.a.applyHost(context.Background(), hp, "20261203T000000Z")
	if !strings.HasPrefix(res, "ok, 1 keys added, 1 removed") {
		t.Fatal(res)
	}
	if got := f.lines("admin"); len(got) != 2 || got[0] != f.other || got[1] != f.new_ {
		t.Fatalf("admin keys: %q", got)
	}
	// Add strictly before remove.
	var order []string
	for _, c := range f.d.Log {
		if strings.HasPrefix(c, "/user ssh-keys add") || strings.HasPrefix(c, "/user ssh-keys remove") {
			order = append(order, strings.Fields(c)[2])
		}
	}
	if strings.Join(order, ",") != "add,remove" {
		t.Fatalf("order %v", order)
	}
	// Second plan: nothing left to do.
	if hp := f.plan(t); hp.changes() {
		t.Fatalf("still changes: %+v", hp.ros)
	}
	// rollback: the RSA key comes back (its text is in the registry), ed25519 goes.
	j, err := state.LoadJournal("mt", "")
	if err != nil {
		t.Fatal(err)
	}
	if errs := rosUndo(context.Background(), f.d, j); len(errs) > 0 {
		t.Fatal(errs)
	}
	if got := f.lines("admin"); len(got) != 2 || got[0] != f.other || fpOf(got[1]) != fpOf(f.old) {
		t.Fatalf("after rollback: %q", got)
	}
	if errs := rosUndo(context.Background(), f.d, j); len(errs) > 0 || len(f.d.Keys) != 3 {
		t.Fatalf("second undo must be a no-op: %v %+v", errs, f.d.Keys)
	}
}

func TestRouterOSLoginTestFails(t *testing.T) {
	f := newROS(t, "7.16.1 (stable)")
	f.d.FailVerify = true
	res := f.a.applyHost(context.Background(), f.plan(t), "20261203T000000Z")
	if !strings.Contains(res, "nothing was removed") || !strings.HasSuffix(res, "rolled back") {
		t.Fatal(res)
	}
	if got := f.lines("admin"); len(got) != 2 || got[0] != f.old || got[1] != f.other {
		t.Fatalf("admin keys must be untouched: %q", got)
	}
}

func TestRouterOSLockoutGuard(t *testing.T) {
	f := newROS(t, "7.16.1 (stable)")
	f.a.verifFP = fpOf(f.old) // still logging in with the key being replaced
	if hp := f.plan(t); !strings.Contains(hp.blocked, "lock keyreaper out") {
		t.Fatalf("must block: %q", hp.blocked)
	}
}

func TestRouterOS6Blind(t *testing.T) {
	f := newROS(t, "6.49.10 (long-term)")
	// Replace rules need fingerprints: on 6.x nothing matches...
	if hp := f.plan(t); hp.changes() || len(hp.notes) == 0 || !strings.Contains(strings.Join(hp.notes, "\n"), "does not report key fingerprints") {
		t.Fatalf("changes=%v notes=%v", hp.changes(), hp.notes)
	}
	// ...and a type rule that would remove a key it cannot identify is refused.
	f.a.cfg.Reap = []config.ReapRule{{Type: "rsa"}}
	rules, _ := plan.Compile(f.a.cfg, f.a.reg)
	f.a.rules = rules
	if hp := f.plan(t); !strings.Contains(hp.blocked, "upgrade to RouterOS 7") {
		t.Fatalf("must block: %q", hp.blocked)
	}
}

func TestRouterOSPinned(t *testing.T) {
	f := newROS(t, "7.16.1 (stable)")
	f.a.cfg.Inventory.RouterOS = []string{"m*"}
	f.plan(t)
	for _, c := range f.d.Log {
		if strings.HasPrefix(c, ":put \"KR_ROS_") {
			t.Fatal("pinned host must not be probed")
		}
	}
}

func TestRouterOSGrant(t *testing.T) {
	f := newROS(t, "7.25.2")
	ops := testkeys.Ed25519("ops@noc")
	f.a.cfg.Inventory.Groups = map[string][]string{"mikrotik": {"mt*"}}
	f.a.cfg.Replace = nil // admin logs in with f.other, which stays
	f.d.VerifyFP, f.a.verifFP = fpOf(f.other), fpOf(f.other)
	f.a.cfg.Grant = []config.GrantRule{{Name: "noc", Keys: []string{ops, f.other}, Groups: []string{"mikrotik"}, Users: []string{"admin", "noc"}}}
	rules, err := plan.Compile(f.a.cfg, f.a.reg)
	if err != nil {
		t.Fatal(err)
	}
	f.a.rules = rules
	hp := f.plan(t)
	if hp.blocked != "" || len(hp.ros) != 2 {
		t.Fatalf("blocked %q, ros %+v", hp.blocked, hp.ros)
	}
	if res := f.a.applyHost(context.Background(), hp, "T1"); !strings.HasPrefix(res, "ok, 3 keys added, 0 removed") {
		t.Fatal(res)
	}
	// admin had f.other already: only ops added; noc (no keys yet) gets both.
	if got := f.lines("admin"); len(got) != 3 || got[2] != ops {
		t.Fatalf("admin: %v", got)
	}
	if got := f.lines("noc"); len(got) != 2 || got[0] != ops || got[1] != f.other {
		t.Fatalf("noc: %v", got)
	}

	// RouterOS cannot restrict a key: a grant with options blocks the host.
	f.a.cfg.Grant[0].Options = "no-pty"
	if f.a.rules, err = plan.Compile(f.a.cfg, f.a.reg); err != nil {
		t.Fatal(err)
	}
	if hp := f.plan(t); !strings.Contains(hp.blocked, "RouterOS cannot") {
		t.Fatalf("blocked %q", hp.blocked)
	}

	// Nor can it make a key expire.
	f.a.cfg.Grant[0].Options, f.a.cfg.Grant[0].Expires = "", "2099-01-31"
	if f.a.rules, err = plan.Compile(f.a.cfg, f.a.reg); err != nil {
		t.Fatal(err)
	}
	if hp := f.plan(t); hp.blocked != "grant noc expires (2099-01-31), which RouterOS cannot do" {
		t.Fatalf("blocked %q", hp.blocked)
	}
	// An expired grant asks for nothing, so there is nothing to block.
	f.a.cfg.Grant[0].Expires = "2020-01-31"
	if f.a.rules, err = plan.Compile(f.a.cfg, f.a.reg); err != nil {
		t.Fatal(err)
	}
	if hp := f.plan(t); hp.blocked != "" || hp.changes() || !strings.Contains(strings.Join(hp.notes, "\n"), "grant noc expired (2020-01-31)") {
		t.Fatalf("blocked %q, notes %v", hp.blocked, hp.notes)
	}
}

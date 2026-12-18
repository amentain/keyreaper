package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/knownhosts"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/state"
	"github.com/amentain/keyreaper/internal/testkeys"
)

func pubOnly(line string) string {
	f := strings.Fields(line)
	return f[0] + " " + f[1]
}

func TestPlanHostKeys(t *testing.T) {
	rsa2k, rsa4k, ed, ec := pubOnly(testkeys.RSA(2048, "")), pubOnly(testkeys.RSA(4096, "")), pubOnly(testkeys.Ed25519("")), pubOnly(testkeys.ECDSA256(""))
	paths := []string{"/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_ed25519_key"}
	host := func(keys ...string) *remote.HostKeys {
		hk := &remote.HostKeys{OS: "Linux", Paths: paths, KeyGen: true}
		for _, k := range keys {
			p := paths[0]
			switch {
			case strings.HasPrefix(k, "ecdsa"):
				p = paths[1]
			case strings.HasPrefix(k, "ssh-ed25519"):
				p = paths[2]
			}
			hk.Keys = append(hk.Keys, remote.HostKey{Path: p, Pub: k})
		}
		return hk
	}
	weakRSA := []config.HostkeyRule{{Type: "rsa", MaxBits: 3071}}
	show := func(cs []remote.HostKeyChange) string {
		var out []string
		for _, c := range cs {
			what := "remove"
			switch {
			case c.GenType != "" && c.Old != "":
				what = "replace:" + genLabel(c)
			case c.GenType != "":
				what = "create:" + genLabel(c)
			}
			out = append(out, strings.TrimSuffix(strings.TrimPrefix(c.Path, "/etc/ssh/ssh_host_"), "_key")+"="+what)
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct {
		name    string
		cfg     config.Hostkeys
		hk      *remote.HostKeys
		regen   bool
		want    string
		blocked string
	}{
		{"weak rsa goes, the rest stays", config.Hostkeys{Retire: weakRSA}, host(rsa2k, ec, ed), false, "rsa=remove", ""},
		{"strong rsa is not matched", config.Hostkeys{Retire: weakRSA}, host(rsa4k, ed), false, "", ""},
		{"ensure fills the free slot", config.Hostkeys{Retire: weakRSA, Ensure: []string{"ed25519"}}, host(rsa2k, ec), false, "rsa=remove ed25519=create:ed25519", ""},
		{"ensure of a retired type replaces it in place", config.Hostkeys{Retire: weakRSA, Ensure: []string{"rsa"}}, host(rsa2k, ed), false, "rsa=replace:rsa-4096", ""},
		{"ensure satisfied", config.Hostkeys{Ensure: []string{"ed25519", "rsa"}}, host(rsa2k, ed), false, "", ""},
		{"regenerate keeps types and sizes", config.Hostkeys{}, host(rsa4k, ec, ed), true, "rsa=replace:rsa-4096 ecdsa=replace:ecdsa-256 ed25519=replace:ed25519", ""},
		{"regenerate skips what is retired", config.Hostkeys{Retire: weakRSA}, host(rsa2k, ed), true, "rsa=remove ed25519=replace:ed25519", ""},
		{"never without keys", config.Hostkeys{Retire: weakRSA}, host(rsa2k), false, "", "without host keys"},
		{"only key, replaced through ensure", config.Hostkeys{Retire: weakRSA, Ensure: []string{"ed25519"}}, host(rsa2k), false, "rsa=remove ed25519=create:ed25519", ""},
	} {
		got, blocked := planHostKeys(c.cfg, c.hk, c.regen)
		if show(got) != c.want || (c.blocked == "") != (blocked == "") || !strings.Contains(blocked, c.blocked) {
			t.Errorf("%s: %q, blocked %q; want %q, blocked %q", c.name, show(got), blocked, c.want, c.blocked)
		}
	}

	hk := host(rsa2k, ed)
	hk.Certs = []string{"/etc/ssh/ssh_host_ed25519_key-cert.pub"}
	if _, blocked := planHostKeys(config.Hostkeys{Retire: weakRSA}, hk, false); !strings.Contains(blocked, "HostCertificate") {
		t.Errorf("certificates: blocked %q", blocked)
	}
	hk = host(rsa2k, ec)
	hk.Paths = paths[:2] // explicit HostKey lines, none for ed25519
	if _, blocked := planHostKeys(config.Hostkeys{Ensure: []string{"ed25519"}}, hk, false); !strings.Contains(blocked, "HostKey /etc/ssh/ssh_host_ed25519_key") {
		t.Errorf("no slot: blocked %q", blocked)
	}
	for _, osName := range []string{"Darwin", "OpenBSD", "NetBSD"} {
		hk = host(rsa2k, ed)
		hk.OS = osName
		if _, blocked := planHostKeys(config.Hostkeys{Retire: weakRSA}, hk, false); !strings.Contains(blocked, "only on Linux and FreeBSD") {
			t.Errorf("%s: blocked %q", osName, blocked)
		}
	}
	hk = host(rsa2k, ed)
	hk.OS = "FreeBSD"
	if _, blocked := planHostKeys(config.Hostkeys{Retire: weakRSA}, hk, false); blocked != "" {
		t.Errorf("FreeBSD: blocked %q", blocked)
	}
	hk = host(ed)
	hk.KeyGen = false
	if _, blocked := planHostKeys(config.Hostkeys{}, hk, true); !strings.Contains(blocked, "ssh-keygen") {
		t.Errorf("no ssh-keygen: blocked %q", blocked)
	}
}

// fakeHost is a "host" in a directory of this machine: real key files
// and real scripts, a pretend sshd, and a pretend ssh client that trusts
// what a real one would.
type fakeHost struct {
	remote.Local
	t       *testing.T
	dir     string
	name    string
	known   string // the client's known_hosts file
	stale   bool   // sshd ignores reloads: it keeps presenting the keys from before
	loaded  []string
	verifys int
}

func (h *fakeHost) Name() string { return h.name }

func (h *fakeHost) ClientHost(context.Context) (*remote.ClientHost, error) {
	return &remote.ClientHost{Hostname: h.name, Port: 22, Files: []string{h.known}, Hash: true}, nil
}

// current reads the public keys on disk, from the private keys.
func (h *fakeHost) current() []string {
	var out []string
	for _, typ := range []string{"rsa", "ecdsa", "ed25519"} {
		p := filepath.Join(h.dir, "ssh_host_"+typ+"_key")
		if _, err := os.Stat(p); err != nil {
			continue
		}
		pub, err := exec.Command("ssh-keygen", "-y", "-f", p).Output()
		if err != nil {
			h.t.Fatalf("ssh-keygen -y %s: %v", p, err)
		}
		out = append(out, pubOnly(string(pub)))
	}
	return out
}

func (h *fakeHost) VerifyHostKey(_ context.Context, known, algos string) error {
	h.verifys++
	presented := h.current()
	if h.stale {
		presented = h.loaded
	}
	f := knownhosts.Parse(known)
	offered := false
	for _, k := range presented {
		if algos != "" && hostKeyAlgos(k) != algos {
			continue
		}
		offered = true
		if f.Has(h.name, k) {
			return nil
		}
	}
	if !offered {
		return errors.New("Unable to negotiate: no matching host key type found")
	}
	return errors.New("Host key verification failed")
}

func newFakeHost(t *testing.T, name string, types ...string) *fakeHost {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen here")
	}
	dir := t.TempDir()
	for _, typ := range types {
		args := []string{"-q", "-t", typ, "-N", "", "-f", filepath.Join(dir, "ssh_host_"+typ+"_key")}
		if typ == "rsa" {
			args = append(args, "-b", "2048")
		}
		if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v: %s", err, out)
		}
	}
	sshd := filepath.Join(dir, "sshd")
	script := "#!/bin/sh\ncase \"$1\" in\n" +
		"-T) for t in rsa ecdsa ed25519; do echo \"hostkey " + dir + "/ssh_host_${t}_key\"; done; echo 'pidfile /nonexistent/pid' ;;\n" +
		"-t) if [ -e " + dir + "/reject ]; then echo 'no hostkeys available' >&2; exit 1; fi ;;\nesac\n"
	if err := os.WriteFile(sshd, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	h := &fakeHost{t: t, dir: dir, name: name, known: filepath.Join(t.TempDir(), "known_hosts")}
	h.Local = remote.Local{Env: []string{"KR_OS=Linux", "KR_SSHD=" + sshd, "KR_SSHD_RELOAD=echo reload >> " + dir + "/reloads"}}
	h.loaded = h.current()
	return h
}

func (h *fakeHost) reloads() int {
	data, _ := os.ReadFile(filepath.Join(h.dir, "reloads"))
	return strings.Count(string(data), "\n")
}

func hostKeysApp(cfg config.Hostkeys, hosts map[string]*fakeHost, names ...string) *app {
	return &app{cfg: &config.Config{Inventory: config.Inventory{Parallel: 2}, Hostkeys: cfg}, hosts: names,
		dial: func(h string) remote.Runner { return hosts[h] }}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestHostKeysApplyAndRollback(t *testing.T) {
	t.Setenv("KEYREAPER_STATE", t.TempDir())
	verifyPause = 0
	ctx := context.Background()
	h := newFakeHost(t, "web-1", "rsa", "ecdsa")
	before := h.current()
	rsa, ecdsa := before[0], before[1]
	other := pubOnly(testkeys.Ed25519(""))
	hashed := knownhosts.Hash("web-1")
	knownBefore := "db-1 " + other + "\n" + hashed + " " + rsa + "\n" + hashed + " " + ecdsa + "\n" + "web-2 " + rsa + "\n"
	os.WriteFile(h.known, []byte(knownBefore), 0o600)
	cfg := config.Hostkeys{Retire: []config.HostkeyRule{{Type: "rsa", MaxBits: 3071}}, Ensure: []string{"ed25519"}}
	a := hostKeysApp(cfg, map[string]*fakeHost{"web-1": h}, "web-1")
	yes := func(int) bool { return true }
	const ts = "20261218T120000Z"

	// plan, and an apply that is not confirmed, change nothing.
	if code, err := a.hostkeys(ctx, "plan", false, ts, yes); code != 0 || err != nil {
		t.Fatalf("plan: %d, %v", code, err)
	}
	if code, err := a.hostkeys(ctx, "apply", false, ts, func(int) bool { return false }); code != 1 || err == nil {
		t.Fatalf("refused apply: %d, %v", code, err)
	}
	if got := h.current(); strings.Join(got, "\n") != strings.Join(before, "\n") || mustRead(t, h.known) != knownBefore || h.reloads() != 0 {
		t.Fatal("plan or a refused apply changed something")
	}

	if code, err := a.hostkeys(ctx, "apply", false, ts, yes); code != 0 || err != nil {
		t.Fatalf("apply: %d, %v", code, err)
	}
	after := h.current()
	if len(after) != 2 || after[0] != ecdsa || !strings.HasPrefix(after[1], "ssh-ed25519 ") {
		t.Fatalf("keys after apply: %v", after)
	}
	ed := after[1]
	if h.reloads() != 1 {
		t.Errorf("sshd reloaded %d times, want 1", h.reloads())
	}
	// Backups of the retired key; nothing staged is left; the new private
	// key is as private as the old ones.
	for _, p := range []string{"ssh_host_rsa_key.keyreaper." + ts, "ssh_host_rsa_key.pub.keyreaper." + ts} {
		if _, err := os.Stat(filepath.Join(h.dir, p)); err != nil {
			t.Errorf("backup %s: %v", p, err)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(h.dir, "*.keyreaper.new*")); len(m) > 0 {
		t.Errorf("staged files left: %v", m)
	}
	if _, err := os.Stat(filepath.Join(h.dir, ".keyreaper.lock")); err == nil {
		t.Error("lock left behind")
	}
	if st, _ := os.Stat(filepath.Join(h.dir, "ssh_host_ed25519_key")); st.Mode().Perm() != 0o600 {
		t.Errorf("new private key mode %v", st.Mode().Perm())
	}
	// known_hosts: the new key under the same hashed name, the old key
	// gone for this host only, a copy from before next to it.
	wantKnown := "db-1 " + other + "\n" + hashed + " " + ecdsa + "\n" + hashed + " " + ed + "\n" + "web-2 " + rsa + "\n"
	if got := mustRead(t, h.known); got != wantKnown {
		t.Errorf("known_hosts after apply:\n%s\nwant:\n%s", got, wantKnown)
	}
	if got := mustRead(t, h.known+".keyreaper."+ts); got != knownBefore {
		t.Errorf("known_hosts copy: %q", got)
	}
	export := mustRead(t, filepath.Join(state.Dir(), "hostkeys", ts+".known_hosts"))
	if export != "web-1 "+ecdsa+"\nweb-1 "+ed+"\n" {
		t.Errorf("export: %q", export)
	}

	// A second apply has nothing to do.
	if code, err := a.hostkeys(ctx, "apply", false, "20261218T130000Z", func(int) bool { t.Error("asked"); return false }); code != 0 || err != nil {
		t.Fatalf("second apply: %d, %v", code, err)
	}

	// rollback: old files and old known_hosts entries are back.
	j, err := state.LoadHostKeyJournal("web-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := hostKeysRollback(ctx, h, j, newKnownEditor("20261218T140000Z")); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if got := h.current(); strings.Join(got, "\n") != strings.Join(before, "\n") {
		t.Fatalf("keys after rollback: %v", got)
	}
	f, _ := knownhosts.Load(h.known)
	if !f.Has("web-1", rsa) || !f.Has("web-1", ecdsa) || f.Has("web-1", ed) || !f.Has("web-2", rsa) {
		t.Errorf("known_hosts after rollback:\n%s", f)
	}
	if h.reloads() != 2 {
		t.Errorf("reloads after rollback: %d", h.reloads())
	}
}

func TestHostKeysRegenerate(t *testing.T) {
	t.Setenv("KEYREAPER_STATE", t.TempDir())
	verifyPause = 0
	h := newFakeHost(t, "web-1", "ecdsa", "ed25519")
	before := h.current()
	a := hostKeysApp(config.Hostkeys{}, map[string]*fakeHost{"web-1": h}, "web-1")
	if code, err := a.hostkeys(context.Background(), "apply", false, "20261218T120000Z", func(int) bool { return true }); code != 1 || err == nil {
		t.Fatalf("apply with no rules and no --regenerate: %d, %v", code, err)
	}
	if code, err := a.hostkeys(context.Background(), "apply", true, "20261218T120000Z", func(int) bool { return true }); code != 0 || err != nil {
		t.Fatalf("apply --regenerate: %d, %v", code, err)
	}
	after := h.current()
	if len(after) != 2 || after[0] == before[0] || after[1] == before[1] ||
		!strings.HasPrefix(after[0], "ecdsa-sha2-nistp256 ") || !strings.HasPrefix(after[1], "ssh-ed25519 ") {
		t.Fatalf("keys after --regenerate: %v", after)
	}
	// The host was not in known_hosts: it gets hashed lines of its own,
	// and only for the new keys.
	f, _ := knownhosts.Load(h.known)
	if got := f.Keys("web-1"); len(got) != 2 || strings.Contains(f.String(), "web-1") {
		t.Errorf("known_hosts: %q", f)
	}
}

// When the fresh connection does not see the new key, or still sees a
// retired one, the old files go back and known_hosts ends as it began.
func TestHostKeysRollsBackWhenCheckFails(t *testing.T) {
	for _, cfg := range []config.Hostkeys{
		{Retire: []config.HostkeyRule{{Type: "rsa"}}, Ensure: []string{"ed25519"}},
		{Retire: []config.HostkeyRule{{Type: "rsa"}}}, // nothing new to see: the old key must be gone
	} {
		t.Setenv("KEYREAPER_STATE", t.TempDir())
		verifyPause = 0
		h := newFakeHost(t, "web-1", "rsa", "ecdsa")
		h.stale = true
		before := h.current()
		known := "web-1 " + before[0] + "\nweb-1 " + before[1] + "\n"
		os.WriteFile(h.known, []byte(known), 0o600)
		a := hostKeysApp(cfg, map[string]*fakeHost{"web-1": h}, "web-1")
		code, err := a.hostkeys(context.Background(), "apply", false, "20261218T120000Z", func(int) bool { return true })
		if code != 3 || err == nil {
			t.Fatalf("apply: %d, %v", code, err)
		}
		if got := h.current(); strings.Join(got, "\n") != strings.Join(before, "\n") {
			t.Fatalf("keys not restored: %v", got)
		}
		if got := mustRead(t, h.known); got != known {
			t.Errorf("known_hosts: %q", got)
		}
		if h.verifys == 0 {
			t.Error("no check was made")
		}
		if _, err := state.LoadHostKeyJournal("web-1", ""); err == nil {
			t.Error("journal of a rotation that was undone is still there")
		}
	}
}

func TestHostKeysRefusals(t *testing.T) {
	t.Setenv("KEYREAPER_STATE", t.TempDir())
	verifyPause = 0
	ctx := context.Background()
	h := newFakeHost(t, "web-1", "rsa", "ecdsa")
	before := h.current()
	cfg := config.Hostkeys{Retire: []config.HostkeyRule{{Type: "rsa"}}, Ensure: []string{"ed25519"}}
	const ts = "20261218T120000Z"
	changes, blocked := planHostKeys(cfg, &remote.HostKeys{OS: "Linux",
		Paths:  []string{h.dir + "/ssh_host_rsa_key", h.dir + "/ssh_host_ecdsa_key", h.dir + "/ssh_host_ed25519_key"},
		Keys:   []remote.HostKey{{Path: h.dir + "/ssh_host_rsa_key", Pub: before[0]}, {Path: h.dir + "/ssh_host_ecdsa_key", Pub: before[1]}},
		KeyGen: true}, false)
	if blocked != "" || len(changes) != 2 {
		t.Fatalf("plan: %v, %q", changes, blocked)
	}
	if err := remote.StageHostKeys(ctx, h, changes); err != nil {
		t.Fatal(err)
	}

	// sshd -t says no: the script itself puts everything back.
	os.WriteFile(filepath.Join(h.dir, "reject"), nil, 0o644)
	err := remote.CommitHostKeys(ctx, h, changes, ts)
	if err == nil || !strings.Contains(err.Error(), "sshd -t rejects") || errors.Is(err, remote.ErrHostKeysUntouched) {
		t.Fatalf("commit with a rejecting sshd -t: %v", err)
	}
	if got := h.current(); strings.Join(got, "\n") != strings.Join(before, "\n") || h.reloads() != 0 {
		t.Fatalf("after a rejected commit: %v, %d reloads", got, h.reloads())
	}
	os.Remove(filepath.Join(h.dir, "reject"))

	// Another rotation holds the lock.
	if err := remote.StageHostKeys(ctx, h, changes); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(filepath.Join(h.dir, ".keyreaper.lock"), 0o700)
	if err := remote.CommitHostKeys(ctx, h, changes, ts); !errors.Is(err, remote.ErrHostKeysUntouched) || !strings.Contains(err.Error(), "another keyreaper") {
		t.Fatalf("commit under a lock: %v", err)
	}
	os.Remove(filepath.Join(h.dir, ".keyreaper.lock"))

	// The key is not the one the plan saw.
	stale := append([]remote.HostKeyChange(nil), changes...)
	stale[0].Old = pubOnly(testkeys.RSA(2048, ""))
	if err := remote.CommitHostKeys(ctx, h, stale, ts); !errors.Is(err, remote.ErrHostKeysUntouched) || !strings.Contains(err.Error(), "changed since plan") {
		t.Fatalf("commit of a stale plan: %v", err)
	}
	if got := h.current(); strings.Join(got, "\n") != strings.Join(before, "\n") {
		t.Fatalf("refused commits changed keys: %v", got)
	}

	// A path that could not be quoted safely is never put in a script.
	bad := []remote.HostKeyChange{{Path: "/etc/ssh/key; rm -rf /", Old: before[0]}}
	if err := remote.CommitHostKeys(ctx, h, bad, ts); err == nil || !strings.Contains(err.Error(), "unusual characters") {
		t.Fatalf("bad path: %v", err)
	}

	// Restore refuses when the backup is gone.
	if err := remote.CommitHostKeys(ctx, h, changes, ts); err != nil {
		t.Fatal(err)
	}
	bak, _ := remote.HostKeyBackup(changes[0].Path, ts)
	os.Rename(bak, bak+".moved")
	after := h.current()
	if err := remote.RestoreHostKeys(ctx, h, changes, ts); err == nil || !strings.Contains(err.Error(), "is missing or not the old key") {
		t.Fatalf("restore without the backup: %v", err)
	}
	if got := h.current(); strings.Join(got, "\n") != strings.Join(after, "\n") {
		t.Fatalf("a refused restore changed keys: %v", got)
	}
}

// Two inventory names for one machine are rotated once; both names get
// the new key in known_hosts. A clone with the same keys but another
// boot id is a host of its own.
func TestHostKeysSameMachineTwice(t *testing.T) {
	t.Setenv("KEYREAPER_STATE", t.TempDir())
	verifyPause = 0
	h := newFakeHost(t, "web-1", "ecdsa")
	alias := *h
	alias.name = "10.0.0.1"
	old := h.current()[0]
	os.WriteFile(h.known, []byte(fmt.Sprintf("web-1 %s\n10.0.0.1 %s\n", old, old)), 0o600)
	a := hostKeysApp(config.Hostkeys{}, map[string]*fakeHost{"web-1": h, "10.0.0.1": &alias}, "web-1", "10.0.0.1")
	if code, err := a.hostkeys(context.Background(), "apply", true, "20261218T120000Z", func(n int) bool { return n == 1 }); code != 0 || err != nil {
		t.Fatalf("apply: %d, %v", code, err)
	}
	nw := h.current()[0]
	if got := mustRead(t, h.known); nw == old || got != fmt.Sprintf("web-1 %s\n10.0.0.1 %s\n", nw, nw) {
		t.Errorf("known_hosts: %q", got)
	}
	if h.reloads() != 1 {
		t.Errorf("reloads: %d, want 1", h.reloads())
	}
}

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/knownhosts"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/state"
)

// hostKeyClient is the local ssh side of a host: where its keys are in
// known_hosts, and a login that trusts only the keys it is given.
// remote.SSH has it; --local has no client side at all.
type hostKeyClient interface {
	ClientHost(ctx context.Context) (*remote.ClientHost, error)
	VerifyHostKey(ctx context.Context, knownHosts, algos string) error
}

// hkHost is one machine: several inventory names that reach the same
// machine are folded into the first.
type hkHost struct {
	host    string
	also    []string // other inventory names of the same machine
	r       remote.Runner
	keys    *remote.HostKeys
	err     error
	skipped string
	names   []state.KnownName // one per inventory name that has a client side
	changes []remote.HostKeyChange
	blocked string
	notes   []string
}

func parseHostPub(pub string) *sshkey.Key {
	k, err := sshkey.ParseAuthorizedKey(pub)
	if err != nil {
		return &sshkey.Key{Type: strings.Fields(pub + " ?")[0]}
	}
	return k
}

// hostKeysOS: the systems whose host key handling (paths, stat, reload)
// keyreaper knows. Elsewhere a host is listed but never changed.
func hostKeysOS(os string) bool { return os == "Linux" || os == "FreeBSD" }

// planHostKeys decides what to do with the host keys of one machine:
// retire rules first, then --regenerate for the keys that stay, then a
// new key for every ensure type the host would lack. It never plans to
// leave a host without host keys.
func planHostKeys(cfg config.Hostkeys, hk *remote.HostKeys, regenerate bool) (changes []remote.HostKeyChange, blocked string) {
	if !hostKeysOS(hk.OS) {
		return nil, hk.OS + ": host keys are rotated only on Linux and FreeBSD"
	}
	if len(hk.Certs) > 0 {
		return nil, "sshd uses HostCertificate (" + strings.Join(hk.Certs, ", ") + "): rotate keys together with their certificates, through your CA"
	}
	if len(hk.Unreadable) > 0 {
		return nil, "cannot read " + strings.Join(hk.Unreadable, ", ")
	}
	have := map[string]bool{}        // families the host keeps or gets
	retired := map[string]int{}      // family -> index in changes of a retired key
	taken := map[string]bool{}       // paths with a key file
	gen := func(k *sshkey.Key) int { // bits for a new key of the same kind
		switch k.Family() {
		case "rsa":
			return max(k.Bits, 4096)
		case "ecdsa":
			return k.Bits
		}
		return 0
	}
	for _, key := range hk.Keys {
		taken[key.Path] = true
		k := parseHostPub(key.Pub)
		retire := false
		for _, r := range cfg.Retire {
			if r.Matches(k) {
				retire = true
			}
		}
		switch {
		case retire:
			if _, ok := retired[k.Family()]; !ok {
				retired[k.Family()] = len(changes)
			}
			changes = append(changes, remote.HostKeyChange{Path: key.Path, Old: key.Pub})
		case regenerate:
			switch k.Family() {
			case "ed25519", "rsa", "ecdsa":
			default:
				return nil, fmt.Sprintf("cannot regenerate the %s key %s: add it to hostkeys.retire instead", k.Label(), key.Path)
			}
			have[k.Family()] = true
			changes = append(changes, remote.HostKeyChange{Path: key.Path, Old: key.Pub, GenType: k.Family(), GenBits: gen(k)})
		default:
			have[k.Family()] = true
		}
	}
	for _, t := range cfg.Ensure {
		if have[t] {
			continue
		}
		have[t] = true
		bits := map[string]int{"rsa": 4096, "ecdsa": 256}[t]
		// A retired key of this type is replaced where it is.
		if i, ok := retired[t]; ok {
			changes[i].GenType, changes[i].GenBits = t, bits
			continue
		}
		slot := ""
		for _, p := range hk.Paths {
			if !taken[p] && strings.Contains(path.Base(p), "_"+t+"_") {
				slot = p
				break
			}
		}
		if slot == "" {
			dir := "/etc/ssh"
			if len(hk.Paths) > 0 {
				dir = path.Dir(hk.Paths[0])
			}
			return nil, fmt.Sprintf("sshd is not set to load an %s host key: add \"HostKey %s/ssh_host_%s_key\" to sshd_config first", t, dir, t)
		}
		taken[slot] = true
		changes = append(changes, remote.HostKeyChange{Path: slot, GenType: t, GenBits: bits})
	}
	left, generate := len(hk.Keys), false
	for _, c := range changes {
		switch {
		case c.GenType == "":
			left--
		case c.Old == "":
			left++
		}
		generate = generate || c.GenType != ""
	}
	if len(changes) > 0 && left < 1 {
		return nil, "the retire rules would leave the host without host keys (add the replacement type to hostkeys.ensure)"
	}
	if generate && !hk.KeyGen {
		return nil, "no ssh-keygen on the host"
	}
	return changes, ""
}

// hostKeysAfter is the set of public keys the host has once the changes
// are in (their New filled in).
func hostKeysAfter(before []string, changes []remote.HostKeyChange) []string {
	gone := map[string]bool{}
	for _, c := range changes {
		if c.Old != "" {
			gone[c.Old] = true
		}
	}
	var out []string
	for _, k := range before {
		if !gone[k] {
			out = append(out, k)
		}
	}
	for _, c := range changes {
		if c.New != "" {
			out = append(out, c.New)
		}
	}
	return out
}

// hostKeyAlgos is the HostKeyAlgorithms list that makes a server prove
// this very key; "" if a current client cannot ask for it (DSA).
func hostKeyAlgos(pub string) string {
	typ := strings.Fields(pub + " ?")[0]
	switch {
	case typ == "ssh-ed25519", strings.HasPrefix(typ, "ecdsa-sha2-"):
		return typ
	case typ == "ssh-rsa":
		return "rsa-sha2-512,rsa-sha2-256"
	}
	return ""
}

// knownEditor serializes edits of the local known_hosts files (hosts are
// rotated in parallel) and copies each file aside before its first change.
type knownEditor struct {
	mu      sync.Mutex
	ts      string
	backups map[string]string
}

func newKnownEditor(ts string) *knownEditor {
	return &knownEditor{ts: ts, backups: map[string]string{}}
}

// edit runs fn over the known_hosts files of every name. fn says whether
// it changed the file. For each name, target is true for the files where
// a new key belongs: those that already know the name, or else the first.
func (e *knownEditor) edit(names []state.KnownName, fn func(f *knownhosts.File, n state.KnownName, target bool) bool) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	files := map[string]*knownhosts.File{}
	changed := map[string]bool{}
	var order []string
	for _, n := range names {
		var known []bool
		any := false
		for _, p := range n.Files {
			if files[p] == nil {
				f, err := knownhosts.Load(p)
				if err != nil {
					return err
				}
				files[p] = f
				order = append(order, p)
			}
			k := len(files[p].Keys(n.Name)) > 0
			known = append(known, k)
			any = any || k
		}
		for i, p := range n.Files {
			if fn(files[p], n, known[i] || (!any && i == 0)) {
				changed[p] = true
			}
		}
	}
	for _, p := range order {
		if !changed[p] {
			continue
		}
		if _, done := e.backups[p]; !done {
			bak := p + ".keyreaper." + e.ts
			data, err := os.ReadFile(p)
			switch {
			case err == nil:
				if err := os.WriteFile(bak, data, 0o600); err != nil {
					return err
				}
				e.backups[p] = bak
			case errors.Is(err, os.ErrNotExist):
				e.backups[p] = ""
			default:
				return err
			}
		}
		if err := files[p].Save(p); err != nil {
			return err
		}
	}
	return nil
}

func (e *knownEditor) add(names []state.KnownName, keys []string) error {
	return e.edit(names, func(f *knownhosts.File, n state.KnownName, target bool) bool {
		ch := false
		for _, k := range keys {
			if target && f.Add(n.Name, k, n.Hash) {
				ch = true
			}
		}
		return ch
	})
}

// remove returns the wildcard entries it left in place, as notes.
func (e *knownEditor) remove(names []state.KnownName, keys []string) ([]string, error) {
	var notes []string
	err := e.edit(names, func(f *knownhosts.File, n state.KnownName, _ bool) bool {
		ch := false
		for _, k := range keys {
			removed, kept := f.Remove(n.Name, k)
			ch = ch || removed > 0
			for _, h := range kept {
				notes = append(notes, fmt.Sprintf("known_hosts still has the old %s key under %q (covers other hosts too): edit it by hand", parseHostPub(k).Label(), h))
			}
		}
		return ch
	})
	return notes, err
}

// knownName asks the ssh client how it knows the host behind r. ok is
// false when there is no client side (--local).
func knownName(ctx context.Context, r remote.Runner) (n state.KnownName, ok bool, err error) {
	c, isClient := r.(hostKeyClient)
	if !isClient {
		return n, false, nil
	}
	ch, err := c.ClientHost(ctx)
	if err != nil {
		return n, true, err
	}
	return state.KnownName{Name: knownhosts.Name(ch.Hostname, ch.Port, ch.Alias), Files: ch.Files, Hash: ch.Hash}, true, nil
}

// fetchHostKeys reads the host keys of every host and folds inventory
// names that reach the same machine into one entry.
func (a *app) fetchHostKeys(ctx context.Context) []*hkHost {
	all := each(a, func(_ int, h string) *hkHost {
		m := &hkHost{host: h}
		if a.platform(h) == remote.RouterOS {
			m.skipped = "RouterOS: host keys are not handled"
			return m
		}
		m.r = a.runner(h)
		if m.keys, m.err = remote.FetchHostKeys(ctx, m.r); errors.Is(m.err, remote.ErrNoSSHD) {
			m.skipped, m.err, m.keys = m.err.Error(), nil, nil
		}
		if m.keys == nil {
			return m
		}
		n, ok, err := knownName(ctx, m.r)
		switch {
		case err != nil:
			m.err = fmt.Errorf("ssh -G: %w", err)
		case ok:
			m.names = []state.KnownName{n}
		}
		return m
	})
	var out []*hkHost
	byBoot := map[string]*hkHost{}
	byKeys := map[string]*hkHost{}
	for _, m := range all {
		if m.keys == nil || m.err != nil {
			out = append(out, m)
			continue
		}
		var pubs []string
		for _, k := range m.keys.Keys {
			pubs = append(pubs, k.Pub)
		}
		sort.Strings(pubs)
		sig := strings.Join(pubs, "\n")
		if first := byBoot[m.keys.Boot+"\n"+sig]; m.keys.Boot != "" && first != nil {
			first.also = append(first.also, m.host)
			first.names = append(first.names, m.names...)
			continue
		}
		byBoot[m.keys.Boot+"\n"+sig] = m
		if first := byKeys[sig]; first != nil && sig != "" {
			m.notes = append(m.notes, "same host keys as "+first.host+" (cloned image? --regenerate gives each host its own)")
		} else {
			byKeys[sig] = m
		}
		out = append(out, m)
	}
	return out
}

func (m *hkHost) title() string {
	if len(m.also) > 0 {
		return m.host + " (also " + strings.Join(m.also, ", ") + ")"
	}
	return m.host
}

// print shows the host keys of one machine, with what the plan does to
// each when withPlan is set.
func (m *hkHost) print(w io.Writer, withPlan bool) {
	switch {
	case m.skipped != "":
		fmt.Fprintf(w, "%s\n  - %s\n\n", m.title(), m.skipped)
		return
	case m.err != nil:
		fmt.Fprintf(w, "%s\n  ✗ %v\n\n", m.title(), m.err)
		return
	}
	fmt.Fprintln(w, m.title())
	change := map[string]remote.HostKeyChange{}
	for _, c := range m.changes {
		change[c.Path] = c
	}
	var files []*knownhosts.File
	for _, n := range m.names {
		for _, p := range n.Files {
			f, err := knownhosts.Load(p)
			if err != nil {
				f = knownhosts.Parse("")
			}
			files = append(files, f)
		}
	}
	trusted := func(name, key string) bool {
		for _, f := range files {
			if f.Has(name, key) {
				return true
			}
		}
		return false
	}
	onHost := map[string]bool{}
	for _, key := range m.keys.Keys {
		onHost[key.Pub] = true
		k := parseHostPub(key.Pub)
		mark, what := " ", ""
		if c, ok := change[key.Path]; ok && withPlan && m.blocked == "" {
			if c.GenType == "" {
				mark, what = "✗", "  retire"
			} else {
				mark, what = "→", "  new "+genLabel(c)+" key"
			}
		}
		var lacking []string
		for _, n := range m.names {
			if !trusted(n.Name, key.Pub) {
				lacking = append(lacking, n.Name)
			}
		}
		known := ""
		switch {
		case len(lacking) == 0:
		case len(lacking) == len(m.names):
			known = "  not in known_hosts"
		default:
			known = "  not in known_hosts for " + strings.Join(lacking, ", ")
		}
		fmt.Fprintf(w, "  %s %-10s %s  %s%s%s\n", mark, k.Label(), k.SHA256(), key.Path, known, what)
	}
	if withPlan && m.blocked == "" {
		for _, c := range m.changes {
			if c.Old == "" {
				fmt.Fprintf(w, "  + %-10s new key at %s\n", genLabel(c), c.Path)
			}
		}
	}
	for _, n := range m.names {
		stale := 0
		for _, f := range files {
			for _, k := range f.Keys(n.Name) {
				if !onHost[k] {
					stale++
				}
			}
		}
		if stale > 0 {
			fmt.Fprintf(w, "  ! known_hosts has %d other key(s) for %s that the host does not have\n", stale, n.Name)
		}
	}
	for _, n := range m.notes {
		fmt.Fprintf(w, "  ! %s\n", n)
	}
	if withPlan && m.blocked != "" {
		fmt.Fprintf(w, "  ! blocked: %s\n", m.blocked)
	}
	fmt.Fprintln(w)
}

func genLabel(c remote.HostKeyChange) string {
	if c.GenBits > 0 {
		return fmt.Sprintf("%s-%d", c.GenType, c.GenBits)
	}
	return c.GenType
}

// verifyHostKeys proves on fresh connections that the host now presents
// the keys in must (each one, where the client can ask for it by type),
// or at least one key of all when must has nothing to ask for.
func (m *hkHost) verifyHostKeys(ctx context.Context, must, all []string) error {
	c, ok := m.r.(hostKeyClient)
	if !ok || len(m.names) == 0 {
		return nil
	}
	name := m.names[0].Name
	asked := false
	for _, k := range must {
		algos := hostKeyAlgos(k)
		if algos == "" {
			continue
		}
		asked = true
		if err := verifyRetry(ctx, c, name+" "+k+"\n", algos); err != nil {
			return fmt.Errorf("the host does not present the %s key: %w", parseHostPub(k).Label(), err)
		}
	}
	if asked {
		return nil
	}
	var sb strings.Builder
	for _, k := range all {
		sb.WriteString(name + " " + k + "\n")
	}
	return verifyRetry(ctx, c, sb.String(), "")
}

// verifyGone checks that the host no longer presents keys it gave up: a
// connection that insists on such a key's type must find no key of that
// type. Types the host still has, and DSA, are not checked.
func (m *hkHost) verifyGone(ctx context.Context, gone, all []string) error {
	c, ok := m.r.(hostKeyClient)
	if !ok || len(m.names) == 0 {
		return nil
	}
	var sb strings.Builder
	still := map[string]bool{}
	for _, k := range all {
		sb.WriteString(m.names[0].Name + " " + k + "\n")
		still[hostKeyAlgos(k)] = true
	}
	for _, k := range gone {
		algos := hostKeyAlgos(k)
		if algos == "" || still[algos] {
			continue
		}
		still[algos] = true // one question per type
		err := c.VerifyHostKey(ctx, sb.String(), algos)
		if err == nil || !strings.Contains(err.Error(), "no matching host key type") {
			return fmt.Errorf("the host still presents its old %s key (sshd did not reload?)", parseHostPub(k).Family())
		}
	}
	return nil
}

// verifyPause is how long to wait before asking again: sshd restarts
// itself on reload and may refuse a connection for a moment.
var verifyPause = time.Second

func verifyRetry(ctx context.Context, c hostKeyClient, knownHosts, algos string) error {
	var err error
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(time.Duration(i) * verifyPause)
		}
		if err = c.VerifyHostKey(ctx, knownHosts, algos); err == nil {
			return nil
		}
	}
	return err
}

// rotate applies the planned changes on one machine and returns a line
// that starts with "ok" when the host has its new keys.
func (m *hkHost) rotate(ctx context.Context, ed *knownEditor, ts string) string {
	if err := remote.StageHostKeys(ctx, m.r, m.changes); err != nil {
		_ = remote.UnstageHostKeys(context.WithoutCancel(ctx), m.r, m.changes)
		return "generating keys failed, nothing changed: " + err.Error()
	}
	j := &state.HostKeyJournal{Host: m.host, Time: ts, Names: m.names}
	var added, dropped []string
	for _, k := range m.keys.Keys {
		j.Before = append(j.Before, k.Pub)
	}
	for _, c := range m.changes {
		j.Keys = append(j.Keys, state.HostKeyEntry{Path: c.Path, Old: c.Old, New: c.New})
		if c.New != "" {
			added = append(added, c.New)
		}
		if c.Old != "" {
			dropped = append(dropped, c.Old)
		}
	}
	after := hostKeysAfter(j.Before, m.changes)
	// From here on undo must not be cut short by Ctrl-C.
	bg := context.WithoutCancel(ctx)
	forget := func() string {
		state.RemoveHostKeyJournal(j)
		if _, err := ed.remove(m.names, added); err != nil {
			return "; known_hosts not cleaned: " + err.Error()
		}
		return ""
	}
	// The client trusts the new keys before the host has them, so no
	// connection ever meets an unknown key.
	if err := ed.add(m.names, added); err != nil {
		_ = remote.UnstageHostKeys(bg, m.r, m.changes)
		return "cannot update known_hosts, nothing changed on the host: " + err.Error() + forget()
	}
	if err := state.SaveHostKeyJournal(j); err != nil {
		_ = remote.UnstageHostKeys(bg, m.r, m.changes)
		return "cannot save journal, nothing changed on the host: " + err.Error() + forget()
	}
	if err := remote.CommitHostKeys(ctx, m.r, m.changes, ts); err != nil {
		_ = remote.UnstageHostKeys(bg, m.r, m.changes)
		if errors.Is(err, remote.ErrHostKeysUntouched) {
			return "nothing changed: " + err.Error() + forget()
		}
		// The script puts the files back itself when sshd -t says no;
		// when it died somewhere else, the backups do.
		if rerr := remote.RestoreHostKeys(bg, m.r, m.changes, ts); rerr != nil {
			return fmt.Sprintf("failed: %v; ROLLBACK FAILED, check the host by hand (known_hosts trusts old and new keys; journal %s): %v", err, ts, rerr)
		}
		return "failed, old keys in place: " + err.Error() + forget()
	}
	err := m.verifyHostKeys(bg, added, after)
	if err == nil {
		err = m.verifyGone(bg, dropped, after)
	}
	if err != nil {
		if rerr := remote.RestoreHostKeys(bg, m.r, m.changes, ts); rerr != nil {
			return fmt.Sprintf("check failed: %v; ROLLBACK FAILED, check the host by hand (known_hosts trusts old and new keys; journal %s): %v", err, ts, rerr)
		}
		return "check failed, rolled back: " + err.Error() + forget()
	}
	notes, err := ed.remove(m.names, dropped)
	res := fmt.Sprintf("ok, %d key(s) changed", len(m.changes))
	if err != nil {
		res += "; old keys not removed from known_hosts: " + err.Error()
	}
	for _, n := range notes {
		res += "\n  ! " + n
	}
	return res
}

// hostKeysRollback undoes a journaled rotation: the old keys go back on
// the host and in known_hosts.
func hostKeysRollback(ctx context.Context, r remote.Runner, j *state.HostKeyJournal, ed *knownEditor) error {
	var changes []remote.HostKeyChange
	var olds, news []string
	for _, e := range j.Keys {
		changes = append(changes, remote.HostKeyChange{Path: e.Path, Old: e.Old, New: e.New})
		if e.Old != "" {
			olds = append(olds, e.Old)
		}
		if e.New != "" {
			news = append(news, e.New)
		}
	}
	bg := context.WithoutCancel(ctx)
	if err := ed.add(j.Names, olds); err != nil {
		return fmt.Errorf("known_hosts: %w", err)
	}
	if err := remote.RestoreHostKeys(ctx, r, changes, j.Time); err != nil {
		if _, kerr := ed.remove(j.Names, olds); kerr != nil {
			return fmt.Errorf("nothing restored: %w (and known_hosts: %v)", err, kerr)
		}
		return fmt.Errorf("nothing restored: %w", err)
	}
	m := &hkHost{host: j.Host, r: r, names: j.Names}
	if err := m.verifyHostKeys(bg, olds, j.Before); err != nil {
		return fmt.Errorf("files restored, but the check failed (known_hosts keeps both old and new keys): %w", err)
	}
	notes, err := ed.remove(j.Names, news)
	for _, n := range notes {
		fmt.Println("! " + n)
	}
	for _, e := range j.Keys {
		if e.Old == "" {
			fmt.Printf("removed %s (created by the rotation)\n", e.Path)
		} else {
			bak, _ := remote.HostKeyBackup(e.Path, j.Time)
			fmt.Printf("restored %s from %s\n", e.Path, bak)
		}
	}
	return err
}

// writeKnownHostsExport saves the current keys of the rotated hosts as
// known_hosts lines, to hand to other people and machines.
func writeKnownHostsExport(ts string, done []*hkHost) (string, error) {
	var sb strings.Builder
	for _, m := range done {
		before := make([]string, 0, len(m.keys.Keys))
		for _, k := range m.keys.Keys {
			before = append(before, k.Pub)
		}
		for _, n := range m.names {
			for _, k := range hostKeysAfter(before, m.changes) {
				sb.WriteString(n.Name + " " + k + "\n")
			}
		}
	}
	if sb.Len() == 0 {
		return "", nil
	}
	p := filepath.Join(state.Dir(), "hostkeys", ts+".known_hosts")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return "", err
	}
	return p, os.WriteFile(p, []byte(sb.String()), 0o600)
}

func cmdHostkeys(ctx context.Context, args []string) (int, error) {
	fs, c := commonFlags("hostkeys", "c", "limit", "group", "j", "local")
	regenerate := fs.Bool("regenerate", false, "plan/apply: also replace every host key that stays with a new one of the same type")
	yes := fs.Bool("yes", false, "apply: do not ask you to type \"rotate\"")
	ts := fs.String("ts", "", "rollback: undo the rotation journaled at `TIMESTAMP` (default: the latest)")
	if err := parse(fs, args); err != nil {
		return 2, err
	}
	sub := "show"
	rest := fs.Args()
	if len(rest) > 0 {
		sub, rest = rest[0], rest[1:]
	}
	switch sub {
	case "show", "plan", "apply":
		if len(rest) > 0 {
			return 2, fmt.Errorf("hostkeys %s takes no arguments (see 'keyreaper help hostkeys')", sub)
		}
	case "rollback":
		if len(rest) != 1 {
			return 2, errors.New("usage: keyreaper hostkeys rollback [--ts TS] <host>")
		}
		return hostkeysRollbackCmd(ctx, c, rest[0], *ts)
	default:
		return 2, fmt.Errorf("unknown hostkeys command %q (see 'keyreaper help hostkeys')", sub)
	}
	c.offline = true // the registry plays no part here
	a, err := newApp(ctx, c, sub == "apply")
	if err != nil {
		return 1, err
	}
	defer a.close()
	if sub == "apply" && a.verifyProblem != nil {
		return 1, fmt.Errorf("the check after the change would fail on every host: %w", a.verifyProblem)
	}
	confirm := func(hosts int) bool {
		if *yes {
			return true
		}
		fmt.Printf("Change host keys on %d hosts? Type 'rotate' to continue: ", hosts)
		var answer string
		fmt.Scanln(&answer)
		return answer == "rotate"
	}
	return a.hostkeys(ctx, sub, *regenerate, time.Now().UTC().Format(remote.BackupTimeFormat), confirm)
}

func (a *app) hostkeys(ctx context.Context, sub string, regenerate bool, ts string, confirm func(hosts int) bool) (int, error) {
	machines := a.fetchHostKeys(ctx)
	hk := a.cfg.Hostkeys
	if sub != "show" && len(hk.Retire)+len(hk.Ensure) == 0 && !regenerate {
		return 1, errors.New("nothing to do: set hostkeys.retire or hostkeys.ensure in the config, or pass --regenerate")
	}
	var nChange, nKeys, nBlocked, nFailed int
	for _, m := range machines {
		if m.err != nil {
			nFailed++
		}
		if m.keys != nil && m.err == nil && sub != "show" {
			m.changes, m.blocked = planHostKeys(hk, m.keys, regenerate)
			switch {
			case m.blocked != "":
				nBlocked++
			case len(m.changes) > 0:
				nChange++
				nKeys += len(m.changes)
			}
		}
		m.print(os.Stdout, sub != "show")
	}
	if sub == "show" {
		if nFailed > 0 {
			return 1, fmt.Errorf("%d hosts could not be read", nFailed)
		}
		return 0, nil
	}
	fmt.Printf("Plan: %d hosts, %d host keys changed. %d blocked, %d unreachable.\n", nChange, nKeys, nBlocked, nFailed)
	if sub == "plan" || nChange == 0 {
		if nFailed+nBlocked > 0 {
			return 3, nil
		}
		return 0, nil
	}
	if !confirm(nChange) {
		return 1, errors.New("aborted")
	}
	ed := newKnownEditor(ts)
	results := make([]string, len(machines))
	sem := make(chan struct{}, max(a.cfg.Inventory.Parallel, 1))
	var wg sync.WaitGroup
	for i, m := range machines {
		if m.blocked != "" || len(m.changes) == 0 {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			results[i] = m.rotate(ctx, ed, ts)
		}()
	}
	wg.Wait()
	bad := 0
	var done []*hkHost
	for i, r := range results {
		if r == "" {
			continue
		}
		fmt.Printf("%s: %s\n", machines[i].host, r)
		if strings.HasPrefix(r, "ok") {
			done = append(done, machines[i])
		} else {
			bad++
		}
	}
	for p, bak := range ed.backups {
		if bak != "" {
			fmt.Printf("known_hosts: %s changed, the copy from before is %s\n", p, bak)
		}
	}
	if p, err := writeKnownHostsExport(ts, done); err != nil {
		fmt.Fprintln(os.Stderr, "warning: cannot write the known_hosts lines for others:", err)
	} else if p != "" {
		fmt.Printf("Current keys of the changed hosts, as known_hosts lines for other people and machines: %s\n", p)
	}
	if bad+nFailed+nBlocked > 0 {
		return 3, fmt.Errorf("%d hosts not changed (%d failed or rolled back, %d blocked, %d unreachable)",
			bad+nFailed+nBlocked, bad, nBlocked, nFailed)
	}
	return 0, nil
}

func hostkeysRollbackCmd(ctx context.Context, c *common, host, ts string) (int, error) {
	j, err := state.LoadHostKeyJournal(host, ts)
	if err != nil {
		return 1, err
	}
	cfg, err := config.Load(config.Resolve(c.cfgPath))
	if err != nil {
		return 1, err
	}
	a := &app{cfg: cfg, local: c.local, hosts: []string{host}}
	if !c.local {
		if a.ctlDir, err = remote.NewControlDir(); err != nil {
			return 1, err
		}
	}
	defer a.close()
	ed := newKnownEditor(time.Now().UTC().Format(remote.BackupTimeFormat))
	if err := hostKeysRollback(ctx, a.runner(host), j, ed); err != nil {
		return 1, err
	}
	return 0, nil
}

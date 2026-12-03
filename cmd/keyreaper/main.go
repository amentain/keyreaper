// keyreaper walks SSH servers, maps every authorized key, and reaps or
// replaces the ones you no longer trust.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/inventory"
	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/report"
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/state"
)

var version = "0.1.0-dev"

const usage = `keyreaper — reaps dead SSH keys, sows new ones

Usage: keyreaper <command> [flags] [args]

Your own key:
  sow                 ~/.ssh/id_rsa or id_dsa found? create an ed25519 key
                      and add the swap to the config

Fleet:
  scan                map every authorized key on every host
  whois <ref>         who owns a key and where it lives (fingerprint, name
                      or .pub file), from the last scan
  plan                show what apply would change (no writes)
  apply               change authorized_keys: backup, login test,
                      automatic rollback
  rollback <host>     restore the files changed by an apply on <host>

Other:
  version             print the version
  help <command>      detailed help for a command (same as <command> -h)

Config: -c FILE, else $KEYREAPER_CONFIG, else ./keyreaper.yaml if it exists,
else ~/.config/keyreaper/config.yml.
Long flags work with one or two dashes: --limit and -limit are the same.
`

type app struct {
	cfg     *config.Config
	reg     *registry.Registry
	rules   *plan.Rules
	hosts   []string
	local   bool
	ctlDir  string
	verifFP string
	mu      sync.Mutex
	runners []remote.Runner
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd, args := os.Args[1], os.Args[2:]
	var code int
	var err error
	switch cmd {
	case "version", "-v", "--version":
		fmt.Println("keyreaper", version)
	case "help", "-h", "--help":
		code, err = cmdHelp(ctx, args)
	default:
		run, ok := commands[cmd]
		if !ok {
			fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
			os.Exit(2)
		}
		code, err = run(ctx, args)
	}
	if errors.Is(err, flag.ErrHelp) {
		os.Exit(0)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "keyreaper:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

// commands maps a command name to its entry point. Each one parses its
// flags first, so "<cmd> -h" prints the help and does nothing else.
var commands = map[string]func(context.Context, []string) (int, error){
	"scan":     func(ctx context.Context, a []string) (int, error) { return 0, cmdScan(ctx, a) },
	"plan":     func(ctx context.Context, a []string) (int, error) { return cmdPlanApply(ctx, a, false) },
	"apply":    func(ctx context.Context, a []string) (int, error) { return cmdPlanApply(ctx, a, true) },
	"rollback": func(ctx context.Context, a []string) (int, error) { return 0, cmdRollback(ctx, a) },
	"whois":    func(ctx context.Context, a []string) (int, error) { return 0, cmdWhois(ctx, a) },
	"sow":      func(ctx context.Context, a []string) (int, error) { return 0, cmdSow(ctx, a) },
}

type common struct {
	cfgPath  string
	limit    string
	parallel int
	offline  bool
	local    bool
}

// commonFlags defines the shared flags a command uses: all of them, or
// only those named.
func commonFlags(name string, only ...string) (*flag.FlagSet, *common) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	c := &common{}
	defs := []struct {
		name string
		def  func()
	}{
		{"c", func() {
			fs.StringVar(&c.cfgPath, "c", "", "config `FILE` (default: $KEYREAPER_CONFIG, else ./keyreaper.yaml if it exists, else ~/.config/keyreaper/config.yml)")
		}},
		{"limit", func() {
			fs.StringVar(&c.limit, "limit", "", "only hosts matching these comma-separated `GLOBS`, e.g. 'web-*,lb-01'")
		}},
		{"j", func() {
			fs.IntVar(&c.parallel, "j", 0, "talk to `N` hosts at once (default: inventory.parallel, else 8)")
		}},
		{"offline", func() {
			fs.BoolVar(&c.offline, "offline", false, "do not fetch keys from GitHub/GitLab for the registry")
		}},
		{"local", func() {
			fs.BoolVar(&c.local, "local", false, "work on this machine instead of the inventory (testing)")
		}},
	}
	for _, d := range defs {
		if len(only) == 0 || slices.Contains(only, d.name) {
			d.def()
		}
	}
	return fs, c
}

// parse lets flags appear after positional arguments too.
func parse(fs *flag.FlagSet, args []string) error {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			pos = append(pos, a)
			continue
		}
		flags = append(flags, a)
		name := strings.TrimLeft(a, "-")
		if strings.Contains(name, "=") {
			continue
		}
		if f := fs.Lookup(name); f != nil {
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
		}
	}
	fs.SetOutput(io.Discard) // errors are reported by main, help by printHelp
	fs.Usage = func() {}
	err := fs.Parse(append(flags, pos...))
	if errors.Is(err, flag.ErrHelp) {
		printHelp(os.Stdout, fs)
		return err
	}
	if err != nil {
		return fmt.Errorf("%w (see 'keyreaper help %s')", err, fs.Name())
	}
	return nil
}

func newApp(ctx context.Context, c *common, needVerify bool) (*app, error) {
	cfg, err := config.Load(config.Resolve(c.cfgPath))
	if err != nil {
		return nil, err
	}
	if c.parallel > 0 {
		cfg.Inventory.Parallel = c.parallel
	}
	reg, warns := registry.Build(ctx, cfg, registry.BuildOptions{Fetch: !c.offline})
	for _, w := range warns {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	rules, err := plan.Compile(cfg, reg)
	if err != nil {
		return nil, err
	}
	a := &app{cfg: cfg, reg: reg, rules: rules, local: c.local}
	if c.local {
		a.hosts = []string{"local"}
	} else {
		hosts, err := inventory.Load(cfg.Inventory)
		if err != nil {
			return nil, err
		}
		if c.limit != "" {
			hosts = inventory.Filter(hosts, strings.Split(c.limit, ","))
		}
		if len(hosts) == 0 {
			return nil, errors.New("no hosts (check inventory.sources and --limit)")
		}
		a.hosts = hosts
		if a.ctlDir, err = remote.NewControlDir(); err != nil {
			return nil, err
		}
	}
	if needVerify && cfg.Inventory.VerifyIdentity != "" {
		data, err := os.ReadFile(cfg.Inventory.VerifyIdentity + ".pub")
		if err != nil {
			return nil, fmt.Errorf("lockout guard needs the public half of verify_identity: %w", err)
		}
		k, err := sshkey.ParseAuthorizedKey(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, fmt.Errorf("%s.pub: %w", cfg.Inventory.VerifyIdentity, err)
		}
		a.verifFP = k.SHA256()
	}
	return a, nil
}

func (a *app) runner(host string) remote.Runner {
	var r remote.Runner
	if a.local {
		r = remote.Local{}
	} else {
		inv := a.cfg.Inventory
		r = &remote.SSH{Dest: host, User: inv.User, Identity: inv.Identity, VerifyIdentity: inv.VerifyIdentity,
			Sudo: inv.Sudo, ExtraOpts: inv.SSHOptions, ControlDir: a.ctlDir}
	}
	a.mu.Lock()
	a.runners = append(a.runners, r)
	a.mu.Unlock()
	return r
}

func (a *app) close() {
	for _, r := range a.runners {
		r.Close()
	}
	if a.ctlDir != "" {
		os.RemoveAll(a.ctlDir)
	}
}

// each runs fn for every host with bounded parallelism, results in order.
func each[T any](a *app, fn func(i int, host string) T) []T {
	out := make([]T, len(a.hosts))
	sem := make(chan struct{}, a.cfg.Inventory.Parallel)
	var wg sync.WaitGroup
	for i, h := range a.hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			out[i] = fn(i, h)
		}()
	}
	wg.Wait()
	return out
}

type fetched struct {
	host string
	r    remote.Runner
	data *remote.HostData
	err  error
}

func (a *app) fetchAll(ctx context.Context) []fetched {
	return each(a, func(_ int, h string) fetched {
		r := a.runner(h)
		d, err := remote.Fetch(ctx, r)
		return fetched{host: h, r: r, data: d, err: err}
	})
}

func hostNotes(d *remote.HostData) []string {
	var n []string
	if d.AKC != "" {
		n = append(n, "AuthorizedKeysCommand "+d.AKC+" is set: more keys may be accepted than the files show")
	}
	if d.AKFSource == "default" {
		n = append(n, "could not run `sshd -T` (not root, or no sshd in PATH), assumed default AuthorizedKeysFile")
	}
	for _, f := range d.Files {
		if f.Immutable() {
			n = append(n, fmt.Sprintf("%s has flags %s: will not be modified", f.Path, f.Flags))
		}
	}
	return n
}

// ---------------------------------------------------------------- scan

func cmdScan(ctx context.Context, args []string) error {
	fs, c := commonFlags("scan")
	jsonOut := fs.Bool("json", false, "print hosts and the key map as JSON instead of a table")
	if err := parse(fs, args); err != nil {
		return err
	}
	a, err := newApp(ctx, c, false)
	if err != nil {
		return err
	}
	defer a.close()
	snap := &state.Snapshot{Time: time.Now().UTC().Format(time.RFC3339)}
	failed := 0
	for _, f := range a.fetchAll(ctx) {
		hr := state.HostRecord{Host: f.host}
		if f.err != nil {
			hr.Error = f.err.Error()
			failed++
			snap.Hosts = append(snap.Hosts, hr)
			continue
		}
		hr.OS, hr.AKC, hr.Files, hr.Warnings = f.data.OS, f.data.AKC, len(f.data.Files), hostNotes(f.data)
		for _, file := range f.data.Files {
			for i, raw := range sshkey.SplitLines(file.Content) {
				l := sshkey.ParseLine(raw)
				if l.Err != nil {
					hr.Warnings = append(hr.Warnings, fmt.Sprintf("%s:%d: %v", file.Path, i+1, l.Err))
				}
				if l.Key == nil {
					continue
				}
				snap.Keys = append(snap.Keys, state.KeyRecord{
					Host: f.host, User: file.User, Path: file.Path, Line: i + 1,
					FP: l.Key.SHA256(), MD5: l.Key.MD5(), Label: l.Key.Label(), Key: l.Key.Marshal(),
					Comment: l.Key.Comment, Options: l.OptionNames(),
				})
			}
		}
		snap.Hosts = append(snap.Hosts, hr)
	}
	p, err := state.SaveSnapshot(snap)
	if err != nil {
		fmt.Fprintln(os.Stderr, "warning: could not save snapshot:", err)
	}
	rows := report.Aggregate(snap, a.rules, a.reg)
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{"time": snap.Time, "hosts": snap.Hosts, "keys": rows})
	}
	report.PrintTable(os.Stdout, rows)
	fmt.Println()
	for _, h := range snap.Hosts {
		if h.Error != "" {
			fmt.Printf("✗ %s: %s\n", h.Host, h.Error)
		}
		for _, w := range h.Warnings {
			fmt.Printf("! %s: %s\n", h.Host, w)
		}
	}
	fmt.Printf("%d hosts scanned (%d failed), %d distinct keys, %d occurrences. Snapshot: %s\n",
		len(snap.Hosts), failed, len(rows), len(snap.Keys), p)
	if failed > 0 {
		return fmt.Errorf("%d hosts failed", failed)
	}
	return nil
}

// ---------------------------------------------------------------- plan/apply

type filePlan struct {
	file remote.File
	plan plan.FilePlan
}

type hostPlan struct {
	fetched
	files   []filePlan // only files that change
	notes   []string
	blocked string
}

func (h hostPlan) changes() bool { return len(h.files) > 0 }

func (a *app) planHost(f fetched) hostPlan {
	hp := hostPlan{fetched: f}
	if f.err != nil {
		return hp
	}
	hp.notes = hostNotes(f.data)
	var all []filePlan
	for _, file := range f.data.Files {
		p := a.rules.File(file.Content)
		for _, w := range p.Warnings {
			hp.notes = append(hp.notes, file.Path+": "+w)
		}
		fp := filePlan{file: file, plan: p}
		all = append(all, fp)
		if p.Changed() {
			hp.files = append(hp.files, fp)
			if file.Immutable() {
				hp.blocked = fmt.Sprintf("%s is immutable (flags %s); clear the flag yourself if you really mean it", file.Path, file.Flags)
			}
		}
	}
	if hp.blocked == "" && hp.changes() {
		hp.blocked, hp.notes = a.lockoutGuard(f.data, all, hp.notes)
	}
	return hp
}

// lockoutGuard refuses changes that remove the key keyreaper itself will
// need to log in with afterwards.
func (a *app) lockoutGuard(d *remote.HostData, files []filePlan, notes []string) (string, []string) {
	if a.local {
		return "", notes
	}
	if a.verifFP == "" {
		return "", append(notes, "no identity configured: lockout guard relies on the post-change login test only")
	}
	before, after := false, false
	for _, f := range files {
		if f.file.User != d.LoginUser {
			continue
		}
		before = before || f.plan.OldContainsFP(a.verifFP)
		after = after || f.plan.ContainsFP(a.verifFP)
	}
	switch {
	case before && !after:
		return fmt.Sprintf("this would remove %s (verify_identity) from %s's authorized keys and lock keyreaper out; "+
			"set inventory.verify_identity to the key that replaces it", a.verifFP, d.LoginUser), notes
	case !before && !after:
		return "", append(notes, fmt.Sprintf("verify_identity %s is not in %s's authorized_keys (certificate? AuthorizedKeysCommand?): "+
			"relying on the post-change login test", a.verifFP, d.LoginUser))
	}
	return "", notes
}

func printPlan(hp hostPlan) {
	if hp.err != nil {
		fmt.Printf("✗ %s: %s\n\n", hp.host, hp.err)
		return
	}
	if !hp.changes() && len(hp.notes) == 0 {
		return
	}
	fmt.Printf("== %s (%s, login %s)\n", hp.host, hp.data.OS, hp.data.LoginUser)
	for _, f := range hp.files {
		fmt.Printf("  %s [%s]\n", f.file.Path, f.file.User)
		for _, c := range f.plan.Changes {
			mark := map[plan.Action]string{plan.Replace: "-", plan.Add: "+", plan.Reap: "✗", plan.Protected: "!"}[c.Action]
			fmt.Printf("    %s %-12s %s  %-20s %s\n", mark, c.Label, c.FP, c.Name, c.Detail)
		}
	}
	for _, n := range hp.notes {
		fmt.Printf("  ! %s\n", n)
	}
	if hp.blocked != "" {
		fmt.Printf("  BLOCKED: %s\n", hp.blocked)
	}
	fmt.Println()
}

func cmdPlanApply(ctx context.Context, args []string, apply bool) (int, error) {
	name := "plan"
	if apply {
		name = "apply"
	}
	fs, c := commonFlags(name)
	yes := new(bool)
	if apply {
		yes = fs.Bool("yes", false, "apply without asking you to type \"reap\"")
	}
	if err := parse(fs, args); err != nil {
		return 2, err
	}
	a, err := newApp(ctx, c, true)
	if err != nil {
		return 1, err
	}
	defer a.close()
	fetchedHosts := a.fetchAll(ctx)
	var plans []hostPlan
	var nHosts, nFiles, nRemoved, nAdded, nBlocked, nFailed int
	for _, f := range fetchedHosts {
		hp := a.planHost(f)
		printPlan(hp)
		plans = append(plans, hp)
		switch {
		case hp.err != nil:
			nFailed++
		case hp.blocked != "":
			nBlocked++
		case hp.changes():
			nHosts++
			nFiles += len(hp.files)
			for _, fp := range hp.files {
				for _, ch := range fp.plan.Changes {
					switch ch.Action {
					case plan.Reap, plan.Replace:
						nRemoved++
					case plan.Add:
						nAdded++
					}
				}
			}
		}
	}
	fmt.Printf("Plan: %d hosts, %d files, %d keys removed, %d added. %d blocked, %d unreachable.\n",
		nHosts, nFiles, nRemoved, nAdded, nBlocked, nFailed)
	if !apply || nHosts == 0 {
		if nFailed+nBlocked > 0 {
			return 3, nil
		}
		return 0, nil
	}
	if !*yes {
		fmt.Printf("Apply to %d hosts? Type 'reap' to continue: ", nHosts)
		var answer string
		fmt.Scanln(&answer)
		if answer != "reap" {
			return 1, errors.New("aborted")
		}
	}
	ts := time.Now().UTC().Format("20060102T150405Z")
	idx := map[string]hostPlan{}
	for _, hp := range plans {
		idx[hp.host] = hp
	}
	results := each(a, func(_ int, h string) string {
		hp := idx[h]
		if hp.err != nil || hp.blocked != "" || !hp.changes() {
			return ""
		}
		return a.applyHost(ctx, hp, ts)
	})
	bad := 0
	for i, r := range results {
		if r == "" {
			continue
		}
		fmt.Printf("%s: %s\n", a.hosts[i], r)
		if !strings.HasPrefix(r, "ok") {
			bad++
		}
	}
	if bad+nFailed+nBlocked > 0 {
		return 3, fmt.Errorf("%d hosts not changed (%d failed or rolled back, %d blocked, %d unreachable)",
			bad+nFailed+nBlocked, bad, nBlocked, nFailed)
	}
	return 0, nil
}

func (a *app) applyHost(ctx context.Context, hp hostPlan, ts string) string {
	j := &state.Journal{Host: hp.host, Time: ts}
	undo := func() string {
		var errs []string
		for i := len(j.Files) - 1; i >= 0; i-- {
			e := j.Files[i]
			if err := remote.Restore(context.WithoutCancel(ctx), hp.r, e.Path, e.Backup); err != nil {
				errs = append(errs, e.Path+": "+err.Error())
			}
		}
		if len(errs) > 0 {
			return "ROLLBACK FAILED, fix by hand: " + strings.Join(errs, "; ")
		}
		return "rolled back"
	}
	for _, f := range hp.files {
		bak, err := remote.WriteFile(ctx, hp.r, f.file, f.plan.New, ts)
		if err != nil {
			return fmt.Sprintf("write %s failed: %v; %s", f.file.Path, err, undo())
		}
		j.Files = append(j.Files, state.JournalEntry{Path: f.file.Path, Backup: bak})
		if err := state.SaveJournal(j); err != nil {
			return fmt.Sprintf("cannot save journal: %v; %s", err, undo())
		}
	}
	if err := hp.r.VerifyFresh(ctx); err != nil {
		return fmt.Sprintf("login test failed (%v); %s", err, undo())
	}
	return fmt.Sprintf("ok, %d files changed, backups *.keyreaper.%s", len(j.Files), ts)
}

// ---------------------------------------------------------------- rollback

func cmdRollback(ctx context.Context, args []string) error {
	fs, c := commonFlags("rollback", "c", "local")
	ts := fs.String("ts", "", "restore the apply journaled at `TIMESTAMP`, e.g. 20261203T101500Z (default: the latest)")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: keyreaper rollback [--ts TS] <host>")
	}
	host := fs.Arg(0)
	j, err := state.LoadJournal(host, *ts)
	if err != nil {
		return err
	}
	cfg, err := config.Load(config.Resolve(c.cfgPath))
	if err != nil {
		return err
	}
	a := &app{cfg: cfg, local: c.local, hosts: []string{host}}
	if !c.local {
		if a.ctlDir, err = remote.NewControlDir(); err != nil {
			return err
		}
	}
	defer a.close()
	r := a.runner(host)
	for i := len(j.Files) - 1; i >= 0; i-- {
		e := j.Files[i]
		if err := remote.Restore(ctx, r, e.Path, e.Backup); err != nil {
			return fmt.Errorf("%s: %w", e.Path, err)
		}
		fmt.Printf("restored %s from %s\n", e.Path, e.Backup)
	}
	return nil
}

// ---------------------------------------------------------------- whois

func cmdWhois(ctx context.Context, args []string) error {
	fs, c := commonFlags("whois", "c", "offline")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: keyreaper whois <fingerprint | name | file.pub>")
	}
	ref := fs.Arg(0)
	cfg, err := config.Load(config.Resolve(c.cfgPath))
	if err != nil {
		return err
	}
	reg, _ := registry.Build(ctx, cfg, registry.BuildOptions{Fetch: !c.offline})
	rules, err := plan.Compile(cfg, reg)
	if err != nil {
		return err
	}
	snap, err := state.LoadSnapshot()
	if err != nil {
		return err
	}
	want := map[string]bool{}
	if data, err := os.ReadFile(ref); err == nil {
		k, err := sshkey.ParseAuthorizedKey(strings.TrimSpace(string(data)))
		if err != nil {
			return fmt.Errorf("%s: %w", ref, err)
		}
		want[k.SHA256()] = true
	} else if fps, err := reg.Resolve(ref); err == nil {
		for _, f := range fps {
			want[f] = true
		}
	} else {
		return err
	}
	for _, k := range snap.Keys {
		if want[k.MD5] {
			want[k.FP] = true
		}
	}
	found := false
	for _, row := range report.Aggregate(snap, rules, reg) {
		if !want[row.FP] {
			continue
		}
		found = true
		fmt.Printf("%s  %s\n  name:   %s\n", row.FP, row.Label, row.DisplayName())
		if row.Source != "" {
			fmt.Printf("  source: %s\n", row.Source)
		}
		fmt.Printf("  status: %s %s\n  found on %d hosts (scan %s):\n", row.Status, row.Detail, len(row.Hosts), snap.Time)
		for _, k := range snap.Keys {
			if k.FP == row.FP {
				opts := ""
				if len(k.Options) > 0 {
					opts = " [" + strings.Join(k.Options, ",") + "]"
				}
				fmt.Printf("    %-24s %-10s %s:%d%s\n", k.Host, k.User, k.Path, k.Line, opts)
			}
		}
	}
	if !found {
		fmt.Printf("%s: not seen in the last scan (%s)\n", ref, snap.Time)
	}
	return nil
}

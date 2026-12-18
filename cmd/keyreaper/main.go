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
	"github.com/amentain/keyreaper/internal/localkeys"
	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/report"
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/state"
)

// version is set from the tag in release builds (-ldflags "-X main.version=...").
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
  check               for cron and CI: say nothing and exit 0 unless a key
                      is due for a change or nobody knows whose it is
  apply               change authorized_keys: backup, login test,
                      automatic rollback
  rollback <host>     restore the files changed by an apply on <host>
  prune               remove old authorized_keys backups that apply left
                      on the hosts

Other:
  update              replace this binary with the latest release from
                      GitHub (--check: only say whether there is one)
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
	dial    func(host string) remote.Runner // tests: replaces ssh
	// logins: also read the sshd logs of every host (last login per key).
	logins bool
	// verifyProblem: the login test could not use verify_identity
	// (passphrase, not in ssh-agent). apply refuses, plan warns.
	verifyProblem error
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
	"check":    cmdCheck,
	"apply":    func(ctx context.Context, a []string) (int, error) { return cmdPlanApply(ctx, a, true) },
	"rollback": func(ctx context.Context, a []string) (int, error) { return 0, cmdRollback(ctx, a) },
	"prune":    cmdPrune,
	"whois":    func(ctx context.Context, a []string) (int, error) { return 0, cmdWhois(ctx, a) },
	"sow":      func(ctx context.Context, a []string) (int, error) { return 0, cmdSow(ctx, a) },
	"update":   func(ctx context.Context, a []string) (int, error) { return 0, cmdUpdate(ctx, a) },
}

type common struct {
	cfgPath  string
	limit    string
	group    string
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
		{"group", func() {
			fs.StringVar(&c.group, "group", "", "only hosts of these comma-separated inventory.groups `NAMES` (with --limit: hosts in both)")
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
	if rules.HasAllowlist() {
		// A registry with holes makes known keys look unknown, and the
		// allowlist would reap them.
		switch {
		case c.offline && len(cfg.Registry.GitHub)+len(cfg.Registry.GitLab) > 0:
			rules.DisableAllowlist("--offline leaves the GitHub/GitLab keys out of the registry")
		case len(warns) > 0:
			rules.DisableAllowlist("the registry could not be built in full (see the warnings)")
		}
	}
	a := &app{cfg: cfg, reg: reg, rules: rules, local: c.local}
	if c.local {
		a.hosts = []string{"local"}
	} else {
		hosts, err := inventory.Load(cfg.Inventory)
		if err != nil {
			return nil, err
		}
		for _, w := range inventory.CheckGroups(hosts, cfg.Inventory.Groups) {
			fmt.Fprintln(os.Stderr, "warning:", w)
		}
		if c.limit != "" {
			hosts = inventory.Filter(hosts, strings.Split(c.limit, ","))
		}
		if c.group != "" {
			pats, err := inventory.GroupPatterns(cfg.Inventory.Groups, strings.Split(c.group, ","))
			if err != nil {
				return nil, err
			}
			hosts = inventory.Filter(hosts, pats)
		}
		if len(hosts) == 0 {
			return nil, errors.New("no hosts (check inventory.sources, --limit and --group)")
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
		if !c.local {
			a.verifyProblem = localkeys.Usable(ctx, cfg.Inventory.VerifyIdentity, k)
		}
	}
	return a, nil
}

func (a *app) runner(host string) remote.Runner {
	var r remote.Runner
	if a.dial != nil {
		r = a.dial(host)
	} else if a.local {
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
	// logins is set when a.logins asked for it; never nil then, but not
	// Usable() where the host has no sshd logs keyreaper can read.
	logins *remote.Logins
}

func (a *app) fetchAll(ctx context.Context) []fetched {
	return each(a, func(_ int, h string) fetched {
		r := a.runner(h)
		d, err := remote.Fetch(ctx, r, a.platform(h))
		f := fetched{host: h, r: r, data: d, err: err}
		if err == nil && a.logins {
			f.logins = fetchLogins(ctx, r, d)
		}
		return f
	})
}

// platform is what the config says the host is; "" means find out.
func (a *app) platform(host string) string {
	if a.local {
		return remote.POSIX
	}
	if ros := a.cfg.Inventory.RouterOS; len(ros) > 0 && len(inventory.Filter([]string{host}, ros)) > 0 {
		return remote.RouterOS
	}
	return ""
}

func hostNotes(d *remote.HostData) []string {
	var n []string
	if d.AKFSource == "dropbear" {
		n = append(n, "dropbear, not OpenSSH: read ~/.ssh/authorized_keys and /etc/dropbear/authorized_keys")
	}
	if d.Platform == remote.RouterOS {
		blind := 0
		for _, k := range d.ROSKeys {
			if !k.Key().Known() {
				blind++
			}
		}
		for _, k := range d.ROSKeys {
			if k.About != "" {
				n = append(n, fmt.Sprintf("%s's %s key %s: RouterOS says %q", k.User, k.Key().Label(), k.Key().SHA256(), k.About))
			}
		}
		if blind > 0 {
			n = append(n, fmt.Sprintf("%s does not report key fingerprints: %d keys cannot be identified "+
				"(only type rules see them, and keyreaper will not remove them); RouterOS 7 does", d.OS, blind))
		}
	}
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
	a.logins = true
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
		if f.logins.Usable() {
			hr.Logs, hr.LogDays = f.logins.Source, f.logins.Days()
		} else if f.data.Platform != remote.RouterOS {
			hr.Warnings = append(hr.Warnings, "no last login: "+f.logins.Problem)
		}
		for _, file := range f.data.Files {
			for i, raw := range sshkey.SplitLines(file.Content) {
				l := sshkey.ParseLine(raw)
				if l.Err != nil {
					hr.Warnings = append(hr.Warnings, fmt.Sprintf("%s:%d: %v", file.Path, i+1, l.Err))
				}
				if l.Key == nil {
					continue
				}
				kr := state.KeyRecord{
					Host: f.host, User: file.User, Path: file.Path, Line: i + 1,
					FP: l.Key.SHA256(), MD5: l.Key.MD5(), Label: l.Key.Label(), Key: l.Key.Marshal(),
					Comment: l.Key.Comment, Options: l.OptionNames(),
				}
				kr.LastLogin, kr.Idle = lastLogin(f.logins, file, l.Key)
				snap.Keys = append(snap.Keys, kr)
			}
		}
		for i, k := range f.data.ROSKeys {
			pk := k.Key()
			if !pk.Known() {
				continue // reported in the host notes
			}
			snap.Keys = append(snap.Keys, state.KeyRecord{
				Host: f.host, User: k.User, Path: remote.ROSKeysPath, Line: i + 1,
				FP: pk.SHA256(), MD5: pk.MD5(), Label: pk.Label(), Key: pk.Marshal(),
				Wire: pk.Type, Bits: pk.Bits, Comment: k.Owner,
			})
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
	if why := a.rules.AllowlistOff(); why != "" {
		fmt.Printf("! allowlist not enforced: %s\n", why)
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

// rosPlan is the plan for one RouterOS user's /user ssh-keys.
type rosPlan struct {
	user string
	keys []remote.ROSKey
	plan plan.SetPlan
}

type hostPlan struct {
	fetched
	files   []filePlan // only files that change
	ros     []rosPlan  // only RouterOS users whose keys change
	notes   []string
	blocked string
	// unknown: keys that stay although nobody named them, per store.
	unknown []unknownKeys
	// kept: files that do not change but hold a CA key that a rule
	// matched and keyreaper will not remove.
	kept []filePlan
}

func (h hostPlan) changes() bool { return len(h.files)+len(h.ros) > 0 }

// stores is the number of files and RouterOS key sets that change.
func (h hostPlan) stores() int { return len(h.files) + len(h.ros) }

func (h hostPlan) allChanges() []plan.Change {
	var c []plan.Change
	for _, f := range h.files {
		c = append(c, f.plan.Changes...)
	}
	for _, r := range h.ros {
		c = append(c, r.plan.Changes...)
	}
	return c
}

func (a *app) planHost(f fetched) hostPlan {
	hp := hostPlan{fetched: f}
	if f.err != nil {
		return hp
	}
	hp.notes = hostNotes(f.data)
	var all []filePlan
	for _, file := range f.data.Files {
		p := a.rules.FileIn(file.Content, a.env(f, file))
		for _, w := range p.Warnings {
			hp.notes = append(hp.notes, file.Path+": "+w)
		}
		if len(p.Unknown) > 0 {
			hp.unknown = append(hp.unknown, unknownKeys{file.Path, file.User, p.Unknown})
		}
		if n := a.tooFresh(f.logins, file); n != "" {
			hp.notes = append(hp.notes, n)
		}
		all = append(all, filePlan{file: file, plan: p})
	}
	var grants []plan.Grant
	for _, g := range a.rules.Grants(f.host) {
		if g.Expired(timeNow()) {
			hp.notes = append(hp.notes, fmt.Sprintf("grant %s expired (%s): its keys are not added any more; drop the rule", g.Rule, g.Expires))
			continue
		}
		grants = append(grants, g)
	}
	if f.data.Platform != remote.RouterOS {
		all = a.planGrants(&hp, grants, all)
	}
	for _, fp := range all {
		if fp.plan.Changed() {
			hp.files = append(hp.files, fp)
			if fp.file.Immutable() {
				hp.blocked = fmt.Sprintf("%s is immutable (flags %s); clear the flag yourself if you really mean it", fp.file.Path, fp.file.Flags)
			}
		} else if len(fp.plan.Changes) > 0 {
			hp.kept = append(hp.kept, fp)
		}
	}
	allROS := a.planROS(&hp, grants)
	if hp.blocked == "" && hp.changes() {
		hp.blocked, hp.notes = a.lockoutGuard(f.data, all, allROS, hp.notes)
	}
	return hp
}

// timeNow is the clock grant expiry is checked against.
var timeNow = time.Now

// grantUsers is who a grant gives keys to on a host.
func grantUsers(g plan.Grant, d *remote.HostData) []string {
	if len(g.Users) > 0 {
		return g.Users
	}
	return []string{d.LoginUser}
}

// planGrants adds the keys of the host's grant rules to the file plans:
// a key goes to the user's first authorized_keys file unless one of the
// user's files already has it. A user with no file at all gets a new one
// where sshd looks first. dropbear knows no expiry-time: a grant that
// expires blocks such a host instead of granting for good.
func (a *app) planGrants(hp *hostPlan, grants []plan.Grant, all []filePlan) []filePlan {
	for _, g := range grants {
		if g.Expiring && hp.data.AKFSource == "dropbear" {
			if hp.blocked == "" {
				hp.blocked = fmt.Sprintf("grant %s expires (%s), which dropbear cannot do", g.Rule, grantExpiry(g))
			}
			continue
		}
		for _, u := range grantUsers(g, hp.data) {
			target := slices.IndexFunc(all, func(f filePlan) bool { return f.file.User == u })
			if target < 0 {
				i := slices.IndexFunc(hp.data.NoFile, func(f remote.File) bool { return f.User == u })
				if i < 0 {
					hp.notes = append(hp.notes, fmt.Sprintf("grant %s: no user %s here (or no home directory), skipped", g.Rule, u))
					continue
				}
				all = append(all, filePlan{file: hp.data.NoFile[i]})
				target = len(all) - 1
			}
			for i, k := range g.Keys {
				has := slices.ContainsFunc(all, func(f filePlan) bool { return f.file.User == u && f.plan.ContainsFP(k.SHA256()) })
				if !has {
					a.rules.GrantFile(&all[target].plan, g, i)
				} else if g.Expiring && slices.ContainsFunc(all, func(f filePlan) bool { return f.file.User == u && f.plan.Permanent(k.SHA256()) }) {
					hp.notes = append(hp.notes, fmt.Sprintf("grant %s expires (%s), but %s already has key %s without an expiry time: left as it is, it will not expire",
						g.Rule, grantExpiry(g), u, k.Label()))
				}
			}
		}
	}
	return all
}

// grantExpiry is how messages name when a grant expires.
func grantExpiry(g plan.Grant) string {
	if g.Expires != "" {
		return g.Expires
	}
	return "expiry-time in options"
}

// planROS plans every RouterOS user's keys, grants included, fills hp.ros
// with those that change and returns all of them (for the lockout guard).
func (a *app) planROS(hp *hostPlan, grants []plan.Grant) []rosPlan {
	var users []string
	byUser := map[string][]remote.ROSKey{}
	for _, k := range hp.data.ROSKeys {
		if _, ok := byUser[k.User]; !ok {
			users = append(users, k.User)
		}
		byUser[k.User] = append(byUser[k.User], k)
	}
	pubs := func(keys []remote.ROSKey) []*sshkey.Key {
		pks := make([]*sshkey.Key, len(keys))
		for i, k := range keys {
			pks[i] = k.Key()
		}
		return pks
	}
	var all []rosPlan
	for _, u := range users {
		rp := rosPlan{user: u, keys: byUser[u]}
		rp.plan = a.rules.SetIn(pubs(rp.keys), plan.Env{Strict: a.rules.Strict(hp.host)})
		if len(rp.plan.Unknown) > 0 {
			hp.unknown = append(hp.unknown, unknownKeys{remote.ROSKeysPath, u, rp.plan.Unknown})
		}
		all = append(all, rp)
	}
	if hp.data.Platform == remote.RouterOS {
		for _, g := range grants {
			if g.Options != "" {
				if hp.blocked == "" && g.Expires != "" {
					hp.blocked = fmt.Sprintf("grant %s expires (%s), which RouterOS cannot do", g.Rule, g.Expires)
				}
				if hp.blocked == "" {
					hp.blocked = fmt.Sprintf("grant %s restricts its keys with options (%s), which RouterOS cannot do", g.Rule, g.Options)
				}
				continue
			}
			for _, u := range grantUsers(g, hp.data) {
				t := slices.IndexFunc(all, func(r rosPlan) bool { return r.user == u })
				if t < 0 {
					// No keys yet; if the user does not exist, the device
					// refuses the key and the host is rolled back.
					all = append(all, rosPlan{user: u})
					t = len(all) - 1
				}
				for i, k := range g.Keys {
					if !all[t].plan.Keeps(pubs(all[t].keys), k.SHA256()) {
						a.rules.GrantSet(&all[t].plan, g, i)
					}
				}
			}
		}
	}
	for _, rp := range all {
		u := rp.user
		pks := pubs(rp.keys)
		if !rp.plan.Changed() {
			continue
		}
		hp.ros = append(hp.ros, rp)
		for _, i := range rp.plan.Remove {
			if !pks[i].Known() && hp.blocked == "" {
				hp.blocked = fmt.Sprintf("a type rule matches %s's %s key, but %s does not tell which key it is, "+
					"so it could not be put back; remove it by hand or upgrade to RouterOS 7", u, pks[i].Label(), hp.data.OS)
			}
		}
		if len(rp.plan.Remove) == len(rp.keys) && len(rp.plan.Add) == 0 {
			hp.notes = append(hp.notes, fmt.Sprintf("%s keeps no keys: RouterOS then accepts %s's password again", u, u))
		}
	}
	return all
}

// lockoutGuard refuses changes that remove the key keyreaper itself will
// need to log in with afterwards.
func (a *app) lockoutGuard(d *remote.HostData, files []filePlan, ros []rosPlan, notes []string) (string, []string) {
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
	for _, r := range ros {
		if r.user != d.LoginUser {
			continue
		}
		for i, k := range r.keys {
			if k.Key().SHA256() == a.verifFP {
				before = true
				after = after || !slices.Contains(r.plan.Remove, i)
			}
		}
		after = after || slices.Contains(r.plan.AddFPs, a.verifFP)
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
	printChanges := func(where, user string, changes []plan.Change) {
		fmt.Printf("  %s [%s]\n", where, user)
		for _, c := range changes {
			mark := map[plan.Action]string{plan.Replace: "-", plan.Add: "+", plan.Reap: "✗", plan.Protected: "!"}[c.Action]
			fp := c.FP
			if fp == "" {
				fp = "(fingerprint unknown)"
			}
			fmt.Printf("    %s %-12s %s  %-20s %s\n", mark, c.Label, fp, c.Name, c.Detail)
		}
	}
	for _, f := range hp.files {
		where := f.file.Path
		if f.file.Missing {
			where += " (new file)"
		}
		printChanges(where, f.file.User, f.plan.Changes)
	}
	for _, r := range hp.ros {
		printChanges(remote.ROSKeysPath, r.user, r.plan.Changes)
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
	yes, yesAllow, jsonOut := new(bool), new(bool), new(bool)
	if apply {
		yes = fs.Bool("yes", false, "apply without asking you to type \"reap\"")
		yesAllow = fs.Bool("yes-allowlist", false, "remove the keys the allowlist does not have without asking you to type \"allowlist\"")
	} else {
		jsonOut = fs.Bool("json", false, "print the plan as JSON instead of text")
	}
	if err := parse(fs, args); err != nil {
		return 2, err
	}
	a, err := newApp(ctx, c, true)
	if err != nil {
		return 1, err
	}
	defer a.close()
	a.logins = a.rules.MaxUnusedDays() > 0
	if a.verifyProblem != nil {
		if apply {
			return 1, fmt.Errorf("login test would fail on every host: %w", a.verifyProblem)
		}
		if !*jsonOut {
			fmt.Printf("! verify_identity: %v\n\n", a.verifyProblem)
		}
	}
	fetchedHosts := a.fetchAll(ctx)
	var plans []hostPlan
	var nHosts, nFiles, nRemoved, nAdded, nBlocked, nFailed, nAllowKeys, nAllowHosts int
	for _, f := range fetchedHosts {
		hp := a.planHost(f)
		if !*jsonOut {
			printPlan(hp)
		}
		plans = append(plans, hp)
		switch {
		case hp.err != nil:
			nFailed++
		case hp.blocked != "":
			nBlocked++
		case hp.changes():
			nHosts++
			nFiles += hp.stores()
			allow := 0
			for _, ch := range hp.allChanges() {
				switch ch.Action {
				case plan.Reap, plan.Replace:
					nRemoved++
					if ch.Detail == plan.AllowlistDetail {
						allow++
					}
				case plan.Add:
					nAdded++
				}
			}
			if allow > 0 {
				nAllowKeys += allow
				nAllowHosts++
			}
		}
	}
	if *jsonOut {
		doc := a.planDoc(plans)
		if err := writeJSON(os.Stdout, doc); err != nil {
			return 1, err
		}
		if nFailed+nBlocked > 0 {
			return 3, nil
		}
		return 0, nil
	}
	for _, n := range a.runNotes(plans) {
		fmt.Printf("! %s\n", n)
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
	if nAllowKeys > 0 && !*yesAllow {
		fmt.Printf("Allowlist: %d keys on %d hosts go only because they are not in the registry; no rule names them.\n"+
			"Type 'allowlist' to continue: ", nAllowKeys, nAllowHosts)
		var answer string
		fmt.Scanln(&answer)
		if answer != "allowlist" {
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
	if hp.data.Platform == remote.RouterOS {
		return a.applyROS(ctx, hp, ts)
	}
	j := &state.Journal{Host: hp.host, Time: ts}
	undo := func() string {
		var errs []string
		for i := len(j.Files) - 1; i >= 0; i-- {
			e := j.Files[i]
			if err := undoFile(context.WithoutCancel(ctx), hp.r, e); err != nil {
				errs = append(errs, e.Path+": "+err.Error())
			}
		}
		if len(errs) > 0 {
			return "ROLLBACK FAILED, fix by hand: " + strings.Join(errs, "; ")
		}
		return "rolled back"
	}
	for _, f := range hp.files {
		if f.file.Missing {
			dir, hash, err := remote.CreateFile(ctx, hp.r, f.file, f.plan.New)
			// Journal even a failed create: a directory may have been made.
			j.Files = append(j.Files, state.JournalEntry{Path: f.file.Path, Created: true, Hash: hash, CreatedDir: dir})
			if err != nil {
				return fmt.Sprintf("create %s failed: %v; %s", f.file.Path, err, undo())
			}
			if err := state.SaveJournal(j); err != nil {
				return fmt.Sprintf("cannot save journal: %v; %s", err, undo())
			}
			continue
		}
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

// undoFile reverts one journaled file: restores the backup, or removes a
// file that apply created.
func undoFile(ctx context.Context, r remote.Runner, e state.JournalEntry) error {
	if e.Created {
		return remote.RemoveCreated(ctx, r, e.Path, e.Hash, e.CreatedDir)
	}
	return remote.Restore(ctx, r, e.Path, e.Backup)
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
	if j.Platform == remote.RouterOS {
		if s, ok := r.(*remote.SSH); ok {
			s.RouterOS = true
		}
		errs := rosUndo(ctx, r, j)
		for _, e := range j.Removed {
			if e.Line != "" {
				fmt.Printf("put back %s's %s %s\n", e.User, e.Label, e.FP)
			}
		}
		for _, e := range j.Added {
			fmt.Printf("removed %s's %s %s\n", e.User, e.Label, e.FP)
		}
		if len(errs) > 0 {
			return errors.New(strings.Join(errs, "; "))
		}
		return nil
	}
	return rollbackFiles(ctx, r, j)
}

// rollbackFiles undoes a journaled apply on a POSIX host. It first checks
// that every backup is still there (prune may have removed old ones), so
// a rollback never stops halfway with some files restored.
func rollbackFiles(ctx context.Context, r remote.Runner, j *state.Journal) error {
	var backups []string
	for _, e := range j.Files {
		if !e.Created {
			backups = append(backups, e.Backup)
		}
	}
	missing, err := remote.MissingBackups(ctx, r, backups)
	if err != nil {
		return err
	}
	if len(missing) > 0 {
		return fmt.Errorf("nothing restored: backup %s is not on the host any more (removed by prune?)", strings.Join(missing, ", "))
	}
	for i := len(j.Files) - 1; i >= 0; i-- {
		e := j.Files[i]
		if err := undoFile(ctx, r, e); err != nil {
			return fmt.Errorf("%s: %w", e.Path, err)
		}
		if e.Created {
			fmt.Printf("removed %s (created by apply)\n", e.Path)
		} else {
			fmt.Printf("restored %s from %s\n", e.Path, e.Backup)
		}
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
				fmt.Printf("    %-24s %-10s %s:%d%s%s\n", k.Host, k.User, k.Path, k.Line, opts, whoisLogin(k))
			}
		}
	}
	if !found {
		fmt.Printf("%s: not seen in the last scan (%s)\n", ref, snap.Time)
	}
	return nil
}

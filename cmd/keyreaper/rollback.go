package main

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/inventory"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/state"
)

// rollbackTarget is one host of a rollback: the journal to undo and, if
// the host was changed again afterwards, the timestamp of its latest apply.
type rollbackTarget struct {
	j     *state.Journal
	later string
}

// rollbackTargets picks the journals a multi-host rollback undoes. runs
// is every journaled apply (state.JournalRuns); limit and group narrow
// the hosts, as globs over the host names in the journals. With ts ""
// the apply to undo is the latest one on the selected hosts. skipped
// counts selected hosts that apply did not change.
func rollbackTargets(runs map[string][]string, limit, group []string, ts string,
	load func(host, ts string) (*state.Journal, error)) (run string, targets []rollbackTarget, skipped int, err error) {
	var hosts []string
	for h := range runs {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	hosts = inventory.Filter(inventory.Filter(hosts, limit), group)
	if len(hosts) == 0 {
		return "", nil, 0, errors.New("no apply is journaled for these hosts (journals are in " + state.Dir() + "/journal)")
	}
	run = ts
	if run == "" {
		for _, h := range hosts {
			run = max(run, runs[h][len(runs[h])-1])
		}
	}
	for _, h := range hosts {
		i := sort.SearchStrings(runs[h], run)
		if i == len(runs[h]) || runs[h][i] != run {
			skipped++
			continue
		}
		j, err := load(h, run)
		if err != nil {
			return "", nil, 0, fmt.Errorf("journal of %s: %w", h, err)
		}
		t := rollbackTarget{j: j}
		if last := runs[h][len(runs[h])-1]; last != run {
			t.later = last
		}
		targets = append(targets, t)
	}
	if len(targets) == 0 {
		return "", nil, 0, fmt.Errorf("no apply journaled at %s on these hosts", run)
	}
	return run, targets, skipped, nil
}

// rollbackSteps says what undoing j does, in the order it is done.
func rollbackSteps(j *state.Journal) []string {
	var steps []string
	if j.Platform == remote.RouterOS {
		for _, e := range j.Removed {
			if e.Line != "" {
				steps = append(steps, fmt.Sprintf("put back %s's %s %s", e.User, e.Label, e.FP))
			}
		}
		for _, e := range j.Added {
			steps = append(steps, fmt.Sprintf("remove %s's %s %s", e.User, e.Label, e.FP))
		}
		return steps
	}
	for i := len(j.Files) - 1; i >= 0; i-- {
		if e := j.Files[i]; e.Created {
			steps = append(steps, fmt.Sprintf("remove %s (created by apply)", e.Path))
		} else {
			steps = append(steps, fmt.Sprintf("restore %s from %s", e.Path, e.Backup))
		}
	}
	return steps
}

// rollbackHost undoes journal j on its host and returns what it did.
func (a *app) rollbackHost(ctx context.Context, j *state.Journal) ([]string, error) {
	r := a.runner(j.Host)
	if j.Platform != remote.RouterOS {
		return rollbackFiles(ctx, r, j)
	}
	if s, ok := r.(*remote.SSH); ok {
		s.RouterOS = true
	}
	errs := rosUndo(ctx, r, j)
	var done []string
	for _, e := range j.Removed {
		if e.Line != "" {
			done = append(done, fmt.Sprintf("put back %s's %s %s", e.User, e.Label, e.FP))
		}
	}
	for _, e := range j.Added {
		done = append(done, fmt.Sprintf("removed %s's %s %s", e.User, e.Label, e.FP))
	}
	if len(errs) > 0 {
		return done, errors.New(strings.Join(errs, "; "))
	}
	return done, nil
}

// rollbackFiles undoes a journaled apply on a POSIX host. It first checks
// that every backup is still there (prune may have removed old ones), so
// a rollback never stops halfway with some files restored.
func rollbackFiles(ctx context.Context, r remote.Runner, j *state.Journal) ([]string, error) {
	var backups []string
	for _, e := range j.Files {
		if !e.Created {
			backups = append(backups, e.Backup)
		}
	}
	missing, err := remote.MissingBackups(ctx, r, backups)
	if err != nil {
		return nil, err
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("nothing restored: backup %s is not on the host any more (removed by prune?)", strings.Join(missing, ", "))
	}
	var done []string
	for i := len(j.Files) - 1; i >= 0; i-- {
		e := j.Files[i]
		if err := undoFile(ctx, r, e); err != nil {
			return done, fmt.Errorf("%s: %w", e.Path, err)
		}
		if e.Created {
			done = append(done, fmt.Sprintf("removed %s (created by apply)", e.Path))
		} else {
			done = append(done, fmt.Sprintf("restored %s from %s", e.Path, e.Backup))
		}
	}
	return done, nil
}

// rollbackMany prints what undoing the targets does and, unless dry,
// does it on all hosts after confirm says yes.
func (a *app) rollbackMany(ctx context.Context, run string, targets []rollbackTarget, skipped int, dry bool, confirm func(hosts int) bool) (int, error) {
	fmt.Printf("Rollback of the apply at %s:\n\n", run)
	nSteps := 0
	a.hosts = nil
	for _, t := range targets {
		a.hosts = append(a.hosts, t.j.Host)
		fmt.Printf("== %s\n", t.j.Host)
		steps := rollbackSteps(t.j)
		nSteps += len(steps)
		for _, s := range steps {
			fmt.Printf("    %s\n", s)
		}
		if t.later != "" {
			fmt.Printf("  ! this host was changed again by the apply at %s: that is not undone first\n", t.later)
		}
		fmt.Println()
	}
	fmt.Printf("Rollback: %d hosts, %d changes to undo. %d selected hosts were not changed by that apply.\n", len(targets), nSteps, skipped)
	if dry {
		return 0, nil
	}
	if !confirm(len(targets)) {
		return 1, errors.New("aborted")
	}
	type result struct {
		done []string
		err  error
	}
	results := each(a, func(i int, _ string) result {
		done, err := a.rollbackHost(ctx, targets[i].j)
		return result{done, err}
	})
	bad := 0
	for i, r := range results {
		if r.err != nil {
			bad++
			fmt.Printf("%s: FAILED after %d changes undone: %v\n", a.hosts[i], len(r.done), r.err)
			continue
		}
		fmt.Printf("%s: ok, %d changes undone\n", a.hosts[i], len(r.done))
	}
	if bad > 0 {
		return 3, fmt.Errorf("%d of %d hosts not rolled back", bad, len(targets))
	}
	return 0, nil
}

func cmdRollback(ctx context.Context, args []string) (int, error) {
	fs, c := commonFlags("rollback", "c", "limit", "group", "j", "local")
	ts := fs.String("ts", "", "undo the apply journaled at `TIMESTAMP`, e.g. 20261203T101500Z (default: the latest)")
	all := fs.Bool("all", false, "undo the apply on every host it changed")
	dry := fs.Bool("n", false, "with --all, --group or --limit: show what would be undone and change nothing")
	yes := fs.Bool("yes", false, "with --all, --group or --limit: do not ask you to type \"rollback\"")
	if err := parse(fs, args); err != nil {
		return 2, err
	}
	many := *all || c.limit != "" || c.group != ""
	switch {
	case many && fs.NArg() > 0:
		return 2, errors.New("name one host, or select hosts with --all, --group or --limit, not both")
	case many && c.local:
		return 2, errors.New("--local works on one host: keyreaper rollback --local local")
	case !many && fs.NArg() != 1:
		return 2, errors.New("usage: keyreaper rollback [--ts TS] <host>, or: keyreaper rollback [--ts TS] --all | --group NAMES | --limit GLOBS")
	}
	var targets []rollbackTarget
	if !many {
		j, err := state.LoadJournal(fs.Arg(0), *ts)
		if err != nil {
			return 1, err
		}
		targets = []rollbackTarget{{j: j}}
	}
	cfg, err := config.Load(config.Resolve(c.cfgPath))
	if err != nil {
		return 1, err
	}
	if c.parallel > 0 {
		cfg.Inventory.Parallel = c.parallel
	}
	a := &app{cfg: cfg, local: c.local}
	if !c.local {
		if a.ctlDir, err = remote.NewControlDir(); err != nil {
			return 1, err
		}
	}
	defer a.close()
	if !many {
		done, err := a.rollbackHost(ctx, targets[0].j)
		for _, d := range done {
			fmt.Println(d)
		}
		if err != nil {
			return 1, err
		}
		return 0, nil
	}
	var limit, group []string
	if c.limit != "" {
		limit = strings.Split(c.limit, ",")
	}
	if c.group != "" {
		if group, err = inventory.GroupPatterns(cfg.Inventory.Groups, strings.Split(c.group, ",")); err != nil {
			return 1, err
		}
	}
	runs, err := state.JournalRuns()
	if err != nil {
		return 1, err
	}
	run, targets, skipped, err := rollbackTargets(runs, limit, group, *ts, state.LoadJournal)
	if err != nil {
		return 1, err
	}
	return a.rollbackMany(ctx, run, targets, skipped, *dry, func(hosts int) bool {
		if *yes {
			return true
		}
		fmt.Printf("Roll back %d hosts? Type 'rollback' to continue: ", hosts)
		var answer string
		fmt.Scanln(&answer)
		return answer == "rollback"
	})
}

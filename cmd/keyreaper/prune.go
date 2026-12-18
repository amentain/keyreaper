package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/state"
)

// pruneOpts says which backups go. A backup is removed only if every
// limit that is set lets it go.
type pruneOpts struct {
	keep  int           // keep the newest N backups of each file; -1: not set
	older time.Duration // keep backups younger than this; -1: not set
}

type pruneFile struct {
	file   remote.File
	remove []remote.Backup
	kept   int
	pinned int // of kept: only because rollback of the last apply needs them
}

type prunePlan struct {
	host  string
	r     remote.Runner
	data  *remote.HostData
	err   error
	files []pruneFile // only files with backups to remove
	kept  int         // on the whole host
}

func (p prunePlan) count() int {
	n := 0
	for _, f := range p.files {
		n += len(f.remove)
	}
	return n
}

// parseAge reads "30d", "2w" or anything time.ParseDuration takes ("36h").
func parseAge(s string) (time.Duration, error) {
	unit := time.Duration(0)
	switch {
	case strings.HasSuffix(s, "d"):
		unit = 24 * time.Hour
	case strings.HasSuffix(s, "w"):
		unit = 7 * 24 * time.Hour
	}
	var d time.Duration
	if unit > 0 {
		n, err := strconv.ParseFloat(s[:len(s)-1], 64)
		if err != nil {
			return 0, fmt.Errorf("bad age %q (want e.g. 30d, 2w, 36h)", s)
		}
		d = time.Duration(n * float64(unit))
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return 0, fmt.Errorf("bad age %q (want e.g. 30d, 2w, 36h)", s)
		}
	}
	if d < 0 {
		return 0, fmt.Errorf("bad age %q: negative", s)
	}
	return d, nil
}

// selectBackups splits the backups of one file (newest first) into those
// to remove and those to keep. pinned backups always stay.
func selectBackups(backups []remote.Backup, o pruneOpts, now time.Time, pinned map[string]bool) (remove []remote.Backup, kept, nPinned int) {
	for i, b := range backups {
		switch {
		case o.keep >= 0 && i < o.keep, o.older >= 0 && now.Sub(b.Time) < o.older:
			kept++
		case pinned[b.Path]:
			kept++
			nPinned++
		default:
			remove = append(remove, b)
		}
	}
	return remove, kept, nPinned
}

// pinnedBackups are the backups the latest journaled apply on host left:
// "keyreaper rollback <host>" restores from them, so prune never removes
// them, whatever the limits say.
func pinnedBackups(host string) map[string]bool {
	pinned := map[string]bool{}
	if j, err := state.LoadJournal(host, ""); err == nil {
		for _, e := range j.Files {
			if e.Backup != "" {
				pinned[e.Backup] = true
			}
		}
	}
	return pinned
}

func (a *app) prunePlan(ctx context.Context, host string, o pruneOpts, now time.Time) prunePlan {
	p := prunePlan{host: host, r: a.runner(host)}
	if p.data, p.err = remote.Fetch(ctx, p.r, a.platform(host)); p.err != nil {
		return p
	}
	if p.data.Platform == remote.RouterOS {
		return p // keys live in the configuration: apply leaves no backups
	}
	// Users without a key file too: the file may be gone, its backups not.
	files := append(append([]remote.File{}, p.data.Files...), p.data.NoFile...)
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path
	}
	backups, err := remote.ListBackups(ctx, p.r, paths)
	if err != nil {
		p.err = err
		return p
	}
	pinned := pinnedBackups(host)
	for _, f := range files {
		pf := pruneFile{file: f}
		pf.remove, pf.kept, pf.pinned = selectBackups(backups[f.Path], o, now, pinned)
		p.kept += pf.kept
		if len(pf.remove) > 0 {
			p.files = append(p.files, pf)
		}
	}
	return p
}

func age(d time.Duration) string {
	if d < 48*time.Hour {
		return fmt.Sprintf("%dh old", int(d.Hours()))
	}
	return fmt.Sprintf("%dd old", int(d.Hours()/24))
}

func printPrune(p prunePlan, now time.Time) {
	if p.err != nil {
		fmt.Printf("✗ %s: %s\n\n", p.host, p.err)
		return
	}
	if len(p.files) == 0 {
		return
	}
	fmt.Printf("== %s (%s, login %s)\n", p.host, p.data.OS, p.data.LoginUser)
	for _, f := range p.files {
		fmt.Printf("  %s [%s]\n", f.file.Path, f.file.User)
		for _, b := range f.remove {
			fmt.Printf("    ✗ %s  %s\n", b.Path, age(now.Sub(b.Time)))
		}
		switch {
		case f.pinned > 0:
			fmt.Printf("    %d kept (%d only because rollback of the last apply needs them)\n", f.kept, f.pinned)
		case f.kept > 0:
			fmt.Printf("    %d kept\n", f.kept)
		}
	}
	fmt.Println()
}

// prune plans on every host, prints the plan and, unless dry, removes the
// backups after confirm says yes.
func (a *app) prune(ctx context.Context, o pruneOpts, now time.Time, dry bool, confirm func(backups, hosts int) bool) (int, error) {
	plans := each(a, func(_ int, h string) prunePlan { return a.prunePlan(ctx, h, o, now) })
	var nHosts, nRemove, nKept, nFailed int
	for _, p := range plans {
		printPrune(p, now)
		if p.err != nil {
			nFailed++
			continue
		}
		nKept += p.kept
		if n := p.count(); n > 0 {
			nHosts++
			nRemove += n
		}
	}
	fmt.Printf("Prune: %d hosts, %d backups to remove, %d kept. %d unreachable.\n", nHosts, nRemove, nKept, nFailed)
	if dry || nRemove == 0 {
		if nFailed > 0 {
			return 3, nil
		}
		return 0, nil
	}
	if !confirm(nRemove, nHosts) {
		return 1, errors.New("aborted")
	}
	results := each(a, func(i int, _ string) string {
		p := plans[i]
		if p.err != nil || p.count() == 0 {
			return ""
		}
		var paths []string
		for _, f := range p.files {
			for _, b := range f.remove {
				paths = append(paths, b.Path)
			}
		}
		n, err := remote.RemoveBackups(ctx, p.r, paths)
		if err != nil {
			return fmt.Sprintf("removed %d of %d backups: %v", n, len(paths), err)
		}
		return fmt.Sprintf("ok, %d backups removed", n)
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
	if bad+nFailed > 0 {
		return 3, fmt.Errorf("%d hosts not pruned (%d failed, %d unreachable)", bad+nFailed, bad, nFailed)
	}
	return 0, nil
}

func cmdPrune(ctx context.Context, args []string) (int, error) {
	fs, c := commonFlags("prune", "c", "limit", "group", "j", "local")
	o := pruneOpts{keep: -1, older: -1}
	fs.Func("keep", "keep the newest `N` backups of each file", func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			return fmt.Errorf("want a number, 0 or more")
		}
		o.keep = n
		return nil
	})
	fs.Func("older", "remove only backups older than `AGE`: 30d, 2w, 36h", func(s string) (err error) {
		o.older, err = parseAge(s)
		return err
	})
	dry := fs.Bool("n", false, "show what would be removed and change nothing")
	yes := fs.Bool("yes", false, "remove without asking you to type \"prune\"")
	if err := parse(fs, args); err != nil {
		return 2, err
	}
	if o.keep < 0 && o.older < 0 {
		return 2, errors.New("say what to keep: --keep N, --older AGE, or both (see 'keyreaper help prune')")
	}
	c.offline = true // the registry is not needed: no fetching from GitHub/GitLab
	a, err := newApp(ctx, c, false)
	if err != nil {
		return 1, err
	}
	defer a.close()
	return a.prune(ctx, o, time.Now(), *dry, func(backups, hosts int) bool {
		if *yes {
			return true
		}
		fmt.Printf("Remove %d backups on %d hosts? Type 'prune' to continue: ", backups, hosts)
		var answer string
		fmt.Scanln(&answer)
		return answer == "prune"
	})
}

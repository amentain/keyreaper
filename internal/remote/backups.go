package remote

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// BackupTimeFormat is the UTC timestamp apply puts in backup names:
// <file>.keyreaper.<timestamp>.
const BackupTimeFormat = "20060102T150405Z"

var backupSuffix = regexp.MustCompile(`\.keyreaper\.[0-9]{8}T[0-9]{6}Z$`)

// Backup is one backup that apply left next to an authorized_keys file.
type Backup struct {
	Path string
	// Time is taken from the name: cp -p gives the backup the mtime of
	// the original, which says nothing about when the backup was made.
	Time time.Time
}

// ListBackups finds the backups of each of the given files, newest first,
// keyed by the file's path. Only regular files named
// <file>.keyreaper.<timestamp> count; anything else next to the file
// (temporary files, symlinks, your own copies) is ignored.
func ListBackups(ctx context.Context, r Runner, files []string) (map[string][]Backup, error) {
	n := nonce()
	var sb strings.Builder
	sb.WriteString("set -u\n")
	for i, f := range files {
		// The glob only narrows the listing; the name is checked here.
		fmt.Fprintf(&sb, "f=%s; for b in \"$f\".keyreaper.[0-9]*Z; do\n"+
			"  if [ -f \"$b\" ] && [ ! -L \"$b\" ]; then echo \"@@%s %d ${b#\"$f\".keyreaper.}\"; fi\ndone\n", q(f), n, i)
	}
	out, err := r.Run(ctx, sb.String())
	if err != nil {
		return nil, err
	}
	res := map[string][]Backup{}
	for _, l := range strings.Split(string(out), "\n") {
		rest, ok := strings.CutPrefix(l, "@@"+n+" ")
		if !ok {
			continue
		}
		idx, ts, _ := strings.Cut(rest, " ")
		i, err := strconv.Atoi(idx)
		if err != nil || i < 0 || i >= len(files) {
			continue
		}
		t, err := time.Parse(BackupTimeFormat, ts)
		if err != nil {
			continue
		}
		res[files[i]] = append(res[files[i]], Backup{Path: files[i] + ".keyreaper." + ts, Time: t})
	}
	for _, b := range res {
		sort.Slice(b, func(i, j int) bool { return b[i].Time.After(b[j].Time) })
	}
	return res, nil
}

// RemoveBackups deletes backups and returns how many are gone now. It
// refuses any path that is not named like a keyreaper backup, so it can
// never remove an authorized_keys file itself.
func RemoveBackups(ctx context.Context, r Runner, paths []string) (int, error) {
	for _, p := range paths {
		if !backupSuffix.MatchString(p) {
			return 0, fmt.Errorf("%s is not a keyreaper backup, not removed", p)
		}
	}
	n := nonce()
	var sb strings.Builder
	sb.WriteString("set -u\nrc=0\n")
	for _, p := range paths {
		fmt.Fprintf(&sb, "if rm -f -- %s; then echo \"@@%s\"; else rc=1; fi\n", q(p), n)
	}
	sb.WriteString("exit $rc\n")
	out, err := r.Run(ctx, sb.String())
	return strings.Count(string(out), "@@"+n+"\n"), err
}

// MissingBackups returns those of the given backups that are not on the
// host any more.
func MissingBackups(ctx context.Context, r Runner, paths []string) ([]string, error) {
	n := nonce()
	var sb strings.Builder
	sb.WriteString("set -u\n")
	for i, p := range paths {
		fmt.Fprintf(&sb, "[ -f %s ] || echo \"@@%s %d\"\n", q(p), n, i)
	}
	sb.WriteString("exit 0\n")
	out, err := r.Run(ctx, sb.String())
	if err != nil {
		return nil, err
	}
	var missing []string
	for _, l := range strings.Split(string(out), "\n") {
		if idx, ok := strings.CutPrefix(l, "@@"+n+" "); ok {
			if i, err := strconv.Atoi(idx); err == nil && i >= 0 && i < len(paths) {
				missing = append(missing, paths[i])
			}
		}
	}
	return missing, nil
}

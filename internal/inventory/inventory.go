// Package inventory collects the list of hosts to visit.
package inventory

import (
	"bufio"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/amentain/keyreaper/internal/config"
)

// Load returns hosts in first-seen order, de-duplicated. Hosts are passed
// to ssh verbatim, so anything ssh_config understands (aliases, user@host,
// ProxyJump targets) works.
func Load(inv config.Inventory) ([]string, error) {
	var hosts []string
	seen := map[string]bool{}
	add := func(h string) {
		if h = strings.TrimSpace(h); h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	for _, s := range inv.Sources {
		for _, h := range s.Hosts {
			add(h)
		}
		if s.File != "" {
			hs, err := readHostsFile(s.File)
			if err != nil {
				return nil, err
			}
			for _, h := range hs {
				add(h)
			}
		}
		if s.SSHConfig != "" {
			hs, err := readSSHConfig(s.SSHConfig)
			if err != nil {
				return nil, err
			}
			for _, h := range hs {
				add(h)
			}
		}
	}
	return hosts, nil
}

func readHostsFile(p string) ([]string, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		out = append(out, strings.Fields(line)...)
	}
	return out, sc.Err()
}

// readSSHConfig returns concrete Host aliases (no wildcards or negations).
// Include directives are followed relative to ~/.ssh.
func readSSHConfig(p string) ([]string, error) {
	return readSSHConfigDepth(p, 0)
}

func readSSHConfigDepth(p string, depth int) ([]string, error) {
	if depth > 8 {
		return nil, fmt.Errorf("%s: Include nesting too deep", p)
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(strings.ReplaceAll(sc.Text(), "=", " "))
		// A "#" word starts a comment, also at the end of a line.
		for i, f := range fields {
			if strings.HasPrefix(f, "#") {
				fields = fields[:i]
				break
			}
		}
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "host":
			for _, h := range fields[1:] {
				if !strings.ContainsAny(h, "*?!") {
					out = append(out, h)
				}
			}
		case "include":
			for _, pat := range fields[1:] {
				pat = config.ExpandPath(pat, sshDir())
				matches, _ := globSorted(pat)
				for _, m := range matches {
					hs, err := readSSHConfigDepth(m, depth+1)
					if err != nil {
						return nil, err
					}
					out = append(out, hs...)
				}
			}
		}
	}
	return out, sc.Err()
}

func sshDir() string {
	h, _ := os.UserHomeDir()
	return path.Join(h, ".ssh")
}

// Filter keeps hosts matching any of the glob patterns (empty = all).
func Filter(hosts, patterns []string) []string {
	if len(patterns) == 0 {
		return hosts
	}
	var out []string
	for _, h := range hosts {
		for _, p := range patterns {
			if ok, _ := path.Match(p, h); ok {
				out = append(out, h)
				break
			}
		}
	}
	return out
}

// GroupPatterns returns the host globs of the named groups.
func GroupPatterns(groups map[string][]string, names []string) ([]string, error) {
	var out []string
	for _, n := range names {
		n = strings.TrimSpace(n)
		pats, ok := groups[n]
		if !ok {
			return nil, fmt.Errorf("unknown group %q (not in inventory.groups)", n)
		}
		out = append(out, pats...)
	}
	return out, nil
}

// CheckGroups warns about group entries that match no inventory host:
// groups select from the inventory, they do not add hosts to it.
func CheckGroups(hosts []string, groups map[string][]string) []string {
	var names []string
	for n := range groups {
		names = append(names, n)
	}
	sort.Strings(names)
	var warns []string
	for _, n := range names {
		for _, p := range groups[n] {
			if len(Filter(hosts, []string{p})) == 0 {
				warns = append(warns, fmt.Sprintf("inventory.groups.%s: %q matches no inventory host (groups pick from inventory.sources)", n, p))
			}
		}
	}
	return warns
}

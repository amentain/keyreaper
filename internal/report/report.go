// Package report turns scan snapshots into the key map.
package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/state"
)

type Row struct {
	FP       string      `json:"fingerprint"`
	Label    string      `json:"type"`
	Name     string      `json:"name,omitempty"`
	Source   string      `json:"source,omitempty"`
	Status   plan.Action `json:"status"`
	Detail   string      `json:"detail,omitempty"`
	Hint     string      `json:"hint,omitempty"`
	Hosts    []string    `json:"hosts"`
	Users    []string    `json:"users"`
	Comments []string    `json:"comments,omitempty"`
	// LastLogin is the latest login with the key on any host (RFC 3339),
	// by the sshd logs. LogDays is how far back those logs go on every
	// host that has the key and usable logs (the shortest of them; nil:
	// no such host): no login in that many days if LastLogin is empty.
	LastLogin string `json:"last_login,omitempty"`
	LogDays   *int   `json:"log_days,omitempty"`
}

var severity = map[plan.Action]int{plan.Replace: 0, plan.Reap: 1, plan.Protected: 2, plan.Unknown: 3, plan.Keep: 4}

// Aggregate groups key occurrences by fingerprint.
func Aggregate(snap *state.Snapshot, rules *plan.Rules, reg *registry.Registry) []*Row {
	rows := map[string]*Row{}
	hostSets := map[string]map[string]bool{}
	userSets := map[string]map[string]bool{}
	comments := map[string]map[string]bool{}
	logDays := map[string]int{}
	for _, h := range snap.Hosts {
		if h.Logs != "" {
			logDays[h.Host] = h.LogDays
		}
	}
	for _, kr := range snap.Keys {
		k, err := sshkey.ParseAuthorizedKey(kr.Key)
		if err != nil {
			if kr.Key != "" || kr.FP == "" {
				continue
			}
			k = sshkey.FromFingerprint(kr.Wire, kr.Bits, kr.FP, kr.Comment) // RouterOS
		}
		l := sshkey.Line{Key: k, Options: strings.Join(kr.Options, ",")}
		env := plan.Env{Strict: rules.Strict(kr.Host)}
		if kr.Idle != nil {
			env.Idle = func(*sshkey.Key) int { return *kr.Idle }
		}
		act, detail := rules.ClassifyIn(l, env)
		r, ok := rows[kr.FP]
		if !ok {
			r = &Row{FP: kr.FP, Label: kr.Label, Status: act, Detail: detail}
			if e := reg.Lookup(k); e != nil {
				r.Name, r.Source = e.Name, e.Source
			}
			rows[kr.FP] = r
			hostSets[kr.FP], userSets[kr.FP], comments[kr.FP] = map[string]bool{}, map[string]bool{}, map[string]bool{}
		}
		if severity[act] < severity[r.Status] {
			r.Status, r.Detail = act, detail
		}
		if kr.LastLogin > r.LastLogin { // same layout and zone: sorts as text
			r.LastLogin = kr.LastLogin
		}
		if d, ok := logDays[kr.Host]; ok && (r.LogDays == nil || d < *r.LogDays) {
			r.LogDays = &d
		}
		hostSets[kr.FP][kr.Host] = true
		userSets[kr.FP][kr.User] = true
		if kr.Comment != "" {
			comments[kr.FP][kr.Comment] = true
		}
	}
	var out []*Row
	for fp, r := range rows {
		r.Hosts, r.Users, r.Comments = keys(hostSets[fp]), keys(userSets[fp]), keys(comments[fp])
		out = append(out, r)
	}
	addHints(out, hostSets)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if severity[a.Status] != severity[b.Status] {
			return severity[a.Status] < severity[b.Status]
		}
		if len(a.Hosts) != len(b.Hosts) {
			return len(a.Hosts) > len(b.Hosts)
		}
		return a.FP < b.FP
	})
	return out
}

// addHints: an unnamed key that sits on (almost) the same hosts as a named
// one probably belongs to the same person. Only a hint, never a name.
func addHints(rows []*Row, hosts map[string]map[string]bool) {
	for _, u := range rows {
		if u.Name != "" || len(u.Hosts) < 3 {
			continue
		}
		best, bestScore := "", 0.0
		for _, k := range rows {
			if k.Name == "" {
				continue
			}
			if s := jaccard(hosts[u.FP], hosts[k.FP]); s > bestScore {
				best, bestScore = k.Name, s
			}
		}
		if bestScore >= 0.8 {
			u.Hint = fmt.Sprintf("same hosts as %s (%.0f%%)", best, bestScore*100)
		}
	}
}

func jaccard(a, b map[string]bool) float64 {
	inter := 0
	for k := range a {
		if b[k] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// DisplayName is the registry name, or "?" plus the best clue we have.
func (r *Row) DisplayName() string {
	if r.Name != "" {
		return r.Name
	}
	s := "?"
	if len(r.Comments) > 0 {
		s += " (comment: " + strings.Join(r.Comments, ", ") + ")"
	}
	if r.Hint != "" {
		s += " ~ " + r.Hint
	}
	return s
}

func statusText(r *Row) string {
	switch r.Status {
	case plan.Replace:
		return "→ replace (" + strings.TrimPrefix(r.Detail, "rule ") + ")"
	case plan.Reap:
		return "✗ reap (" + r.Detail + ")"
	case plan.Protected:
		return "! protected CA"
	case plan.Unknown:
		return "unknown"
	}
	return "ok"
}

// LastLoginText is the LAST LOGIN cell: the day of the latest login, else
// for how long the logs show none, else "?" (no usable logs).
func (r *Row) LastLoginText() string {
	switch {
	case len(r.LastLogin) >= 10:
		return r.LastLogin[:10]
	case r.LogDays != nil:
		return fmt.Sprintf("none in %dd", *r.LogDays)
	}
	return "?"
}

func PrintTable(w io.Writer, rows []*Row) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "FINGERPRINT\tTYPE\tNAME\tHOSTS\tUSERS\tLAST LOGIN\tSTATUS")
	for _, r := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
			r.FP, r.Label, r.DisplayName(), len(r.Hosts), short(r.Users, 3), r.LastLoginText(), statusText(r))
	}
	tw.Flush()
}

func short(s []string, n int) string {
	if len(s) <= n {
		return strings.Join(s, ",")
	}
	return strings.Join(s[:n], ",") + fmt.Sprintf(",+%d", len(s)-n)
}

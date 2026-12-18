// Package plan decides what happens to every line of an authorized_keys file.
// It is pure: content in, content out, no I/O.
package plan

import (
	"errors"
	"fmt"
	"strings"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/sshkey"
)

type Action string

const (
	Keep      Action = "keep"
	Reap      Action = "reap"
	Replace   Action = "replace" // old key removed in favour of new ones
	Add       Action = "add"     // new key inserted by a replace or grant rule
	Protected Action = "protected"
	Unknown   Action = "unknown"
)

type reapRule struct {
	idx     int
	fps     map[string]bool
	typ     string
	maxBits int
	unused  int // unused_days; 0: not a condition
	except  map[string]bool
	reason  string
}

type replaceRule struct {
	name     string
	old      map[string]bool
	newKeys  []*sshkey.Key
	newLines []string // "<type> <b64> [comment]" as written in the config
	keepOpts bool
}

// Rules is the compiled form of the reap/replace sections.
type Rules struct {
	reap    []reapRule
	replace []replaceRule
	grants  []Grant
	reg     *registry.Registry
	// sown: fingerprints of the keys that replace and grant rules add.
	// unused_days never reaps them: a key just rolled out has no logins.
	sown      map[string]bool
	strict    []string // allowlist: host globs, groups expanded
	strictOff string   // why the allowlist is not enforced in this run
}

// Compile resolves names against the registry. Unknown names are errors:
// a typo in a reap rule must never silently match nothing.
func Compile(cfg *config.Config, reg *registry.Registry) (*Rules, error) {
	r := &Rules{reg: reg}
	var errs []error
	resolve := func(where string, refs ...string) map[string]bool {
		set := map[string]bool{}
		for _, ref := range refs {
			fps, err := reg.Resolve(ref)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", where, err))
				continue
			}
			for _, f := range fps {
				set[f] = true
			}
		}
		return set
	}
	for i, c := range cfg.Reap {
		where := fmt.Sprintf("reap[%d]", i)
		rr := reapRule{idx: i, typ: c.Type, maxBits: c.MaxBits, unused: c.UnusedDays, reason: c.Reason}
		switch {
		case c.Fingerprint != "":
			rr.fps = resolve(where, c.Fingerprint)
		case c.Name != "":
			rr.fps = resolve(where, c.Name)
		}
		rr.except = resolve(where+".except", c.Except...)
		if rr.reason == "" {
			rr.reason = autoReason(c)
		}
		r.reap = append(r.reap, rr)
	}
	for i, c := range cfg.Replace {
		name := c.Name
		if name == "" {
			name = fmt.Sprintf("replace[%d]", i)
		}
		rr := replaceRule{name: name, old: resolve(name, c.Old...), keepOpts: c.KeepOpts()}
		for _, n := range c.New {
			if config.IsName(n) {
				ks, lines, err := r.newByName(reg, n)
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: new: %w", name, err))
				}
				rr.newKeys = append(rr.newKeys, ks...)
				rr.newLines = append(rr.newLines, lines...)
				continue
			}
			k, err := sshkey.ParseAuthorizedKey(n)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", name, err))
				continue
			}
			if j, ok := r.reapedBy(k); ok {
				errs = append(errs, fmt.Errorf("%s: new key %s would itself be reaped by reap[%d]", name, k.Label(), j))
			}
			rr.newKeys = append(rr.newKeys, k)
			rr.newLines = append(rr.newLines, strings.Join(strings.Fields(n), " "))
		}
		r.replace = append(r.replace, rr)
	}
	errs = append(errs, r.compileGrants(cfg)...)
	r.sown = map[string]bool{}
	for _, rr := range r.replace {
		for _, k := range rr.newKeys {
			r.sown[k.SHA256()] = true
		}
	}
	for _, g := range r.grants {
		for _, k := range g.Keys {
			r.sown[k.SHA256()] = true
		}
	}
	r.strict = cfg.GroupHosts(cfg.Allowlist.Groups, cfg.Allowlist.Hosts)
	return r, errors.Join(errs...)
}

// newByName resolves a registry name in replace.new to the keys it stands
// for. Each needs its text, not just a fingerprint, to be written out.
func (r *Rules) newByName(reg *registry.Registry, n string) ([]*sshkey.Key, []string, error) {
	es := reg.Named(n)
	if len(es) == 0 {
		return nil, nil, fmt.Errorf("unknown registry name %q (GitHub/GitLab names are not known with --offline)", n)
	}
	var keys []*sshkey.Key
	var lines []string
	for _, e := range es {
		if e.Key == nil {
			return nil, nil, fmt.Errorf("%q is known only by fingerprint %s; give it a key: in registry.keys to add it to hosts", n, e.FP)
		}
		if j, ok := r.reapedBy(e.Key); ok {
			return nil, nil, fmt.Errorf("%q: %s would itself be reaped by reap[%d]", n, e.Key.Label(), j)
		}
		comment := e.Key.Comment
		if comment == "" {
			comment = n
		}
		keys = append(keys, e.Key)
		lines = append(lines, e.Key.Marshal()+" "+strings.Join(strings.Fields(comment), " "))
	}
	return keys, lines, nil
}

// reapedBy returns the index of the reap rule that would remove k from a
// file (except lists honoured; a CA line is not considered). Rules with
// unused_days are left out: whether they match depends on the host.
func (r *Rules) reapedBy(k *sshkey.Key) (int, bool) {
	for _, rr := range r.reap {
		if hasFP(rr.except, k) || rr.unused > 0 {
			continue
		}
		if rr.fps != nil {
			if hasFP(rr.fps, k) {
				return rr.idx, true
			}
			continue
		}
		if config.TypeMatches(rr.typ, k) && (rr.maxBits == 0 || (k.Bits > 0 && k.Bits <= rr.maxBits)) {
			return rr.idx, true
		}
	}
	return 0, false
}

func autoReason(c config.ReapRule) string {
	switch {
	case c.Type != "" && c.MaxBits > 0:
		return fmt.Sprintf("type %s <= %d bits", c.Type, c.MaxBits)
	case c.Type != "":
		return "type " + c.Type
	case c.Name != "":
		return "listed: " + c.Name
	case c.Fingerprint == "":
		return "" // unused_days alone; the reason is the idle time
	}
	return "listed fingerprint"
}

func hasFP(set map[string]bool, k *sshkey.Key) bool {
	return set[k.SHA256()] || set[k.MD5()]
}

// Classify says what the rules would do with a key, without a file,
// login history or allowlist.
func (r *Rules) Classify(l sshkey.Line) (Action, string) { return r.ClassifyIn(l, Env{}) }

// ClassifyIn says what the rules would do with a key in env.
func (r *Rules) ClassifyIn(l sshkey.Line, env Env) (Action, string) {
	k := l.Key
	if k == nil {
		return Keep, ""
	}
	for _, rr := range r.replace {
		if hasFP(rr.old, k) {
			return Replace, rr.name
		}
	}
	ca := l.HasOption("cert-authority")
	for _, rr := range r.reap {
		if hasFP(rr.except, k) {
			continue
		}
		reason, idle := r.idle(rr, k, env)
		if !idle {
			continue
		}
		if rr.fps != nil {
			if hasFP(rr.fps, k) {
				return Reap, reason
			}
			continue
		}
		if (rr.typ == "" || config.TypeMatches(rr.typ, k)) && (rr.maxBits == 0 || (k.Bits > 0 && k.Bits <= rr.maxBits)) {
			if ca {
				// A CA key matched only by type: removing it silently would
				// cut off every certificate it signed. Report, don't touch.
				return Protected, "cert-authority matched by " + reason + "; reap it by fingerprint if you mean it"
			}
			return Reap, reason
		}
	}
	if r.reg != nil && r.reg.Lookup(k) == nil {
		if env.Strict && k.Known() {
			if ca {
				return Protected, "cert-authority that is not in the registry (allowlist); name it there, or reap it by fingerprint"
			}
			return Reap, AllowlistDetail
		}
		return Unknown, ""
	}
	return Keep, ""
}

type Change struct {
	Action Action
	Line   int // 1-based line in the original file (0 for added lines)
	FP     string
	Label  string // e.g. rsa-2048
	Name   string // registry name or "?"
	Detail string // reason / rule name
}

type FilePlan struct {
	Old, New string
	Changes  []Change
	// Unknown lists the keys that stay but that nobody named: not in the
	// registry and under no rule.
	Unknown  []Change
	Warnings []string
}

func (p FilePlan) Changed() bool { return p.Old != p.New }

// ContainsFP reports whether the planned content keeps a key with fp.
func (p FilePlan) ContainsFP(fp string) bool { return contentHas(p.New, fp) }

// OldContainsFP reports whether the original content had a key with fp.
func (p FilePlan) OldContainsFP(fp string) bool { return contentHas(p.Old, fp) }

func contentHas(content, fp string) bool {
	for _, raw := range sshkey.SplitLines(content) {
		if l := sshkey.ParseLine(raw); l.Key != nil && (l.Key.SHA256() == fp || l.Key.MD5() == fp) {
			return true
		}
	}
	return false
}

func (r *Rules) name(k *sshkey.Key) string {
	if r.reg != nil {
		if e := r.reg.Lookup(k); e != nil {
			return e.Name
		}
	}
	return "?"
}

// File plans one authorized_keys file, without login history or allowlist.
func (r *Rules) File(content string) FilePlan { return r.FileIn(content, Env{}) }

// FileIn plans one authorized_keys file in env.
func (r *Rules) FileIn(content string, env Env) FilePlan {
	p := FilePlan{Old: content}
	lines := sshkey.SplitLines(content)
	parsed := make([]sshkey.Line, len(lines))
	actions := make([]Action, len(lines))
	details := make([]string, len(lines))
	surviving := map[string]bool{} // fps of keys that stay as they are
	for i, raw := range lines {
		parsed[i] = sshkey.ParseLine(raw)
		actions[i], details[i] = r.ClassifyIn(parsed[i], env)
		if parsed[i].Err != nil {
			p.Warnings = append(p.Warnings, fmt.Sprintf("line %d: %v (kept as is)", i+1, parsed[i].Err))
		}
		if k := parsed[i].Key; k != nil && actions[i] != Reap && actions[i] != Replace {
			surviving[k.SHA256()] = true
		}
	}
	added := map[string]string{} // fp -> options it was added with
	var out []string
	for i, l := range parsed {
		k := l.Key
		switch actions[i] {
		case Replace:
			p.Changes = append(p.Changes, Change{Replace, i + 1, k.SHA256(), k.Label(), r.name(k), "rule " + details[i]})
			rr := r.replaceByName(details[i])
			for j, nk := range rr.newKeys {
				fp := nk.SHA256()
				opts := ""
				if rr.keepOpts {
					opts = l.Options
				}
				if surviving[fp] {
					continue // already authorized here, nothing to add
				}
				if prev, ok := added[fp]; ok {
					if prev != opts {
						p.Warnings = append(p.Warnings, fmt.Sprintf(
							"line %d: %s replaces keys with different options; kept options of the first one", i+1, fp))
					}
					continue
				}
				added[fp] = opts
				nl := rr.newLines[j]
				if opts != "" {
					nl = opts + " " + nl
				}
				out = append(out, nl)
				p.Changes = append(p.Changes, Change{Add, 0, fp, nk.Label(), r.name(nk), "rule " + rr.name})
			}
		case Reap:
			p.Changes = append(p.Changes, Change{Reap, i + 1, k.SHA256(), k.Label(), r.name(k), details[i]})
		default:
			if actions[i] == Protected {
				p.Changes = append(p.Changes, Change{Protected, i + 1, k.SHA256(), k.Label(), r.name(k), details[i]})
			}
			if actions[i] == Unknown {
				p.Unknown = append(p.Unknown, Change{Unknown, i + 1, k.SHA256(), k.Label(), "?", k.Comment})
			}
			out = append(out, lines[i])
		}
	}
	if p.New = strings.Join(out, "\n"); len(out) > 0 {
		p.New += "\n"
	}
	if !p.hasEdits() {
		p.New = p.Old // never rewrite a file just to normalize a trailing newline
	}
	return p
}

func (p FilePlan) hasEdits() bool {
	for _, c := range p.Changes {
		if c.Action == Reap || c.Action == Replace || c.Action == Add {
			return true
		}
	}
	return false
}

func (r *Rules) replaceByName(name string) replaceRule {
	for _, rr := range r.replace {
		if rr.name == name {
			return rr
		}
	}
	panic("plan: unknown replace rule " + name)
}

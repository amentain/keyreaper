package plan

import (
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/sshkey"
)

// expiryOption is the authorized_keys option sshd (OpenSSH 7.7 and later)
// stops accepting a key with.
const expiryOption = "expiry-time"

// Grant is a compiled grant rule: keys to add for some users on the hosts
// that match its globs.
type Grant struct {
	Rule    string
	Users   []string // empty: the login user
	Options string   // with expiry-time= of Expires, if set
	// Expires is the rule's expires as written, "" for a permanent grant.
	Expires string
	// Expiring: the options carry expiry-time=, from expires or by hand.
	Expiring bool
	expiry   config.Expiry
	Keys     []*sshkey.Key
	Lines    []string // "<type> <base64> [comment]", without options
	hosts    []string // globs, groups expanded
}

// Matches reports whether the grant applies to host.
func (g Grant) Matches(host string) bool {
	for _, p := range g.hosts {
		if ok, _ := path.Match(p, host); ok {
			return true
		}
	}
	return false
}

// Expired reports whether the grant's time is over, in any time zone: its
// keys are not rolled out any more.
func (g Grant) Expired(now time.Time) bool { return g.Expires != "" && g.expiry.Passed(now) }

// Line is key i as it goes into an authorized_keys file.
func (g Grant) Line(i int) string {
	if g.Options == "" {
		return g.Lines[i]
	}
	return g.Options + " " + g.Lines[i]
}

func (r *Rules) compileGrants(cfg *config.Config) []error {
	var errs []error
	for i, c := range cfg.Grant {
		label := c.Label(i)
		g := Grant{Rule: label, Users: c.Users, Options: strings.TrimSpace(c.Options),
			hosts: cfg.GroupHosts(c.Groups, c.Hosts)}
		g.Expiring = sshkey.Line{Options: g.Options}.HasOption(expiryOption)
		if exp := strings.TrimSpace(c.Expires); exp != "" {
			if g.Expiring {
				errs = append(errs, fmt.Errorf("%s: set expires or %s in options, not both", label, expiryOption))
			} else if e, err := config.ParseExpires(exp); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", label, err))
			} else {
				g.Expires, g.Expiring, g.expiry = exp, true, e
				if g.Options != "" {
					g.Options += ","
				}
				g.Options += expiryOption + `="` + e.Spec + `"`
			}
		}
		add := func(k *sshkey.Key, line string) {
			if j, ok := r.reapedBy(k); ok {
				errs = append(errs, fmt.Errorf("%s: key %s would itself be reaped by reap[%d]", label, k.Label(), j))
				return
			}
			for _, rr := range r.replace {
				if hasFP(rr.old, k) {
					errs = append(errs, fmt.Errorf("%s: key %s is an old key of replace rule %s", label, k.Label(), rr.name))
					return
				}
			}
			if g.Options != "" {
				l := sshkey.ParseLine(g.Options + " " + line)
				if l.Err != nil || l.Key == nil || l.Options != g.Options {
					errs = append(errs, fmt.Errorf("%s: bad options %q", label, g.Options))
					return
				}
			}
			g.Keys = append(g.Keys, k)
			g.Lines = append(g.Lines, line)
		}
		for _, n := range c.Keys {
			if config.IsName(n) {
				ks, lines, err := r.newByName(r.reg, n)
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: keys: %w", label, err))
					continue
				}
				for j := range ks {
					add(ks[j], lines[j])
				}
				continue
			}
			k, err := sshkey.ParseAuthorizedKey(n)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", label, err))
				continue
			}
			add(k, strings.Join(strings.Fields(n), " "))
		}
		r.grants = append(r.grants, g)
	}
	return errs
}

// Grants returns the grant rules that apply to host, in config order.
func (r *Rules) Grants(host string) []Grant {
	var out []Grant
	for _, g := range r.grants {
		if g.Matches(host) {
			out = append(out, g)
		}
	}
	return out
}

// GrantFile appends key i of g to the file plan.
func (r *Rules) GrantFile(p *FilePlan, g Grant, i int) {
	if p.New != "" && !strings.HasSuffix(p.New, "\n") {
		p.New += "\n"
	}
	p.New += g.Line(i) + "\n"
	k := g.Keys[i]
	p.Changes = append(p.Changes, Change{Add, 0, k.SHA256(), k.Label(), r.name(k), g.detail()})
}

func (g Grant) detail() string {
	if g.Expires != "" {
		return "grant " + g.Rule + ", expires " + g.Expires
	}
	return "grant " + g.Rule
}

// Permanent reports whether the planned content has the key with fp on a
// line without an expiry time.
func (p FilePlan) Permanent(fp string) bool {
	for _, raw := range sshkey.SplitLines(p.New) {
		if l := sshkey.ParseLine(raw); l.Key != nil && l.Key.SHA256() == fp && !l.HasOption(expiryOption) {
			return true
		}
	}
	return false
}

// GrantSet adds key i of g to a RouterOS key set plan.
func (r *Rules) GrantSet(p *SetPlan, g Grant, i int) {
	k := g.Keys[i]
	p.Add = append(p.Add, g.Lines[i])
	p.AddFPs = append(p.AddFPs, k.SHA256())
	p.Changes = append(p.Changes, Change{Add, 0, k.SHA256(), k.Label(), r.name(k), "grant " + g.Rule})
}

// Keeps reports whether the key set ends up with a key of fingerprint fp,
// given the keys the plan was made for.
func (p SetPlan) Keeps(keys []*sshkey.Key, fp string) bool {
	removed := map[int]bool{}
	for _, i := range p.Remove {
		removed[i] = true
	}
	for i, k := range keys {
		if !removed[i] && k.SHA256() == fp {
			return true
		}
	}
	for _, f := range p.AddFPs {
		if f == fp {
			return true
		}
	}
	return false
}

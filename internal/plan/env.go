package plan

import (
	"fmt"
	"path"

	"github.com/amentain/keyreaper/internal/sshkey"
)

// Env is what the rules need to know about a key store beyond its keys:
// the host it is on and what that host's sshd logs say.
type Env struct {
	// Idle is for how many days a key has provably not been used to log
	// in (negative: unknown). nil: no login history, and no unused_days
	// rule matches.
	Idle func(k *sshkey.Key) int
	// Strict: the host is under the allowlist; keys that are not in the
	// registry are reaped.
	Strict bool
}

// AllowlistDetail is the Detail of a change that reaps a key because the
// allowlist does not have it.
const AllowlistDetail = "not in the registry (allowlist)"

// idle reports whether rr's unused_days lets it match k in env, and the
// reason to show: the rule's own plus how long the key has been idle.
func (r *Rules) idle(rr reapRule, k *sshkey.Key, env Env) (string, bool) {
	if rr.unused == 0 {
		return rr.reason, true
	}
	if env.Idle == nil || r.sown[k.SHA256()] {
		return "", false
	}
	d := env.Idle(k)
	if d < rr.unused {
		return "", false
	}
	s := fmt.Sprintf("no login for %d+ days", d)
	if rr.reason != "" {
		s = rr.reason + ", " + s
	}
	return s, true
}

// Sown reports whether a replace or grant rule adds k; unused_days rules
// leave such keys alone.
func (r *Rules) Sown(k *sshkey.Key) bool { return r.sown[k.SHA256()] }

// MaxUnusedDays is the longest unused_days of any reap rule; 0 if no rule
// needs the login history.
func (r *Rules) MaxUnusedDays() int {
	n := 0
	for _, rr := range r.reap {
		n = max(n, rr.unused)
	}
	return n
}

// Strict reports whether host is under the allowlist in this run.
func (r *Rules) Strict(host string) bool {
	if r.strictOff != "" {
		return false
	}
	for _, p := range r.strict {
		if ok, _ := path.Match(p, host); ok {
			return true
		}
	}
	return false
}

// HasAllowlist reports whether the config puts any host under the
// allowlist.
func (r *Rules) HasAllowlist() bool { return len(r.strict) > 0 }

// DisableAllowlist turns the allowlist off for this run: with a registry
// that is not complete, known keys would look unknown and be reaped.
func (r *Rules) DisableAllowlist(why string) { r.strictOff = why }

// AllowlistOff is why the allowlist is not enforced, or "".
func (r *Rules) AllowlistOff() string {
	if !r.HasAllowlist() {
		return ""
	}
	return r.strictOff
}

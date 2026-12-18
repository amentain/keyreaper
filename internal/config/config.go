// Package config loads, validates and edits the keyreaper config
// (~/.config/keyreaper/config.yml by default).
package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/amentain/keyreaper/internal/sshkey"
)

type Config struct {
	Inventory Inventory     `yaml:"inventory" json:"inventory"`
	Registry  Registry      `yaml:"registry" json:"registry"`
	Reap      []ReapRule    `yaml:"reap" json:"reap"`
	Replace   []ReplaceRule `yaml:"replace" json:"replace"`
	Grant     []GrantRule   `yaml:"grant" json:"grant"`
	Allowlist Allowlist     `yaml:"allowlist" json:"allowlist"`
	Hostkeys  Hostkeys      `yaml:"hostkeys" json:"hostkeys"`
}

// Hostkeys says what "keyreaper hostkeys" does to sshd host keys.
type Hostkeys struct {
	// Retire removes matching host keys from the hosts.
	Retire []HostkeyRule `yaml:"retire" json:"retire"`
	// Ensure lists key types (ed25519, rsa, ecdsa) every host must have;
	// a missing one is generated.
	Ensure []string `yaml:"ensure" json:"ensure"`
}

// HostkeyRule matches host keys by type ("rsa", "ssh-dss", ...) and,
// with MaxBits, only those of at most that many bits.
type HostkeyRule struct {
	Type    string `yaml:"type" json:"type"`
	MaxBits int    `yaml:"max_bits" json:"max_bits"`
}

// Matches reports whether the rule covers the key.
func (r HostkeyRule) Matches(k *sshkey.Key) bool {
	return TypeMatches(r.Type, k) && (r.MaxBits == 0 || (k.Bits > 0 && k.Bits <= r.MaxBits))
}

type Inventory struct {
	Sources []Source `yaml:"sources" json:"sources"`
	// User to log in as; empty means whatever ssh_config says.
	User string `yaml:"user" json:"user"`
	// Identity keyreaper connects with; empty means ssh defaults / agent.
	Identity string `yaml:"identity" json:"identity"`
	// Identity used to prove access after a change. Defaults to Identity.
	// Set it to your *new* key when you are replacing the key you log in with.
	VerifyIdentity string `yaml:"verify_identity" json:"verify_identity"`
	// Run remote scripts through "sudo -n" (for non-root logins).
	Sudo bool `yaml:"sudo" json:"sudo"`
	// Hosts (globs) where "doas -n" is used instead (OpenBSD, FreeBSD),
	// whatever Sudo says. ["*"] for every host.
	Doas []string `yaml:"doas" json:"doas"`
	// Hosts (globs) known to be MikroTik RouterOS. Others are detected:
	// this only saves a round trip.
	RouterOS []string `yaml:"routeros" json:"routeros"`
	// Groups name sets of inventory hosts (globs over the hosts the sources
	// list), for grant rules and --group.
	Groups     map[string][]string `yaml:"groups" json:"groups"`
	Parallel   int                 `yaml:"parallel" json:"parallel"`
	SSHOptions []string            `yaml:"ssh_options" json:"ssh_options"`
}

type Source struct {
	SSHConfig string   `yaml:"ssh_config" json:"ssh_config"`
	File      string   `yaml:"file" json:"file"`
	Hosts     []string `yaml:"hosts" json:"hosts"`
}

type Registry struct {
	Keys   []RegKey `yaml:"keys" json:"keys"`
	GitHub []string `yaml:"github" json:"github"`
	GitLab []string `yaml:"gitlab" json:"gitlab"`
	Local  []string `yaml:"local" json:"local"`
}

type RegKey struct {
	Name        string `yaml:"name" json:"name"`
	Key         string `yaml:"key" json:"key"`
	Fingerprint string `yaml:"fingerprint" json:"fingerprint"`
}

// ReapRule removes matching keys. Exactly one of Fingerprint, Name, Type;
// UnusedDays narrows that, or stands alone for "any key".
type ReapRule struct {
	Fingerprint string `yaml:"fingerprint" json:"fingerprint"`
	Name        string `yaml:"name" json:"name"`
	Type        string `yaml:"type" json:"type"`
	MaxBits     int    `yaml:"max_bits" json:"max_bits"`
	// UnusedDays: only keys that the host's sshd logs prove unused for
	// at least this many days. Where the logs cannot prove it, the rule
	// does not match.
	UnusedDays int      `yaml:"unused_days" json:"unused_days"`
	Except     []string `yaml:"except" json:"except"`
	Reason     string   `yaml:"reason" json:"reason"`
}

// Allowlist names the strict hosts: there, every key that is not in the
// registry is reaped. Off unless Groups or Hosts is set.
type Allowlist struct {
	Groups []string `yaml:"groups" json:"groups"` // names from inventory.groups
	Hosts  []string `yaml:"hosts" json:"hosts"`   // host globs
}

// Enabled reports whether any host is strict.
func (a Allowlist) Enabled() bool { return len(a.Groups)+len(a.Hosts) > 0 }

// ReplaceRule swaps any of Old (names or fingerprints) for all of New.
// Each New entry is a public key line, or a registry name whose keys
// (all of them, e.g. every key of a GitHub user) are added.
type ReplaceRule struct {
	Name        string   `yaml:"name" json:"name"`
	Old         []string `yaml:"old" json:"old"`
	New         []string `yaml:"new" json:"new"`
	KeepOptions *bool    `yaml:"keep_options" json:"keep_options"`
}

func (r ReplaceRule) KeepOpts() bool { return r.KeepOptions == nil || *r.KeepOptions }

// GrantRule adds Keys to the authorized keys of Users on every host of
// Groups and Hosts. Keys are public key lines or registry names, as in
// replace.new.
type GrantRule struct {
	Name   string   `yaml:"name" json:"name"`
	Keys   []string `yaml:"keys" json:"keys"`
	Groups []string `yaml:"groups" json:"groups"` // names from inventory.groups
	Hosts  []string `yaml:"hosts" json:"hosts"`   // host globs
	// Users whose keys get them; empty means the user keyreaper logs in as.
	Users []string `yaml:"users" json:"users"`
	// Options to put in front of each key, e.g. from="10.0.0.0/8",no-pty.
	Options string `yaml:"options" json:"options"`
	// Expires makes the access temporary: sshd refuses the keys from this
	// time on (expiry-time=). "2027-01-31" or "2027-01-31 18:00", in the
	// host's time zone, or UTC with a trailing Z.
	Expires string `yaml:"expires" json:"expires"`
}

// Label names the rule in messages.
func (r GrantRule) Label(i int) string {
	if r.Name != "" {
		return r.Name
	}
	return fmt.Sprintf("grant[%d]", i)
}

// Load reads, decodes and validates a config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := decode(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	base := filepath.Dir(path)
	c.Inventory.Identity = ExpandPath(c.Inventory.Identity, base)
	c.Inventory.VerifyIdentity = ExpandPath(c.Inventory.VerifyIdentity, base)
	if c.Inventory.VerifyIdentity == "" {
		c.Inventory.VerifyIdentity = c.Inventory.Identity
	}
	for i := range c.Inventory.Sources {
		s := &c.Inventory.Sources[i]
		s.SSHConfig = ExpandPath(s.SSHConfig, base)
		s.File = ExpandPath(s.File, base)
	}
	for i, p := range c.Registry.Local {
		c.Registry.Local[i] = ExpandPath(p, base)
	}
	if c.Inventory.Parallel <= 0 {
		c.Inventory.Parallel = 8
	}
	return &c, c.Validate()
}

// Validate checks rule structure. Name resolution happens in the registry.
func (c *Config) Validate() error {
	var errs []error
	for i, k := range c.Registry.Keys {
		if k.Name == "" {
			errs = append(errs, fmt.Errorf("registry.keys[%d]: name is required", i))
		}
		if (k.Key == "") == (k.Fingerprint == "") {
			errs = append(errs, fmt.Errorf("registry.keys[%d] (%s): set exactly one of key, fingerprint", i, k.Name))
		}
		if k.Key != "" {
			if _, err := sshkey.ParseAuthorizedKey(k.Key); err != nil {
				errs = append(errs, fmt.Errorf("registry.keys[%d] (%s): %v", i, k.Name, err))
			}
		}
		if k.Fingerprint != "" {
			if _, ok := sshkey.NormalizeFingerprint(k.Fingerprint); !ok {
				errs = append(errs, fmt.Errorf("registry.keys[%d] (%s): bad fingerprint %q", i, k.Name, k.Fingerprint))
			}
		}
	}
	for i, r := range c.Reap {
		n := 0
		for _, s := range []string{r.Fingerprint, r.Name, r.Type} {
			if s != "" {
				n++
			}
		}
		if n > 1 || (n == 0 && r.UnusedDays == 0) {
			errs = append(errs, fmt.Errorf("reap[%d]: set exactly one of fingerprint, name, type (or unused_days alone)", i))
		}
		if r.UnusedDays < 0 {
			errs = append(errs, fmt.Errorf("reap[%d]: unused_days must be positive", i))
		}
		if r.MaxBits != 0 && r.Type == "" {
			errs = append(errs, fmt.Errorf("reap[%d]: max_bits only works with type", i))
		}
		if r.Fingerprint != "" {
			if _, ok := sshkey.NormalizeFingerprint(r.Fingerprint); !ok {
				errs = append(errs, fmt.Errorf("reap[%d]: bad fingerprint %q", i, r.Fingerprint))
			}
		}
	}
	for i, r := range c.Replace {
		label := r.Name
		if label == "" {
			label = fmt.Sprintf("replace[%d]", i)
		}
		if len(r.Old) == 0 || len(r.New) == 0 {
			errs = append(errs, fmt.Errorf("%s: old and new must both be non-empty", label))
		}
		for _, n := range r.New {
			if IsName(n) {
				continue // resolved against the registry by plan.Compile
			}
			if _, err := sshkey.ParseAuthorizedKey(n); err != nil {
				errs = append(errs, fmt.Errorf("%s: new key: %v", label, err))
			}
			// Whether a reap rule would remove it is checked by plan.Compile,
			// which knows the registry (names, except lists).
		}
	}
	for name, pats := range c.Inventory.Groups {
		if len(pats) == 0 {
			errs = append(errs, fmt.Errorf("inventory.groups.%s: empty group", name))
		}
		for _, p := range pats {
			if _, err := path.Match(p, ""); err != nil {
				errs = append(errs, fmt.Errorf("inventory.groups.%s: bad glob %q", name, p))
			}
		}
	}
	for _, p := range c.Inventory.Doas {
		if _, err := path.Match(p, ""); err != nil {
			errs = append(errs, fmt.Errorf("inventory.doas: bad glob %q", p))
		}
	}
	for _, g := range c.Allowlist.Groups {
		if _, ok := c.Inventory.Groups[g]; !ok {
			errs = append(errs, fmt.Errorf("allowlist: unknown group %q (not in inventory.groups)", g))
		}
	}
	for _, h := range c.Allowlist.Hosts {
		if _, err := path.Match(h, ""); err != nil {
			errs = append(errs, fmt.Errorf("allowlist: bad host glob %q", h))
		}
	}
	for i, r := range c.Grant {
		label := r.Label(i)
		if len(r.Keys) == 0 {
			errs = append(errs, fmt.Errorf("%s: keys must be non-empty", label))
		}
		if len(r.Groups)+len(r.Hosts) == 0 {
			errs = append(errs, fmt.Errorf("%s: set groups or hosts (a grant never goes to every host by default)", label))
		}
		for _, g := range r.Groups {
			if _, ok := c.Inventory.Groups[g]; !ok {
				errs = append(errs, fmt.Errorf("%s: unknown group %q (not in inventory.groups)", label, g))
			}
		}
		for _, h := range r.Hosts {
			if _, err := path.Match(h, ""); err != nil {
				errs = append(errs, fmt.Errorf("%s: bad host glob %q", label, h))
			}
		}
		for _, u := range r.Users {
			if u == "" || strings.ContainsAny(u, " \t:/") {
				errs = append(errs, fmt.Errorf("%s: bad user name %q", label, u))
			}
		}
		if r.Expires != "" {
			if _, err := ParseExpires(r.Expires); err != nil {
				errs = append(errs, fmt.Errorf("%s: %v", label, err))
			}
		}
		for _, k := range r.Keys {
			if IsName(k) {
				continue // resolved against the registry by plan.Compile
			}
			if _, err := sshkey.ParseAuthorizedKey(k); err != nil {
				errs = append(errs, fmt.Errorf("%s: key: %v", label, err))
			}
			// Options and reap conflicts are checked by plan.Compile.
		}
	}
	for i, r := range c.Hostkeys.Retire {
		if r.Type == "" {
			errs = append(errs, fmt.Errorf("hostkeys.retire[%d]: type is required", i))
		}
		if r.MaxBits < 0 {
			errs = append(errs, fmt.Errorf("hostkeys.retire[%d]: bad max_bits", i))
		}
	}
	for i, t := range c.Hostkeys.Ensure {
		if t != "ed25519" && t != "rsa" && t != "ecdsa" {
			errs = append(errs, fmt.Errorf("hostkeys.ensure[%d]: %q is not one of ed25519, rsa, ecdsa", i, t))
		}
	}
	return errors.Join(errs...)
}

// GroupHosts returns the host globs a grant rule applies to: its own
// hosts plus the globs of its groups.
func (c *Config) GroupHosts(groups, hosts []string) []string {
	var out []string
	for _, g := range groups {
		out = append(out, c.Inventory.Groups[g]...)
	}
	return append(out, hosts...)
}

// IsName reports whether a replace.new entry is a registry name rather
// than a key line ("<type> <base64> [comment]"): a name is one word.
func IsName(s string) bool { return len(strings.Fields(s)) == 1 }

// TypeMatches matches a rule type ("rsa", "ssh-rsa", "ecdsa", ...) to a key.
func TypeMatches(ruleType string, k *sshkey.Key) bool {
	t := strings.ToLower(ruleType)
	return t == k.Type || t == k.Family() || t == strings.TrimSuffix(k.Type, "-cert-v01@openssh.com")
}

// ExpandPath expands ~ and makes relative paths relative to base.
func ExpandPath(p, base string) string {
	if p == "" {
		return ""
	}
	if p == "~" || strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			p = filepath.Join(h, p[1:])
		}
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(base, p)
	}
	return p
}

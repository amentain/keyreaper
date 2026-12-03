// Package config loads, validates and edits the keyreaper config
// (~/.config/keyreaper/config.yml by default).
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/amentain/keyreaper/internal/sshkey"
)

type Config struct {
	Inventory Inventory     `yaml:"inventory" json:"inventory"`
	Registry  Registry      `yaml:"registry" json:"registry"`
	Reap      []ReapRule    `yaml:"reap" json:"reap"`
	Replace   []ReplaceRule `yaml:"replace" json:"replace"`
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
	// Hosts (globs) known to be MikroTik RouterOS. Others are detected:
	// this only saves a round trip.
	RouterOS   []string `yaml:"routeros" json:"routeros"`
	Parallel   int      `yaml:"parallel" json:"parallel"`
	SSHOptions []string `yaml:"ssh_options" json:"ssh_options"`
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

// ReapRule removes matching keys. Exactly one of Fingerprint, Name, Type.
type ReapRule struct {
	Fingerprint string   `yaml:"fingerprint" json:"fingerprint"`
	Name        string   `yaml:"name" json:"name"`
	Type        string   `yaml:"type" json:"type"`
	MaxBits     int      `yaml:"max_bits" json:"max_bits"`
	Except      []string `yaml:"except" json:"except"`
	Reason      string   `yaml:"reason" json:"reason"`
}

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
		if n != 1 {
			errs = append(errs, fmt.Errorf("reap[%d]: set exactly one of fingerprint, name, type", i))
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
	return errors.Join(errs...)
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

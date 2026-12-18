package config

import (
	"strings"
	"testing"
)

func TestValidateUnusedDaysAndAllowlist(t *testing.T) {
	ok := Config{
		Inventory: Inventory{Groups: map[string][]string{"db": {"db-*"}}},
		Reap:      []ReapRule{{UnusedDays: 180}, {Type: "rsa", UnusedDays: 30}, {Type: "dsa"}},
		Allowlist: Allowlist{Groups: []string{"db"}, Hosts: []string{"bastion-*"}},
	}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if !ok.Allowlist.Enabled() || (Allowlist{}).Enabled() {
		t.Fatal("Enabled")
	}
	for want, c := range map[string]Config{
		"reap[0]: set exactly one of":      {Reap: []ReapRule{{}}},
		"reap[0]: set exactly one of ":     {Reap: []ReapRule{{Type: "rsa", Name: "x", UnusedDays: 3}}},
		"unused_days must be positive":     {Reap: []ReapRule{{Type: "rsa", UnusedDays: -1}}},
		`allowlist: unknown group "db"`:    {Allowlist: Allowlist{Groups: []string{"db"}}},
		`allowlist: bad host glob "web-["`: {Allowlist: Allowlist{Hosts: []string{"web-["}}},
		"max_bits only works with type":    {Reap: []ReapRule{{UnusedDays: 9, MaxBits: 2048}}},
	} {
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}

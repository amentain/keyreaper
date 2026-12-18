//go:build !noyaml

package config

import "testing"

// YAML reads a bare 2027-01-31 as a timestamp; it must still arrive as
// written, quoted or not.
func TestExpiresFromYAML(t *testing.T) {
	src := "grant:\n" +
		"  - {keys: [a], hosts: [h], expires: 2027-01-31}\n" +
		"  - {keys: [a], hosts: [h], expires: \"2027-01-31\"}\n" +
		"  - {keys: [a], hosts: [h], expires: 2027-01-31 18:00Z}\n" +
		"  - {keys: [a], hosts: [h], expires: 2027-01-31T18:00:00Z}\n"
	var c Config
	if err := decode([]byte(src), &c); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"2027-01-31", "2027-01-31", "2027-01-31 18:00Z", "2027-01-31T18:00:00Z"} {
		if got := c.Grant[i].Expires; got != want {
			t.Errorf("grant[%d]: got %q, want %q", i, got, want)
		}
		if _, err := ParseExpires(c.Grant[i].Expires); err != nil {
			t.Error(err)
		}
	}
}

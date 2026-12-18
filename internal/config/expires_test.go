package config

import (
	"testing"
	"time"
)

func TestParseExpires(t *testing.T) {
	for in, want := range map[string]struct {
		spec string
		utc  bool
	}{
		"2027-01-31":           {"20270131", false},
		" 2027-01-31Z ":        {"20270131Z", true},
		"2027-01-31 18:00":     {"202701311800", false},
		"2027-01-31T18:00Z":    {"202701311800Z", true},
		"2027-01-31 18:00:30":  {"20270131180030", false},
		"2027-01-31T18:00:30z": {"20270131180030Z", true},
	} {
		e, err := ParseExpires(in)
		if err != nil || e.Spec != want.spec || e.UTC != want.utc {
			t.Errorf("%q: got %+v, %v; want %+v", in, e, err, want)
		}
	}
	for _, in := range []string{"", "tomorrow", "2027-02-30", "31.01.2027", "20270131", "2027-01-31 25:00", "2027-01-31 18", `2027-01-31",no-pty="`} {
		if e, err := ParseExpires(in); err == nil {
			t.Errorf("%q: accepted as %+v", in, e)
		}
	}
}

func TestExpiryPassed(t *testing.T) {
	at := func(s string) time.Time {
		tm, err := time.Parse(time.RFC3339, s)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	utc, _ := ParseExpires("2027-01-31 18:00Z")
	if utc.Passed(at("2027-01-31T17:59:59Z")) || !utc.Passed(at("2027-01-31T18:00:00Z")) {
		t.Error("a UTC time passes exactly then")
	}
	// In the host's zone: over for certain only once it is over at UTC-12.
	local, _ := ParseExpires("2027-01-31")
	if local.Passed(at("2027-01-31T11:59:59Z")) || !local.Passed(at("2027-01-31T12:00:00Z")) {
		t.Error("a host-local time passes 12 hours after its UTC reading")
	}
}

func TestValidateGrantExpires(t *testing.T) {
	c := Config{Grant: []GrantRule{{Name: "tmp", Keys: []string{"alice"}, Hosts: []string{"*"}, Expires: "next week"}}}
	if err := c.Validate(); err == nil || err.Error() != `tmp: bad expires "next week" (want 2027-01-31 or 2027-01-31 18:00, Z at the end for UTC)` {
		t.Fatalf("got %v", err)
	}
	c.Grant[0].Expires = "2027-01-31"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

package config

import (
	"fmt"
	"strings"
	"time"
)

// Expiry is a parsed grant.expires value.
type Expiry struct {
	// Spec is the time as sshd's expiry-time= option takes it:
	// YYYYMMDD or YYYYMMDDHHMM[SS], with a trailing Z for UTC.
	Spec string
	// Time is the moment read as UTC.
	Time time.Time
	// UTC is false when the host reads the time in its own time zone
	// (no trailing Z), so Time may be up to half a day off.
	UTC bool
}

var expiryLayouts = []struct{ in, out string }{
	{"2006-01-02", "20060102"},
	{"2006-01-02 15:04", "200601021504"},
	{"2006-01-02 15:04:05", "20060102150405"},
}

// ParseExpires parses grant.expires: "2027-01-31", "2027-01-31 18:00" or
// "2027-01-31 18:00:00" ("T" works as the separator too), optionally
// followed by "Z" for UTC. Without it the time is in the host's zone.
func ParseExpires(s string) (Expiry, error) {
	v := strings.TrimSpace(s)
	utc := strings.HasSuffix(v, "Z") || strings.HasSuffix(v, "z")
	if utc {
		v = v[:len(v)-1]
	}
	v = strings.Replace(v, "T", " ", 1)
	for _, l := range expiryLayouts {
		if t, err := time.Parse(l.in, v); err == nil {
			e := Expiry{Spec: t.Format(l.out), Time: t, UTC: utc}
			if utc {
				e.Spec += "Z"
			}
			return e, nil
		}
	}
	return Expiry{}, fmt.Errorf("bad expires %q (want 2027-01-31 or 2027-01-31 18:00, Z at the end for UTC)", s)
}

// Passed reports whether the time is over for certain, whatever time zone
// the host is in.
func (e Expiry) Passed(now time.Time) bool {
	t := e.Time
	if !e.UTC {
		t = t.Add(12 * time.Hour) // the westernmost zone is UTC-12
	}
	return !now.Before(t)
}

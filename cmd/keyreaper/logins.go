package main

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/state"
)

// fetchLogins reads what the host's sshd logs say about its keys. It
// always returns something; Problem says why there is nothing to use.
func fetchLogins(ctx context.Context, r remote.Runner, d *remote.HostData) *remote.Logins {
	switch {
	case d.Platform == remote.RouterOS:
		return &remote.Logins{Problem: "RouterOS does not log which key logged in"}
	case d.AKFSource == "dropbear":
		return &remote.Logins{Problem: "dropbear logs are not read, only OpenSSH's"}
	}
	paths := make([]string, len(d.Files))
	for i, f := range d.Files {
		paths[i] = f.Path
	}
	l, err := remote.FetchLogins(ctx, r, paths)
	if err != nil {
		return &remote.Logins{Problem: "reading the sshd logs failed: " + err.Error()}
	}
	return l
}

// lastLogin is what scan records for a key in file: its last login (UTC,
// RFC 3339; "" if the logs have none) and for how many days it has
// provably been idle (nil: unknown).
func lastLogin(l *remote.Logins, file remote.File, k *sshkey.Key) (string, *int) {
	if !l.Usable() {
		return "", nil
	}
	last := ""
	if t, ok := l.Last(file.User, k.SHA256(), k.MD5()); ok {
		last = t.UTC().Format(time.RFC3339)
	}
	d := l.Idle(file.User, file.Path, k.SHA256(), k.MD5())
	if d < 0 {
		return last, nil
	}
	return last, &d
}

// env is what the rules get to know about one key file of a host.
func (a *app) env(f fetched, file remote.File) plan.Env {
	e := plan.Env{Strict: a.rules.Strict(f.host)}
	if f.logins.Usable() {
		e.Idle = func(k *sshkey.Key) int { return f.logins.Idle(file.User, file.Path, k.SHA256(), k.MD5()) }
	}
	return e
}

// tooFresh is the note for a key file that changed so recently that an
// unused_days rule has to wait, although the logs show a key in it that
// has been quiet long enough: the key may have been added by that change.
func (a *app) tooFresh(l *remote.Logins, file remote.File) string {
	need := a.rules.MaxUnusedDays()
	age, ok := l.FileAge(file.Path)
	if need == 0 || !l.Usable() || !ok || age >= need || l.Days() < need {
		return ""
	}
	for _, raw := range sshkey.SplitLines(file.Content) {
		k := sshkey.ParseLine(raw).Key
		if k == nil || a.rules.Sown(k) {
			continue
		}
		if _, used := l.Last(file.User, k.SHA256(), k.MD5()); !used {
			return fmt.Sprintf("%s changed %d days ago: unused_days rules wait until its keys have provably been there long enough", file.Path, age)
		}
	}
	return ""
}

// runNotes are the remarks about a whole plan rather than one host.
func (a *app) runNotes(plans []hostPlan) []string {
	var notes []string
	if why := a.rules.AllowlistOff(); why != "" {
		notes = append(notes, "allowlist not enforced: "+why)
	}
	if need := a.rules.MaxUnusedDays(); need > 0 {
		var short []string
		for _, hp := range plans {
			switch {
			case hp.err != nil:
			case !hp.logins.Usable():
				short = append(short, fmt.Sprintf("%s (%s)", hp.host, hp.logins.Problem))
			case hp.logins.Days() < need:
				short = append(short, fmt.Sprintf("%s (%s, %d days)", hp.host, hp.logins.Source, hp.logins.Days()))
			}
		}
		if n := len(short); n > 0 {
			if n > 5 {
				short = append(short[:5], fmt.Sprintf("and %d more", n-5))
			}
			notes = append(notes, fmt.Sprintf("unused_days: on %d hosts the sshd logs are missing or shorter than %d days, "+
				"so no key is reaped as unused there: %s", n, need, strings.Join(short, "; ")))
		}
	}
	return notes
}

// whoisLogin is the last-login remark of one key occurrence in whois.
func whoisLogin(k state.KeyRecord) string {
	if len(k.LastLogin) >= 10 {
		return "  last login " + k.LastLogin[:10]
	}
	if k.Idle != nil {
		return "  no login in the logs"
	}
	return ""
}

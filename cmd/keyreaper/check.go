package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/remote"
)

// unknownKeys are the keys of one store (a file, or a RouterOS user's
// keys) that stay although nobody named them.
type unknownKeys struct {
	path, user string
	keys       []plan.Change
}

// planJSON is the document "plan --json" and "check --json" print.
type planJSON struct {
	Time    string      `json:"time"`
	Hosts   []hostJSON  `json:"hosts"`
	Notes   []string    `json:"notes,omitempty"`
	Summary summaryJSON `json:"summary"`
}

type hostJSON struct {
	Host    string   `json:"host"`
	Error   string   `json:"error,omitempty"` // unreachable; nothing else is known then
	OS      string   `json:"os,omitempty"`
	Login   string   `json:"login,omitempty"`
	Blocked string   `json:"blocked,omitempty"` // why apply would skip the host
	Notes   []string `json:"notes,omitempty"`
	// Logs and LogDays: the sshd logs behind unused_days rules. Absent
	// when no such rule asked for them or there is no usable log.
	Logs    string       `json:"logs,omitempty"`
	LogDays int          `json:"log_days,omitempty"`
	Changes []changeJSON `json:"changes"`
	// Unknown: keys that stay, but are in no registry and under no rule.
	Unknown []changeJSON `json:"unknown"`
}

type changeJSON struct {
	Path    string      `json:"path"`
	User    string      `json:"user"`
	NewFile bool        `json:"new_file,omitempty"`
	Action  plan.Action `json:"action"` // reap, replace, add, protected, unknown
	Line    int         `json:"line,omitempty"`
	FP      string      `json:"fingerprint,omitempty"`
	Label   string      `json:"type"`
	Name    string      `json:"name"`
	Detail  string      `json:"detail,omitempty"` // the rule or reason; for unknown, the key's comment
}

// summaryJSON counts like the last line of the text plan (blocked hosts
// are not in hosts/files/removed/added), plus what check goes by.
type summaryJSON struct {
	Hosts       int `json:"hosts"`
	Files       int `json:"files"`
	Removed     int `json:"removed"`
	Added       int `json:"added"`
	Blocked     int `json:"blocked"`
	Unreachable int `json:"unreachable"`
	// Pending: changes waiting on any host, blocked ones included.
	Pending   int `json:"pending"`
	Protected int `json:"protected"`
	Unknown   int `json:"unknown"`
}

func (a *app) planDoc(plans []hostPlan) planJSON {
	doc := planJSON{Time: time.Now().UTC().Format(time.RFC3339), Notes: a.runNotes(plans)}
	s := &doc.Summary
	for _, hp := range plans {
		h := hostJSON{Host: hp.host, Changes: []changeJSON{}, Unknown: []changeJSON{}}
		if hp.err != nil {
			h.Error = hp.err.Error()
			s.Unreachable++
			doc.Hosts = append(doc.Hosts, h)
			continue
		}
		h.OS, h.Login, h.Blocked, h.Notes = hp.data.OS, hp.data.LoginUser, hp.blocked, hp.notes
		if hp.logins.Usable() {
			h.Logs, h.LogDays = hp.logins.Source, hp.logins.Days()
		}
		add := func(path, user string, newFile bool, cs []plan.Change) {
			for _, c := range cs {
				h.Changes = append(h.Changes, changeJSON{path, user, newFile, c.Action, c.Line, c.FP, c.Label, c.Name, c.Detail})
				switch {
				case c.Action == plan.Protected:
					s.Protected++
					continue
				case c.Action == plan.Add && hp.blocked == "":
					s.Added++
				case c.Action != plan.Add && hp.blocked == "":
					s.Removed++
				}
				s.Pending++
			}
		}
		for _, f := range hp.files {
			add(f.file.Path, f.file.User, f.file.Missing, f.plan.Changes)
		}
		for _, r := range hp.ros {
			add(remote.ROSKeysPath, r.user, false, r.plan.Changes)
		}
		// A file that does not change still reports its protected CA keys.
		for _, f := range hp.kept {
			add(f.file.Path, f.file.User, false, f.plan.Changes)
		}
		for _, u := range hp.unknown {
			for _, c := range u.keys {
				h.Unknown = append(h.Unknown, changeJSON{u.path, u.user, false, c.Action, c.Line, c.FP, c.Label, c.Name, c.Detail})
				s.Unknown++
			}
		}
		switch {
		case hp.blocked != "":
			s.Blocked++
		case hp.changes():
			s.Hosts++
			s.Files += hp.stores()
		}
		doc.Hosts = append(doc.Hosts, h)
	}
	return doc
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// Exit codes of check, besides 0 and 1.
const (
	exitUnchecked = 3 // no drift seen, but some hosts could not be read
	exitDrift     = 4
)

func cmdCheck(ctx context.Context, args []string) (int, error) {
	fs, c := commonFlags("check")
	jsonOut := fs.Bool("json", false, "print the findings as JSON (the document of \"plan --json\") instead of text")
	ignoreUnknown := fs.Bool("ignore-unknown", false, "do not count keys that nobody named as drift; only the rules")
	if err := parse(fs, args); err != nil {
		return 2, err
	}
	a, err := newApp(ctx, c, false)
	if err != nil {
		return 1, err
	}
	defer a.close()
	a.logins = a.rules.MaxUnusedDays() > 0
	var plans []hostPlan
	for _, f := range a.fetchAll(ctx) {
		plans = append(plans, a.planHost(f))
	}
	doc := a.planDoc(plans)
	code := a.checkCode(doc, *ignoreUnknown)
	if *jsonOut {
		if err := writeJSON(os.Stdout, doc); err != nil {
			return 1, err
		}
		return code, nil
	}
	printCheck(os.Stdout, doc, *ignoreUnknown)
	return code, nil
}

// drift is what check counts: every change a plan would make, CA keys a
// rule matched but will not remove, and keys nobody named.
func drift(s summaryJSON, ignoreUnknown bool) int {
	n := s.Pending + s.Protected
	if !ignoreUnknown {
		n += s.Unknown
	}
	return n
}

func (a *app) checkCode(doc planJSON, ignoreUnknown bool) int {
	switch {
	case drift(doc.Summary, ignoreUnknown) > 0:
		return exitDrift
	case doc.Summary.Unreachable > 0:
		return exitUnchecked
	}
	return 0
}

// printCheck prints one line per finding and a summary; nothing at all
// when the fleet is clean, so cron stays quiet.
func printCheck(w io.Writer, doc planJSON, ignoreUnknown bool) {
	line := func(host string, c changeJSON) {
		detail := c.Detail
		if c.Action == plan.Unknown && detail != "" {
			detail = "comment: " + detail
		}
		if detail != "" {
			detail = " (" + detail + ")"
		}
		fp := c.FP
		if fp == "" {
			fp = "(fingerprint unknown)"
		}
		fmt.Fprintf(w, "%s: %s [%s]: %s %s %s %s%s\n", host, c.Path, c.User, c.Action, c.Label, fp, c.Name, detail)
	}
	hosts := 0
	for _, h := range doc.Hosts {
		n := len(h.Changes)
		if h.Error != "" {
			fmt.Fprintf(w, "%s: unreachable: %s\n", h.Host, h.Error)
		}
		for _, c := range h.Changes {
			line(h.Host, c)
		}
		if !ignoreUnknown {
			n += len(h.Unknown)
			for _, c := range h.Unknown {
				line(h.Host, c)
			}
		}
		if n > 0 {
			hosts++
		}
	}
	s := doc.Summary
	if drift(s, ignoreUnknown)+s.Unreachable == 0 {
		return
	}
	for _, n := range doc.Notes {
		fmt.Fprintf(w, "! %s\n", n)
	}
	unknown := s.Unknown
	if ignoreUnknown {
		unknown = 0
	}
	fmt.Fprintf(w, "check: %d keys to change, %d protected CA keys, %d unknown keys on %d hosts; %d hosts unreachable.\n",
		s.Pending, s.Protected, unknown, hosts, s.Unreachable)
}

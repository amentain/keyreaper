// Package state stores scan snapshots and apply journals on the operator's
// machine ($XDG_STATE_HOME/keyreaper, default ~/.local/state/keyreaper).
package state

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

func Dir() string {
	if d := os.Getenv("KEYREAPER_STATE"); d != "" {
		return d
	}
	if d := os.Getenv("XDG_STATE_HOME"); d != "" {
		return filepath.Join(d, "keyreaper")
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".local", "state", "keyreaper")
}

// KeyRecord is one key occurrence found during a scan.
type KeyRecord struct {
	Host    string   `json:"host"`
	User    string   `json:"user"`
	Path    string   `json:"path"`
	Line    int      `json:"line"`
	FP      string   `json:"fingerprint"`
	MD5     string   `json:"md5"`
	Label   string   `json:"type"`
	Key     string   `json:"key"`                 // "<type> <base64>"; "" if only the fingerprint is known
	Wire    string   `json:"wire_type,omitempty"` // with Key == "": ssh-rsa, ssh-ed25519, ...
	Bits    int      `json:"bits,omitempty"`      // with Key == ""
	Comment string   `json:"comment,omitempty"`
	Options []string `json:"options,omitempty"`
	// From the host's sshd logs, when they are usable: the last login
	// with this key as User (RFC 3339; "" if the logs have none) and for
	// how many days the key has provably been idle (nil: unknown).
	LastLogin string `json:"last_login,omitempty"`
	Idle      *int   `json:"idle_days,omitempty"`
}

type HostRecord struct {
	Host     string   `json:"host"`
	Error    string   `json:"error,omitempty"`
	OS       string   `json:"os,omitempty"`
	AKC      string   `json:"authorized_keys_command,omitempty"`
	Files    int      `json:"files"`
	Warnings []string `json:"warnings,omitempty"`
	// Logs: the sshd logs behind last_login ("journal", "/var/log") and
	// how many days they go back. "" if there is no usable log.
	Logs    string `json:"logs,omitempty"`
	LogDays int    `json:"log_days,omitempty"`
}

type Snapshot struct {
	Time  string       `json:"time"`
	Hosts []HostRecord `json:"hosts"`
	Keys  []KeyRecord  `json:"keys"`
}

func SaveSnapshot(s *Snapshot) (string, error) {
	p := filepath.Join(Dir(), "last-scan.json")
	return p, writeJSON(p, s)
}

func LoadSnapshot() (*Snapshot, error) {
	var s Snapshot
	err := readJSON(filepath.Join(Dir(), "last-scan.json"), &s)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("no scan data yet, run `keyreaper scan` first")
	}
	return &s, err
}

// Journal records what apply changed on one host, for rollback.
type Journal struct {
	Host     string         `json:"host"`
	Time     string         `json:"time"`
	Platform string         `json:"platform,omitempty"` // "" or posix: Files; routeros: Added/Removed
	Files    []JournalEntry `json:"files"`
	Added    []KeyEntry     `json:"added,omitempty"`
	Removed  []KeyEntry     `json:"removed,omitempty"`
}

// KeyEntry is a key added to or removed from a RouterOS user.
type KeyEntry struct {
	ID    string `json:"id"`
	User  string `json:"user"`
	FP    string `json:"fingerprint,omitempty"`
	Label string `json:"type,omitempty"`
	Line  string `json:"key,omitempty"` // "" if the key itself is unknown: cannot be put back
}

type JournalEntry struct {
	Path   string `json:"path"`
	Backup string `json:"backup,omitempty"`
	// Created: the file did not exist before; undo removes it (if it still
	// has the content apply wrote, SHA256 in Hash) and CreatedDir, if
	// apply made that directory for it.
	Created    bool   `json:"created,omitempty"`
	Hash       string `json:"hash,omitempty"`
	CreatedDir string `json:"created_dir,omitempty"`
}

var unsafe = regexp.MustCompile(`[^A-Za-z0-9._@-]`)

func journalDir(host string) string {
	return filepath.Join(Dir(), "journal", unsafe.ReplaceAllString(host, "_"))
}

func SaveJournal(j *Journal) error {
	return writeJSON(filepath.Join(journalDir(j.Host), j.Time+".json"), j)
}

// LoadJournal returns the journal for ts, or the latest one if ts is "".
func LoadJournal(host, ts string) (*Journal, error) {
	dir := journalDir(host)
	if ts == "" {
		m, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		if len(m) == 0 {
			return nil, errors.New("no journal for " + host)
		}
		sort.Strings(m)
		var j Journal
		return &j, readJSON(m[len(m)-1], &j)
	}
	var j Journal
	return &j, readJSON(filepath.Join(dir, ts+".json"), &j)
}

// JournalRuns lists the journaled applies of every host: host name to
// timestamps, oldest first. The name is the one apply wrote into the
// journal (the directory name is a sanitized copy of it).
func JournalRuns() (map[string][]string, error) {
	m, err := filepath.Glob(filepath.Join(Dir(), "journal", "*", "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(m)
	byDir := map[string][]string{}
	for _, p := range m {
		byDir[filepath.Dir(p)] = append(byDir[filepath.Dir(p)], strings.TrimSuffix(filepath.Base(p), ".json"))
	}
	runs := map[string][]string{}
	for dir, ts := range byDir {
		var j Journal
		if err := readJSON(filepath.Join(dir, ts[len(ts)-1]+".json"), &j); err != nil {
			return nil, err
		}
		if j.Host == "" {
			j.Host = filepath.Base(dir)
		}
		runs[j.Host] = append(runs[j.Host], ts...)
	}
	return runs, nil
}

func writeJSON(p string, v any) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func readJSON(p string, v any) error {
	data, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

package state

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
)

// HostKeyJournal records one host key rotation, for "hostkeys rollback".
// It is written before the host is changed, so a run that died half-way
// can still be undone.
type HostKeyJournal struct {
	Host string `json:"host"`
	Time string `json:"time"`
	// Names are the known_hosts names of the host (every inventory name
	// that reaches this machine); Files the known_hosts files edited.
	Names []KnownName    `json:"names,omitempty"`
	Keys  []HostKeyEntry `json:"keys"`
	// Before are all host keys the host had ("<type> <base64>").
	Before []string `json:"before"`
}

// KnownName is one name a host has in the local known_hosts files.
type KnownName struct {
	Name  string   `json:"name"`
	Files []string `json:"files"`
	Hash  bool     `json:"hash,omitempty"`
}

// HostKeyEntry is one host key file a rotation changed. Old is "" for a
// key that was created, New is "" for one that was removed.
type HostKeyEntry struct {
	Path string `json:"path"`
	Old  string `json:"old,omitempty"`
	New  string `json:"new,omitempty"`
}

func hostKeyJournalDir(host string) string {
	return filepath.Join(Dir(), "hostkeys", unsafe.ReplaceAllString(host, "_"))
}

func SaveHostKeyJournal(j *HostKeyJournal) error {
	return writeJSON(filepath.Join(hostKeyJournalDir(j.Host), j.Time+".json"), j)
}

// LoadHostKeyJournal returns the journal for ts, or the latest one if ts
// is "".
func LoadHostKeyJournal(host, ts string) (*HostKeyJournal, error) {
	dir := hostKeyJournalDir(host)
	p := filepath.Join(dir, ts+".json")
	if ts == "" {
		m, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		if len(m) == 0 {
			return nil, errors.New("no host key journal for " + host)
		}
		sort.Strings(m)
		p = m[len(m)-1]
	}
	var j HostKeyJournal
	return &j, readJSON(p, &j)
}

// RemoveHostKeyJournal drops the journal of a rotation that changed
// nothing in the end, so the latest journal is always one worth undoing.
func RemoveHostKeyJournal(j *HostKeyJournal) {
	_ = os.Remove(filepath.Join(hostKeyJournalDir(j.Host), j.Time+".json"))
}

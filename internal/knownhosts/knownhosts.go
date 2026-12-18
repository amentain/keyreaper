// Package knownhosts reads and edits OpenSSH known_hosts files: which keys
// a client trusts for a host, adding the keys of a rotated host and
// dropping the ones it no longer has. Lines it does not understand or
// does not need to touch are kept byte for byte.
package knownhosts

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/amentain/keyreaper/internal/sshkey"
)

// Name is what ssh looks a host up by: HostKeyAlias if set, else the host
// name, lower-cased, as "[host]:port" for a port other than 22.
func Name(hostname string, port int, alias string) string {
	if alias != "" {
		return alias
	}
	h := strings.ToLower(hostname)
	if port != 0 && port != 22 {
		return fmt.Sprintf("[%s]:%d", h, port)
	}
	return h
}

type line struct {
	raw    string
	marker string // "@cert-authority", "@revoked" or ""
	hosts  string // the host field, verbatim
	key    string // "<type> <base64>"; "" for comments and unparseable lines
}

// File is a parsed known_hosts file.
type File struct {
	lines []line
}

// Parse never fails: a line that is not a host key entry is kept as is.
func Parse(data string) *File {
	f := &File{}
	if data == "" {
		return f
	}
	for _, raw := range strings.Split(strings.TrimSuffix(data, "\n"), "\n") {
		f.lines = append(f.lines, parseLine(raw))
	}
	return f
}

func parseLine(raw string) line {
	l := line{raw: raw}
	fields := strings.Fields(raw)
	if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
		return l
	}
	if strings.HasPrefix(fields[0], "@") {
		l.marker = fields[0]
		fields = fields[1:]
	}
	if len(fields) < 3 {
		return l
	}
	k, err := sshkey.ParsePublicKey(fields[1], fields[2])
	if err != nil {
		return l
	}
	l.hosts, l.key = fields[0], k.Marshal()
	return l
}

// Load reads a known_hosts file; a missing file is an empty one.
func Load(p string) (*File, error) {
	data, err := os.ReadFile(p)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return Parse(string(data)), nil
}

func (f *File) String() string {
	var sb strings.Builder
	for _, l := range f.lines {
		sb.WriteString(l.raw)
		sb.WriteByte('\n')
	}
	return sb.String()
}

// Save replaces the file atomically, keeping its mode (600 for a new
// one). A symlinked known_hosts stays a symlink: its target is replaced.
func (f *File) Save(p string) error {
	if t, err := filepath.EvalSymlinks(p); err == nil {
		p = t
	}
	mode := os.FileMode(0o600)
	if st, err := os.Stat(p); err == nil {
		mode = st.Mode().Perm()
	} else if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".known_hosts.keyreaper.*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(f.String()); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// matches reports whether a host field covers name, the way ssh reads it:
// a hashed name, or a comma-separated list of patterns where "!pattern"
// vetoes the line.
func matches(hosts, name string) bool {
	if strings.HasPrefix(hosts, "|1|") {
		parts := strings.Split(hosts, "|")
		if len(parts) != 4 {
			return false
		}
		salt, err1 := base64.StdEncoding.DecodeString(parts[2])
		want, err2 := base64.StdEncoding.DecodeString(parts[3])
		if err1 != nil || err2 != nil {
			return false
		}
		return hmac.Equal(hashName(salt, name), want)
	}
	found := false
	for _, pat := range strings.Split(hosts, ",") {
		neg := strings.HasPrefix(pat, "!")
		ok, err := path.Match(globEscape(strings.ToLower(strings.TrimPrefix(pat, "!"))), name)
		if err != nil || !ok {
			continue
		}
		if neg {
			return false
		}
		found = true
	}
	return found
}

// globEscape keeps only * and ? special: "[host]:port" is literal in
// known_hosts, a character class for path.Match.
func globEscape(pat string) string {
	return strings.NewReplacer(`\`, `\\`, `[`, `\[`).Replace(pat)
}

func hashName(salt []byte, name string) []byte {
	m := hmac.New(sha1.New, salt)
	m.Write([]byte(name))
	return m.Sum(nil)
}

// Hash returns name as a hashed host field with a fresh salt.
func Hash(name string) string {
	salt := make([]byte, sha1.Size)
	_, _ = rand.Read(salt)
	return "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(hashName(salt, name))
}

func wildcard(hosts string) bool {
	return !strings.HasPrefix(hosts, "|1|") && strings.ContainsAny(hosts, "*?!")
}

func keyOf(k string) string {
	f := strings.Fields(k)
	if len(f) < 2 {
		return ""
	}
	return f[0] + " " + f[1]
}

// Keys returns the keys ("<type> <base64>") the file trusts for name,
// without CA and revoked entries.
func (f *File) Keys(name string) []string {
	var out []string
	for _, l := range f.lines {
		if l.key != "" && l.marker == "" && matches(l.hosts, name) {
			out = append(out, l.key)
		}
	}
	return out
}

// Has reports whether the file trusts key for name.
func (f *File) Has(name, key string) bool {
	key = keyOf(key)
	for _, k := range f.Keys(name) {
		if k == key {
			return true
		}
	}
	return false
}

// Add makes the file trust key for name and reports whether it changed.
// The key goes under every host field that already names the host
// (hashed entries and "name,address" lists keep working unchanged), right
// after the last such line. Wildcard fields are not copied: they cover
// other hosts too. A host with no line of its own gets one, hashed if
// hashed is set.
func (f *File) Add(name, key string, hashed bool) bool {
	key = keyOf(key)
	if key == "" || f.Has(name, key) {
		return false
	}
	var fields []string
	seen := map[string]bool{}
	last := -1
	for i, l := range f.lines {
		if l.key == "" || l.marker != "" || wildcard(l.hosts) || !matches(l.hosts, name) {
			continue
		}
		last = i
		if !seen[l.hosts] {
			seen[l.hosts] = true
			fields = append(fields, l.hosts)
		}
	}
	if len(fields) == 0 {
		h := name
		if hashed {
			h = Hash(name)
		}
		fields = []string{h}
	}
	var add []line
	for _, h := range fields {
		add = append(add, line{raw: h + " " + key, hosts: h, key: key})
	}
	if last < 0 {
		f.lines = append(f.lines, add...)
	} else {
		f.lines = append(f.lines[:last+1], append(add, f.lines[last+1:]...)...)
	}
	return true
}

// Remove drops the lines that make the file trust key for name, and
// returns how many went and the wildcard lines it left alone (they cover
// other hosts too). CA and revoked entries are never removed.
func (f *File) Remove(name, key string) (removed int, kept []string) {
	key = keyOf(key)
	out := f.lines[:0]
	for _, l := range f.lines {
		if key != "" && l.key == key && l.marker == "" && matches(l.hosts, name) {
			if wildcard(l.hosts) {
				kept = append(kept, l.hosts)
			} else {
				removed++
				continue
			}
		}
		out = append(out, l)
	}
	f.lines = out
	return removed, kept
}

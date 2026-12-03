package sshkey

import (
	"errors"
	"strings"
)

// Line is one line of an authorized_keys file. Raw is always preserved so
// untouched lines are written back byte-for-byte.
type Line struct {
	Raw     string
	Options string // raw options prefix, "" if none
	Key     *Key   // nil for blank lines, comments and unparseable lines
	Err     error  // set for non-blank, non-comment lines that failed to parse
}

// ParseLine parses an authorized_keys line the way sshd does: first try
// "<type> <blob>", and if that fails treat the first field as options.
// This keeps working for key types this code has never heard of.
func ParseLine(raw string) Line {
	l := Line{Raw: raw}
	s := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
	if s == "" || strings.HasPrefix(s, "#") {
		return l
	}
	if k, err := ParseAuthorizedKey(s); err == nil {
		l.Key = k
		return l
	}
	opts, rest, err := splitOptions(s)
	if err != nil {
		l.Err = err
		return l
	}
	k, err := ParseAuthorizedKey(rest)
	if err != nil {
		l.Err = err
		return l
	}
	l.Options, l.Key = opts, k
	return l
}

// splitOptions splits a leading option string (which may contain quoted
// values with escaped quotes) from the rest of the line.
func splitOptions(s string) (opts, rest string, err error) {
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && inQuote && i+1 < len(s):
			i++
		case c == '"':
			inQuote = !inQuote
		case (c == ' ' || c == '\t') && !inQuote:
			return s[:i], strings.TrimLeft(s[i:], " \t"), nil
		}
	}
	return "", "", errors.New("unparseable line")
}

// OptionNames returns the lowercase names of the options on the line.
func (l Line) OptionNames() []string {
	var names []string
	inQuote, start := false, 0
	flush := func(end int) {
		o := l.Options[start:end]
		if i := strings.IndexByte(o, '='); i >= 0 {
			o = o[:i]
		}
		if o != "" {
			names = append(names, strings.ToLower(o))
		}
	}
	for i := 0; i < len(l.Options); i++ {
		switch c := l.Options[i]; {
		case c == '\\' && inQuote && i+1 < len(l.Options):
			i++
		case c == '"':
			inQuote = !inQuote
		case c == ',' && !inQuote:
			flush(i)
			start = i + 1
		}
	}
	flush(len(l.Options))
	return names
}

// HasOption reports whether the line carries the named option.
func (l Line) HasOption(name string) bool {
	for _, o := range l.OptionNames() {
		if o == strings.ToLower(name) {
			return true
		}
	}
	return false
}

// SplitLines splits file content into lines, dropping the empty element
// produced by a trailing newline.
func SplitLines(content string) []string {
	if content == "" {
		return nil
	}
	lines := strings.Split(content, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

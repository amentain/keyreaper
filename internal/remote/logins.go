package remote

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Logins is what a host's sshd logs say about which keys are in use.
// sshd logs every key login as "Accepted publickey for USER from ADDR
// port N ssh2: TYPE FINGERPRINT"; a certificate login adds the CA's
// fingerprint.
type Logins struct {
	// Now is the host's clock when the logs were read.
	Now time.Time
	// Since is how far back the logs go; zero when they are unusable
	// (Problem says why), and then nothing is known about any key.
	Since time.Time
	// Source names the logs that were used: "journal", a file pattern.
	Source  string
	Problem string
	last    map[string]time.Time // user + " " + fingerprint
	mtime   map[string]time.Time // key file path -> last modification
}

// freshLogin is how recent the newest key login in a log must be for the
// log to count. keyreaper has just logged in with a key itself, so a log
// that shows nothing recent is stale or does not record key logins.
const freshLogin = 24 * time.Hour

// Usable reports whether the logs can say anything about keys.
func (l *Logins) Usable() bool { return l != nil && !l.Since.IsZero() }

// Days is how many whole days of logs there are.
func (l *Logins) Days() int {
	if !l.Usable() {
		return -1
	}
	return days(l.Now.Sub(l.Since))
}

// Last is the latest login as user with a key of one of the fingerprints
// (SHA256:... or MD5:...), if the logs have one.
func (l *Logins) Last(user string, fps ...string) (time.Time, bool) {
	var t time.Time
	if !l.Usable() {
		return t, false
	}
	for _, fp := range fps {
		if x, ok := l.last[user+" "+fp]; ok && fp != "" && x.After(t) {
			t = x
		}
	}
	return t, !t.IsZero()
}

// Idle is for how many whole days a key in the file at path has provably
// not been used to log in as user: no login in the logs for that long,
// logs that go back that far, and a file that has not changed since (a
// key added last week was not unused for a year). -1: unknown.
func (l *Logins) Idle(user, path string, fps ...string) int {
	if !l.Usable() {
		return -1
	}
	mt, ok := l.mtime[path]
	if !ok {
		return -1
	}
	d := min(l.Days(), days(l.Now.Sub(mt)))
	if t, ok := l.Last(user, fps...); ok {
		d = min(d, days(l.Now.Sub(t)))
	}
	return max(d, 0)
}

// FileAge is how many whole days ago the key file at path last changed.
func (l *Logins) FileAge(path string) (int, bool) {
	if l == nil {
		return 0, false
	}
	mt, ok := l.mtime[path]
	return max(days(l.Now.Sub(mt)), 0), ok
}

func days(d time.Duration) int { return int(d / (24 * time.Hour)) }

// Syslog lines are "TIME HOST TAG: MESSAGE"; busybox syslogd puts the
// facility ("auth.info") before the tag.
//
// The awk program prints the first line of a log (how far back it goes)
// and, for every user and key, the last line that reports a login. The
// "Accepted" must sit right after the syslog tag: a login name is the
// attacker's text, and "Invalid user Accepted publickey for root ..."
// must not count.
const loginsScript = `set -u
N=__N__
echo "@@$N NOW $(date +%s) $(date +%z)"
red() { awk -v first="$1" '
NR == 1 && first == 1 { print "F " $0 }
{ n = ($1 ~ /^[0-9][0-9][0-9][0-9]-/) ? 3 : 5; if ($n ~ /^[a-z0-9]+\.[a-z]+$/) n++ }
$n ~ /^sshd(-session)?(\[[0-9]+\])?:$/ && $(n+1) == "Accepted" && $(n+2) == "publickey" && $(n+3) == "for" && $(n+5) == "from" && $(n+9) == "ssh2:" {
  k = $(n+4) " " $(n+11)
  if ($(NF-2) == "CA") k = k " " $NF
  last[k] = $0
}
END { for (k in last) print "A " last[k] }'; }
if [ -n "${KR_AUTHLOG:-}" ]; then
  LOGS=$KR_AUTHLOG
else
  LOGS="/var/log/auth.log* /var/log/secure* /var/log/authlog*"
  if command -v journalctl >/dev/null 2>&1; then
    first=$(journalctl -q --no-pager -o short-iso 2>/dev/null | head -n 1)
    if [ -n "$first" ]; then
      echo "@@$N SRC journal"
      echo "F $first"
      journalctl -q --no-pager -o short-iso -t sshd -t sshd-session 2>/dev/null | red 0
    fi
  fi
fi
for f in $LOGS; do
  [ -f "$f" ] || continue
  [ -r "$f" ] || { echo "@@$N DENIED $f"; continue; }
  case $f in
    *.gz) c="gzip -cd" ;;
    *.bz2) c="bzip2 -cd" ;;
    *.xz) c="xz -cd" ;;
    *.zst) c="zstd -cdq" ;;
    *) c=cat ;;
  esac
  echo "@@$N SRC $f"
  $c "$f" 2>/dev/null | red 1
done
if stat -c %Y / >/dev/null 2>&1; then mt() { stat -c %Y "$1"; }; else mt() { stat -f %m "$1"; }; fi
for f in __FILES__; do
  echo "@@$N MT $(mt "$f" 2>/dev/null) $f"
done
echo "@@$N DONE"
`

// FetchLogins reads the sshd logs of a POSIX host (the systemd journal,
// /var/log/auth.log, secure, authlog and their rotated copies) and the
// modification times of the key files at paths. Logs that cannot be used
// are not an error: Problem says why.
func FetchLogins(ctx context.Context, r Runner, paths []string) (*Logins, error) {
	n := nonce()
	quoted := make([]string, len(paths))
	for i, p := range paths {
		quoted[i] = q(p)
	}
	script := strings.ReplaceAll(loginsScript, "__N__", n)
	script = strings.ReplaceAll(script, "__FILES__", strings.Join(quoted, " "))
	out, err := r.Run(ctx, script)
	if err != nil {
		return nil, err
	}
	return parseLogins(string(out), n)
}

type logSource struct {
	name   string
	since  time.Time
	newest time.Time
	last   map[string]time.Time
}

var acceptedRe = regexp.MustCompile(`^\S+ (?:[a-z0-9]+\.[a-z]+ )?sshd(?:-session)?(?:\[\d+\])?: Accepted publickey for (\S+) from \S+ port \S+ ssh2: \S+ (\S+)(.*)$`)
var caRe = regexp.MustCompile(` CA \S+ (\S+)$`)

func parseLogins(out, n string) (*Logins, error) {
	l := &Logins{last: map[string]time.Time{}, mtime: map[string]time.Time{}}
	ctl := "@@" + n + " "
	var zone *time.Location
	var srcs []*logSource
	var cur *logSource
	var denied []string
	done := false
	for _, line := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(line, ctl); ok {
			kind, arg, _ := strings.Cut(rest, " ")
			switch kind {
			case "NOW":
				epoch, off, _ := strings.Cut(arg, " ")
				sec, err := strconv.ParseInt(epoch, 10, 64)
				if err != nil {
					return nil, fmt.Errorf("bad clock %q", arg)
				}
				zone = time.UTC
				if t, err := time.Parse("-0700", off); err == nil {
					zone = t.Location()
				}
				l.Now = time.Unix(sec, 0).In(zone)
			case "SRC":
				cur = &logSource{name: arg, last: map[string]time.Time{}}
				srcs = append(srcs, cur)
			case "DENIED":
				denied = append(denied, arg)
			case "MT":
				epoch, p, _ := strings.Cut(arg, " ")
				if sec, err := strconv.ParseInt(epoch, 10, 64); err == nil {
					l.mtime[p] = time.Unix(sec, 0)
				}
			case "DONE":
				done = true
			}
			continue
		}
		if cur == nil || l.Now.IsZero() || len(line) < 3 {
			continue
		}
		t, msg, ok := logTime(line[2:], l.Now, zone)
		if !ok {
			continue
		}
		switch line[:2] {
		case "F ":
			cur.since = t
		case "A ":
			m := acceptedRe.FindStringSubmatch(msg)
			if m == nil {
				continue
			}
			if t.After(cur.newest) {
				cur.newest = t
			}
			fps := []string{m[2]}
			if ca := caRe.FindStringSubmatch(m[3]); ca != nil {
				fps = append(fps, ca[1])
			}
			for _, fp := range fps {
				fp = logFingerprint(fp)
				if k := m[1] + " " + fp; fp != "" && t.After(cur.last[k]) {
					cur.last[k] = t
				}
			}
		}
	}
	if !done || l.Now.IsZero() {
		return nil, fmt.Errorf("truncated answer while reading the sshd logs")
	}
	// The journal is one log; the files of /var/log are another, used as
	// a whole. A log without a recent key login is left out: mixed in, it
	// would claim a history it does not have.
	groups := map[bool]*logSource{}
	var names []string
	for _, s := range srcs {
		journal := s.name == "journal"
		g := groups[journal]
		if g == nil {
			g = &logSource{name: s.name, last: map[string]time.Time{}}
			if !journal {
				g.name = "/var/log"
			}
			groups[journal] = g
		}
		if !s.since.IsZero() && (g.since.IsZero() || s.since.Before(g.since)) {
			g.since = s.since
		}
		if s.newest.After(g.newest) {
			g.newest = s.newest
		}
		for k, t := range s.last {
			if t.After(g.last[k]) {
				g.last[k] = t
			}
		}
	}
	for _, journal := range []bool{true, false} {
		g := groups[journal]
		if g == nil || g.since.IsZero() || l.Now.Sub(g.newest) > freshLogin {
			continue
		}
		names = append(names, g.name)
		if l.Since.IsZero() || g.since.Before(l.Since) {
			l.Since = g.since
		}
		for k, t := range g.last {
			if t.After(l.last[k]) {
				l.last[k] = t
			}
		}
	}
	l.Source = strings.Join(names, " + ")
	switch {
	case l.Usable():
	case len(srcs) == 0 && len(denied) > 0:
		l.Problem = "cannot read " + strings.Join(denied, ", ") + " (not root?)"
	case len(srcs) == 0:
		l.Problem = "no sshd logs found (journalctl, /var/log/auth.log, secure, authlog)"
	default:
		l.Problem = "the sshd logs show no key login in the last day (LogLevel below INFO, logs not readable, or stale)"
	}
	return l, nil
}

// logTime splits a syslog line into its time and the rest after the host
// name. Three time formats are in use: "2026-12-18T15:45:40+0000"
// (journalctl -o short-iso), RFC 3339 (rsyslog's newer default) and the
// classic "Dec 18 15:45:40", local time with no year: that one gets the
// latest year that does not put it in the future.
func logTime(line string, now time.Time, zone *time.Location) (time.Time, string, bool) {
	f := strings.Fields(line)
	if len(f) < 2 {
		return time.Time{}, "", false
	}
	for _, layout := range []string{"2006-01-02T15:04:05-0700", time.RFC3339Nano} {
		if t, err := time.Parse(layout, f[0]); err == nil {
			return t, strings.Join(f[1:], " "), true
		}
	}
	if len(f) < 4 {
		return time.Time{}, "", false
	}
	t, err := time.ParseInLocation("Jan 2 15:04:05", strings.Join(f[:3], " "), zone)
	if err != nil {
		return time.Time{}, "", false
	}
	t = t.AddDate(now.Year(), 0, 0)
	if t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t, strings.Join(f[3:], " "), true
}

// logFingerprint turns a fingerprint as sshd logs it into the form keys
// report: "SHA256:..." as is, MD5 ("MD5:aa:bb", or bare before OpenSSH
// 6.8) as "MD5:aa:bb:...".
func logFingerprint(s string) string {
	s = strings.TrimRight(s, ",")
	if strings.HasPrefix(s, "SHA256:") {
		return s
	}
	s = strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(s, "MD5:"), "md5:"))
	if len(s) == 47 && strings.Count(s, ":") == 15 {
		return "MD5:" + s
	}
	return ""
}

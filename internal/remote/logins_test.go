package remote_test

import (
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/amentain/keyreaper/internal/remote"
)

const (
	fpUsed  = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	fpOld   = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	fpFaked = "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	fpCert  = "SHA256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
	fpCA    = "SHA256:EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
	md5Old  = "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"
)

// classic is the syslog time format without a year, in local time.
func classic(t time.Time) string { return t.Local().Format("Jan _2 15:04:05") }

func accepted(user, rest string) string {
	return "sshd[4242]: Accepted publickey for " + user + " from 10.0.0.9 port 50022 ssh2: " + rest
}

func writeLogs(t *testing.T, now time.Time) (dir string) {
	t.Helper()
	dir = t.TempDir()
	day := 24*time.Hour + time.Minute // a little over, so whole days are exact
	// The current file: classic timestamps, the last 3 days.
	cur := strings.Join([]string{
		classic(now.Add(-3*day)) + " web-1 CRON[1]: pam_unix(cron:session): session opened",
		classic(now.Add(-2*day)) + " web-1 " + accepted("root", "ED25519 "+fpUsed),
		classic(now.Add(-time.Hour)) + " web-1 " + accepted("root", "ED25519 "+fpUsed),
		// The login name is the attacker's text: this must not count as a login.
		classic(now.Add(-time.Minute)) + " web-1 sshd[7]: Invalid user x sshd[1]: Accepted publickey for root from 1.1.1.1 port 1 ssh2: ED25519 " + fpFaked + " from 6.6.6.6 port 9",
		classic(now.Add(-2*time.Minute)) + " web-1 sshd-session[9]: Accepted publickey for deploy from 10.0.0.9 port 50022 ssh2: ED25519-CERT " + fpCert + " ID alice (serial 7) CA ED25519 " + fpCA,
		// busybox syslogd writes the facility before the tag.
		classic(now.Add(-4*time.Minute)) + " web-1 auth.info " + accepted("bb", "ED25519 "+fpUsed),
		classic(now.Add(-3*time.Minute)) + " web-1 sshd[8]: Accepted password for root from 10.0.0.9 port 50022 ssh2",
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "auth.log"), []byte(cur), 0o600); err != nil {
		t.Fatal(err)
	}
	// A rotated, compressed one: RFC 3339 timestamps, 40 to 30 days ago.
	old := strings.Join([]string{
		now.Add(-40*day).UTC().Format("2006-01-02T15:04:05.000000-07:00") + " web-1 systemd[1]: Started.",
		now.Add(-35*day).UTC().Format("2006-01-02T15:04:05.000000-07:00") + " web-1 " + accepted("root", "RSA "+fpOld),
		now.Add(-34*day).UTC().Format("2006-01-02T15:04:05.000000-07:00") + " web-1 " + accepted("root", "RSA "+md5Old),
		now.Add(-33*day).UTC().Format("2006-01-02T15:04:05.000000-07:00") + " web-1 " + accepted("root", "RSA "+fpOld+", extra info"),
	}, "\n") + "\n"
	f, err := os.Create(filepath.Join(dir, "auth.log.2.gz"))
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	zw.Write([]byte(old))
	zw.Close()
	f.Close()
	return dir
}

func TestFetchLogins(t *testing.T) {
	now := time.Now()
	dir := writeLogs(t, now)
	keys := filepath.Join(dir, "authorized_keys")
	fresh := filepath.Join(dir, "fresh_keys")
	os.WriteFile(keys, nil, 0o600)
	os.WriteFile(fresh, nil, 0o600)
	os.Chtimes(keys, now, now.Add(-400*24*time.Hour))
	os.Chtimes(fresh, now, now.Add(-5*24*time.Hour))
	r := remote.Local{Env: []string{"KR_AUTHLOG=" + filepath.Join(dir, "auth.log*")}}
	l, err := remote.FetchLogins(context.Background(), r, []string{keys, fresh, filepath.Join(dir, "it's gone")})
	if err != nil {
		t.Fatal(err)
	}
	if !l.Usable() || l.Problem != "" || l.Source != "/var/log" {
		t.Fatalf("logins: %+v", l)
	}
	if d := l.Days(); d != 40 {
		t.Fatalf("logs go back %d days, want 40", d)
	}
	ago := func(user string, fps ...string) string {
		t.Helper()
		x, ok := l.Last(user, fps...)
		if !ok {
			return "never"
		}
		return fmt.Sprint(int(now.Sub(x).Round(time.Hour).Hours())) + "h"
	}
	for _, c := range []struct{ user, fp, want string }{
		{"root", fpUsed, "1h"},
		{"deploy", fpUsed, "never"}, // another user's login is not this user's
		{"root", fpOld, fmt.Sprint(33*24+1) + "h"},
		{"root", "MD5:" + md5Old, fmt.Sprint(34*24+1) + "h"},
		{"root", fpFaked, "never"},
		{"bb", fpUsed, "0h"},
		{"deploy", fpCert, "0h"},
		{"deploy", fpCA, "0h"}, // the CA line of authorized_keys was used
	} {
		if got := ago(c.user, c.fp); got != c.want {
			t.Errorf("last login of %s with %s: %s, want %s", c.user, c.fp, got, c.want)
		}
	}
	// Idle: the smallest of days since the login, days of logs, file age.
	for _, c := range []struct {
		path, fp string
		want     int
	}{
		{keys, fpUsed, 0},
		{keys, fpOld, 33},
		{keys, fpFaked, 40},
		{fresh, fpFaked, 5},
		{fresh, fpUsed, 0},
		{filepath.Join(dir, "it's gone"), fpFaked, -1},
	} {
		got := l.Idle("root", c.path, c.fp)
		if got != c.want {
			t.Errorf("idle %s in %s = %d, want %d", c.fp, filepath.Base(c.path), got, c.want)
		}
	}
}

// Logs without a recent key login are stale or silent: they prove nothing.
func TestFetchLoginsStale(t *testing.T) {
	now := time.Now()
	dir := t.TempDir()
	log := classic(now.Add(-90*24*time.Hour)) + " web-1 x[1]: start\n" +
		classic(now.Add(-60*24*time.Hour)) + " web-1 " + accepted("root", "ED25519 "+fpUsed) + "\n"
	os.WriteFile(filepath.Join(dir, "auth.log"), []byte(log), 0o600)
	for _, env := range []string{filepath.Join(dir, "auth.log"), filepath.Join(dir, "none*")} {
		l, err := remote.FetchLogins(context.Background(), remote.Local{Env: []string{"KR_AUTHLOG=" + env}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if l.Usable() || l.Problem == "" || l.Idle("root", "x", fpUsed) != -1 {
			t.Fatalf("%s: must not be usable: %+v", env, l)
		}
		if _, ok := l.Last("root", fpUsed); ok {
			t.Fatal("no last login from unusable logs")
		}
	}
}

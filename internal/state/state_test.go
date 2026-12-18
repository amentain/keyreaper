package state_test

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/state"
)

func useTempState(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	t.Setenv("KEYREAPER_STATE", dir)
	return dir
}

func TestDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("KEYREAPER_STATE", "")
	t.Setenv("XDG_STATE_HOME", "")
	if got, want := state.Dir(), filepath.Join(home, ".local", "state", "keyreaper"); got != want {
		t.Errorf("default Dir() = %q, want %q", got, want)
	}

	xdg := filepath.Join(home, "xdg")
	t.Setenv("XDG_STATE_HOME", xdg)
	if got, want := state.Dir(), filepath.Join(xdg, "keyreaper"); got != want {
		t.Errorf("with XDG_STATE_HOME Dir() = %q, want %q", got, want)
	}

	own := filepath.Join(home, "own")
	t.Setenv("KEYREAPER_STATE", own)
	if got := state.Dir(); got != own {
		t.Errorf("KEYREAPER_STATE should win and be used as is, got %q", got)
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	dir := useTempState(t)
	in := &state.Snapshot{
		Time: "2026-12-18T10:00:00Z",
		Hosts: []state.HostRecord{
			{Host: "web1", OS: "Linux", Files: 2, AKC: "/usr/bin/akc", Warnings: []string{"w"}},
			{Host: "down", Error: "connection refused"},
		},
		Keys: []state.KeyRecord{
			{
				Host: "web1", User: "root", Path: "/root/.ssh/authorized_keys", Line: 3,
				FP: "SHA256:abc", MD5: "MD5:aa", Label: "ed25519", Key: "ssh-ed25519 AAAA",
				Comment: "alice@laptop", Options: []string{"no-pty", `from="10.0.0.0/8"`},
			},
			{Host: "mt1", User: "admin", FP: "SHA256:def", Label: "rsa-2048", Wire: "ssh-rsa", Bits: 2048},
		},
	}
	p, err := state.SaveSnapshot(in)
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "last-scan.json"); p != want {
		t.Errorf("saved to %q, want %q", p, want)
	}
	out, err := state.LoadSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip changed the snapshot:\n in  %+v\n out %+v", in, out)
	}
}

func TestSaveSnapshotReplacesThePreviousOne(t *testing.T) {
	dir := useTempState(t)
	for _, ts := range []string{"first", "second"} {
		if _, err := state.SaveSnapshot(&state.Snapshot{Time: ts}); err != nil {
			t.Fatal(err)
		}
	}
	s, err := state.LoadSnapshot()
	if err != nil || s.Time != "second" {
		t.Errorf("LoadSnapshot = %+v, %v", s, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "last-scan.json" {
		t.Errorf("state dir should hold only last-scan.json (no temp files), got %v", entries)
	}
}

func TestStateFilesArePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	dir := useTempState(t)
	p, err := state.SaveSnapshot(&state.Snapshot{Time: "t"})
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{dir: 0o700, p: 0o600} {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s has mode %o, want %o", path, got, want)
		}
	}
}

func TestLoadSnapshotErrors(t *testing.T) {
	dir := useTempState(t)
	if _, err := state.LoadSnapshot(); err == nil || !strings.Contains(err.Error(), "keyreaper scan") {
		t.Errorf("without a scan the error should say to run one, got %v", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "last-scan.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := state.LoadSnapshot(); err == nil {
		t.Error("a corrupt snapshot should be an error")
	}
}

func TestSnapshotJSONFieldNames(t *testing.T) {
	// The snapshot is also what `scan --json` consumers and older state
	// files rely on: field names must not drift.
	dir := useTempState(t)
	_, err := state.SaveSnapshot(&state.Snapshot{
		Time:  "t",
		Hosts: []state.HostRecord{{Host: "h", AKC: "cmd", Files: 1}},
		Keys:  []state.KeyRecord{{Host: "h", FP: "SHA256:x", Label: "rsa-2048", Wire: "ssh-rsa", Bits: 2048}},
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "last-scan.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"time": "t"`, `"authorized_keys_command": "cmd"`, `"files": 1`,
		`"fingerprint": "SHA256:x"`, `"type": "rsa-2048"`, `"wire_type": "ssh-rsa"`, `"bits": 2048`,
	} {
		if !strings.Contains(string(data), want) {
			t.Errorf("snapshot JSON lacks %s:\n%s", want, data)
		}
	}
	if !strings.HasSuffix(string(data), "}\n") {
		t.Error("snapshot JSON should end with a newline")
	}
}

func TestJournalRoundTrip(t *testing.T) {
	useTempState(t)
	in := &state.Journal{
		Host: "web1", Time: "20261218T100000Z",
		Files: []state.JournalEntry{
			{Path: "/root/.ssh/authorized_keys", Backup: "/root/.ssh/authorized_keys.keyreaper.1"},
			{Path: "/home/a/.ssh/authorized_keys", Created: true, Hash: "abc", CreatedDir: "/home/a/.ssh"},
		},
	}
	if err := state.SaveJournal(in); err != nil {
		t.Fatal(err)
	}
	out, err := state.LoadJournal("web1", "20261218T100000Z")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip changed the journal:\n in  %+v\n out %+v", in, out)
	}
}

func TestJournalRouterOSRoundTrip(t *testing.T) {
	useTempState(t)
	in := &state.Journal{
		Host: "mt1", Time: "t1", Platform: "routeros",
		Files:   []state.JournalEntry{},
		Added:   []state.KeyEntry{{ID: "*5", User: "admin", FP: "SHA256:new", Label: "ed25519", Line: "ssh-ed25519 AAAA"}},
		Removed: []state.KeyEntry{{ID: "*2", User: "admin", FP: "SHA256:old"}},
	}
	if err := state.SaveJournal(in); err != nil {
		t.Fatal(err)
	}
	out, err := state.LoadJournal("mt1", "")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Errorf("round trip changed the journal:\n in  %+v\n out %+v", in, out)
	}
}

func TestLoadJournalLatest(t *testing.T) {
	useTempState(t)
	// Saved out of order: the latest is picked by timestamp, not by save order.
	for _, ts := range []string{"20261218T100000Z", "20261219T090000Z", "20261101T000000Z"} {
		if err := state.SaveJournal(&state.Journal{Host: "web1", Time: ts}); err != nil {
			t.Fatal(err)
		}
	}
	if err := state.SaveJournal(&state.Journal{Host: "web2", Time: "20270101T000000Z"}); err != nil {
		t.Fatal(err)
	}
	j, err := state.LoadJournal("web1", "")
	if err != nil {
		t.Fatal(err)
	}
	if j.Time != "20261219T090000Z" || j.Host != "web1" {
		t.Errorf("latest journal = %s for %s, want 20261219T090000Z for web1", j.Time, j.Host)
	}
	j, err = state.LoadJournal("web1", "20261101T000000Z")
	if err != nil || j.Time != "20261101T000000Z" {
		t.Errorf("journal by timestamp = %+v, %v", j, err)
	}
}

func TestLoadJournalMissing(t *testing.T) {
	useTempState(t)
	if _, err := state.LoadJournal("web1", ""); err == nil || !strings.Contains(err.Error(), "no journal for web1") {
		t.Errorf("err = %v", err)
	}
	if err := state.SaveJournal(&state.Journal{Host: "web1", Time: "t1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := state.LoadJournal("web1", "t2"); err == nil {
		t.Error("an unknown timestamp should be an error")
	}
}

func TestJournalHostNameCannotEscapeTheStateDir(t *testing.T) {
	dir := useTempState(t)
	hosts := []string{"root@web1.example.com", "../../etc/passwd", "[2001:db8::1]:2222", "a b/c\\d"}
	for _, h := range hosts {
		if err := state.SaveJournal(&state.Journal{Host: h, Time: "t1"}); err != nil {
			t.Fatalf("%q: %v", h, err)
		}
		j, err := state.LoadJournal(h, "")
		if err != nil || j.Host != h {
			t.Errorf("%q: LoadJournal = %+v, %v", h, j, err)
		}
	}
	entries, err := os.ReadDir(filepath.Join(dir, "journal"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		if !e.IsDir() {
			t.Errorf("unexpected file %s in journal/", e.Name())
		}
		got = append(got, e.Name())
	}
	want := []string{".._.._etc_passwd", "_2001_db8__1__2222", "a_b_c_d", "root@web1.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("journal dirs = %q, want %q", got, want)
	}
	// Nothing was written outside the state dir.
	top, err := os.ReadDir(filepath.Dir(dir))
	if err != nil {
		t.Fatal(err)
	}
	if len(top) != 1 {
		t.Errorf("files leaked next to the state dir: %v", top)
	}
}

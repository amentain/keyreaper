package knownhosts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/testkeys"
)

func TestName(t *testing.T) {
	for _, c := range []struct {
		host  string
		port  int
		alias string
		want  string
	}{
		{"Web-1.Example.net", 22, "", "web-1.example.net"},
		{"web-1", 0, "", "web-1"},
		{"10.0.0.7", 2222, "", "[10.0.0.7]:2222"},
		{"10.0.0.7", 2222, "web-1", "web-1"},
	} {
		if got := Name(c.host, c.port, c.alias); got != c.want {
			t.Errorf("Name(%q, %d, %q) = %q, want %q", c.host, c.port, c.alias, got, c.want)
		}
	}
}

func TestKeysAndMatching(t *testing.T) {
	rsa, ed, other, ca := testkeys.RSA(1024, ""), testkeys.Ed25519(""), testkeys.Ed25519(""), testkeys.Ed25519("")
	f := Parse(strings.Join([]string{
		"# a comment",
		"web-1,10.0.0.1 " + rsa + " some comment",
		Hash("web-1") + " " + ed,
		"*.example.net,!db-1.example.net " + other,
		"[10.0.0.7]:2222 " + ed,
		"@cert-authority web-1 " + ca,
		"@revoked web-1 " + other,
		"web-1 not-a-key AAAA",
		"",
	}, "\n") + "\n")
	for name, want := range map[string][]string{
		"web-1":             {rsa, ed},
		"10.0.0.1":          {rsa},
		"a.example.net":     {other},
		"db-1.example.net":  nil,
		"[10.0.0.7]:2222":   {ed},
		"10.0.0.7":          nil,
		"[10.0.0.7]:22":     nil,
		"web-11":            nil,
		"nowhere.elsewhere": nil,
	} {
		got := f.Keys(name)
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("Keys(%q) = %v, want %v", name, got, want)
		}
	}
	if !f.Has("web-1", rsa+" with a comment") || f.Has("web-1", ca) || f.Has("web-1", other) {
		t.Error("Has: comment must not matter; CA and revoked keys are not trusted host keys")
	}
}

func TestAddCopiesHostFields(t *testing.T) {
	rsa, ed, nw := testkeys.RSA(1024, ""), testkeys.Ed25519(""), testkeys.Ed25519("")
	hashed := Hash("web-1")
	in := "db-1 " + ed + "\n" +
		"web-1,10.0.0.1 " + rsa + "\n" +
		hashed + " " + rsa + "\n" +
		"web-* " + ed + "\n" +
		"db-2 " + ed + "\n"
	f := Parse(in)
	if !f.Add("web-1", nw+" root@web-1", false) {
		t.Fatal("Add changed nothing")
	}
	want := "db-1 " + ed + "\n" +
		"web-1,10.0.0.1 " + rsa + "\n" +
		hashed + " " + rsa + "\n" +
		"web-1,10.0.0.1 " + nw + "\n" +
		hashed + " " + nw + "\n" +
		"web-* " + ed + "\n" +
		"db-2 " + ed + "\n"
	if got := f.String(); got != want {
		t.Errorf("after Add:\n%s\nwant:\n%s", got, want)
	}
	if f.Add("web-1", nw, false) {
		t.Error("second Add must change nothing")
	}
	// The address on the same line now trusts the new key too.
	if !f.Has("10.0.0.1", nw) {
		t.Error("10.0.0.1 should have the new key")
	}
}

func TestAddNewHost(t *testing.T) {
	k := testkeys.Ed25519("")
	f := Parse("")
	f.Add("[web-9]:2222", k, false)
	if got := f.String(); got != "[web-9]:2222 "+k+"\n" {
		t.Errorf("plain: %q", got)
	}
	f = Parse("")
	f.Add("web-9", k, true)
	if got := f.String(); !strings.HasPrefix(got, "|1|") || strings.Contains(got, "web-9") {
		t.Errorf("hashed: %q", got)
	}
	if !f.Has("web-9", k) || f.Has("web-8", k) {
		t.Error("hashed entry must match web-9 only")
	}
	// A host known only through a wildcard gets a line of its own.
	f = Parse("web-* " + k + "\n")
	nw := testkeys.Ed25519("")
	f.Add("web-9", nw, false)
	if got := f.String(); got != "web-* "+k+"\nweb-9 "+nw+"\n" {
		t.Errorf("wildcard: %q", got)
	}
}

func TestRemove(t *testing.T) {
	rsa, ed := testkeys.RSA(1024, ""), testkeys.Ed25519("")
	hashed := Hash("web-1")
	f := Parse("web-1,10.0.0.1 " + rsa + "\n" +
		hashed + " " + rsa + "\n" +
		"web-1 " + ed + "\n" +
		"web-2 " + rsa + "\n" +
		"web-* " + rsa + "\n" +
		"@cert-authority web-1 " + rsa + "\n")
	n, kept := f.Remove("web-1", rsa)
	if n != 2 || len(kept) != 1 || kept[0] != "web-*" {
		t.Errorf("Remove = %d, %v; want 2 and the wildcard line kept", n, kept)
	}
	want := "web-1 " + ed + "\n" +
		"web-2 " + rsa + "\n" +
		"web-* " + rsa + "\n" +
		"@cert-authority web-1 " + rsa + "\n"
	if got := f.String(); got != want {
		t.Errorf("after Remove:\n%s\nwant:\n%s", got, want)
	}
}

func TestSaveKeepsModeAndSymlink(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	link := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(real, []byte("# mine\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	f, err := Load(link)
	if err != nil {
		t.Fatal(err)
	}
	k := testkeys.Ed25519("")
	f.Add("web-1", k, false)
	if err := f.Save(link); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(link); fi.Mode()&os.ModeSymlink == 0 {
		t.Error("known_hosts is no longer a symlink")
	}
	st, _ := os.Stat(real)
	data, _ := os.ReadFile(real)
	if st.Mode().Perm() != 0o644 || string(data) != "# mine\nweb-1 "+k+"\n" {
		t.Errorf("mode %v, content %q", st.Mode().Perm(), data)
	}
	// A missing file is empty, and is created 600.
	p := filepath.Join(dir, "sub", "known_hosts")
	if f, err = Load(p); err != nil {
		t.Fatal(err)
	}
	f.Add("web-1", k, false)
	if err := f.Save(p); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Errorf("new file mode %v", st.Mode().Perm())
	}
}

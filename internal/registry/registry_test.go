package registry_test

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/registry"
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/testkeys"
)

func parse(t *testing.T, line string) *sshkey.Key {
	t.Helper()
	k, err := sshkey.ParseAuthorizedKey(line)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// forge is a fake github.com/gitlab.com: it answers from a map of URLs and
// remembers what was asked.
type forge struct {
	pages map[string]string // URL -> body
	asked []string
}

func (f *forge) RoundTrip(req *http.Request) (*http.Response, error) {
	url := req.URL.String()
	f.asked = append(f.asked, url)
	body, ok := f.pages[url]
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{},
		Request:    req,
	}
	if !ok {
		resp.StatusCode, resp.Status = http.StatusNotFound, "404 Not Found"
		body = "Not Found"
	}
	resp.Body = io.NopCloser(strings.NewReader(body))
	return resp, nil
}

func (f *forge) client() *http.Client { return &http.Client{Transport: f} }

func names(r *registry.Registry) []string {
	var out []string
	for _, e := range r.Entries() {
		out = append(out, e.Name+" <"+e.Source+">")
	}
	sort.Strings(out)
	return out
}

func TestAddAndLookup(t *testing.T) {
	r := registry.New()
	k := parse(t, testkeys.Ed25519("alice@laptop"))
	if w := r.Add("alice", "config", k, ""); w != "" {
		t.Fatalf("unexpected warning: %s", w)
	}
	e := r.Lookup(k)
	if e == nil || e.Name != "alice" || e.Source != "config" || e.Key != k || e.FP != k.SHA256() {
		t.Fatalf("Lookup = %+v", e)
	}
	// A key is found by either fingerprint.
	if r.LookupFP(k.SHA256()) != e || r.LookupFP(k.MD5()) != e {
		t.Error("LookupFP should find the entry by SHA256 and by MD5")
	}
	if r.Lookup(parse(t, testkeys.Ed25519("stranger"))) != nil {
		t.Error("Lookup found a key that was never added")
	}
}

func TestAddFirstNameWins(t *testing.T) {
	r := registry.New()
	k := parse(t, testkeys.Ed25519(""))
	r.Add("alice", "config", k, "")

	if w := r.Add("alice", "github:alice", k, ""); w != "" {
		t.Errorf("same name twice should be silent, got %q", w)
	}
	w := r.Add("bob", "github:bob", k, "")
	if !strings.Contains(w, `already registered as "alice"`) || !strings.Contains(w, `"bob"`) {
		t.Errorf("warning = %q", w)
	}
	if e := r.Lookup(k); e.Name != "alice" || e.Source != "config" {
		t.Errorf("first registration should win, got %+v", e)
	}
	if got := r.Named("bob"); got != nil {
		t.Errorf("Named(bob) = %v, want nothing", got)
	}
}

func TestAddFingerprintOnly(t *testing.T) {
	r := registry.New()
	k := parse(t, testkeys.RSA(2048, ""))

	// Registered by MD5 only: the key is still recognised.
	r.Add("legacy", "config", nil, k.MD5())
	e := r.Lookup(k)
	if e == nil || e.Name != "legacy" || e.Key != nil || e.FP != k.MD5() {
		t.Fatalf("Lookup = %+v", e)
	}
	if r.LookupFP(k.SHA256()) != nil {
		t.Error("an MD5-only entry cannot be found by SHA256")
	}
}

func TestResolve(t *testing.T) {
	r := registry.New()
	a1 := parse(t, testkeys.Ed25519("a1"))
	a2 := parse(t, testkeys.Ed25519("a2"))
	r.Add("alice", "github:alice", a1, "")
	r.Add("alice", "github:alice", a2, "")

	fps, err := r.Resolve("alice")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{a1.SHA256(), a1.MD5(), a2.SHA256(), a2.MD5()}
	if strings.Join(fps, " ") != strings.Join(want, " ") {
		t.Errorf("Resolve(alice) = %v, want %v", fps, want)
	}

	// A fingerprint resolves to itself (normalized) even if unregistered.
	other := parse(t, testkeys.Ed25519(""))
	fps, err = r.Resolve(other.SHA256() + "=")
	if err != nil || len(fps) != 1 || fps[0] != other.SHA256() {
		t.Errorf("Resolve(sha256) = %v, %v", fps, err)
	}
	fps, err = r.Resolve(strings.TrimPrefix(other.MD5(), "MD5:"))
	if err != nil || len(fps) != 1 || fps[0] != other.MD5() {
		t.Errorf("Resolve(bare md5) = %v, %v", fps, err)
	}

	if _, err := r.Resolve("nobody"); err == nil || !strings.Contains(err.Error(), `"nobody"`) {
		t.Errorf("Resolve(nobody) err = %v", err)
	}
}

func TestNamedAndEntriesAreDistinct(t *testing.T) {
	r := registry.New()
	a1 := parse(t, testkeys.Ed25519("a1"))
	a2 := parse(t, testkeys.RSA(2048, "a2"))
	b := parse(t, testkeys.Ed25519("b"))
	r.Add("alice", "s", a1, "")
	r.Add("alice", "s", a2, "")
	r.Add("bob", "s", b, "")

	// Each key is stored under two fingerprints but is one entry.
	got := r.Named("alice")
	if len(got) != 2 || got[0].Key != a1 || got[1].Key != a2 {
		t.Errorf("Named(alice) = %v, want a1 then a2", got)
	}
	if n := len(r.Entries()); n != 3 {
		t.Errorf("Entries() has %d entries, want 3", n)
	}
	if r.Named("nobody") != nil {
		t.Error("Named(nobody) should be empty")
	}
}

func TestBuildConfigKeys(t *testing.T) {
	alice := testkeys.Ed25519("alice@laptop")
	ci := parse(t, testkeys.RSA(2048, ""))
	cfg := &config.Config{Registry: config.Registry{Keys: []config.RegKey{
		{Name: "alice", Key: alice},
		{Name: "ci", Fingerprint: ci.SHA256() + "="},
		{Name: "ci-md5", Fingerprint: strings.TrimPrefix(ci.MD5(), "MD5:")},
		{Name: "broken", Key: "ssh-ed25519 not-base64!"},
	}}}
	r, warns := registry.Build(context.Background(), cfg, registry.BuildOptions{})

	if e := r.Lookup(parse(t, alice)); e == nil || e.Name != "alice" || e.Source != "config" {
		t.Errorf("alice = %+v", e)
	}
	// SHA256 is tried first, so the first name wins for the key itself.
	if e := r.Lookup(ci); e == nil || e.Name != "ci" {
		t.Errorf("ci = %+v", e)
	}
	if e := r.LookupFP(ci.MD5()); e == nil || e.Name != "ci-md5" {
		t.Errorf("ci by md5 = %+v", e)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "registry broken") {
		t.Errorf("warns = %q, want one about the broken key", warns)
	}
}

func TestBuildReplaceAndGrantKeysAreKnown(t *testing.T) {
	newKey := testkeys.Ed25519("alice@new")
	bare := testkeys.Ed25519("")
	granted := testkeys.Ed25519("deploy@ci")
	grantBare := testkeys.Ed25519("")
	cfg := &config.Config{
		Replace: []config.ReplaceRule{{
			Name: "migrate", Old: []string{"whatever"},
			New: []string{newKey, bare, "some-registry-name"},
		}},
		Grant: []config.GrantRule{
			{Name: "deploy", Keys: []string{granted, "some-registry-name"}},
			{Keys: []string{grantBare}},
		},
	}
	r, warns := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	if len(warns) != 0 {
		t.Errorf("warns = %q", warns)
	}
	for _, c := range []struct{ line, name, source string }{
		{newKey, "alice@new", "replace:migrate"},
		{bare, "migrate:new", "replace:migrate"},
		{granted, "deploy@ci", "grant:deploy"},
		{grantBare, "grant[1]:key", "grant:grant[1]"},
	} {
		e := r.Lookup(parse(t, c.line))
		if e == nil || e.Name != c.name || e.Source != c.source {
			t.Errorf("want %s <%s>, got %+v", c.name, c.source, e)
		}
	}
	if n := len(r.Entries()); n != 4 {
		t.Errorf("%d entries, want 4 (names are not keys): %v", n, names(r))
	}
}

func TestBuildConfigNameBeatsGuessedOnes(t *testing.T) {
	key := testkeys.Ed25519("comment-on-the-key")
	dir := t.TempDir()
	pub := filepath.Join(dir, "id_ed25519.pub")
	if err := os.WriteFile(pub, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &forge{pages: map[string]string{"https://github.com/alice.keys": key + "\n"}}
	cfg := &config.Config{
		Registry: config.Registry{
			Keys:   []config.RegKey{{Name: "alice-explicit", Key: key}},
			Local:  []string{pub},
			GitHub: []string{"alice"},
		},
		Replace: []config.ReplaceRule{{Name: "migrate", Old: []string{"x"}, New: []string{key}}},
	}
	r, warns := registry.Build(context.Background(), cfg, registry.BuildOptions{Fetch: true, HTTPClient: f.client()})

	if e := r.Lookup(parse(t, key)); e == nil || e.Name != "alice-explicit" || e.Source != "config" {
		t.Errorf("entry = %+v, want the config name", e)
	}
	// Every later source of the same key reports the clash.
	if len(warns) != 3 {
		t.Fatalf("warns = %q, want 3", warns)
	}
	for i, src := range []string{"replace:migrate", "local:" + pub, "github:alice"} {
		if !strings.Contains(warns[i], src) || !strings.Contains(warns[i], `"alice-explicit"`) {
			t.Errorf("warns[%d] = %q, want it to mention %s", i, warns[i], src)
		}
	}
}

func TestBuildLocal(t *testing.T) {
	dir := t.TempDir()
	withComment := testkeys.Ed25519("alice@laptop")
	noComment := testkeys.RSA(2048, "")
	files := map[string]string{
		"id_ed25519.pub": withComment + "\n",
		"id_rsa.pub":     "\n  " + noComment + "  \n",
		"notes.pub":      "this is not a key\n",
		"id_ed25519":     "-----BEGIN OPENSSH PRIVATE KEY-----\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &config.Config{Registry: config.Registry{Local: []string{
		filepath.Join(dir, "*.pub"),
		filepath.Join(dir, "missing", "*.pub"),
	}}}
	r, warns := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	if len(warns) != 0 {
		t.Errorf("non-keys and empty globs are skipped quietly, got %q", warns)
	}
	want := []string{
		"alice@laptop <local:" + filepath.Join(dir, "id_ed25519.pub") + ">",
		"id_rsa <local:" + filepath.Join(dir, "id_rsa.pub") + ">",
	}
	if got := names(r); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("entries = %v, want %v", got, want)
	}
}

func TestBuildLocalWarnings(t *testing.T) {
	dir := t.TempDir()
	// A directory matching the glob cannot be read as a file.
	if err := os.Mkdir(filepath.Join(dir, "dir.pub"), 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Registry: config.Registry{Local: []string{
		filepath.Join(dir, "*.pub"),
		filepath.Join(dir, "[bad"),
	}}}
	_, warns := registry.Build(context.Background(), cfg, registry.BuildOptions{})
	if len(warns) != 2 {
		t.Fatalf("warns = %q, want 2", warns)
	}
	if !strings.Contains(warns[0], "dir.pub") {
		t.Errorf("warns[0] = %q, want the unreadable file", warns[0])
	}
	if !strings.Contains(warns[1], "[bad") {
		t.Errorf("warns[1] = %q, want the bad pattern", warns[1])
	}
}

func TestBuildForges(t *testing.T) {
	gh1 := testkeys.Ed25519("")
	gh2 := testkeys.RSA(2048, "")
	gl := testkeys.ECDSA256("")
	self := testkeys.Ed25519("")
	selfKeys := testkeys.Ed25519("")
	f := &forge{pages: map[string]string{
		// GitHub: bare "<type> <base64>" lines.
		"https://github.com/alice.keys": gh1 + "\n" + gh2 + "\n",
		// GitLab adds a comment with the user's name and host; junk and
		// blank lines must not break the rest.
		"https://gitlab.com/bob.keys":        "\n" + gl + " Bob Example (gitlab.com)\r\n<html>oops</html>\n",
		"https://git.example.com/carol.keys": self + "\n",
		"https://git.example.com/dave.keys":  selfKeys + "\n",
	}}
	cfg := &config.Config{Registry: config.Registry{
		GitHub: []string{"alice", "ghost"},
		GitLab: []string{"bob", "https://git.example.com/carol/", "https://git.example.com/dave.keys"},
	}}
	r, warns := registry.Build(context.Background(), cfg, registry.BuildOptions{Fetch: true, HTTPClient: f.client()})

	wantAsked := []string{
		"https://github.com/alice.keys",
		"https://github.com/ghost.keys",
		"https://gitlab.com/bob.keys",
		"https://git.example.com/carol.keys",
		"https://git.example.com/dave.keys",
	}
	if strings.Join(f.asked, " ") != strings.Join(wantAsked, " ") {
		t.Errorf("asked %v\n want %v", f.asked, wantAsked)
	}
	for _, c := range []struct{ line, name, source string }{
		{gh1, "alice@github", "github:alice"},
		{gh2, "alice@github", "github:alice"},
		{gl, "bob@gitlab", "gitlab:bob"},
		{self, "carol@gitlab", "gitlab:https://git.example.com/carol/"},
		{selfKeys, "dave@gitlab", "gitlab:https://git.example.com/dave.keys"},
	} {
		e := r.Lookup(parse(t, c.line))
		if e == nil || e.Name != c.name || e.Source != c.source {
			t.Errorf("want %s <%s>, got %+v", c.name, c.source, e)
		}
	}
	// All keys of a user stand behind the one name.
	if got := r.Named("alice@github"); len(got) != 2 {
		t.Errorf("alice@github has %d keys, want 2", len(got))
	}
	if n := len(r.Entries()); n != 5 {
		t.Errorf("%d entries, want 5: %v", n, names(r))
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "https://github.com/ghost.keys") || !strings.Contains(warns[0], "404") {
		t.Errorf("warns = %q, want one 404 for ghost", warns)
	}
}

func TestBuildDoesNotFetchUnlessAsked(t *testing.T) {
	f := &forge{}
	cfg := &config.Config{Registry: config.Registry{GitHub: []string{"alice"}, GitLab: []string{"bob"}}}
	r, warns := registry.Build(context.Background(), cfg, registry.BuildOptions{HTTPClient: f.client()})
	if len(f.asked) != 0 || len(warns) != 0 || len(r.Entries()) != 0 {
		t.Errorf("asked %v, warns %q, entries %v", f.asked, warns, names(r))
	}
}

type failing struct{}

func (failing) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestBuildForgeNetworkErrorIsAWarning(t *testing.T) {
	cfg := &config.Config{Registry: config.Registry{
		Keys:   []config.RegKey{{Name: "alice", Key: testkeys.Ed25519("")}},
		GitHub: []string{"alice"},
	}}
	r, warns := registry.Build(context.Background(), cfg,
		registry.BuildOptions{Fetch: true, HTTPClient: &http.Client{Transport: failing{}}})
	if len(warns) != 1 || !strings.Contains(warns[0], "https://github.com/alice.keys") {
		t.Errorf("warns = %q", warns)
	}
	if len(r.Entries()) != 1 {
		t.Errorf("the rest of the registry should survive, got %v", names(r))
	}
}

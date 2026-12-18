package selfupdate

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"0.1.0", "0.1.0", 0},
		{"v0.1.0", "0.1.0", 0},
		{"0.1.0", "0.1.1", -1},
		{"0.9.0", "0.10.0", -1},
		{"1.0.0", "0.99.99", 1},
		{"0.1.0-dev", "0.1.0", -1},
		{"0.2.0-dev", "0.1.0", 1},
		{"1.0.0-rc.1", "1.0.0-rc.2", -1},
		{"1.0.0-rc.2", "1.0.0-rc.10", -1},
		{"1.0.0-alpha", "1.0.0-alpha.1", -1},
		{"1.0.0-1", "1.0.0-alpha", -1},
		{"1.0.0+build5", "1.0.0", 0},
		{"(devel)", "0.0.1", -1},
		{"0.0.1", "garbage", 1},
		{"1.2", "1.2.0", -1},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

// release is a fake github.com serving one repository's releases.
type release struct {
	tag    string            // "" = no release yet
	assets map[string]string // name -> content
}

func (r *release) serve(t *testing.T) *Source {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/o/r/releases/latest", func(w http.ResponseWriter, req *http.Request) {
		if r.tag == "" {
			http.Redirect(w, req, "/o/r/releases", http.StatusFound)
			return
		}
		http.Redirect(w, req, "/o/r/releases/tag/"+r.tag, http.StatusFound)
	})
	mux.HandleFunc("/o/r/releases/download/", func(w http.ResponseWriter, req *http.Request) {
		tag, name, _ := strings.Cut(strings.TrimPrefix(req.URL.Path, "/o/r/releases/download/"), "/")
		body, ok := r.assets[name]
		if tag != r.tag || !ok {
			http.NotFound(w, req)
			return
		}
		// Like GitHub: the asset itself is behind one more redirect.
		if req.URL.Query().Get("cdn") == "" {
			http.Redirect(w, req, req.URL.Path+"?cdn=1", http.StatusFound)
			return
		}
		fmt.Fprint(w, body)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &Source{BaseURL: srv.URL, Repo: "o/r"}
}

func sumLine(name, content string) string {
	return fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(content)), name)
}

func TestLatest(t *testing.T) {
	ctx := context.Background()
	r := &release{tag: "v1.2.3"}
	src := r.serve(t)
	if tag, err := src.Latest(ctx); err != nil || tag != "v1.2.3" {
		t.Fatalf("Latest = %q, %v", tag, err)
	}
	r.tag = ""
	if _, err := src.Latest(ctx); !errors.Is(err, ErrNoRelease) {
		t.Fatalf("no release: got %v, want ErrNoRelease", err)
	}
	if _, err := (&Source{BaseURL: src.BaseURL, Repo: "no/such"}).Latest(ctx); err == nil || errors.Is(err, ErrNoRelease) {
		t.Fatalf("404: got %v, want an HTTP error", err)
	}
}

func TestDownload(t *testing.T) {
	ctx := context.Background()
	name := AssetName("linux", "amd64")
	if name != "keyreaper-linux-amd64" {
		t.Fatalf("AssetName = %q", name)
	}
	r := &release{tag: "v1.2.3", assets: map[string]string{
		name:          "binary",
		ChecksumsFile: sumLine("keyreaper-darwin-arm64", "other") + sumLine(name, "binary"),
	}}
	src := r.serve(t)

	bin, err := src.Download(ctx, "v1.2.3", "linux", "amd64")
	if err != nil || string(bin) != "binary" {
		t.Fatalf("Download = %q, %v", bin, err)
	}

	// The binary changed after the checksums were made.
	r.assets[name] = "tampered"
	if _, err := src.Download(ctx, "v1.2.3", "linux", "amd64"); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("tampered: got %v, want checksum mismatch", err)
	}

	// No build for this platform.
	if _, err := src.Download(ctx, "v1.2.3", "plan9", "386"); err == nil || !strings.Contains(err.Error(), "no binary for plan9/386") {
		t.Fatalf("plan9: got %v", err)
	}

	// A malformed checksum line is not accepted as a match.
	r.assets[ChecksumsFile] = "deadbeef  " + name + "\n"
	if _, err := src.Download(ctx, "v1.2.3", "linux", "amd64"); err == nil {
		t.Fatal("short checksum accepted")
	}

	delete(r.assets, ChecksumsFile)
	if _, err := src.Download(ctx, "v1.2.3", "linux", "amd64"); err == nil || !strings.Contains(err.Error(), "checksums") {
		t.Fatalf("no checksums.txt: got %v", err)
	}
}

func TestChecksumForBinaryMode(t *testing.T) {
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("x")))
	got, ok := checksumFor([]byte(strings.ToUpper(sum)+" *keyreaper-linux-amd64\n"), "keyreaper-linux-amd64")
	if !ok || got != sum {
		t.Fatalf("got %q, %v", got, ok)
	}
}

func script(version string) []byte {
	return []byte("#!/bin/sh\necho keyreaper " + version + "\n")
}

func TestReplace(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	exe := filepath.Join(dir, "keyreaper")
	if err := os.WriteFile(exe, script("1.0.0"), 0o750); err != nil {
		t.Fatal(err)
	}
	leftovers := func() {
		t.Helper()
		ents, _ := os.ReadDir(dir)
		if len(ents) != 1 {
			t.Fatalf("temp file left behind: %v", ents)
		}
	}

	// Wrong version reported: exe is left alone.
	if err := Replace(ctx, exe, script("9.9.9"), "1.1.0"); err == nil || !strings.Contains(err.Error(), "reports") {
		t.Fatalf("wrong version: %v", err)
	}
	// Not runnable at all.
	if err := Replace(ctx, exe, []byte("\x00not a binary"), "1.1.0"); err == nil || !strings.Contains(err.Error(), "does not run") {
		t.Fatalf("garbage: %v", err)
	}
	if b, _ := os.ReadFile(exe); string(b) != string(script("1.0.0")) {
		t.Fatalf("exe changed by a failed update: %q", b)
	}
	leftovers()

	if err := Replace(ctx, exe, script("1.1.0"), "1.1.0"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(exe); string(b) != string(script("1.1.0")) {
		t.Fatalf("exe not replaced: %q", b)
	}
	if fi, _ := os.Stat(exe); fi.Mode().Perm() != 0o750 {
		t.Fatalf("mode = %o, want 750", fi.Mode().Perm())
	}
	leftovers()
}

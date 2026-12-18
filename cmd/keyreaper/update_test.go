package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/selfupdate"
)

// fakeReleases serves release tag of o/r with a binary for this platform
// that prints "keyreaper <tag without v>".
func fakeReleases(t *testing.T, tag string) (bin string) {
	t.Helper()
	name := selfupdate.AssetName(runtime.GOOS, runtime.GOARCH)
	bin = "#!/bin/sh\necho keyreaper " + strings.TrimPrefix(tag, "v") + "\n"
	files := map[string]string{
		name:                     bin,
		selfupdate.ChecksumsFile: fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(bin)), name),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/o/r/releases/latest" {
			http.Redirect(w, r, "/o/r/releases/tag/"+tag, http.StatusFound)
			return
		}
		body, ok := files[strings.TrimPrefix(r.URL.Path, "/o/r/releases/download/"+tag+"/")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	old := updateSource
	updateSource = &selfupdate.Source{BaseURL: srv.URL, Repo: "o/r"}
	t.Cleanup(func() { updateSource = old })
	return bin
}

func TestUpdate(t *testing.T) {
	ctx := context.Background()
	exe := filepath.Join(t.TempDir(), "keyreaper")
	const current = "old binary"
	if err := os.WriteFile(exe, []byte(current), 0o755); err != nil {
		t.Fatal(err)
	}
	oldExe, oldVersion := executable, version
	executable = func() (string, error) { return exe, nil }
	t.Cleanup(func() { executable, version = oldExe, oldVersion })
	onDisk := func() string {
		t.Helper()
		b, err := os.ReadFile(exe)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	newBin := fakeReleases(t, "v1.3.0")

	// Already there, or ahead of it: nothing is downloaded.
	for _, v := range []string{"1.3.0", "1.4.0-dev"} {
		version = v
		if err := cmdUpdate(ctx, nil); err != nil {
			t.Fatalf("version %s: %v", v, err)
		}
		if onDisk() != current {
			t.Fatalf("version %s: binary replaced", v)
		}
	}

	version = "1.2.0"
	if err := cmdUpdate(ctx, []string{"--check"}); err != nil {
		t.Fatal(err)
	}
	if onDisk() != current {
		t.Fatal("--check replaced the binary")
	}

	if err := cmdUpdate(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if onDisk() != newBin {
		t.Fatalf("binary not replaced: %q", onDisk())
	}

	if err := cmdUpdate(ctx, []string{"extra"}); err == nil {
		t.Fatal("positional argument accepted")
	}
}

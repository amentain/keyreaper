// Package selfupdate finds the latest keyreaper release on GitHub,
// downloads the binary for a platform, verifies it against the release's
// checksums.txt and puts it in place of the running binary.
//
// It talks to the github.com web endpoints (the "latest" redirect and the
// release downloads), not to api.github.com, so there is no API rate
// limit and no token.
package selfupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// ChecksumsFile is the release asset listing the SHA-256 of every binary,
// in sha256sum format.
const ChecksumsFile = "checksums.txt"

// maxAsset bounds a download; the binary is a few MB.
const maxAsset = 256 << 20

// ErrNoRelease: the repository has no published release yet.
var ErrNoRelease = errors.New("no release published yet")

// Source is a GitHub repository with releases.
type Source struct {
	BaseURL string       // "https://github.com"
	Repo    string       // "owner/name"
	Client  *http.Client // nil: a client with a timeout
}

// GitHub is where keyreaper releases are published.
var GitHub = &Source{BaseURL: "https://github.com", Repo: "amentain/keyreaper"}

// AssetName is the release asset holding the binary for a platform.
func AssetName(goos, goarch string) string {
	return "keyreaper-" + goos + "-" + goarch
}

func (s *Source) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	return &http.Client{Timeout: 5 * time.Minute}
}

func (s *Source) url(elem ...string) string {
	return strings.TrimRight(s.BaseURL, "/") + "/" + s.Repo + "/releases/" + strings.Join(elem, "/")
}

// Latest returns the tag of the latest release (pre-releases are never
// "latest" on GitHub), e.g. "v0.2.0".
func (s *Source) Latest(ctx context.Context) (string, error) {
	c := *s.client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	u := s.url("latest")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", fmt.Errorf("look up the latest release: %w", err)
	}
	resp.Body.Close()
	// releases/latest redirects to releases/tag/<tag>, or to releases
	// when there is none.
	loc := resp.Header.Get("Location")
	if resp.StatusCode/100 != 3 || loc == "" {
		return "", fmt.Errorf("look up the latest release: %s: %s", u, resp.Status)
	}
	if i := strings.Index(loc, "?"); i >= 0 {
		loc = loc[:i]
	}
	dir, tag := path.Split(strings.TrimRight(loc, "/"))
	if !strings.HasSuffix(dir, "/releases/tag/") || tag == "" {
		return "", ErrNoRelease
	}
	return tag, nil
}

func (s *Source) get(ctx context.Context, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", u, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAsset+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", u, err)
	}
	if len(b) > maxAsset {
		return nil, fmt.Errorf("%s: larger than %d MB", u, maxAsset>>20)
	}
	return b, nil
}

// Download fetches the binary of release tag for a platform and verifies
// its SHA-256 against the release's checksums.txt.
func (s *Source) Download(ctx context.Context, tag, goos, goarch string) ([]byte, error) {
	name := AssetName(goos, goarch)
	sums, err := s.get(ctx, s.url("download", tag, ChecksumsFile))
	if err != nil {
		return nil, fmt.Errorf("download checksums: %w", err)
	}
	want, ok := checksumFor(sums, name)
	if !ok {
		return nil, fmt.Errorf("release %s has no binary for %s/%s (%s is not in %s)", tag, goos, goarch, name, ChecksumsFile)
	}
	bin, err := s.get(ctx, s.url("download", tag, name))
	if err != nil {
		return nil, fmt.Errorf("download %s: %w", name, err)
	}
	sum := sha256.Sum256(bin)
	if got := hex.EncodeToString(sum[:]); got != want {
		return nil, fmt.Errorf("%s: checksum mismatch: got sha256 %s, %s says %s", name, got, ChecksumsFile, want)
	}
	return bin, nil
}

// checksumFor finds name in sha256sum output ("<hex>  <name>", the name
// possibly prefixed with "*" for binary mode).
func checksumFor(sums []byte, name string) (string, bool) {
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || strings.TrimPrefix(f[1], "*") != name {
			continue
		}
		sum := strings.ToLower(f[0])
		if b, err := hex.DecodeString(sum); err != nil || len(b) != sha256.Size {
			return "", false
		}
		return sum, true
	}
	return "", false
}

// Replace puts bin in place of the executable at exe. The new binary is
// written next to it, run once ("version" must print wantVersion), and
// only then renamed over exe, so a download for the wrong platform or a
// broken build never replaces a working keyreaper.
func Replace(ctx context.Context, exe string, bin []byte, wantVersion string) error {
	mode := os.FileMode(0o755)
	if fi, err := os.Stat(exe); err == nil {
		mode = fi.Mode().Perm() | 0o100
	}
	f, err := os.CreateTemp(filepath.Dir(exe), ".keyreaper-update-*")
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("no permission to write to %s: run the update as the user who owns %s (sudo?)", filepath.Dir(exe), exe)
		}
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op once renamed
	_, err = f.Write(bin)
	if err == nil {
		err = f.Chmod(mode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	out, err := exec.CommandContext(ctx, tmp, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("the downloaded binary does not run: %w", err)
	}
	if got, want := string(bytes.TrimSpace(out)), "keyreaper "+wantVersion; got != want {
		return fmt.Errorf("the downloaded binary reports %q, want %q", got, want)
	}
	return os.Rename(tmp, exe)
}

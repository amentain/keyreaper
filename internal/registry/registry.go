// Package registry maps key fingerprints to human names.
package registry

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/sshkey"
)

type Entry struct {
	Name   string
	Source string      // "config", "local:<file>", "github:<user>", ...
	FP     string      // SHA256 or MD5 fingerprint
	Key    *sshkey.Key // nil when registered by fingerprint only
}

type Registry struct {
	byFP   map[string]*Entry
	byName map[string][]string
}

func New() *Registry {
	return &Registry{byFP: map[string]*Entry{}, byName: map[string][]string{}}
}

// Add registers a key (preferred) or a bare fingerprint under name.
// The first registration of a fingerprint wins; later ones return a warning.
func (r *Registry) Add(name, source string, k *sshkey.Key, fp string) (warning string) {
	fps := []string{fp}
	if k != nil {
		fps = []string{k.SHA256(), k.MD5()}
	}
	if prev, ok := r.byFP[fps[0]]; ok {
		if prev.Name != name {
			return fmt.Sprintf("%s (%s) is already registered as %q, ignoring name %q", fps[0], source, prev.Name, name)
		}
		return ""
	}
	e := &Entry{Name: name, Source: source, FP: fps[0], Key: k}
	for _, f := range fps {
		r.byFP[f] = e
		r.byName[name] = append(r.byName[name], f)
	}
	return ""
}

// Lookup finds the entry for a key by SHA256 or MD5 fingerprint.
func (r *Registry) Lookup(k *sshkey.Key) *Entry {
	if e, ok := r.byFP[k.SHA256()]; ok {
		return e
	}
	return r.byFP[k.MD5()]
}

// LookupFP finds an entry by an exact (normalized) fingerprint.
func (r *Registry) LookupFP(fp string) *Entry { return r.byFP[fp] }

// Resolve turns a reference (fingerprint or registered name) into the set
// of fingerprints it stands for.
func (r *Registry) Resolve(ref string) ([]string, error) {
	if fp, ok := sshkey.NormalizeFingerprint(ref); ok {
		return []string{fp}, nil
	}
	if fps, ok := r.byName[ref]; ok {
		return fps, nil
	}
	return nil, fmt.Errorf("unknown key reference %q (not a fingerprint and not a registry name)", ref)
}

// Named returns the distinct entries registered under name, in the order
// they were added.
func (r *Registry) Named(name string) []*Entry {
	var out []*Entry
	for _, f := range r.byName[name] {
		if e := r.byFP[f]; !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

// Entries returns all distinct entries.
func (r *Registry) Entries() []*Entry {
	seen := map[*Entry]bool{}
	var out []*Entry
	for _, fps := range r.byName {
		for _, f := range fps {
			if e := r.byFP[f]; !seen[e] {
				seen[e] = true
				out = append(out, e)
			}
		}
	}
	return out
}

type BuildOptions struct {
	Fetch      bool // fetch github/gitlab keys over HTTPS
	HTTPClient *http.Client
}

// Build assembles the registry from config, local .pub files and forges.
// Config entries go first so explicit names win over guessed ones.
func Build(ctx context.Context, cfg *config.Config, opt BuildOptions) (*Registry, []string) {
	r := New()
	var warns []string
	warn := func(w string) {
		if w != "" {
			warns = append(warns, w)
		}
	}
	for _, k := range cfg.Registry.Keys {
		if k.Key != "" {
			pk, err := sshkey.ParseAuthorizedKey(k.Key)
			if err != nil {
				warn(fmt.Sprintf("registry %s: %v", k.Name, err))
				continue
			}
			warn(r.Add(k.Name, "config", pk, ""))
		} else {
			fp, _ := sshkey.NormalizeFingerprint(k.Fingerprint)
			warn(r.Add(k.Name, "config", nil, fp))
		}
	}
	// Keys named in replace.new are known by definition.
	for _, rr := range cfg.Replace {
		for _, n := range rr.New {
			if pk, err := sshkey.ParseAuthorizedKey(n); err == nil {
				name := pk.Comment
				if name == "" {
					name = rr.Name + ":new"
				}
				warn(r.Add(name, "replace:"+rr.Name, pk, ""))
			}
		}
	}
	// So are the key lines of grant rules.
	for i, g := range cfg.Grant {
		for _, n := range g.Keys {
			if pk, err := sshkey.ParseAuthorizedKey(n); err == nil {
				name := pk.Comment
				if name == "" {
					name = g.Label(i) + ":key"
				}
				warn(r.Add(name, "grant:"+g.Label(i), pk, ""))
			}
		}
	}
	for _, pattern := range cfg.Registry.Local {
		files, err := filepath.Glob(pattern)
		if err != nil {
			warn(fmt.Sprintf("local %s: %v", pattern, err))
			continue
		}
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				warn(err.Error())
				continue
			}
			pk, err := sshkey.ParseAuthorizedKey(strings.TrimSpace(string(data)))
			if err != nil {
				continue // not a public key, skip quietly
			}
			name := pk.Comment
			if name == "" {
				name = strings.TrimSuffix(filepath.Base(f), ".pub")
			}
			warn(r.Add(name, "local:"+f, pk, ""))
		}
	}
	if opt.Fetch {
		hc := opt.HTTPClient
		if hc == nil {
			hc = &http.Client{Timeout: 15 * time.Second}
		}
		forges := []struct {
			list []string
			base string
			tag  string
		}{
			{cfg.Registry.GitHub, "https://github.com/", "github"},
			{cfg.Registry.GitLab, "https://gitlab.com/", "gitlab"},
		}
		for _, fg := range forges {
			for _, u := range fg.list {
				url, name := forgeURL(fg.base, u, fg.tag)
				keys, err := fetchKeys(ctx, hc, url)
				if err != nil {
					warn(fmt.Sprintf("%s: %v", url, err))
					continue
				}
				for _, pk := range keys {
					warn(r.Add(name, fg.tag+":"+u, pk, ""))
				}
			}
		}
	}
	return r, warns
}

// forgeURL accepts a bare username or a full URL to a self-hosted forge
// profile ("https://git.example.com/bob").
func forgeURL(base, u, tag string) (url, name string) {
	if strings.Contains(u, "://") {
		url = strings.TrimSuffix(u, "/")
		if !strings.HasSuffix(url, ".keys") {
			url += ".keys"
		}
		user := strings.TrimSuffix(url[strings.LastIndex(url, "/")+1:], ".keys")
		return url, user + "@" + tag
	}
	return base + u + ".keys", u + "@" + tag
}

func fetchKeys(ctx context.Context, hc *http.Client, url string) ([]*sshkey.Key, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	var keys []*sshkey.Key
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 1<<20))
	for sc.Scan() {
		if pk, err := sshkey.ParseAuthorizedKey(sc.Text()); err == nil {
			keys = append(keys, pk)
		}
	}
	return keys, sc.Err()
}

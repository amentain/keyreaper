package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/localkeys"
	"github.com/amentain/keyreaper/internal/plan"
	"github.com/amentain/keyreaper/internal/registry"
)

// cmdSow checks the operator's default legacy keys (~/.ssh/id_rsa,
// ~/.ssh/id_dsa), generates a modern replacement and writes the swap into
// the config, so that "keyreaper plan/apply" rolls it out.
func cmdSow(ctx context.Context, args []string) error {
	fl := flag.NewFlagSet("sow", flag.ContinueOnError)
	cfgFlag := fl.String("c", "", "config `FILE` to update (default: $KEYREAPER_CONFIG, else ./keyreaper.yaml if it exists, else ~/.config/keyreaper/config.yml)")
	typ := fl.String("t", "ed25519", "new key `TYPE`: ed25519, or ed25519-sk / ecdsa-sk for a FIDO token such as a YubiKey")
	comment := fl.String("C", "", "set the new key's `COMMENT` (default: ssh-keygen's user@host)")
	dir := fl.String("ssh-dir", localkeys.SSHDir(), "look for the old keys and create the new one in `DIR`")
	dry := fl.Bool("n", false, "dry run: show what was found and what would be done, change nothing")
	if err := parse(fl, args); err != nil {
		return err
	}
	if fl.NArg() != 0 {
		return errors.New("usage: keyreaper sow [-t TYPE] [-C COMMENT] [-c FILE] [-n]")
	}
	if !slices.Contains(localkeys.Types, *typ) {
		return fmt.Errorf("-t %s: want one of %s", *typ, strings.Join(localkeys.Types, ", "))
	}
	cfgPath := config.Resolve(*cfgFlag)

	old, notes, err := localkeys.FindLegacy(ctx, *dir)
	for _, n := range notes {
		fmt.Println("!", n)
	}
	if err != nil {
		return err
	}
	if len(old) == 0 {
		fmt.Printf("No %s in %s: nothing to reap.\n", strings.Join(localkeys.LegacyNames, " / "), tildePath(*dir))
		return nil
	}
	for _, k := range old {
		fmt.Printf("%-7s %-24s %-10s %s\n", "found", tildePath(k.Path), k.Pub.Label(), k.Pub.SHA256())
	}

	newPath := localkeys.PathFor(*dir, *typ)
	if *dry {
		verb := "generate"
		if _, err := os.Stat(newPath); err == nil {
			verb = "reuse"
		}
		fmt.Printf("would %s %s and add the swap to %s\n", verb, tildePath(newPath), tildePath(cfgPath))
		return nil
	}
	nk, created, err := localkeys.Ensure(ctx, newPath, *typ, *comment)
	if err != nil {
		return err
	}
	state := "reusing"
	if created {
		state = "created"
	}
	fmt.Printf("%-7s %-24s %-10s %s\n", state, tildePath(nk.Path), nk.Pub.Label(), nk.Pub.SHA256())

	host := shortHostname()
	rot := config.Rotation{Rule: "sow@" + host, New: nk.Line, NewName: filepath.Base(nk.Path) + "@" + host,
		NewIdentity: tildePath(nk.Path)}
	for _, k := range old {
		rot.Old = append(rot.Old, config.NamedKey{Name: filepath.Base(k.Path) + "@" + host, Key: k.Line})
		rot.OldPaths = append(rot.OldPaths, k.Path)
	}
	changed, notes, err := writeRotation(cfgPath, rot)
	if err != nil {
		return err
	}
	for _, n := range notes {
		fmt.Println("!", n)
	}
	if !changed {
		fmt.Printf("%s already has this swap (replace rule %q).\n", tildePath(cfgPath), rot.Rule)
	} else {
		fmt.Printf("%s: replace rule %q: %s -> %s\n", tildePath(cfgPath), rot.Rule,
			strings.Join(func() (s []string) {
				for _, o := range rot.Old {
					s = append(s, o.Name)
				}
				return
			}(), ", "), nk.Pub.Label())
	}
	fmt.Printf(`
Next:
  ssh-add %-13s # apply's login test uses it in batch mode: no passphrase prompt
  keyreaper plan        # where the old keys sit and what changes
  keyreaper apply       # swap them on every host (backup, login test, rollback)
Keep the old key files until apply has run everywhere; then drop them from
~/.ssh, ssh-agent (ssh-add -d) and any IdentityFile lines in ~/.ssh/config.
`, tildePath(nk.Path))
	return nil
}

// writeRotation merges rot into the config at path, validates the result
// as keyreaper would load it, keeps the previous file as path+".bak" and
// replaces it atomically. It reports whether anything changed.
func writeRotation(path string, rot config.Rotation) (bool, []string, error) {
	src, err := os.ReadFile(path)
	exists := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, nil, err
	}
	dir := filepath.Dir(path)
	out, notes, err := config.AddRotation(src, dir, rot)
	if err != nil {
		return false, nil, fmt.Errorf("%s: %w", path, err)
	}
	if exists && bytes.Equal(out, src) {
		return false, notes, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, nil, err
	}
	tmp, err := os.CreateTemp(dir, ".config-*.yml")
	if err != nil {
		return false, nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(out); err != nil {
		tmp.Close()
		return false, nil, err
	}
	if err := tmp.Close(); err != nil {
		return false, nil, err
	}
	// The edited config must load and compile, or the old one stays.
	cfg, err := config.Load(tmp.Name())
	if err == nil {
		reg, _ := registry.Build(context.Background(), cfg, registry.BuildOptions{Fetch: false})
		_, err = plan.Compile(cfg, reg)
	}
	if err != nil {
		return false, nil, fmt.Errorf("the updated config would not load, %s left unchanged: %w", path, err)
	}
	if exists {
		if err := os.WriteFile(path+".bak", src, 0o600); err != nil {
			return false, nil, err
		}
	}
	return true, notes, os.Rename(tmp.Name(), path)
}

func shortHostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "localhost"
	}
	h, _, _ = strings.Cut(h, ".")
	return h
}

// tildePath shortens $HOME/x to ~/x for display and for the config.
func tildePath(p string) string {
	h, err := os.UserHomeDir()
	if err != nil || h == "" {
		return p
	}
	if rel, err := filepath.Rel(h, p); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
		return "~/" + filepath.ToSlash(rel)
	}
	return p
}

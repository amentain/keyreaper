// Package localkeys finds the operator's own legacy SSH keys (~/.ssh/id_rsa,
// ~/.ssh/id_dsa) and generates their replacement with ssh-keygen.
package localkeys

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/amentain/keyreaper/internal/sshkey"
)

// LegacyNames are the default key files OpenSSH still picks up whose
// algorithms are on their way out.
var LegacyNames = []string{"id_rsa", "id_dsa"}

// Types that Generate accepts: plain ed25519, or FIDO/U2F-backed keys.
var Types = []string{"ed25519", "ed25519-sk", "ecdsa-sk"}

// Keygen is the ssh-keygen binary (a variable for tests).
var Keygen = "ssh-keygen"

// Key is a key pair on disk.
type Key struct {
	Path string      // private key path
	Pub  *sshkey.Key // public half
	Line string      // "<type> <base64> [comment]"
}

// SSHDir is ~/.ssh.
func SSHDir() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".ssh")
}

// FindLegacy returns the legacy default keys present in dir. Files that
// exist but are not RSA/DSA keys are reported in notes and skipped.
func FindLegacy(ctx context.Context, dir string) (keys []Key, notes []string, err error) {
	for _, name := range LegacyNames {
		k, err := load(ctx, filepath.Join(dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, notes, err
		}
		if f := k.Pub.Family(); f != "rsa" && f != "dsa" {
			notes = append(notes, fmt.Sprintf("%s is a %s key despite its name, left alone", k.Path, k.Pub.Label()))
			continue
		}
		keys = append(keys, *k)
	}
	return keys, notes, nil
}

// load reads path.pub, or derives it from the private key with ssh-keygen -y
// (which asks for the passphrase if there is one). fs.ErrNotExist when
// neither file is there.
func load(ctx context.Context, path string) (*Key, error) {
	data, err := os.ReadFile(path + ".pub")
	if errors.Is(err, fs.ErrNotExist) {
		if _, serr := os.Stat(path); serr != nil {
			return nil, serr
		}
		data, err = keygen(ctx, "-y", "-f", path)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	line := strings.TrimSpace(string(data))
	k, err := sshkey.ParseAuthorizedKey(line)
	if err != nil {
		return nil, fmt.Errorf("%s.pub: %w", path, err)
	}
	return &Key{Path: path, Pub: k, Line: line}, nil
}

// PathFor is where a key of the given type lives by OpenSSH convention:
// ed25519 -> id_ed25519, ed25519-sk -> id_ed25519_sk.
func PathFor(dir, typ string) string {
	return filepath.Join(dir, "id_"+strings.ReplaceAll(typ, "-", "_"))
}

// Ensure returns the key at path, generating it with ssh-keygen if it does
// not exist yet. ssh-keygen talks to the terminal (passphrase prompt, touch
// for -sk keys). An existing key is never overwritten.
func Ensure(ctx context.Context, path, typ, comment string) (k *Key, created bool, err error) {
	if k, err := load(ctx, path); err == nil {
		return k, false, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, err
	}
	if _, err := os.Stat(path + ".pub"); err == nil {
		return nil, false, fmt.Errorf("%s.pub exists without its private key; move it away first", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	args := []string{"-t", typ, "-f", path}
	if typ == "ed25519" {
		args = append(args, "-a", "100") // stronger KDF rounds for the passphrase
	}
	if comment != "" {
		args = append(args, "-C", comment)
	}
	cmd := exec.CommandContext(ctx, Keygen, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return nil, false, fmt.Errorf("ssh-keygen: %w", err)
	}
	k, err = load(ctx, path)
	return k, true, err
}

func keygen(ctx context.Context, args ...string) ([]byte, error) {
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, Keygen, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("ssh-keygen %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// Agent is the ssh-add binary (a variable for tests).
var Agent = "ssh-add"

// Usable checks that ssh can use the private key at path without asking
// anything, as it must in batch mode: the key is in ssh-agent, or it has
// no passphrase. pub is its public half.
func Usable(ctx context.Context, path string, pub *sshkey.Key) error {
	if out, err := exec.CommandContext(ctx, Agent, "-L").Output(); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			if k, err := sshkey.ParseAuthorizedKey(l); err == nil && k.SHA256() == pub.SHA256() {
				return nil
			}
		}
	}
	if _, err := os.Stat(path); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, Keygen, "-y", "-P", "", "-f", path)
	if cmd.Run() == nil {
		return nil // no passphrase
	}
	return fmt.Errorf("%s has a passphrase and is not in ssh-agent; the login test runs ssh in batch mode "+
		"and cannot ask for it. Load it first: ssh-add %s", path, path)
}

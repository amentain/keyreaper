// Package fakeros is a stand-in MikroTik for tests: it implements
// remote.Runner and remote.Execer and understands the handful of RouterOS
// commands keyreaper sends. Its output format is what keyreaper expects
// from RouterOS, so it tests keyreaper's logic, not RouterOS itself.
package fakeros

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/amentain/keyreaper/internal/sshkey"
)

type Key struct {
	ID, User, Line string
}

type Device struct {
	mu      sync.Mutex
	Version string // "7.16.1 (stable)"; a 6.x version reports no fingerprint/key-type and has no "add key="
	Login   string // user ssh logs in as
	// HideKey: print no key= (older 7.x); then only the fingerprint is known.
	HideKey bool
	Keys    []Key
	// VerifyFP: VerifyFresh succeeds only while Login has a key with this
	// fingerprint (what a real login with verify_identity would need).
	VerifyFP   string
	FailVerify bool
	next       int
	Log        []string // every command received
}

func (d *Device) v6() bool { return strings.HasPrefix(d.Version, "6.") }

func (d *Device) Add(user, line string) string {
	d.next++
	id := fmt.Sprintf("*%X", d.next)
	d.Keys = append(d.Keys, Key{ID: id, User: user, Line: line})
	return id
}

func (d *Device) Name() string { return "fake-routeros" }

// Run is ssh + "sh -s": RouterOS has no sh.
func (d *Device) Run(context.Context, string) ([]byte, error) {
	return []byte("bad command name sh (line 1 column 1)\n"), nil
}

func (d *Device) LoginName(context.Context) string { return d.Login }

func (d *Device) VerifyFresh(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.FailVerify {
		return errors.New("Permission denied (publickey)")
	}
	if d.VerifyFP == "" {
		return nil
	}
	for _, k := range d.Keys {
		if pk, _ := sshkey.ParseAuthorizedKey(k.Line); k.User == d.Login && pk != nil && pk.SHA256() == d.VerifyFP {
			return nil
		}
	}
	return errors.New("Permission denied (publickey)")
}

func (d *Device) Close() {}

var (
	putRe    = regexp.MustCompile(`^:put "([^"]*)"$`)
	nonceRe  = regexp.MustCompile(`@@(\w+) META`)
	argRe    = regexp.MustCompile(`([a-z-]+)="((?:[^"\\]|\\.)*)"`)
	removeRe = regexp.MustCompile(`^/user ssh-keys remove (\*[0-9A-F]+)$`)
)

func args(cmd string) map[string]string {
	m := map[string]string{}
	for _, a := range argRe.FindAllStringSubmatch(cmd, -1) {
		m[a[1]] = regexp.MustCompile(`\\(.)`).ReplaceAllString(a[2], "$1")
	}
	return m
}

func (d *Device) Exec(_ context.Context, cmd string) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.Log = append(d.Log, cmd)
	switch {
	case putRe.MatchString(cmd):
		return []byte(putRe.FindStringSubmatch(cmd)[1] + "\r\n"), nil
	case strings.Contains(cmd, "/system resource get version"):
		n := nonceRe.FindStringSubmatch(cmd)[1]
		var b strings.Builder
		fmt.Fprintf(&b, "@@%s META version %s\r\n", n, d.Version)
		for _, k := range d.Keys {
			// As printed by 7.25.2 (6.x: no fingerprint/key/key-type, key-owner for info):
			// .id=*1;about=...;bits=2048;fingerprint=SHA256:...;info=me@x;key=ssh-rsa AAAA...;key-type=rsa;user=me
			pk, _ := sshkey.ParseAuthorizedKey(k.Line)
			f := []string{".id=" + k.ID}
			if pk.Family() == "rsa" && !d.v6() {
				f = append(f, "about=key uses insecure RSA public exponent!") // real devices: only for e != 65537
			}
			f = append(f, fmt.Sprintf("bits=%d", pk.Bits))
			if d.v6() {
				f = append(f, "key-owner="+pk.Comment)
			} else {
				f = append(f, "fingerprint="+pk.SHA256(), "info="+pk.Comment)
				if !d.HideKey {
					f = append(f, "key="+pk.Marshal())
				}
				f = append(f, "key-type="+strings.TrimPrefix(pk.Family(), "sk-"))
			}
			f = append(f, "user="+k.User)
			fmt.Fprintf(&b, "@@%s KEY %s\r\n", n, strings.Join(f, ";"))
		}
		return []byte(b.String()), nil
	case strings.HasPrefix(cmd, "/user ssh-keys add "):
		if d.v6() {
			return []byte("expected end of command (line 1 column 20)\r\n"), nil
		}
		a := args(cmd)
		if _, err := sshkey.ParseAuthorizedKey(a["key"]); err != nil {
			return []byte("failure: unable to load key file (wrong format or bad passphrase)!\r\n"), nil
		}
		d.Add(a["user"], a["key"])
		return nil, nil
	case strings.HasPrefix(cmd, "/file print file="):
		a := args(cmd)
		pk, err := sshkey.ParseAuthorizedKey(a["contents"])
		if err != nil || (d.v6() && pk.Family() != "rsa" && pk.Family() != "dsa") {
			return []byte("failure: unable to load key file (wrong format or bad passphrase)!\r\n"), nil
		}
		d.Add(a["user"], strings.TrimSpace(a["contents"]))
		return nil, nil
	case strings.HasPrefix(cmd, ":do {/file remove"):
		return nil, nil
	case strings.HasPrefix(cmd, "/user ssh-keys remove "):
		for _, c := range strings.Split(cmd, ";") {
			m := removeRe.FindStringSubmatch(c)
			if m == nil {
				return []byte("syntax error (line 1 column 1)\r\n"), nil
			}
			i := -1
			for j, k := range d.Keys {
				if k.ID == m[1] {
					i = j
				}
			}
			if i < 0 {
				return []byte("no such item\r\n"), nil
			}
			d.Keys = append(d.Keys[:i], d.Keys[i+1:]...)
		}
		return nil, nil
	}
	return []byte("bad command name (line 1 column 1)\r\n"), nil
}

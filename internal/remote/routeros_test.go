package remote_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/fakeros"
	"github.com/amentain/keyreaper/internal/remote"
	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/testkeys"
)

func fp(line string) string { k, _ := sshkey.ParseAuthorizedKey(line); return k.SHA256() }

func TestRouterOSDetectAndFetch(t *testing.T) {
	rsa, ed := testkeys.RSA(2048, "me@old"), testkeys.Ed25519("ops")
	d := &fakeros.Device{Version: "7.16.1 (stable)", Login: "admin"}
	d.Add("admin", rsa)
	d.Add("backup", ed)
	hd, err := remote.Fetch(context.Background(), d, "") // no hint: the sh script fails, the probe finds RouterOS
	if err != nil {
		t.Fatal(err)
	}
	if hd.Platform != remote.RouterOS || hd.OS != "RouterOS 7.16.1 (stable)" || hd.LoginUser != "admin" || len(hd.ROSKeys) != 2 {
		t.Fatalf("%+v", hd)
	}
	k := hd.ROSKeys[0]
	if k.User != "admin" || k.Key().SHA256() != fp(rsa) || k.Key().Label() != "rsa-2048" || k.Owner != "me@old" {
		t.Fatalf("%+v %s", k, k.Key().Label())
	}
	if hd.ROSKeys[1].Key().SHA256() != fp(ed) {
		t.Fatal("ed25519 fingerprint")
	}
	// 7.25 shows key= without the comment; info is put back on.
	if k.Line != strings.Fields(rsa)[0]+" "+strings.Fields(rsa)[1]+" me@old" || k.About == "" {
		t.Fatalf("%q %q", k.Line, k.About)
	}
}

func TestRouterOSAddRemove(t *testing.T) {
	ctx := context.Background()
	d := &fakeros.Device{Version: "7.16.1 (stable)", Login: "admin"}
	ed := testkeys.Ed25519(`me "new" $x`)
	k, err := remote.ROSAdd(ctx, d, "admin", ed)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Keys) != 1 || d.Keys[0].Line != ed || k.Key().SHA256() != fp(ed) {
		t.Fatalf("%+v %+v", d.Keys, k)
	}
	if err := remote.ROSRemove(ctx, d, k.ID); err != nil || len(d.Keys) != 0 {
		t.Fatalf("%v %+v", err, d.Keys)
	}
	if err := remote.ROSRemove(ctx, d, k.ID); err == nil {
		t.Fatal("removing a missing id must fail")
	}
	if err := remote.ROSRemove(ctx, d, "*1;/system reboot"); err == nil {
		t.Fatal("bad id accepted")
	}
}

func TestRouterOS6(t *testing.T) {
	ctx := context.Background()
	d := &fakeros.Device{Version: "6.49.10 (long-term)", Login: "admin"}
	rsa := testkeys.RSA(2048, "me@old")
	d.Add("admin", rsa)
	hd, err := remote.Fetch(ctx, d, remote.RouterOS)
	if err != nil {
		t.Fatal(err)
	}
	if k := hd.ROSKeys[0].Key(); k.Known() || k.Label() != "rsa-2048" {
		t.Fatalf("v6 reports no fingerprint: %+v", k)
	}
	// No "add key=" on 6.x: falls back to importing a file.
	if _, err := remote.ROSAdd(ctx, d, "admin", testkeys.RSA(3072, "new")); err != nil {
		t.Fatal(err)
	}
	// ...which does not take ed25519.
	if _, err := remote.ROSAdd(ctx, d, "admin", testkeys.Ed25519("new")); err == nil || !strings.Contains(err.Error(), "import") {
		t.Fatalf("ed25519 on 6.x must fail, got %v", err)
	}
	if len(d.Keys) != 2 {
		t.Fatalf("%+v", d.Keys)
	}
}

func TestDropbear(t *testing.T) {
	root := t.TempDir()
	bin, db, home := filepath.Join(root, "bin"), filepath.Join(root, "dropbear"), filepath.Join(root, "root")
	for _, d := range []string{bin, db, filepath.Join(home, ".ssh")} {
		os.MkdirAll(d, 0o700)
	}
	os.WriteFile(filepath.Join(bin, "dropbear"), []byte("#!/bin/sh\n"), 0o755)
	os.WriteFile(filepath.Join(db, "authorized_keys"), []byte("ssh-rsa AAAA router\n"), 0o600)
	os.WriteFile(filepath.Join(home, ".ssh/authorized_keys"), []byte("ssh-ed25519 BBBB home\n"), 0o600)
	os.WriteFile(filepath.Join(root, "passwd"), []byte("root:x:0:0::"+home+":/bin/ash\n"), 0o644)
	r := remote.Local{Env: []string{
		"PATH=" + bin + ":" + os.Getenv("PATH"),
		"KR_SSHD=" + filepath.Join(root, "no-sshd"),
		"KR_DROPBEAR=" + db,
		"KR_PASSWD=" + filepath.Join(root, "passwd"),
	}}
	hd, err := remote.Fetch(context.Background(), r, "")
	if err != nil {
		t.Fatal(err)
	}
	if hd.AKFSource != "dropbear" || len(hd.Files) != 2 || hd.Files[0].Path != filepath.Join(db, "authorized_keys") || hd.Files[0].User != "root" {
		t.Fatalf("%+v", hd)
	}
}

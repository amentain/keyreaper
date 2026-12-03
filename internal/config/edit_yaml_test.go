//go:build !noyaml

package config

import (
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/testkeys"
)

func rot(oldK, newK string) Rotation {
	return Rotation{
		Rule: "sow@mbp", New: newK, NewIdentity: "~/.ssh/id_ed25519",
		Old: []NamedKey{{Name: "id_rsa@mbp", Key: oldK}}, OldPaths: []string{ExpandPath("~/.ssh/id_rsa", "/")},
	}
}

func TestAddRotationNewFile(t *testing.T) {
	oldK, newK := testkeys.RSA(1024, "me@old"), testkeys.Ed25519("me@new")
	out, notes, err := AddRotation(nil, "/", rot(oldK, newK))
	if err != nil {
		t.Fatal(err)
	}
	var c Config
	if err := decode(out, &c); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(c.Registry.Keys) != 1 || c.Registry.Keys[0].Name != "id_rsa@mbp" || c.Registry.Keys[0].Key != oldK {
		t.Fatalf("registry: %+v", c.Registry.Keys)
	}
	if len(c.Replace) != 1 || c.Replace[0].Old[0] != "id_rsa@mbp" || c.Replace[0].New[0] != newK || !c.Replace[0].KeepOpts() {
		t.Fatalf("replace: %+v", c.Replace)
	}
	if c.Inventory.VerifyIdentity != "~/.ssh/id_ed25519" || len(notes) != 1 {
		t.Fatalf("verify_identity %q, notes %v", c.Inventory.VerifyIdentity, notes)
	}
	if !strings.Contains(string(out), "ssh_config: ~/.ssh/config") {
		t.Fatalf("template lost:\n%s", out)
	}
	again, _, err := AddRotation(out, "/", rot(oldK, newK))
	if err != nil || string(again) != string(out) {
		t.Fatalf("not idempotent (%v):\n%s\n---\n%s", err, out, again)
	}
}

func TestAddRotationKeepsExisting(t *testing.T) {
	oldK, newK, other := testkeys.RSA(1024, "me@old"), testkeys.Ed25519("me@new"), testkeys.Ed25519("bob")
	src := `# my fleet
inventory:
  identity: ~/.ssh/id_rsa   # how I log in
registry:
  keys:
    - name: bob
      key: "` + other + `"
reap:
  - type: dsa
`
	out, notes, err := AddRotation([]byte(src), "/", rot(oldK, newK))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"# my fleet", "# how I log in", "name: bob", "type: dsa", "verify_identity: ~/.ssh/id_ed25519", "identity: ~/.ssh/id_rsa"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "->") {
		t.Errorf("notes %v", notes)
	}

	// Logging in with an unrelated key: verify_identity is not touched.
	src2 := "inventory:\n  identity: ~/.ssh/deploy\n"
	out, notes, err = AddRotation([]byte(src2), "/", rot(oldK, newK))
	if err != nil || strings.Contains(string(out), "verify_identity") || len(notes) != 1 {
		t.Fatalf("%v %v\n%s", err, notes, out)
	}

	// Same name, different key: refuse rather than silently re-point a name.
	src3 := "registry:\n  keys:\n    - name: id_rsa@mbp\n      key: \"" + other + "\"\n"
	if _, _, err := AddRotation([]byte(src3), "/", rot(oldK, newK)); err == nil {
		t.Fatal("want conflict error")
	}
}

func TestAddRotationNewName(t *testing.T) {
	oldK, newK := testkeys.RSA(1024, "me@old"), testkeys.Ed25519("me@new")
	r := rot(oldK, newK)
	r.NewName = "id_ed25519@mbp"
	out, _, err := AddRotation(nil, "/", r)
	if err != nil {
		t.Fatal(err)
	}
	c := loadBytes(t, out)
	if len(c.Registry.Keys) != 2 || c.Registry.Keys[1].Name != "id_ed25519@mbp" || c.Registry.Keys[1].Key != newK ||
		len(c.Replace[0].New) != 1 || c.Replace[0].New[0] != "id_ed25519@mbp" {
		t.Fatalf("%s", out)
	}
	if again, _, _ := AddRotation(out, "/", r); string(again) != string(out) {
		t.Fatalf("not idempotent:\n%s", again)
	}
	// A config written before names (new: [<key line>]) is not touched
	// beyond registering the name.
	old, _, _ := AddRotation(nil, "/", rot(oldK, newK))
	out, _, _ = AddRotation(old, "/", r)
	if c := loadBytes(t, out); len(c.Replace[0].New) != 1 || c.Replace[0].New[0] != newK {
		t.Fatalf("%s", out)
	}
}

func loadBytes(t *testing.T, out []byte) Config {
	t.Helper()
	var c Config
	if err := decode(out, &c); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

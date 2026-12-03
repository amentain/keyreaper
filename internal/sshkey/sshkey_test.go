package sshkey_test

import (
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/sshkey"
	"github.com/amentain/keyreaper/internal/testkeys"
)

func TestParseRSABits(t *testing.T) {
	for _, bits := range []int{1024, 2048, 3072} {
		k, err := sshkey.ParseAuthorizedKey(testkeys.RSA(bits, "bob@old"))
		if err != nil {
			t.Fatal(err)
		}
		if k.Bits != bits || k.Family() != "rsa" || k.Comment != "bob@old" {
			t.Fatalf("got %d %s %q", k.Bits, k.Family(), k.Comment)
		}
		if want := "rsa-" + itoa(bits); k.Label() != want {
			t.Fatalf("label %s want %s", k.Label(), want)
		}
	}
}

func TestParseOthers(t *testing.T) {
	k, err := sshkey.ParseAuthorizedKey(testkeys.Ed25519(""))
	if err != nil || k.Label() != "ed25519" || k.Bits != 256 {
		t.Fatalf("%v %v", k, err)
	}
	k, err = sshkey.ParseAuthorizedKey(testkeys.ECDSA256("x"))
	if err != nil || k.Label() != "ecdsa-256" {
		t.Fatalf("%v %v", k, err)
	}
}

func TestFingerprint(t *testing.T) {
	l := testkeys.Ed25519("")
	k, _ := sshkey.ParseAuthorizedKey(l)
	blob, _ := base64.StdEncoding.DecodeString(strings.Fields(l)[1])
	sum := sha256.Sum256(blob)
	want := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	if k.SHA256() != want {
		t.Fatalf("%s != %s", k.SHA256(), want)
	}
	if n, ok := sshkey.NormalizeFingerprint(want + "="); !ok || n != want {
		t.Fatalf("normalize: %s %v", n, ok)
	}
	md5 := k.MD5()
	if n, ok := sshkey.NormalizeFingerprint(strings.ToUpper(md5[4:])); !ok || n != md5 {
		t.Fatalf("md5 normalize: %s", n)
	}
}

func TestTypeMismatch(t *testing.T) {
	f := strings.Fields(testkeys.Ed25519(""))
	if _, err := sshkey.ParsePublicKey("ssh-rsa", f[1]); err == nil {
		t.Fatal("expected mismatch error")
	}
}

func TestParseLineOptions(t *testing.T) {
	key := testkeys.RSA(2048, "deploy@ci")
	raw := `from="10.0.0.0/8,192.168.1.1",command="echo \"hi there\"",no-pty ` + key
	l := sshkey.ParseLine(raw)
	if l.Err != nil || l.Key == nil {
		t.Fatalf("err %v", l.Err)
	}
	if !strings.HasPrefix(l.Options, `from="10.0.0.0/8`) || !strings.HasSuffix(l.Options, "no-pty") {
		t.Fatalf("options %q", l.Options)
	}
	got := strings.Join(l.OptionNames(), ",")
	if got != "from,command,no-pty" {
		t.Fatalf("names %s", got)
	}
	if l.Key.Comment != "deploy@ci" {
		t.Fatalf("comment %q", l.Key.Comment)
	}
}

func TestParseLineMisc(t *testing.T) {
	if l := sshkey.ParseLine("  # comment"); l.Key != nil || l.Err != nil {
		t.Fatal("comment")
	}
	if l := sshkey.ParseLine(""); l.Key != nil || l.Err != nil {
		t.Fatal("blank")
	}
	if l := sshkey.ParseLine("garbage here and there"); l.Err == nil {
		t.Fatal("garbage should fail")
	}
	l := sshkey.ParseLine("cert-authority,principals=\"a,b\" " + testkeys.Ed25519("ca"))
	if !l.HasOption("cert-authority") || l.HasOption("principals=") {
		t.Fatal("cert-authority option")
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

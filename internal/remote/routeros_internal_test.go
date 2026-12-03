package remote

import "testing"

func TestROSFields(t *testing.T) {
	f := rosFields(".id=*1A;bits=2048;fingerprint=abc=;key-owner=me;at home;user=admin")
	if f[".id"] != "*1A" || f["fingerprint"] != "abc=" || f["key-owner"] != "me;at home" || f["user"] != "admin" {
		t.Fatalf("%q", f)
	}
}

func TestRQ(t *testing.T) {
	if got := rq(`a "b" $c \d ?`); got != `"a \"b\" \$c \\d \?"` {
		t.Fatal(got)
	}
}

// Real RouterOS 7.25.2 answers, which may come with exit status 0.
func TestROSErrors(t *testing.T) {
	for _, out := range []string{
		"input does not match any value of user (/user/ssh-keys/add (user); line 1)\r\n",
		"bad command name sh (line 1 column 1)\r\n",
		"failure: unable to load key file (wrong format or bad passphrase)!\r\n",
	} {
		if !rosErrRe.MatchString(out) {
			t.Errorf("not recognised as an error: %q", out)
		}
	}
	if rosErrRe.MatchString("@@n KEY .id=*1;about=key uses insecure RSA public exponent!;bits=2048\r\n") {
		t.Error("a key line is not an error")
	}
}

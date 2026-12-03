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

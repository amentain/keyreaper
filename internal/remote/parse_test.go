package remote

import "testing"

func TestParseFetchFreeBSD(t *testing.T) {
	out := "Last login: banner noise\n" +
		"@@n META os FreeBSD\n@@n META login root\n@@n META akf .ssh/authorized_keys\n@@n META akfsrc sshd -T\n@@n META akc \n" +
		"@@n FILE root 0:0:600:schg /root/.ssh/authorized_keys\nssh-ed25519 AAAA x\n\n@@n END\n" +
		"@@n FILE toor 0:0:600: /home/my keys/authorized_keys\n\n@@n END\n"
	hd, err := parseFetch([]byte(out), "n")
	if err != nil {
		t.Fatal(err)
	}
	if hd.OS != "FreeBSD" || hd.LoginUser != "root" || hd.AKFSource != "sshd -T" || len(hd.Files) != 2 {
		t.Fatalf("%+v", hd)
	}
	if f := hd.Files[0]; !f.Immutable() || f.Content != "ssh-ed25519 AAAA x\n" {
		t.Fatalf("%+v %q", f, f.Content)
	}
	if f := hd.Files[1]; f.Immutable() || f.Content != "" || f.Path != "/home/my keys/authorized_keys" {
		t.Fatalf("%+v", f)
	}
}

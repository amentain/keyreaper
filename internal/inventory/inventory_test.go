package inventory_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/amentain/keyreaper/internal/config"
	"github.com/amentain/keyreaper/internal/inventory"
)

// write creates a file (and its directories) under dir and returns its path.
func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeHome points ~ at a temp dir and returns it.
func fakeHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func load(t *testing.T, sources ...config.Source) []string {
	t.Helper()
	hosts, err := inventory.Load(config.Inventory{Sources: sources})
	if err != nil {
		t.Fatal(err)
	}
	return hosts
}

func equal(t *testing.T, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestLoadHostsList(t *testing.T) {
	got := load(t,
		config.Source{Hosts: []string{"web1", " web2 ", "", "root@db1", "web1"}},
		config.Source{Hosts: []string{"web2", "jump"}},
	)
	equal(t, got, []string{"web1", "web2", "root@db1", "jump"})
}

func TestLoadNothing(t *testing.T) {
	if got := load(t); got != nil {
		t.Errorf("got %q, want no hosts", got)
	}
}

func TestLoadHostsFile(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "hosts.txt", `# fleet
web1
web2   web3	root@db1   # several per line, trailing comment

  #indented comment
web1
[2001:db8::1]
`)
	equal(t, load(t, config.Source{File: p}), []string{"web1", "web2", "web3", "root@db1", "[2001:db8::1]"})
}

func TestLoadMissingFilesAreErrors(t *testing.T) {
	dir := t.TempDir()
	for _, s := range []config.Source{
		{File: filepath.Join(dir, "nope.txt")},
		{SSHConfig: filepath.Join(dir, "nope.conf")},
	} {
		if _, err := inventory.Load(config.Inventory{Sources: []config.Source{s}}); err == nil {
			t.Errorf("%+v: want an error for a missing file", s)
		}
	}
}

func TestLoadSourcesInOrder(t *testing.T) {
	dir := t.TempDir()
	file := write(t, dir, "hosts.txt", "from-file\nshared\n")
	conf := write(t, dir, "ssh_config", "Host from-config shared\n")
	// Within one source: hosts, then file, then ssh_config.
	got := load(t,
		config.Source{SSHConfig: conf, File: file, Hosts: []string{"inline"}},
		config.Source{Hosts: []string{"last", "from-file"}},
	)
	equal(t, got, []string{"inline", "from-file", "shared", "from-config", "last"})
}

func TestSSHConfigHosts(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "config", `# my hosts
Host web1
    HostName 10.0.0.1
    User root

host web2 web3
	Port 2222

HOST=web4
Host = web5

Host *
    ServerAliveInterval 30

Host *.example.com !bastion.example.com db?
    ProxyJump bastion

Host bastion bastion.example.com
Host web1

# Host commented-out
    #Host indented-comment
Hostname not-a-host
Host
Match host web9 user root
    User admin
`)
	equal(t, load(t, config.Source{SSHConfig: p}),
		[]string{"web1", "web2", "web3", "web4", "web5", "bastion", "bastion.example.com"})
}

func TestSSHConfigTrailingComment(t *testing.T) {
	dir := t.TempDir()
	p := write(t, dir, "config", "Host web1 web2 # the web tier\nHost db1 #primary\n")
	equal(t, load(t, config.Source{SSHConfig: p}), []string{"web1", "web2", "db1"})
}

func TestSSHConfigInclude(t *testing.T) {
	home := fakeHome(t)
	elsewhere := t.TempDir()
	abs := write(t, elsewhere, "abs.conf", "Host abs1\n")
	write(t, home, ".ssh/config.d/20-db.conf", "Host db1 db2\nHost db-*\n")
	write(t, home, ".ssh/config.d/10-web.conf", "Host web1\nInclude nested/*.conf\nHost web2\n")
	write(t, home, ".ssh/config.d/README", "Host not-a-conf-file\n")
	write(t, home, ".ssh/nested/a.conf", "Host nested1\n")
	write(t, home, ".ssh/tilde.conf", "Host tilde1\n")
	write(t, home, ".ssh/one.conf", "Host one\n")
	write(t, home, ".ssh/two.conf", "Host two\n")
	main := write(t, home, ".ssh/config", `Host first
Include config.d/*.conf
include ~/.ssh/tilde.conf
Include=`+abs+`
Include two.conf one.conf
Include missing.conf missing.d/*
Host last web1
`)
	equal(t, load(t, config.Source{SSHConfig: main}), []string{
		"first",
		// The glob is expanded in sorted order, and hosts of an included
		// file land where the Include stands.
		"web1", "nested1", "web2",
		"db1", "db2",
		"tilde1",
		"abs1",
		// Several patterns on one line: in the order written.
		"two", "one",
		"last",
	})
}

func TestSSHConfigIncludeIsRelativeToDotSSH(t *testing.T) {
	// As in ssh itself, a relative Include in a user config is looked up in
	// ~/.ssh, not next to the file that includes it.
	home := fakeHome(t)
	elsewhere := t.TempDir()
	write(t, home, ".ssh/extra.conf", "Host from-dot-ssh\n")
	write(t, elsewhere, "extra.conf", "Host from-neighbour\n")
	main := write(t, elsewhere, "config", "Include extra.conf\n")
	equal(t, load(t, config.Source{SSHConfig: main}), []string{"from-dot-ssh"})
}

func TestSSHConfigIncludeErrors(t *testing.T) {
	home := fakeHome(t)

	loop := write(t, home, ".ssh/loop.conf", "Host looped\nInclude loop.conf\n")
	_, err := inventory.Load(config.Inventory{Sources: []config.Source{{SSHConfig: loop}}})
	if err == nil || !strings.Contains(err.Error(), "nesting too deep") {
		t.Errorf("a config that includes itself: err = %v", err)
	}

	// An included path that exists but cannot be read as a file.
	if err := os.MkdirAll(filepath.Join(home, ".ssh", "dir.conf"), 0o700); err != nil {
		t.Fatal(err)
	}
	bad := write(t, home, ".ssh/bad.conf", "Include dir.conf\n")
	if _, err := inventory.Load(config.Inventory{Sources: []config.Source{{SSHConfig: bad}}}); err == nil {
		t.Error("including a directory should be an error")
	}
}

func TestSSHConfigIncludeDepth(t *testing.T) {
	home := fakeHome(t)
	// main -> 1 -> 2 -> ... -> 8 is the deepest chain that still loads.
	for i := 1; i <= 8; i++ {
		body := "Host level" + string(rune('0'+i)) + "\n"
		if i < 8 {
			body += "Include l" + string(rune('0'+i+1)) + ".conf\n"
		}
		write(t, home, ".ssh/l"+string(rune('0'+i))+".conf", body)
	}
	main := write(t, home, ".ssh/config", "Include l1.conf\n")
	got := load(t, config.Source{SSHConfig: main})
	if len(got) != 8 || got[0] != "level1" || got[7] != "level8" {
		t.Errorf("got %q, want level1..level8", got)
	}
}

func TestFilter(t *testing.T) {
	hosts := []string{"web1", "web2", "db1", "root@db2", "bastion.example.com"}
	for _, c := range []struct {
		patterns []string
		want     []string
	}{
		{nil, hosts},
		{[]string{}, hosts},
		{[]string{"web*"}, []string{"web1", "web2"}},
		{[]string{"db1", "web?"}, []string{"web1", "web2", "db1"}}, // inventory order, not pattern order
		{[]string{"*db*"}, []string{"db1", "root@db2"}},
		{[]string{"web*", "web1"}, []string{"web1", "web2"}}, // no duplicates
		{[]string{"*.example.com"}, []string{"bastion.example.com"}},
		{[]string{"nothing"}, nil},
		{[]string{"[bad"}, nil}, // a broken pattern matches nothing
	} {
		if got := inventory.Filter(hosts, c.patterns); !reflect.DeepEqual(got, c.want) {
			t.Errorf("Filter(%q) = %q, want %q", c.patterns, got, c.want)
		}
	}
}

func TestGroupPatterns(t *testing.T) {
	groups := map[string][]string{
		"web": {"web*"},
		"db":  {"db1", "db2"},
	}
	got, err := inventory.GroupPatterns(groups, []string{"db", " web "})
	if err != nil {
		t.Fatal(err)
	}
	equal(t, got, []string{"db1", "db2", "web*"})

	if got, err := inventory.GroupPatterns(groups, nil); err != nil || got != nil {
		t.Errorf("no names: %q, %v", got, err)
	}
	_, err = inventory.GroupPatterns(groups, []string{"web", "cache"})
	if err == nil || !strings.Contains(err.Error(), `unknown group "cache"`) {
		t.Errorf("err = %v", err)
	}
}

func TestCheckGroups(t *testing.T) {
	hosts := []string{"web1", "web2", "db1"}
	groups := map[string][]string{
		"web":   {"web*"},
		"db":    {"db1", "db9"},
		"cache": {"redis*"},
	}
	warns := inventory.CheckGroups(hosts, groups)
	// Sorted by group name, so the output is stable.
	if len(warns) != 2 ||
		!strings.Contains(warns[0], "inventory.groups.cache") || !strings.Contains(warns[0], `"redis*"`) ||
		!strings.Contains(warns[1], "inventory.groups.db") || !strings.Contains(warns[1], `"db9"`) {
		t.Errorf("warns = %q", warns)
	}
	if w := inventory.CheckGroups(hosts, map[string][]string{"web": {"web*"}}); len(w) != 0 {
		t.Errorf("unexpected warnings %q", w)
	}
}

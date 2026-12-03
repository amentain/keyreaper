package main

import (
	"context"
	"errors"
	"flag"
	"strings"
	"testing"
)

func TestHelp(t *testing.T) {
	// No config anywhere: -h must not need one.
	t.Setenv("KEYREAPER_CONFIG", "/nonexistent/config.yml")
	for name, run := range commands {
		if _, ok := helpText[name]; !ok {
			t.Errorf("%s: no help text", name)
		}
		for _, h := range []string{"-h", "--help"} {
			if _, err := run(context.Background(), []string{h}); !errors.Is(err, flag.ErrHelp) {
				t.Errorf("%s %s: got %v, want flag.ErrHelp", name, h, err)
			}
		}
	}
	for name := range helpText {
		if _, ok := commands[name]; !ok {
			t.Errorf("help text for unknown command %s", name)
		}
	}
	if _, err := commands["scan"](context.Background(), []string{"-bogus"}); err == nil || !strings.Contains(err.Error(), "keyreaper help scan") {
		t.Errorf("bad flag: %v", err)
	}
}

func TestWrap(t *testing.T) {
	got := wrap("aaa bbb ccc ddd eee fff ggg hhh iii jjj kkk lll mmm", 30, 2)
	for _, l := range strings.Split(got, "\n") {
		if len(strings.TrimLeft(l, " ")) > 30 {
			t.Fatalf("line too long: %q", l)
		}
	}
}

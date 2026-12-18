// Package remote runs POSIX sh scripts on hosts through the system ssh
// binary. Scripts are always fed on stdin to "sh -s", so the login shell
// (csh/tcsh on older FreeBSD root accounts) never parses them.
package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Runner executes a script and returns its stdout.
type Runner interface {
	Name() string
	Run(ctx context.Context, script string) ([]byte, error)
	// VerifyFresh proves that a brand-new connection still gets in.
	VerifyFresh(ctx context.Context) error
	Close()
}

// SSH runs scripts over ssh, multiplexed through a ControlMaster so the
// session that made a change stays open to undo it.
type SSH struct {
	Dest           string
	User           string
	Identity       string
	VerifyIdentity string
	Sudo           bool
	// Doas: become root with "doas -n" (OpenBSD, FreeBSD); wins over Sudo.
	Doas       bool
	ExtraOpts  []string
	ControlDir string
	// RouterOS is set once the host turns out to be MikroTik: no sh, no sudo or doas.
	RouterOS bool
}

func (s *SSH) Name() string { return s.Dest }

// Our options come first: for -o, ssh keeps the first value it sees.
func (s *SSH) baseArgs(master bool) []string {
	var a []string
	a = append(a, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15")
	if master {
		a = append(a,
			"-o", "ControlMaster=auto",
			"-o", "ControlPath="+filepath.Join(s.ControlDir, "%C"),
			"-o", "ControlPersist=600")
	} else {
		a = append(a, "-o", "ControlMaster=no", "-o", "ControlPath=none")
	}
	if s.User != "" {
		a = append(a, "-l", s.User)
	}
	for _, o := range s.ExtraOpts {
		a = append(a, "-o", o)
	}
	return a
}

// become is the command prefix that makes a non-root login root, without
// ever asking for a password.
func (s *SSH) become() []string {
	switch {
	case s.Doas:
		return []string{"doas", "-n"}
	case s.Sudo:
		return []string{"sudo", "-n"}
	}
	return nil
}

func (s *SSH) Run(ctx context.Context, script string) ([]byte, error) {
	args := s.baseArgs(true)
	if s.Identity != "" {
		args = append(args, "-o", "IdentitiesOnly=yes", "-i", s.Identity)
	}
	args = append(args, "--", s.Dest)
	args = append(append(args, s.become()...), "sh", "-s")
	return run(ctx, "ssh", args, script)
}

func (s *SSH) VerifyFresh(ctx context.Context) error {
	args := s.baseArgs(false)
	if s.VerifyIdentity != "" {
		args = append(args, "-o", "IdentitiesOnly=yes", "-i", s.VerifyIdentity)
	}
	args = append(args, "--", s.Dest)
	if s.RouterOS {
		m := "KR_OK_" + nonce()
		out, err := run(ctx, "ssh", append(args, `:put "`+m+`"`), "")
		if err == nil && !strings.Contains(string(out), m) {
			err = fmt.Errorf("unexpected answer %.100q", out)
		}
		return err
	}
	args = append(append(args, s.become()...), "true")
	_, err := run(ctx, "ssh", args, "")
	return err
}

func (s *SSH) Close() {
	args := []string{"-o", "ControlPath=" + filepath.Join(s.ControlDir, "%C"), "-O", "exit"}
	if s.User != "" {
		args = append(args, "-l", s.User)
	}
	args = append(args, "--", s.Dest)
	_, _ = run(context.Background(), "ssh", args, "")
}

// Local runs scripts on this machine. Used by --local and the tests.
// Env is added to the environment (tests point KR_PASSWD at a fake passwd).
type Local struct{ Env []string }

func (Local) Name() string { return "local" }
func (l Local) Run(ctx context.Context, script string) ([]byte, error) {
	return runEnv(ctx, l.Env, "sh", []string{"-s"}, script)
}
func (Local) VerifyFresh(context.Context) error { return nil }
func (Local) Close()                            {}

func run(ctx context.Context, bin string, args []string, stdin string) ([]byte, error) {
	return runEnv(ctx, nil, bin, args, stdin)
}

func runEnv(ctx context.Context, env []string, bin string, args []string, stdin string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	cmd.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.Bytes(), fmt.Errorf("%s", msg)
	}
	return out.Bytes(), nil
}

// NewControlDir makes a short private directory for ControlMaster sockets
// (unix socket paths are limited to ~104 bytes).
func NewControlDir() (string, error) {
	return os.MkdirTemp("/tmp", "kr-")
}

func nonce() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// q quotes a string for POSIX sh.
func q(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

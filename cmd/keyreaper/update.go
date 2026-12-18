package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/amentain/keyreaper/internal/selfupdate"
)

// Replaced by tests.
var (
	updateSource = selfupdate.GitHub
	executable   = os.Executable
)

func init() {
	// A release build gets its version from the tag (-ldflags -X). A
	// "go install ...@v1.2.3" build knows it from the module instead.
	if !strings.HasSuffix(version, "-dev") {
		return
	}
	// Only a plain tag: not "(devel)", a pseudo-version or "+dirty".
	if bi, ok := debug.ReadBuildInfo(); ok && !strings.ContainsAny(bi.Main.Version, "-+") &&
		selfupdate.Compare(bi.Main.Version, "0.0.0") >= 0 {
		version = strings.TrimPrefix(bi.Main.Version, "v")
	}
}

// cmdUpdate replaces the running binary with the latest GitHub release.
func cmdUpdate(ctx context.Context, args []string) error {
	fl := flag.NewFlagSet("update", flag.ContinueOnError)
	check := fl.Bool("check", false, "only report whether a newer release exists; download and change nothing")
	if err := parse(fl, args); err != nil {
		return err
	}
	if fl.NArg() != 0 {
		return errors.New("usage: keyreaper update [--check]")
	}
	tag, err := updateSource.Latest(ctx)
	if errors.Is(err, selfupdate.ErrNoRelease) {
		fmt.Printf("keyreaper %s: no release published yet at %s/%s/releases\n", version, updateSource.BaseURL, updateSource.Repo)
		return nil
	}
	if err != nil {
		return err
	}
	latest := strings.TrimPrefix(tag, "v")
	switch c := selfupdate.Compare(version, latest); {
	case c == 0:
		fmt.Printf("keyreaper %s is the latest release\n", version)
		return nil
	case c > 0:
		fmt.Printf("keyreaper %s is newer than the latest release (%s)\n", version, latest)
		return nil
	}
	if *check {
		fmt.Printf("keyreaper %s is available (this is %s); run 'keyreaper update' to install it\n", latest, version)
		return nil
	}
	exe, err := executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return fmt.Errorf("cannot find the running binary: %w", err)
	}
	fmt.Printf("downloading keyreaper %s for %s/%s\n", latest, runtime.GOOS, runtime.GOARCH)
	bin, err := updateSource.Download(ctx, tag, runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return err
	}
	if err := selfupdate.Replace(ctx, exe, bin, latest); err != nil {
		return err
	}
	fmt.Printf("updated %s: %s -> %s\n", tildePath(exe), version, latest)
	return nil
}

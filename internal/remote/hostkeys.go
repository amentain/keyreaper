package remote

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// HostKey is one private host key file that sshd loads.
type HostKey struct {
	Path string `json:"path"`
	// Pub is "<type> <base64>", derived from the private key itself (the
	// .pub file next to it can be stale).
	Pub string `json:"key"`
}

// HostKeys is what a host says about its own sshd host keys.
type HostKeys struct {
	OS string
	// Boot differs between two machines and is the same for one machine
	// reached under two names. "" if the host has nothing of the kind.
	Boot string
	// Paths are all the HostKey paths of sshd -T, in its order, whether
	// the file exists or not.
	Paths []string
	Keys  []HostKey
	// Unreadable are HostKey files that exist but gave no public key.
	Unreadable []string
	Certs      []string // HostCertificate
	KeyGen     bool     // ssh-keygen is there
}

// ErrNoSSHD: the host has no OpenSSH sshd that answers sshd -T.
var ErrNoSSHD = errors.New("no OpenSSH sshd to ask (dropbear? or not root: set inventory.sudo)")

// ErrHostKeysUntouched: CommitHostKeys refused before changing anything.
var ErrHostKeysUntouched = errors.New("host keys not touched")

// Shell helpers shared by the host key scripts. $T is the output of
// sshd -T, or empty when sshd refuses (not root, or broken keys).
const hostKeyPrelude = `set -u
SSHD=${KR_SSHD:-$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)}
T=$("$SSHD" -T </dev/null 2>/dev/null || true)
if stat -c %u / >/dev/null 2>&1; then BSD=0; else BSD=1; fi
own() { if [ $BSD = 1 ]; then stat -f '%u:%g' "$1"; else stat -c '%u:%g' "$1"; fi; }
mode() { if [ $BSD = 1 ]; then stat -f '%Lp' "$1"; else stat -c '%a' "$1"; fi; }
# The public half comes from the private key; from the .pub file only when
# ssh-keygen will not read the key (group-readable keys on older RHEL).
pubof() {
  kr_p=$(ssh-keygen -y -f "$1" 2>/dev/null | awk 'NR==1{print $1" "$2}')
  if [ -z "$kr_p" ] && [ -f "$1" ] && [ -f "$1.pub" ]; then kr_p=$(awk 'NR==1{print $1" "$2}' "$1.pub"); fi
  printf '%s\n' "$kr_p"
}
relabel() { if command -v restorecon >/dev/null 2>&1; then restorecon "$@" 2>/dev/null || true; fi; }
reload() {
  if [ -n "${KR_SSHD_RELOAD:-}" ]; then sh -c "$KR_SSHD_RELOAD"; return; fi
  if command -v systemctl >/dev/null 2>&1; then
    for u in ssh sshd; do
      if systemctl is-active --quiet "$u" 2>/dev/null; then systemctl reload "$u"; return; fi
    done
  fi
  for p in "$(printf '%s\n' "$T" | awk '$1=="pidfile"{print $2}')" /var/run/sshd.pid /run/sshd.pid; do
    if [ -n "$p" ] && [ -s "$p" ]; then kill -HUP "$(cat "$p")"; return; fi
  done
  if command -v service >/dev/null 2>&1; then service sshd reload; return; fi
  # Nothing is listening for good (socket activation, inetd): every new
  # connection starts a new sshd, which reads the keys again.
  return 0
}
`

// FetchHostKeys reads the host keys sshd is configured to load.
func FetchHostKeys(ctx context.Context, r Runner) (*HostKeys, error) {
	n := nonce()
	script := hostKeyPrelude + "N=" + n + `
echo "@@$N os $(uname -s)"
echo "@@$N boot $(cat /proc/sys/kernel/random/boot_id 2>/dev/null || sysctl -n kern.boottime 2>/dev/null || true)"
if command -v ssh-keygen >/dev/null 2>&1; then echo "@@$N keygen"; fi
if [ -z "$T" ]; then echo "@@$N nosshd $("$SSHD" -T </dev/null 2>&1 | head -n 1)"; exit 0; fi
printf '%s\n' "$T" | awk '$1=="hostcertificate" && $2!="none"{print $2}' | while read -r f; do echo "@@$N cert $f"; done
printf '%s\n' "$T" | awk '$1=="hostkey"{print $2}' | while read -r f; do
  echo "@@$N path $f"
  [ -e "$f" ] || continue
  p=$(pubof "$f")
  if [ -n "$p" ]; then echo "@@$N key $p"; else echo "@@$N unreadable"; fi
done
`
	out, err := r.Run(ctx, script)
	if err != nil {
		return nil, err
	}
	hk := &HostKeys{}
	nosshd := ""
	hasT := true
	for _, l := range strings.Split(string(out), "\n") {
		rest, ok := strings.CutPrefix(l, "@@"+n+" ")
		if !ok {
			continue
		}
		k, v, _ := strings.Cut(rest, " ")
		switch k {
		case "os":
			hk.OS = v
		case "boot":
			hk.Boot = strings.TrimSpace(v)
		case "keygen":
			hk.KeyGen = true
		case "nosshd":
			hasT, nosshd = false, v
		case "cert":
			hk.Certs = append(hk.Certs, v)
		case "path":
			hk.Paths = append(hk.Paths, v)
		case "key":
			if len(hk.Paths) > 0 {
				hk.Keys = append(hk.Keys, HostKey{Path: hk.Paths[len(hk.Paths)-1], Pub: v})
			}
		case "unreadable":
			if len(hk.Paths) > 0 {
				hk.Unreadable = append(hk.Unreadable, hk.Paths[len(hk.Paths)-1])
			}
		}
	}
	if hk.OS == "" {
		return nil, fmt.Errorf("no sensible answer from the host (not a POSIX shell?): %.200q", out)
	}
	if !hasT {
		if nosshd == "" {
			nosshd = "no answer"
		}
		return nil, fmt.Errorf("%w: sshd -T says: %s", ErrNoSSHD, nosshd)
	}
	return hk, nil
}

// HostKeyChange is one step of a rotation. Old and New are public keys
// ("<type> <base64>"):
//
//	remove   Old set, New "" : the key file goes away
//	replace  both set        : a new key of type GenType takes its place
//	create   Old "", New set : a new key appears at Path
type HostKeyChange struct {
	Path    string
	Old     string
	GenType string // ed25519, rsa or ecdsa; "" for remove
	GenBits int    // 0: ssh-keygen's default
	New     string // filled in by StageHostKeys
}

var hostKeyPath = regexp.MustCompile(`^/[A-Za-z0-9._/@+-]+$`)

func checkHostKeyPaths(changes []HostKeyChange) error {
	for _, c := range changes {
		if !hostKeyPath.MatchString(c.Path) {
			return fmt.Errorf("host key path %q: refusing a path with unusual characters", c.Path)
		}
	}
	return nil
}

func stagedPath(p string) string { return p + ".keyreaper.new" }

// HostKeyBackup names the backup of a host key file (and of its .pub).
func HostKeyBackup(p, ts string) (key, pub string) {
	return p + ".keyreaper." + ts, p + ".pub.keyreaper." + ts
}

// StageHostKeys generates the new keys next to the live ones, as
// <path>.keyreaper.new, without touching anything sshd reads, and fills
// in New of each change.
func StageHostKeys(ctx context.Context, r Runner, changes []HostKeyChange) error {
	if err := checkHostKeyPaths(changes); err != nil {
		return err
	}
	n := nonce()
	var sb strings.Builder
	sb.WriteString(hostKeyPrelude + "set -e\numask 077\n")
	for i, c := range changes {
		if c.GenType == "" {
			continue
		}
		bits := ""
		if c.GenBits > 0 {
			bits = fmt.Sprintf(" -b %d", c.GenBits)
		}
		fmt.Fprintf(&sb, "s=%s\nrm -f \"$s\" \"$s.pub\"\n"+
			"ssh-keygen -q -t %s%s -N '' -C \"root@$(hostname)\" -f \"$s\" </dev/null >/dev/null\n"+
			"echo \"@@%s %d $(pubof \"$s\")\"\n", q(stagedPath(c.Path)), c.GenType, bits, n, i)
	}
	out, err := r.Run(ctx, sb.String())
	if err != nil {
		return err
	}
	for _, l := range strings.Split(string(out), "\n") {
		rest, ok := strings.CutPrefix(l, "@@"+n+" ")
		if !ok {
			continue
		}
		idx, pub, _ := strings.Cut(rest, " ")
		if i, err := strconv.Atoi(idx); err == nil && i >= 0 && i < len(changes) {
			changes[i].New = pub
		}
	}
	for _, c := range changes {
		if c.GenType != "" && len(strings.Fields(c.New)) != 2 {
			return fmt.Errorf("ssh-keygen gave no %s key for %s", c.GenType, c.Path)
		}
	}
	return nil
}

// UnstageHostKeys removes what StageHostKeys left.
func UnstageHostKeys(ctx context.Context, r Runner, changes []HostKeyChange) error {
	if err := checkHostKeyPaths(changes); err != nil {
		return err
	}
	var sb strings.Builder
	for _, c := range changes {
		if c.GenType != "" {
			fmt.Fprintf(&sb, "rm -f %s %s\n", q(stagedPath(c.Path)), q(stagedPath(c.Path)+".pub"))
		}
	}
	_, err := r.Run(ctx, sb.String())
	return err
}

// lockScript makes sure two rotations never run on one machine at once
// (the same machine under two inventory names).
func lockScript(changes []HostKeyChange) string {
	return "lock=" + q(filepath.Dir(changes[0].Path)+"/.keyreaper.lock") + "\n" +
		"U=\"${KR_U:-}\"\nmkdir \"$lock\" 2>/dev/null || { echo \"another keyreaper is changing host keys here ($lock exists; remove it if that run died) $U\" >&2; exit 6; }\n" +
		"trap 'rmdir \"$lock\"' EXIT\n"
}

// CommitHostKeys puts the staged keys in place: every file it touches is
// first copied to <file>.keyreaper.<ts>, then keys are swapped, sshd -t
// checks the result and sshd is told to reload. It refuses if a key is
// not the one the plan saw. If sshd -t rejects the new set, the script
// itself puts the old files back before failing.
func CommitHostKeys(ctx context.Context, r Runner, changes []HostKeyChange, ts string) error {
	if err := checkHostKeyPaths(changes); err != nil {
		return err
	}
	var sb strings.Builder
	sb.WriteString(hostKeyPrelude + "set -e\numask 077\nKR_U=" + q(untouched) + "\n" + lockScript(changes))
	// Nothing changed since the plan; everything staged is there.
	for _, c := range changes {
		if c.Old != "" {
			fmt.Fprintf(&sb, "[ \"$(pubof %s)\" = %s ] || { echo %s >&2; exit 3; }\n",
				q(c.Path), q(c.Old), q(c.Path+" changed since plan, re-run plan "+untouched))
		} else {
			fmt.Fprintf(&sb, "[ ! -e %s ] || { echo %s >&2; exit 3; }\n", q(c.Path), q(c.Path+" appeared since plan, re-run plan "+untouched))
		}
		if c.GenType != "" {
			fmt.Fprintf(&sb, "[ \"$(pubof %s)\" = %s ] || { echo %s >&2; exit 3; }\n",
				q(stagedPath(c.Path)), q(c.New), q("staged key for "+c.Path+" is missing "+untouched))
		}
	}
	// A new file gets the owner and mode of a host key that is already there.
	ref := ""
	for _, c := range changes {
		if c.Old != "" {
			ref = c.Path
			break
		}
	}
	sb.WriteString("ref=" + q(ref) + "\n" +
		"if [ -z \"$ref\" ]; then ref=$(printf '%s\\n' \"$T\" | awk '$1==\"hostkey\"{print $2}' | while read -r f; do if [ -f \"$f\" ]; then echo \"$f\"; break; fi; done); fi\n")
	for _, c := range changes {
		if c.Old == "" {
			continue
		}
		bak, bakPub := HostKeyBackup(c.Path, ts)
		fmt.Fprintf(&sb, "cp -p %s %s\nif [ -f %s ]; then cp -p %s %s; fi\n", q(c.Path), q(bak), q(c.Path+".pub"), q(c.Path+".pub"), q(bakPub))
	}
	// Owner and mode first, while every file they are copied from is
	// still there.
	for _, c := range changes {
		if c.GenType == "" {
			continue
		}
		s, src := q(stagedPath(c.Path)), q(c.Path)
		if c.Old == "" {
			src = "\"$ref\""
		}
		fmt.Fprintf(&sb, "if [ -n %s ]; then chown \"$(own %s)\" %s; chmod \"$(mode %s)\" %s; fi\nchmod 644 %s\n",
			src, src, s, src, s, q(stagedPath(c.Path)+".pub"))
	}
	for _, c := range changes {
		p, pub := q(c.Path), q(c.Path+".pub")
		if c.GenType == "" {
			fmt.Fprintf(&sb, "rm -f %s %s\n", p, pub)
			continue
		}
		fmt.Fprintf(&sb, "mv -f %s %s\nmv -f %s %s\nrelabel %s %s\n",
			q(stagedPath(c.Path)), p, q(stagedPath(c.Path)+".pub"), pub, p, pub)
	}
	sb.WriteString("if ! err=$(\"$SSHD\" -t 2>&1); then\n")
	sb.WriteString(restoreBody(changes, ts))
	sb.WriteString("  echo \"sshd -t rejects the new host keys, old ones put back: $err\" >&2\n  exit 5\nfi\nreload\n")
	_, err := r.Run(ctx, sb.String())
	if err != nil && (strings.Contains(err.Error(), untouched)) {
		return fmt.Errorf("%w: %s", ErrHostKeysUntouched, strings.ReplaceAll(err.Error(), " "+untouched, ""))
	}
	return err
}

// untouched marks the messages of CommitHostKeys' checks, which all run
// before the first change.
const untouched = "[kr-untouched]"

// restoreBody is the shell that undoes CommitHostKeys from the backups.
func restoreBody(changes []HostKeyChange, ts string) string {
	var sb strings.Builder
	for _, c := range changes {
		p, pub := q(c.Path), q(c.Path+".pub")
		if c.Old == "" {
			fmt.Fprintf(&sb, "  rm -f %s %s\n", p, pub)
			continue
		}
		bak, bakPub := HostKeyBackup(c.Path, ts)
		fmt.Fprintf(&sb, "  cp -p %s %s.keyreaper.tmp && mv -f %s.keyreaper.tmp %s\n", q(bak), p, p, p)
		fmt.Fprintf(&sb, "  if [ -f %s ]; then cp -p %s %s.keyreaper.tmp && mv -f %s.keyreaper.tmp %s; fi\n", q(bakPub), q(bakPub), pub, pub, pub)
		fmt.Fprintf(&sb, "  relabel %s %s\n", p, pub)
	}
	return sb.String()
}

// RestoreHostKeys undoes a committed rotation: backups go back in place
// (and stay as backups), created keys are removed, sshd -t, reload. It
// refuses when a backup is gone, or when a key on the host is no longer
// the one the rotation left (someone changed it since).
func RestoreHostKeys(ctx context.Context, r Runner, changes []HostKeyChange, ts string) error {
	if err := checkHostKeyPaths(changes); err != nil {
		return err
	}
	if len(changes) == 0 {
		return errors.New("nothing to restore")
	}
	var sb strings.Builder
	sb.WriteString(hostKeyPrelude + "set -e\numask 077\n" + lockScript(changes))
	for _, c := range changes {
		if c.Old != "" {
			bak, _ := HostKeyBackup(c.Path, ts)
			fmt.Fprintf(&sb, "[ \"$(pubof %s)\" = %s ] || { echo %s >&2; exit 4; }\n",
				q(bak), q(c.Old), q("backup "+bak+" is missing or not the old key"))
		}
		// Already back (a half-done undo) is fine too.
		if c.New != "" {
			fmt.Fprintf(&sb, "cur=$(pubof %s)\n[ -z \"$cur\" ] || [ \"$cur\" = %s ] || [ \"$cur\" = %s ] || { echo %s >&2; exit 3; }\n",
				q(c.Path), q(c.New), q(c.Old), q(c.Path+" changed since the rotation, restore it by hand"))
		}
	}
	sb.WriteString(restoreBody(changes, ts))
	sb.WriteString("\"$SSHD\" -t\nreload\n")
	_, err := r.Run(ctx, sb.String())
	return err
}

// ClientHost is how the local ssh client knows a host.
type ClientHost struct {
	// Name is what ssh looks the host up by in known_hosts.
	Hostname, Alias string
	Port            int
	// Files are the user's known_hosts files (UserKnownHostsFile).
	Files []string
	Hash  bool // HashKnownHosts
}

// ClientHost asks ssh itself (ssh -G) how it would reach the host.
func (s *SSH) ClientHost(ctx context.Context) (*ClientHost, error) {
	args := []string{"-G"}
	if s.User != "" {
		args = append(args, "-l", s.User)
	}
	for _, o := range s.ExtraOpts {
		args = append(args, "-o", o)
	}
	out, err := run(ctx, "ssh", append(args, "--", s.Dest), "")
	if err != nil {
		return nil, err
	}
	return parseClientHost(string(out))
}

func parseClientHost(out string) (*ClientHost, error) {
	ch := &ClientHost{Port: 22}
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		switch k {
		case "hostname":
			ch.Hostname = v
		case "hostkeyalias":
			ch.Alias = v
		case "port":
			ch.Port, _ = strconv.Atoi(v)
		case "hashknownhosts":
			ch.Hash = v == "yes"
		case "userknownhostsfile":
			for _, f := range strings.Fields(v) {
				if f == "none" || strings.Contains(f, "%") {
					continue
				}
				if f == "~" || strings.HasPrefix(f, "~/") {
					h, err := os.UserHomeDir()
					if err != nil {
						continue
					}
					f = filepath.Join(h, f[1:])
				}
				ch.Files = append(ch.Files, f)
			}
		}
	}
	if ch.Hostname == "" {
		return nil, errors.New("ssh -G gave no hostname")
	}
	return ch, nil
}

// VerifyHostKey logs in on a fresh connection that trusts only the given
// known_hosts lines, so it succeeds only if the host proves one of those
// keys. algos, if set, is the HostKeyAlgorithms list to insist on.
func (s *SSH) VerifyHostKey(ctx context.Context, knownHosts, algos string) error {
	f, err := os.CreateTemp(s.ControlDir, "kh-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(knownHosts)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	// First value wins in ssh, so these go before everything else.
	args := []string{
		"-o", "UserKnownHostsFile=" + f.Name(),
		"-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
	}
	if algos != "" {
		args = append(args, "-o", "HostKeyAlgorithms="+algos)
	}
	args = append(args, s.baseArgs(false)...)
	if s.VerifyIdentity != "" {
		args = append(args, "-o", "IdentitiesOnly=yes", "-i", s.VerifyIdentity)
	}
	args = append(args, "--", s.Dest)
	if s.Sudo {
		args = append(args, "sudo", "-n", "true")
	} else {
		args = append(args, "true")
	}
	_, err = run(ctx, "ssh", args, "")
	return err
}

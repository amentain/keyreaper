package remote

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// File is one authorized_keys file found on a host.
type File struct {
	User    string `json:"user"`
	Path    string `json:"path"`
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
	Mode    string `json:"mode"`
	Flags   string `json:"flags,omitempty"`
	Content string `json:"-"`
	// Missing: the file does not exist yet; WriteFile would create it.
	Missing bool `json:"missing,omitempty"`
}

// Immutable reports FreeBSD schg/uchg flags; writing would fail anyway,
// and keyreaper never clears flags on its own.
func (f File) Immutable() bool {
	for _, fl := range strings.Split(f.Flags, ",") {
		if fl == "schg" || fl == "uchg" || fl == "schange" || fl == "uchange" {
			return true
		}
	}
	return false
}

func (f File) Hash() string {
	s := sha256.Sum256([]byte(f.Content))
	return hex.EncodeToString(s[:])
}

type HostData struct {
	Platform  string `json:"platform"` // POSIX or RouterOS
	OS        string `json:"os"`
	LoginUser string `json:"login_user"`
	AKF       string `json:"authorized_keys_file"`
	AKFSource string `json:"authorized_keys_file_source"`
	AKC       string `json:"authorized_keys_command,omitempty"`
	Files     []File `json:"files"`
	// NoFile lists users without any authorized keys file, with the path
	// (first AuthorizedKeysFile entry), uid and gid a new one would get.
	NoFile []File `json:"no_file,omitempty"`
	// RouterOS keeps keys in its configuration, not in files.
	ROSKeys []ROSKey `json:"routeros_keys,omitempty"`
}

const fetchScript = `set -u
N=__N__
SSHD=${KR_SSHD:-$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)}
T=$("$SSHD" -T </dev/null 2>/dev/null || true)
AKF=$(printf '%s\n' "$T" | awk '$1=="authorizedkeysfile"{$1="";sub(/^ /,"");print}')
AKC=$(printf '%s\n' "$T" | awk '$1=="authorizedkeyscommand"{print $2}')
SRC="sshd -T"
if [ -z "$AKF" ]; then
  if [ ! -x "$SSHD" ] && command -v dropbear >/dev/null 2>&1; then
    AKF=".ssh/authorized_keys"; SRC=dropbear
  else
    AKF=".ssh/authorized_keys .ssh/authorized_keys2"; SRC=default
  fi
fi
[ "$AKC" = none ] && AKC=
echo "@@$N META os $(uname -s)"
echo "@@$N META login ${SUDO_USER:-${DOAS_USER:-$(id -un)}}"
echo "@@$N META akf $AKF"
echo "@@$N META akfsrc $SRC"
echo "@@$N META akc $AKC"
if stat -c %u / >/dev/null 2>&1; then BSD=0; else BSD=1; fi
st() { if [ $BSD = 1 ]; then stat -f '%u:%g:%Lp:%Sf' "$1"; else stat -c '%u:%g:%a:-' "$1"; fi; }
set -f
SEEN=" "
# OpenWrt's dropbear reads root's keys from /etc/dropbear.
DB=${KR_DROPBEAR:-/etc/dropbear}/authorized_keys
if [ $SRC = dropbear ] && [ -f "$DB" ] && [ -r "$DB" ]; then
  SEEN=" $DB "
  echo "@@$N FILE root $(st "$DB") $DB"
  cat "$DB"
  echo
  echo "@@$N END"
fi
pw() { if [ -n "${KR_PASSWD:-}" ]; then cat "$KR_PASSWD"; else getent passwd 2>/dev/null || cat /etc/passwd; fi; }
pw | while IFS=: read -r u _ uid gid _ h _; do
  [ -n "$h" ] && [ -d "$h" ] || continue
  first=; found=0
  for p in $AKF; do
    [ "$p" = none ] && continue
    f=$(printf '%s' "$p" | sed -e "s|%h|$h|g" -e "s|%u|$u|g" -e "s|%U|$uid|g" -e 's|%%|%|g')
    case $f in /*) ;; *) f="$h/$f" ;; esac
    [ -z "$first" ] && first=$f
    case "$SEEN" in *" $f "*) found=1; continue ;; esac
    SEEN="$SEEN$f "
    [ -e "$f" ] && found=1
    [ -f "$f" ] && [ -r "$f" ] || continue
    echo "@@$N FILE $u $(st "$f") $f"
    cat "$f"
    echo
    echo "@@$N END"
  done
  # No key file at all: where one would go, for grant rules.
  if [ $found = 0 ] && [ -n "$first" ]; then echo "@@$N NOFILE $u $uid:$gid $first"; fi
done
`

// Fetch reads every authorized key on the host. platform is POSIX,
// RouterOS, or "" to find out: the POSIX script goes first, and a host
// where it gets nowhere is asked whether it is RouterOS.
func Fetch(ctx context.Context, r Runner, platform string) (*HostData, error) {
	if platform == RouterOS {
		return FetchRouterOS(ctx, r)
	}
	n := nonce()
	out, err := r.Run(ctx, strings.ReplaceAll(fetchScript, "__N__", n))
	var hd *HostData
	if err == nil {
		hd, err = parseFetch(out, n)
	}
	if err == nil && hd.OS == "" {
		err = fmt.Errorf("no sensible answer from the host (not a POSIX shell?): %.200q", out)
	}
	if err != nil && platform == "" && IsRouterOS(ctx, r) {
		return FetchRouterOS(ctx, r)
	}
	return hd, err
}

func parseFetch(out []byte, n string) (*HostData, error) {
	hd := &HostData{Platform: POSIX}
	meta := []byte("@@" + n + " META ")
	file := []byte("@@" + n + " FILE ")
	nofile := []byte("@@" + n + " NOFILE ")
	end := []byte("\n@@" + n + " END\n")
	for len(out) > 0 {
		nl := bytes.IndexByte(out, '\n')
		if nl < 0 {
			return nil, fmt.Errorf("truncated output")
		}
		line, rest := out[:nl], out[nl+1:]
		switch {
		case bytes.HasPrefix(line, meta):
			k, v, _ := strings.Cut(string(line[len(meta):]), " ")
			switch k {
			case "os":
				hd.OS = v
			case "login":
				hd.LoginUser = v
			case "akf":
				hd.AKF = v
			case "akfsrc":
				hd.AKFSource = v
			case "akc":
				hd.AKC = v
			}
			out = rest
		case bytes.HasPrefix(line, nofile):
			parts := strings.SplitN(string(line[len(nofile):]), " ", 3)
			if len(parts) != 3 {
				return nil, fmt.Errorf("bad nofile line %q", line)
			}
			ids := strings.Split(parts[1], ":")
			if len(ids) != 2 {
				return nil, fmt.Errorf("bad nofile line %q", line)
			}
			f := File{User: parts[0], Path: parts[2], Mode: "600", Missing: true}
			f.UID, _ = strconv.Atoi(ids[0])
			f.GID, _ = strconv.Atoi(ids[1])
			hd.NoFile = append(hd.NoFile, f)
			out = rest
		case bytes.HasPrefix(line, file):
			parts := strings.SplitN(string(line[len(file):]), " ", 3)
			if len(parts) != 3 {
				return nil, fmt.Errorf("bad file header %q", line)
			}
			f := File{User: parts[0], Path: parts[2]}
			st := strings.Split(parts[1], ":")
			if len(st) != 4 {
				return nil, fmt.Errorf("bad stat %q for %s", parts[1], f.Path)
			}
			f.UID, _ = strconv.Atoi(st[0])
			f.GID, _ = strconv.Atoi(st[1])
			f.Mode = st[2]
			if st[3] != "-" {
				f.Flags = st[3]
			}
			// stream is content + "\n" (echo) + "@@N END\n"
			i := bytes.Index(rest, end)
			if i < 0 {
				return nil, fmt.Errorf("unterminated content for %s", f.Path)
			}
			f.Content = string(rest[:i])
			out = rest[i+len(end):]
			hd.Files = append(hd.Files, f)
		default:
			out = rest // stray output (motd from a weird shell, etc.)
		}
	}
	return hd, nil
}

const hashFn = `h() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  elif command -v sha256 >/dev/null 2>&1; then sha256 -q "$1"
  else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
`

// WriteFile atomically replaces f with content, keeping a timestamped
// backup next to it. It refuses if the file changed since it was read.
func WriteFile(ctx context.Context, r Runner, f File, content, ts string) (backup string, err error) {
	backup = f.Path + ".keyreaper." + ts
	delim := "KR_EOF_" + nonce()
	body := content
	if body != "" && !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	script := "set -eu\n" + hashFn +
		"f=" + q(f.Path) + "; bak=" + q(backup) + "; tmp=\"$f.keyreaper.tmp.$$\"\n" +
		"trap 'rm -f \"$tmp\"' EXIT\n" +
		"[ \"$(h \"$f\")\" = " + q(f.Hash()) + " ] || { echo \"$f changed since scan, re-run plan\" >&2; exit 3; }\n" +
		"cp -p \"$f\" \"$bak\"\n" +
		"cat > \"$tmp\" <<'" + delim + "'\n" + body + delim + "\n" +
		fmt.Sprintf("chown %d:%d \"$tmp\"\nchmod %s \"$tmp\"\n", f.UID, f.GID, f.Mode) +
		"mv -f \"$tmp\" \"$f\"\n" +
		"if command -v restorecon >/dev/null 2>&1; then restorecon \"$f\" || true; fi\n"
	_, err = r.Run(ctx, script)
	return backup, err
}

// CreateFile writes a new authorized_keys file f (f.Missing) with
// content, owned by f.UID:f.GID, mode 600. A missing parent directory is
// made (mode 700, same owner) only if it is a ".ssh" directory whose own
// parent exists; createdDir names it then. It refuses if the file
// appeared since the scan. hash is the SHA256 of what was written, for
// RemoveCreated.
func CreateFile(ctx context.Context, r Runner, f File, content string) (createdDir, hash string, err error) {
	delim := "KR_EOF_" + nonce()
	body := content
	if body != "" && !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	ids := fmt.Sprintf("%d:%d", f.UID, f.GID)
	script := "set -eu\n" +
		"f=" + q(f.Path) + "; d=$(dirname \"$f\"); tmp=\"$f.keyreaper.tmp.$$\"\n" +
		"trap 'rm -f \"$tmp\"' EXIT\n" +
		"[ -e \"$f\" ] && { echo \"$f appeared since scan, re-run plan\" >&2; exit 3; }\n" +
		"if [ ! -d \"$d\" ]; then\n" +
		"  case $d in */.ssh) ;; *) echo \"$d does not exist\" >&2; exit 4 ;; esac\n" +
		"  mkdir -m 700 \"$d\"\n" +
		"  echo \"KR_MKDIR $d\"\n" +
		"  chown " + ids + " \"$d\"\n" +
		"fi\n" +
		"cat > \"$tmp\" <<'" + delim + "'\n" + body + delim + "\n" +
		"chown " + ids + " \"$tmp\"\nchmod 600 \"$tmp\"\n" +
		"mv -f \"$tmp\" \"$f\"\n" +
		"if command -v restorecon >/dev/null 2>&1; then restorecon \"$d\" \"$f\" || true; fi\n"
	out, err := r.Run(ctx, script)
	for _, l := range strings.Split(string(out), "\n") {
		if d, ok := strings.CutPrefix(l, "KR_MKDIR "); ok {
			createdDir = d
		}
	}
	s := sha256.Sum256([]byte(body))
	return createdDir, hex.EncodeToString(s[:]), err
}

// RemoveCreated undoes CreateFile: removes path if it still holds what was
// written (SHA256 hash), then dir if not empty. A file that is gone
// already is fine; one that was changed since is refused.
func RemoveCreated(ctx context.Context, r Runner, path, hash, dir string) error {
	script := "set -eu\n" + hashFn +
		"f=" + q(path) + "\n" +
		"if [ -e \"$f\" ]; then\n" +
		"  [ \"$(h \"$f\")\" = " + q(hash) + " ] || { echo \"$f changed since apply, remove it by hand\" >&2; exit 3; }\n" +
		"  rm -f \"$f\"\n" +
		"fi\n"
	if dir != "" {
		script += "rmdir " + q(dir) + " 2>/dev/null || true\n"
	}
	_, err := r.Run(ctx, script)
	return err
}

// Restore puts a backup back in place (keeping the backup itself).
func Restore(ctx context.Context, r Runner, path, backup string) error {
	script := "set -eu\n" +
		"f=" + q(path) + "; bak=" + q(backup) + "; tmp=\"$f.keyreaper.tmp.$$\"\n" +
		"trap 'rm -f \"$tmp\"' EXIT\n" +
		"[ -f \"$bak\" ] || { echo \"backup $bak not found\" >&2; exit 4; }\n" +
		"cp -p \"$bak\" \"$tmp\"\nmv -f \"$tmp\" \"$f\"\n" +
		"if command -v restorecon >/dev/null 2>&1; then restorecon \"$f\" || true; fi\n"
	_, err := r.Run(ctx, script)
	return err
}

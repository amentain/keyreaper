package remote

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/amentain/keyreaper/internal/sshkey"
)

// MikroTik RouterOS has no shell: ssh lands in its own CLI and keys live in
// "/user ssh-keys", not in files. Every command goes as the ssh command
// line (RouterOS does not read scripts from stdin) on a connection of its
// own.

const (
	POSIX    = "posix"
	RouterOS = "routeros"
)

// ROSKeysPath is how RouterOS key stores are shown in place of a file path.
const ROSKeysPath = "/user ssh-keys"

// ROSKey is one entry of /user ssh-keys.
type ROSKey struct {
	ID    string `json:"id"`              // internal id, e.g. "*3"
	User  string `json:"user"`            // RouterOS user the key logs in as
	Type  string `json:"type"`            // key-type: rsa, ed25519, ...
	Bits  int    `json:"bits,omitempty"`  //
	FP    string `json:"fingerprint"`     // "" on versions that do not report it
	Owner string `json:"owner,omitempty"` // key-owner / info (the comment)
	Line  string `json:"key,omitempty"`   // the key itself, if the device shows it (7.2x does)
	About string `json:"about,omitempty"` // RouterOS' own warning, e.g. "key uses insecure RSA public exponent!"
}

// Key returns the key as far as RouterOS reveals it.
func (k ROSKey) Key() *sshkey.Key {
	if k.Line != "" {
		if pk, err := sshkey.ParseAuthorizedKey(k.Line); err == nil {
			return pk
		}
	}
	return sshkey.FromFingerprint(rosWireType(k.Type), k.Bits, k.FP, k.Owner)
}

func rosWireType(t string) string {
	switch strings.ToLower(t) {
	case "rsa", "":
		return "ssh-rsa" // RouterOS v6 reports no type and only takes RSA/DSA
	case "dsa":
		return "ssh-dss"
	case "ed25519":
		return "ssh-ed25519"
	case "ecdsa":
		return "ecdsa-sha2-nistp256"
	}
	return t
}

// Execer runs a single command line through the remote login shell (or
// RouterOS CLI) instead of feeding a script to sh.
type Execer interface {
	Exec(ctx context.Context, cmd string) ([]byte, error)
}

// Exec runs cmd on a fresh, non-multiplexed connection with Identity.
func (s *SSH) Exec(ctx context.Context, cmd string) ([]byte, error) {
	args := s.baseArgs(false)
	if s.Identity != "" {
		args = append(args, "-o", "IdentitiesOnly=yes", "-i", s.Identity)
	}
	args = append(args, "--", s.Dest, cmd)
	return run(ctx, "ssh", args, "")
}

// LoginName is the user ssh logs in as, per ssh -G (ssh_config applied).
func (s *SSH) LoginName(ctx context.Context) string {
	args := append(s.baseArgs(false), "-G", "--", s.Dest)
	out, err := run(ctx, "ssh", args, "")
	if err != nil {
		return s.User
	}
	for _, l := range strings.Split(string(out), "\n") {
		if u, ok := strings.CutPrefix(l, "user "); ok {
			return strings.TrimSpace(u)
		}
	}
	return s.User
}

// IsRouterOS asks the device to print a marker with the RouterOS ":put".
// A POSIX shell runs ":" (a no-op) and prints nothing.
func IsRouterOS(ctx context.Context, r Runner) bool {
	e, ok := r.(Execer)
	if !ok {
		return false
	}
	m := "KR_ROS_" + nonce()
	out, err := e.Exec(ctx, `:put "`+m+`"`)
	return err == nil && strings.Contains(string(out), m)
}

var rosErrRe = regexp.MustCompile(`(?m)^\s*(failure:|bad command name|syntax error|expected |input does not match|no such item|invalid value|ambiguous value|missing value|unknown parameter|couldn't |interrupted)`)

// rosExec runs cmd and turns RouterOS error messages, which may come with
// a zero exit status, into errors.
func rosExec(ctx context.Context, r Runner, cmd string) ([]byte, error) {
	e, ok := r.(Execer)
	if !ok {
		return nil, errors.New("this connection cannot run RouterOS commands")
	}
	out, err := e.Exec(ctx, cmd)
	if err != nil {
		return out, err
	}
	if loc := rosErrRe.FindIndex(out); loc != nil {
		line, _, _ := strings.Cut(string(out[loc[0]:]), "\n")
		return out, fmt.Errorf("RouterOS: %s", strings.TrimSpace(line))
	}
	return out, nil
}

// rq quotes s as a RouterOS string.
func rq(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, `?`, `\?`, "\n", `\n`, "\r", `\r`)
	return `"` + r.Replace(s) + `"`
}

// Each entry printed whole: naming a property an older version lacks
// (fingerprint, key-type) would make the entire command fail to parse.
const rosFetch = `:put ("@@__N__ META version " . [/system resource get version]);` +
	`:foreach i in=[/user ssh-keys find] do={:put ("@@__N__ KEY " . [:tostr [/user ssh-keys get $i]])}`

// FetchRouterOS reads /user ssh-keys.
func FetchRouterOS(ctx context.Context, r Runner) (*HostData, error) {
	if s, ok := r.(*SSH); ok {
		s.RouterOS = true
	}
	n := nonce()
	out, err := rosExec(ctx, r, strings.ReplaceAll(rosFetch, "__N__", n))
	if err != nil {
		return nil, err
	}
	hd, err := parseROS(string(out), n)
	if err != nil {
		return nil, err
	}
	if s, ok := r.(interface{ LoginName(context.Context) string }); ok {
		hd.LoginUser = s.LoginName(ctx)
	}
	return hd, nil
}

func parseROS(out, n string) (*HostData, error) {
	hd := &HostData{Platform: RouterOS, AKF: ROSKeysPath, AKFSource: "routeros"}
	ok := false
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimRight(l, "\r")
		if v, found := strings.CutPrefix(l, "@@"+n+" META version "); found {
			hd.OS, ok = "RouterOS "+strings.TrimSpace(v), true
			continue
		}
		v, found := strings.CutPrefix(l, "@@"+n+" KEY ")
		if !found {
			continue
		}
		f := rosFields(v)
		k := ROSKey{ID: f[".id"], User: f["user"], Type: f["key-type"], FP: f["fingerprint"],
			Owner: f["key-owner"], Line: f["key"], About: f["about"]}
		if k.Owner == "" {
			k.Owner = f["info"] // 7.x calls the comment info
		}
		// key= comes without the comment; put it back so that a key that
		// has to be re-added gets its info again.
		if len(strings.Fields(k.Line)) == 2 && k.Owner != "" {
			k.Line += " " + k.Owner
		}
		k.Bits, _ = strconv.Atoi(f["bits"])
		if k.ID == "" || k.User == "" {
			return nil, fmt.Errorf("unexpected /user ssh-keys entry %q", v)
		}
		hd.ROSKeys = append(hd.ROSKeys, k)
	}
	if !ok {
		return nil, errors.New("not RouterOS output")
	}
	return hd, nil
}

var rosFieldRe = regexp.MustCompile(`^[.a-z][a-z0-9-]*=`)

// rosFields splits RouterOS' "a=1;b=x;y" array rendering. A segment that
// does not start with "name=" belongs to the previous value (a ';' in a
// comment).
func rosFields(s string) map[string]string {
	m := map[string]string{}
	last := ""
	for _, seg := range strings.Split(s, ";") {
		if rosFieldRe.MatchString(seg) {
			k, v, _ := strings.Cut(seg, "=")
			m[k], last = v, k
		} else if last != "" {
			m[last] += ";" + seg
		}
	}
	return m
}

// ROSAdd adds line ("<type> <base64> [comment]") for user and returns the
// new entry. It uses "add key=" (RouterOS 7) and falls back to importing a
// file. The entry is looked up afterwards, so a silent failure is caught.
func ROSAdd(ctx context.Context, r Runner, user, line string) (ROSKey, error) {
	before, err := FetchRouterOS(ctx, r)
	if err != nil {
		return ROSKey{}, err
	}
	_, err = rosExec(ctx, r, "/user ssh-keys add user="+rq(user)+" key="+rq(line))
	if err != nil {
		name := "keyreaper-" + nonce()
		// "/file print file=" creates NAME.txt on every version.
		_, err2 := rosExec(ctx, r, "/file print file="+rq(name)+";:delay 1s;"+
			"/file set "+rq(name+".txt")+" contents="+rq(line+"\n")+";"+
			"/user ssh-keys import public-key-file="+rq(name+".txt")+" user="+rq(user))
		if err2 != nil {
			_, _ = rosExec(ctx, r, ":do {/file remove "+rq(name+".txt")+"} on-error={}")
			return ROSKey{}, fmt.Errorf("add key for %s: %v; import: %v", user, err, err2)
		}
	}
	after, err := FetchRouterOS(ctx, r)
	if err != nil {
		return ROSKey{}, err
	}
	old := map[string]bool{}
	for _, k := range before.ROSKeys {
		old[k.ID] = true
	}
	want, _ := sshkey.ParseAuthorizedKey(line)
	for _, k := range after.ROSKeys {
		if old[k.ID] || k.User != user {
			continue
		}
		if k.FP != "" && want != nil && k.Key().SHA256() != want.SHA256() {
			continue
		}
		return k, nil
	}
	return ROSKey{}, fmt.Errorf("RouterOS accepted the key for %s but does not list it (key type %s not supported by this version?)", user, typeOf(line))
}

func typeOf(line string) string { t, _, _ := strings.Cut(line, " "); return t }

var rosIDRe = regexp.MustCompile(`^\*[0-9A-Fa-f]+$`)

// ROSRemove removes entries by internal id.
func ROSRemove(ctx context.Context, r Runner, ids ...string) error {
	if len(ids) == 0 {
		return nil
	}
	var cmds []string
	for _, id := range ids {
		if !rosIDRe.MatchString(id) {
			return fmt.Errorf("bad RouterOS id %q", id)
		}
		cmds = append(cmds, "/user ssh-keys remove "+id)
	}
	_, err := rosExec(ctx, r, strings.Join(cmds, ";"))
	return err
}

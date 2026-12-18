package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

// helpText is the long help of each command. The flag list is appended
// from the command's own FlagSet, so it cannot drift from the code.
var helpText = map[string]string{
	"scan": `Usage: keyreaper scan [flags]

Log in to every host of the inventory, read every authorized_keys file of
every user and print one row per distinct key:

  FINGERPRINT  TYPE  NAME  HOSTS  USERS  STATUS

NAME comes from the registry (config, replace rules, local *.pub files,
GitHub/GitLab). An unnamed key shows as "?" with its comment, plus a hint
such as "same hosts as xeenon-mbp (92%)" when it travels with a known key.
STATUS is what plan/apply would do with it under the current rules:
"ok" (left alone), "→ replace", "✗ reap" or "! protected CA".

Problems per host follow the table: unreachable hosts (✗), unparseable
lines, AuthorizedKeysCommand in use, immutable files (!).

Linux, FreeBSD and dropbear (OpenWrt) hosts are read with a POSIX sh
script. MikroTik RouterOS is recognised by itself (or listed in
inventory.routeros) and its /user ssh-keys are read instead of files.

Nothing is changed on the hosts. The result is saved to
~/.local/state/keyreaper/last-scan.json for whois.

Examples:
  keyreaper scan
  keyreaper scan --limit 'db-*' --offline
  keyreaper scan --group web
  keyreaper scan --json | jq '.keys[] | select(.status=="reap")'

Exit status: 0 ok, 1 some hosts could not be scanned.`,

	"plan": `Usage: keyreaper plan [flags]

Show, host by host and file by file, what apply would change. Nothing is
written. Each change is marked:

  -  key removed and replaced by the keys marked +
  +  new key added by a replace rule (options of the old line kept)
     or by a grant rule (its options)
  ✗  key reaped
  !  CA key that a type rule matched: reported, not removed

A grant rule adds its keys on the hosts of its groups (inventory.groups)
and hosts globs, for its users (default: the login user), unless one of
the user's key files already has the key. A user with no key file gets a
new one where sshd looks first, shown as "(new file)". Users missing on
a host are noted and skipped.

Notes (!) explain anything keyreaper cannot see or will not touch. A host
is BLOCKED when the change would remove the key keyreaper logs in with
(inventory.verify_identity) or a file to change is immutable; apply skips
blocked hosts.

Examples:
  keyreaper plan
  keyreaper plan --limit 'web-*'
  keyreaper plan --group web,lb

Exit status: 0 ok, 1 error (config, inventory), 3 some hosts blocked or
unreachable.`,

	"apply": `Usage: keyreaper apply [flags]

Compute the same plan as "keyreaper plan", print it, ask you to type
"reap", then change the hosts. For each host:

  1. every file is checked against what the scan read (a file changed in
     the meantime is refused), backed up next to itself as
     <file>.keyreaper.<UTC timestamp>, and replaced atomically with the
     original owner and mode. A new file (grant for a user without one)
     is created owned by the user, mode 600; a missing ~/.ssh is made
     with mode 700;
  2. a journal of the changed files is saved locally after each file
     (~/.local/state/keyreaper/journal/<host>/), for rollback;
  3. keyreaper logs in again on a fresh connection with verify_identity
     (and "sudo -n true" with inventory.sudo). If that fails, every file
     on the host is restored through the connection still open, and
     files apply created are removed.

The login test runs ssh in batch mode, so verify_identity must work
without a prompt: loaded in ssh-agent (ssh-add), or without passphrase.
apply checks this before touching any host.

On MikroTik RouterOS there are no files to back up, so the order is:
add the new keys, login test, remove the old keys, login test again. A
failed test removes what was added and puts back what was removed (keys
whose text keyreaper knows from the registry).

Blocked and unreachable hosts are skipped. Hosts with nothing to change
are not touched.

Examples:
  keyreaper apply
  keyreaper apply --limit lb-01 --yes
  keyreaper apply --group web          # roll out grant rules to one group

Exit status: 0 ok, 1 error or aborted, 3 some hosts not changed (failed,
rolled back, blocked or unreachable).`,

	"rollback": `Usage: keyreaper rollback [flags] <host>

Restore the files changed by an apply on <host> from the backups that
apply left there, newest change first; a file apply created is removed
(refused if it changed since). On RouterOS: remove the keys apply
added and put back the ones it removed. <host> is the name as shown by
scan/plan/apply. By default the latest apply is undone; --ts picks an
earlier one (the journal file names in
~/.local/state/keyreaper/journal/<host>/ are the timestamps).

The config is read only for how to connect (user, identity, sudo,
ssh_options). No login test is run afterwards.

Examples:
  keyreaper rollback lb-01
  keyreaper rollback --ts 20261203T101500Z lb-01

Exit status: 0 ok, 1 error.`,

	"prune": `Usage: keyreaper prune [flags]

Remove old backups from the hosts. Every apply leaves a copy of each file
it changes next to it, <file>.keyreaper.<UTC timestamp>, and nothing else
ever deletes them. prune looks next to every authorized_keys file of
every user, prints the backups it would remove host by host, asks you to
type "prune", then removes them.

Say what to keep with at least one of:

  --keep N      the newest N backups of each file stay
  --older AGE   backups younger than AGE stay (30d, 2w, 36h)

With both, a backup goes only if it is beyond the newest N and older than
AGE. The age is the timestamp in the name, not the file's mtime.

rollback keeps working: the backups of the latest apply on a host (the
newest journal in ~/.local/state/keyreaper/journal/<host>/ on this
machine) are never removed, whatever the limits say. An older apply whose
backups were pruned can no longer be undone with "rollback --ts";
rollback then says so and restores nothing. Journals of other operators
are not known here: prune with a --keep or --older that covers them.

Only regular files named exactly <file>.keyreaper.<timestamp> are
touched. RouterOS hosts have no backups and are skipped.

Examples:
  keyreaper prune --keep 3 -n
  keyreaper prune --keep 3
  keyreaper prune --older 30d --group web
  keyreaper prune --keep 1 --older 2w --limit 'db-*' --yes

Exit status: 0 ok, 1 error or aborted, 3 some hosts unreachable or not
pruned.`,

	"hostkeys": `Usage: keyreaper hostkeys [flags]
       keyreaper hostkeys plan [flags]
       keyreaper hostkeys apply [flags]
       keyreaper hostkeys rollback [--ts TS] <host>

The keys sshd proves itself with (/etc/ssh/ssh_host_*_key) and the lines
for them in your known_hosts. Without a command it only shows, host by
host, each host key: type, fingerprint, file, and whether your known_hosts
has it. Hosts that share their keys (cloned images) are pointed out; two
inventory names of one machine are shown, and changed, as one host.

What plan and apply do comes from the config and one flag:

  hostkeys:
    retire:              # host keys to remove
      - type: ssh-dss
      - type: rsa
        max_bits: 3071
    ensure: [ed25519]    # types every host must have (ed25519, rsa, ecdsa)

  --regenerate           replace every key that stays with a new one of
                         the same type (cloned images, a leaked key)

A missing ensure type is generated where sshd already looks for it; new
RSA keys are 4096 bits. A host is blocked rather than left without host
keys, and when sshd uses HostCertificate or has explicit HostKey lines
with no place for the new type. keyreaper never edits sshd_config.

apply, per host, after you type "rotate":

  1. generates the new keys next to the old ones (ssh-keygen on the host)
     and reads their public halves through the session it already has;
  2. adds them to your known_hosts, under the very names the host has
     there (hashed entries, "name,address" lists, [host]:port), after
     copying the file to known_hosts.keyreaper.<UTC timestamp>;
  3. copies each key file it will touch to <file>.keyreaper.<timestamp>,
     swaps the keys, runs "sshd -t" and reloads sshd; open sessions stay;
  4. logs in on a fresh connection that trusts only the new keys, and
     checks that a retired type is no longer offered. If that fails, the
     old files go back through the open session and known_hosts ends as
     it began;
  5. removes the old keys from your known_hosts.

Only your own known_hosts is edited (the files ssh itself would use for
the host, see "ssh -G"). For everyone else, apply writes the current keys
of the changed hosts as known_hosts lines to
~/.local/state/keyreaper/hostkeys/<timestamp>.known_hosts.

rollback puts the old key files back on <host> from their backups,
reloads sshd and restores your known_hosts entries, from the journal in
~/.local/state/keyreaper/hostkeys/<host>/ on this machine.

Linux and FreeBSD with OpenSSH only: dropbear and RouterOS hosts are
skipped. Reading host keys needs root (or inventory.sudo). The backups
hold private keys, mode 600 like the originals; remove them when you no
longer want to roll back.

Examples:
  keyreaper hostkeys
  keyreaper hostkeys plan --group web
  keyreaper hostkeys apply --limit 'db-*'
  keyreaper hostkeys apply --regenerate --limit web-07
  keyreaper hostkeys rollback web-07

Exit status: 0 ok, 1 error or aborted, 3 some hosts blocked, unreachable
or rolled back.`,

	"whois": `Usage: keyreaper whois [flags] <ref>

Who owns a key and where it lives, from the last scan (run "keyreaper
scan" first). <ref> is one of:

  SHA256:...           a fingerprint (MD5:aa:bb:... or aa:bb:... too)
  xeenon-mbp           a name from the registry
  ~/.ssh/id_rsa.pub    a public key file

Prints the key's name and where the name came from, what the rules would
do with it, and every host, user, file and line it is on, with its
options (from=, command=, ...).

Examples:
  keyreaper whois SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s
  keyreaper whois ~/.ssh/id_rsa.pub

Exit status: 0 ok (also when the key was not seen), 1 error.`,

	"sow": `Usage: keyreaper sow [flags]

Retire your own legacy key. sow looks for ~/.ssh/id_rsa and ~/.ssh/id_dsa
(reading the .pub, or "ssh-keygen -y" if there is only the private key).
If there is none it says so and changes nothing. Otherwise it:

  1. creates the new key with ssh-keygen. It asks for a passphrase; the
     FIDO types (ed25519-sk, ecdsa-sk) also want a touch of the token.
     An existing ~/.ssh/id_ed25519 is reused, never overwritten;
  2. edits the config, keeping its comments:
       registry.keys    the old keys, named id_rsa@<hostname>, and the
                        new one, named id_ed25519@<hostname>
       replace          rule sow@<hostname>: old keys -> the new one (by
                        name), in place, keeping from=/command= options
       inventory.verify_identity
                        the new key, if keyreaper logs in with the old one
                        or with ssh defaults (a dedicated login key is left
                        alone), so the login test checks the key that stays
  3. checks that the new config loads, keeps the previous one as .bak and
     replaces it. A missing config is created with ~/.ssh/config as the
     inventory.

Running sow again changes nothing. The old key files are not deleted: you
need them until apply has run everywhere. Then remove them from ~/.ssh,
from the agent (ssh-add -d ~/.ssh/id_rsa) and from IdentityFile lines.

Examples:
  keyreaper sow -n
  keyreaper sow
  keyreaper sow -t ed25519-sk -C 'me@yubikey'
  keyreaper plan && keyreaper apply

Exit status: 0 ok (also when there was nothing to do), 1 error.`,

	"update": `Usage: keyreaper update [flags]

Replace this binary with the latest release from
https://github.com/amentain/keyreaper/releases. update:

  1. looks up the latest release (pre-releases are skipped) and stops if
     this binary is the same version or newer;
  2. downloads keyreaper-<os>-<arch> for this machine and checksums.txt
     from that release, and checks the binary's SHA-256 against it;
  3. writes the new binary next to the current one, runs its "version"
     to see that it starts and is the expected release, and only then
     renames it over the current one. On any failure the current binary
     is left as it was.

The checksum catches a broken or truncated download. It comes from the
same release as the binary, so it does not prove who built it.

Needs write access to the directory of the binary (the path after a
symlink is followed). Proxies are taken from HTTPS_PROXY. No config is
read and no host is contacted except github.com. A binary installed by a
package manager should be updated by that package manager.

Examples:
  keyreaper update --check
  keyreaper update
  sudo keyreaper update            # binary in /usr/local/bin

Exit status: 0 ok (updated, already up to date, or --check), 1 error.`,
}

// printHelp writes the long help of fs's command and its flags.
func printHelp(w io.Writer, fs *flag.FlagSet) {
	if t, ok := helpText[fs.Name()]; ok {
		fmt.Fprintln(w, t)
	} else {
		fmt.Fprintf(w, "Usage: keyreaper %s [flags]\n", fs.Name())
	}
	var rows [][2]string
	width := 0
	fs.VisitAll(func(f *flag.Flag) {
		name, use := flag.UnquoteUsage(f)
		left := "--" + f.Name // GNU style in the help; flag accepts - and -- alike
		if len(f.Name) == 1 {
			left = "-" + f.Name
		}
		if name != "" {
			left += " " + name
		}
		if def := f.DefValue; def != "" && def != "0" && def != "false" {
			use += " (default " + tildePath(def) + ")"
		}
		rows = append(rows, [2]string{left, use})
		width = max(width, len(left))
	})
	if len(rows) == 0 {
		return
	}
	fmt.Fprintln(w, "\nFlags:")
	for _, r := range rows {
		fmt.Fprintf(w, "  %-*s  %s\n", width, r[0], wrap(r[1], 78-width-4, width+4))
	}
}

// wrap breaks s into lines of at most n columns, indenting continuations.
func wrap(s string, n, indent int) string {
	if n < 30 {
		n = 30
	}
	var b strings.Builder
	col := 0
	for i, word := range strings.Fields(s) {
		if i > 0 {
			if col+1+len(word) > n {
				b.WriteString("\n" + strings.Repeat(" ", indent))
				col = 0
			} else {
				b.WriteByte(' ')
				col++
			}
		}
		b.WriteString(word)
		col += len(word)
	}
	return b.String()
}

// cmdHelp: "keyreaper help" lists the commands, "keyreaper help <cmd>"
// runs "<cmd> -h", which prints the command's help and nothing else.
func cmdHelp(ctx context.Context, args []string) (int, error) {
	switch {
	case len(args) == 0:
		fmt.Print(usage)
		return 0, nil
	case args[0] == "version":
		fmt.Println("Usage: keyreaper version\n\nPrint the keyreaper version.")
		return 0, nil
	case args[0] == "help":
		fmt.Println("Usage: keyreaper help [command]\n\nList the commands, or show the detailed help of one.")
		return 0, nil
	}
	run, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2, nil
	}
	return run(ctx, []string{"-h"})
}

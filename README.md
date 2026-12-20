# keyreaper

*Reaps dead SSH keys, sows new ones.*

`keyreaper` walks your SSH servers, builds a map of every authorized key (who
it belongs to, where it lives), and then removes keys you no longer trust or
swaps them for new ones — with backups, a lockout guard and automatic
rollback.

Built for the 2026 RSA mess: get `ssh-rsa` (and `ssh-dss`) out of every
`authorized_keys` on the fleet without locking yourself out.

## Install

Binaries for Linux, macOS and FreeBSD (amd64 and arm64) are attached to every
[release](https://github.com/amentain/keyreaper/releases), with their SHA-256
in `checksums.txt`:

```sh
curl -fLo keyreaper https://github.com/amentain/keyreaper/releases/latest/download/keyreaper-linux-amd64
chmod +x keyreaper && ./keyreaper version
```

Later, `keyreaper update` replaces the binary with the latest release: it
downloads the build for this OS and architecture, verifies it against
`checksums.txt` and checks that it starts before swapping it in.
`keyreaper update --check` only says whether a newer release exists.

Or build from source:

```sh
go build -o keyreaper ./cmd/keyreaper

# dependency-free build (config must then be JSON, and `sow` is unavailable):
go build -tags noyaml -o keyreaper ./cmd/keyreaper
```

On the operator's machine keyreaper needs the system `ssh` (and `ssh-keygen`
for `sow`). Hosts need nothing installed; see [Targets](#targets).

## Quick start: rotate your own `id_rsa`

```sh
keyreaper sow                                 # ~/.ssh/id_rsa -> new ~/.ssh/id_ed25519 + config
ssh-add ~/.ssh/id_ed25519                     # the login test after each change runs without prompts
$EDITOR ~/.config/keyreaper/config.yml        # check inventory: which hosts to visit
keyreaper scan                                # where your old key (and every other key) lives
keyreaper plan                                # per-host diff, nothing is written
keyreaper apply                               # swap it everywhere; type "reap" to confirm
```

Details in [`sow`](#your-own-key-sow) below.

## Workflow

For fleet-wide rules (reap all RSA, people who left, …) start from the
example config:

```sh
mkdir -p ~/.config/keyreaper
cp keyreaper.example.yaml ~/.config/keyreaper/config.yml   # edit
keyreaper scan                                # key map: fingerprint -> name, hosts, users, last login, status
keyreaper whois SHA256:abc...                 # or a registry name, or a .pub file
keyreaper plan                                # per-host diff, nothing is written
keyreaper apply                               # asks you to type "reap"; --yes to skip
keyreaper rollback lb-01                      # undo the last apply on a host
keyreaper rollback --all                      # ...or on every host it changed; asks you to type "rollback"
keyreaper prune --keep 3                      # remove old backups from the hosts; asks you to type "prune"
keyreaper check                               # cron/CI: silent and 0 while the fleet stays clean
keyreaper hostkeys                            # sshd host keys and your known_hosts, see "Host keys"
```

Common flags: `-c FILE`, `--limit 'web-*,lb-*'`, `--group web` (hosts of
`inventory.groups`), `-j 16`, `--offline` (skip
GitHub/GitLab), `--local` (run against this machine, for testing).
`keyreaper help <command>` (or `<command> -h`) explains a command in full:
what it reads and changes, its flags, examples and exit codes.
`scan --json` prints the full key map for your own tooling, `plan --json`
the plan.

## Files

| What | Where |
| --- | --- |
| config | `-c FILE`, else `$KEYREAPER_CONFIG`, else `./keyreaper.yaml` if it exists, else `~/.config/keyreaper/config.yml` (`$XDG_CONFIG_HOME` honoured) |
| config backup from `sow` | `config.yml.bak` next to the config |
| last scan | `~/.local/state/keyreaper/last-scan.json` (`$XDG_STATE_HOME`, `$KEYREAPER_STATE` honoured) |
| apply journals (for `rollback`) | `~/.local/state/keyreaper/journal/<host>/<timestamp>.json` |
| backups on the hosts | `authorized_keys.keyreaper.<UTC timestamp>` next to each changed file; `prune` removes old ones |
| `hostkeys` journals (for `hostkeys rollback`) | `~/.local/state/keyreaper/hostkeys/<host>/<timestamp>.json` |
| new host keys to hand out | `~/.local/state/keyreaper/hostkeys/<timestamp>.known_hosts` |
| `known_hosts` backup from `hostkeys` | `known_hosts.keyreaper.<UTC timestamp>` next to the file |
| host key backups | `/etc/ssh/<key file>.keyreaper.<timestamp>`, kept until you remove them |

### Undoing an apply: `rollback`

```sh
keyreaper rollback lb-01                 # the last apply on one host
keyreaper rollback --all -n              # the last apply, all hosts it changed: show only
keyreaper rollback --all                 # ...and undo it
keyreaper rollback --group web           # the last apply that changed a host of the group
keyreaper rollback --limit 'web-*,lb-01' --ts 20261203T101500Z
```

One `apply` run writes journals with the same timestamp on every host it
changes. `--all`, `--group` and `--limit` pick the latest run among the
selected hosts (or the one named by `--ts`) and undo it on each of those
hosts that it changed, in parallel (`-j`). The hosts come from the journals
on this machine, not from the inventory, so a run made by another operator
is not known here. A host that fails does not stop the others; the exit
status is then 3.

### Old backups: `prune`

Every `apply` leaves a backup next to each file it changes, and they stay
until you remove them:

```sh
keyreaper prune --keep 3 -n        # show what would go, change nothing
keyreaper prune --keep 3           # the newest 3 backups of each file stay
keyreaper prune --older 30d        # backups younger than 30 days stay
keyreaper prune --keep 1 --older 2w --group web
```

With both limits a backup goes only if it is beyond the newest N and older
than the age (taken from the timestamp in its name). The backups of the
latest apply on a host, by the journal on this machine, always stay, so
`rollback <host>` keeps working. `rollback --ts` of an older apply whose
backups are gone says so and restores nothing.

## Your own key: `sow`

```sh
keyreaper sow -n                              # what would happen
keyreaper sow                                 # ~/.ssh/id_rsa or id_dsa found -> new ~/.ssh/id_ed25519
keyreaper sow -t ed25519-sk                   # ...or a FIDO key (YubiKey) instead
keyreaper plan && keyreaper apply
```

`sow` looks for the default legacy keys `~/.ssh/id_rsa` and `~/.ssh/id_dsa`
(the `.pub`, or `ssh-keygen -y` if only the private key is there). If there is
one, it runs `ssh-keygen` for the new key (it asks for a passphrase; an
existing `id_ed25519` is reused, never overwritten) and edits the config,
keeping its comments:

* the old keys go to `registry.keys` as `id_rsa@<hostname>`, the new one as
  `id_ed25519@<hostname>`;
* a `replace` rule `sow@<hostname>` swaps them for the new key (by that
  name), keeping `from=`/`command=` options;
* `inventory.verify_identity` is pointed at the new key when keyreaper logs
  in with the old one (or with ssh defaults), so the lockout guard and login
  test check the key that will remain. If you log in with some other key
  (say a deploy key), it is left alone and `sow` tells you so.

Only hosts and users where the old key is authorized get the new one —
`replace` swaps in place, it does not spread keys around. To put a key on
hosts where it is not yet, use a [`grant`](#rolling-out-new-keys-grant) rule.

The result must load and compile before it replaces the config; the previous
file is kept as `config.yml.bak`. Running `sow` again changes nothing, so it
is safe to rerun after adding hosts. The old key files stay where they are:
you need them until `apply` has been everywhere. After that, remove them from
`~/.ssh`, from the agent (`ssh-add -d ~/.ssh/id_rsa`) and from any
`IdentityFile` lines in `~/.ssh/config`.

Flags: `-n` dry run, `-t ed25519|ed25519-sk|ecdsa-sk`, `-C COMMENT`,
`-c FILE`, `--ssh-dir DIR`.

## Rules

* **registry** names keys: explicit config entries first, then the new keys
  from `replace`, local `*.pub` files, then GitHub/GitLab `.keys`. A key
  nobody named is shown as `?` with its comment and, if it sits on almost the
  same hosts as a named key, a hint like `same hosts as xeenon-mbp (92%)`.
  Hints are never turned into names.
* **reap** removes keys by `fingerprint`, `name`, or `type` (`rsa`, `ssh-rsa`,
  `dsa`, `ecdsa`, …) with optional `max_bits` and `except`. `unused_days: N`
  narrows a rule to keys nobody has logged in with for N days, or stands
  alone for "any such key"; see [Dead keys](#dead-keys-last-login-and-unused_days).
* **replace** removes any of `old` and inserts all of `new` at the same
  position, keeping the old line's options (`from=`, `command=`, …) unless
  `keep_options: false`. `new` takes public key lines or registry names. A
  name adds every key registered under it (all keys of a GitHub user, say),
  so it must stand for whole keys: a `registry.keys` entry with `key:`, a
  `local` file or a forge, not an entry with only `fingerprint:`. A new key that is already authorized in that file is
  not added twice.
* `replace` wins over `reap` for the same key.
* Keys that match no rule are **never** touched; unparseable lines are kept
  byte-for-byte; files with nothing to change are not rewritten. The one
  exception is opt-in: hosts under the [allowlist](#strict-hosts-allowlist).
* Unknown names in rules are errors — a typo must not silently match nothing.
  A `new` key that a `reap` rule would remove (its `except` honoured) is a
  config error too.

## Dead keys: last login and `unused_days`

sshd logs every key login (`Accepted publickey for root from … ssh2: ED25519
SHA256:…`). `scan` reads those lines on each host, from the systemd journal
and from `/var/log/auth.log`, `secure`, `authlog` with their rotated copies,
and shows a `LAST LOGIN` column: the day of the latest login with the key on
any host, `none in 34d` when the logs (34 days of them) have no login, `?`
when there are no usable logs. A certificate login counts for the
`cert-authority` line of its CA.

A reap rule can go by the same data:

```yaml
reap:
  - unused_days: 180            # any key nobody used for half a year
    except: [break-glass]
  - type: rsa                   # or as a condition on fingerprint, name or type
    unused_days: 30
```

A key is reaped as unused only where that is proven, per host and per user
whose file it is in. All of these must be at least N days old:

* the last login with the key as that user;
* the start of the host's logs. With the usual four weeks of rotated
  `auth.log`, a 180-day rule matches nothing there. `plan` ends with the
  hosts whose logs are too short, so raise the retention or lower N;
* the last change of the key file: a key added last week was not unused for
  half a year. After any edit of a file (an `apply` too) its keys wait.

Logs count only if they show a key login within the last day (keyreaper has
just made one itself), which rules out stale files and a `LogLevel` that
hides logins. Keys that a `replace` or `grant` rule adds are never reaped as
unused. A `cert-authority` line matched by `unused_days` alone is reported,
not removed. What the logs cannot show: a gap in the middle of them, and
logins through another sshd or `AuthorizedKeysCommand`. dropbear and
RouterOS hosts have no such history and are never touched by these rules.
Reading the logs needs root (or `sudo: true`, `doas`).

## Strict hosts: `allowlist`

By default a key under no rule stays, known or not. For machines where only
registered keys may log in:

```yaml
allowlist:
  groups: [db]                  # inventory.groups names
  hosts: ["bastion-*"]          # and/or host globs; ["*"] for the whole fleet
```

On those hosts `plan`/`apply` reap every key that is not in the registry
(`not in the registry (allowlist)`), for every user. `apply` asks for these
separately: after `reap` you type `allowlist` (`--yes-allowlist` for
unattended runs; `--yes` alone does not cover it).

* The registry must be whole. With `--offline` while it lists GitHub/GitLab
  users, or when a source could not be read, the allowlist is not enforced
  in that run and the plan says so.
* The lockout guard still holds: if `verify_identity` is not in the registry,
  the host is blocked, not emptied.
* An unknown `cert-authority` line is reported, not removed: name it in the
  registry or reap it by fingerprint.
* Unparseable lines stay, as everywhere. On RouterOS 6, keys the device
  cannot identify stay too.

## Drift: `check` and `plan --json`

Once the fleet is clean, keep it clean from cron or CI:

```sh
keyreaper check                 # prints nothing and exits 0 while there is no drift
```

Drift is a change `apply` would make (a reaped key is back, a granted key is
gone, a strict host has an unregistered key), a CA key a type rule matched
but will not remove, or a key nobody named: not in the registry and under no
rule (`--ignore-unknown` leaves those out). Then `check` prints one line per
finding and a summary, and exits 4; 3 means nothing was found but some hosts
were unreachable. It needs no `verify_identity` and never writes.

`check --json` and `plan --json` print the same document: per host its
`changes` (path, user, action, line, fingerprint, type, name, detail), the
`unknown` keys, `notes`, `blocked` or `error`, plus a `summary` with the
counts.

## Non-root logins: `sudo` and `doas`

keyreaper reads every user's keys, so it has to be root on the host. Log in
as root, or as another user and let it become root:

```yaml
inventory:
  user: keyreaper
  sudo: true            # "sudo -n sh" on every host...
  doas: ["bsd-*", fw]   # ...but "doas -n sh" on these (globs); ["*"] = everywhere
```

Both run without a terminal and never ask for a password, so the login
needs a rule without one. For doas (OpenBSD, FreeBSD's `security/doas`)
that is a line in `doas.conf`:

```
permit nopass keyreaper as root
```

`persist` does not help here: it needs a terminal. `doas` hosts ignore
`sudo: true`; without it, only the `doas` hosts become root.

## Rolling out new keys: `grant`

Name groups of hosts in the inventory and give them keys:

```yaml
inventory:
  sources:
    - file: hosts.txt
  groups:                       # globs over the hosts the sources list
    web: ["web-*", lb-01]
    db: ["db-*"]

grant:
  - name: ops-web
    keys: [alice-laptop, "ssh-ed25519 AAAA... deploy@ci"]
    groups: [web]               # and/or hosts: ["cache-*"]
    users: [deploy]             # default: the user keyreaper logs in as
    options: 'from="10.0.0.0/8"'
    expires: 2027-01-31         # optional: temporary access
```

```sh
keyreaper plan --group web      # what would be added where
keyreaper apply --group web
```

* `keys` take key lines or registry names, like `replace.new` (a name must
  stand for whole keys, not just a fingerprint).
* A key is added at the end of the user's first authorized_keys file,
  unless one of the user's files already has it (with whatever options):
  running `apply` again adds nothing.
* A user with no key file at all gets one where sshd looks first
  (`AuthorizedKeysFile`), owned by the user, mode 600; a missing `~/.ssh`
  is created with mode 700. `rollback` removes such a file again (unless
  it was changed since), and the directory if it is empty.
* A user missing on a host is noted in `plan` and skipped: groups can be
  mixed.
* Groups pick from the inventory, they do not add hosts to it; an entry
  matching no host is warned about. `--group web,db` limits any command
  to those groups (with `--limit`, to hosts in both).
* A grant key that a `reap` rule would remove, or that is an `old` key of
  a `replace` rule, is a config error.
* On RouterOS the keys go to `/user ssh-keys` of each user (the usual add,
  then login test). RouterOS cannot restrict a key, so a grant with
  `options` blocks such a host instead of granting more than you asked.

### Temporary access: `expires`

`expires` puts OpenSSH's `expiry-time=` option on the granted keys: from
that time on sshd refuses them.

* `expires: 2027-01-31` is the start of that day, so the last day of access
  is January 30. For a time of day write `"2027-01-31 18:00"`.
* The time is in the host's time zone. End it with `Z` for UTC
  (`"2027-01-31 18:00Z"`), which needs OpenSSH 9.1 or later on the host.
* sshd knows `expiry-time` since OpenSSH 7.7. An older sshd refuses a line
  with an option it does not know, so there the key never works.
* dropbear and RouterOS cannot expire a key: a grant with `expires` blocks
  such a host instead of granting for good (also when you write
  `expiry-time=` into `options` yourself; use one or the other).
* A key the user already has is left as it is, as with any grant. If that
  line has no expiry time, `plan` says so: the access is not temporary.
  Changing `expires` later does not change lines that are already there.
* Once the time is over, the rule adds nothing any more and `plan` reminds
  you to drop it. The expired lines stay in the files, harmless; to clean
  them up, replace the grant with a `reap` rule for the key.

## Host keys: `hostkeys`

The other half of an ssh login: the keys sshd proves itself with
(`/etc/ssh/ssh_host_*_key`) and the lines for them in your `known_hosts`.

```sh
keyreaper hostkeys                 # show every host key, and whether known_hosts has it
keyreaper hostkeys plan            # what apply would change
keyreaper hostkeys apply           # asks you to type "rotate"
keyreaper hostkeys apply --regenerate --limit web-07   # new keys of the same types
keyreaper hostkeys rollback web-07 # old keys back, on the host and in known_hosts
```

```yaml
hostkeys:
  retire:                # host keys to remove
    - type: ssh-dss
    - type: rsa
      max_bits: 3071
  ensure: [ed25519]      # generated where missing (ed25519, rsa, ecdsa)
```

`--regenerate` replaces every key that stays with a new one of the same type:
for machines cloned from one image (the listing points them out) or a leaked
key. Two inventory names of one machine are changed once, as one host.

For each host, `apply`:

1. generates the new keys next to the old ones and reads their public halves
   through the session it already has, so the new key is never taken on
   trust from the network;
2. adds them to your `known_hosts` under the names the host already has
   there (hashed entries, `name,address` lists, `[host]:port`), after copying
   the file to `known_hosts.keyreaper.<UTC timestamp>`;
3. copies each key file it touches to `<file>.keyreaper.<timestamp>`, swaps
   the keys, runs `sshd -t` and reloads sshd (open sessions stay);
4. logs in on a fresh connection that trusts only the new keys and checks
   that a retired type is no longer offered; if not, the old files go back
   through the open session and `known_hosts` ends as it began;
5. removes the old keys from your `known_hosts`.

A host is blocked rather than left without host keys, and when sshd uses
`HostCertificate` or its explicit `HostKey` lines have no place for a new
type: keyreaper never edits `sshd_config`. Linux and FreeBSD with OpenSSH
only: on other systems (macOS, OpenBSD, …) the keys are listed but the host
is blocked, and dropbear and RouterOS hosts are skipped. Reading host keys
needs root, `inventory.sudo` or `inventory.doas`.

Only your own `known_hosts` is edited (the files `ssh -G <host>` names).
Other people and machines will see "host identification has changed": warn
them first. The current keys of the changed hosts are written as
`known_hosts` lines to `~/.local/state/keyreaper/hostkeys/<timestamp>.known_hosts`
to hand out. The backups in `/etc/ssh` hold the old private keys (same mode
as the originals) and stay until you remove them.

## Safety model

1. **Discovery is honest.** `AuthorizedKeysFile` comes from `sshd -T`
   (`%h`, `%u`, `%U` expanded) for every user in `getent passwd`, so
   `authorized_keys2` and custom paths are covered. `AuthorizedKeysCommand`
   is reported, since keys from LDAP etc. are outside keyreaper's reach.
2. **CA keys are protected.** A `cert-authority` line matched only by a
   `type` rule is reported, not removed; reap it by fingerprint if you mean it.
3. **Lockout guard.** If a change would remove `verify_identity` from the
   login user's keys, the host is blocked. When you are replacing the key you
   log in with, point `verify_identity` at the new key (`sow` does this for
   you).
4. **Atomic writes with backup.** Each file is checked against the hash read
   during the scan (refuses if it changed meanwhile), backed up as
   `authorized_keys.keyreaper.<UTC timestamp>`, written to a temp file with the
   original owner and mode, `mv`ed into place, `restorecon`ed if SELinux is
   around. A journal is written locally after every file. A file that a
   `grant` creates has nothing to back up: it must still not exist, and
   undo removes it.
5. **Login test and auto-rollback.** `apply` first checks that ssh can use
   `verify_identity` without asking (in ssh-agent, or no passphrase) and
   refuses otherwise, since every host's login test would fail. The change
   is made through a ControlMaster session that stays open; afterwards
   keyreaper logs in on a *fresh* connection with `verify_identity` (and `sudo -n true` when
   `sudo: true`, `doas -n true` on `doas` hosts). If that fails, every file on the host is restored through
   the still-open session.
6. **FreeBSD `schg`/`uchg`** files block the host; keyreaper never clears
   flags.
7. **RouterOS** has no files: add first, log in, then remove (see
   [Targets](#targets)).

Scripts are piped to `sh -s`, so a csh/tcsh login shell (old FreeBSD root)
never parses them.

## Targets

keyreaper finds out what each host is; nothing to configure.

| Target | How |
| --- | --- |
| Linux (glibc, busybox) | POSIX `sh` script: `sshd -T` for `AuthorizedKeysFile`, `getent passwd` (or `/etc/passwd`), GNU or busybox `stat`, `sha256sum`. SELinux contexts restored with `restorecon`. |
| FreeBSD (and macOS) | same script: BSD `stat -f`, `sha256 -q` / `shasum`. csh/tcsh login shells never parse it (piped to `sh -s`). `schg`/`uchg` files block the host. |
| OpenWrt / dropbear | no OpenSSH `sshd`, but `dropbear` found: `~/.ssh/authorized_keys` of every user plus root's `/etc/dropbear/authorized_keys`. |
| MikroTik RouterOS | no shell and no files: keys live in `/user ssh-keys`. Detected when the `sh` script gets nowhere and RouterOS answers `:put`. List such hosts in `inventory.routeros` (globs) to skip the detour. |

RouterOS is different enough to know about:

* **What the device shows.** Recent RouterOS 7 (checked on 7.25.2) prints
  the key itself (`key=`, without its comment, which is in `info=`), its
  SHA256 fingerprint and its own warnings (`about=`, e.g. "key uses insecure
  RSA public exponent!", shown in `scan`/`plan` notes). Older 7.x may show
  only the fingerprint; rules match by fingerprint, so that is enough.
  RouterOS 6 reports neither: its keys show up in `plan` notes, and
  keyreaper refuses to remove one it cannot identify. Remove those by hand,
  or upgrade.
* **Key types.** New keys go in with `/user ssh-keys add key=` and, on older
  versions, by importing a file. ed25519 needs RouterOS 7 (a recent one;
  6.x is RSA/DSA only). If the device refuses the key, the host fails before
  anything is removed.
* **Apply order.** With no file to back up, the order does the safety work:
  add the new keys, log in with `verify_identity` on a fresh connection, and
  only then remove the old keys, then log in again. If either login fails,
  keyreaper removes what it added and puts back what it removed. It can put
  back only keys whose text it knows: from the device itself, or else from
  the registry (`registry.keys` with `key:`, `local`, GitHub/GitLab; `sow`
  registers your old key that way).
* **Passwords.** RouterOS refuses password login for a user who has keys.
  `plan` warns when a user would be left with no keys, which turns password
  login back on.
* `rollback <host>` does the same undo from the journal.
* Commands go as the ssh command line on connections of their own (RouterOS
  does not read stdin scripts); `sudo` and `doas` are ignored there.

## Releasing

Push a tag `vMAJOR.MINOR.PATCH`. The
[release workflow](.github/workflows/release.yml) runs the tests, builds the
binaries with `scripts/build-release.sh` (the version comes from the tag) and
publishes them with `checksums.txt` as a GitHub release. A tag with a suffix,
such as `v0.3.0-rc.1`, is published as a pre-release, which `keyreaper update`
skips.

## Not yet

Planned features are listed in [TODO.md](TODO.md).

* Host keys: only your own `known_hosts` is updated; the backups of old
  host keys in `/etc/ssh` are not pruned; dropbear and RouterOS host keys
  are not handled.
* Linux `chattr +i` is detected only when the write fails (then rolled back).
* RouterOS: reading keys, the `add key=` syntax and error messages are
  checked against a real 7.25.2; a full add/remove cycle only against a
  simulated device.
* Post-quantum *signature* keys: OpenSSH has PQ key exchange
  (`mlkem768x25519-sha256`) but no PQ user keys yet; `ssh-ed25519` is the
  target for now. Unknown future key types are already parsed generically.

## License

[MIT](LICENSE)

# keyreaper

*Reaps dead SSH keys, sows new ones.*

`keyreaper` walks your SSH servers, builds a map of every authorized key (who
it belongs to, where it lives), and then removes keys you no longer trust or
swaps them for new ones — with backups, a lockout guard and automatic
rollback.

Built for the 2026 RSA mess: get `ssh-rsa` (and `ssh-dss`) out of every
`authorized_keys` on the fleet without locking yourself out.

## Build

```sh
go build -o keyreaper ./cmd/keyreaper

# dependency-free build (config must then be JSON, and `sow` is unavailable):
go build -tags noyaml -o keyreaper ./cmd/keyreaper
```

On the operator's machine keyreaper needs the system `ssh` (and `ssh-keygen`
for `sow`). Remote hosts need nothing but POSIX `sh`, `awk`, `sed`, `stat`,
`cp`, `mv` — Linux and FreeBSD are both supported.

## Quick start: rotate your own `id_rsa`

```sh
keyreaper sow                                 # ~/.ssh/id_rsa -> new ~/.ssh/id_ed25519 + config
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
keyreaper scan                                # key map: fingerprint -> name, hosts, users, status
keyreaper whois SHA256:abc...                 # or a registry name, or a .pub file
keyreaper plan                                # per-host diff, nothing is written
keyreaper apply                               # asks you to type "reap"; --yes to skip
keyreaper rollback lb-01                      # undo the last apply on a host
```

Common flags: `-c FILE`, `--limit 'web-*,lb-*'`, `-j 16`, `--offline` (skip
GitHub/GitLab), `--local` (run against this machine, for testing).
`keyreaper help <command>` (or `<command> -h`) explains a command in full:
what it reads and changes, its flags, examples and exit codes.
`scan --json` prints the full key map for your own tooling.

## Files

| What | Where |
| --- | --- |
| config | `-c FILE`, else `$KEYREAPER_CONFIG`, else `./keyreaper.yaml` if it exists, else `~/.config/keyreaper/config.yml` (`$XDG_CONFIG_HOME` honoured) |
| config backup from `sow` | `config.yml.bak` next to the config |
| last scan | `~/.local/state/keyreaper/last-scan.json` (`$XDG_STATE_HOME`, `$KEYREAPER_STATE` honoured) |
| apply journals (for `rollback`) | `~/.local/state/keyreaper/journal/<host>/<timestamp>.json` |
| backups on the hosts | `authorized_keys.keyreaper.<UTC timestamp>` next to each changed file |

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

* the old keys go to `registry.keys` as `id_rsa@<hostname>`;
* a `replace` rule `sow@<hostname>` swaps them for the new key, keeping
  `from=`/`command=` options;
* `inventory.verify_identity` is pointed at the new key when keyreaper logs
  in with the old one (or with ssh defaults), so the lockout guard and login
  test check the key that will remain. If you log in with some other key
  (say a deploy key), it is left alone and `sow` tells you so.

Only hosts and users where the old key is authorized get the new one —
`replace` swaps in place, it does not spread keys around.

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
  `dsa`, `ecdsa`, …) with optional `max_bits` and `except`.
* **replace** removes any of `old` and inserts all of `new` at the same
  position, keeping the old line's options (`from=`, `command=`, …) unless
  `keep_options: false`. A new key that is already authorized in that file is
  not added twice.
* `replace` wins over `reap` for the same key.
* Keys that match no rule are **never** touched; unparseable lines are kept
  byte-for-byte; files with nothing to change are not rewritten.
* Unknown names in rules are errors — a typo must not silently match nothing.
  A `new` key that a `reap` rule would remove is a config error too.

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
   around. A journal is written locally after every file.
5. **Login test and auto-rollback.** The change is made through a
   ControlMaster session that stays open; afterwards keyreaper logs in on a
   *fresh* connection with `verify_identity` (and `sudo -n true` when
   `sudo: true`). If that fails, every file on the host is restored through
   the still-open session.
6. **FreeBSD `schg`/`uchg`** files block the host; keyreaper never clears
   flags.

Scripts are piped to `sh -s`, so a csh/tcsh login shell (old FreeBSD root)
never parses them.

## Not yet

* Host keys (`/etc/ssh/ssh_host_rsa_key`) and `known_hosts` rotation
  (OpenSSH's `UpdateHostKeys` can do the client side).
* Linux `chattr +i` is detected only when the write fails (then rolled back).
* Post-quantum *signature* keys: OpenSSH has PQ key exchange
  (`mlkem768x25519-sha256`) but no PQ user keys yet; `ssh-ed25519` is the
  target for now. Unknown future key types are already parsed generically.

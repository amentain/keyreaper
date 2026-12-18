# TODO

Planned work, not started yet. Known limitations of what already exists are
in the README under [Not yet](README.md#not-yet).

## Features

* **Last use of a key.** keyreaper "reaps dead keys", but nothing shows which
  ones are dead. sshd logs `Accepted publickey ... SHA256:…` to the journal
  (`journalctl`) or `auth.log`. If `scan` reads those lines, every key gets a
  "last login" column, and a rule like `reap: unused_days: 180` becomes
  possible.
* **Check mode for cron/CI.** `plan --json` (only `scan` has JSON today) and
  `keyreaper check`, which only exits non-zero when keys under a reap rule
  are still on the fleet or someone added an unknown key. This catches drift
  after the fleet has been cleaned.
* **Allowlist policy.** Keys without a rule are never touched, and that stays
  the default. For strict machines, an opt-in mode "keep only keys from the
  registry": reap every `?`, with a separate confirmation.

## Usability and operations

* **`rollback` for several hosts**: `--group`, `--limit`, `--all`, undoing the
  last apply. Today a bad run over 40 hosts is rolled back one host at a time.
* ~~**Pruning backups.** `authorized_keys.keyreaper.*` pile up on the hosts
  forever. `keyreaper prune --keep 3` or `--older 30d`.~~ Done: `keyreaper
  prune`.
* **Temporary access in `grant`**: `expires: 2027-01-31` through OpenSSH's
  `expiry-time=` option. RouterOS and dropbear hosts are blocked, the way a
  grant with options blocks RouterOS now.
* **`doas` instead of `sudo`** for non-root logins (FreeBSD/OpenBSD).
* **Host keys, what is left.** `keyreaper hostkeys` rotates them and keeps
  your own `known_hosts` in step. Not done: pruning the key backups it
  leaves in `/etc/ssh`, and a two-phase rotation that keeps the old key
  for a while so other clients learn the new one through `UpdateHostKeys`.

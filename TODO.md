# TODO

Planned work, not started yet. Known limitations of what already exists are
in the README under [Not yet](README.md#not-yet).

## Usability and operations

* ~~**`rollback` for several hosts**: `--group`, `--limit`, `--all`, undoing the
  last apply.~~ Done: `keyreaper rollback --all`.
* ~~**Pruning backups.** `authorized_keys.keyreaper.*` pile up on the hosts
  forever. `keyreaper prune --keep 3` or `--older 30d`.~~ Done: `keyreaper
  prune`.
* ~~**Temporary access in `grant`**: `expires: 2027-01-31` through OpenSSH's
  `expiry-time=` option. RouterOS and dropbear hosts are blocked, the way a
  grant with options blocks RouterOS now.~~ Done: `grant.expires`.
* ~~**`doas` instead of `sudo`** for non-root logins (FreeBSD/OpenBSD).~~
  Done: `inventory.doas`.
* **Host keys, what is left.** `keyreaper hostkeys` rotates them and keeps
  your own `known_hosts` in step. Not done: pruning the key backups it
  leaves in `/etc/ssh`, and a two-phase rotation that keeps the old key
  for a while so other clients learn the new one through `UpdateHostKeys`.

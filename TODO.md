# TODO

Planned work, not started yet. Known limitations of what already exists are
in the README under [Not yet](README.md#not-yet). Done items are removed;
the git history keeps them.

## Host keys

* **Pruning host key backups.** `keyreaper hostkeys` leaves
  `<file>.keyreaper.<timestamp>` copies of the old keys in `/etc/ssh`, with
  the old private keys in them, and nothing removes them yet.
* **Two-phase rotation.** Keep the old host key for a while, so that other
  clients learn the new one through OpenSSH's `UpdateHostKeys` before the
  old one goes.

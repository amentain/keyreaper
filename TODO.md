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

## Engineering

* **Release build in CI.** A workflow that runs on a version tag, builds the
  binaries (linux/darwin/freebsd) with the version taken from the tag
  (`0.1.0-dev` is hardcoded now) and publishes them with checksums as a
  GitHub release. CI already runs gofmt, vet and tests on pull requests and
  cross-compiles, but publishes nothing.
* **Updating from GitHub releases.** `keyreaper update` (name open): look up
  the latest release, download the binary for this OS/arch, verify its
  checksum and replace the running binary; `--check` only reports whether a
  newer version exists. Depends on the release build above.
* **Tests for packages that have none**: `registry`, `inventory`, `report`,
  `state`. First of all `ssh_config` parsing with `Include`, and parsing of
  GitHub/GitLab keys.

## Later

* **Host keys and `known_hosts` rotation** (`/etc/ssh/ssh_host_rsa_key`;
  OpenSSH's `UpdateHostKeys` can do the client side). A large feature of its
  own.

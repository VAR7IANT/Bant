# Security model

Bant is privileged software that edits SSH, Fail2ban and firewall state. This document lists the
invariants it enforces, how they are tested, and what it deliberately does not do.

## Invariants

1. **A rollback exists before any risky change.** `TxManager.begin` writes the transaction, a
   generated POSIX `rollback.sh` and a persistent systemd timer (`OnCalendar` + `Persistent=true`)
   *first*. If the timer cannot be armed and verified active, nothing is changed.
2. **Write-ahead recording.** Each file is backed up, and each undo command registered, *before* the
   corresponding forward action; the script is regenerated atomically on every step.
3. **Confirmation is evidence, not assertion.** `bant ssh cf` walks the process tree in `/proc` from
   its own process up to the *authenticated* `sshd` session it runs in, and requires that session's
   socket (kernel socket table) to be on the new port, to have started after the transaction began,
   and to come from a non-local peer. Environment variables (`SSH_CONNECTION`) are never trusted. For
   "password off" it additionally requires a matching `Accepted publickey` log entry for that session.
   It confirms only the single pending change and refuses expired or conflicting transactions. Where
   the current terminal cannot be verified (provider console, `su`, `tmux`), the explicit
   `--other-session` alternative accepts a separate session meeting the same requirements, but only
   after showing it and asking (Enter is "no"; non-interactive use needs `--yes`). The legacy
   `bant ssh confirm` keeps its 0.1.2 rule (any qualifying new session).
4. **Effective configuration is verified, not assumed.** After each change `sshd -T` (and
   `fail2ban-client -d`) is compared to the request. Because OpenSSH is first-value-wins, a shadowed
   directive is detected, the change reverted, and the offending `file:line` reported.
5. **Ownership before deletion.** Firewall rules are removed only if they are in Bant's registry and
   (nft/iptables) carry Bant's tag. Pre-existing rules are never claimed. No flush, no policy change,
   no Docker/proxy chain edits. Manual blocks live in Bant's own nftables table.
6. **Administrator files win.** Bant writes only `00-bant.conf`, `zz-bant-sshd.local`,
   `bant-sshd.conf`, an optional `ssh.socket` drop-in and `52bant-unattended-upgrades`. Fail2ban keys the administrator
   already set for `[sshd]` or `[DEFAULT]` are not overridden; differing values are reported
   (`bant fail2ban conflicts`), equal values are not. Taking such keys over (`--resolve adopt`) needs your
   confirmation, comments the lines out instead of deleting them, and is backed up and reversible. The only edit of an
   administrator file is commenting out an old `Port` line during a confirmed migration (backed up,
   recorded, reversible).
7. **No lockout by omission.** Refuses: password-off without a key login or with
   `AuthenticationMethods` requiring a password; root-off when root is the only admin;
   pubkey-off with passwords off; bans matching your own SSH session; uninstall that would change the
   listener, run while an SSH change is pending, or proceed without a backup; restore that would drop your
   session's port. Uninstall keeps every firewall allowance that is still needed (your SSH port above all) and
   makes it survive reboots on nftables/iptables; it restores its own changes if a post-check fails.
8. **No silent success.** Every mutation re-reads state (listening port, banner, jail status, rule
   presence). Failure -> rollback -> non-zero exit and a hint.
9. **Concurrency.** One exclusive `flock` on `/var/lib/bant/lock` for mutations; the rollback script
   honours it.
10. **Input hygiene.** All subprocesses are argv lists (`shell=False`); IPs/ports/durations/transaction
    ids are validated before use; files written by Bant refuse symlinks; writes are atomic
    (temp file + fsync + rename); state is `0600/0700`.
11. **Secrets.** The audit trail redacts private keys and values under sensitive keys; backups exclude
    host keys, `authorized_keys` and password databases.

## Self-update

`bant self-update` runs as root and installs code downloaded from the internet, so it is deliberately strict.

- **Where from:** only `https://` URLs on `github.com` / `githubusercontent.com` hosts, for the fixed repository
  `VAR7IANT/Bant`. Redirects are re-validated hop by hop. Size caps: 4 MiB API data, 30 MiB archive.
- **Authenticity checks**, in order of preference:
  1. the release asset `bant-<version>.tar.gz` verified against the release's `SHA256SUMS` asset (published automatically by
     `.github/workflows/release.yml`);
  2. otherwise GitHub's source archive of the release tag, accepted only if the commit id embedded in the archive equals the commit the
     tag resolves to through the GitHub API (annotated tags are dereferenced).
- **What this does *not* give you:** there are no cryptographic signatures yet. These checks catch corruption, truncated downloads and
  tag/archive mix-ups; they do not protect against a compromised GitHub account or release. If you need more assurance, install from a
  `git clone` and verify the commit yourself.
- **Safe extraction:** the archive is unpacked by Bant's own extractor into a root-only directory; absolute paths, `..`, symlinks, hard
  links, devices, more than one top-level directory, or implausible sizes abort the update. Permissions are normalised (no setuid).
- **Declared version must match:** the version in the archive's `bant/__init__.py` (read as text, not executed) must equal the release,
  and `install.sh` must pass `bash -n`.
- **Reversible:** configuration is backed up first, the running version is kept as `/opt/bant/lib.prev`, and the installed version and the
  new `bant` command are verified afterwards; any failure restores the previous program directory automatically.
  `bant self-update rollback` does the same on demand.
- **Never automatic:** the optional daily timer (`bant-update-check.timer`) only *checks* and records the result; it never installs.
  Disable it with `sudo bant self-update notify off` or `install.sh --no-update-check`. An update is refused while an SSH change is
  pending confirmation.

## Limits you should know about

- **Provider firewalls** cannot be seen from inside the server. The confirm step is the safeguard.
- **Bant is not an intrusion-detection system.** v0.1 relies on Fail2ban's detection; it does not
  watch processes, files or traffic. Absence of findings is not proof of security; the audit is a
  configuration review and deliberately has no score.
- **nftables/iptables persistence**: Bant re-applies *its own* rules at boot via
  `bant-firewall.service`. If another tool flushes the whole ruleset at runtime (`flush ruleset`),
  run `sudo bant repair`.
- **Cloud images** may regenerate `sshd_config.d` or ufw at boot; Bant re-verifies on the next
  `status`/`doctor` and `bant repair` re-applies its policy.
- Fail2ban detection for the systemd backend is verified by (a) the journal match returning sshd
  entries and (b) the filter parsing a synthetic failure line. A *live* end-to-end ban from a real
  failed login is part of the manual acceptance checklist (`TESTING.md`).
- Banning/blocking is per source address. Large botnets, IPv6 /64 rotation and CGNAT are out of scope.
- Root can always undo anything; Bant defends against mistakes, not against a hostile root.

## Reporting vulnerabilities

Open a private security advisory at https://github.com/VAR7IANT/Bant/security/advisories/new.


## SSH key management

The 0.2.0 candidate generates Ed25519/RSA 4096 using system OpenSSH randomness. It installs only the public key;
existing lines, including comments, unknown lines and authorized-key options, are preserved. Duplicate detection
uses the decoded key fingerprint, not the comment. Public material is validated with `ssh-keygen` before writes.

Private files use 0600 in a 0700, randomly named `/dev/shm` tmpfs directory. There is deliberately no persistent
disk fallback. The process disables core dumps before generating private material, and cleans temporary files on
normal completion, exceptions, Ctrl+C, SIGHUP and SIGTERM. SIGKILL, machine failure or compromised root can still
prevent cleanup or inspect memory. tmpfs can be swapped; deletion does not guarantee physical media erasure.
Use encrypted swap/no swap and avoid terminal recording/session logging. Public-key installation is additive;
if display fails after installation, an unusable public key may remain and can be removed after verifying a spare.

The private string exists briefly in process memory and goes directly to the interactive terminal stream, never
through Rich formatting, JSON or generic command results. Audit events contain usernames/fingerprints only.
Bant never uploads keys. A terminal recorder, root, ptrace, a compromised Python runtime or client remains outside
this protection boundary. Passphrases are read by ssh-keygen from the controlling terminal; there is no password
argument, environment variable or configuration option. Encrypted-mode generation refuses an empty passphrase.

Account paths/UID/GID come from passwd. Directory-descriptor traversal with O_NOFOLLOW rejects symlinks and
unsafe ownership; hard-linked and nonregular authorized files are refused. Atomic rename, fsync, Bant's global
lock, directory flock and a pre-replace content comparison protect cooperating writers and detect concurrent edits.
External editors must coordinate; arbitrary uncooperative writes after the final comparison cannot be made atomic
with a rename by another process. Administrators should avoid simultaneous manual edits. The final delete check
re-reads the selected file and requires a proven retained key in that file. `.ssh` is 0700 and files are 0600 with
the target UID/GID. Root-owned external key stores are deliberately not rewritten automatically.

The new key-only workflow additionally binds the transaction to the target user and key fingerprint. Evidence is
read from the system journal starting at the live sshd process start time and correlated with kernel socket and
process ancestry; a missing journal/fingerprint refuses the operation. It does not trust SSH_CONNECTION, client
environment variables or a typed assertion that login worked. A newly installed key must have a new session after
installation, followed by another new session after the authentication change. Existing older commands retain their
original confirmation rules. Authentication Match overrides are rejected by the new command rather than silently
leaving passwords enabled for some clients. Include and actual effective settings must pass native sshd -t/-T.

No generation/import operation disables passwords. The key-only change reuses the existing persistent transaction
backup/timer/rollback path and never changes firewall rules, Fail2ban, Docker or other services. New external-VPS
acceptance of this workflow, including actual persistent systemd timer expiry across disconnect/reboot, is still
required; local loopback authentication and fake-host rollback tests are not proof of that acceptance.

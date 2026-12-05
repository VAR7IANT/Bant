# Command reference

`bant` with no arguments opens the interactive menu on a terminal (read-only unless run as root) and
prints `bant status` otherwise. The menu has seven entries - **1 Security overview, 2 One-click protection,
3 SSH management, 4 Firewall & bans, 5 Maintenance & settings, 6 Language, 7 Safe uninstall** - and every
action in it calls the same code as the commands below.

**How the menu behaves.** Everything is printed in place, in the normal terminal output: no alternate screen,
no clearing, no full-screen redraw, so results and errors stay in the scrollback and can be copied. Every menu
uses the same prompt: type a number to open an entry; press **Enter** on an empty line to go back one level
(on the main menu: to exit Bant). An unknown answer is reported and asked again. In a prompt that needs a
value (a port, an IP, a duration ...) Enter cancels the action. Yes/no questions in the menu treat Enter as
**no** - risky actions (uninstall, turning password login off, firewall changes, ...) only run after an
explicit `y`. Ctrl+C / Ctrl+D cancel the current step without a traceback. Global options work before or after the command, and every
one of them may be left out (an omitted option simply has its default):

| Option | Meaning |
|---|---|
| `--json` | machine-readable output (errors become `{"error","message","hint"}`) |
| `--dry-run` | show what would change; nothing is modified |
| `-y`, `--yes` | assume "yes" for confirmations (required when stdin is not a terminal) |
| `--no-color` | plain output (also honoured: `NO_COLOR`, `TERM=dumb`, non-tty) |
| `--lang zh-CN\|zh-TW\|en` | interface language for this run (`BANT_LANG` does the same); `--json` output is always English |

Read-only commands work without root: `version status doctor audit logs ssh status fail2ban status
firewall status updates status backup --list`. Everything that changes the system requires root
and fails with exit code 3 *before* doing anything otherwise.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | operation failed (nothing changed, or a change was rolled back) |
| 2 | usage error (bad arguments, confirmation required in non-interactive mode) |
| 3 | root privileges required |
| 4 | invalid input (port, IP, duration, ...) |
| 5 | unsupported on this system |
| 6 | operation failed and the previous state was restored |
| 7 | another Bant operation holds the lock |
| 8 | `doctor` found failures / `audit --fail-on` threshold reached |
| 130 | cancelled (Ctrl+C) |

## Overview

| Command | Purpose |
|---|---|
| `bant version` | print version |
| `bant lang [zh-CN\|zh-TW\|en]` | choose the interface language: 简体中文 (`zh-CN`), 繁體中文 (`zh-TW`) or English (`en`). Without a code it shows a picker (on a terminal) or the current setting. Applies immediately; root saves it system-wide, others as a personal preference. The legacy code `zh` (Bant <= 0.1.2) means `zh-TW`. On first start the system locale decides (`zh_CN`/`zh_SG` -> zh-CN, `zh_TW`/`zh_HK` -> zh-TW), otherwise English |
| `bant status [--deep]` | SSH port/auth, Fail2ban, firewall, bans, findings; `--deep` adds update and log checks |
| `bant doctor` | deep diagnostics, separating *installed / running / verified / misconfigured / unavailable* |
| `bant audit [--fail-on SEV] [--quiet-info]` | findings with evidence, impact, recommendation, fixability |
| `bant logs [audit\|ssh\|fail2ban] [-n N] [--grep TEXT]` | Bant's audit trail, SSH or Fail2ban events (secrets redacted) |

## SSH

| Command | Purpose |
|---|---|
| `bant ssh` / `bant ssh status` | listeners, activation mode, effective auth settings, Match overrides, pending change |
| `bant ssh port` | show current port(s) |
| `sudo bant ssh port N\|random [--minutes N]` | start the safe migration to port N, or to a random free port (see INSTALL.md) |
| `sudo bant ssh cf` | **run inside the new connection** after a port or auth change: Bant finds the one pending change by itself (no ID or token to copy), proves on the server that *this* session is a new login through the new port (process tree + kernel socket table, not environment variables), then finalises: old listener and Fail2ban ports narrowed, rollback timer disarmed. Refuses when nothing is pending, when the deadline has passed, when several changes conflict, or when this session is the old one |
| `sudo bant ssh cf --other-session` | for a provider console (or `su`/`tmux`) where the current terminal cannot be verified: accepts a *separate* verified new session on the new port as proof, after showing it and asking (`--yes` for scripts) |
| `sudo bant ssh confirm` | legacy form (Bant <= 0.1.2), kept for scripts: accepts any verified new session as proof |
| `sudo bant ssh rollback` | undo a pending change now |
| `sudo bant ssh extend [MIN]` | push the rollback deadline out |
| `sudo bant ssh password on\|off` | password login. `off` needs a verified public-key login, a usable `AuthenticationMethods`, runs under rollback and needs a confirmed new key session |
| `bant ssh root` / `sudo bant ssh root yes\|key-only\|no\|forced-commands-only` | root login policy (shows whether root *password* login is possible) |
| `sudo bant ssh set max-auth-tries N` / `login-grace-time 60s` / `empty-passwords no` / `pubkey yes` | hardening options with range validation |

## Fail2ban

| Command | Purpose |
|---|---|
| `bant fail2ban [status]` | service, jail, ports, thresholds, ban counts and the verification checklist |
| `sudo bant fail2ban enable` / `disable` | install+configure / stop (protection OFF) |
| `bant fail2ban banned` | bans from Fail2ban and from Bant, with source and expiry |
| `sudo bant fail2ban ban IP [--permanent] [--duration 12h] [--reason TEXT] [--force]` | default: jail ban. `--permanent`/`--duration`: Bant block (nftables). Refuses addresses matching your SSH session unless `--force` |
| `sudo bant fail2ban unban IP` | remove from Fail2ban and from Bant blocks (never external rules) |
| `sudo bant fail2ban set maxretry\|findtime\|bantime VALUE` | tune the managed jail (validated, reverted on failure) |
| `bant fail2ban trusted` / `sudo ... trust IP` / `untrust IP` | never-ban list (feeds `ignoreip`) |
| `bant fail2ban conflicts [--resolve keep\|adopt] [--key K]` | administrator files that also set `[sshd]` options (e.g. `jail.d/99-sshd.local`): your value, Bant's value, the value in use and which file wins. Equal values are *duplicates* and not warned about. `keep` = you keep managing them (no file change, warning silenced until the file changes); `adopt` = backup, comment out your lines (never deleted), Bant's jail takes over with your numbers, test, reload, verify; any failure restores everything. `--dry-run` previews |

## Firewall and IP management

| Command | Purpose |
|---|---|
| `bant firewall [status]` | detected backend, manage/observe mode, Bant-owned rules, listening sockets |
| `sudo bant firewall allow PORT [--proto tcp\|udp]` | add a Bant-owned allowance (idempotent; pre-existing rules are never claimed) |
| `sudo bant firewall remove PORT [--proto ...]` | remove only Bant-owned allowances |
| `sudo bant firewall block IP/CIDR [--duration D] [--reason T]` | permanent/timed block in Bant's own `inet bant` table (needs `nft`) |
| `sudo bant firewall unblock IP` / `blocked` / `trusted` / `trust` / `untrust` | list and manage |

## Updating Bant itself (`self-update`)

Not to be confused with `bant updates`, which manages the *operating system's* security updates.

| Command | Purpose |
|---|---|
| `bant self-update` | check GitHub for a newer release; as root, offer to install it |
| `bant self-update check [--quiet]` | read-only check (works without root); `--quiet` prints only when an update exists or on failure |
| `sudo bant self-update apply [--version V] [--allow-downgrade]` | download, verify, install (`--dry-run` previews) |
| `sudo bant self-update rollback` | switch back to the previously installed version (run again to switch forward) |
| `bant self-update status` | installed version, channel, last check, whether the daily check is on |
| `sudo bant self-update notify on\|off` | the daily *check* timer (it never installs anything) |
| `sudo bant self-update channel auto\|stable\|prerelease` | `auto` = include pre-releases while Bant is below 1.0 |

How it stays safe is described in [SECURITY.md](SECURITY.md#self-update). The command is available from the first release that contains
it; installations older than that need one manual `git pull && sudo bash install.sh`.

## Maintenance

| Command | Purpose |
|---|---|
| `bant updates [status]` / `sudo bant updates enable\|disable` | unattended-upgrades through one Bant-owned apt drop-in; never enables automatic reboot |
| `sudo bant backup [--note T] [--list]` | checksummed snapshot of SSH, Fail2ban, Bant, ufw, nftables and apt settings (no host keys/secrets) |
| `sudo bant restore [ID\|latest] [--list]` | validated restore; snapshot first; undoes itself on failure |
| `sudo bant repair` | fix permissions, clean/re-arm timers, roll back overdue changes, re-apply policy |
| `sudo bant setup [--no-ssh-migration] [--no-fail2ban] [--ssh-port N\|random] [--dry-run]` | one-click protection; what the installer runs. Idempotent and resumable: finished steps report "already enabled", a failed step is reported with its reason and the other steps still run; `--dry-run` writes nothing. Default port: random free port (asks interactively; keeps an existing custom port; if none qualifies, it asks you for one instead of failing) |
| `sudo bant uninstall [--purge] [--remove-fail2ban-config] [--dry-run]` | safe uninstall: safety checks, preview, backup, then removal. Refused while an SSH change is pending. See [INSTALL.md](INSTALL.md#uninstall) |

Internal commands (`_tx-finish`, `_fw-apply` for systemd, `_setup-state` for the installer) are not part of the public interface.

Unexpected internal errors are never shown as a Python traceback: Bant prints a short message, and as root
writes the details to `/var/log/bant/debug.log` (`BANT_DEBUG=1` shows the traceback instead).

## Examples

```bash
sudo bant ssh port random --dry-run       # preview the plan
sudo bant ssh port 667                    # use your own port (any free port 1-65535)
bant status --json | jq .fail2ban.state
sudo bant fail2ban set bantime 1d
sudo bant firewall block 203.0.113.0/24 --duration 7d --reason "scanner"
bant audit --fail-on high; echo $?        # CI-style gate
```


## SSH keys

The `bant ssh key` menu and SSH management entry 4 share the following commands. Existing `bant ssh password`,
`root`, `set`, `cf`, `confirm`, port migrations and rollback commands retain their existing forms.

| Command | Behavior |
| --- | --- |
| `bant ssh key` | Seven-action interactive menu; Enter returns |
| `bant ssh key generate [--user USER] [--type ed25519\|rsa] [--bits 4096] [--comment TEXT] [--no-passphrase]` | Generate, verify, append the public key, display complete private key once, clean temporary files |
| `bant ssh key import [--user USER] [--file FILE]` | Import one OpenSSH public key; `--file -` reads stdin; no file prompts for a pasted key |
| `bant ssh key list [--user USER]` | Fingerprint, algorithm, comment and authorized file |
| `bant ssh key remove [--user USER] [FINGERPRINT]` | Show selection, require explicit interactive approval and a verified remaining-key login |
| `bant ssh key status [--user USER]` | Authorized keys, current-session fingerprint evidence and effective authentication settings |
| `bant ssh key-only [--user USER] [--allow-root-key-login]` | Verify the current installed-key session, change authentication with automatic ten-minute rollback |

All mutations support `--dry-run` without generating secrets or modifying files. Noninteractive generation is
refused. `--json` is available for list/status/import and previews; actual generation is never available in JSON,
and removal requires a human terminal confirmation even with `--yes`.

The default user comes from the current SSH process ancestry. From a console it is the real process UID, not
`$USER`/`$SUDO_USER`. Specify `--user` explicitly from a console if needed. Enter defaults to Ed25519; RSA is fixed
to 4096 bits. Comments default to Bant + hostname + date. Protection passphrases are typed into OpenSSH itself,
including a further prompt to verify the generated private key. An empty password in encrypted mode aborts.

For key-only login, first save the key locally and connect with it. Run `sudo bant ssh key-only` in that new
connection. The temporary policy sets PasswordAuthentication/KbdInteractiveAuthentication/PermitEmptyPasswords
to `no` and PubkeyAuthentication to `yes`. An explicit root allowance sets PermitRootLogin to `prohibit-password`.
Connect again with the same key and user after the change and run `sudo bant ssh cf`. Old connections, password
authentication, a different fingerprint/user, local loopback connections and expired transactions do not confirm it.
The existing `bant ssh rollback` aborts immediately.

Custom key files beneath the passwd home, multiple files, `%h`/`%u`/`%U` and Include files are inspected via
`sshd -T -C`. External stores, unsupported tokens and connection-dependent AuthorizedKeys Match settings require
manual management. Authentication Match overrides require manual review before the new key-only command can run.
Bant refuses deleting the last unrestricted key, and requires a live login using an unrestricted key retained in
the same file. Certificates/options-based or external authentication may need manual administration.

The private block is raw OpenSSH text with real newlines. Import it in a current Termius/FinalShell/Xshell/
MobaXterm/OpenSSH client. For old clients, convert a local copy with PuTTYgen. RSA PEM conversion is
`ssh-keygen -p -m PEM -f <local-key>`; Ed25519 has no old PEM equivalent. Never upload a key for conversion.

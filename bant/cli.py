"""Command-line interface. Every command calls the same core functions the TUI uses."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Callable, Sequence
from typing import Any

from bant import __version__, i18n
from bant.context import Context
from bant.core import (
    backups,
    bans,
    fail2ban,
    firewall,
    logs,
    migration,
    netinfo,
    ports,
    repair,
    security_audit,
    setup,
    ssh,
    sshkeys,
    status,
    uninstall,
    updater,
    updates,
)
from bant.core.rollback import TxManager
from bant.errors import (
    EX_ERROR,
    EX_OK,
    EX_UNHEALTHY,
    EX_USAGE,
    BantError,
    OperationFailed,
    UsageError,
    ValidationError,
)
from bant.i18n import tr
from bant.presenters import (
    fmt_ts,
    render_doctor,
    render_fail2ban,
    render_findings,
    render_firewall,
    render_logs,
    render_pending,
    render_port_started,
    render_setup,
    render_ssh,
    render_status,
    render_updates,
)
from bant.ui import UI, Abort, stream_shows_cjk
from bant.utils.validation import (
    parse_duration,
    parse_int_range,
    parse_ip,
    parse_onoff,
    parse_port,
    parse_proto,
)

Handler = Callable[[argparse.Namespace, Context, UI], int]


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class _Parser(argparse.ArgumentParser):
    """ArgumentParser whose help texts are translated into the active interface language."""

    def __init__(self, *args, **kwargs):
        want_help = kwargs.pop("add_help", True)
        super().__init__(*args, add_help=False, **kwargs)
        if want_help:
            self.add_argument("-h", "--help", action="help", default=argparse.SUPPRESS, help="show this help message and exit")

    def add_argument(self, *args, help=None, **kwargs):  # noqa: A002 - argparse's own parameter name
        return super().add_argument(*args, help=tr(help) if help else help, **kwargs)

    def add_argument_group(self, title=None, *args, **kwargs):
        return super().add_argument_group(tr(title) if title else title, *args, **kwargs)


def _lang_arg(value: str) -> str:
    code = i18n.normalize(value)
    if code is None:
        raise argparse.ArgumentTypeError(tr(f"unknown language '{value}'; choose zh-CN, zh-TW or en"))
    return code


def _common() -> argparse.ArgumentParser:
    p = _Parser(add_help=False)
    g = p.add_argument_group("global options")
    g.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="machine-readable JSON output")
    g.add_argument("--dry-run", action="store_true", default=argparse.SUPPRESS,
                   help="show what would change without changing anything")
    g.add_argument("-y", "--yes", action="store_true", default=argparse.SUPPRESS, help="assume yes for confirmations")
    g.add_argument("--no-color", action="store_true", default=argparse.SUPPRESS, help="disable colours")
    g.add_argument("--lang", type=_lang_arg, metavar="{zh-CN,zh-TW,en}", default=argparse.SUPPRESS,
                   help="interface language for this run (zh-CN, zh-TW, en)")
    return p


def build_parser() -> argparse.ArgumentParser:
    common = _common()
    parser = _Parser(
        prog="bant", parents=[common], formatter_class=argparse.RawDescriptionHelpFormatter,
        description=tr("Bant - lightweight Linux VPS security manager.") + "\n\n" + tr("Run `sudo bant` with no arguments for the interactive menu."),
        epilog=tr("Docs: https://github.com/VAR7IANT/Bant  |  Lost access? See docs/RECOVERY.md"),
    )
    parser.add_argument("--version", action="version", version=f"bant {__version__}", help="show program's version number and exit")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    def add(name: str, help_: str, handler: Handler, **kw: Any) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, parents=[common], help=tr(help_), description=tr(help_), **kw)
        sp.set_defaults(handler=handler)
        return sp

    add("version", "show the Bant version", cmd_version)
    p = add("lang", "show or choose the interface language (简体中文 / 繁體中文 / English)", cmd_lang)
    p.add_argument("code", nargs="?", type=_lang_arg, metavar="{zh-CN,zh-TW,en}", help="zh-CN, zh-TW or en (omit to choose from a list)")
    p = add("status", "security overview (read-only)", cmd_status)
    p.add_argument("--deep", action="store_true", help="include slower checks (update simulation, log scans)")
    add("doctor", "deep diagnostics: installed vs running vs verified", cmd_doctor)
    p = add("audit", "security audit with evidence and recommendations", cmd_audit)
    p.add_argument("--fail-on", choices=security_audit.SEVERITIES[:4], help="exit 8 if a finding of this severity or worse exists")
    p.add_argument("--quiet-info", action="store_true", help="hide informational findings")
    p = add("logs", "view Bant audit trail, SSH or Fail2ban logs", cmd_logs)
    p.add_argument("source", nargs="?", default="audit", choices=logs.SOURCES)
    p.add_argument("-n", "--lines", type=int, default=50)
    p.add_argument("--grep", help="case-insensitive filter")

    # ssh
    ssh_p = add("ssh", "SSH management (default: status)", cmd_ssh_status)
    ssub = ssh_p.add_subparsers(dest="ssh_cmd", metavar="<action>")

    def sadd(name: str, help_: str, handler: Handler) -> argparse.ArgumentParser:
        sp = ssub.add_parser(name, parents=[common], help=tr(help_), description=tr(help_))
        sp.set_defaults(handler=handler)
        return sp

    sadd("status", "show SSH state", cmd_ssh_status)
    sp = sadd("port", "show or change the SSH port (safe migration; 'random' picks a free random port)", cmd_ssh_port)
    sp.add_argument("port", nargs="?", help="TCP port (1-65535) or 'random'")
    sp.add_argument("--minutes", type=int, help="rollback window in minutes (default from config: 10)")
    sp = sadd("password", "turn SSH password login on or off", cmd_ssh_password)
    sp.add_argument("value", choices=["on", "off"])
    sp = sadd("root", "show or set the root login policy", cmd_ssh_root)
    sp.add_argument("value", nargs="?", choices=["yes", "key-only", "no", "forced-commands-only"])
    sp = sadd("set", "set a hardening option", cmd_ssh_set)
    sp.add_argument("option", choices=sorted(ssh.OPTION_SPECS))
    sp.add_argument("value")
    sp = sadd("cf", "confirm the pending SSH change from the NEW connection (verified on the server)", cmd_ssh_cf)
    sp.add_argument("--other-session", action="store_true",
                    help="for a provider console: accept a verified new session in another terminal as proof (asks first)")
    sadd("confirm", "legacy form of `bant ssh cf`: accepts any verified new session as proof", cmd_ssh_confirm)
    sadd("rollback", "undo a pending SSH change now", cmd_ssh_rollback)
    sp = sadd("extend", "extend the rollback deadline", cmd_ssh_extend)
    sp.add_argument("minutes", nargs="?", type=int, default=10)

    key_p = sadd("key", "SSH key management", cmd_ssh_key_menu)
    key_sub = key_p.add_subparsers(dest="key_cmd", metavar="<action>")
    for action, handler in (("generate", cmd_ssh_key_generate), ("import", cmd_ssh_key_import),
                            ("list", cmd_ssh_key_list), ("remove", cmd_ssh_key_remove), ("status", cmd_ssh_key_status)):
        kp = key_sub.add_parser(action, parents=[common], help=tr("SSH key management"))
        kp.set_defaults(handler=handler)
        kp.add_argument("--user")
        if action == "generate":
            kp.add_argument("--type", choices=["ed25519", "rsa"], dest="algorithm")
            kp.add_argument("--bits", type=int, default=4096)
            kp.add_argument("--comment")
            kp.add_argument("--no-passphrase", action="store_true")
        elif action == "import":
            kp.add_argument("--file", help="public key file, or - for stdin")
        elif action == "remove":
            kp.add_argument("fingerprint", nargs="?")
    kp = sadd("key-only", "Switch safely to key-only login", cmd_ssh_key_only)
    kp.add_argument("--user")
    kp.add_argument("--allow-root-key-login", action="store_true", default=None)

    # fail2ban
    f_p = add("fail2ban", "Fail2ban protection (default: status)", cmd_f2b_status)
    fsub = f_p.add_subparsers(dest="f2b_cmd", metavar="<action>")

    def fadd(name: str, help_: str, handler: Handler) -> argparse.ArgumentParser:
        sp = fsub.add_parser(name, parents=[common], help=tr(help_), description=tr(help_))
        sp.set_defaults(handler=handler)
        return sp

    fadd("status", "show Fail2ban and SSH jail state", cmd_f2b_status)
    fadd("enable", "install/configure Fail2ban and enable SSH protection", cmd_f2b_enable)
    fadd("disable", "stop and disable Fail2ban (protection OFF)", cmd_f2b_disable)
    fadd("banned", "list banned IPs (Fail2ban and Bant)", cmd_banned)
    sp = fadd("ban", "ban an IP", cmd_ban)
    sp.add_argument("ip")
    sp.add_argument("--permanent", action="store_true", help="permanent block (Bant-owned nftables table)")
    sp.add_argument("--duration", help="custom duration (e.g. 12h) - Bant-owned block")
    sp.add_argument("--reason", default="manual")
    sp.add_argument("--force", action="store_true", help="allow banning an address that may be you")
    sp = fadd("unban", "remove a ban", cmd_unban)
    sp.add_argument("ip")
    sp = fadd("set", "change maxretry / findtime / bantime", cmd_f2b_set)
    sp.add_argument("key", choices=["maxretry", "findtime", "bantime"])
    sp.add_argument("value")
    fadd("trusted", "list trusted (never banned) addresses", cmd_trusted)
    sp = fadd("trust", "add a trusted address", cmd_trust)
    sp.add_argument("ip")
    sp = fadd("conflicts", "compare administrator [sshd] settings with Bant's jail; optionally resolve them", cmd_f2b_conflicts)
    sp.add_argument("--resolve", choices=["keep", "adopt"], help="keep = the administrator keeps managing them; adopt = Bant takes over")
    sp.add_argument("--key", action="append", help="only this key (repeatable)")
    sp = fadd("untrust", "remove a trusted address", cmd_untrust)
    sp.add_argument("ip")

    # firewall
    w_p = add("firewall", "firewall status and Bant-managed rules (default: status)", cmd_fw_status)
    wsub = w_p.add_subparsers(dest="fw_cmd", metavar="<action>")

    def wadd(name: str, help_: str, handler: Handler) -> argparse.ArgumentParser:
        sp = wsub.add_parser(name, parents=[common], help=tr(help_), description=tr(help_))
        sp.set_defaults(handler=handler)
        return sp

    wadd("status", "show firewall backend, Bant rules and listening ports", cmd_fw_status)
    sp = wadd("allow", "allow a port (Bant-owned rule)", cmd_fw_allow)
    sp.add_argument("port")
    sp.add_argument("--proto", default="tcp", choices=["tcp", "udp"])
    sp = wadd("remove", "remove a Bant-owned port allowance", cmd_fw_remove)
    sp.add_argument("port")
    sp.add_argument("--proto", default="tcp", choices=["tcp", "udp"])
    sp = wadd("block", "block an IP/CIDR in Bant's own nftables table", cmd_ban)
    sp.add_argument("ip")
    sp.add_argument("--duration")
    sp.add_argument("--reason", default="manual")
    sp.add_argument("--force", action="store_true")
    sp.set_defaults(permanent=False, _from_fw=True)
    sp = wadd("unblock", "remove a Bant block", cmd_unban)
    sp.add_argument("ip")
    wadd("blocked", "list all bans (Fail2ban + Bant)", cmd_banned)
    wadd("trusted", "list trusted addresses", cmd_trusted)
    sp = wadd("trust", "add a trusted address", cmd_trust)
    sp.add_argument("ip")
    sp = wadd("untrust", "remove a trusted address", cmd_untrust)
    sp.add_argument("ip")

    # updates
    u_p = add("updates", "automatic security updates (default: status)", cmd_updates_status)
    usub = u_p.add_subparsers(dest="upd_cmd", metavar="<action>")
    for name, h, fn in (("status", "show update state", cmd_updates_status), ("enable", "enable automatic security updates", cmd_updates_enable),
                        ("disable", "remove Bant's update settings", cmd_updates_disable)):
        usub.add_parser(name, parents=[common], help=tr(h), description=tr(h)).set_defaults(handler=fn)

    p = add("backup", "back up Bant-relevant configuration", cmd_backup)
    p.add_argument("--note", default="manual")
    p.add_argument("--list", action="store_true", help="list existing backups")
    p = add("restore", "restore a configuration backup (default: latest)", cmd_restore)
    p.add_argument("backup_id", nargs="?", default="latest")
    p.add_argument("--list", action="store_true")
    add("repair", "reconcile Bant state, timers, Fail2ban policy and firewall registry", cmd_repair)
    p = add("setup", "first-run setup: baseline, Fail2ban, SSH migration (used by install.sh)", cmd_setup)
    p.add_argument("--no-ssh-migration", action="store_true")
    p.add_argument("--no-fail2ban", action="store_true")
    p.add_argument("--no-update-check", action="store_true", help="do not enable the daily check for new Bant releases")
    p.add_argument("--ssh-port", help="SSH port to use: a number, or 'random' (default: random free port, or keep an existing custom port)")
    p.add_argument("--minutes", type=int)
    su_p = add("self-update", "check for and install Bant updates (default: check, then offer to install)", cmd_selfupdate)
    su_p.add_argument("--quiet", action="store_true", help="print only when an update is available or something fails")
    susub = su_p.add_subparsers(dest="su_cmd", metavar="<action>")

    def suadd(name: str, help_: str, handler: Handler) -> argparse.ArgumentParser:
        sp = susub.add_parser(name, parents=[common], help=tr(help_), description=tr(help_))
        sp.set_defaults(handler=handler)
        return sp

    sp = suadd("check", "look for a newer release (read-only)", cmd_su_check)
    sp.add_argument("--quiet", action="store_true", help="print only when an update is available or something fails")
    sp = suadd("apply", "download, verify and install the newest (or a given) release", cmd_su_apply)
    sp.add_argument("--version", help="install this release instead of the newest, e.g. 0.2.0")
    sp.add_argument("--allow-downgrade", action="store_true", help="allow installing an older release")
    suadd("rollback", "switch back to the previously installed version", cmd_su_rollback)
    suadd("status", "installed version, channel, last check, daily check state", cmd_su_status)
    sp = suadd("notify", "turn the daily update CHECK (never an install) on or off", cmd_su_notify)
    sp.add_argument("value", choices=["on", "off"])
    sp = suadd("channel", "which releases count: auto, stable or prerelease", cmd_su_channel)
    sp.add_argument("value", choices=list(updater.CHANNELS))

    p = add("uninstall", "remove Bant safely (SSH port and Fail2ban settings are kept)", cmd_uninstall)
    p.add_argument("--purge", action="store_true", help="also delete backups, logs and configuration")
    p.add_argument("--remove-fail2ban-config", action="store_true")

    p = sub.add_parser("_tx-finish", parents=[common])
    p.add_argument("tx_id")
    p.add_argument("outcome")
    p.set_defaults(handler=cmd_tx_finish)
    sub.add_parser("_fw-apply", parents=[common]).set_defaults(handler=cmd_fw_apply)
    sub.add_parser("_setup-state", parents=[common]).set_defaults(handler=cmd_setup_state)
    return parser


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def emit(args: argparse.Namespace, ui: UI, data: Any, human: Callable[[], None] | None = None) -> None:
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2, default=_json_default), file=ui.stream)
    elif human:
        human()


def _plan_footer(ctx: Context, ui: UI) -> None:
    if ctx.dry_run:
        ui.text("")
        ui.warn("DRY RUN - nothing was changed. Actions that would run:")
        for line in ctx.planned:
            ui.bullet(line)


def _need_confirm(args: argparse.Namespace, ui: UI, question: str, default: bool = False) -> bool:
    if getattr(args, "yes", False) or getattr(args, "dry_run", False):
        return True
    if not sys.stdin.isatty():
        raise UsageError("Confirmation required but stdin is not a terminal.", hint="Re-run with --yes to proceed non-interactively.")
    return ui.confirm(question, default)


def _json_default(obj: Any) -> Any:
    if hasattr(obj, "__dataclass_fields__"):
        return {k: getattr(obj, k) for k in obj.__dataclass_fields__}
    return str(obj)


# ---------------------------------------------------------------------------
# Command handlers
# ---------------------------------------------------------------------------

def cmd_version(args, ctx, ui) -> int:
    if not getattr(args, "json", False):
        ui.logo()  # people at a terminal only; `bant version | cat` still prints exactly one line
    emit(args, ui, {"name": "bant", "version": __version__}, lambda: ui.text(f"bant {__version__}", raw=True))
    return EX_OK


def cmd_lang(args, ctx, ui) -> int:
    if args.code is None:
        interactive = sys.stdin.isatty() and not getattr(args, "json", False)
        if interactive and getattr(ui.stream, "isatty", lambda: False)():
            from bant.tui.menus import choose_language

            ui.menu_mode = True
            choose_language(ctx, ui)
            return EX_OK
        code, source = i18n.resolve(ctx)
        shown = code or i18n.locale_hint() or i18n.DEFAULT
        emit(args, ui, {"language": shown, "source": source, "available": list(i18n.LANGS)},
             lambda: ui.kv([("Language", f"{i18n.LANGS[shown]} ({shown})", "ok"), ("Chosen via", source, None)]))
        return EX_OK
    where = i18n.save(ctx, args.code)
    shown = i18n.apply(args.code, ui.stream)
    emit(args, ui, {"language": args.code, "saved": where},
         lambda: (ui.success(f"Language set to {i18n.LANGS[shown]}."),
                  ui.warn("This terminal does not look UTF-8, so Chinese would be garbled; showing English. "
                          "Use a UTF-8 terminal (e.g. LANG=C.UTF-8).") if shown != args.code else None))
    return EX_OK


def cmd_status(args, ctx, ui) -> int:
    data = status.collect(ctx, deep=args.deep)
    emit(args, ui, data, lambda: render_status(ui, data))
    return EX_OK


def cmd_doctor(args, ctx, ui) -> int:
    checks = status.doctor(ctx)
    emit(args, ui, [c.to_dict() for c in checks], lambda: render_doctor(ui, checks))
    return EX_UNHEALTHY if any(c.status == "fail" for c in checks) else EX_OK


def cmd_audit(args, ctx, ui) -> int:
    findings = security_audit.run(ctx)
    summary = security_audit.summarize(findings)
    emit(args, ui, {"summary": summary, "findings": [f.to_dict() for f in findings]},
         lambda: render_findings(ui, findings, summary, verbose=not args.quiet_info))
    if args.fail_on:
        limit = security_audit.SEVERITIES.index(args.fail_on)
        if any(security_audit.SEVERITIES.index(f.severity) <= limit for f in findings):
            return EX_UNHEALTHY
    return EX_OK


def cmd_logs(args, ctx, ui) -> int:
    if args.source == "audit":
        recs = ctx.audit_log.read(args.lines, args.grep)
        emit(args, ui, recs, lambda: render_logs(ui, recs))
    else:
        lines = logs.read_lines(ctx, args.source, args.lines, args.grep)
        emit(args, ui, lines, lambda: [ui.text(" " + ln, raw=True) for ln in lines] or ui.info("  (no entries)"))
    return EX_OK


def cmd_ssh_key_menu(args, ctx, ui):
    from bant.tui import keymenu

    if getattr(args, "json", False) or not ui.interactive:
        raise OperationFailed("Use ssh key list or ssh key status outside an interactive terminal.")
    keymenu.menu(ctx, ui)
    return EX_OK


def cmd_ssh_key_generate(args, ctx, ui):
    from bant.tui import keymenu

    if getattr(args, "json", False) and not ctx.dry_run:
        raise OperationFailed("Private key generation is unavailable in JSON mode.")
    result = keymenu.generate(ctx, ui, name=args.user, algorithm=args.algorithm, bits=args.bits,
                              comment=args.comment, encrypted=False if args.no_passphrase else None)
    if ctx.dry_run:
        emit(args, ui, result, lambda: ui.info('No key files changed.'))
    return EX_OK


def cmd_ssh_key_import(args, ctx, ui):
    public = None
    if args.file:
        try:
            if args.file == "-":
                public = sys.stdin.read(32769)
            else:
                with open(args.file) as f:
                    public = f.read(32769)
        except OSError:
            raise OperationFailed("Cannot read the public key file.") from None
    if public is None:
        public = ui.ask_required("Paste one OpenSSH public key")
    result = sshkeys.mutate(ctx, sshkeys.target_user(ctx, args.user), public=public.strip())
    emit(args, ui, result, lambda: ui.success('Public key installed (existing keys preserved).') if result.get('changed') else ui.info('No key files changed.'))
    return EX_OK


def cmd_ssh_key_list(args, ctx, ui):
    from bant.tui.keymenu import show_keys

    user = sshkeys.target_user(ctx, args.user)
    emit(args, ui, sshkeys.list_keys(ctx, user), lambda: show_keys(ctx, ui, user))
    return EX_OK


def cmd_ssh_key_remove(args, ctx, ui):
    from bant.tui import keymenu

    if not ui.interactive and not ctx.dry_run:
        raise OperationFailed("Key removal requires an interactive terminal.")
    if ctx.dry_run:
        result = sshkeys.mutate(ctx, sshkeys.target_user(ctx, args.user), fingerprint=args.fingerprint)
    else:
        if getattr(args, 'json', False):
            raise OperationFailed('Key removal requires an interactive terminal.')
        result = keymenu.remove_key(ctx, ui, args.user, args.fingerprint)
    emit(args, ui, result, lambda: ui.info('No key files changed.') if ctx.dry_run else None)
    return EX_OK


def cmd_ssh_key_status(args, ctx, ui):
    data = sshkeys.key_status(ctx, sshkeys.target_user(ctx, args.user))
    emit(args, ui, data, lambda: (ui.kv([('Login user', data['user'], None),
          ('Current session key', data['current_session_fingerprint'] or 'unknown', None)]),
          render_ssh(ui, ssh.status(ctx), migration.describe_pending(ctx))))
    return EX_OK


def cmd_ssh_key_only(args, ctx, ui):
    from bant.tui import keymenu

    if getattr(args, "json", False) or not ui.interactive:
        result = sshkeys.key_only(ctx, sshkeys.target_user(ctx, args.user), allow_root=bool(args.allow_root_key_login))
    else:
        result = keymenu.key_only(ctx, ui, args.user, args.allow_root_key_login)
    return _report_change(args, ctx, ui, result)


def cmd_ssh_status(args, ctx, ui) -> int:
    st = ssh.status(ctx)
    pend = migration.describe_pending(ctx)
    emit(args, ui, {"status": st, "pending": pend}, lambda: render_ssh(ui, st, pend))
    return EX_OK


def _print_port_plan(ui: UI, p: migration.PortPlan) -> None:
    ui.section(f"Plan: move SSH to TCP {p.target}")
    ui.kv([("Current port(s)", ", ".join(map(str, p.old_ports)), None), ("Activation", p.mode, None)])
    for s in p.steps:
        ui.bullet(s)
    for w in p.warnings:
        ui.text(f" ! {tr(w)}", "warn", raw=True)
    for b in p.blockers:
        ui.text(f" {ui.glyph('bad')} {tr(b)}", "bad", raw=True)


def cmd_ssh_port(args, ctx, ui) -> int:
    if args.port is None:
        st = ssh.status(ctx)
        configured = ctx.config.ssh_port or None
        emit(args, ui, {"ports": st.active_ports, "configured": st.config_ports, "bant_port": configured},
             lambda: ui.kv([("SSH port(s)", ", ".join(map(str, st.active_ports)), "ok"),
                            ("Bant-managed port", configured or "not chosen yet (random on first setup)", None)]))
        return EX_OK
    ctx.require_root("Moving the SSH port")
    port, source = ports.resolve_target(ctx, args.port)
    if source == "random" and not getattr(args, "json", False):
        ui.info(f"Random free port chosen: {port}")
    if args.minutes is not None:
        parse_int_range(args.minutes, 1, 1440, "--minutes")
    p = migration.plan(ctx, port)
    if not getattr(args, "json", False):
        _print_port_plan(ui, p)
    if p.blockers:
        raise OperationFailed("Cannot migrate: " + " ".join(p.blockers),
                              hint="Choose another port, or let Bant pick one: `sudo bant ssh port random`." if any("in use" in b for b in p.blockers) else None)
    if p.already_done:
        out = migration.begin(ctx, port)
        emit(args, ui, out, lambda: ui.success(f"SSH already uses TCP {port}; firewall and Fail2ban verified."))
        return EX_OK
    if not _need_confirm(args, ui, f"Start migration to TCP {port}? (old port stays open until you confirm)", True):
        ui.warn("Aborted.")
        return EX_ERROR
    if ctx.dry_run:
        ctx.planned += [f"open TCP {port} in firewall", "update Fail2ban policy", "arm persistent rollback timer",
                        f"configure sshd to listen on {sorted(set(p.old_ports + [port]))}"]
        emit(args, ui, {"dry_run": True, "port": port, "port_source": source, "planned": ctx.planned}, lambda: _plan_footer(ctx, ui))
        return EX_OK
    out = migration.begin(ctx, port, minutes=args.minutes)
    emit(args, ui, out, lambda: render_port_started(ui, out, migration.login_hint(ctx, port), ctx.clock()))
    return EX_OK


def _report_change(args, ctx, ui, result: dict[str, Any]) -> int:
    def human() -> None:
        if not result.get("changed"):
            ui.info(result["message"])
        else:
            ui.success(result["message"])
        for w in result.get("warnings", []):
            ui.warn(w)
        if result.get("pending"):
            ui.warn("This change is TEMPORARY until verified. Open a NEW SSH session using your key, then run: sudo bant ssh cf")
            render_pending(ui, migration.describe_pending(ctx))
        _plan_footer(ctx, ui)
    emit(args, ui, result, human)
    return EX_OK


def cmd_ssh_password(args, ctx, ui) -> int:
    enable = parse_onoff(args.value)
    ctx.require_root("Changing SSH password authentication")
    if not enable and not _need_confirm(args, ui, "Disable SSH password login? Key-based login must work."):
        return EX_ERROR
    return _report_change(args, ctx, ui, ssh.set_password_auth(ctx, enable))


def cmd_ssh_root(args, ctx, ui) -> int:
    if args.value is None:
        st = ssh.status(ctx)
        emit(args, ui, {"root_login": st.root_login, "label": st.root_label, "root_password_login": st.root_password_login},
             lambda: (ui.kv([("Root login", st.root_login, None), ("Meaning", st.root_label, None),
                             ("Root password login", "possible" if st.root_password_login else "not possible", None)]), ui.info(" " + st.root_detail)))
        return EX_OK
    ctx.require_root("Changing the root login policy")
    return _report_change(args, ctx, ui, ssh.set_option(ctx, "root-login", args.value))


def cmd_ssh_set(args, ctx, ui) -> int:
    ctx.require_root("Changing SSH settings")
    return _report_change(args, ctx, ui, ssh.set_option(ctx, args.option, args.value))


def cmd_ssh_cf(args, ctx, ui) -> int:
    """`bant ssh cf`: find the one pending change, prove THIS session is the new connection, then finalise."""
    ctx.require_root("Confirming an SSH change")
    if not args.other_session:
        return _confirmed(args, ui, migration.confirm(ctx, "current"))
    _tx, evidence = migration.check(ctx, "other")
    if not getattr(args, "json", False):
        ui.warn("This terminal is not used as proof. Bant found this separate new session instead:")
        ui.text(f"   {evidence}", raw=True)
    if not _need_confirm(args, ui, "Is that session yours, and does it work? Confirm the change with it", False):
        ui.warn("Cancelled. Nothing was changed; the automatic rollback stays armed.")
        return EX_ERROR
    return _confirmed(args, ui, migration.confirm(ctx, "other"))


def cmd_ssh_confirm(args, ctx, ui) -> int:
    return _confirmed(args, ui, migration.confirm(ctx, "any"))


def _confirmed(args, ui: UI, out: dict[str, Any]) -> int:
    def human() -> None:
        ui.success(f"Confirmed: {out['verified']}")
        if out.get("kind") == "ssh-port":
            ui.success(f"SSH now listens only on TCP {out['port']}; old listener(s) {out['removed_ports']} removed; rollback timer disarmed.")
        else:
            ui.success("Change is now permanent; rollback timer disarmed.")
        for n in out.get("notes", []):
            ui.info(" " + n)
    emit(args, ui, out, human)
    return EX_OK


def cmd_ssh_rollback(args, ctx, ui) -> int:
    if not _need_confirm(args, ui, "Roll back the pending SSH change now?", True):
        return EX_ERROR
    out = migration.abort(ctx)
    emit(args, ui, out, lambda: ui.success(f"Rolled back transaction {out['rolled_back']}; original configuration restored."))
    return EX_OK


def cmd_ssh_extend(args, ctx, ui) -> int:
    parse_int_range(args.minutes, 1, 1440, "minutes")
    out = migration.extend(ctx, args.minutes)
    emit(args, ui, out, lambda: ui.success(f"Rollback deadline extended by {args.minutes} minutes."))
    return EX_OK


def cmd_f2b_status(args, ctx, ui) -> int:
    ov = fail2ban.overview(ctx)
    emit(args, ui, ov, lambda: render_fail2ban(ui, ov))
    return EX_OK


def cmd_f2b_enable(args, ctx, ui) -> int:
    msg = fail2ban.set_enabled(ctx, True)
    emit(args, ui, {"message": msg}, lambda: (ui.success(msg), _plan_footer(ctx, ui)))
    return EX_OK


def cmd_f2b_disable(args, ctx, ui) -> int:
    ctx.require_root("Disabling Fail2ban")
    if not _need_confirm(args, ui, "Disable Fail2ban? SSH brute-force protection will be OFF."):
        return EX_ERROR
    msg = fail2ban.set_enabled(ctx, False)
    emit(args, ui, {"message": msg}, lambda: (ui.warn(msg), _plan_footer(ctx, ui)))
    return EX_OK


def _all_bans(ctx: Context) -> list[dict[str, Any]]:
    rows = [{"ip": b["ip"], "source": "fail2ban", "jail": b["jail"], "expires": b["expires"], "reason": "failed logins / manual"}
            for b in fail2ban.banned(ctx)] if fail2ban.installed(ctx)[0] else []
    for e in bans.active_entries(ctx):
        rows.append({"ip": e["ip"], "source": "bant", "jail": "-", "reason": e.get("reason", ""),
                     "expires": fmt_ts(e["expires"]) if e.get("expires") else "never"})
    return rows


def cmd_f2b_conflicts(args, ctx, ui) -> int:
    from bant.core import f2b_conflicts
    from bant.presenters import render_f2b_conflicts

    items = f2b_conflicts.analyze(ctx)
    if not args.resolve:
        data = {"items": items, "summary": f2b_conflicts.summary(items)}
        emit(args, ui, data, lambda: render_f2b_conflicts(ui, items, f2b_conflicts.adopt_plan(ctx, items)))
        return EX_OK
    ctx.require_root("Resolving Fail2ban configuration conflicts")
    if not args.json:
        render_f2b_conflicts(ui, items, f2b_conflicts.adopt_plan(ctx, items))
    if items and not _need_confirm(args, ui, "Let Bant take over these settings? (the administrator lines are commented out, after a backup)"
                                   if args.resolve == "adopt" else "Keep the administrator's settings and stop warning about them?", True):
        return EX_ERROR
    res = f2b_conflicts.resolve(ctx, args.resolve, keys=args.key)
    emit(args, ui, res, lambda: (ui.success(res["message"]) if "message" in res else None, _plan_footer(ctx, ui)))
    return EX_OK


def cmd_banned(args, ctx, ui) -> int:
    rows = _all_bans(ctx)

    def human() -> None:
        ui.heading("BANNED / BLOCKED IPS")
        ui.table(["IP", "Source", "Jail", "Expires", "Reason"], [[r["ip"], r["source"], r["jail"], r["expires"], r["reason"]] for r in rows])
        ui.info(" Fail2ban bans come from the jail; Bant blocks live in Bant's own nftables table. External firewall rules are not listed.")
    emit(args, ui, rows, human)
    return EX_OK


def cmd_ban(args, ctx, ui) -> int:
    ctx.require_root("Banning an IP address")
    permanent = getattr(args, "permanent", False)
    custom = args.duration
    ip = parse_ip(args.ip, allow_network=True, for_ban=True)
    risk = bans.ban_risk(ctx, ip)
    if risk:
        if not args.force:
            raise OperationFailed(f"Refusing to ban: {risk}", hint="If you are sure, repeat with --force (keep a provider-console session ready).")
        ui.warn(f"Forcing ban although {risk}")
    if permanent or custom or getattr(args, "_from_fw", False):
        dur = None if permanent or not custom else parse_duration(custom)
        entry = bans.block(ctx, ip, duration=dur, reason=args.reason)
        done = f"Blocked {ip} in Bant's nftables table permanently." if not dur else f"Blocked {ip} in Bant's nftables table for {custom}."
        emit(args, ui, entry, lambda: (ui.success(done), _plan_footer(ctx, ui)))
        return EX_OK
    if "/" in ip:
        raise ValidationError("Fail2ban bans take a single address; use --permanent or --duration for networks.")
    msg = fail2ban.ban(ctx, ip)
    emit(args, ui, {"message": msg}, lambda: (ui.success(msg), _plan_footer(ctx, ui)))
    return EX_OK


def cmd_unban(args, ctx, ui) -> int:
    ctx.require_root("Removing a ban")
    ip = parse_ip(args.ip, allow_network=True)
    msgs = []
    if "/" not in ip and fail2ban.installed(ctx)[0] and fail2ban.unban(ctx, ip):
        msgs.append(f"Unbanned {ip} in Fail2ban")
    if bans.unblock(ctx, ip):
        msgs.append(f"Removed Bant block for {ip}")
    if not msgs:
        raise OperationFailed(f"{ip} is not banned by Fail2ban or Bant.", hint="External firewall rules are never removed by Bant.")
    emit(args, ui, {"messages": msgs}, lambda: ([ui.success(m) for m in msgs], _plan_footer(ctx, ui)))
    return EX_OK


def cmd_f2b_set(args, ctx, ui) -> int:
    msg = fail2ban.set_option(ctx, args.key, args.value)
    emit(args, ui, {"message": msg}, lambda: (ui.success(msg), _plan_footer(ctx, ui)))
    return EX_OK


def cmd_trusted(args, ctx, ui) -> int:
    ips = bans.trusted(ctx)
    emit(args, ui, ips, lambda: (ui.heading("TRUSTED ADDRESSES"), [ui.bullet(i) for i in ips] or ui.info("  (none) - 127.0.0.1 and ::1 are always ignored by Fail2ban")))
    return EX_OK


def cmd_trust(args, ctx, ui) -> int:
    ip = parse_ip(args.ip, allow_network=True)
    if not _need_confirm(args, ui, f"Trust {ip}? It will never be banned by Fail2ban or Bant. Dynamic IPs may later belong to someone else."):
        return EX_ERROR
    ips = bans.trust_add(ctx, ip)
    fail2ban.sync_if_managed(ctx)
    emit(args, ui, ips, lambda: ui.success(f"Trusted: {', '.join(ips)}"))
    return EX_OK


def cmd_untrust(args, ctx, ui) -> int:
    ips = bans.trust_remove(ctx, parse_ip(args.ip, allow_network=True))
    fail2ban.sync_if_managed(ctx)
    emit(args, ui, ips, lambda: ui.success(f"Trusted: {', '.join(ips) or '(none)'}"))
    return EX_OK


def cmd_fw_status(args, ctx, ui) -> int:
    info = firewall.detect(ctx)
    rules = firewall.managed_summary(ctx)
    lst = netinfo.listeners(ctx)
    emit(args, ui, {"firewall": info.to_dict(), "bant_rules": rules,
                    "listeners": [lsn.__dict__ | {"scope": lsn.scope} for lsn in lst]}, lambda: render_firewall(ui, info, rules, lst))
    return EX_OK


def cmd_fw_allow(args, ctx, ui) -> int:
    port, proto = parse_port(args.port), parse_proto(args.proto)
    ctx.require_root("Changing firewall rules")
    with ctx.lock():
        res = firewall.allow_port(ctx, port, proto, purpose="manual")
        if not ctx.dry_run:
            firewall.commit_rules(ctx, res.rules)
            ctx.audit("firewall.allow", port=port, proto=proto, backend=res.backend, changed=res.changed)
    emit(args, ui, res.__dict__, lambda: (ui.success(res.message) if res.changed else ui.info(res.message), _plan_footer(ctx, ui)))
    return EX_OK


def cmd_fw_remove(args, ctx, ui) -> int:
    port, proto = parse_port(args.port), parse_proto(args.proto)
    ctx.require_root("Changing firewall rules")
    if int(port) in (ssh.status(ctx).active_ports) and not getattr(args, "yes", False):
        if not _need_confirm(args, ui, f"{port} is your SSH port. Removing its allowance may lock you out. Continue?"):
            return EX_ERROR
    with ctx.lock():
        out = firewall.remove_port(ctx, port, proto)
    emit(args, ui, out, lambda: [ui.success(o) for o in out])
    return EX_OK


def cmd_updates_status(args, ctx, ui) -> int:
    st = updates.status(ctx)
    emit(args, ui, updates.as_dict(st), lambda: render_updates(ui, st))
    return EX_OK


def cmd_updates_enable(args, ctx, ui) -> int:
    msg = updates.enable(ctx)
    emit(args, ui, {"message": msg}, lambda: (ui.success(msg), _plan_footer(ctx, ui)))
    return EX_OK


def cmd_updates_disable(args, ctx, ui) -> int:
    msg = updates.disable(ctx)
    emit(args, ui, {"message": msg}, lambda: (ui.success(msg), _plan_footer(ctx, ui)))
    return EX_OK


def cmd_backup(args, ctx, ui) -> int:
    if args.list:
        items = backups.list_backups(ctx)
        emit(args, ui, items, lambda: ui.table(["ID", "Created", "Files", "Note"], [[i["id"], fmt_ts(i["created"]), i["files"], i["note"]] for i in items]))
        return EX_OK
    res = backups.create(ctx, args.note)
    emit(args, ui, res, lambda: (ui.success(f"Backup {res['id']} created ({res.get('files', 0)} files) in {res.get('path', '')}"), _plan_footer(ctx, ui)))
    return EX_OK


def cmd_restore(args, ctx, ui) -> int:
    if args.list:
        return cmd_backup(argparse.Namespace(list=True, json=getattr(args, "json", False)), ctx, ui)
    if not _need_confirm(args, ui, f"Restore backup '{args.backup_id}'? A safety snapshot is taken first."):
        return EX_ERROR
    res = backups.restore(ctx, args.backup_id)
    emit(args, ui, res, lambda: (ui.success(f"Restored backup {res['id']}; changed {len(res.get('changed', []))} file(s). Safety snapshot: {res.get('safety_backup', '-')}"),
                                 _plan_footer(ctx, ui)))
    return EX_OK


def cmd_repair(args, ctx, ui) -> int:
    actions = repair.run(ctx)
    emit(args, ui, actions, lambda: ([ui.text(f" {ui.glyph('ok' if a['result'] == 'ok' else 'warn')} {tr(a['action'])}"
                                              + ("" if a["result"] == "ok" else f" - {tr(a['result'])}"),
                                              "ok" if a["result"] == "ok" else "warn", raw=True) for a in actions], _plan_footer(ctx, ui)))
    return EX_ERROR if any("FAILED" in a["result"] for a in actions) else EX_OK


def _ask_ssh_port(ctx: Context, ui: UI, *, enter_cancels: bool = False) -> int | None:
    """Interactive installs: show the random port Bant would use and let the user accept, change or reroll it.

    In the menus (enter_cancels=True) Enter cancels, like everywhere else there; the random port is accepted
    with 'y'. The installer keeps "Enter accepts the shown port", which its own screen explains.
    """
    try:
        candidate, source = ports.resolve_target(ctx, None)
    except ports.NoFreePort as exc:
        ui.section("SSH port")
        ui.warn(exc.message)
        ui.info(" Type the SSH port you want to use (for example 667).")
        while True:
            try:
                return parse_port(ui.ask_required("SSH port") if enter_cancels else ui.ask("SSH port"))
            except ValidationError as err:
                ui.error(err.message)
    if source not in ("random", "remembered"):
        return None  # already decided (configured, or an existing custom port is kept)
    ui.section("SSH port")
    ui.text(f" Bant will move SSH to a random free port: {candidate}")
    if ports.random_strategy(ctx, candidate) == "ephemeral":
        ui.warn(" This server's outgoing-connection port range covers every usual choice; this port was checked to be completely unused.")
    if enter_cancels:
        ui.info(" Type 'y' to accept, your own port number (e.g. 667), 'r' for another random port, or Enter to cancel.")
    else:
        ui.info(" Press Enter to accept, type your own port number, or 'r' for another random port.")
    ui.info(" Remember to allow that port in your VPS provider's firewall/security group, if it has one.")
    while True:
        answer = (ui.ask_required("SSH port") if enter_cancels else ui.ask("SSH port", str(candidate))).strip().lower()
        if enter_cancels and answer in ("y", "yes", "是", "好"):
            return candidate
        if answer in ("r", "random"):
            try:
                candidate = ports.pick_random(ctx, exclude=[candidate])
            except ports.NoFreePort as exc:
                ui.warn(exc.message)
                continue
            ui.text(f" New random port: {candidate}")
            continue
        try:
            return parse_port(answer)
        except ValidationError as exc:
            ui.error(exc.message)


def cmd_setup(args, ctx, ui) -> int:
    ctx.require_root("Setting up Bant")
    port: int | str | None = args.ssh_port
    if port is not None and str(port).strip().lower() != "random":
        port = parse_port(port)  # reject a malformed --ssh-port before anything changes
    migrate = not args.no_ssh_migration
    if port is None and migrate and sys.stdin.isatty() and not getattr(args, "yes", False) and not getattr(args, "json", False) \
            and not TxManager(ctx).pending():
        port = _ask_ssh_port(ctx, ui)
    report = setup.run(ctx, migrate=migrate, with_fail2ban=not args.no_fail2ban, port=port, minutes=args.minutes,
                       update_check=not args.no_update_check)
    emit(args, ui, report, lambda: render_setup(ui, report))
    return EX_OK if report["outcome"] in ("complete", "pending_confirmation") else EX_ERROR


def render_uninstall_preview(ui: UI, pre: dict[str, Any], inv: list[dict[str, str]]) -> None:
    ui.heading("UNINSTALL BANT")
    ui.section("Safety checks")
    for c in pre["checks"]:
        state = "ok" if c["ok"] else ("warn" if c["ok"] is None else "bad")
        ui.text(f" {ui.glyph(state)} {tr(c['check'])}: {tr(c['detail'])}", state, raw=True)
    ui.section("What will happen")
    ui.table(["Kind", "Item", "Action"], [[tr(i["kind"]), tr(i["item"], record=False), tr(i["action"])] for i in inv])
    for w in pre["warnings"]:
        ui.warn(w)
    for b in pre["blockers"]:
        ui.error(b)
    ui.info(" Bant will NOT revert SSH to port 22, remove the working listener, stop Fail2ban, or touch rules it did not create.")


def cmd_uninstall(args, ctx, ui) -> int:
    ctx.require_root("Uninstalling Bant")
    purge = args.purge
    if not purge and not args.json and not args.yes and not args.dry_run and sys.stdin.isatty():
        purge = ui.confirm("Also delete Bant's configuration, backups and logs (full removal)?", False)
    pre = uninstall.preflight(ctx)
    inv = uninstall.inventory(ctx, purge=purge, remove_f2b_config=args.remove_fail2ban_config, pre=pre)
    if not args.json:
        render_uninstall_preview(ui, pre, inv)
    if args.dry_run:
        data = {"dry_run": True, "plan": inv, "checks": pre["checks"], "warnings": pre["warnings"], "blockers": pre["blockers"]}
        ctx.planned += [f"{tr(i['action'])}: {tr(i['item'], record=False)}" for i in inv]
        emit(args, ui, data, lambda: _plan_footer(ctx, ui))
        return EX_OK if not pre["blockers"] else EX_ERROR
    if pre["blockers"]:
        raise OperationFailed("Uninstall refused: " + " ".join(pre["blockers"]),
                              hint="Nothing was changed. Resolve the item above and run the uninstall again.")
    if not _need_confirm(args, ui, "Proceed with uninstall?"):
        return EX_ERROR
    res = uninstall.run(ctx, purge=purge, remove_f2b_config=args.remove_fail2ban_config)
    emit(args, ui, res, lambda: render_uninstall_result(ui, res))
    return EX_OK


def render_uninstall_result(ui: UI, res: dict[str, Any]) -> None:
    ui.section("Result")
    for d in res["done"]:
        ui.success(d)
    for w in res["warnings"]:
        ui.warn(w)
    for k in res["kept"]:
        ui.info(f" kept: {k}")
    f = res["final"]
    ui.kv([("SSH port(s)", ", ".join(map(str, f["ssh_ports"])) or "-", "ok"),
           ("SSH configuration", "valid" if f["ssh_valid"] else ("not installed" if f["ssh_valid"] is None else "INVALID"),
            "ok" if f["ssh_valid"] is not False else "bad"),
           ("Fail2ban", f["fail2ban"], None)])
    ui.info(" " + f["note"])
    ui.info(" Keep your current session open and test a NEW login before you log out.")


def _print_update_info(ui: UI, info: dict[str, Any]) -> None:
    from bant.presenters import render_update_info

    render_update_info(ui, info)


def cmd_selfupdate(args, ctx, ui) -> int:
    if getattr(args, "su_cmd", None):  # a subcommand was given; argparse already routed it
        return EX_OK
    info = updater.check(ctx)
    if getattr(args, "quiet", False) and not info["available"]:
        return EX_OK
    emit(args, ui, info, lambda: _print_update_info(ui, info))
    if not info["available"] or getattr(args, "json", False):
        return EX_OK
    if not ctx.is_root:
        ui.info("Run with sudo to install it: sudo bant self-update")
        return EX_OK
    if not _need_confirm(args, ui, f"Install Bant {info['latest']} now?", True):
        return EX_ERROR
    return cmd_su_apply(argparse.Namespace(version=None, allow_downgrade=False, json=False, yes=True,
                                           dry_run=getattr(args, "dry_run", False)), ctx, ui)


def cmd_su_check(args, ctx, ui) -> int:
    info = updater.check(ctx)
    if getattr(args, "quiet", False) and not info["available"]:
        return EX_OK
    emit(args, ui, info, lambda: _print_update_info(ui, info))
    return EX_OK


def cmd_su_apply(args, ctx, ui) -> int:
    ctx.require_root("Updating Bant")
    if not args.version and not getattr(args, "dry_run", False):
        info = updater.check(ctx, save=False)
        if not info["available"]:
            emit(args, ui, {"updated": False, "current": info["current"]}, lambda: ui.success(f"Bant {info['current']} is up to date."))
            return EX_OK
        if not getattr(args, "json", False):
            _print_update_info(ui, info)
        if not _need_confirm(args, ui, f"Install Bant {info['latest']} now?", True):
            return EX_ERROR
    elif args.version and not _need_confirm(args, ui, f"Install Bant {args.version}?", True):
        return EX_ERROR
    res = updater.apply(ctx, args.version, allow_downgrade=args.allow_downgrade)

    def human() -> None:
        if res.get("dry_run"):
            ui.success(f"Would update to {res['target']}.")
            _plan_footer(ctx, ui)
        elif res["updated"]:
            ui.success(f"Updated Bant {res['previous']} -> {res['current']} ({res['verified']}).")
            ui.info(f"Configuration backup: {res['backup']}. Undo with: sudo bant self-update rollback")
            ui.warn("Start `bant` again to use the new version.")
        else:
            ui.success(res["message"])
    emit(args, ui, res, human)
    return EX_OK


def cmd_su_rollback(args, ctx, ui) -> int:
    if not _need_confirm(args, ui, "Switch back to the previous Bant version?", True):
        return EX_ERROR
    res = updater.rollback(ctx)
    emit(args, ui, res, lambda: ui.success(f"Bant is now {res['to']} (was {res['from']})."))
    return EX_OK


def cmd_su_status(args, ctx, ui) -> int:
    st = updater.status(ctx)
    from bant.presenters import render_selfupdate_status

    emit(args, ui, st, lambda: render_selfupdate_status(ui, st))
    return EX_OK


def cmd_su_notify(args, ctx, ui) -> int:
    msg = updater.set_notify(ctx, parse_onoff(args.value))
    emit(args, ui, {"message": msg}, lambda: ui.success(msg))
    return EX_OK


def cmd_su_channel(args, ctx, ui) -> int:
    msg = updater.set_channel(ctx, args.value)
    emit(args, ui, {"message": msg}, lambda: ui.success(msg))
    return EX_OK


def cmd_tx_finish(args, ctx, ui) -> int:
    TxManager(ctx).finish_external(args.tx_id, args.outcome)
    return EX_OK


def cmd_setup_state(args, ctx, ui) -> int:
    """For install.sh: complete | pending_confirmation | incomplete | never."""
    print(setup.initialized(ctx), file=ui.stream)
    return EX_OK


def cmd_fw_apply(args, ctx, ui) -> int:
    notes = firewall.reapply(ctx)
    n = bans.reapply_boot(ctx) if bans.available(ctx) else 0
    emit(args, ui, {"firewall": notes, "blocks": n}, lambda: [ui.text(x) for x in notes])
    return EX_OK


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _flag_value(argv: Sequence[str], flag: str) -> str | None:
    for i, a in enumerate(argv):
        if a == flag and i + 1 < len(argv):
            return argv[i + 1]
        if a.startswith(flag + "="):
            return a.split("=", 1)[1]
    return None


def _startup_language(argv: Sequence[str], ctx: Context, stream) -> str:
    """Decide the display language before the parser (and its --help text) is built."""
    if "--json" in argv:
        return "en"  # machine-readable output is always English
    try:
        code, _ = i18n.resolve(ctx, i18n.normalize(_flag_value(argv, "--lang") or ""))
    except BantError:
        code = None
    code = code or i18n.locale_hint() or i18n.DEFAULT
    return code if code == "en" or stream_shows_cjk(stream) else "en"


GLOBAL_DEFAULTS: dict[str, Any] = {"json": False, "dry_run": False, "yes": False, "no_color": False, "lang": None}


def normalize_args(args: argparse.Namespace) -> argparse.Namespace:
    """Give every global option a value.

    The global options are declared with default=SUPPRESS so that `bant --json status` and `bant status --json`
    both work (a subparser default would otherwise overwrite the top-level value). The price is that an option
    that was not given is *absent* from the namespace; this fills it in once, right after parsing.
    """
    for name, default in GLOBAL_DEFAULTS.items():
        if not hasattr(args, name):
            setattr(args, name, default)
    return args


def _debug_log(ctx: Context, exc: BaseException) -> str | None:
    """Keep the traceback for developers without showing it to the user. Returns the log path, if written."""
    import traceback

    text = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
    try:
        path = ctx.paths.log_dir / "debug.log"
        if not ctx.is_root or not path.parent.is_dir():
            return None
        with open(path, "a", encoding="utf-8") as fh:
            os.chmod(path, 0o600)
            fh.write(f"--- {time.strftime('%Y-%m-%d %H:%M:%S')} bant {__version__} argv={sys.argv[1:]!r}\n{text}\n")
        return str(path)
    except OSError:
        return None


def main(argv: Sequence[str] | None = None, ctx: Context | None = None, ui: UI | None = None) -> int:
    argv_list = list(argv) if argv is not None else sys.argv[1:]
    ctx = ctx or Context(interactive=sys.stdin.isatty())
    i18n.set_language(_startup_language(argv_list, ctx, ui.stream if ui else sys.stdout))
    parser = build_parser()
    if argv_list in (["-h"], ["--help"]):
        (ui or UI()).logo()  # interactive help gets the same banner as the menu; pipes get plain argparse text
    try:
        args = parser.parse_args(argv_list)
    except SystemExit as exc:  # argparse exits 0 for --help/--version, 2 for usage errors
        return int(exc.code or 0) if isinstance(exc.code, int) else EX_USAGE
    normalize_args(args)
    ui = ui or UI(color=False if args.no_color else None, assume_yes=args.yes)
    if getattr(args, "dry_run", False):
        ctx.dry_run = True
    if getattr(args, "yes", False):
        ctx.assume_yes = True
    try:
        handler = getattr(args, "handler", None)
        if handler is None:
            if args.command is None:
                if sys.stdin.isatty() and sys.stdout.isatty() and not getattr(args, "json", False):
                    from bant.tui.app import run_tui

                    return run_tui(ctx, ui)
                return cmd_status(argparse.Namespace(deep=False, json=getattr(args, "json", False)), ctx, ui)
            parser.parse_args([args.command, "--help"])
            return EX_USAGE
        return handler(args, ctx, ui)
    except BantError as exc:
        if getattr(args, "json", False):
            print(json.dumps(exc.to_dict(), indent=2), file=ui.stream)
        else:
            ui.error(exc.message)
            if exc.hint:
                ui.info(f"  hint: {exc.hint}")
        return exc.exit_code
    except Abort:
        ui.warn("Cancelled.")
        return 130
    except KeyboardInterrupt:
        ui.text("")
        ui.warn("Interrupted.")
        return 130
    except BrokenPipeError:
        return EX_OK
    except Exception as exc:  # noqa: BLE001
        if os.environ.get("BANT_DEBUG"):
            raise
        where = _debug_log(ctx, exc)
        ui.error(f"Unexpected internal error ({type(exc).__name__}). Nothing further was changed by this step.")
        if where:
            ui.info(f"  Details for developers were saved to {where}.")
        ui.info("  Check the server with `sudo bant doctor`. To see the full traceback, re-run with BANT_DEBUG=1.")
        return EX_ERROR


if __name__ == "__main__":
    sys.exit(main())

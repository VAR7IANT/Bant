"""In-place SSH key screens, shared by the CLI and SSH submenu."""
from __future__ import annotations

import datetime
import socket

from bant.core import netinfo, sshkeys
from bant.errors import OperationFailed
from bant.ui import Abort


def choose_user(ctx, ui, name=None):
    default = sshkeys.target_user(ctx).pw_name
    return sshkeys.target_user(ctx, name or ui.ask('Linux user', default))


def show_keys(ctx, ui, user):
    rows = sshkeys.list_keys(ctx, user)
    ui.table(['Fingerprint', 'Algorithm', 'Comment', 'File'],
             [[k['fingerprint'], k['algorithm'], k['comment'], k['path']] for k in rows])
    return rows


def generate(ctx, ui, *, name=None, algorithm=None, bits=4096, comment=None, encrypted=None):
    ctx.require_root('Generating SSH keys')
    if not ctx.dry_run and not ui.interactive:
        raise OperationFailed('Private keys may only be generated and displayed in an interactive terminal.')
    user = sshkeys.target_user(ctx, name) if name or ctx.dry_run else choose_user(ctx, ui)
    if algorithm is None:
        if ctx.dry_run:
            algorithm = 'ed25519'
        else:
            ui.menu([('1', 'Ed25519 (recommended)'), ('2', 'RSA 4096 (compatibility)')])
            pick = ui.ask('Key algorithm', '1')
            if pick not in ('1', '2'):
                raise Abort
            algorithm = 'rsa' if pick == '2' else 'ed25519'
    default = f'Bant-{socket.gethostname()}-{datetime.date.today().isoformat()}'
    if comment is None:
        comment = default if ctx.dry_run else ui.ask('Key comment', default)
    if not ctx.dry_run:
        ui.warn('A passphrase protects a stolen private key; an unencrypted key can be used by anyone who obtains it.')
        if encrypted is None:
            # Do not let --yes bypass this explicit choice.
            encrypted = ui.ask('Protect the private key with a passphrase? (Y/n)', 'y').lower() not in ('n', 'no', '否')
        ui.warn('Terminal recording and session logging can capture the private key. Stop recording before continuing.')
        if ui.ask('Display the private key once in this terminal? (y/N)').lower() not in ('y', 'yes', '是'):
            raise Abort
        if encrypted:
            ui.info('ssh-keygen will ask for the passphrase, confirmation, and verification; never pass it in arguments or environment variables.')

    def display(private, result):
        s = netinfo.current_session(ctx)
        ui.section('SSH key generated successfully')
        ui.kv([('Server', s.local_ip if s else socket.gethostname(), None),
               ('SSH port', s.local_port if s else ', '.join(map(str, sshkeys.effective(ctx, user).ports)), None),
               ('Login user', user.pw_name, None), ('Algorithm', algorithm, None),
               ('Public key installed', 'yes', 'ok'), ('Fingerprint', result['fingerprint'], None)])
        ui.text('Copy the entire private key below, including the BEGIN and END lines.')
        ui.stream.flush()
        # Never use Rich, JSON, wrapping, indentation, color or the audit logger here.
        ui.stream.write(private)
        ui.stream.flush()
        ui.text('Save the private key securely on your computer. It is shown once; the server keeps no private key copy.')
        ui.info('Temporary keys use tmpfs. Cleanup is not a guarantee of physical erasure; swap, core dumps and terminal recordings need separate protection.')
        ui.info('For old clients, convert a LOCAL copy with PuTTYgen. For RSA PEM: ssh-keygen -p -m PEM -f <local-key>. Ed25519 has no legacy PEM representation.')

    result = sshkeys.generate(ctx, user, algorithm=algorithm, bits=bits, comment=comment, encrypted=bool(encrypted), display=display)
    if not ctx.dry_run:
        ui.menu([('1', 'Begin safe switch to key-only login'), ('2', 'Keep password login for now')])
        if ui.ask('Key-only login choice', '2') == '1':
            ui.text('Save the key, open a NEW external SSH connection with it, then run: sudo bant ssh key-only')
            ui.text('After the temporary change, connect again with the key and run: sudo bant ssh cf')
    return result


def import_key(ctx, ui, name=None, public=None):
    user = sshkeys.target_user(ctx, name) if name else choose_user(ctx, ui)
    public = public if public is not None else ui.ask_required('Paste one OpenSSH public key')
    result = sshkeys.mutate(ctx, user, public=public)
    ui.success('Public key installed (existing keys preserved).') if result.get('changed') else ui.info('No key files changed.')
    return result


def remove_key(ctx, ui, name=None, fingerprint=None):
    user = sshkeys.target_user(ctx, name) if name else choose_user(ctx, ui)
    rows = show_keys(ctx, ui, user)
    fingerprint = fingerprint or ui.ask_required('Fingerprint to remove')
    selected = [k for k in rows if k['fingerprint'] == fingerprint]
    ui.table(['Fingerprint', 'Algorithm', 'Comment'], [[k['fingerprint'], k['algorithm'], k['comment']] for k in selected])
    if not ctx.dry_run and ui.ask('Remove this public key? (y/N)').lower() not in ('y', 'yes', '是'):
        raise Abort
    return sshkeys.mutate(ctx, user, fingerprint=fingerprint)


def key_only(ctx, ui, name=None, allow_root=None):
    user = sshkeys.target_user(ctx, name)
    if not ctx.dry_run:
        ui.warn('Save your private key locally and verify a NEW key login before disabling passwords.')
        if ui.ask('Have you saved the key and verified key login? (y/N)').lower() not in ('y', 'yes', '是'):
            raise Abort
        if user.pw_uid == 0 and allow_root is None:
            allow_root = ui.ask('Explicitly allow root login with a key? (y/N)').lower() in ('y', 'yes', '是')
    result = sshkeys.key_only(ctx, user, allow_root=bool(allow_root))
    ui.text('After the temporary change, connect again with the key and run: sudo bant ssh cf')
    return result


def menu(ctx, ui):
    from bant.tui.menus import ssh_view, submenu

    def listing(ctx, ui):
        show_keys(ctx, ui, choose_user(ctx, ui))

    def status(ctx, ui):
        user = choose_user(ctx, ui)
        data = sshkeys.key_status(ctx, user)
        ui.kv([('Login user', user.pw_name, None), ('Current session key', data['current_session_fingerprint'] or 'unknown', None)])
        show_keys(ctx, ui, user)

    submenu(ctx, ui, 'SSH KEY MANAGEMENT', [
        ('1', 'Generate and install an SSH key', generate),
        ('2', 'Import an existing SSH public key', import_key),
        ('3', 'List authorized public keys', listing),
        ('4', 'Remove a public key', remove_key),
        ('5', 'Check key login status', status),
        ('6', 'Switch safely to key-only login', key_only),
        ('7', 'View SSH authentication configuration', ssh_view),
    ])

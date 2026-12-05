"""OpenSSH key management. Private material never crosses the terminal output boundary.

Directory descriptors and O_NOFOLLOW anchor writes despite user-controlled home paths.
Only files beneath the real passwd home are managed; external key stores fail closed.
"""
from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import os
import pwd
import re
import resource
import secrets
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from bant.context import Context
from bant.core import netinfo, ssh, sshconf
from bant.errors import OperationFailed, ValidationError
from bant.utils.commands import SAFE_PATH

LIMIT = 2_000_000


@dataclass(frozen=True)
class Key:
    algorithm: str
    blob: str
    fingerprint: str
    comment: str
    restricted: bool = False


def parse_key(ctx: Context, line: str) -> Key:
    if len(line) > 32768 or any((ord(c) < 32 and c != '\t') or ord(c) == 127 for c in line):
        raise ValidationError('Invalid SSH public key.')
    try:
        parts = shlex.split(line, comments=False)
        index = next(i for i, p in enumerate(parts[:2]) if p.startswith(('ssh-', 'ecdsa-', 'sk-')))
        algorithm, blob = parts[index:index + 2]
        raw = base64.b64decode(blob, validate=True)
        n = int.from_bytes(raw[:4], 'big')
        if raw[4:4 + n].decode('ascii') != algorithm:
            raise ValueError
    except (ValueError, StopIteration, UnicodeError):
        raise ValidationError('Invalid SSH public key.') from None
    res = ctx.run(['ssh-keygen', '-l', '-E', 'sha256', '-f', '/dev/stdin'], input=f'{algorithm} {blob}\n')
    if not res.ok:
        raise ValidationError('Invalid SSH public key.')
    fp = 'SHA256:' + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip('=')
    return Key(algorithm, blob, fp, ' '.join(parts[index + 2:]), bool(index))


def target_user(ctx: Context, name: str | None = None):
    if name is None:
        session = netinfo.current_session(ctx)
        name = session.user if session else pwd.getpwuid(os.getuid()).pw_name
    if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]*[$]?', name):
        raise ValidationError('Invalid Linux user name.')
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        raise ValidationError('Linux user does not exist.') from None
    if not user.pw_dir.startswith('/') or '..' in Path(user.pw_dir).parts:
        raise OperationFailed('Unsafe user home directory.')
    return user


def effective(ctx: Context, user):
    s = netinfo.current_session(ctx)
    eff = sshconf.effective(ctx, user=user.pw_name, addr=s.remote_ip if s else None,
                            laddr=s.local_ip if s else None, lport=s.local_port if s else 22)
    if eff.source != 'sshd -T':
        raise OperationFailed('Authoritative sshd -T configuration is required for key management.')
    # A path selected by remote address/host/group can differ for future connections.
    if sshconf.match_overrides(sshconf.parse_config(ctx), keys=('authorizedkeysfile', 'authorizedkeyscommand')):
        raise OperationFailed('Connection-dependent AuthorizedKeys configuration requires manual management.')
    return eff


def key_paths(ctx: Context, user) -> list[Path]:
    eff = effective(ctx, user)
    home = Path(user.pw_dir)
    result = []
    for value in shlex.split(eff.one('authorizedkeysfile')):
        if value == 'none':
            continue
        value = value.replace('%%', '\x01').replace('%h', user.pw_dir).replace('%u', user.pw_name).replace('%U', str(user.pw_uid)).replace('\x01', '%')
        p = Path(value) if value.startswith('/') else home / value
        if '%' in value or '..' in p.parts or not p.is_relative_to(home) or p == home:
            raise OperationFailed('AuthorizedKeysFile outside the user home requires manual management.')
        result.append(ctx.paths.p(str(p)))
    if not result:
        raise OperationFailed('No manageable AuthorizedKeysFile is configured.')
    return list(dict.fromkeys(result))


@contextlib.contextmanager
def parent_fd(path: Path, user, *, create=False):
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parent.parts[1:]:
            try:
                new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, 0o700, dir_fd=fd)
                new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.fchown(new, user.pw_uid, user.pw_gid)
            os.close(fd)
            fd = new
            st = os.fstat(fd)
            # Sticky /tmp ancestors are usable for isolated tests, never for a user's home.
            sticky_tmp = part == 'tmp' and bool(st.st_mode & stat.S_ISVTX)
            if not sticky_tmp and (st.st_uid not in (0, user.pw_uid) or st.st_mode & 0o022):
                raise OperationFailed('Unsafe key directory ownership or permissions.')
        if create and path.parent.name == '.ssh':
            os.fchmod(fd, 0o700)
            os.fchown(fd, user.pw_uid, user.pw_gid)
        yield fd
    except FileNotFoundError:
        raise
    except OSError:
        raise OperationFailed('Cannot safely access authorized keys (symlink, permissions or path).') from None
    finally:
        os.close(fd)


def read_at(fd: int, name: str, user) -> bytes:
    try:
        keyfd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    except FileNotFoundError:
        return b''
    try:
        st = os.fstat(keyfd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid not in (0, user.pw_uid) or st.st_size > LIMIT:
            raise OperationFailed('Unsafe authorized keys file.')
        with os.fdopen(keyfd, 'rb', closefd=False) as f:
            data = f.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise OperationFailed('Unsafe authorized keys file.')
        return data
    finally:
        os.close(keyfd)


def entries(ctx: Context, data: bytes):
    for line in data.decode('utf-8', 'surrogateescape').splitlines(keepends=True):
        try:
            key = parse_key(ctx, line.rstrip('\r\n'))
        except ValidationError:
            key = None
        yield line, key


def list_keys(ctx: Context, user) -> list[dict]:
    out = []
    for path in key_paths(ctx, user):
        try:
            with parent_fd(path, user) as fd:
                data = read_at(fd, path.name, user)
        except FileNotFoundError:
            continue
        out.extend(dict(asdict(k), path=str(path)) for _, k in entries(ctx, data) if k)
    return out


def mutate(ctx: Context, user, *, public: str | None = None, fingerprint: str | None = None) -> dict:
    ctx.require_root('Managing SSH keys')
    key = parse_key(ctx, public) if public is not None else None
    paths = key_paths(ctx, user)
    if ctx.dry_run:
        return {'dry_run': True, 'user': user.pw_name, 'paths': [str(p) for p in paths], 'action': 'import' if key else 'remove'}
    with ctx.lock():
        existing = list_keys(ctx, user)
        if key and any(k['fingerprint'] == key.fingerprint for k in existing):
            return {'changed': False, 'fingerprint': key.fingerprint}
        if not key:
            matches = [k for k in existing if k['fingerprint'] == fingerprint]
            if not matches:
                raise ValidationError('SSH key fingerprint not found.')
            # Fail closed: even password availability is not proof of another usable login path.
            if not any(k['fingerprint'] != fingerprint and not k['restricted'] for k in existing):
                raise OperationFailed('Refusing to remove the last unrestricted SSH key.')
            retained = {k['fingerprint'] for k in existing if not k['restricted'] and k['fingerprint'] != fingerprint}
            if not any(s.user == user.pw_name and session_key(ctx, s) in retained for s in netinfo.ssh_sessions(ctx)):
                raise OperationFailed('Verify a live login with a remaining key before deleting this key.')
            if len({k['path'] for k in matches}) != 1:
                raise OperationFailed('Key occurs in multiple files; remove it manually.')
        path = paths[0] if key else Path(matches[0]['path'])
        with parent_fd(path, user, create=bool(key)) as fd:
            # Lock the directory inode: all Bant writers share it, without lock-file symlink races.
            fcntl.flock(fd, fcntl.LOCK_EX)
            before = read_at(fd, path.name, user)
            current = [k for _, k in entries(ctx, before) if k]
            if key and any(k.fingerprint == key.fingerprint for k in current):
                return {'changed': False, 'fingerprint': key.fingerprint}
            if not key:
                retained = {k.fingerprint for k in current if not k.restricted and k.fingerprint != fingerprint}
                if not any(s.user == user.pw_name and session_key(ctx, s) in retained for s in netinfo.ssh_sessions(ctx)):
                    raise OperationFailed('Verify a live login with a remaining key before deleting this key.')
            if key:
                data = before + (b'\n' if before and not before.endswith(b'\n') else b'') + public.strip().encode() + b'\n'
            else:
                data = ''.join(line for line, k in entries(ctx, before) if not k or k.fingerprint != fingerprint).encode('utf-8', 'surrogateescape')
            tmp = '.bant-public-' + secrets.token_hex(12)
            tempfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            try:
                with os.fdopen(tempfd, 'wb', closefd=False) as f:
                    f.write(data)
                    f.flush()
                    os.fsync(tempfd)
                os.fchown(tempfd, user.pw_uid, user.pw_gid)
                if read_at(fd, path.name, user) != before:
                    raise OperationFailed('Authorized keys changed concurrently; retry.')
                os.replace(tmp, path.name, src_dir_fd=fd, dst_dir_fd=fd)
                os.fsync(fd)
            finally:
                os.close(tempfd)
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp, dir_fd=fd)
        fp = key.fingerprint if key else fingerprint
        if key:
            ctx.state.update(lambda d: d.setdefault('ssh_keys', {}).update({user.pw_name: {'fingerprint': fp, 'created': ctx.clock()}}))
        elif ctx.state.get('ssh_keys', user.pw_name, default={}).get('fingerprint') == fp:
            # A removed latest-import marker must not force future logins to use a deleted key.
            ctx.state.update(lambda d: d.setdefault('ssh_keys', {}).pop(user.pw_name, None))
        ctx.audit('ssh.key.import' if key else 'ssh.key.remove', user=user.pw_name, fingerprint=fp)
        return {'changed': True, 'user': user.pw_name, 'fingerprint': fp}


def generate(ctx: Context, user, *, algorithm='ed25519', bits=4096, comment='', encrypted=True, display=None):
    ctx.require_root('Generating SSH keys')
    if algorithm not in ('ed25519', 'rsa') or algorithm == 'rsa' and bits != 4096:
        raise ValidationError('Choose Ed25519 or RSA 4096.')
    if len(comment) > 200 or any(ord(c) < 32 or ord(c) == 127 for c in comment):
        raise ValidationError('Invalid key comment.')
    if ctx.dry_run:
        return {'dry_run': True, 'algorithm': algorithm, 'paths': [str(p) for p in key_paths(ctx, user)]}
    if display is None or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise OperationFailed('Private keys may only be generated and displayed in an interactive terminal.')
    # Refuse disk fallback: do not leave private material on a persistent filesystem.
    mem = Path('/dev/shm')
    if not mem.is_dir() or not any(' /dev/shm tmpfs ' in line for line in Path('/proc/mounts').read_text().splitlines()):
        raise OperationFailed('A writable /dev/shm tmpfs is required for private key generation.')
    key_paths(ctx, user)  # fail before generating secrets
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        with secret_signals(), tempfile.TemporaryDirectory(prefix='bant-key-', dir=mem) as directory:
            os.chmod(directory, 0o700)
            path = Path(directory) / 'key'
            argv = ['ssh-keygen', '-q', '-t', algorithm, '-f', str(path), '-C', comment]
            if algorithm == 'rsa':
                argv += ['-b', '4096']
            if not encrypted:
                argv += ['-N', '']
            env = {'PATH': SAFE_PATH, 'LC_ALL': 'C'}
            # ssh-keygen itself reads passphrases from /dev/tty (never argv or environment).
            if subprocess.run(argv, env=env, stdout=subprocess.DEVNULL, check=False).returncode:
                raise OperationFailed('SSH key generation cancelled or failed.')
            os.chmod(path, 0o600)
            encoded = ''.join(path.read_text().splitlines()[1:-1])
            raw = base64.b64decode(encoded)
            offset = len(b'openssh-key-v1\x00')
            size = int.from_bytes(raw[offset:offset + 4], 'big')
            if encrypted and raw[offset + 4:offset + 4 + size] == b'none':
                raise OperationFailed('An empty passphrase was supplied; no public key was installed.')
            pub = path.with_suffix('.pub').read_text().strip()
            derived = subprocess.run(['ssh-keygen', '-y', '-f', str(path)], env=env, stdout=subprocess.PIPE, text=True, check=False)
            if not derived.returncode == 0 or parse_key(ctx, derived.stdout.strip()).blob != parse_key(ctx, pub).blob:
                raise OperationFailed('SSH private/public key verification failed.')
            result = mutate(ctx, user, public=pub)
            # Raw bytes go only to the terminal callback; never the generic result or audit runner.
            private = path.read_text()
            try:
                display(private, dict(result, algorithm=algorithm))
            finally:
                private = None
            return result
    except (OSError, subprocess.SubprocessError):
        raise OperationFailed('SSH key generation or terminal display failed; temporary keys were cleaned up.') from None


def session_key(ctx: Context, session) -> str | None:
    """Bind an OpenSSH Accepted fingerprint to a live kernel/process-tree session."""
    pattern = re.compile(r'Accepted publickey for (\S+) from (\S+) port (\d+) ssh2: .*?(SHA256:[A-Za-z0-9+/]+)(?:\s|$)')
    for m in reversed(list(pattern.finditer(ssh.accepted_login_text(ctx, since=session.started)))):
        if (m[1], m[2], int(m[3])) == (session.user, session.remote_ip, session.remote_port):
            return m[4]
    return None


def key_status(ctx: Context, user) -> dict:
    session = netinfo.current_session(ctx)
    return {'user': user.pw_name, 'keys': list_keys(ctx, user),
            'current_session_fingerprint': session_key(ctx, session) if session and session.user == user.pw_name else None,
            'authentication': effective(ctx, user).values,
            'installed_key': ctx.state.get('ssh_keys', user.pw_name)}


def key_only(ctx: Context, user, *, allow_root=False) -> dict:
    ctx.require_root('Changing SSH configuration')
    me = netinfo.current_session(ctx)
    marker = ctx.state.get('ssh_keys', user.pw_name, default={})
    fp = session_key(ctx, me) if me and me.user == user.pw_name else None
    installed = {k['fingerprint'] for k in list_keys(ctx, user) if not k['restricted']}
    if not me or me.remote_ip in netinfo.local_addresses(ctx) or not fp or fp not in installed:
        raise OperationFailed('Open a new external SSH session using the installed key, then retry from that session.')
    if marker and (fp != marker['fingerprint'] or me.started <= marker['created']):
        raise OperationFailed('Open a new external SSH session using the installed key, then retry from that session.')
    changes = {'PasswordAuthentication': 'no', 'KbdInteractiveAuthentication': 'no',
               'PubkeyAuthentication': 'yes', 'PermitEmptyPasswords': 'no'}
    if user.pw_uid == 0 and allow_root:
        changes['PermitRootLogin'] = 'prohibit-password'
    if sshconf.match_overrides(sshconf.parse_config(ctx), keys=tuple(k.lower() for k in changes)):
        raise OperationFailed('Authentication Match overrides require manual review before key-only login.')

    def verify():
        eff = effective(ctx, user)
        if eff.one('authenticationmethods', 'any') not in ('any', 'publickey'):
            raise OperationFailed('AuthenticationMethods is incompatible with key-only login.')
        if user.pw_uid == 0 and eff.one('permitrootlogin') not in ('yes', 'prohibit-password', 'without-password'):
            raise OperationFailed('Root key login is disabled; explicitly allow it or use another administrator.')
        if ssh._effective_matches(ctx, changes, eff):
            raise OperationFailed('The effective SSH authentication policy does not match the requested change.')
    # Existing rollback engine arms before writing and requires another fresh fingerprint-bound session.
    return ssh.change_options(ctx, changes, label='Key-only SSH login', verify_fn=verify,
                              require={'user': user.pw_name, 'fingerprint': fp}, rollback_minutes=10)


@contextlib.contextmanager
def secret_signals():
    """Unwind temporary-key cleanup on ordinary session termination (not SIGKILL)."""
    def stop(signum, frame):
        raise KeyboardInterrupt

    previous = {sig: signal.signal(sig, stop) for sig in (signal.SIGTERM, signal.SIGHUP)}
    try:
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)

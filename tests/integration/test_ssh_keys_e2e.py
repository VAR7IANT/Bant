"""Real loopback sshd/client and PTY generation; no live host SSH/service changes.

The daemon uses throwaway host configuration and a mapped passwd home in a private tree.
No claim of external-network, systemd-timer or multi-distribution VPS acceptance is made.
"""
from __future__ import annotations

import contextlib
import os
import pty
import pwd
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from bant.constants import Paths
from bant.context import Context
from bant.core import backups, sshconf, sshkeys

pytestmark = [pytest.mark.integration, pytest.mark.skipif(not shutil.which('sshd'), reason='sshd required')]
ROOT = Path(__file__).resolve().parents[2]


def keygen(path, algorithm='ed25519'):
    subprocess.run(['ssh-keygen', '-q', '-t', algorithm, '-N', '', '-f', str(path)], check=True)
    path.chmod(0o600)


def terminal(argv, replies=(), timeout=90):
    """Capture a real controlling tty without ever exposing its content in an assertion."""
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(ROOT)
        os.execv(argv[0], argv)
    content = b''
    cursor = 0
    search_from = 0
    deadline = time.monotonic() + timeout
    status = None
    try:
        while time.monotonic() < deadline:
            if select.select([fd], [], [], .1)[0]:
                try:
                    block = os.read(fd, 65536)
                except OSError:
                    _, status = os.waitpid(pid, 0)
                    break
                if not block:
                    _, status = os.waitpid(pid, 0)
                    break
                content += block
                if cursor < len(replies):
                    prompt, answer = replies[cursor]
                    if prompt in content[search_from:]:
                        os.write(fd, answer + b'\n')
                        cursor += 1
                        # Prompts may repeat; consume earlier text for matching only.
                        search_from = len(content)
                        replies = list(replies)
                        if cursor < len(replies) and replies[cursor][0] == prompt:
                            raise AssertionError('Use distinct prompt patterns')
            got, code = os.waitpid(pid, os.WNOHANG)
            if got:
                status = code
                break
        if status is None:
            got, code = os.waitpid(pid, os.WNOHANG)
            if got:
                status = code
        if status is None:
            raise AssertionError(f'PTY command timed out at reply {cursor}')
        return os.waitstatus_to_exitcode(status), content.replace(b'\r\n', b'\n').replace(b'\x00', b'')
    finally:
        with contextlib.suppress(ProcessLookupError, ChildProcessError):
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(fd)


@pytest.fixture
def server():
    # sshd StrictModes rejects /tmp ancestors. Select a private directory below a secure home/workspace.
    base = Path(pwd.getpwuid(0).pw_dir) if os.geteuid() == 0 else (Path('/workspace') if Path('/workspace').is_dir() else Path.home())
    with tempfile.TemporaryDirectory(prefix='bant-e2e-', dir=base) as directory:
        root = Path(directory)
        root.chmod(0o700)
        paths = Paths(root)
        paths.sshd_config_d.mkdir(parents=True)
        user = pwd.getpwuid(os.getuid())
        home = paths.p(user.pw_dir)
        home.mkdir(parents=True, mode=0o700)
        host = root / 'host'
        keygen(host)
        sock = socket.socket()
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        sock.close()
        paths.sshd_config.write_text(
            f'Include {paths.sshd_config_d}/*.conf\nHostKey {host}\nPidFile {root}/pid\n'
            f'Port {port}\nListenAddress 127.0.0.1\nAuthorizedKeysFile .ssh/authorized_keys\n'
            f'UsePAM {"yes" if os.geteuid() == 0 else "no"}\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\n'
            f'PubkeyAuthentication yes\nPermitRootLogin yes\nStrictModes {"yes" if Path("/").stat().st_uid == 0 else "no"}\nLogLevel VERBOSE\n'
        )
        ctx = Context(paths, euid=0, mirror_syslog=False)
        # The daemon's account comes from the actual OS; map only its authorized file to the isolated tree.
        log = open(root / 'sshd.log', 'w')
        proc = subprocess.Popen([shutil.which('sshd'), '-D', '-e', '-f', str(paths.sshd_config),
                                 '-o', f'AuthorizedKeysFile={home}/.ssh/authorized_keys'], stderr=log)
        try:
            for _ in range(60):
                if proc.poll() is not None:
                    raise AssertionError('Isolated sshd failed to start: ' + (root / 'sshd.log').read_text())
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.2):
                        break
                except OSError:
                    time.sleep(.05)
            yield ctx, user, port, proc, root
        finally:
            proc.terminate()
            proc.wait(timeout=10)
            log.close()


def ssh_command(user, port, key):
    return [shutil.which('ssh'), '-F', '/dev/null', '-i', str(key), '-p', str(port),
            '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={key.parent}/known_hosts',
            '-o', 'IdentitiesOnly=yes', '-o', 'PreferredAuthentications=publickey',
            '-o', 'ConnectTimeout=5', f'{user.pw_name}@127.0.0.1', 'printf BANT_REAL_SSH_OK']


@pytest.mark.parametrize('algorithm,encrypted', [('ed25519', False), ('rsa', False), ('ed25519', True), ('rsa', True)])
def test_generated_private_output_authenticates_real_sshd(server, algorithm, encrypted):
    ctx, user, port, proc, root = server
    before = set(Path('/dev/shm').glob('bant-key-*'))
    script = (
        'from pathlib import Path; from bant.context import Context; from bant.constants import Paths; '
        'from bant.tui.keymenu import generate; from bant.ui import UI; '
        f'ctx=Context(Paths(Path({str(root)!r})),euid=0,mirror_syslog=False); '
        f'generate(ctx,UI(force_plain=True),name={user.pw_name!r},algorithm={algorithm!r},'
        f'comment="Bant-E2E",encrypted={encrypted!r})'
    )
    replies = [(b'Display the private key once', b'y')]
    if encrypted:
        replies += [(b'Enter passphrase', b'bant-test-only'),
                    (b'Enter same passphrase again:', b'bant-test-only'),
                    (b'Enter passphrase', b'bant-test-only')]
    replies += [(b'Key-only login choice', b'2')]
    code, output = terminal([sys.executable, '-c', script], replies)
    diagnostic = '\n'.join(line for line in output.decode(errors='replace').splitlines()
                           if line.startswith(('bant.errors.', 'PermissionError:', 'FileNotFoundError:', 'ModuleNotFoundError:')))
    assert code == 0, 'Generation failed: ' + diagnostic
    match = re.search(rb'(?m)^-----BEGIN OPENSSH PRIVATE KEY-----\n(?:[A-Za-z0-9+/=]+\n)+-----END OPENSSH PRIVATE KEY-----\n', output)
    assert match is not None, 'Full raw OpenSSH private key block missing'
    assert set(Path('/dev/shm').glob('bant-key-*')) == before
    # Simulate a local client saving the displayed key: tmpfs only, always destroyed.
    with tempfile.TemporaryDirectory(prefix='bant-client-', dir='/dev/shm') as client_dir:
        key = Path(client_dir) / 'key'
        key.write_bytes(match[0])
        key.chmod(0o600)
        hostpub = (root / 'host.pub').read_text().split()
        (key.parent / 'known_hosts').write_text(f'[127.0.0.1]:{port} {hostpub[0]} {hostpub[1]}\n')
        derive = [shutil.which('ssh-keygen'), '-y', '-f', str(key)]
        if encrypted:
            rc, pub = terminal(derive, [(b'Enter passphrase', b'bant-test-only')])
            assert rc == 0
            pub = next(line for line in pub.decode().splitlines() if line.startswith(('ssh-', 'ecdsa-')))
        else:
            pub = subprocess.check_output(derive, text=True).strip()
        assert sshkeys.parse_key(ctx, pub).fingerprint == sshkeys.list_keys(ctx, user)[0]['fingerprint']
        command = ssh_command(user, port, key)
        if encrypted:
            rc, response = terminal(command, [(b'Enter passphrase for key', b'bant-test-only')])
        else:
            r = subprocess.run(command + [], capture_output=True, timeout=15)
            rc, response = r.returncode, r.stdout
        assert rc == 0 and b'BANT_REAL_SSH_OK' in response, (root / 'sshd.log').read_text()
        # Real syntax check, reload, effective password-off check and second login.
        ctx.paths.ssh_dropin.write_text('PasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nPermitEmptyPasswords no\n')
        assert sshconf.validate(ctx)[0]
        proc.send_signal(signal.SIGHUP)
        time.sleep(.2)
        eff = sshconf.effective(ctx, user=user.pw_name)
        assert not eff.flag('passwordauthentication') and not eff.flag('kbdinteractiveauthentication')
        if encrypted:
            rc, response = terminal(command, [(b'Enter passphrase for key', b'bant-test-only')])
        else:
            r = subprocess.run(command, capture_output=True, timeout=15)
            rc, response = r.returncode, r.stdout
        assert rc == 0 and b'BANT_REAL_SSH_OK' in response
        password = subprocess.run([shutil.which('ssh'), '-F', '/dev/null', '-p', str(port),
            '-o', 'StrictHostKeyChecking=yes', '-o', f'UserKnownHostsFile={key.parent}/known_hosts',
            '-o', 'BatchMode=yes', '-o', 'PreferredAuthentications=password', '-v',
            f'{user.pw_name}@127.0.0.1', 'true'], capture_output=True, timeout=15)
        assert password.returncode != 0
        assert b'Authentications that can continue: publickey' in password.stderr
        # Wrong private key is rejected by the real server.
        wrong = key.parent / 'wrong'
        keygen(wrong)
        wrong_cmd = ssh_command(user, port, wrong)
        denied = subprocess.run(wrong_cmd[:-1] + ['true'], capture_output=True, timeout=15)
        assert denied.returncode != 0
    assert backups.create(ctx, 'SSH key E2E')['files'] > 0
    for path in (ctx.paths.state_dir, ctx.paths.log_dir, ctx.paths.backup_dir):
        if path.exists():
            for f in path.rglob('*'):
                if f.is_file():
                    assert b'PRIVATE KEY' not in f.read_bytes()

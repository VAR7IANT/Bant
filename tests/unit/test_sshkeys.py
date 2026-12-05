"""Key-file attacks, dry-run guarantees and fingerprint-bound rollback confirmation."""
import io
import os
from types import SimpleNamespace

import pytest

from bant.cli import main
from bant.core import migration, netinfo, sshconf, sshkeys
from bant.core.rollback import TxManager
from bant.errors import OperationFailed, ValidationError
from bant.ui import UI
from bant.utils.commands import Runner


@pytest.fixture
def keys(host, ctx, monkeypatch):
    user = SimpleNamespace(pw_name='alice', pw_dir='/home/alice', pw_uid=os.getuid(), pw_gid=os.getgid())
    home = ctx.paths.p(user.pw_dir)
    home.mkdir(parents=True)
    home.chmod(0o700)
    run = ctx.run
    monkeypatch.setattr(ctx, 'run', lambda argv, **kw: Runner().run(argv, **kw) if argv[0] == 'ssh-keygen' else run(argv, **kw))
    cfg = ctx.paths.sshd_config
    cfg.write_text(cfg.read_text() + '\nAuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2\n')
    monkeypatch.setattr(sshkeys, 'target_user', lambda ctx, name=None: user)
    return user, home


@pytest.fixture
def pub(tmp_path):
    import subprocess
    key = tmp_path / 'fixture'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-f', str(key), '-N', ''], check=True)
    # Test fixtures are destroyed with pytest's temporary tree; never printed.
    public = key.with_suffix('.pub').read_text().strip()
    key.unlink()
    return public


def test_import_deduplicates_blob_preserves_comments_and_permissions(ctx, keys, pub):
    user, home = keys
    path = home / '.ssh/authorized_keys'
    path.parent.mkdir(mode=0o700)
    path.write_text('# existing administrator comment\ninvalid but preserved\n')
    assert sshkeys.mutate(ctx, user, public=pub)['changed']
    before = path.read_bytes()
    assert not sshkeys.mutate(ctx, user, public=' '.join(pub.split()[:2]) + ' another-comment')['changed']
    assert path.read_bytes() == before
    assert before.startswith(b'# existing administrator comment\ninvalid but preserved\n')
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700
    assert (path.stat().st_uid, path.stat().st_gid) == (user.pw_uid, user.pw_gid)
    assert len(sshkeys.list_keys(ctx, user)) == 1
    assert 'PRIVATE KEY' not in ctx.paths.audit_log.read_text()


@pytest.mark.parametrize('value', ['nope', 'ssh-ed25519 !!!!', 'ssh-rsa AAAA', 'ssh-ed25519 AAAA\nsecond', '\x1b[2J'])
def test_invalid_keys_rejected_without_files(ctx, keys, value):
    user, home = keys
    with pytest.raises(ValidationError):
        sshkeys.mutate(ctx, user, public=value)
    assert not (home / '.ssh').exists()


@pytest.mark.parametrize('component', ['.ssh', 'authorized_keys'])
def test_symlink_attack_refused(ctx, keys, pub, tmp_path, component):
    user, home = keys
    outside = tmp_path / 'outside'
    outside.mkdir()
    victim = outside / 'victim'
    victim.write_text('do not touch')
    if component == '.ssh':
        (home / '.ssh').symlink_to(outside, target_is_directory=True)
    else:
        (home / '.ssh').mkdir(mode=0o700)
        (home / '.ssh/authorized_keys').symlink_to(victim)
    with pytest.raises((OperationFailed, OSError)):
        sshkeys.mutate(ctx, user, public=pub)
    assert victim.read_text() == 'do not touch'


def test_hardlink_refused(ctx, keys, pub, tmp_path):
    user, home = keys
    (home / '.ssh').mkdir(mode=0o700)
    victim = tmp_path / 'victim'
    victim.write_text('original')
    os.link(victim, home / '.ssh/authorized_keys')
    with pytest.raises(OperationFailed):
        sshkeys.mutate(ctx, user, public=pub)
    assert victim.read_text() == 'original'


@pytest.mark.parametrize('value', ['../keys', '/etc/authorized_keys/%u', 'none', '.ssh/%x'])
def test_unsupported_key_paths_fail_closed(ctx, keys, value):
    user, _ = keys
    ctx.paths.sshd_config.write_text(f'AuthorizedKeysFile {value}\n')
    with pytest.raises(OperationFailed):
        sshkeys.key_paths(ctx, user)


def test_dry_run_never_creates_key_or_directory(ctx, keys, pub):
    user, home = keys
    ctx.dry_run = True
    assert sshkeys.generate(ctx, user)['dry_run']
    assert sshkeys.mutate(ctx, user, public=pub)['dry_run']
    assert not (home / '.ssh').exists()
    assert not ctx.paths.audit_log.exists()


def test_noninteractive_and_json_generation_refused(ctx, keys):
    user, home = keys
    with pytest.raises(OperationFailed, match='interactive'):
        sshkeys.generate(ctx, user, display=lambda *_: None)
    output = io.StringIO()
    assert main(['ssh', 'key', 'generate', '--json'], ctx=ctx, ui=UI(output)) != 0
    assert 'PRIVATE KEY' not in output.getvalue() and not (home / '.ssh').exists()


def test_last_key_and_unproven_retained_key_refused(ctx, keys, pub, tmp_path):
    user, _ = keys
    sshkeys.mutate(ctx, user, public=pub)
    fp = sshkeys.parse_key(ctx, pub).fingerprint
    with pytest.raises(OperationFailed, match='last'):
        sshkeys.mutate(ctx, user, fingerprint=fp)
    # A different public blob alone does not prove that its private key still works.
    import subprocess
    p = tmp_path / 'other'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-f', str(p), '-N', ''], check=True)
    sshkeys.mutate(ctx, user, public=p.with_suffix('.pub').read_text().strip())
    p.unlink()
    with pytest.raises(OperationFailed, match='remaining key'):
        sshkeys.mutate(ctx, user, fingerprint=fp)


def login(host, monkeypatch, fp, *, started=2500, port=40000, user='alice'):
    pid = host.add_ssh_session(user, 22, '203.0.113.7', port, started=started)
    host.accepted_log += f'Accepted publickey for {user} from 203.0.113.7 port {port} ssh2: ED25519 {fp}\n'
    monkeypatch.setattr(netinfo, 'self_pid', lambda: pid)
    return pid


def test_key_only_transaction_requires_fresh_same_user_same_key(host, ctx, keys, pub, monkeypatch):
    user, _ = keys
    fp = sshkeys.mutate(ctx, user, public=pub)['fingerprint']
    # Imported after the existing session: unsafe even if it has the same fingerprint.
    login(host, monkeypatch, fp, started=1500)
    with pytest.raises(OperationFailed, match='new external'):
        sshkeys.key_only(ctx, user)
    login(host, monkeypatch, fp, port=40001)
    ctx.clock = lambda: 2501.0
    result = sshkeys.key_only(ctx, user)
    assert result['pending']
    tx = TxManager(ctx).pending()[0]
    assert tx.deadline - tx.created == 600
    eff = sshconf.effective(ctx)
    assert not eff.flag('passwordauthentication') and not eff.flag('kbdinteractiveauthentication')
    assert eff.flag('pubkeyauthentication') and not eff.flag('permitemptypasswords')
    with pytest.raises(OperationFailed):
        migration.confirm(ctx, 'current')
    login(host, monkeypatch, 'SHA256:wrong', started=2600, port=40002)
    with pytest.raises(OperationFailed):
        migration.confirm(ctx, 'current')
    login(host, monkeypatch, fp, started=2700, port=40003)
    assert migration.confirm(ctx, 'current')['kind'] == 'ssh-auth'
    assert not TxManager(ctx).pending()


def test_key_only_rolls_back_and_match_override_refused(host, ctx, keys, pub, monkeypatch):
    user, _ = keys
    fp = sshkeys.mutate(ctx, user, public=pub)['fingerprint']
    login(host, monkeypatch, fp)
    ctx.paths.sshd_config.write_text(ctx.paths.sshd_config.read_text() + '\nMatch User alice\n PasswordAuthentication yes\n')
    with pytest.raises(OperationFailed, match='Match'):
        sshkeys.key_only(ctx, user)
    assert not TxManager(ctx).pending()
    ctx.paths.sshd_config.write_text(ctx.paths.sshd_config.read_text().split('Match User')[0])
    sshkeys.key_only(ctx, user)
    tx = TxManager(ctx).pending()[0]
    assert TxManager(ctx).rollback(tx, 'test deadline')
    assert sshconf.effective(ctx).flag('passwordauthentication')


def test_delete_retained_key_proven(host, ctx, keys, pub, monkeypatch):
    user, _ = keys
    fp = sshkeys.mutate(ctx, user, public=pub)['fingerprint']
    login(host, monkeypatch, fp)
    # A restricted duplicate must not grant general login privileges or count as a spare key.
    path = sshkeys.key_paths(ctx, user)[0]
    path.write_text(path.read_text() + 'restrict ' + pub + '\n')
    with pytest.raises(OperationFailed, match='last'):
        sshkeys.mutate(ctx, user, fingerprint=fp)


def test_delete_keeps_verified_spare_and_clears_removed_key_marker(host, ctx, keys, pub, monkeypatch, tmp_path):
    import subprocess

    user, home = keys
    retained = sshkeys.mutate(ctx, user, public=pub)['fingerprint']
    other = tmp_path / 'delete-fixture'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-f', str(other), '-N', ''], check=True)
    try:
        removed = sshkeys.mutate(ctx, user, public=other.with_suffix('.pub').read_text().strip())['fingerprint']
    finally:
        other.unlink()
    login(host, monkeypatch, retained)
    assert sshkeys.mutate(ctx, user, fingerprint=removed)['changed']
    assert [k['fingerprint'] for k in sshkeys.list_keys(ctx, user)] == [retained]
    assert pub in (home / '.ssh/authorized_keys').read_text()
    assert not ctx.state.get('ssh_keys', user.pw_name)
    # The retained, proven key remains usable for future key-only transitions.
    assert sshkeys.key_only(ctx, user)['pending']

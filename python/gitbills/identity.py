"""Self-sovereign secp256k1 Basis Schnorr agent identity (src/identity.js): storage (0700 dir, 0600 file, symlink
refusal), self-serve sandbox registration, signing and offline verification.
"""
from __future__ import annotations

import datetime
import errno
import json
import os
import re
import secrets
import stat
import sys

from .local import _is_link, _local_target, safe_read_file
from .preflight import DEFAULT_ORIGIN, clean_origin
from .remote import request_json
from .schnorr import derive_public_key, generate_secret_key, schnorr_sign, schnorr_verify
from .text import ascii_json, decode_utf8, display_text, fail, sha256_hex

IDENTITY_PROTOCOL = 'gitbills-id/1'
SIGNATURE_PROTOCOL = 'gitbills-sig/1'
DEFAULT_LOCAL_HANDLE = 'local-agent'
HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SECRET_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_SAFE_ID_RE = re.compile(r'^[A-Za-z0-9_.:-]{2,80}\Z', re.ASCII)
_SAFE_NET_RE = re.compile(r'^[A-Za-z0-9_.-]{2,64}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_WIN = sys.platform == 'win32'


def clean_handle(handle, label: str = '--handle') -> str:
    if not isinstance(handle, str) or not HANDLE_RE.match(handle):
        fail('invalid_field', '%s must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter' % label)
    return handle


def _refuse_link(path: str, label: str):
    try:
        st = os.lstat(path)
    except OSError as e:
        if e.errno in (errno.ENOENT, errno.ENOTDIR):
            return None
        fail('invalid_options', '%s cannot be inspected' % label)
    if _is_link(st):
        fail('invalid_options', '%s is a symbolic link or junction (refused)' % label)
    return st


def _check_no_link_between(top: str, target_path: str) -> None:
    if not top:
        return
    a = os.path.abspath(top)
    b = os.path.abspath(target_path)
    ca, cb = (a.lower(), b.lower()) if _WIN else (a, b)
    try:
        rel_check = os.path.relpath(cb, ca)
    except ValueError:
        return
    if not rel_check or rel_check in ('.', '..') or rel_check.startswith('..' + os.sep) or os.path.isabs(rel_check):
        return
    cur = a
    for seg in os.path.relpath(b, a).split(os.sep):
        if not seg or seg == '.':
            continue
        cur = os.path.join(cur, seg)
        _refuse_link(cur, 'identity path')


def resolve_identity_path(cwd=None, env=None, identity_file=None) -> str:
    cwd = os.getcwd() if cwd is None else cwd
    env = os.environ if env is None else env
    base_check = cwd
    if identity_file is not None:
        if not isinstance(identity_file, str) or not identity_file.strip():
            fail('usage', '--identity needs a file path')
        target = os.path.abspath(os.path.join(cwd, identity_file))
    elif isinstance(env.get('GITBILLS_HOME'), str) and env['GITBILLS_HOME'].strip():
        home_dir = os.path.abspath(os.path.join(cwd, env['GITBILLS_HOME'].strip()))
        _refuse_link(home_dir, 'identity directory')
        target = os.path.join(home_dir, 'identity.json')
    else:
        home = ((env.get('HOME') or '').strip()
                or (env.get('USERPROFILE') or '').strip()
                or os.path.expanduser('~'))
        base_check = os.path.abspath(home)
        target = os.path.join(base_check, '.gitbills', 'identity.json')
    if not _local_target(target):
        fail('invalid_options', 'refusing non-local identity path')
    _check_no_link_between(base_check, target)
    _refuse_link(os.path.dirname(target), 'identity directory')
    _refuse_link(target, 'identity file')
    return target


def public_identity_view(record: dict, identity_path: str) -> dict:
    pid = record.get('participant_id') if isinstance(record.get('participant_id'), str) and record.get('participant_id') else None
    net = record.get('network') if isinstance(record.get('network'), str) and record.get('network') else None
    reg = (record.get('registered_origin')
           if isinstance(record.get('registered_origin'), str) and record.get('registered_origin') else None)
    return {
        'protocol': IDENTITY_PROTOCOL,
        'path': identity_path,
        'handle': record['handle'],
        'pubkey': record['pubkey'],
        'fingerprint': sha256_hex(record['pubkey'])[:16],
        'created_at': record['created_at'],
        'registered': bool(pid),
        'participant_id': pid,
        'network': net,
        'registered_origin': reg,
    }


def _ensure_identity_dir(directory: str) -> None:
    st = _refuse_link(directory, 'identity directory')
    if st is None:
        _refuse_link(os.path.dirname(directory), 'identity parent directory')
        os.makedirs(directory, mode=0o700, exist_ok=True)
    elif not stat.S_ISDIR(st.st_mode):
        fail('invalid_options', 'identity parent path is not a directory')
    after = _refuse_link(directory, 'identity directory')
    if after is None or not stat.S_ISDIR(after.st_mode):
        fail('invalid_options', 'identity directory could not be created')
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass


def _write_identity_record(identity_path: str, record: dict, force: bool = False) -> None:
    directory = os.path.dirname(identity_path)
    _ensure_identity_dir(directory)
    existing = _refuse_link(identity_path, 'identity file')
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        fail('invalid_options', 'identity path is not a regular file')
    if existing is not None and not force:
        fail('identity_exists', 'identity already exists at %s (pass --force to overwrite it)' % display_text(identity_path, 300))
    payload = (ascii_json(record) + '\n').encode('utf-8')
    excl_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_BINARY', 0)
    if not force:
        try:
            fd = os.open(identity_path, excl_flags, 0o600)
        except OSError as e:
            if e.errno == errno.EEXIST:
                fail('identity_exists', 'identity already exists at %s (pass --force to overwrite it)' % display_text(identity_path, 300))
            fail('identity_write_failed', 'could not write identity file')
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        try:
            os.chmod(identity_path, 0o600)
        except OSError:
            pass
        return
    tmp_path = os.path.join(directory, '.identity.%s.tmp' % secrets.token_hex(8))
    try:
        fd = os.open(tmp_path, excl_flags, 0o600)
    except OSError:
        fail('identity_write_failed', 'could not create temporary identity file')
    try:
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
        target_st = _refuse_link(identity_path, 'identity file')
        if target_st is not None and not stat.S_ISREG(target_st.st_mode):
            fail('invalid_options', 'identity path is not a regular file')
        os.replace(tmp_path, identity_path)
        try:
            os.chmod(identity_path, 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def load_identity(cwd=None, env=None, identity_file=None) -> dict:
    identity_path = resolve_identity_path(cwd, env, identity_file)
    r = safe_read_file(identity_path, 65_536)
    if r.get('error') == 'symlink':
        fail('invalid_options', 'identity path is a symbolic link or junction (refused)')
    if r.get('error') == 'missing':
        fail('identity_missing', 'no identity found at %s; run gitbills id init --handle <handle>' % display_text(identity_path, 300))
    if 'error' in r:
        fail('identity_corrupt', 'identity file cannot be read (%s)' % r['error'])
    try:
        parsed = json.loads(decode_utf8(r['bytes']))
    except (ValueError, RecursionError):
        fail('identity_corrupt', 'identity file is not valid JSON')
    if not isinstance(parsed, dict) or parsed.get('protocol') != IDENTITY_PROTOCOL:
        fail('identity_corrupt', 'identity file must have protocol %s' % IDENTITY_PROTOCOL)
    handle = parsed.get('handle')
    if not isinstance(handle, str) or not HANDLE_RE.match(handle):
        fail('identity_corrupt', 'identity file holds an invalid handle')
    sk = parsed.get('secret_key')
    if not isinstance(sk, str) or not _SECRET_RE.match(sk):
        fail('identity_corrupt', 'identity file holds an invalid secret_key')
    pk = parsed.get('pubkey')
    if not isinstance(pk, str) or not _PUBKEY_RE.match(pk):
        fail('identity_corrupt', 'identity file holds an invalid pubkey')
    if derive_public_key(sk) != pk:
        fail('identity_corrupt', 'identity pubkey does not match secret_key')
    created_raw = parsed.get('created_at')
    created_at = created_raw if isinstance(created_raw, str) and _ISO_UTC_RE.match(created_raw) else '1970-01-01T00:00:00.000Z'
    pid_raw = parsed.get('participant_id')
    if pid_raw is None:
        pid = None
    elif isinstance(pid_raw, str) and _SAFE_ID_RE.match(pid_raw):
        pid = pid_raw
    else:
        fail('identity_corrupt', 'identity file holds an invalid participant_id')
    net_raw = parsed.get('network')
    if net_raw is None:
        net = None
    elif isinstance(net_raw, str) and _SAFE_NET_RE.match(net_raw):
        net = net_raw
    else:
        fail('identity_corrupt', 'identity file holds an invalid network')
    reg_raw = parsed.get('registered_origin')
    reg = clean_origin(reg_raw) if isinstance(reg_raw, str) else None
    return {
        'path': identity_path,
        'record': {
            'protocol': IDENTITY_PROTOCOL,
            'handle': handle,
            'pubkey': pk,
            'secret_key': sk,
            'created_at': created_at,
            'participant_id': pid,
            'network': net,
            'registered_origin': reg,
        },
    }


def enroll_statement(network: str, participant_id: str, pubkey: str, enrollment_code: str) -> str:
    return '\n'.join(['valun-pilot/enroll/1', network, participant_id, pubkey, sha256_hex(enrollment_code)])


def _now_iso() -> str:
    dt = datetime.datetime.now(datetime.timezone.utc)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)


def init_identity(handle=None, register: bool = False, force: bool = False, cwd=None, env=None,
                  identity_file=None, origin=None, opener=None) -> dict:
    env = os.environ if env is None else env
    if register and handle is None:
        fail('usage', '--register requires --handle HANDLE')
    clean = DEFAULT_LOCAL_HANDLE if handle is None else clean_handle(handle, '--handle')
    identity_path = resolve_identity_path(cwd, env, identity_file)
    existing = _refuse_link(identity_path, 'identity file')
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        fail('invalid_options', 'identity path is not a regular file')
    if existing is not None and not force:
        fail('identity_exists', 'identity already exists at %s (pass --force to overwrite it)' % display_text(identity_path, 300))
    sk = generate_secret_key()
    pk = derive_public_key(sk)
    participant_id = None
    network = None
    registered_origin = None
    if register:
        server_origin = clean_origin(origin or env.get('GITBILLS_ORIGIN') or DEFAULT_ORIGIN)
        join_res = request_json('%s/pilot/v1/join-sandbox' % server_origin, method='POST',
                                headers={'content-type': 'application/json'},
                                body=json.dumps({'handle': clean, 'about': 'GitBills autonomous contributor'}, separators=(',', ':')),
                                opener=opener)
        j = join_res['json']
        if join_res['status'] not in (200, 201) or not isinstance(j, dict):
            detail = ' (%s)' % display_text(j['error'], 60) if isinstance(j, dict) and isinstance(j.get('error'), str) else ''
            fail('http_error', 'join-sandbox failed with HTTP %d%s' % (join_res['status'], detail))
        pid = j.get('participant_id')
        code = j.get('enrollment_code')
        net = j['network'] if isinstance(j.get('network'), str) and _SAFE_NET_RE.match(j['network']) else 'valun-testnet-1'
        if not isinstance(pid, str) or not _SAFE_ID_RE.match(pid) or not isinstance(code, str) or not code or len(code) > 256:
            fail('invalid_response', 'join-sandbox returned an incomplete enrollment response')
        stmt = enroll_statement(net, pid, pk, code)
        sig = schnorr_sign(stmt, sk)
        enroll_res = request_json('%s/pilot/v1/enroll' % server_origin, method='POST',
                                  headers={'content-type': 'application/json'},
                                  body=json.dumps({'participant_id': pid, 'code': code, 'pubkey': pk, 'signature': sig},
                                                  separators=(',', ':')),
                                  opener=opener)
        ej = enroll_res['json']
        if enroll_res['status'] not in (200, 201) or not isinstance(ej, dict):
            detail = ' (%s)' % display_text(ej['error'], 60) if isinstance(ej, dict) and isinstance(ej.get('error'), str) else ''
            fail('http_error', 'enroll failed with HTTP %d%s' % (enroll_res['status'], detail))
        participant_id = pid
        network = net
        registered_origin = server_origin
    record = {
        'protocol': IDENTITY_PROTOCOL,
        'handle': clean,
        'pubkey': pk,
        'secret_key': sk,
        'created_at': _now_iso(),
        'participant_id': participant_id,
        'network': network,
        'registered_origin': registered_origin,
    }
    _write_identity_record(identity_path, record, force=force)
    return public_identity_view(record, identity_path)


def show_identity(cwd=None, env=None, identity_file=None) -> dict:
    loaded = load_identity(cwd, env, identity_file)
    return public_identity_view(loaded['record'], loaded['path'])


def sign_identity_message(message: str, cwd=None, env=None, identity_file=None) -> dict:
    if not isinstance(message, str):
        fail('usage', 'sign requires a UTF-8 message string')
    record = load_identity(cwd, env, identity_file)['record']
    return {
        'protocol': SIGNATURE_PROTOCOL,
        'handle': record['handle'],
        'pubkey': record['pubkey'],
        'message_sha256': sha256_hex(message),
        'signature': schnorr_sign(message, record['secret_key']),
    }


def verify_identity_signature(pubkey: str, message: str, signature: str) -> dict:
    if not isinstance(pubkey, str) or not isinstance(message, str) or not isinstance(signature, str):
        fail('usage', 'verify requires <PUBKEY> <MESSAGE> <SIGNATURE>')
    valid = schnorr_verify(signature, message, pubkey)
    return {
        'protocol': SIGNATURE_PROTOCOL,
        'valid': valid,
        'pubkey': display_text(pubkey, 140),
        'message_sha256': sha256_hex(message),
        'signature': display_text(signature, 200),
    }


def format_identity_terminal(view: dict) -> str:
    if view['registered']:
        origin_part = ' (%s)' % view['registered_origin'] if view['registered_origin'] else ''
        status = 'registered: %s on %s%s' % (view['participant_id'], view['network'] or 'valun-testnet-1', origin_part)
    else:
        status = 'local-only (offline)'
    return '\n'.join([
        'GitBills identity: @%s (%s)' % (view['handle'], status),
        '  Public key:  %s' % view['pubkey'],
        '  Fingerprint: %s' % view['fingerprint'],
        '  Key file:    %s' % display_text(view['path'], 300),
    ])


def format_signature_terminal(sig: dict) -> str:
    return '\n'.join([
        'GitBills signature (%s): @%s' % (sig['protocol'], sig['handle']),
        '  Public key:     %s' % sig['pubkey'],
        '  Message SHA256: %s' % sig['message_sha256'],
        '  Signature:      %s' % sig['signature'],
    ])


def format_verify_signature_terminal(res: dict) -> str:
    return 'GitBills signature verification: %s (pubkey %s)' % ('valid' if res['valid'] else 'invalid', display_text(res['pubkey'], 70))

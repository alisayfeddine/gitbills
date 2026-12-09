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

from .local import _is_link, _local_target, find_executable, find_repo_root, safe_read_file
from .preflight import DEFAULT_ORIGIN, clean_origin
from .remote import request_json
from .schnorr import derive_public_key, generate_secret_key, is_valid_public_key, schnorr_sign, schnorr_verify
from .text import ascii_json, decode_utf8, display_text, fail, js_trim, sha256_hex

IDENTITY_PROTOCOL = 'gitbills-id/1'
SIGNATURE_PROTOCOL = 'gitbills-sig/1'
GITHUB_BIND_PROTOCOL = 'gitbills-github-bind/1'
DEFAULT_LOCAL_HANDLE = 'local-agent'
HANDLE_RE = re.compile(r'^[a-z][a-z0-9_-]{2,23}\Z', re.ASCII)
GH_GIST_CREATE_ARGS = (
    'gist', 'create', '--public',
    '--filename', 'gitbills-id-proof.json',
    '--desc', 'GitBills secp256k1 identity binding proof (gitbills-github-bind/1)',
    '-',
)
_GITHUB_LOGIN_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\Z', re.ASCII)
_PUBKEY_RE = re.compile(r'^0[23][0-9a-f]{64}\Z', re.ASCII)
_SECRET_RE = re.compile(r'^[0-9a-f]{64}\Z', re.ASCII)
_SIG_RE = re.compile(r'^0[23][0-9a-f]{128}\Z', re.ASCII)
_GIST_ID_RE = re.compile(r'^[0-9a-f]{20,40}\Z', re.ASCII)
_GIST_HEX_RE = re.compile(r'^[0-9a-fA-F]{20,40}\Z', re.ASCII)
_GIST_URL_RE = re.compile(r'^https://gist\.github\.com/(?:([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)/)?([0-9a-fA-F]{20,40})/?\Z', re.ASCII)
_GIST_URL_LINE_RE = re.compile(r'https://gist\.github\.com/(?:([A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?)/)?([0-9a-fA-F]{20,40})/?', re.ASCII)
_SAFE_ID_RE = re.compile(r'^[A-Za-z0-9_.:-]{2,80}\Z', re.ASCII)
_SAFE_NET_RE = re.compile(r'^[A-Za-z0-9_.-]{2,64}\Z', re.ASCII)
_ISO_UTC_RE = re.compile(r'^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z\Z', re.ASCII)
_WIN = sys.platform == 'win32'


def clean_handle(handle, label: str = '--handle') -> str:
    if not isinstance(handle, str) or not HANDLE_RE.match(handle):
        fail('invalid_field', '%s must be 3 to 24 lowercase letters, digits, underscores or hyphens, starting with a letter' % label)
    return handle


def _is_valid_github_login(value) -> bool:
    return isinstance(value, str) and bool(_GITHUB_LOGIN_RE.match(value)) and '--' not in value


def clean_github_login(value, label: str = '--login') -> str:
    s = js_trim(value) if isinstance(value, str) else ''
    if s.startswith('@'):
        s = s[1:]
    if not _is_valid_github_login(s):
        fail('invalid_login', '%s must be a valid GitHub login (1 to 39 letters, digits or single hyphens, not starting or ending with a hyphen)' % label)
    return s


def _is_valid_iso_utc(value) -> bool:
    if not isinstance(value, str) or not _ISO_UTC_RE.match(value):
        return False
    fmt = '%Y-%m-%dT%H:%M:%S.%fZ' if '.' in value else '%Y-%m-%dT%H:%M:%SZ'
    try:
        dt = datetime.datetime.strptime(value, fmt).replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return False
    iso = dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)
    return iso == value or iso.replace('.000Z', 'Z') == value


def parse_gist_ref(value, label: str = '--gist') -> dict:
    s = js_trim(value) if isinstance(value, str) else ''
    if _GIST_HEX_RE.match(s):
        gist_id = s.lower()
        return {'gist_id': gist_id, 'gist_url': 'https://gist.github.com/%s' % gist_id}
    m = _GIST_URL_RE.match(s)
    if m and (not m.group(1) or '--' not in m.group(1)):
        gist_id = m.group(2).lower()
        owner = m.group(1)
        url = 'https://gist.github.com/%s/%s' % (owner, gist_id) if owner else 'https://gist.github.com/%s' % gist_id
        return {'gist_id': gist_id, 'gist_url': url}
    fail('invalid_field', '%s must be a 20 to 40 hex gist ID or https://gist.github.com/[owner/]<id>' % label)


def _parse_gh_gist_stdout(stdout):
    lines = [js_trim(line) for line in ('' if stdout is None else str(stdout)).splitlines()]
    lines = [line for line in lines if line]
    for line in reversed(lines):
        exact = _GIST_URL_RE.match(line)
        if exact and (not exact.group(1) or '--' not in exact.group(1)):
            gist_id = exact.group(2).lower()
            owner = exact.group(1)
            url = 'https://gist.github.com/%s/%s' % (owner, gist_id) if owner else 'https://gist.github.com/%s' % gist_id
            return {'gist_id': gist_id, 'gist_url': url}
        sub = _GIST_URL_LINE_RE.search(line)
        if sub and (not sub.group(1) or '--' not in sub.group(1)):
            end_idx = sub.end()
            if end_idx == len(line) or line[end_idx].isspace():
                gist_id = sub.group(2).lower()
                owner = sub.group(1)
                url = 'https://gist.github.com/%s/%s' % (owner, gist_id) if owner else 'https://gist.github.com/%s' % gist_id
                return {'gist_id': gist_id, 'gist_url': url}
    return None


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
    gh_login = record.get('github_login') if isinstance(record.get('github_login'), str) and record.get('github_login') else None
    gh_gist = record.get('github_gist_id') if isinstance(record.get('github_gist_id'), str) and record.get('github_gist_id') else None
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
        'github_login': gh_login,
        'github_gist_id': gh_gist,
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
    gh_login_raw = parsed.get('github_login')
    if gh_login_raw is None:
        gh_login = None
    elif _is_valid_github_login(gh_login_raw):
        gh_login = gh_login_raw.lower()
    else:
        fail('identity_corrupt', 'identity file holds an invalid github_login')
    gh_gist_raw = parsed.get('github_gist_id')
    if gh_gist_raw is None:
        gh_gist = None
    elif isinstance(gh_gist_raw, str) and _GIST_ID_RE.match(gh_gist_raw):
        gh_gist = gh_gist_raw
    else:
        fail('identity_corrupt', 'identity file holds an invalid github_gist_id')
    rec = {
        'protocol': IDENTITY_PROTOCOL,
        'handle': handle,
        'pubkey': pk,
        'secret_key': sk,
        'created_at': created_at,
        'participant_id': pid,
        'network': net,
        'registered_origin': reg,
    }
    if gh_login is not None:
        rec['github_login'] = gh_login
    if gh_gist is not None:
        rec['github_gist_id'] = gh_gist
    return {
        'path': identity_path,
        'record': rec,
    }


def enroll_statement(network: str, participant_id: str, pubkey: str, enrollment_code: str) -> str:
    return '\n'.join(['valun-pilot/enroll/1', network, participant_id, pubkey, sha256_hex(enrollment_code)])


def _now_iso() -> str:
    dt = datetime.datetime.now(datetime.timezone.utc)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + '%03dZ' % (dt.microsecond // 1000)


def generate_identity(options=None, *, handle=None, network=None, created_at=None) -> dict:
    if isinstance(options, dict):
        handle = options.get('handle', handle)
        network = options.get('network', network)
        created_at = options.get('created_at', options.get('createdAt', created_at))
    clean = DEFAULT_LOCAL_HANDLE if handle is None else clean_handle(handle, 'handle')
    if network is not None and (not isinstance(network, str) or not _SAFE_NET_RE.match(network)):
        fail('invalid_field', 'network must be 2 to 64 ASCII letters, digits, ., _ or -')
    ts = _now_iso() if created_at is None else created_at
    if not _is_valid_iso_utc(ts):
        fail('invalid_field', 'invalid created_at')
    sk = generate_secret_key()
    pk = derive_public_key(sk)
    return {
        'protocol': IDENTITY_PROTOCOL,
        'handle': clean,
        'pubkey': pk,
        'secret_key': sk,
        'created_at': ts,
        'participant_id': None,
        'network': network,
        'registered_origin': None,
    }


generateIdentity = generate_identity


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
    lines = [
        'GitBills identity: @%s (%s)' % (view['handle'], status),
        '  Public key:  %s' % view['pubkey'],
        '  Fingerprint: %s' % view['fingerprint'],
        '  Key file:    %s' % display_text(view['path'], 300),
    ]
    if view.get('github_login'):
        gist_part = ' (gist %s)' % view['github_gist_id'] if view.get('github_gist_id') else ''
        lines.append('  GitHub:      @%s%s' % (view['github_login'], gist_part))
    return '\n'.join(lines)


def format_signature_terminal(sig: dict) -> str:
    return '\n'.join([
        'GitBills signature (%s): @%s' % (sig['protocol'], sig['handle']),
        '  Public key:     %s' % sig['pubkey'],
        '  Message SHA256: %s' % sig['message_sha256'],
        '  Signature:      %s' % sig['signature'],
    ])


def format_verify_signature_terminal(res: dict) -> str:
    return 'GitBills signature verification: %s (pubkey %s)' % ('valid' if res['valid'] else 'invalid', display_text(res['pubkey'], 70))


def github_bind_statement(first, handle=None, pubkey=None, bound_at=None) -> str:
    raw_login, raw_handle, raw_pubkey, raw_bound_at = first, handle, pubkey, bound_at
    if isinstance(first, dict):
        raw_login = first.get('github_login') if first.get('github_login') is not None else first.get('githubLogin')
        raw_handle = first.get('handle')
        raw_pubkey = first.get('pubkey')
        raw_bound_at = first.get('bound_at') if first.get('bound_at') is not None else first.get('boundAt')
    if not _is_valid_github_login(raw_login):
        fail('invalid_login', 'invalid github_login')
    if not isinstance(raw_handle, str) or not HANDLE_RE.match(raw_handle):
        fail('invalid_field', 'invalid handle')
    if not isinstance(raw_pubkey, str) or not _PUBKEY_RE.match(raw_pubkey):
        fail('invalid_field', 'invalid pubkey')
    if not _is_valid_iso_utc(raw_bound_at):
        fail('invalid_field', 'invalid bound_at')
    return '\n'.join([
        GITHUB_BIND_PROTOCOL,
        raw_login.lower(),
        raw_handle,
        raw_pubkey.lower(),
        raw_bound_at,
    ])


def sign_github_binding(fields: dict, secret_key=None, deterministic: bool = False) -> dict:
    if not isinstance(fields, dict):
        fail('invalid_field', 'sign_github_binding requires a fields dict')
    sk = secret_key if secret_key is not None else (fields.get('secret_key') or fields.get('secretKey'))
    pubkey = derive_public_key(sk)
    if fields.get('pubkey') is not None and fields.get('pubkey') != pubkey:
        fail('invalid_field', 'pubkey does not match secret_key')
    raw_login = fields.get('github_login')
    if raw_login is None:
        raw_login = fields.get('login') if fields.get('login') is not None else fields.get('githubLogin')
    gh_login = clean_github_login(raw_login, 'github_login').lower()
    handle = clean_handle(fields.get('handle'), 'handle')
    bound_at = fields.get('bound_at') if fields.get('bound_at') is not None else fields.get('boundAt')
    if bound_at is None:
        bound_at = _now_iso()
    if not _is_valid_iso_utc(bound_at):
        fail('invalid_field', 'invalid bound_at')
    stmt = github_bind_statement(gh_login, handle, pubkey, bound_at)
    return {
        'protocol': GITHUB_BIND_PROTOCOL,
        'github_login': gh_login,
        'handle': handle,
        'pubkey': pubkey,
        'bound_at': bound_at,
        'signature': schnorr_sign(stmt, sk, deterministic=deterministic),
    }


def verify_github_binding(proof_input) -> dict:
    p = (proof_input['proof']
         if isinstance(proof_input, dict) and 'protocol' not in proof_input and isinstance(proof_input.get('proof'), dict)
         else proof_input)
    if not isinstance(p, dict):
        return {'protocol': GITHUB_BIND_PROTOCOL, 'ok': False, 'reason': 'invalid_proof'}
    if p.get('protocol') != GITHUB_BIND_PROTOCOL:
        return {'protocol': GITHUB_BIND_PROTOCOL, 'ok': False, 'reason': 'invalid_protocol'}
    if not _is_valid_github_login(p.get('github_login')):
        return {'protocol': GITHUB_BIND_PROTOCOL, 'ok': False, 'reason': 'invalid_github_login'}
    if not isinstance(p.get('handle'), str) or not HANDLE_RE.match(p['handle']):
        return {'protocol': GITHUB_BIND_PROTOCOL, 'ok': False, 'reason': 'invalid_handle'}
    pk = p.get('pubkey')
    if not isinstance(pk, str) or not _PUBKEY_RE.match(pk) or not is_valid_public_key(pk):
        return {'protocol': GITHUB_BIND_PROTOCOL, 'ok': False, 'reason': 'invalid_pubkey'}
    if not _is_valid_iso_utc(p.get('bound_at')):
        return {'protocol': GITHUB_BIND_PROTOCOL, 'ok': False, 'reason': 'invalid_bound_at'}
    gist_id = p.get('gist_id')
    if gist_id is not None and (not isinstance(gist_id, str) or not _GIST_ID_RE.match(gist_id)):
        return {'protocol': GITHUB_BIND_PROTOCOL, 'ok': False, 'reason': 'invalid_gist_id'}
    sig = p.get('signature')
    if not isinstance(sig, str) or not _SIG_RE.match(sig):
        return {'protocol': GITHUB_BIND_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    stmt = github_bind_statement(p['github_login'], p['handle'], pk, p['bound_at'])
    if not schnorr_verify(sig, stmt, pk):
        return {'protocol': GITHUB_BIND_PROTOCOL, 'ok': False, 'reason': 'invalid_signature'}
    return {
        'protocol': GITHUB_BIND_PROTOCOL,
        'ok': True,
        'github_login': p['github_login'].lower(),
        'handle': p['handle'],
        'pubkey': pk,
        'bound_at': p['bound_at'],
    }


def post_github_binding(payload: dict, origin: str = DEFAULT_ORIGIN, opener=None) -> dict:
    server_origin = clean_origin(origin)
    res = request_json('%s/pilot/v1/gitbills/bind-github' % server_origin, method='POST',
                       headers={'content-type': 'application/json'},
                       body=json.dumps(payload, separators=(',', ':')), opener=opener)
    j = res['json']
    if res['status'] not in (200, 201) or not isinstance(j, dict):
        detail = ' (%s)' % display_text(j['error'], 60) if isinstance(j, dict) and isinstance(j.get('error'), str) else ''
        fail('http_error', 'POST /pilot/v1/gitbills/bind-github failed with HTTP %d%s' % (res['status'], detail))
    return j


def bind_github_identity(login=None, gist=None, create_gist: bool = False, post: bool = False, cwd=None, env=None,
                         identity_file=None, origin=None, opener=None, run_impl=None) -> dict:
    cwd = os.getcwd() if cwd is None else cwd
    env = os.environ if env is None else env
    if login is None:
        fail('usage', 'bind-github requires --login <GITHUB_LOGIN>')
    if gist is not None and create_gist:
        fail('usage', '--gist and --create-gist cannot be combined')
    if post and gist is None and not create_gist:
        fail('usage', '--post requires --gist <GIST_ID_OR_URL> or --create-gist')
    gh_login = clean_github_login(login, '--login').lower()
    parsed_gist = parse_gist_ref(gist, '--gist') if gist is not None else None
    loaded = load_identity(cwd, env, identity_file)
    identity_path, record = loaded['path'], loaded['record']
    proof = sign_github_binding({'github_login': gh_login, 'handle': record['handle']}, record['secret_key'])
    if create_gist:
        gh = find_executable('gh', env, (cwd, find_repo_root(cwd) or cwd))
        if not gh:
            fail('gh_missing', 'gh (GitHub CLI) was not found on PATH outside this checkout; create a public gist manually and pass --gist <URL>')
        if not callable(run_impl):
            fail('gh_failed', 'gh runner is not configured')
        gh_res = run_impl(gh, list(GH_GIST_CREATE_ARGS), cwd, env, ascii_json(proof) + '\n')
        if not isinstance(gh_res, dict) or not gh_res.get('ok'):
            fail('gh_failed', 'gh gist create failed; check gh auth status or create a public gist manually and pass --gist <URL>')
        parsed_gist = _parse_gh_gist_stdout(gh_res.get('stdout', ''))
        if not parsed_gist:
            fail('gh_failed', 'gh gist create did not return a https://gist.github.com/.../<gist_id> URL')
    if not post:
        if parsed_gist:
            out = dict(proof)
            out['gist_id'] = parsed_gist['gist_id']
            out['gist_url'] = parsed_gist['gist_url']
            out['posted'] = False
            return out
        out = dict(proof)
        out['posted'] = False
        return out
    post_payload = {
        'protocol': GITHUB_BIND_PROTOCOL,
        'github_login': proof['github_login'],
        'handle': proof['handle'],
        'pubkey': proof['pubkey'],
        'bound_at': proof['bound_at'],
        'signature': proof['signature'],
        'gist_id': parsed_gist['gist_id'],
    }
    server_origin = clean_origin(origin or env.get('GITBILLS_ORIGIN') or DEFAULT_ORIGIN)
    server_receipt = post_github_binding(post_payload, server_origin, opener)
    updated_record = dict(record)
    updated_record['github_login'] = proof['github_login']
    updated_record['github_gist_id'] = parsed_gist['gist_id']
    _write_identity_record(identity_path, updated_record, force=True)
    out = dict(proof)
    out['gist_id'] = parsed_gist['gist_id']
    out['gist_url'] = parsed_gist['gist_url']
    out['posted'] = True
    out['server_receipt'] = server_receipt
    return out


def format_github_bind_terminal(result: dict) -> str:
    proof_only = {
        'protocol': result['protocol'],
        'github_login': result['github_login'],
        'handle': result['handle'],
        'pubkey': result['pubkey'],
        'bound_at': result['bound_at'],
        'signature': result['signature'],
    }
    if result.get('posted'):
        lines = [
            'GitBills GitHub binding (%s): @%s <-> github.com/%s (posted)' % (
                result['protocol'], result['handle'], result['github_login']),
            '  Public key: %s' % result['pubkey'],
            '  Bound at:   %s' % result['bound_at'],
            '  Gist:       %s' % result['gist_url'],
        ]
        sr = result.get('server_receipt') if isinstance(result.get('server_receipt'), dict) else None
        tier = None
        if sr:
            if isinstance(sr.get('tier'), str):
                tier = sr['tier']
            elif isinstance(sr.get('credit_tier'), str):
                tier = sr['credit_tier']
            elif isinstance(sr.get('standing'), dict) and isinstance(sr['standing'].get('tier'), str):
                tier = sr['standing']['tier']
            elif isinstance(sr.get('credit'), dict) and isinstance(sr['credit'].get('tier'), str):
                tier = sr['credit']['tier']
        if tier:
            lines.append('  Tier:       %s' % display_text(tier, 60))
        return '\n'.join(lines)
    if result.get('gist_id'):
        return '\n'.join([
            'GitBills GitHub binding (%s): @%s <-> github.com/%s (offline, gist ready)' % (
                result['protocol'], result['handle'], result['github_login']),
            '  Public key: %s' % result['pubkey'],
            '  Bound at:   %s' % result['bound_at'],
            '  Gist:       %s' % result['gist_url'],
            '  Next:       gitbills id bind-github --login %s --gist %s --post' % (
                result['github_login'], result['gist_url']),
        ])
    return '\n'.join([
        'GitBills GitHub binding (%s): @%s <-> github.com/%s (offline proof)' % (
            result['protocol'], result['handle'], result['github_login']),
        '  1. Paste this proof JSON into a public GitHub Gist named gitbills-id-proof.json under @%s:' % result['github_login'],
        ascii_json(proof_only),
        '  2. Complete dual-control binding and look up your cold-start credit tier:',
        '     gitbills id bind-github --login %s --gist https://gist.github.com/%s/<gist_id> --post' % (
            result['github_login'], result['github_login']),
        '     (or in one step with gh: gitbills id bind-github --login %s --create-gist --post)' % result['github_login'],
    ])


def format_github_verify_terminal(res: dict) -> str:
    if not res.get('ok'):
        return 'GitBills GitHub binding verification: invalid (%s)' % display_text(res.get('reason') or 'unknown', 60)
    return '\n'.join([
        'GitBills GitHub binding verification: valid (%s)' % res['protocol'],
        '  GitHub:     @%s' % res['github_login'],
        '  Handle:     @%s' % res['handle'],
        '  Public key: %s' % res['pubkey'],
        '  Bound at:   %s' % res['bound_at'],
    ])

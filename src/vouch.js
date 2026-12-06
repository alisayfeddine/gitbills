// Standing inputs: VOUCHED.td trust lists (the mitchellh/vouch format), commit-pinned `/gitbills vouch <sha>` commands,
// and the owner/repo#N, login and SHA syntax every command checks. python/gitbills/vouch.py reads them the same way.
import {fold} from './slop.js';
import {fail, isHiddenCodePoint} from './text.js';

export const VOUCH_FILES = Object.freeze(['.github/VOUCHED.td', 'VOUCHED.td']);
export const VOUCH_MAX_BYTES = 262_144;
const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const NAME_RE = /^[A-Za-z0-9_.-]{1,100}$/;
const LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$/;
// A VOUCHED.td entry: a login, or an app's bot account (dependabot[bot]), listed (or denounced) like anyone else.
const ENTRY_RE = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}(?:\[bot\])?$/;
const SHA_RE = /^[0-9a-fA-F]{40}$/;
const PR_URL_RE = /^https:\/\/(?:www\.)?(?:github|gitbills)\.com\/([^/?#\x00-\x20\x7f]+)\/([^/?#\x00-\x20\x7f]+)\/pulls?\/([0-9]{1,9})(?:[/?#][^\x00-\x20\x7f]*)?$/i;
const REPO_URL_RE = /^https:\/\/(?:www\.)?(?:github|gitbills)\.com\/([^/?#\x00-\x20\x7f]+)\/([^/?#\x00-\x20\x7f]+?)(?:\.git)?\/?$/i;
// `/gitbills vouch <sha>`, or the older command name gitbills.com receipts still print (written as an escape: that name
// belongs to another product and stays out of this source).
const VOUCH_COMMENT_RE = /^\/(?:gitbills|\x76alun)[ \t]+vouch[ \t]+([0-9a-fA-F]{40})(?:[ \t]+(--scout))?[ \t]*$/;
const REPO_HELP = 'Use OWNER/REPO (or https://github.com/OWNER/REPO): letters, digits, ., _ and -.';

/** owner/repo, lowercased, from OWNER/REPO or a github.com / gitbills.com URL. Throws invalid_repo. */
export function cleanRepo(value) {
  let s = typeof value === 'string' ? value.trim() : '';
  const url = REPO_URL_RE.exec(s);
  if (url) s = `${url[1]}/${url[2]}`;
  const parts = s.split('/');
  if (parts.length !== 2 || !OWNER_RE.test(parts[0]) || !NAME_RE.test(parts[1]) || parts[1] === '.' || parts[1] === '..'
    || parts[1].endsWith('.git')) fail('invalid_repo', `Not a repository: ${REPO_HELP}`);
  return s.toLowerCase();
}

/** {repo, number} from owner/repo#N or a pull request URL on github.com or gitbills.com. Throws invalid_pr. */
export function parsePrRef(value) {
  const s = typeof value === 'string' ? value.trim() : '';
  let repo, num;
  const url = PR_URL_RE.exec(s);
  if (url) { repo = `${url[1]}/${url[2]}`; num = url[3]; }
  else {
    const m = /^([^#\x00-\x20\x7f]+)#([0-9]{1,9})$/.exec(s);
    if (!m) fail('invalid_pr', 'Name the pull request as OWNER/REPO#N or https://github.com/OWNER/REPO/pull/N.');
    [, repo, num] = m;
  }
  const number = Number(num);
  if (!Number.isSafeInteger(number) || number < 1) fail('invalid_pr', 'The pull request number must be 1 or more.');
  return {repo: cleanRepo(repo), number};
}

/** A GitHub login (no leading @), as written. Throws invalid_login. */
export function cleanLogin(value) {
  const s = typeof value === 'string' ? value.trim().replace(/^@/, '') : '';
  if (!LOGIN_RE.test(s)) fail('invalid_login', 'A GitHub login is 1 to 39 letters, digits or single hyphens, not starting or ending with a hyphen.');
  return s;
}

/** A full 40-hex commit SHA, lowercased. Short prefixes are refused: a vouch pins one exact commit. Throws invalid_sha. */
export function cleanSha(value) {
  const s = typeof value === 'string' ? value.trim() : '';
  if (!SHA_RE.test(s)) {
    fail('invalid_sha', /^[0-9a-fA-F]{4,39}$/.test(s)
      ? `"${s}" is a short SHA: a vouch pins one exact commit, so pass all 40 hex characters (git rev-parse HEAD).`
      : 'Pass the full 40-hex commit SHA of the pull request head (git rev-parse HEAD, or gitbills receipt OWNER/REPO#N).');
  }
  return s.toLowerCase();
}

/** The comment a reviewer posts: `/gitbills vouch <sha>`, or with `--scout` for a Scout co-sign. */
export const vouchCommand = (sha, scout = false) => `/gitbills vouch ${cleanSha(sha)}${scout ? ' --scout' : ''}`;

/** {sha, scout} when the comment's first non-blank line is a vouch command (either name); else null. */
export function parseVouchComment(body) {
  const first = String(body ?? '').split('\n').map(l => l.replace(/\r$/, '').trim()).find(l => l !== '');
  const m = first === undefined ? null : VOUCH_COMMENT_RE.exec(first);
  return m ? {sha: m[1].toLowerCase(), scout: m[2] !== undefined} : null;
}

const DASHES_RE = /[\u2010-\u2015\u2212\ufe58\ufe63\uff0d]/g;
function unsafeLine(line) {
  for (const ch of line) {
    const cp = ch.codePointAt(0);
    if (cp !== 0x09 && isHiddenCodePoint(cp)) return true;
  }
  return false;
}
function readEntry(token) {
  let t = token.startsWith('@') ? token.slice(1) : token;
  let platform = 'github';
  const colon = t.indexOf(':');
  if (colon >= 0) { platform = t.slice(0, colon).toLowerCase(); t = t.slice(colon + 1).replace(/^@/, ''); }
  if (platform !== 'github') return {other: true};
  return ENTRY_RE.test(t) ? {login: t.toLowerCase()} : null;
}

/** VOUCHED.td: `login` (or `app[bot]`) vouches, `-login` denounces (and wins); a line with hidden characters only denounces. */
export function parseVouchedTd(text) {
  const vouched = new Set(), denounced = new Set();
  let ignored = 0, other = 0, unsafe = 0;
  const lines = String(text ?? '').split(/\r\n|[\n\r\v\f\u0085\u2028\u2029]/).slice(0, 10_000);
  if (lines.length && lines[0].startsWith('\ufeff')) lines[0] = lines[0].slice(1);
  for (const raw of lines) {
    const line = raw.replace(/^[ \t]+|[ \t]+$/g, '');
    if (!line || line.startsWith('#')) continue;
    if (unsafeLine(line)) unsafe++;
    else {
      const deny = line.startsWith('-');
      const entry = readEntry((deny ? line.slice(1) : line).split(/[ \t]/, 1)[0]);
      if (entry?.login) { (deny ? denounced : vouched).add(entry.login); continue; }
      if (entry?.other) { other++; continue; }
    }
    const folded = fold(line).replace(DASHES_RE, '-');
    const m = /^-[ \t]*@?([A-Za-z0-9-]{1,39})(?:[ \t]|$)/.exec(folded);
    if (m && LOGIN_RE.test(m[1])) denounced.add(m[1].toLowerCase());
    else ignored++;
  }
  const d = [...denounced].sort();
  const v = [...vouched].filter(l => !denounced.has(l)).sort();
  return {vouched: v, denounced: d, ignored_lines: ignored, other_platform_lines: other, unsafe_lines: unsafe};
}

/** 'denounced', 'vouched' or 'unlisted' for a login in a VOUCHED.td text or parseVouchedTd result. */
export function lookupVouchedTd(list, login) {
  const parsed = typeof list === 'string' ? parseVouchedTd(list) : list;
  const who = typeof login === 'string' ? login.trim().replace(/^@/, '').toLowerCase() : '';
  if (!ENTRY_RE.test(who)) return 'unlisted';
  if (parsed.denounced.includes(who)) return 'denounced';
  return parsed.vouched.includes(who) ? 'vouched' : 'unlisted';
}

// Unified diff parsing shared by the security scan, the slop heuristics and the AGENTS.md policy check.
// Hunks are read by their declared line counts, so a changed line that looks like a header is still a changed line.
import {decodeUtf8} from './text.js';

export const MAX_DIFF_BYTES = 1_048_576;
const HUNK_RE = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/;
const HEADER_PAIR_RE = /^("(?:\\[^\n]|[^"\\])*"|a\/[^\n]*?) ("(?:\\[^\n]|[^"\\])*"|b\/[^\n]*)$/;
const QUOTED_RE = /^"((?:\\[^\n]|[^"\\])*)"(?:\t[^\n]*)?$/;
const RAW_BREAK_RE = /[\r\u2028\u2029]/;
const META_RE = /^(?:index |similarity index |dissimilarity index |old mode |new mode |new file mode |deleted file mode |copy from |copy to |rename from |rename to )/;
const GIT_ESCAPES = {a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13, '"': 34, '\\': 92};
const MAX_PROBLEMS = 16;

/** A path from a diff header: git's C-quoting undone (octal bytes read as UTF-8), a/ or b/ dropped; null for /dev/null. */
export function unquotePath(raw, strip = true) {
  let s = raw;
  if (s.startsWith('"')) {
    const m = QUOTED_RE.exec(s);
    if (!m) return undefined;
    const bytes = [];
    const c = m[1];
    for (let i = 0; i < c.length; i++) {
      if (c[i] !== '\\') {
        const cp = c.codePointAt(i);
        const ch = String.fromCodePoint(cp);
        for (const b of Buffer.from(ch, 'utf8')) bytes.push(b);
        i += ch.length - 1;
        continue;
      }
      const oct = /^[0-7]{1,3}/.exec(c.slice(i + 1, i + 4));
      if (oct) { bytes.push(parseInt(oct[0], 8) & 0xff); i += oct[0].length; continue; }
      const e = c[i + 1];
      if (!Object.hasOwn(GIT_ESCAPES, e)) return undefined;
      bytes.push(GIT_ESCAPES[e]);
      i++;
    }
    s = decodeUtf8(Uint8Array.from(bytes));
  } else {
    const tab = s.indexOf('\t');
    if (tab >= 0) s = s.slice(0, tab);
  }
  if (s === '/dev/null') return null;
  if (strip && (s.startsWith('a/') || s.startsWith('b/'))) s = s.slice(2);
  return s || undefined;
}

function newFile(oldPath, newPath) {
  return {oldPath, newPath, path: null, isNew: false, isDeleted: false, isBinary: false, renamedFrom: null,
    oldMode: null, newMode: null, sawOld: false, sawNew: false, hunks: 0, added: [], removed: [], context: []};
}

/** Files with added (text, new-file line), removed and context lines, modes and flags. Never throws. */
export function parseDiff(text) {
  const lines = String(text ?? '').split('\n');
  const files = [];
  const problems = [];
  let file = null, hunk = null, binary = false, linesAdded = 0, linesRemoved = 0;
  const problem = (kind, line) => { if (problems.length < MAX_PROBLEMS) problems.push({kind, line}); };
  const start = (oldPath, newPath) => { file = newFile(oldPath, newPath); files.push(file); hunk = null; binary = false; return file; };
  const setPath = (side, raw, line, strip = true) => {
    const p = unquotePath(raw, strip);
    if (p === undefined) problem('malformed_path', line);
    else file[side] = p;
    return p;
  };
  const addLine = (textLine, newLine, diffLine) => {
    linesAdded++;
    file.added.push({text: textLine, line: newLine, diffLine});
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].endsWith('\r') ? lines[i].slice(0, -1) : lines[i];
    const dl = i + 1;
    if (hunk && (hunk.oldRem > 0 || hunk.newRem > 0)) {
      const c = line[0];
      if (c === '+') { addLine(line.slice(1), hunk.next, dl); hunk.next++; hunk.newRem--; continue; }
      if (c === '-') { linesRemoved++; file.removed.push(line.slice(1)); hunk.oldRem--; continue; }
      if (c === ' ' || (line === '' && i < lines.length - 1)) {
        file.context.push({text: line.slice(1), line: hunk.next}); hunk.oldRem--; hunk.newRem--; hunk.next++; continue;
      }
      if (line.startsWith('\\')) continue;
      problem('hunk_count_mismatch', dl);
      hunk = null;
    }
    if (line.startsWith('\\')) continue;
    if (line.startsWith('diff --git ')) {
      const header = line.slice(11);
      const pair = header.length <= 4096 && !RAW_BREAK_RE.test(header) ? HEADER_PAIR_RE.exec(header) : null;
      start(null, null);
      if (pair) { setPath('oldPath', pair[1], dl); setPath('newPath', pair[2], dl); } else problem('malformed_header', dl);
      continue;
    }
    if (binary) continue;
    if (line.startsWith('@@')) {
      const m = HUNK_RE.exec(line);
      if (!m) { problem('malformed_hunk', dl); hunk = null; continue; }
      if (!file) { start(null, null); problem('missing_file_header', dl); }
      file.hunks++;
      hunk = {oldRem: m[2] === undefined ? 1 : Number(m[2]), newRem: m[4] === undefined ? 1 : Number(m[4]), next: Number(m[3])};
      continue;
    }
    if (line.startsWith('--- ') && (lines[i + 1] ?? '').startsWith('+++ ')) {
      if (!file || file.sawOld || file.hunks > 0) start(null, null);
      const p = setPath('oldPath', line.slice(4), dl);
      file.sawOld = true;
      if (p === null) file.isNew = true;
      continue;
    }
    if (line.startsWith('+++ ') && file && file.sawOld && !file.sawNew && file.hunks === 0) {
      const p = setPath('newPath', line.slice(4), dl);
      file.sawNew = true;
      if (p === null) file.isDeleted = true;
      continue;
    }
    if (file && file.hunks === 0 && META_RE.test(line)) {
      const mode = /^(new file mode|deleted file mode|old mode|new mode) ([0-7]{6})$/.exec(line);
      if (mode) {
        if (mode[1] === 'new file mode') { file.isNew = true; file.newMode = mode[2]; }
        else if (mode[1] === 'deleted file mode') { file.isDeleted = true; file.oldMode = mode[2]; }
        else if (mode[1] === 'old mode') file.oldMode = mode[2];
        else file.newMode = mode[2];
      } else if (line.startsWith('index ')) {
        const idx = / ([0-7]{6})$/.exec(line);
        if (idx && file.newMode === null) file.newMode = idx[1];
      } else if (line.startsWith('rename from ') || line.startsWith('copy from ')) {
        const p = setPath('oldPath', line.replace(/^(?:rename|copy) from /, ''), dl, false);
        if (line.startsWith('rename') && p) file.renamedFrom = p;
      } else if (line.startsWith('rename to ') || line.startsWith('copy to ')) {
        setPath('newPath', line.replace(/^(?:rename|copy) to /, ''), dl, false);
      }
      continue;
    }
    if (file && (line === 'GIT binary patch' || /^Binary files [^\n]{1,4096} differ$/.test(line))) {
      file.isBinary = true;
      binary = line === 'GIT binary patch';
      continue;
    }
    if (line.startsWith('Submodule ')) continue;
    if (line === '' && i === lines.length - 1) continue;
    if (line.startsWith('+') && file) { problem('change_outside_hunk', dl); addLine(line.slice(1), null, dl); continue; }
    if (line.startsWith('-') && file) { problem('change_outside_hunk', dl); linesRemoved++; file.removed.push(line.slice(1)); continue; }
    if (line && file) problem('malformed_line', dl);
  }
  if (hunk && (hunk.oldRem > 0 || hunk.newRem > 0)) problem('hunk_count_mismatch', lines.length);
  for (const f of files) f.path = f.newPath ?? f.oldPath ?? null;
  const paths = [...new Set(files.map(f => f.path).filter(p => typeof p === 'string'))].sort(byUnits);
  return {files, paths, linesAdded, linesRemoved, problems};
}

// Plain code-unit order (Python's default string order differs only past U+FFFF, which no sane path holds).
export const byUnits = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

// Path classes.
const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|specs?|e2e|fixtures?|testdata)\/|(?:\.test\.|\.spec\.|_test\.|(?:^|\/)test_)[^/]*$/i;
const DOC_PATH_RE = /\.(?:md|mdx|markdown|rst|txt|adoc)$|(?:^|\/)docs?\//i;
const WORKFLOW_PATH_RE = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$|(?:^|\/)action\.ya?ml$/i;
export const isTestPath = p => TEST_PATH_RE.test(p ?? '');
export const isDocPath = p => DOC_PATH_RE.test(p ?? '');
export const isWorkflowPath = p => WORKFLOW_PATH_RE.test(p ?? '');
export const isPackageJsonPath = p => /(?:^|\/)package\.json$/.test(p ?? '');
export const isPythonPath = p => /\.py$/i.test(p ?? '');
export const isJsPath = p => /\.[cm]?[jt]sx?$/i.test(p ?? '');

/** A path that escapes the repository or writes into .git: absolute, drive-lettered, backslashed, `..`, control chars. */
export function isUnsafePath(p) {
  if (typeof p !== 'string' || !p) return true;
  if (p.startsWith('/') || p.includes('\\') || /^[A-Za-z]:/.test(p) || /[\x00-\x1f\x7f]/.test(p)) return true;
  return p.split('/').some(seg => !seg || seg === '.' || seg === '..' || /^\.git[. ]*$/i.test(seg) || /^git~1(?:\.|$)/i.test(seg));
}

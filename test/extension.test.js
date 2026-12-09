// The browser extension (extension/): its manifest asks for no permission, its icons decode pixel for pixel to what
// extension/build.js draws, its Chrome Web Store package unpacks to exactly the files here, and its content script, run
// in node:vm against a stand-in for GitHub's pages, reads nothing for a private repository and puts nothing on the page
// but fixed words and fixed links. Nothing here reads the network.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import zlib from 'node:zlib';
import {execFileSync} from 'node:child_process';
import {ROOT} from './helpers.js';
import {VERSION, evaluatePreflight} from '../src/index.js';
import {ICON_SIZES, PACKAGE_FILES, PNG_SIGNATURE, crc32, iconPixels, renderIconPng, zipFiles, buildStoreZip} from '../extension/build.js';

const DIR = path.join(ROOT, 'extension');
const read = name => fs.readFileSync(path.join(DIR, name));
const text = name => fs.readFileSync(path.join(DIR, name), 'utf8');
const MANIFEST = JSON.parse(text('manifest.json'));
const CONTENT = text('content.js');
const STYLES = text('styles.css');
const cp = (...codes) => String.fromCodePoint(...codes);
const DOT = ` ${cp(0xb7)} `;
const ZCRC = typeof zlib.crc32 === 'function' ? zlib.crc32 : crc32;
const PROTO = ['__', 'proto', '__'].join('');
const MATCHES = ['https://github.com/*/*/pull/*', 'https://github.com/*/*/pulls*'];
const BAR_ID = 'gitbills-inline-bar';
const BUTTON_ID = 'gitbills-queue-btn';
const ALLOWED_HREF_RE = /^https:\/\/gitbills\.com\/(?:acme\/widgets(?:\/pull\/[1-9][0-9]{0,6})?|contributors\/[A-Za-z0-9][A-Za-z0-9_-]{0,38})$/;
const SCRIPT_ATTRIBUTES = new Set(['class', 'id', 'role', 'aria-label', 'data-gitbills-key', 'data-gitbills-stamp', 'href', 'target', 'rel']);

// ======================================================================================================================
// The manifest
// ======================================================================================================================
test('manifest.json: Manifest V3 with no permissions, one host permission, one content script on pull requests, three icons', () => {
  assert.deepEqual(Object.keys(MANIFEST), ['manifest_version', 'name', 'short_name', 'version', 'description', 'homepage_url', 'permissions',
    'host_permissions', 'content_scripts', 'icons']);
  assert.equal(MANIFEST.manifest_version, 3);
  assert.equal(MANIFEST.name, `GitBills ${cp(0x2014)} Inline GitHub PR Standing & Diff X-Ray`);
  assert.ok(MANIFEST.name.length <= 75, 'the store allows 75 characters');
  assert.ok(MANIFEST.description.length <= 132, `the store allows 132 characters: ${MANIFEST.description.length}`);
  assert.equal(MANIFEST.short_name, 'GitBills');
  assert.equal(MANIFEST.version, '0.11.2');
  assert.equal(MANIFEST.version, VERSION, 'the extension ships with the release');
  assert.equal(MANIFEST.homepage_url, 'https://gitbills.com');
  assert.deepEqual(MANIFEST.permissions, []);
  assert.deepEqual(MANIFEST.host_permissions, ['https://gitbills.com/*']);
  assert.deepEqual(MANIFEST.content_scripts, [{matches: MATCHES, js: ['content.js'], css: ['styles.css'], run_at: 'document_idle'}]);
  assert.deepEqual(MANIFEST.icons, {16: 'icon16.png', 48: 'icon48.png', 128: 'icon128.png'});
  for (const file of [...Object.values(MANIFEST.icons), 'content.js', 'styles.css']) assert.ok(fs.existsSync(path.join(DIR, file)), file);
  // nothing that runs in the background, nothing a page can reach, no relaxed policy
  for (const key of ['background', 'optional_permissions', 'optional_host_permissions', 'web_accessible_resources', 'externally_connectable',
    'content_security_policy', 'action', 'commands', 'declarative_net_request']) assert.equal(MANIFEST[key], undefined, key);
  // the file itself is plain ASCII: the em dash is a JSON escape
  assert.match(text('manifest.json'), /^[\x0a\x20-\x7e]*$/);
  assert.ok(text('manifest.json').includes('"name": "GitBills \\u2014 Inline GitHub PR Standing & Diff X-Ray"'));
});

// ======================================================================================================================
// The icons and the package
// ======================================================================================================================
function decodePng(buf) {
  assert.ok(buf.subarray(0, 8).equals(PNG_SIGNATURE), 'the PNG signature');
  const chunks = [];
  for (let at = 8; at < buf.length;) {
    const length = buf.readUInt32BE(at), type = buf.toString('latin1', at + 4, at + 8), data = buf.subarray(at + 8, at + 8 + length);
    assert.equal(buf.readUInt32BE(at + 8 + length), ZCRC(buf.subarray(at + 4, at + 8 + length)), `${type} CRC`);
    chunks.push({type, data});
    at += 12 + length;
  }
  assert.deepEqual(chunks.map(c => c.type), ['IHDR', 'IDAT', 'IEND']);
  const ih = chunks[0].data;
  const width = ih.readUInt32BE(0), height = ih.readUInt32BE(4);
  assert.deepEqual([...ih.subarray(8)], [8, 6, 0, 0, 0], '8-bit RGBA, no interlace');
  const raw = zlib.inflateSync(chunks[1].data), stride = width * 4;
  assert.equal(raw.length, (stride + 1) * height);
  const rgba = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    assert.equal(raw[y * (stride + 1)], 0, 'rows unfiltered');
    raw.copy(rgba, y * stride, y * (stride + 1) + 1, (y + 1) * (stride + 1));
  }
  return {width, height, rgba};
}
const pixel = (img, x, y) => [...img.rgba.subarray((y * img.width + x) * 4, (y * img.width + x) * 4 + 4)];

test('the icons: 16, 48 and 128 pixel PNGs, each decoding pixel for pixel to the mark build.js draws', () => {
  assert.deepEqual(ICON_SIZES, [16, 48, 128]);
  for (const size of ICON_SIZES) {
    const img = decodePng(read(`icon${size}.png`));
    assert.deepEqual([img.width, img.height], [size, size]);
    assert.ok(img.rgba.equals(iconPixels(size)), `icon${size}.png is the mark build.js draws`);
    assert.ok(renderIconPng(size).equals(renderIconPng(size)), 'the same bytes every time');
    assert.ok(decodePng(renderIconPng(size)).rgba.equals(img.rgba));
  }
  // what the mark is: an emerald square, a dark G across its middle, and (at 128) the store's transparent margin
  const big = decodePng(read('icon128.png'));
  assert.deepEqual(pixel(big, 0, 0), [0, 0, 0, 0]);
  assert.deepEqual(pixel(big, 15, 64), [0, 0, 0, 0]);
  assert.deepEqual(pixel(big, 112, 64), [0, 0, 0, 0]);
  assert.deepEqual(pixel(big, 24, 64), [0x3d, 0xdc, 0x97, 255], 'emerald inside the square');
  assert.deepEqual(pixel(big, 87, 64), [0x07, 0x09, 0x0e, 255], 'the G\'s bar');
  assert.deepEqual(pixel(big, 54, 64), [0x3d, 0xdc, 0x97, 255], 'the G\'s open middle, left of its bar');
  assert.deepEqual(pixel(big, 64, 42), [0x07, 0x09, 0x0e, 255], 'the G\'s top');
  assert.deepEqual(pixel(big, 85, 47), [0x3d, 0xdc, 0x97, 255], 'the G\'s opening, upper right');
  const small = decodePng(read('icon16.png'));
  assert.equal(pixel(small, 8, 8)[3], 255);
  assert.throws(() => iconPixels(32), RangeError);
});

function unzip(buf) {
  const end = buf.length - 22;
  assert.equal(buf.readUInt32LE(end), 0x06054b50, 'end of central directory');
  const count = buf.readUInt16LE(end + 10), size = buf.readUInt32LE(end + 12), start = buf.readUInt32LE(end + 16);
  assert.equal(start + size, end);
  const entries = [];
  for (let at = start, i = 0; i < count; i++) {
    assert.equal(buf.readUInt32LE(at), 0x02014b50);
    const method = buf.readUInt16LE(at + 10), date = buf.readUInt16LE(at + 14), time = buf.readUInt16LE(at + 12), crc = buf.readUInt32LE(at + 16);
    const packed = buf.readUInt32LE(at + 20), length = buf.readUInt32LE(at + 24), nameLength = buf.readUInt16LE(at + 28);
    const extra = buf.readUInt16LE(at + 30), comment = buf.readUInt16LE(at + 32), offset = buf.readUInt32LE(at + 42);
    const name = buf.toString('latin1', at + 46, at + 46 + nameLength);
    assert.equal(buf.readUInt32LE(offset), 0x04034b50, `${name}: local header`);
    assert.equal(buf.toString('latin1', offset + 30, offset + 30 + nameLength), name);
    const body = buf.subarray(offset + 30 + nameLength + buf.readUInt16LE(offset + 28), offset + 30 + nameLength + buf.readUInt16LE(offset + 28) + packed);
    const data = method === 8 ? zlib.inflateRawSync(body) : Buffer.from(body);
    assert.ok([0, 8].includes(method));
    assert.equal(data.length, length);
    assert.equal(ZCRC(data), crc, `${name}: CRC`);
    entries.push({name, data, date, time, extra, comment});
    at += 46 + nameLength + extra + comment;
  }
  return entries;
}

test('the Chrome Web Store package: the six runtime files, in order, byte for byte, dated 1980-01-01; the same bytes every build', () => {
  assert.deepEqual(PACKAGE_FILES, ['manifest.json', 'content.js', 'styles.css', 'icon16.png', 'icon48.png', 'icon128.png']);
  const zip = buildStoreZip();
  assert.ok(zip.equals(buildStoreZip()), 'deterministic');
  const entries = unzip(zip);
  assert.deepEqual(entries.map(e => e.name), PACKAGE_FILES);
  for (const e of entries) {
    assert.ok(e.data.equals(read(e.name)), `${e.name} as it is here`);
    assert.deepEqual([e.date, e.time, e.extra, e.comment], [(1 << 5) | 1, 0, 0, 0], e.name);
  }
  assert.ok(!entries.some(e => /README|build\.js|test/i.test(e.name)), 'nothing but what the browser runs');
  assert.ok(zip.length < 64 * 1024, `${zip.length} bytes`);
  // the writer refuses a path, so the package can only hold files at its root
  for (const name of ['../x', 'a/b.js', '', 'x y']) assert.throws(() => zipFiles([{name, data: Buffer.from('x')}]), TypeError, name);
  // the build command writes the same package where it is told
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gitbills-extension-')), 'package.zip');
  try {
    const said = execFileSync(process.execPath, [path.join(DIR, 'build.js'), '--out', out], {encoding: 'utf8'});
    assert.ok(fs.readFileSync(out).equals(zip));
    assert.match(said, /^.*package\.zip\n\d+ bytes, sha256 [0-9a-f]{64}\nmanifest\.json content\.js styles\.css icon16\.png icon48\.png icon128\.png\n$/);
  } finally {
    fs.rmSync(path.dirname(out), {recursive: true, force: true});
  }
});

// ======================================================================================================================
// A small stand-in for GitHub's DOM
// ======================================================================================================================
class FakeText {
  constructor(value) { this.nodeType = 3; this.data = String(value); this.parentNode = null; }
  get textContent() { return this.data; }
}
class FakeElement {
  constructor(doc, tag) {
    this.nodeType = 1;
    this.doc = doc;
    this.localName = String(tag).toLowerCase();
    this.attrs = new Map();
    this.childNodes = [];
    this.parentNode = null;
    const el = this;
    this.styles = new Map();
    this.style = {setProperty(name, value) { el.styles.set(String(name), String(value)); doc.styleCalls++; }};
  }
  get className() { return this.getAttribute('class') ?? ''; }
  set className(v) { this.setAttribute('class', v); }
  setAttribute(name, value) { this.doc.attributeNames.add(String(name)); this.attrs.set(String(name), String(value)); }
  getAttribute(name) { return this.attrs.has(name) ? this.attrs.get(name) : null; }
  hasAttribute(name) { return this.attrs.has(name); }
  get textContent() { return this.childNodes.map(c => c.textContent).join(''); }
  set textContent(v) {
    for (const c of this.childNodes) c.parentNode = null;
    this.childNodes = [];
    if (String(v) !== '') this.appendChild(new FakeText(v));
  }
  get children() { return this.childNodes.filter(c => c.nodeType === 1); }
  get firstChild() { return this.childNodes[0] ?? null; }
  get nextSibling() {
    const p = this.parentNode;
    return p ? p.childNodes[p.childNodes.indexOf(this) + 1] ?? null : null;
  }
  appendChild(child) { return this.insertBefore(child, null); }
  insertBefore(child, ref) {
    if (child.parentNode) child.parentNode.removeChild(child);
    const at = ref === null || ref === undefined ? this.childNodes.length : this.childNodes.indexOf(ref);
    if (at < 0) throw new Error('insertBefore: the reference node is not a child');
    this.childNodes.splice(at, 0, child);
    child.parentNode = this;
    return child;
  }
  removeChild(child) {
    const at = this.childNodes.indexOf(child);
    if (at < 0) throw new Error('removeChild: not a child');
    this.childNodes.splice(at, 1);
    child.parentNode = null;
    return child;
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
  querySelectorAll(selector) { return queryAll(descendants(this), selector); }
  get innerHTML() { return this.doc.trap('innerHTML'); }
  set innerHTML(v) { this.doc.trap('innerHTML'); }
  get outerHTML() { return this.doc.trap('outerHTML'); }
  set outerHTML(v) { this.doc.trap('outerHTML'); }
  insertAdjacentHTML() { this.doc.trap('insertAdjacentHTML'); }
}
function descendants(root) {
  const out = [];
  const walk = n => { for (const c of n.childNodes) if (c.nodeType === 1) { out.push(c); walk(c); } };
  walk(root);
  return out;
}
// tag, #id, .class, [attr] and [attr="value"], joined by spaces, in a comma list; anything else throws.
function parseCompound(sel) {
  const c = {tag: null, ids: [], classes: [], attrs: []};
  let i = 0;
  const name = () => {
    const start = i;
    while (i < sel.length && /[A-Za-z0-9_-]/.test(sel[i])) i++;
    if (i === start) throw new Error(`selector not read: ${sel}`);
    return sel.slice(start, i);
  };
  if (/[A-Za-z]/.test(sel[0])) c.tag = name().toLowerCase();
  while (i < sel.length) {
    const ch = sel[i++];
    if (ch === '#') c.ids.push(name());
    else if (ch === '.') c.classes.push(name());
    else if (ch === '[') {
      const end = sel.indexOf(']', i);
      if (end < 0) throw new Error(`selector not read: ${sel}`);
      const body = sel.slice(i, end);
      i = end + 1;
      const eq = body.indexOf('=');
      c.attrs.push(eq < 0 ? {name: body, value: null} : {name: body.slice(0, eq), value: body.slice(eq + 1).replace(/^"|"$/g, '')});
    } else throw new Error(`selector not read: ${sel}`);
  }
  return c;
}
function matchesCompound(el, c) {
  if (c.tag && el.localName !== c.tag) return false;
  if (c.ids.some(id => el.getAttribute('id') !== id)) return false;
  const classes = (el.getAttribute('class') ?? '').split(' ').filter(Boolean);
  if (c.classes.some(k => !classes.includes(k))) return false;
  return c.attrs.every(a => el.hasAttribute(a.name) && (a.value === null || el.getAttribute(a.name) === a.value));
}
function matchesComplex(el, parts) {
  if (!matchesCompound(el, parts[parts.length - 1])) return false;
  let i = parts.length - 2;
  for (let up = el.parentNode; i >= 0 && up && up.nodeType === 1; up = up.parentNode) if (matchesCompound(up, parts[i])) i--;
  return i < 0;
}
function queryAll(candidates, selector) {
  const groups = String(selector).split(',').map(s => s.trim().split(' ').filter(Boolean).map(parseCompound));
  return candidates.filter(el => groups.some(parts => matchesComplex(el, parts)));
}
class FakeDocument {
  constructor() {
    this.traps = [];
    this.attributeNames = new Set();
    this.created = [];
    this.listeners = {};
    this.observers = [];
    this.styleCalls = 0;
    this.documentElement = new FakeElement(this, 'html');
    this.head = this.documentElement.appendChild(new FakeElement(this, 'head'));
    this.body = this.documentElement.appendChild(new FakeElement(this, 'body'));
  }
  trap(what) {
    this.traps.push(what);
    throw new Error(`${what} is never used`);
  }
  createElement(tag) {
    const el = new FakeElement(this, tag);
    this.created.push(el.localName);
    return el;
  }
  getElementById(id) { return [this.documentElement, ...descendants(this.documentElement)].find(e => e.getAttribute('id') === id) ?? null; }
  querySelector(selector) { return this.querySelectorAll(selector)[0] ?? null; }
  querySelectorAll(selector) { return queryAll([this.documentElement, ...descendants(this.documentElement)], selector); }
  addEventListener(type, fn) { (this.listeners[type] ??= []).push(fn); }
  dispatch(type) { for (const fn of this.listeners[type] ?? []) fn({type}); }
}
function make(doc, tag, attrs = {}, ...children) {
  const el = new FakeElement(doc, tag);
  for (const [k, v] of Object.entries(attrs)) el.attrs.set(k, String(v));
  for (const c of children) el.appendChild(typeof c === 'string' ? new FakeText(c) : c);
  return el;
}
// GitHub's page: the octolytics meta tags (null leaves one out), a visibility label, and the React pull request header
// or the React list.
function githubPage(pathname, opts = {}) {
  const doc = new FakeDocument();
  const page = {doc, location: {pathname}};
  page.render = (p, {pub = 'true', nwo = 'acme/widgets', label = null} = {}) => {
    page.location.pathname = p;
    for (const c of [...doc.head.childNodes]) doc.head.removeChild(c);
    for (const c of [...doc.body.childNodes]) doc.body.removeChild(c);
    if (pub !== null) doc.head.appendChild(make(doc, 'meta', {name: 'octolytics-dimension-repository_public', content: pub}));
    if (nwo !== null) doc.head.appendChild(make(doc, 'meta', {name: 'octolytics-dimension-repository_nwo', content: nwo}));
    if (label) doc.body.appendChild(make(doc, 'div', {id: 'repository-container-header'}, make(doc, 'span', {class: 'Label Label--secondary'}, label)));
    const main = doc.body.appendChild(make(doc, 'main', {id: 'js-repo-pjax-container'}));
    if (p.includes('/pull/')) {
      main.appendChild(make(doc, 'div', {'data-component': 'PageHeader'},
        make(doc, 'div', {'data-component': 'TitleArea'}, make(doc, 'h1', {}, 'Tidy the pager')),
        make(doc, 'div', {'data-component': 'PageHeader.Description'}, make(doc, 'span', {}, 'Open'))));
    } else {
      main.appendChild(make(doc, 'div', {'data-hpc': 'true'}, make(doc, 'div', {class: 'list'}, 'Pull requests')));
    }
    return page;
  };
  return page.render(pathname, opts);
}
function makeClock() {
  let now = Date.parse('2026-12-06T12:00:00Z'), seq = 0;
  const timers = new Map();
  return {
    now: () => now,
    setTimeout: (fn, ms) => { const id = ++seq; timers.set(id, {at: now + Math.max(0, Number(ms) || 0), fn}); return id; },
    clearTimeout: id => { timers.delete(id); },
    advance(ms) {
      const end = now + ms;
      for (;;) {
        let next = null;
        for (const [id, t] of timers) if (t.at <= end && (next === null || t.at < next[1].at)) next = [id, t];
        if (next === null) break;
        timers.delete(next[0]);
        now = next[1].at;
        next[1].fn();
      }
      now = end;
    },
  };
}
const settle = () => new Promise(resolve => setImmediate(resolve));
// content.js on a page, as Chrome runs a content script: fetch, no GM_ API.
function boot(page) {
  const clock = makeClock();
  const calls = [];
  const fetchStub = (url, init = {}) => {
    const call = {url: String(url), init, aborted: false};
    calls.push(call);
    return new Promise((resolve, reject) => {
      call.respond = (status, body) => resolve({status, text: async () => body});
      init.signal?.addEventListener('abort', () => { call.aborted = true; reject(new Error('aborted')); });
    });
  };
  const doc = page.doc;
  const windowListeners = {};
  class FakeMutationObserver {
    constructor(callback) { this.callback = callback; }
    observe() { doc.observers.push(this); }
  }
  const sandbox = {document: doc, location: page.location, Date: {now: clock.now}, setTimeout: clock.setTimeout, clearTimeout: clock.clearTimeout,
    AbortController, MutationObserver: FakeMutationObserver, fetch: fetchStub, addEventListener: (type, fn) => { (windowListeners[type] ??= []).push(fn); }};
  sandbox.window = sandbox;
  const context = vm.createContext(sandbox);
  new vm.Script(CONTENT, {filename: 'content.js'}).runInContext(context);
  return {clock, calls, context, pass: () => clock.advance(150), popstate: () => { for (const fn of windowListeners.popstate ?? []) fn({}); },
    redraw: () => { for (const o of doc.observers) o.callback([], o); }};
}
function barOf(doc) {
  const bars = doc.querySelectorAll(`#${BAR_ID}`);
  assert.ok(bars.length <= 1, `one bar at most, found ${bars.length}`);
  if (!bars.length) return null;
  return {el: bars[0], key: bars[0].getAttribute('data-gitbills-key'),
    parts: bars[0].children.map(c => ({tag: c.localName, cls: c.className, text: c.textContent, ...(c.getAttribute('href') ? {href: c.getAttribute('href')} : {})}))};
}
const words = doc => barOf(doc)?.parts.map(p => p.text) ?? null;

// A receipt as https://gitbills.com/<owner>/<repo>/pull/<number>?format=json serves it (the fields the overlay reads,
// and some it never shows).
const receipt = (over = {}) => JSON.stringify({protocol: 'gitbills-pr-receipt/1', repo: 'acme/widgets', repo_display: 'acme/widgets', pr_number: 7,
  receipt_url: 'https://gitbills.com/acme/widgets/pull/7', verdict: 'awaiting_maintainer_vouch', verdict_label: 'AWAITING MAINTAINER VOUCH',
  title: 'fix: tidy the pager', author: 'newbie', author_association: 'NONE', is_bot: false,
  layer1: {protocol: 'gitbills-slop-gate/1', score: 4, flagged: false, reasons: []},
  security: {risk_grade: 'A', risk_score: 0, signal_count: 0, rules_checked: 14, signals: []},
  author_github_record: {login: 'newbie', external_merged_prs: 4, external_closed_unmerged_prs: 1, external_resolved_prs: 5, external_merge_rate: 0.8,
    recent_7d_external_prs: 2, burst_warning: false, standing_tier: 'emerging_contributor', passport_url: 'https://gitbills.com/contributors/newbie'},
  agents_policy: {detected: true, path: 'AGENTS.md', source: 'explicit_section', status: 'blocked_policy', passes: false,
    violation_codes: ['missing_linked_issue'], policy_url: 'https://gitbills.com/policy/acme/widgets'},
  persisted: false, ...over});
const LINKS = n => [{tag: 'a', cls: 'gitbills-cta', text: 'Full Receipt ->', href: `https://gitbills.com/acme/widgets/pull/${n}`},
  {tag: 'a', cls: 'gitbills-cta', text: 'Queue ->', href: 'https://gitbills.com/acme/widgets'}];

// ======================================================================================================================
// content.js on github.com
// ======================================================================================================================
test('content.js, a public pull request: one anonymous read of the receipt, then fixed words and fixed links under the title', async () => {
  const page = githubPage('/acme/widgets/pull/7');
  const t = boot(page);
  assert.deepEqual(t.calls.map(c => c.url), ['https://gitbills.com/acme/widgets/pull/7?format=json']);
  const init = t.calls[0].init;
  assert.deepEqual([init.method, init.credentials, init.redirect, init.referrerPolicy, init.headers.Accept], ['GET', 'omit', 'error', 'no-referrer', 'application/json']);
  assert.deepEqual(words(page.doc), ['GitBills', 'CHECKING', 'Full Receipt ->', 'Queue ->']);
  t.calls[0].respond(200, receipt());
  await settle();
  const bar = barOf(page.doc);
  assert.deepEqual(bar.parts, [
    {tag: 'span', cls: 'gitbills-brand', text: 'GitBills'},
    {tag: 'span', cls: 'gitbills-pill gitbills-pill-vouch', text: 'NEEDS VOUCH'},
    {tag: 'span', cls: 'gitbills-item', text: 'Security A'},
    {tag: 'span', cls: 'gitbills-item', text: 'Tripwire clean'},
    {tag: 'span', cls: 'gitbills-item', text: 'AGENTS.md Violated'},
    {tag: 'a', cls: 'gitbills-item gitbills-link', text: `4 external merges (80%)${DOT}2 in 7d`, href: 'https://gitbills.com/contributors/newbie'},
    ...LINKS(7),
  ]);
  assert.equal(bar.el.parentNode.getAttribute('data-component'), 'PageHeader.Description');
  for (const a of descendants(bar.el).filter(e => e.localName === 'a')) assert.deepEqual([a.getAttribute('rel'), a.getAttribute('target')], ['noopener noreferrer', '_blank']);
  assert.equal(page.doc.styleCalls, 0, 'the look is styles.css\'s');
  assert.deepEqual([...new Set(page.doc.created)].sort(), ['a', 'div', 'span']);
  assert.deepEqual([...page.doc.attributeNames].filter(n => !SCRIPT_ATTRIBUTES.has(n)), []);
  assert.deepEqual(page.doc.traps, []);
  // the other verdicts, a pass, and a burst
  const other = githubPage('/acme/widgets/pull/7');
  const o = boot(other);
  o.calls[0].respond(200, receipt({verdict: 'attention_required', security: {risk_grade: 'C'}, layer1: {flagged: true},
    agents_policy: {detected: true, passes: true, status: 'pass'}, author_github_record: {login: 'newbie', external_merged_prs: 1, external_merge_rate: 1,
      recent_7d_external_prs: 16, burst_warning: true}}));
  await settle();
  assert.deepEqual(words(other.doc), ['GitBills', 'ATTENTION', 'Security C', 'Tripwire flagged', 'AGENTS.md Pass', `1 external merge (100%)${DOT}16 in 7d`, '[Burst]',
    'Full Receipt ->', 'Queue ->']);
  const ready = githubPage('/acme/widgets/pull/7');
  const r = boot(ready);
  r.calls[0].respond(200, receipt({verdict: 'ready_for_review', agents_policy: null, author_github_record: null}));
  await settle();
  assert.deepEqual(barOf(ready.doc).parts.slice(1, 4).map(p => [p.cls, p.text]), [['gitbills-pill gitbills-pill-ready', 'READY FOR REVIEW'],
    ['gitbills-item', 'Security A'], ['gitbills-item', 'Tripwire clean']]);
});

test('content.js, a private or internal repository (or a page that does not say public, for this repository): zero reads, nothing built', async () => {
  for (const p of ['/acme/widgets/pull/7', '/acme/widgets/pulls']) {
    for (const v of [{pub: 'false'}, {pub: null}, {nwo: null}, {nwo: 'acme/elsewhere'}, {label: 'Private'}, {label: 'Internal'}]) {
      const page = githubPage(p, v);
      const t = boot(page);
      for (const type of ['turbo:load', 'pjax:end', 'soft-nav:end']) page.doc.dispatch(type);
      t.popstate();
      t.redraw();
      t.clock.advance(60_000);
      await settle();
      assert.deepEqual([t.calls.length, page.doc.created.length], [0, 0], `${p} ${JSON.stringify(v)}`);
      assert.equal(page.doc.getElementById(BAR_ID), null);
      assert.equal(page.doc.getElementById(BUTTON_ID), null);
    }
  }
  // from a public pull request to a private one: the private name is never read, and the bar goes
  const page = githubPage('/acme/widgets/pull/7');
  const t = boot(page);
  t.calls[0].respond(200, receipt());
  await settle();
  page.render('/acme/secret-plans/pull/1', {pub: 'false', nwo: 'acme/secret-plans'});
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.deepEqual(t.calls.map(c => c.url), ['https://gitbills.com/acme/widgets/pull/7?format=json']);
  assert.equal(barOf(page.doc), null);
});

test('content.js, a hostile receipt: script tags and javascript: links reach the page only as fixed words and fixed links', async () => {
  const HOSTILE = '<script>alert(1)</script>', JS_LINK = 'javascript:alert(1)';
  const cases = [
    [receipt({verdict: 'ready_for_review', title: HOSTILE, author: JS_LINK, receipt_url: JS_LINK, security: {risk_grade: `<img src=x onerror=alert(1)>`},
      layer1: {flagged: HOSTILE}, agents_policy: {detected: true, passes: HOSTILE, policy_url: JS_LINK},
      author_github_record: {login: JS_LINK, external_merged_prs: 3, recent_7d_external_prs: 1, external_merge_rate: 0.5, passport_url: JS_LINK}}),
    ['GitBills', 'READY FOR REVIEW', 'Security ?', 'AGENTS.md Violated', 'Full Receipt ->', 'Queue ->']],
    [receipt({verdict: HOSTILE}), ['GitBills', 'UNAVAILABLE', 'Full Receipt ->', 'Queue ->']],
    [receipt({verdict: 'constructor'}), ['GitBills', 'UNAVAILABLE', 'Full Receipt ->', 'Queue ->']],
    [receipt({pr_number: 8}), ['GitBills', 'UNAVAILABLE', 'Full Receipt ->', 'Queue ->']],
    [receipt({repo: 'evil/widgets'}), ['GitBills', 'UNAVAILABLE', 'Full Receipt ->', 'Queue ->']],
    [`<html>${HOSTILE}</html>`, ['GitBills', 'UNAVAILABLE', 'Full Receipt ->', 'Queue ->']],
    [`{"${PROTO}":{"polluted":"yes"},"protocol":"gitbills-pr-receipt/1","repo":"acme/widgets","pr_number":7,"verdict":"attention_required"}`,
      ['GitBills', 'ATTENTION', 'Security ?', 'Full Receipt ->', 'Queue ->']],
  ];
  for (const [body, want] of cases) {
    const page = githubPage('/acme/widgets/pull/7');
    const t = boot(page);
    t.calls[0].respond(200, body);
    await settle();
    assert.deepEqual(words(page.doc), want, body.slice(0, 60));
    for (const el of descendants(barOf(page.doc).el)) {
      assert.ok(['span', 'a'].includes(el.localName));
      if (el.localName === 'a') assert.match(el.getAttribute('href'), ALLOWED_HREF_RE);
      assert.doesNotMatch(el.textContent, /<|script|javascript|alert|onerror|img/i);
    }
    assert.deepEqual(page.doc.traps, []);
    assert.equal(vm.runInContext('({}).polluted', t.context), undefined);
  }
  // a status other than 200: a fixed note
  for (const [status, word] of [[404, 'NO RECEIPT'], [422, 'TOO LARGE TO SCAN'], [429, 'BUSY'], [502, 'UNAVAILABLE']]) {
    const page = githubPage('/acme/widgets/pull/7');
    const t = boot(page);
    t.calls[0].respond(status, JSON.stringify({error: HOSTILE, message: HOSTILE}));
    await settle();
    assert.equal(words(page.doc)[1], word);
  }
  // no answer in 8 seconds: the read is cancelled
  const page = githubPage('/acme/widgets/pull/7');
  const t = boot(page);
  t.clock.advance(8000);
  await settle();
  assert.deepEqual([words(page.doc)[1], t.calls[0].init.signal.aborted], ['UNAVAILABLE', true]);
});

test('content.js, the pull request list: one Triage Queue on GitBills link above the list, and no read', () => {
  const page = githubPage('/acme/widgets/pulls');
  const t = boot(page);
  const links = page.doc.querySelectorAll(`#${BUTTON_ID}`);
  assert.equal(links.length, 1);
  const a = links[0];
  assert.deepEqual([a.textContent, a.getAttribute('href'), a.getAttribute('rel'), a.className],
    ['Triage Queue on GitBills ->', 'https://gitbills.com/acme/widgets', 'noopener noreferrer', 'gitbills-queue-btn']);
  assert.equal(a.nextSibling.getAttribute('data-hpc'), 'true', 'right above the list');
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.deepEqual(page.doc.querySelectorAll(`#${BUTTON_ID}`), [a]);
  assert.equal(t.calls.length, 0);
});

test('content.js, GitHub\'s navigation: one bar, always the current pull request\'s; a read left behind is cancelled', async () => {
  const page = githubPage('/acme/widgets/pull/7');
  const t = boot(page);
  t.calls[0].respond(200, receipt());
  await settle();
  // the address moves on while the old header (and its bar) stays
  page.location.pathname = '/acme/widgets/pull/8';
  page.doc.dispatch('turbo:load');
  page.doc.dispatch('pjax:end');
  t.pass();
  assert.equal(page.doc.querySelectorAll(`#${BAR_ID}`).length, 1);
  assert.deepEqual([barOf(page.doc).key, words(page.doc)[1]], ['acme/widgets#8', 'CHECKING']);
  // and on again before PR #8 answers: its read is cancelled and never drawn
  page.render('/acme/widgets/pull/9');
  page.doc.dispatch('turbo:load');
  t.pass();
  assert.ok(t.calls[1].aborted);
  t.calls[2].respond(200, receipt({pr_number: 9, verdict: 'ready_for_review'}));
  await settle();
  assert.deepEqual([barOf(page.doc).key, words(page.doc)[1]], ['acme/widgets#9', 'READY FOR REVIEW']);
  assert.deepEqual(barOf(page.doc).parts.slice(-2), LINKS(9));
  // back to PR #7 within two minutes: drawn from memory, no read
  page.render('/acme/widgets/pull/7');
  t.popstate();
  t.pass();
  assert.equal(words(page.doc)[1], 'NEEDS VOUCH');
  assert.equal(t.calls.length, 3);
  // GitHub redraws the header without the bar: one more pass puts it back, still no read
  const header = page.doc.querySelector('[data-component="PageHeader.Description"]');
  header.removeChild(barOf(page.doc).el);
  t.redraw();
  t.pass();
  assert.equal(words(page.doc)[1], 'NEEDS VOUCH');
  assert.equal(t.calls.length, 3);
});

// ======================================================================================================================
// The files themselves
// ======================================================================================================================
const newFileDiff = (file, body) => {
  const lines = body.split('\n');
  if (lines.at(-1) === '') lines.pop();
  return [`diff --git a/${file} b/${file}`, 'new file mode 100644', '--- /dev/null', `+++ b/${file}`, `@@ -0,0 +1,${lines.length} @@`, ...lines.map(l => `+${l}`)].join('\n') + '\n';
};

test('content.js and styles.css: no HTML parser, no code from a string, no storage, one fetch; a rule for every class, under the overlay\'s ids', () => {
  assert.match(CONTENT, /^\/\/ GitBills \(gitbills-userscript\/1\): the Chrome extension's content script, the overlay https:\/\/gitbills\.com\/github\.user\.js serves\.\n/);
  assert.doesNotMatch(CONTENT, /innerHTML|outerHTML|insertAdjacentHTML|\beval\s*\(|new\s+Function|document\.write|localStorage|sessionStorage|indexedDB|document\.cookie|XMLHttpRequest|WebSocket|sendBeacon|postMessage|chrome\.|browser\./);
  assert.equal((CONTENT.match(/\bfetch\(/g) ?? []).length, 1);
  assert.match(CONTENT, /"origin":"https:\/\/gitbills\.com"/);
  assert.match(CONTENT, /"styles":null\}\);\n$/);
  new vm.Script(CONTENT, {filename: 'content.js'});
  const used = [...CONTENT.matchAll(/'(gitbills-[a-z -]+)'/g)].flatMap(m => m[1].split(' ')).filter(c => c !== BAR_ID && !c.endsWith('-'));
  for (const tone of ['ready', 'vouch', 'attention', 'neutral']) used.push(`gitbills-pill-${tone}`);
  const selectors = [...STYLES.matchAll(/^([^\s{}][^{}\n]*) \{$/gm)].map(m => m[1]);
  for (const cls of new Set(used)) {
    const want = cls === 'gitbills-bar' ? `#${BAR_ID}.gitbills-bar` : cls === 'gitbills-queue-btn' ? `#${BUTTON_ID}.gitbills-queue-btn` : `#${BAR_ID} .${cls}`;
    assert.ok(selectors.includes(want), `${cls} is styled`);
  }
  for (const rule of STYLES.replace(/\/\*[\s\S]*?\*\//g, '').split('}').map(r => r.split('{')[0].trim()).filter(Boolean)) {
    for (const sel of rule.split(',')) assert.match(sel.trim(), /^#gitbills-(?:inline-bar|queue-btn)\b/, sel);
  }
  assert.doesNotMatch(STYLES, /@import|url\(|expression\(|behavior:|-moz-binding|javascript:|!important/i);
});

test('the extension\'s files pass GitBills\' own preflight: no security signal, no slop', () => {
  // what ships (this test runs content.js in node:vm, which the preflight rightly notes as an info signal)
  const files = ['manifest.json', 'content.js', 'styles.css', 'build.js', 'README.md'];
  const diff = files.map(f => newFileDiff(`extension/${f}`, text(f))).join('');
  const r = evaluatePreflight({diff, title: 'Add the Chrome extension: inline PR receipt overlay for github.com', body: 'Adds extension/ and its tests.'});
  assert.deepEqual([r.verdict, r.signal_count, r.slop_reasons], ['ready', 0, []], JSON.stringify(r.signals));
  const readme = text('README.md');
  for (const s of ['"permissions": []', 'https://gitbills.com/*', 'Load unpacked', 'chrome://extensions', 'edge://extensions', 'brave://extensions', 'arc://extensions',
    'https://gitbills.com/github.user.js', 'node extension/build.js']) assert.ok(readme.includes(s), s);
});

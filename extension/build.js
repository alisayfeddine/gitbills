// The extension's icons and its Chrome Web Store package, with the standard library only.
//   node extension/build.js                 writes dist/gitbills-chrome-extension-v<version>.zip from the files here
//   node extension/build.js --out <file>    writes the package to <file>
//   node extension/build.js --icons         redraws icon16.png, icon48.png and icon128.png first
// The icons are GitBills' mark (gitbills.com's tab icon: an emerald rounded square and a dark G), drawn here pixel by
// pixel and written as PNG with zlib. The package holds PACKAGE_FILES only, in that order, each dated 1980-01-01, so
// the same files always make the same bytes.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import {fileURLToPath} from 'node:url';

export const EXTENSION_DIR = path.dirname(fileURLToPath(import.meta.url));
export const ICON_SIZES = Object.freeze([16, 48, 128]);
export const PACKAGE_FILES = Object.freeze(['manifest.json', 'content.js', 'styles.css', 'icon16.png', 'icon48.png', 'icon128.png']);
export const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

// ---------- CRC-32 (PNG chunks and ZIP entries share it) ----------
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
export function crc32(buf) {
  let c = 0xffffffff;
  for (const byte of buf) c = CRC_TABLE[(c ^ byte) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// ---------- the mark, at 64 units: a rounded square (corner radius 14) and a G stroked 7 wide ----------
// Only + - * / and comparisons, which IEEE 754 rounds the same on every machine and every Node: the same pixels always.
const EMERALD = [0x3d, 0xdc, 0x97];
const INK = [0x07, 0x09, 0x0e];
const SAMPLES = 4;
const within = (u, v, x, y, r2) => (u - x) * (u - x) + (v - y) * (v - y) <= r2;
function insideSquare(u, v) {
  if (u < 0 || v < 0 || u > 64 || v > 64) return false;
  return within(u, v, u < 14 ? 14 : u > 50 ? 50 : u, v < 14 ? 14 : v > 50 ? 50 : v, 196);
}
// The G: an arc of radius 15 about (32, 32) from (41.6, 20.5) the long way round to (47, 32), then a bar to (34, 32),
// round caps and joins (12.25 is the half stroke, 3.5, squared). The arc leaves out the wedge between its two ends,
// the G's opening at the upper right: above the centre, and turned from the first end towards the second.
function onG(u, v) {
  const dx = u - 32, dy = v - 32, d2 = dx * dx + dy * dy;
  const opening = dy < 0 && 9.6 * dy + 11.5 * dx > 0;
  const arc = opening ? within(u, v, 41.6, 20.5, 12.25) || within(u, v, 47, 32, 12.25) : d2 >= 132.25 && d2 <= 342.25;
  const bar = u < 34 ? within(u, v, 34, 32, 12.25) : u > 47 ? within(u, v, 47, 32, 12.25) : dy * dy <= 12.25;
  return arc || bar;
}
/**
 * The icon's pixels: size x size RGBA, row by row. 16 and 48 fill the square; 128 draws the mark at 96x96 with 16
 * transparent pixels on each side, as the Chrome Web Store asks. Each pixel averages 4x4 samples.
 */
export function iconPixels(size) {
  if (!ICON_SIZES.includes(size)) throw new RangeError(`no icon of size ${size}`);
  const pad = size === 128 ? 16 : 0, art = size - 2 * pad;
  const rgba = Buffer.alloc(size * size * 4);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let inside = 0, ink = 0;
      for (let sy = 0; sy < SAMPLES; sy++) {
        for (let sx = 0; sx < SAMPLES; sx++) {
          const u = (x - pad + (sx + 0.5) / SAMPLES) * 64 / art, v = (y - pad + (sy + 0.5) / SAMPLES) * 64 / art;
          if (!insideSquare(u, v)) continue;
          inside++;
          if (onG(u, v)) ink++;
        }
      }
      const at = (y * size + x) * 4, mix = inside ? ink / inside : 0;
      for (let i = 0; i < 3; i++) rgba[at + i] = inside ? Math.round(EMERALD[i] + (INK[i] - EMERALD[i]) * mix) : 0;
      rgba[at + 3] = Math.round((inside / (SAMPLES * SAMPLES)) * 255);
    }
  }
  return rgba;
}
function pngChunk(type, data) {
  const head = Buffer.alloc(4);
  head.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'ascii'), data]);
  const tail = Buffer.alloc(4);
  tail.writeUInt32BE(crc32(body));
  return Buffer.concat([head, body, tail]);
}
/** The icon as a PNG file: 8-bit RGBA, no interlace, each row unfiltered, the image data deflated by zlib. */
export function renderIconPng(size) {
  const rgba = iconPixels(size), stride = size * 4;
  const raw = Buffer.alloc((stride + 1) * size);
  for (let y = 0; y < size; y++) rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  return Buffer.concat([PNG_SIGNATURE, pngChunk('IHDR', ihdr), pngChunk('IDAT', zlib.deflateSync(raw, {level: 9})), pngChunk('IEND', Buffer.alloc(0))]);
}

// ---------- the package: a ZIP of PACKAGE_FILES ----------
const DOS_DATE = (0 << 9) | (1 << 5) | 1;
const DOS_TIME = 0;
const isRootName = name => /^[A-Za-z0-9_.-]+$/.test(name);
// Whatever `isName` allows, a name never leaves the folder it is unpacked into: printable ASCII, no backslash, no
// leading "/", no "." or ".." segment.
const isSafeName = name => typeof name === 'string' && /^[\x21-\x7e]{1,255}$/.test(name) && !/\\|^\/|(?:^|\/)\.\.?(?:\/|$)/.test(name);
/**
 * A ZIP archive of [{name, data}], in that order: each entry deflated when that is smaller, else stored. A name is a
 * file at the archive's root, unless `isName` allows more (integrations/vscode/build.js: the folder paths of a .vsix).
 */
export function zipFiles(files, isName = isRootName) {
  const parts = [], central = [];
  let offset = 0;
  for (const {name, data} of files) {
    if (!isSafeName(name) || !isName(name)) throw new TypeError(`not a package file name: ${name}`);
    const nameBytes = Buffer.from(name, 'ascii');
    const deflated = zlib.deflateRawSync(data, {level: 9});
    const method = deflated.length < data.length ? 8 : 0;
    const body = method === 8 ? deflated : data;
    const crc = crc32(data);
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(DOS_TIME, 10);
    local.writeUInt16LE(DOS_DATE, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(body.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(nameBytes.length, 26);
    parts.push(local, nameBytes, body);
    const entry = Buffer.alloc(46);
    entry.writeUInt32LE(0x02014b50, 0);
    entry.writeUInt16LE(20, 4);
    entry.writeUInt16LE(20, 6);
    entry.writeUInt16LE(method, 10);
    entry.writeUInt16LE(DOS_TIME, 12);
    entry.writeUInt16LE(DOS_DATE, 14);
    entry.writeUInt32LE(crc, 16);
    entry.writeUInt32LE(body.length, 20);
    entry.writeUInt32LE(data.length, 24);
    entry.writeUInt16LE(nameBytes.length, 28);
    entry.writeUInt32LE(offset, 42);
    central.push(entry, nameBytes);
    offset += local.length + nameBytes.length + body.length;
  }
  const directory = Buffer.concat(central);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(directory.length, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...parts, directory, end]);
}
/** The Chrome Web Store package of the files in dir (PACKAGE_FILES, as they are on disk). */
export function buildStoreZip(dir = EXTENSION_DIR) {
  return zipFiles(PACKAGE_FILES.map(name => ({name, data: fs.readFileSync(path.join(dir, name))})));
}
export function manifestVersion(dir = EXTENSION_DIR) {
  return JSON.parse(fs.readFileSync(path.join(dir, 'manifest.json'), 'utf8')).version;
}

// ---------- the command ----------
function main(args) {
  const outAt = args.indexOf('--out');
  if (outAt !== -1 && !args[outAt + 1]) throw new Error('--out needs a file name');
  if (args.includes('--icons')) {
    for (const size of ICON_SIZES) fs.writeFileSync(path.join(EXTENSION_DIR, `icon${size}.png`), renderIconPng(size));
  }
  const out = outAt !== -1 ? path.resolve(args[outAt + 1])
    : path.join(EXTENSION_DIR, '..', 'dist', `gitbills-chrome-extension-v${manifestVersion()}.zip`);
  const zip = buildStoreZip();
  fs.mkdirSync(path.dirname(out), {recursive: true});
  fs.writeFileSync(out, zip);
  const sha256 = crypto.createHash('sha256').update(zip).digest('hex');
  process.stdout.write(`${out}\n${zip.length} bytes, sha256 ${sha256}\n${PACKAGE_FILES.join(' ')}\n`);
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv.slice(2));

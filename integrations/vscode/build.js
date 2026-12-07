// The .vsix of the VS Code extension (Cursor and Windsurf install it too), with the standard library only: no vsce.
//   node integrations/vscode/build.js                 writes dist/gitbills-vscode-v<version>.vsix
//   node integrations/vscode/build.js --out <file>    writes it to <file>
// A .vsix is an Open Packaging Conventions ZIP: [Content_Types].xml, the extension.vsixmanifest a gallery reads, and
// under extension/ the files VS Code installs (it reads extension/package.json, then unpacks extension/). The icon is
// extension/build.js's 128-pixel mark, drawn into the package (no second copy of it in this folder), LICENSE is the
// repository's, as LICENSE.txt (the name vsce gives it), and the ZIP is extension/build.js's: entries in a fixed order,
// each dated 1980-01-01, so the same files always make the same bytes.
'use strict';
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const {pathToFileURL} = require('url');

const DIR = __dirname;
const ROOT = path.join(DIR, '..', '..');
const SOURCE_FILES = Object.freeze(['package.json', 'extension.js', 'lib.js', 'README.md']);
const ENTRIES = Object.freeze(['extension.vsixmanifest', '[Content_Types].xml', ...SOURCE_FILES.map(f => `extension/${f}`),
  'extension/LICENSE.txt', 'extension/icon128.png']);
// OPC content types by file extension (ECMA-376 Part 2 names the extension without its dot).
const CONTENT_TYPES = Object.freeze({vsixmanifest: 'text/xml', json: 'application/json', js: 'application/javascript', md: 'text/markdown',
  txt: 'text/plain', png: 'image/png'});

const shared = () => import(pathToFileURL(path.join(ROOT, 'extension', 'build.js')).href);

/**
 * Whether a name is a clean package path: ASCII segments joined by "/", none of them empty, "." or "..", and so no
 * leading "/", backslash, drive, space or control character (yauzl, which VS Code unpacks with, refuses those too).
 */
function isPackagePath(name) {
  return typeof name === 'string' && name.length <= 255
    && name.split('/').every(seg => /^[A-Za-z0-9_.[\]-]+$/.test(seg) && seg !== '.' && seg !== '..');
}

/** A ZIP of [{name, data}] whose names may hold folders: each name checked by isPackagePath, written by zipFiles. */
async function zipTree(files) {
  for (const {name} of files) if (!isPackagePath(name)) throw new TypeError(`not a package path: ${JSON.stringify(name)}`);
  const {zipFiles} = await shared();
  return zipFiles(files, isPackagePath);
}

const xml = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');

/** extension.vsixmanifest (the PackageManifest 2.0.0 that vsce writes) from the extension's package.json. */
function vsixManifest(pkg) {
  const property = (id, value) => `      <Property Id="${id}" Value="${xml(value)}" />`;
  const asset = (type, file) => `    <Asset Type="${type}" Path="${xml(file)}" Addressable="true" />`;
  const icon = `extension/${pkg.icon}`;
  return ['<?xml version="1.0" encoding="utf-8"?>',
    '<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011" xmlns:d="http://schemas.microsoft.com/developer/vsx-schema-design/2011">',
    '  <Metadata>',
    `    <Identity Language="en-US" Id="${xml(pkg.name)}" Version="${xml(pkg.version)}" Publisher="${xml(pkg.publisher)}" />`,
    `    <DisplayName>${xml(pkg.displayName)}</DisplayName>`,
    `    <Description xml:space="preserve">${xml(pkg.description)}</Description>`,
    `    <Tags>${xml(pkg.keywords.join(','))}</Tags>`,
    `    <Categories>${xml(pkg.categories.join(','))}</Categories>`,
    '    <GalleryFlags>Public</GalleryFlags>',
    '    <Properties>',
    property('Microsoft.VisualStudio.Code.Engine', pkg.engines.vscode),
    property('Microsoft.VisualStudio.Code.ExtensionDependencies', ''),
    property('Microsoft.VisualStudio.Code.ExtensionPack', ''),
    property('Microsoft.VisualStudio.Code.ExtensionKind', pkg.extensionKind.join(',')),
    property('Microsoft.VisualStudio.Code.LocalizedLanguages', ''),
    property('Microsoft.VisualStudio.Code.ExecutesCode', 'true'),
    property('Microsoft.VisualStudio.Services.Links.Source', pkg.repository.url),
    property('Microsoft.VisualStudio.Services.Links.Getstarted', pkg.repository.url),
    property('Microsoft.VisualStudio.Services.Links.GitHub', pkg.repository.url),
    property('Microsoft.VisualStudio.Services.Links.Support', pkg.bugs.url),
    property('Microsoft.VisualStudio.Services.Links.Learn', pkg.homepage),
    property('Microsoft.VisualStudio.Services.GitHubFlavoredMarkdown', 'true'),
    property('Microsoft.VisualStudio.Services.Content.Pricing', 'Free'),
    '    </Properties>',
    '    <License>extension/LICENSE.txt</License>',
    `    <Icon>${xml(icon)}</Icon>`,
    '  </Metadata>',
    '  <Installation>',
    '    <InstallationTarget Id="Microsoft.VisualStudio.Code" />',
    '  </Installation>',
    '  <Dependencies />',
    '  <Assets>',
    asset('Microsoft.VisualStudio.Code.Manifest', 'extension/package.json'),
    asset('Microsoft.VisualStudio.Services.Content.Details', 'extension/README.md'),
    asset('Microsoft.VisualStudio.Services.Content.License', 'extension/LICENSE.txt'),
    asset('Microsoft.VisualStudio.Services.Icons.Default', icon),
    '  </Assets>',
    '</PackageManifest>', ''].join('\n');
}

/** [Content_Types].xml: one Default per file extension among the parts; a part with no known type is refused. */
function contentTypes(names) {
  const exts = [];
  for (const name of names) {
    const ext = /\.([a-z0-9]+)$/.exec(name)?.[1];
    if (!ext || !Object.hasOwn(CONTENT_TYPES, ext)) throw new TypeError(`no content type for ${JSON.stringify(name)}`);
    if (!exts.includes(ext)) exts.push(ext);
  }
  return ['<?xml version="1.0" encoding="utf-8"?>', '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
    ...exts.map(ext => `  <Default Extension="${ext}" ContentType="${CONTENT_TYPES[ext]}" />`), '</Types>', ''].join('\n');
}

/** The .vsix of the extension in `dir` (ENTRIES, in that order). */
async function buildVsix(dir = DIR) {
  const {renderIconPng} = await shared();
  const pkg = JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8'));
  const files = [...SOURCE_FILES.map(f => ({name: `extension/${f}`, data: fs.readFileSync(path.join(dir, f))})),
    {name: 'extension/LICENSE.txt', data: fs.readFileSync(path.join(ROOT, 'LICENSE'))},
    {name: `extension/${pkg.icon}`, data: renderIconPng(128)}];
  const manifest = {name: 'extension.vsixmanifest', data: Buffer.from(vsixManifest(pkg), 'utf8')};
  const types = {name: '[Content_Types].xml', data: Buffer.from(contentTypes([manifest, ...files].map(f => f.name)), 'utf8')};
  return zipTree([manifest, types, ...files]);
}

async function main(args) {
  const outAt = args.indexOf('--out');
  if (outAt !== -1 && !args[outAt + 1]) throw new Error('--out needs a file name');
  const {version} = JSON.parse(fs.readFileSync(path.join(DIR, 'package.json'), 'utf8'));
  const out = outAt !== -1 ? path.resolve(args[outAt + 1]) : path.join(ROOT, 'dist', `gitbills-vscode-v${version}.vsix`);
  const vsix = await buildVsix();
  fs.mkdirSync(path.dirname(out), {recursive: true});
  fs.writeFileSync(out, vsix);
  const sha256 = crypto.createHash('sha256').update(vsix).digest('hex');
  process.stdout.write(`${out}\n${vsix.length} bytes, sha256 ${sha256}\n${ENTRIES.join(' ')}\n`);
}
if (require.main === module) {
  main(process.argv.slice(2)).catch(e => { process.stderr.write(`${e.message}\n`); process.exitCode = 1; });
}

module.exports = {ENTRIES, SOURCE_FILES, CONTENT_TYPES, isPackagePath, zipTree, vsixManifest, contentTypes, buildVsix};

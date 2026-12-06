// `node --test test/` runs this file on Node 22+ (a directory argument is read as one entry point there): it loads
// every test/*.test.js, so the whole suite runs either way. `node --test` with no argument finds them too.
import {readdirSync} from 'node:fs';
import {dirname, join} from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
for (const name of readdirSync(here).filter(n => n.endsWith('.test.js')).sort()) {
  await import(pathToFileURL(join(here, name)).href);
}

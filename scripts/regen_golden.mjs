// Regenerate test/vectors/golden.json from the Node implementation after an intended behavior change:
//   node scripts/regen_golden.mjs
// Both test suites compare their reports with it, so Node and Python stay byte for byte alike.
import fs from 'node:fs';
import {VECTORS, GOLDEN_PATH, runVector, checkExpect} from '../test/helpers.js';

const golden = {};
let bad = 0;
for (const v of VECTORS) {
  const {report, terminal} = runVector(v);
  const problems = checkExpect(v, report);
  if (problems.length) { bad++; console.error(`${v.name}: ${problems.join('; ')}`); }
  golden[v.name] = {report, terminal};
}
if (bad) {
  console.error(`${bad} vector(s) miss their expectations: golden.json not written.`);
  process.exit(1);
}
// One compact line per vector: small, and a behavior change shows up as a one-line diff per vector.
const ascii = s => s.replace(/[\u0080-\uffff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
const lines = Object.entries(golden).map(([k, v]) => `${ascii(JSON.stringify(k))}: ${ascii(JSON.stringify(v))}`);
fs.writeFileSync(GOLDEN_PATH, `{\n${lines.join(',\n')}\n}\n`);
console.log(`wrote ${Object.keys(golden).length} golden reports`);

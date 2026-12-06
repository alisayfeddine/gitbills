#!/usr/bin/env node
// Entry point of the GitBills PR Gate (action.yml). The logic lives in action/gate.js; this file always runs it.
import {runAction, escData} from '../action/gate.js';
import {GitBillsError} from '../src/index.js';

try {
  process.exitCode = await runAction();
} catch (e) {
  process.stdout.write(`::error title=GitBills PR Gate::${escData(e instanceof GitBillsError ? e.message : String(e?.stack ?? e))}\n`);
  process.exitCode = 1;
}

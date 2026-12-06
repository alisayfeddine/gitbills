#!/usr/bin/env node
// gitbills: PR security X-Ray, AGENTS.md policy, queue triage and standing. Zero dependencies; Node 18+.
import {main} from '../src/cli.js';

process.exitCode = await main(process.argv.slice(2));

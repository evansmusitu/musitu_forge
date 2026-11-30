// Entry point for `node --test deploy/axiom_parity/cloudflare/tests/`.
//
// Node 22 treats a directory argument to --test as a module path rather than a folder
// to scan, so package.json in this folder names this file as "main" and it imports
// every *.test.mjs file. `node --test 'deploy/axiom_parity/cloudflare/tests/*.test.mjs'`
// runs the same files one process each.

import { readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const folder = new URL('./', import.meta.url);
const files = readdirSync(fileURLToPath(folder))
  .filter((name) => name.endsWith('.test.mjs'))
  .sort();

for (const name of files) {
  await import(new URL(name, folder).href);
}

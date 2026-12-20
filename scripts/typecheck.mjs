import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const IS_WIN = process.platform === 'win32';
const srcDtsPath = path.join(ROOT, 'src', 'index.d.ts');
const distDtsPath = path.join(ROOT, 'dist', 'index.d.ts');
const distEsmPath = path.join(ROOT, 'dist', 'glance-fp.esm.js');

const errors = [];

if (!fs.existsSync(srcDtsPath)) errors.push('Missing src/index.d.ts');
if (!fs.existsSync(distDtsPath)) errors.push('Missing dist/index.d.ts (run npm run build)');

if (errors.length === 0) {
  const srcDts = fs.readFileSync(srcDtsPath, 'utf8');
  const distDts = fs.readFileSync(distDtsPath, 'utf8');

  if (srcDts !== distDts) {
    errors.push('dist/index.d.ts is out of sync with src/index.d.ts (run npm run build)');
  }

  const mod = await import(pathToFileURL(distEsmPath).href);
  const runtimeExports = Object.keys(mod).filter((k) => k !== 'default').sort();
  const declaredFunctions = new Set(
    [...distDts.matchAll(/^export\s+function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/gm)].map((m) => m[1])
  );

  for (const name of runtimeExports) {
    if (!declaredFunctions.has(name)) {
      errors.push(`Runtime export "${name}" is missing from dist/index.d.ts`);
    }
  }
  for (const name of declaredFunctions) {
    if (!runtimeExports.includes(name)) {
      errors.push(`Declared function "${name}" in dist/index.d.ts is missing from runtime exports`);
    }
  }
  if (!/export\s+default\s+GlanceFP;/.test(distDts)) {
    errors.push('Missing default export in dist/index.d.ts');
  }
}

// Run TypeScript compiler if installed locally
const tscBin = path.join(ROOT, 'node_modules', '.bin', IS_WIN ? 'tsc.cmd' : 'tsc');
if (errors.length === 0 && fs.existsSync(tscBin)) {
  execFileSync(tscBin, ['--noEmit'], { cwd: ROOT, stdio: 'inherit', shell: IS_WIN });
}

if (errors.length > 0) {
  console.error('Typecheck failed:\n' + errors.map((e) => `  - ${e}`).join('\n'));
  process.exit(1);
}

console.log('Typecheck passed (d.ts parity verified).');
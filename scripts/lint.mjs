import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const IS_WIN = process.platform === 'win32';

function walk(dir, exts, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, exts, out);
    else if (exts.some((ext) => entry.name.endsWith(ext))) out.push(full);
  }
  return out;
}

// 1. Run oxlint automatically if installed locally
const oxlintBin = path.join(ROOT, 'node_modules', '.bin', IS_WIN ? 'oxlint.cmd' : 'oxlint');
if (fs.existsSync(oxlintBin)) {
  execFileSync(oxlintBin, ['src', 'test', 'scripts'], {
    cwd: ROOT,
    stdio: 'inherit',
    shell: IS_WIN,
  });
}

// 2. Built-in static checks (works with zero devDependencies installed)
const errors = [];
const srcFiles = walk(path.join(ROOT, 'src'), ['.js']);
const allJsFiles = [
  ...srcFiles,
  ...walk(path.join(ROOT, 'scripts'), ['.mjs']),
  ...walk(path.join(ROOT, 'test'), ['.mjs']),
];

for (const file of allJsFiles) {
  const rel = path.relative(ROOT, file);
  const code = fs.readFileSync(file, 'utf8');

  try {
    execFileSync(process.execPath, ['--check', file], { stdio: 'pipe' });
  } catch (err) {
    errors.push(`${rel}: syntax error: ${err.stderr?.toString().trim() || err.message}`);
  }

  if (file.startsWith(path.join(ROOT, 'src'))) {
    // Ignore string contents (including WGSL templates, where `var` is valid syntax).
    const executableCode = code
      .replace(/`(?:\\[\s\S]|[^`])*`/g, '')
      .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/gs, '');
    if (/\bvar\s+[A-Za-z_$]/.test(executableCode)) {
      errors.push(`${rel}: disallowed "var" declaration (use const/let)`);
    }
    if (/\bconsole\.(log|warn|error|debug)\s*\(/.test(code)) {
      errors.push(`${rel}: disallowed console.* call in library source`);
    }
    if (/\beval\s*\(|new\s+Function\s*\(/.test(code)) {
      errors.push(`${rel}: disallowed dynamic code execution (eval/Function)`);
    }
  }
}

// 3. Verify package.json entry points exist on disk
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
for (const key of ['main', 'module', 'browser', 'unpkg', 'jsdelivr', 'types']) {
  const target = pkg[key];
  if (target && !fs.existsSync(path.join(ROOT, target))) {
    errors.push(`package.json "${key}" points to missing file: ${target}`);
  }
}

if (errors.length > 0) {
  console.error('Lint failed:\n' + errors.map((e) => `  - ${e}`).join('\n'));
  process.exit(1);
}

console.log(`Lint passed (${allJsFiles.length} files checked).`);

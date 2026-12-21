import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC = path.join(ROOT, 'src');
const DIST = path.join(ROOT, 'dist');

const MODULE_ORDER = [
  'config.js',
  'utils.js',
  'crypto.js',
  'fuzzy-ip.js',
  'token.js',
  'audit.js',
  'compare.js',
  'probes/traps.js',
  'probes/webgl.js',
  'probes/webgpu.js',
  'probes/cpu.js',
  'probes/media.js',
  'probes/audio.js',
  'probes/fonts.js',
  'probes/env.js',
  'probes/worker.js',
  'probes/network.js',
  'probes/webrtc.js',
  'scanner.js',
];

const PUBLIC_EXPORTS = [
  'createGlance',
  'scan',
  'compare',
  'encodeToken',
  'decodeToken',
  'sha256Hex',
  'computeSimHash64',
  'computeSimHash128',
  'hammingHex',
  'hammingHex64',
  'simHashBands',
  'fuzzyIpSimilarity',
  'buildIpShingles',
];

const REGEX_PRECEDING_KEYWORDS = new Set([
  'return', 'case', 'throw', 'in', 'instanceof', 'typeof', 'void', 'delete', 'of', 'await', 'yield', 'new', 'else',
]);

function stripModuleSyntax(code) {
  return code
    .replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];\s*$/gm, '')
    .replace(/^\s*export\s+(?=(?:async\s+)?(?:function|const|let|var|class)\b)/gm, '')
    .replace(/^\s*export\s*\{[\s\S]*?\};\s*$/gm, '')
    .replace(/^\s*export\s+default\s+[\s\S]*?;\s*$/gm, '')
    .trim();
}

/**
 * Verifies no two source modules declare the same top-level identifier before bundling.
 */
function assertNoTopLevelCollisions(moduleSources) {
  const seen = new Map();
  const declRe = /^(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z_$][A-Za-z0-9_$]*)/gm;

  for (const { name, body } of moduleSources) {
    let match;
    while ((match = declRe.exec(body)) !== null) {
      const ident = match[1];
      if (seen.has(ident)) {
        throw new Error(
          `Build error: duplicate top-level identifier "${ident}" in ${seen.get(ident)} and ${name}`
        );
      }
      seen.set(ident, name);
    }
  }
}

/**
 * Safe comment & whitespace minifier.
 * Correctly distinguishes RegExp literals from division after `)` / `]` / identifiers / numbers.
 */
export function minifyJs(code) {
  let out = '';
  let i = 0;
  const len = code.length;
  let lastToken = '';

  const isIdentStart = (ch) => /[a-zA-Z_$]/.test(ch);
  const isIdentPart = (ch) => /[a-zA-Z0-9_$]/.test(ch);
  const canPrecedeRegex = (tok) => {
    if (tok === '') return true;
    if (REGEX_PRECEDING_KEYWORDS.has(tok)) return true;
    return tok.length === 1 && '([{:;,=!?&|+-*~^%<>\n'.includes(tok);
  };

  while (i < len) {
    const ch = code[i];
    const next = code[i + 1];

    // Line comment
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && code[i] !== '\n') i++;
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(code[i] === '*' && code[i + 1] === '/')) i++;
      i += 2;
      continue;
    }

    // String or template literal
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      out += ch;
      i++;
      while (i < len) {
        const c = code[i];
        out += c;
        if (c === '\\') {
          i++;
          if (i < len) out += code[i];
        } else if (c === quote) {
          break;
        }
        i++;
      }
      lastToken = quote;
      i++;
      continue;
    }

    // RegExp literal vs division operator
    if (ch === '/' && canPrecedeRegex(lastToken)) {
      out += ch;
      i++;
      let inClass = false;
      while (i < len) {
        const c = code[i];
        out += c;
        if (c === '\\') {
          i++;
          if (i < len) out += code[i];
        } else if (c === '[') {
          inClass = true;
        } else if (c === ']') {
          inClass = false;
        } else if (c === '/' && !inClass) {
          break;
        }
        i++;
      }
      lastToken = 'REGEX';
      i++;
      continue;
    }

    // Identifiers and keywords
    if (isIdentStart(ch)) {
      let word = ch;
      i++;
      while (i < len && isIdentPart(code[i])) {
        word += code[i];
        i++;
      }
      out += word;
      lastToken = word;
      continue;
    }

    // Numbers
    if (/[0-9]/.test(ch)) {
      let num = ch;
      i++;
      while (i < len && /[0-9a-fA-FxXoObBn._]/.test(code[i])) {
        num += code[i];
        i++;
      }
      out += num;
      lastToken = 'NUM';
      continue;
    }

    // Whitespace
    if (/\s/.test(ch)) {
      let hasNewline = false;
      while (i < len && /\s/.test(code[i])) {
        if (code[i] === '\n') hasNewline = true;
        i++;
      }
      const prev = out[out.length - 1] || '';
      const upcoming = code[i] || '';
      if (hasNewline && !'{([,:;'.includes(prev) && upcoming && !'})],:;'.includes(upcoming)) {
        out += '\n';
      } else if (
        (isIdentPart(prev) && isIdentPart(upcoming)) ||
        (prev === '+' && upcoming === '+') ||
        (prev === '-' && upcoming === '-') ||
        (prev === '/' && upcoming === '/')
      ) {
        out += ' ';
      }
      continue;
    }

    out += ch;
    lastToken = ch;
    i++;
  }

  return out.trim();
}

async function tryEsbuild(banner) {
  let esbuild;
  try {
    esbuild = await import('esbuild');
  } catch {
    return false;
  }

  const entry = path.join(SRC, 'index.js');
  await Promise.all([
    esbuild.build({
      entryPoints: [entry],
      bundle: true,
      format: 'esm',
      outfile: path.join(DIST, 'glance-fp.esm.js'),
      banner: { js: banner.trim() },
    }),
    esbuild.build({
      entryPoints: [entry],
      bundle: true,
      format: 'cjs',
      outfile: path.join(DIST, 'glance-fp.cjs'),
      banner: { js: banner.trim() },
    }),
    esbuild.build({
      entryPoints: [entry],
      bundle: true,
      format: 'iife',
      globalName: 'GlanceFP',
      outfile: path.join(DIST, 'glance-fp.umd.js'),
      banner: { js: banner.trim() },
    }),
    esbuild.build({
      entryPoints: [entry],
      bundle: true,
      minify: true,
      format: 'iife',
      globalName: 'GlanceFP',
      outfile: path.join(DIST, 'glance-fp.min.js'),
      banner: { js: banner.trim() },
    }),
  ]);
  return true;
}

export async function buildAll() {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const banner = `/*! glance-fp v${pkg.version} | MIT License */\n`;

  fs.mkdirSync(DIST, { recursive: true });

  // Copy canonical TypeScript definitions into dist/
  const srcDts = path.join(SRC, 'index.d.ts');
  const distDts = path.join(DIST, 'index.d.ts');
  if (!fs.existsSync(srcDts)) {
    throw new Error('Build error: missing src/index.d.ts');
  }
  fs.copyFileSync(srcDts, distDts);

  const usedEsbuild = await tryEsbuild(banner);

  if (!usedEsbuild) {
    const moduleSources = [...MODULE_ORDER, 'index.js'].map((rel) => ({
      name: rel,
      body: stripModuleSyntax(fs.readFileSync(path.join(SRC, rel), 'utf8')),
    }));

    assertNoTopLevelCollisions(moduleSources);

    const coreBody = moduleSources.map((m) => m.body).join('\n\n');
    const exportObj = `{ ${PUBLIC_EXPORTS.join(', ')} }`;

    const esm = `${banner}${coreBody}\n\nexport ${exportObj};\nexport default ${exportObj};\n`;
    const cjs = `${banner}'use strict';\n\n${coreBody}\n\nconst GlanceFP = ${exportObj};\nmodule.exports = Object.assign(GlanceFP, { default: GlanceFP });\n`;
    const umd = `${banner}(function (root, factory) {
  if (typeof define === 'function' && define.amd) {
    define([], factory);
  } else if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.GlanceFP = factory();
  }
}(typeof globalThis !== 'undefined' ? globalThis : typeof self !== 'undefined' ? self : this, function () {
  'use strict';
${coreBody}
  return ${exportObj};
}));\n`;

    const min = `${banner}${minifyJs(umd.slice(banner.length))}\n`;

    // Syntax-verify non-ESM bundles before writing
    new vm.Script(cjs, { filename: 'dist/glance-fp.cjs' });
    new vm.Script(umd, { filename: 'dist/glance-fp.umd.js' });
    new vm.Script(min, { filename: 'dist/glance-fp.min.js' });

    fs.writeFileSync(path.join(DIST, 'glance-fp.esm.js'), esm, 'utf8');
    fs.writeFileSync(path.join(DIST, 'glance-fp.cjs'), cjs, 'utf8');
    fs.writeFileSync(path.join(DIST, 'glance-fp.umd.js'), umd, 'utf8');
    fs.writeFileSync(path.join(DIST, 'glance-fp.min.js'), min, 'utf8');
  }

  for (const file of [
    'glance-fp.esm.js',
    'glance-fp.cjs',
    'glance-fp.umd.js',
    'glance-fp.min.js',
    'index.d.ts',
  ]) {
    const bytes = fs.statSync(path.join(DIST, file)).size;
    console.log(`Built dist/${file} (${(bytes / 1024).toFixed(2)} KB)`);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await buildAll();
}

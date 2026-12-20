import { median, nowMs } from '../utils.js';

// Minimal WASM module testing SIMD relaxed FMA rounding behavior
const FMA_WASM_BYTES = new Uint8Array([
  0, 97, 115, 109, 1, 0, 0, 0, 1, 8, 1, 96, 3, 125, 125, 125, 1, 125, 3, 2, 1, 0, 7, 5, 1, 1, 102,
  0, 0, 10, 22, 1, 20, 0, 32, 0, 253, 19, 32, 1, 253, 19, 32, 2, 253, 19, 253, 133, 2, 253, 31, 0, 11,
]);

function measurePointerChaseNs(kb) {
  const len = (kb * 1024) >>> 2;
  const arr = new Uint32Array(len);
  for (let i = 0; i < len; i++) arr[i] = i;

  let seed = (0x13572468 ^ kb) >>> 0;
  for (let i = len - 1; i > 0; i--) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    const j = seed % i;
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }

  let idx = 0;
  for (let w = 0; w < 800; w++) idx = arr[idx];

  let hops = 0;
  let elapsed = 0;
  const start = nowMs();
  do {
    for (let s = 0; s < 1000; s++) idx = arr[idx];
    hops += 1000;
    elapsed = nowMs() - start;
  } while (elapsed < 6);

  return { ns: (elapsed * 1e6) / hops, sink: idx };
}

function measureCacheHierarchy() {
  const runPass = () => {
    const b16 = measurePointerChaseNs(16);
    const b96 = measurePointerChaseNs(96);
    const b256 = measurePointerChaseNs(256);
    const b4M = measurePointerChaseNs(4096);
    const base = Math.max(0.1, b16.ns);
    return { r96: b96.ns / base, r256: b256.ns / base, r4M: b4M.ns / base };
  };

  const passes = [runPass()];
  if (passes[0].r96 < 0.95 || passes[0].r4M < 3.5) {
    passes.push(runPass(), runPass());
  }

  return {
    r96: +median(passes.map((p) => p.r96)).toFixed(2),
    r256: +median(passes.map((p) => p.r256)).toFixed(2),
    r4M: +median(passes.map((p) => p.r4M)).toFixed(2),
    runs: passes.length,
  };
}

/**
 * Probes CPU ISA (via IEEE-754 NaN sign bit), WASM SIMD FMA support, core count,
 * and optional L1/L2/L3 cache latency ratios.
 */
export function probeCPU({ cacheBenchmark = false } = {}) {
  const f32 = new Float32Array(1);
  f32[0] = Infinity - Infinity;
  const nanByte = new Uint8Array(f32.buffer)[3];
  const arch = nanByte === 255 ? 'x86-64' : nanByte === 127 ? 'ARM' : String(nanByte);

  let hasFma = false;
  if (typeof WebAssembly === 'object' && WebAssembly.validate(FMA_WASM_BYTES)) {
    try {
      const mod = new WebAssembly.Module(FMA_WASM_BYTES);
      const inst = new WebAssembly.Instance(mod);
      hasFma = inst.exports.f(1 + 2 ** -13, 1 + 2 ** -13, -(1 + 2 ** -12)) > 0;
    } catch {}
  }

  const cores = typeof navigator !== 'undefined' ? navigator.hardwareConcurrency || 0 : 0;
  const cache = cacheBenchmark ? measureCacheHierarchy() : { r96: 0, r256: 0, r4M: 0, runs: 0 };

  return { cores, arch, hasFma, cache };
}

import { sha256Hex, sliceHash } from '../crypto.js';
import { isBrowser } from '../utils.js';

const WEBGPU_LIMIT_KEYS = [
  'maxTextureDimension2D',
  'maxBufferSize',
  'maxStorageBufferBindingSize',
  'maxComputeInvocationsPerWorkgroup',
  'maxSampledTexturesPerShaderStage',
  'maxUniformBufferBindingSize',
  'maxVertexAttributes',
  'maxInterStageShaderVariables',
  'maxColorAttachmentBytesPerSample',
];

const WGSL_COMPUTE_SHADER = `
  @group(0) @binding(0) var<storage, read_write> out: array<f32>;
  @compute @workgroup_size(64)
  fn main(@builtin(global_invocation_id) id: vec3<u32>) {
    let i = id.x;
    var x = f32(i) * 0.00390625 + 0.1;
    var y = f32(i) * 0.001953125 + 0.2;
    for (var k = 0u; k < 256u; k = k + 1u) {
      x = sin(x * 1.7 + y) + cos(y * 1.3);
      y = atan2(x, y + 1.1) * 0.5;
    }
    out[i] = x + y;
  }
`;

export const EMPTY_WEBGPU = {
  supported: false,
  vendor: '',
  architecture: '',
  isFallback: false,
  subgroupMinSize: null,
  subgroupMaxSize: null,
  features: [],
  featuresHash: null,
  featuresCount: 0,
  limits: {},
  limitsHash: null,
  computeHash: null,
  computeChunks: [],
  computeMs: null,
  sampleF32: [],
};

function fnv1a32(bytes) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i++) {
    hash ^= bytes[i];
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

function fnv1a32Ascii(str) {
  let hash = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    hash ^= str.charCodeAt(i) & 0xff;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

/**
 * Splits a 256-float WGSL compute buffer into 16 quantized chunks of 16 floats each
 * so a single-thread or 1-ULP float drift affects only 1/16th of compute tokens.
 */
export function quantizeComputeChunks(floats, chunkCount = 16) {
  if (!floats || typeof floats.length !== 'number' || floats.length === 0 || chunkCount <= 0) {
    return [];
  }
  const chunkSize = Math.floor(floats.length / chunkCount);
  if (chunkSize <= 0) return [];

  const chunks = [];
  for (let c = 0; c < chunkCount; c++) {
    const start = c * chunkSize;
    const parts = [];
    for (let i = 0; i < chunkSize; i++) {
      const raw = floats[start + i];
      if (!Number.isFinite(raw)) {
        parts.push(Number.isNaN(raw) ? 'nan' : raw > 0 ? 'inf' : '-inf');
      } else {
        const normalized = Math.abs(raw) < 5e-5 ? 0 : raw;
        parts.push(normalized.toFixed(4));
      }
    }
    chunks.push(fnv1a32Ascii(parts.join(',')));
  }
  return chunks;
}

/**
 * Probes WebGPU adapter metadata, capability hashes, atomic features/limits, and a WGSL compute signature.
 */
export async function probeWebGPU() {
  if (!isBrowser || typeof navigator === 'undefined' || !navigator.gpu?.requestAdapter) {
    return { ...EMPTY_WEBGPU };
  }

  let device = null;
  let outputBuffer = null;
  let readBuffer = null;
  let readBufferMapped = false;

  try {
    const adapter = await navigator.gpu.requestAdapter();
    if (!adapter) return { ...EMPTY_WEBGPU };

    const info =
      adapter.info ||
      (typeof adapter.requestAdapterInfo === 'function' ? await adapter.requestAdapterInfo() : {});
    const featureNames = Array.from(adapter.features || []).sort();
    const limits = {};
    for (const key of WEBGPU_LIMIT_KEYS) limits[key] = adapter.limits?.[key] ?? null;

    let computeHash = null;
    let computeChunks = [];
    let computeMs = null;
    let sampleF32 = [];
    let computeError = '';
    try {
      device = await adapter.requestDevice();
      const module = device.createShaderModule({ code: WGSL_COMPUTE_SHADER });
      const pipeline = device.createComputePipeline({
        layout: 'auto',
        compute: { module, entryPoint: 'main' },
      });
      const count = 256;
      const byteLength = count * Float32Array.BYTES_PER_ELEMENT;
      outputBuffer = device.createBuffer({
        size: byteLength,
        usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC,
      });
      readBuffer = device.createBuffer({
        size: byteLength,
        usage: GPUBufferUsage.COPY_DST | GPUBufferUsage.MAP_READ,
      });
      const bindGroup = device.createBindGroup({
        layout: pipeline.getBindGroupLayout(0),
        entries: [{ binding: 0, resource: { buffer: outputBuffer } }],
      });

      const startMs = performance.now();
      const encoder = device.createCommandEncoder();
      const pass = encoder.beginComputePass();
      pass.setPipeline(pipeline);
      pass.setBindGroup(0, bindGroup);
      pass.dispatchWorkgroups(count / 64);
      pass.end();
      encoder.copyBufferToBuffer(outputBuffer, 0, readBuffer, 0, byteLength);
      device.queue.submit([encoder.finish()]);
      await readBuffer.mapAsync(GPUMapMode.READ);
      readBufferMapped = true;
      computeMs = +(performance.now() - startMs).toFixed(2);
      const raw = new Uint8Array(readBuffer.getMappedRange().slice(0));
      const f32 = new Float32Array(raw.buffer);
      computeHash = fnv1a32(raw);
      computeChunks = quantizeComputeChunks(f32, 16);
      sampleF32 = Array.from(f32.slice(0, 6), (value) => +value.toFixed(7));
      readBuffer.unmap();
      readBufferMapped = false;
    } catch (err) {
      computeError = err?.message || 'WEBGPU_COMPUTE_ERR';
    } finally {
      if (readBufferMapped) {
        try { readBuffer?.unmap(); } catch {}
      }
      try { outputBuffer?.destroy(); } catch {}
      try { readBuffer?.destroy(); } catch {}
      try { device?.destroy(); } catch {}
    }

    return {
      supported: true,
      vendor: String(info?.vendor || '').toLowerCase(),
      architecture: String(info?.architecture || '').toLowerCase(),
      isFallback: Boolean(adapter.isFallbackAdapter ?? info?.isFallbackAdapter),
      subgroupMinSize: typeof info?.subgroupMinSize === 'number' ? info.subgroupMinSize : null,
      subgroupMaxSize: typeof info?.subgroupMaxSize === 'number' ? info.subgroupMaxSize : null,
      features: featureNames,
      featuresHash: sliceHash(sha256Hex(featureNames.join(',')), 'head8'),
      featuresCount: featureNames.length,
      limits,
      limitsHash: sliceHash(sha256Hex(JSON.stringify(limits)), 'head8'),
      computeHash,
      computeChunks,
      computeMs,
      sampleF32,
      ...(computeError ? { error: computeError } : {}),
    };
  } catch (err) {
    try { outputBuffer?.destroy(); } catch {}
    try { readBuffer?.destroy(); } catch {}
    try { device?.destroy(); } catch {}
    return { ...EMPTY_WEBGPU, error: err?.message || 'WEBGPU_ERR' };
  }
}

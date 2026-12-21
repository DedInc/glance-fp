import { computeSimHash128, hammingHex, simHashBands } from '../src/crypto.js';
import { buildHwSimTokens } from '../src/scanner.js';
import { FONT_CANDIDATES } from '../src/probes/fonts.js';

// Deterministic PRNG (Mulberry32) so benchmark runs are 100% reproducible
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const rng = mulberry32(20261221);
const pick = (arr) => arr[Math.floor(rng() * arr.length)];
const shuffle = (arr) => {
  const copy = arr.slice();
  for (let i = copy.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [copy[i], copy[j]] = [copy[j], copy[i]];
  }
  return copy;
};

function makeHex8(tag) {
  let h = 0x811c9dc5;
  for (let i = 0; i < tag.length; i++) {
    h ^= tag.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, '0');
}

function makePrecision(highFloatBits = 23, medFloatBits = 23, lowIntBits = 0) {
  const block = {
    LOW_FLOAT: [127, 127, medFloatBits],
    MEDIUM_FLOAT: [127, 127, medFloatBits],
    HIGH_FLOAT: [127, 127, highFloatBits],
    LOW_INT: [31, 30, lowIntBits],
    MEDIUM_INT: [31, 30, lowIntBits],
    HIGH_INT: [31, 30, lowIntBits],
  };
  return { VERTEX_SHADER: { ...block }, FRAGMENT_SHADER: { ...block } };
}

// 14 realistic GPU hardware profiles across NVIDIA, AMD, Intel, Apple Silicon, Qualcomm, ARM Mali
const GPU_PROFILES = [
  {
    id: 'rtx3060', os: ['win', 'linux'], arch: 'x86-64', hasFma: true,
    vendor: 'nvidia', wgpuArch: 'ampere', sgMin: 32, sgMax: 32,
    glParams: {
      MAX_TEXTURE_SIZE: 16384, MAX_RENDERBUFFER_SIZE: 16384, MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
      MAX_VERTEX_ATTRIBS: 16, MAX_TEXTURE_IMAGE_UNITS: 16, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
      MAX_VIEWPORT_DIMS: [32767, 32767], ALIASED_POINT_SIZE_RANGE: [1, 1024], MAX_SAMPLES: 16,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 200704, MAX_VERTEX_UNIFORM_COMPONENTS: 16384, MAX_FRAGMENT_UNIFORM_COMPONENTS: 16384,
    },
    precision: makePrecision(23, 23, 0),
    wgpuFeatures: ['depth-clip-control', 'depth32float-stencil8', 'texture-compression-bc', 'timestamp-query', 'indirect-first-instance', 'shader-f16', 'rg11b10ufloat-renderable', 'bgra8unorm-storage', 'float32-filterable'],
    wgpuLimits: { maxTextureDimension2D: 16384, maxBufferSize: 2147483648, maxStorageBufferBindingSize: 1073741824, maxComputeInvocationsPerWorkgroup: 1024, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 16, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 32 },
    mediaPool: ['333333333333', '333333332332', '333233333333'],
  },
  {
    id: 'rtx4070', os: ['win', 'linux'], arch: 'x86-64', hasFma: true,
    vendor: 'nvidia', wgpuArch: 'ada-lovelace', sgMin: 32, sgMax: 32,
    glParams: {
      MAX_TEXTURE_SIZE: 32768, MAX_RENDERBUFFER_SIZE: 32768, MAX_CUBE_MAP_TEXTURE_SIZE: 32768,
      MAX_VERTEX_ATTRIBS: 16, MAX_TEXTURE_IMAGE_UNITS: 32, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 64,
      MAX_VIEWPORT_DIMS: [32767, 32767], ALIASED_POINT_SIZE_RANGE: [1, 1024], MAX_SAMPLES: 16,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 200704, MAX_VERTEX_UNIFORM_COMPONENTS: 16384, MAX_FRAGMENT_UNIFORM_COMPONENTS: 16384,
    },
    precision: makePrecision(23, 23, 0),
    wgpuFeatures: ['depth-clip-control', 'depth32float-stencil8', 'texture-compression-bc', 'timestamp-query', 'indirect-first-instance', 'shader-f16', 'rg11b10ufloat-renderable', 'bgra8unorm-storage', 'float32-filterable', 'clip-distances'],
    wgpuLimits: { maxTextureDimension2D: 32768, maxBufferSize: 4294967296, maxStorageBufferBindingSize: 2147483648, maxComputeInvocationsPerWorkgroup: 1024, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 16, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 32 },
    mediaPool: ['333333333333', '333333333332'],
  },
  {
    id: 'gtx1660', os: ['win', 'linux'], arch: 'x86-64', hasFma: true,
    vendor: 'nvidia', wgpuArch: 'turing', sgMin: 32, sgMax: 32,
    glParams: {
      MAX_TEXTURE_SIZE: 16384, MAX_RENDERBUFFER_SIZE: 16384, MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
      MAX_VERTEX_ATTRIBS: 16, MAX_TEXTURE_IMAGE_UNITS: 16, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
      MAX_VIEWPORT_DIMS: [16384, 16384], ALIASED_POINT_SIZE_RANGE: [1, 1024], MAX_SAMPLES: 8,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 200704, MAX_VERTEX_UNIFORM_COMPONENTS: 16384, MAX_FRAGMENT_UNIFORM_COMPONENTS: 16384,
    },
    precision: makePrecision(23, 23, 0),
    wgpuFeatures: ['depth-clip-control', 'depth32float-stencil8', 'texture-compression-bc', 'timestamp-query', 'indirect-first-instance', 'rg11b10ufloat-renderable'],
    wgpuLimits: { maxTextureDimension2D: 16384, maxBufferSize: 1073741824, maxStorageBufferBindingSize: 536870912, maxComputeInvocationsPerWorkgroup: 1024, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 16, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 32 },
    mediaPool: ['332233222220', '333233222220'],
  },
  {
    id: 'rx6700xt', os: ['win', 'linux'], arch: 'x86-64', hasFma: true,
    vendor: 'amd', wgpuArch: 'rdna-2', sgMin: 32, sgMax: 64,
    glParams: {
      MAX_TEXTURE_SIZE: 16384, MAX_RENDERBUFFER_SIZE: 16384, MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
      MAX_VERTEX_ATTRIBS: 16, MAX_TEXTURE_IMAGE_UNITS: 16, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
      MAX_VIEWPORT_DIMS: [16384, 16384], ALIASED_POINT_SIZE_RANGE: [1, 8192], MAX_SAMPLES: 8,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 249856, MAX_VERTEX_UNIFORM_COMPONENTS: 16384, MAX_FRAGMENT_UNIFORM_COMPONENTS: 16384,
    },
    precision: makePrecision(23, 23, 0),
    wgpuFeatures: ['depth-clip-control', 'depth32float-stencil8', 'texture-compression-bc', 'timestamp-query', 'shader-f16', 'bgra8unorm-storage'],
    wgpuLimits: { maxTextureDimension2D: 16384, maxBufferSize: 2147483648, maxStorageBufferBindingSize: 1073741824, maxComputeInvocationsPerWorkgroup: 1024, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 16, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 32 },
    mediaPool: ['333333333330', '333333332330'],
  },
  {
    id: 'rx7800xt', os: ['win', 'linux'], arch: 'x86-64', hasFma: true,
    vendor: 'amd', wgpuArch: 'rdna-3', sgMin: 32, sgMax: 64,
    glParams: {
      MAX_TEXTURE_SIZE: 16384, MAX_RENDERBUFFER_SIZE: 16384, MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
      MAX_VERTEX_ATTRIBS: 32, MAX_TEXTURE_IMAGE_UNITS: 32, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 64,
      MAX_VIEWPORT_DIMS: [16384, 16384], ALIASED_POINT_SIZE_RANGE: [1, 8192], MAX_SAMPLES: 16,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 249856, MAX_VERTEX_UNIFORM_COMPONENTS: 16384, MAX_FRAGMENT_UNIFORM_COMPONENTS: 16384,
    },
    precision: makePrecision(23, 23, 0),
    wgpuFeatures: ['depth-clip-control', 'depth32float-stencil8', 'texture-compression-bc', 'timestamp-query', 'shader-f16', 'bgra8unorm-storage', 'float32-filterable', 'dual-source-blending'],
    wgpuLimits: { maxTextureDimension2D: 16384, maxBufferSize: 4294967296, maxStorageBufferBindingSize: 2147483648, maxComputeInvocationsPerWorkgroup: 1024, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 32, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 32 },
    mediaPool: ['333333333333', '333333333332'],
  },
  {
    id: 'intel_uhd630', os: ['win', 'linux'], arch: 'x86-64', hasFma: true,
    vendor: 'intel', wgpuArch: 'gen-9', sgMin: 16, sgMax: 32,
    glParams: {
      MAX_TEXTURE_SIZE: 16384, MAX_RENDERBUFFER_SIZE: 16384, MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
      MAX_VERTEX_ATTRIBS: 16, MAX_TEXTURE_IMAGE_UNITS: 16, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
      MAX_VIEWPORT_DIMS: [16384, 16384], ALIASED_POINT_SIZE_RANGE: [1, 255], MAX_SAMPLES: 8,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 200704, MAX_VERTEX_UNIFORM_COMPONENTS: 4096, MAX_FRAGMENT_UNIFORM_COMPONENTS: 4096,
    },
    precision: makePrecision(23, 23, 0),
    wgpuFeatures: ['depth-clip-control', 'depth32float-stencil8', 'texture-compression-bc', 'indirect-first-instance'],
    wgpuLimits: { maxTextureDimension2D: 16384, maxBufferSize: 1073741824, maxStorageBufferBindingSize: 536870912, maxComputeInvocationsPerWorkgroup: 512, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 16, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 32 },
    mediaPool: ['332232220000', '333232220000'],
  },
  {
    id: 'intel_iris_xe', os: ['win', 'linux'], arch: 'x86-64', hasFma: true,
    vendor: 'intel', wgpuArch: 'gen-12lp', sgMin: 16, sgMax: 32,
    glParams: {
      MAX_TEXTURE_SIZE: 16384, MAX_RENDERBUFFER_SIZE: 16384, MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
      MAX_VERTEX_ATTRIBS: 16, MAX_TEXTURE_IMAGE_UNITS: 16, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
      MAX_VIEWPORT_DIMS: [16384, 16384], ALIASED_POINT_SIZE_RANGE: [1, 2047], MAX_SAMPLES: 16,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 200704, MAX_VERTEX_UNIFORM_COMPONENTS: 16384, MAX_FRAGMENT_UNIFORM_COMPONENTS: 16384,
    },
    precision: makePrecision(23, 23, 0),
    wgpuFeatures: ['depth-clip-control', 'depth32float-stencil8', 'texture-compression-bc', 'timestamp-query', 'shader-f16', 'bgra8unorm-storage'],
    wgpuLimits: { maxTextureDimension2D: 16384, maxBufferSize: 2147483648, maxStorageBufferBindingSize: 1073741824, maxComputeInvocationsPerWorkgroup: 1024, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 16, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 32 },
    mediaPool: ['333333332220', '333333333220'],
  },
  {
    id: 'apple_m1', os: ['mac'], arch: 'arm64', hasFma: true,
    vendor: 'apple', wgpuArch: 'common-3', sgMin: 32, sgMax: 32,
    glParams: {
      MAX_TEXTURE_SIZE: 16384, MAX_RENDERBUFFER_SIZE: 16384, MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
      MAX_VERTEX_ATTRIBS: 16, MAX_TEXTURE_IMAGE_UNITS: 16, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
      MAX_VIEWPORT_DIMS: [16384, 16384], ALIASED_POINT_SIZE_RANGE: [1, 511], MAX_SAMPLES: 4,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 200704, MAX_VERTEX_UNIFORM_COMPONENTS: 4096, MAX_FRAGMENT_UNIFORM_COMPONENTS: 4096,
    },
    precision: makePrecision(23, 10, 0),
    wgpuFeatures: ['depth-clip-control', 'depth32float-stencil8', 'texture-compression-bc', 'texture-compression-etc2', 'texture-compression-astc', 'timestamp-query', 'shader-f16', 'rg11b10ufloat-renderable', 'bgra8unorm-storage'],
    wgpuLimits: { maxTextureDimension2D: 16384, maxBufferSize: 4294967296, maxStorageBufferBindingSize: 2147483648, maxComputeInvocationsPerWorkgroup: 1024, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 31, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 64 },
    mediaPool: ['333333333300', '333333333320'],
  },
  {
    id: 'apple_m2', os: ['mac'], arch: 'arm64', hasFma: true,
    vendor: 'apple', wgpuArch: 'common-3', sgMin: 32, sgMax: 32,
    glParams: {
      MAX_TEXTURE_SIZE: 16384, MAX_RENDERBUFFER_SIZE: 16384, MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
      MAX_VERTEX_ATTRIBS: 16, MAX_TEXTURE_IMAGE_UNITS: 16, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
      MAX_VIEWPORT_DIMS: [16384, 16384], ALIASED_POINT_SIZE_RANGE: [1, 511], MAX_SAMPLES: 4,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 200704, MAX_VERTEX_UNIFORM_COMPONENTS: 4096, MAX_FRAGMENT_UNIFORM_COMPONENTS: 4096,
    },
    precision: makePrecision(23, 10, 0),
    wgpuFeatures: ['depth-clip-control', 'depth32float-stencil8', 'texture-compression-bc', 'texture-compression-etc2', 'texture-compression-astc', 'timestamp-query', 'shader-f16', 'rg11b10ufloat-renderable', 'bgra8unorm-storage', 'float32-filterable'],
    wgpuLimits: { maxTextureDimension2D: 16384, maxBufferSize: 4294967296, maxStorageBufferBindingSize: 2147483648, maxComputeInvocationsPerWorkgroup: 1024, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 31, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 64 },
    mediaPool: ['333333333330', '333333333332'],
  },
  {
    id: 'apple_m3', os: ['mac'], arch: 'arm64', hasFma: true,
    vendor: 'apple', wgpuArch: 'metal-3', sgMin: 32, sgMax: 32,
    glParams: {
      MAX_TEXTURE_SIZE: 16384, MAX_RENDERBUFFER_SIZE: 16384, MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
      MAX_VERTEX_ATTRIBS: 16, MAX_TEXTURE_IMAGE_UNITS: 16, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
      MAX_VIEWPORT_DIMS: [16384, 16384], ALIASED_POINT_SIZE_RANGE: [1, 511], MAX_SAMPLES: 4,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 200704, MAX_VERTEX_UNIFORM_COMPONENTS: 4096, MAX_FRAGMENT_UNIFORM_COMPONENTS: 4096,
    },
    precision: makePrecision(23, 10, 0),
    wgpuFeatures: ['depth-clip-control', 'depth32float-stencil8', 'texture-compression-bc', 'texture-compression-etc2', 'texture-compression-astc', 'timestamp-query', 'shader-f16', 'rg11b10ufloat-renderable', 'bgra8unorm-storage', 'float32-filterable', 'clip-distances'],
    wgpuLimits: { maxTextureDimension2D: 16384, maxBufferSize: 8589934592, maxStorageBufferBindingSize: 4294967296, maxComputeInvocationsPerWorkgroup: 1024, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 31, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 64 },
    mediaPool: ['333333333333'],
  },
  {
    id: 'adreno740', os: ['android'], arch: 'arm64', hasFma: true,
    vendor: 'qualcomm', wgpuArch: 'adreno-7xx', sgMin: 64, sgMax: 64,
    glParams: {
      MAX_TEXTURE_SIZE: 16384, MAX_RENDERBUFFER_SIZE: 16384, MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
      MAX_VERTEX_ATTRIBS: 32, MAX_TEXTURE_IMAGE_UNITS: 16, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
      MAX_VIEWPORT_DIMS: [16384, 16384], ALIASED_POINT_SIZE_RANGE: [1, 1023], MAX_SAMPLES: 4,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 230400, MAX_VERTEX_UNIFORM_COMPONENTS: 1024, MAX_FRAGMENT_UNIFORM_COMPONENTS: 1024,
    },
    precision: makePrecision(23, 10, 0),
    wgpuFeatures: ['depth-clip-control', 'texture-compression-etc2', 'texture-compression-astc', 'shader-f16'],
    wgpuLimits: { maxTextureDimension2D: 8192, maxBufferSize: 268435456, maxStorageBufferBindingSize: 134217728, maxComputeInvocationsPerWorkgroup: 256, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 16, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 32 },
    mediaPool: ['333233222200', '333333222200'],
  },
  {
    id: 'mali_g715', os: ['android'], arch: 'arm64', hasFma: true,
    vendor: 'arm', wgpuArch: 'valhall', sgMin: 16, sgMax: 16,
    glParams: {
      MAX_TEXTURE_SIZE: 8192, MAX_RENDERBUFFER_SIZE: 8192, MAX_CUBE_MAP_TEXTURE_SIZE: 8192,
      MAX_VERTEX_ATTRIBS: 16, MAX_TEXTURE_IMAGE_UNITS: 16, MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
      MAX_VIEWPORT_DIMS: [8192, 8192], ALIASED_POINT_SIZE_RANGE: [1, 1024], MAX_SAMPLES: 4,
      MAX_3D_TEXTURE_SIZE: 2048, MAX_ARRAY_TEXTURE_LAYERS: 2048,
      MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 131072, MAX_VERTEX_UNIFORM_COMPONENTS: 1024, MAX_FRAGMENT_UNIFORM_COMPONENTS: 1024,
    },
    precision: makePrecision(23, 10, 0),
    wgpuFeatures: ['texture-compression-etc2', 'texture-compression-astc', 'shader-f16'],
    wgpuLimits: { maxTextureDimension2D: 8192, maxBufferSize: 268435456, maxStorageBufferBindingSize: 134217728, maxComputeInvocationsPerWorkgroup: 256, maxSampledTexturesPerShaderStage: 16, maxUniformBufferBindingSize: 65536, maxVertexAttributes: 16, maxInterStageShaderVariables: 16, maxColorAttachmentBytesPerSample: 32 },
    mediaPool: ['332232220000', '333232220000'],
  },
];

const OS_BASE_FONTS = {
  win: ['Arial', 'Calibri', 'Cambria', 'Consolas', 'Courier New', 'Georgia', 'Impact', 'Segoe UI', 'Segoe UI Emoji', 'Tahoma', 'Times New Roman', 'Trebuchet MS', 'Verdana', 'Bahnschrift', 'Candara', 'Corbel', 'Gadugi', 'Malgun Gothic', 'Microsoft YaHei', 'Nirmala UI'],
  mac: ['American Typewriter', 'Apple Chancery', 'Apple Color Emoji', 'Avenir', 'Avenir Next', 'Baskerville', 'Chalkboard SE', 'Charter', 'Cochin', 'Copperplate', 'Courier', 'Didot', 'Futura', 'Geneva', 'Georgia', 'Gill Sans', 'Helvetica', 'Helvetica Neue', 'Menlo', 'Monaco', 'Optima', 'Palatino', 'PingFang SC', 'Times'],
  linux: ['DejaVu Sans', 'DejaVu Sans Mono', 'DejaVu Serif', 'Liberation Mono', 'Liberation Sans', 'Liberation Serif', 'Noto Color Emoji', 'Noto Sans', 'Noto Serif', 'Ubuntu', 'Ubuntu Mono'],
  android: ['Droid Sans', 'Droid Sans Mono', 'Droid Serif', 'Noto Color Emoji', 'Noto Sans', 'Noto Serif', 'Roboto', 'Roboto Mono'],
};

const USER_EXTRA_FONTS = FONT_CANDIDATES.filter(
  (f) => !Object.values(OS_BASE_FONTS).some((list) => list.includes(f))
);

const DESKTOP_SCREENS = [
  [1920, 1080, 1040, 24, 1, 'srgb', 'standard', 'no-pref', 'fine'],
  [1920, 1080, 1040, 24, 1.25, 'srgb', 'standard', 'no-pref', 'fine'],
  [2560, 1440, 1400, 24, 1, 'p3', 'standard', 'no-pref', 'fine'],
  [2560, 1440, 1400, 24, 1.5, 'p3', 'high', 'no-pref', 'fine'],
  [3840, 2160, 2120, 24, 2, 'p3', 'high', 'no-pref', 'fine'],
  [1512, 982, 940, 30, 2, 'p3', 'high', 'no-pref', 'fine'],
  [1728, 1117, 1080, 30, 2, 'p3', 'high', 'no-pref', 'fine'],
  [1366, 768, 728, 24, 1, 'srgb', 'standard', 'no-pref', 'fine'],
];

const MOBILE_SCREENS = [
  [390, 844, 844, 24, 3, 'p3', 'high', 'no-pref', 'coarse'],
  [412, 915, 915, 24, 2.625, 'p3', 'high', 'no-pref', 'coarse'],
  [360, 800, 800, 24, 3, 'srgb', 'standard', 'no-pref', 'coarse'],
];

const AUDIO_SPECS = [
  { sampleRate: 48000, maxChannels: 2 },
  { sampleRate: 48000, maxChannels: 2 },
  { sampleRate: 48000, maxChannels: 2 },
  { sampleRate: 44100, maxChannels: 2 },
  { sampleRate: 48000, maxChannels: 6 },
  { sampleRate: 48000, maxChannels: 8 },
];

function generateProfile(forcedGpu = null, forcedOs = null) {
  const gpu = forcedGpu || pick(GPU_PROFILES);
  const os = forcedOs || pick(gpu.os);
  const isMobile = os === 'android';
  const cores = isMobile ? pick([6, 8]) : gpu.vendor === 'apple' ? pick([8, 10, 12, 16]) : pick([4, 6, 8, 12, 16, 24, 32]);
  const audioBase = pick(AUDIO_SPECS);
  const scr = isMobile ? pick(MOBILE_SCREENS) : pick(DESKTOP_SCREENS);

  const extraCount = isMobile ? Math.floor(rng() * 6) : 10 + Math.floor(rng() * 31);
  const fonts = [...OS_BASE_FONTS[os], ...shuffle(USER_EXTRA_FONTS).slice(0, extraCount)].sort();

  const computeChunks = Array.from({ length: 16 }, (_, i) => makeHex8(`${gpu.id}:chunk:${i}`));
  return {
    _meta: { gpuId: gpu.id, os },
    webgl: {
      supported: true,
      params: { ...gpu.glParams },
      precision: gpu.precision,
      texSlice: makeHex8(`${gpu.id}:tex`),
      aluSlice: makeHex8(`${gpu.id}:alu`),
    },
    webgpu: {
      supported: true,
      vendor: gpu.vendor,
      architecture: gpu.wgpuArch,
      isFallback: false,
      subgroupMinSize: gpu.sgMin,
      subgroupMaxSize: gpu.sgMax,
      features: gpu.wgpuFeatures.slice(),
      limits: { ...gpu.wgpuLimits },
      computeHash: makeHex8(`${gpu.id}:wgpu`),
      computeChunks,
    },
    media: pick(gpu.mediaPool),
    audio: { ...audioBase, noiseDetected: false, blocked: false, timedOut: false },
    cpu: {
      arch: gpu.arch,
      hasFma: gpu.hasFma,
      cores,
      cache: { r96: +(1.1 + rng() * 0.8).toFixed(2), r256: +(1.6 + rng() * 1.0).toFixed(2), r4M: +(3.5 + rng() * 3.0).toFixed(2), runs: 0 },
    },
    env: {
      screen: scr.slice(),
      tz: 'Europe/Berlin',
      tzOff: -60,
      baseLangs: ['en'],
    },
    fonts: { supported: true, fonts, count: fonts.length, hash: makeHex8(fonts.join(',')) },
    traps: { glBlocked: false, glNoise: false, c2dNoise: false, c2dBlocked: false },
    flags: [],
  };
}

function hashOf(profile) {
  return computeSimHash128(buildHwSimTokens(profile));
}

function shareAnyBand(hA, hB, bandCount) {
  const bA = new Set(simHashBands(hA, bandCount));
  for (const b of simHashBands(hB, bandCount)) {
    if (bA.has(b)) return true;
  }
  return false;
}

function summarize(name, pairs) {
  const dists = [];
  let recall8 = 0;
  let recall16 = 0;
  for (const [a, b] of pairs) {
    const hA = typeof a === 'string' ? a : hashOf(a);
    const hB = typeof b === 'string' ? b : hashOf(b);
    dists.push(hammingHex(hA, hB));
    if (shareAnyBand(hA, hB, 8)) recall8++;
    if (shareAnyBand(hA, hB, 16)) recall16++;
  }
  dists.sort((x, y) => x - y);
  const pct = (q) => dists[Math.min(dists.length - 1, Math.floor(q * dists.length))];
  return {
    name,
    n: pairs.length,
    min: dists[0],
    p50: pct(0.5),
    p95: pct(0.95),
    max: dists[dists.length - 1],
    recall8: `${((recall8 / pairs.length) * 100).toFixed(1)}%`,
    recall16: `${((recall16 / pairs.length) * 100).toFixed(1)}%`,
  };
}

const N = 600;
const profiles = Array.from({ length: N }, () => generateProfile());
const hashes = profiles.map(hashOf);

const rows = [];

// Group A: Same machine + small mutations
rows.push(summarize('A1: VPN / IP / tz / lang change', profiles.map((p) => [
  p,
  { ...p, env: { ...p.env, tz: 'America/New_York', tzOff: 300, baseLangs: ['es', 'fr'] } },
])));
rows.push(summarize('A2: 1-2 WebGL params spoofed', profiles.map((p) => [
  p,
  { ...p, webgl: { ...p.webgl, params: { ...p.webgl.params, MAX_SAMPLES: 4, MAX_VERTEX_ATTRIBS: 32 } } },
])));
rows.push(summarize('A3: 1-2 media codecs 3->2', profiles.map((p) => {
  const chars = p.media.split('');
  let flipped = 0;
  for (let i = 0; i < chars.length && flipped < 2; i++) {
    if (chars[i] === '3') { chars[i] = '2'; flipped++; }
  }
  return [p, { ...p, media: chars.join('') }];
})));
rows.push(summarize('A4: HEVC dropped (indices 1,5,8,10 -> 0)', profiles.map((p) => {
  const chars = p.media.split('');
  for (const idx of [1, 5, 8, 10]) chars[idx] = '0';
  return [p, { ...p, media: chars.join('') }];
})));
rows.push(summarize('A5: 30% fonts hidden', profiles.map((p) => {
  const kept = p.fonts.fonts.filter((_, idx) => idx % 10 >= 3);
  return [p, { ...p, fonts: { ...p.fonts, fonts: kept, count: kept.length } }];
})));

// Group B: Same machine + ENTIRE BLOCK CUT OFF (critical cross-browser / anti-detect test)
rows.push(summarize('B1: Chrome (WebGPU) vs Firefox (no WebGPU)', profiles.map((p) => [
  p,
  { ...p, webgpu: { supported: false, vendor: '', architecture: '', isFallback: false, subgroupMinSize: null, subgroupMaxSize: null, features: [], limits: {}, computeHash: null, computeChunks: [] } },
])));
rows.push(summarize('B2: Clean Chrome vs WEBGPU_SPOOF flag', profiles.map((p) => [
  p,
  { ...p, flags: [{ code: 'WEBGPU_SPOOF', level: 'error', message: 'spoof' }] },
])));
rows.push(summarize('B3: Clean Chrome vs glNoise (no gl_tex/alu)', profiles.map((p) => [
  p,
  { ...p, traps: { ...p.traps, glNoise: true } },
])));
rows.push(summarize('B4: Clean Chrome vs c2dNoise (no fonts)', profiles.map((p) => [
  p,
  { ...p, traps: { ...p.traps, c2dNoise: true } },
])));

// Group C: Hardware twins (different users, SAME GPU + SAME OS + SAME audio)
const rtx3060 = GPU_PROFILES[0];
const twinPairs = Array.from({ length: 400 }, () => {
  const a = generateProfile(rtx3060, 'win');
  const b = generateProfile(rtx3060, 'win');
  a.audio = { sampleRate: 48000, maxChannels: 2, noiseDetected: false, blocked: false, timedOut: false };
  b.audio = { sampleRate: 48000, maxChannels: 2, noiseDetected: false, blocked: false, timedOut: false };
  a.media = '333333333333';
  b.media = '333333333333';
  return [a, b];
});
rows.push(summarize('C: Twins (2x RTX 3060 Win11, diff cores/scr/fonts)', twinPairs));

// Group D: Completely different machines (different GPU families)
const diffPairs = [];
const diffMeta = [];
for (let i = 0; i < N; i++) {
  for (let tries = 0; tries < 5; tries++) {
    const j = Math.floor(rng() * N);
    if (profiles[i]._meta.gpuId !== profiles[j]._meta.gpuId) {
      diffPairs.push([hashes[i], hashes[j]]);
      diffMeta.push({
        a: profiles[i]._meta.gpuId,
        b: profiles[j]._meta.gpuId,
        dist: hammingHex(hashes[i], hashes[j]),
        bandHit: shareAnyBand(hashes[i], hashes[j], 8),
      });
      break;
    }
  }
}
rows.push(summarize('D: Different GPUs (e.g. RTX vs M2 vs Intel vs Adreno)', diffPairs));

console.table(rows);

const closestDiff = diffMeta
  .filter((x) => x.bandHit || x.dist <= 24)
  .sort((a, b) => a.dist - b.dist)
  .slice(0, 10);
console.log('\nClosest Group D pairs (bandHit or dist <= 24):');
console.table(closestDiff);

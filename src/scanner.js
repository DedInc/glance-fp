import { sha256Hex, sliceHash, computeSimHash64, computeSimHash128, simHashBands } from './crypto.js';
import { buildIpShingles } from './fuzzy-ip.js';
import { evaluateFlags, hasTamperFlag } from './audit.js';
import { encodeToken } from './token.js';
import { resolveConfig } from './config.js';
import { withTimeout, nowMs } from './utils.js';
import { probeTraps } from './probes/traps.js';
import { probeWebGL } from './probes/webgl.js';
import { probeCPU } from './probes/cpu.js';
import { probeMedia } from './probes/media.js';
import { probeAudio } from './probes/audio.js';
import { probeFonts, EMPTY_FONTS } from './probes/fonts.js';
import { probeEnv } from './probes/env.js';
import { probeWorker } from './probes/worker.js';
import { probeNetwork } from './probes/network.js';
import { probeWebRTC } from './probes/webrtc.js';
import { probeWebGPU, EMPTY_WEBGPU } from './probes/webgpu.js';

const EMPTY_TRAPS = {
  c2dNoise: false,
  c2dBlocked: false,
  c2dSolidDev: 0,
  glNoise: false,
  glBlocked: false,
  glSolidDev: 0,
  glSemiColors: 0,
  hookTamper: false,
  rectsNoise: false,
  rectsGridErr: 0,
};

const EMPTY_NET = {
  ipv4: null,
  ipv6: null,
  asn: null,
  isp: null,
  city: null,
  country: null,
  colo: null,
  warp: null,
  clockOffsetMs: null,
  cfRttMs: null,
  isMobile: false,
  isProxy: false,
  source: 'error',
  timedOut: false,
};

const EMPTY_STUN = { supported: false, blocked: false, srflxIps: [], hostIps: [], mdns: 0, timedOut: false };
const EMPTY_WORKER = { supported: false, mismatches: [], timedOut: false };
const DISABLED_WEBGL = {
  supported: false,
  unmaskedRenderer: '',
  params: {},
  precision: {},
  paramsSlice: 'disabled',
  precSlice: 'disabled',
  texSlice: 'DISABLED',
  aluSlice: 'DISABLED',
  runs: 0,
};
const EMPTY_AUDIO = { sampleRate: 0, maxChannels: 0, noiseDetected: false, blocked: false, timedOut: false };
const NON_CLEAN_GL_SLICE_RE = /^(?:ERR|NOISED|BLOCKED|DISABLED)$/i;
const CPU_CORE_THRESHOLDS = [2, 4, 6, 8, 12, 16, 24, 32];

function buildTimeoutFallback(base) {
  return (err) => {
    const message = err?.message || 'TIMEOUT';
    return {
      ...base,
      timedOut: message === 'TIMEOUT',
      error: message,
    };
  };
}

const GL_PARAM_ORDER = [
  'MAX_TEXTURE_SIZE',
  'MAX_RENDERBUFFER_SIZE',
  'MAX_CUBE_MAP_TEXTURE_SIZE',
  'MAX_VERTEX_ATTRIBS',
  'MAX_TEXTURE_IMAGE_UNITS',
  'MAX_COMBINED_TEXTURE_IMAGE_UNITS',
  'MAX_VIEWPORT_DIMS',
  'ALIASED_POINT_SIZE_RANGE',
  'MAX_SAMPLES',
  'MAX_3D_TEXTURE_SIZE',
  'MAX_ARRAY_TEXTURE_LAYERS',
  'MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS',
  'MAX_VERTEX_UNIFORM_COMPONENTS',
  'MAX_FRAGMENT_UNIFORM_COMPONENTS',
];

function extractGlParamVector(params) {
  if (!params || typeof params !== 'object') return null;
  const vec = GL_PARAM_ORDER.map((k) => (k in params ? params[k] : null));
  return vec.some((v) => v !== null) ? vec : null;
}

function resolveGlScenes(cfg, traps, webgl) {
  if (!cfg.webgl) return 'DISABLED';
  if (traps.glBlocked || !webgl.supported) return 'BLOCKED';
  if (webgl.texSlice === 'ERR' || webgl.aluSlice === 'ERR') return 'ERR';
  if (traps.glNoise || webgl.texSlice === 'NOISED' || webgl.aluSlice === 'NOISED') return 'NOISED';
  return `${webgl.texSlice}:${webgl.aluSlice}`;
}

/**
 * Builds atomic, thermometer-encoded hardware/OS tokens for the 128-bit `hwSimHash`.
 * Strictly excludes network, IP, ASN, city, timezone, language, and UA signals.
 */
export function buildHwSimTokens({ webgl, webgpu, media, audio, cpu, env, fonts, traps, flags }) {
  const tokens = [];
  const safeTraps = traps || EMPTY_TRAPS;
  const hasWebGpuSpoof = Array.isArray(flags) && flags.some((f) => f?.code === 'WEBGPU_SPOOF');

  // 1. WebGL atomic params, atomic shader precision formats, and clean shader scenes
  if (webgl?.supported && !safeTraps.glBlocked) {
    if (webgl.params && typeof webgl.params === 'object') {
      for (const key of GL_PARAM_ORDER) {
        const val = webgl.params[key];
        if (val == null) continue;
        const encoded = Array.isArray(val) ? val.join(',') : String(val);
        tokens.push([`glp:${key}:${encoded}`, 1.6]);
      }
    }

    if (webgl.precision && typeof webgl.precision === 'object') {
      for (const shaderType of Object.keys(webgl.precision)) {
        const precMap = webgl.precision[shaderType];
        if (!precMap || typeof precMap !== 'object') continue;
        for (const precType of Object.keys(precMap)) {
          const fmt = precMap[precType];
          if (Array.isArray(fmt) && fmt.length === 3) {
            tokens.push([`glpr:${shaderType}:${precType}:${fmt.join(',')}`, 1]);
          }
        }
      }
    }

    if (!safeTraps.glNoise) {
      if (webgl.texSlice && !NON_CLEAN_GL_SLICE_RE.test(webgl.texSlice)) {
        tokens.push([`gl_tex:${webgl.texSlice}`, 2]);
      }
      if (webgl.aluSlice && !NON_CLEAN_GL_SLICE_RE.test(webgl.aluSlice)) {
        tokens.push([`gl_alu:${webgl.aluSlice}`, 2]);
      }
    }
  }

  // 2. WebGPU atomic adapter info, features, limits, and 16 quantized compute chunks
  if (webgpu?.supported && !webgpu.isFallback && !hasWebGpuSpoof) {
    if (webgpu.vendor) tokens.push([`wgpu_vendor:${webgpu.vendor}`, 1]);
    if (webgpu.architecture) tokens.push([`wgpu_arch:${webgpu.architecture}`, 1]);
    if (typeof webgpu.subgroupMinSize === 'number') {
      tokens.push([`wgpu_sg_min:${webgpu.subgroupMinSize}`, 0.5]);
    }
    if (typeof webgpu.subgroupMaxSize === 'number') {
      tokens.push([`wgpu_sg_max:${webgpu.subgroupMaxSize}`, 0.5]);
    }

    if (Array.isArray(webgpu.features) && webgpu.features.length > 0) {
      const featWeight = Math.min(0.5, 4 / webgpu.features.length);
      for (const feat of webgpu.features) {
        if (feat) tokens.push([`wgpu_feat:${feat}`, featWeight]);
      }
    }

    if (webgpu.limits && typeof webgpu.limits === 'object') {
      for (const key of Object.keys(webgpu.limits)) {
        const val = webgpu.limits[key];
        if (val != null) tokens.push([`wgpu_lim:${key}:${val}`, 0.5]);
      }
    }

    if (Array.isArray(webgpu.computeChunks) && webgpu.computeChunks.length > 0) {
      for (let i = 0; i < webgpu.computeChunks.length; i++) {
        const chunk = webgpu.computeChunks[i];
        if (chunk) tokens.push([`wgpu_c${i}:${chunk}`, 0.5]);
      }
    }
    if (webgpu.computeHash) {
      tokens.push([`wgpu_hash:${webgpu.computeHash}`, 1]);
    }
  }

  // 3. Media codecs (12 profiles) with thermometer encoding: 2 vs 3 preserves 67% overlap
  if (typeof media === 'string' && media.length === 12) {
    for (let i = 0; i < 12; i++) {
      const ch = media[i];
      if (ch === '1' || ch === '2' || ch === '3') {
        const level = Number(ch);
        if (level >= 1) tokens.push([`mc:${i}:>=1`, 0.85]);
        if (level >= 2) tokens.push([`mc:${i}:>=2`, 0.85]);
        if (level >= 3) tokens.push([`mc:${i}:>=3`, 0.85]);
      }
    }
  }

  // 4. Audio hardware specs (split sampleRate & maxChannels)
  if (audio && !audio.blocked && !audio.timedOut) {
    if (audio.sampleRate > 0) tokens.push([`aud_sr:${audio.sampleRate}`, 3.5]);
    if (audio.maxChannels > 0 && !audio.noiseDetected) {
      tokens.push([`aud_ch:${audio.maxChannels}`, 2.5]);
    }
  }

  // 5. CPU architecture, FMA, thermometer cores, and coarse cache ratio buckets
  if (cpu) {
    if (cpu.arch) tokens.push([`cpu_arch:${cpu.arch}`, 5.5]);
    tokens.push([`cpu_fma:${cpu.hasFma ? 1 : 0}`, 3.5]);
    if (typeof cpu.cores === 'number' && cpu.cores > 0) {
      for (const threshold of CPU_CORE_THRESHOLDS) {
        if (cpu.cores >= threshold) tokens.push([`cpu_cores:>=${threshold}`, 1.2]);
      }
    }
    if (cpu.cache && cpu.cache.runs > 0) {
      if (cpu.cache.r96 > 0) tokens.push([`cpu_c96:${Math.round(cpu.cache.r96 * 2) / 2}`, 1]);
      if (cpu.cache.r256 > 0) tokens.push([`cpu_c256:${Math.round(cpu.cache.r256 * 2) / 2}`, 1]);
      if (cpu.cache.r4M > 0) tokens.push([`cpu_c4m:${Math.round(cpu.cache.r4M)}`, 1]);
    }
  }

  // 6. Soft low-weight screen tokens (external monitor or resize won't break hash)
  const scr = env?.screen;
  if (Array.isArray(scr) && scr.length >= 9 && scr[0] > 0 && scr[1] > 0) {
    if (scr[5]) tokens.push([`scr_gamut:${scr[5]}`, 1.2]);
    if (scr[6]) tokens.push([`scr_hdr:${scr[6]}`, 1.2]);
    if (typeof scr[4] === 'number' && scr[4] > 0) {
      tokens.push([`scr_dpr:${Math.round(scr[4] * 2) / 2}`, 1.2]);
    }
    if (scr[8]) tokens.push([`scr_ptr:${scr[8]}`, 1.2]);
    tokens.push([`scr_res:${scr[0]}x${scr[1]}`, 1.2]);
  }

  // 7. Installed user fonts (capped total weight 20, skipped under Canvas2D noise/block)
  if (
    fonts?.supported &&
    Array.isArray(fonts.fonts) &&
    fonts.fonts.length > 0 &&
    !safeTraps.c2dNoise &&
    !safeTraps.c2dBlocked
  ) {
    const fontWeight = Math.min(1, Math.sqrt(15 / fonts.fonts.length));
    for (const fontName of fonts.fonts) {
      if (fontName) tokens.push([`font:${fontName}`, fontWeight]);
    }
  }

  return tokens;
}

/**
 * Runs all enabled hardware, anti-detect, and network probes with maximum parallelism.
 * Async I/O probes are kicked off before synchronous GPU/CPU work so they overlap in wall-clock time.
 */
export async function runScan(options = {}) {
  const cfg = resolveConfig(options);
  const startMs = nowMs();

  // 1. Start network I/O before synchronous probes. withTimeout invokes its callback in a microtask,
  // so pass already-started network probes to it to keep them from waiting behind GPU work.
  const netTask = probeNetwork(cfg.network);
  const stunTask = probeWebRTC(cfg.webrtc);
  const netPromise = withTimeout(
    () => netTask,
    buildTimeoutFallback(EMPTY_NET),
    Math.max(cfg.timeout, cfg.network.timeout + 1200)
  );
  const stunPromise = withTimeout(
    () => stunTask,
    buildTimeoutFallback(EMPTY_STUN),
    Math.max(cfg.timeout, (cfg.webrtc.timeout || 900) + 1200)
  );

  // 2. Run synchronous local probes while network I/O is in flight
  const env = probeEnv();
  const traps = cfg.traps ? probeTraps() : { ...EMPTY_TRAPS };
  const webgl = cfg.webgl ? probeWebGL(traps.glNoise) : { ...DISABLED_WEBGL };
  const cpu = probeCPU({ cacheBenchmark: cfg.cacheBenchmark });
  const fonts = cfg.fonts && !traps.c2dBlocked ? probeFonts() : { ...EMPTY_FONTS };

  // 3. Start local async probes after synchronous GPU work so their timers get a fresh budget.
  const workerPromise = cfg.worker
    ? withTimeout(() => probeWorker(2000), buildTimeoutFallback(EMPTY_WORKER), Math.min(cfg.timeout, 2500))
    : Promise.resolve({ ...EMPTY_WORKER });
  const mediaPromise = cfg.media
    ? withTimeout(
        probeMedia,
        (err) => (err?.message === 'TIMEOUT' ? 'timeout' : 'unsupported'),
        Math.min(cfg.timeout, 2500)
      )
    : Promise.resolve('disabled');
  const audioPromise = cfg.audio
    ? withTimeout(probeAudio, buildTimeoutFallback(EMPTY_AUDIO), Math.min(cfg.timeout, 2500))
    : Promise.resolve({ ...EMPTY_AUDIO });
  const webgpuPromise = withTimeout(
    probeWebGPU,
    buildTimeoutFallback(EMPTY_WEBGPU),
    Math.min(cfg.timeout, 2500)
  );

  // 4. Await all in-flight probes
  const [net, stun, worker, media, audio, webgpu] = await Promise.all([
    netPromise,
    stunPromise,
    workerPromise,
    mediaPromise,
    audioPromise,
    webgpuPromise,
  ]);

  const ipv4 = net.ipv4 || stun.srflxIps.find((ip) => ip.includes('.')) || null;
  const ipv6 = net.ipv6 || stun.srflxIps.find((ip) => ip.includes(':')) || null;

  const flags = evaluateFlags({ traps, net, stun, worker, webgl, media, audio, webgpu });

  const hardwareId =
    'HWC-' +
    sliceHash(
      sha256Hex([cpu.arch, cpu.hasFma, media, audio.sampleRate, audio.maxChannels].join('|')),
      'mid8'
    ).toUpperCase();

  const glScenes = resolveGlScenes(cfg, traps, webgl);

  // Silicon ID excludes mutable WebGL limits (e.g. MAX_SAMPLES) so spoofing 1 param doesn't break SIL
  const siliconDigest = sha256Hex(
    [
      webgl.precSlice || 'noprec',
      glScenes,
      cpu.arch,
      cpu.hasFma,
      media,
      audio.sampleRate,
      audio.maxChannels,
    ].join('|')
  );
  const siliconId =
    'SIL-' +
    sliceHash(siliconDigest, 'mid8').toUpperCase() +
    '-' +
    sliceHash(siliconDigest, 'xorFold').toUpperCase();

  const ipShingles = buildIpShingles({ ipv4, ipv6, stunIps: stun.srflxIps, asn: net.asn, city: net.city });
  const fuzzyIpId =
    ipShingles.length > 0 ? 'FIP-' + computeSimHash64(ipShingles).toUpperCase() : 'FIP-OFFLINE';

  // Legacy 64-bit combined SimHash kept for v1.1.0 backward compatibility
  const simTokens = [
    ['glp:' + webgl.paramsSlice, 10],
    ['mc:' + media, 12],
    ['isa:' + cpu.arch + ':' + cpu.hasFma, 8],
    ['aud:' + audio.sampleRate + ':' + audio.maxChannels, 6],
    ['tzOff:' + env.tzOff, 5],
    ...ipShingles,
  ];
  for (const lang of env.baseLangs) simTokens.push(['blang:' + lang, 3]);
  const simHash = computeSimHash64(simTokens);

  // v1.1.1: 128-bit hardware-only LSH SimHash + indexed LSH bands (isolated from IP/tz/lang)
  const hwSimTokens = buildHwSimTokens({ webgl, webgpu, media, audio, cpu, env, fonts, traps, flags });
  const hwSimHash = computeSimHash128(hwSimTokens);
  const hwBands = simHashBands(hwSimHash, cfg.lsh.bands);

  const tampered = hasTamperFlag(flags);
  const wgcParts = [webgpu.computeHash, webgpu.featuresHash, webgpu.limitsHash];
  const wgc = wgcParts.every((hash) => typeof hash === 'string' && /^[a-f0-9]{8}$/i.test(hash))
    ? wgcParts.join(':')
    : undefined;

  const payload = {
    v: 4,
    ts: Date.now(),
    sil: siliconId,
    hwc: hardwareId,
    fip: fuzzyIpId,
    sim: simHash,
    hsh: hwSimHash,
    glp: webgl.paramsSlice || '',
    glpv: extractGlParamVector(webgl.params),
    glpr: webgl.precSlice || '',
    gls: glScenes,
    isa: `${cpu.arch}/${cpu.hasFma ? 1 : 0}`,
    cores: cpu.cores,
    cac: [cpu.cache.r96, cpu.cache.r4M],
    mc: media,
    aud: `${audio.sampleRate}/${audio.maxChannels}`,
    scr: env.screen,
    tz: env.tz,
    tzOff: env.tzOff,
    clkOff: net.clockOffsetMs,
    blng: env.baseLangs,
    ipv4,
    ipv6,
    stunIps: stun.srflxIps,
    asn: net.asn,
    isp: net.isp,
    colo: net.colo,
    city: net.city,
    mobIp: net.isMobile,
    vpnIp: net.isProxy,
    noise: tampered,
    ua: env.uaClass,
    ...(wgc ? { wgc } : {}),
    ...(fonts.hash ? { fnt: fonts.hash } : {}),
  };

  const token = encodeToken(payload, cfg.tokenPrefix);

  return {
    siliconId,
    hardwareId,
    fuzzyIpId,
    simHash,
    hwSimHash,
    hwBands,
    token,
    tampered,
    elapsedMs: +(nowMs() - startMs).toFixed(1),
    flags,
    payload,
    signals: { traps, net, stun, worker, webgl, webgpu, cpu, media, audio, fonts, env },
  };
}

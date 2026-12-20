import { sha256Hex, sliceHash, computeSimHash64 } from './crypto.js';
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
  paramsSlice: 'disabled',
  precSlice: 'disabled',
  texSlice: 'DISABLED',
  aluSlice: 'DISABLED',
  runs: 0,
};
const EMPTY_AUDIO = { sampleRate: 0, maxChannels: 0, noiseDetected: false, blocked: false, timedOut: false };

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
  };

  const token = encodeToken(payload, cfg.tokenPrefix);

  return {
    siliconId,
    hardwareId,
    fuzzyIpId,
    simHash,
    token,
    tampered,
    elapsedMs: +(nowMs() - startMs).toFixed(1),
    flags,
    payload,
    signals: { traps, net, stun, worker, webgl, webgpu, cpu, media, audio, env },
  };
}

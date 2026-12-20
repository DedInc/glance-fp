import { sha256Hex, sliceHash, computeSimHash64 } from './crypto.js';
import { buildIpShingles } from './fuzzy-ip.js';
import { evaluateFlags } from './audit.js';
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

const EMPTY_TRAPS = {
  c2dNoise: false,
  c2dBlocked: false,
  c2dSolidDev: 0,
  glNoise: false,
  glBlocked: false,
  glSolidDev: 0,
  glSemiColors: 0,
  hookTamper: false,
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
};

const EMPTY_STUN = { supported: false, blocked: false, srflxIps: [], hostIps: [], mdns: 0 };
const EMPTY_WORKER = { supported: false, mismatches: [] };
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
const EMPTY_AUDIO = { sampleRate: 0, maxChannels: 0, noiseDetected: false, blocked: false };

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

  // 1. Launch all async I/O, worker, media, and audio tasks immediately
  const netPromise = withTimeout(
    () => probeNetwork(cfg.network),
    () => ({ ...EMPTY_NET }),
    Math.max(cfg.timeout, cfg.network.timeout + 1200)
  );
  const stunPromise = withTimeout(
    () => probeWebRTC(cfg.webrtc),
    () => ({ ...EMPTY_STUN }),
    Math.min(cfg.timeout, (cfg.webrtc.timeout || 900) + 600)
  );
  const workerPromise = cfg.worker
    ? withTimeout(() => probeWorker(900), () => ({ ...EMPTY_WORKER }), 1200)
    : Promise.resolve({ ...EMPTY_WORKER });
  const mediaPromise = cfg.media
    ? withTimeout(probeMedia, 'unsupported', Math.min(cfg.timeout, 2000))
    : Promise.resolve('disabled');
  const audioPromise = cfg.audio
    ? withTimeout(probeAudio, () => ({ ...EMPTY_AUDIO }), Math.min(cfg.timeout, 1500))
    : Promise.resolve({ ...EMPTY_AUDIO });

  // 2. Run synchronous local probes while async I/O is in flight
  const env = probeEnv();
  const traps = cfg.traps ? probeTraps() : { ...EMPTY_TRAPS };
  const webgl = cfg.webgl ? probeWebGL(traps.glNoise) : { ...DISABLED_WEBGL };
  const cpu = probeCPU({ cacheBenchmark: cfg.cacheBenchmark });

  // 3. Await in-flight async probes
  const [net, stun, worker, media, audio] = await Promise.all([
    netPromise,
    stunPromise,
    workerPromise,
    mediaPromise,
    audioPromise,
  ]);

  const ipv4 = net.ipv4 || stun.srflxIps.find((ip) => ip.includes('.')) || null;
  const ipv6 = net.ipv6 || stun.srflxIps.find((ip) => ip.includes(':')) || null;

  const flags = evaluateFlags({ traps, net, stun, worker, webgl, media, audio });

  const hardwareId =
    'HWC-' +
    sliceHash(
      sha256Hex([cpu.arch, cpu.hasFma, media, audio.sampleRate, audio.maxChannels].join('|')),
      'mid8'
    ).toUpperCase();

  const glScenes = resolveGlScenes(cfg, traps, webgl);

  const siliconDigest = sha256Hex(
    [
      webgl.paramsSlice || 'nogl',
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
  const fuzzyIpId = 'FIP-' + computeSimHash64(ipShingles).toUpperCase();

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

  const tampered = Boolean(
    traps.c2dNoise ||
      traps.glNoise ||
      traps.c2dBlocked ||
      traps.glBlocked ||
      audio.noiseDetected
  );

  const payload = {
    v: 4,
    ts: Date.now(),
    sil: siliconId,
    hwc: hardwareId,
    fip: fuzzyIpId,
    sim: simHash,
    glp: webgl.paramsSlice || '',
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
    signals: { traps, net, stun, worker, webgl, cpu, media, audio, env },
  };
}

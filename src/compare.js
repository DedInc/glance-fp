import { hammingHex, hammingHex64 } from './crypto.js';
import { fuzzyIpSimilarity } from './fuzzy-ip.js';
import { decodeToken } from './token.js';
import { DEFAULT_CONFIG } from './config.js';

const NON_CLEAN_GLS = new Set(['NOISED', 'BLOCKED', 'DISABLED', 'ERR']);
const VALID_MEDIA_RE = /^[0-3x]{12}$/;
const VALID_WGC_RE = /^[a-f0-9]{8}(?::[a-f0-9]{8}){2}$/i;
const VALID_HSH_RE = /^[a-f0-9]{32}$/i;
const VALID_SIM64_RE = /^[a-f0-9]{16}$/i;
const HEVC_INDICES = [1, 5, 8, 10];
const HEVC_INDEX_SET = new Set(HEVC_INDICES);

function isValidMedia(mc) {
  return typeof mc === 'string' && VALID_MEDIA_RE.test(mc);
}

function normalizeWgc(wgc) {
  return typeof wgc === 'string' && VALID_WGC_RE.test(wgc) ? wgc.toLowerCase() : null;
}

function hasOneSidedHevcDrop(a, b) {
  const aAllZero = HEVC_INDICES.every((i) => a[i] === '0');
  const bAllZero = HEVC_INDICES.every((i) => b[i] === '0');
  if (aAllZero === bAllZero) return false;
  const other = aAllZero ? b : a;
  return HEVC_INDICES.some((i) => other[i] === '1' || other[i] === '2' || other[i] === '3');
}

function mediaSimilarity(a, b) {
  if (!isValidMedia(a) || !isValidMedia(b)) return 0;
  if (a === b) return 1;
  const skipHevc = hasOneSidedHevcDrop(a, b);
  let score = 0;
  let valid = 0;
  for (let i = 0; i < 12; i++) {
    if (skipHevc && HEVC_INDEX_SET.has(i)) continue;
    const ca = a[i];
    const cb = b[i];
    if (ca === 'x' && cb === 'x') continue;
    valid++;
    if (ca === cb) {
      score += 1;
    } else if (ca !== 'x' && cb !== 'x') {
      const diff = Math.abs(Number(ca) - Number(cb));
      if (diff === 1) score += 0.65;
      else if (diff === 2) score += 0.25;
    }
  }
  return valid ? +(score / valid).toFixed(3) : 0;
}

function parseAudio(aud) {
  if (typeof aud !== 'string') return { valid: false, sampleRate: 0, maxChannels: 0 };
  const [srRaw, chRaw] = aud.split('/');
  const sampleRate = Number(srRaw) || 0;
  const maxChannels = Number(chRaw) || 0;
  return { valid: sampleRate > 0, sampleRate, maxChannels };
}

function audioSimilarity(a, b) {
  const pa = parseAudio(a);
  const pb = parseAudio(b);
  if (!pa.valid || !pb.valid) return 0;
  if (pa.sampleRate === pb.sampleRate && pa.maxChannels === pb.maxChannels) return 1;
  if (pa.sampleRate === pb.sampleRate) return 0.6;
  return 0;
}

function glParamsSimilarity(local, remote) {
  if (local.glp && local.glp === remote.glp) return 1;
  const va = local.glpv;
  const vb = remote.glpv;
  if (!Array.isArray(va) || !Array.isArray(vb) || va.length !== vb.length || va.length === 0) {
    return 0;
  }
  let matched = 0;
  let valid = 0;
  for (let i = 0; i < va.length; i++) {
    const a = va[i];
    const b = vb[i];
    if (a == null && b == null) continue;
    valid++;
    if (JSON.stringify(a) === JSON.stringify(b)) matched++;
  }
  return valid ? +(matched / valid).toFixed(3) : 0;
}

function unwrapPayload(input) {
  if (typeof input === 'string') return decodeToken(input);
  if (input && typeof input === 'object') {
    return input.payload && typeof input.payload === 'object' ? input.payload : input;
  }
  throw new Error('Invalid comparison input: expected a scan result, payload object, or token string');
}

/**
 * Compares two fingerprints (scan results, payloads, or tokens) along two independent axes:
 * 1. `hardware`: probability that both snapshots came from the same hardware/silicon stack.
 * 2. `link`: probability that both devices belong to the same household/user/hotspot session.
 */
export function compare(localInput, remoteInput, options = {}) {
  const local = unwrapPayload(localInput);
  const remote = unwrapPayload(remoteInput);
  const cfg = { ...DEFAULT_CONFIG.compare, ...options };

  // 1. Hardware identity score
  let earned = 0;
  let maxWeight = 0;
  const add = (weight, ratio) => {
    maxWeight += weight;
    earned += weight * ratio;
  };

  const exactSilicon = local.sil === remote.sil;
  const exactHardwareCore = local.hwc === remote.hwc;
  const localWgc = normalizeWgc(local.wgc);
  const remoteWgc = normalizeWgc(remote.wgc);
  const gpuSiliconMatch = localWgc !== null && localWgc === remoteWgc;
  const sameSilicon = exactSilicon || gpuSiliconMatch;
  const mediaRatio = mediaSimilarity(local.mc, remote.mc);
  const audioRatio = audioSimilarity(local.aud, remote.aud);
  const bothGlDisabled = local.gls === 'DISABLED' && remote.gls === 'DISABLED';
  const bothGlBlocked = local.gls === 'BLOCKED' && remote.gls === 'BLOCKED';
  const hasRealGl = !bothGlDisabled && !bothGlBlocked;
  const hasRealMedia = isValidMedia(local.mc) && isValidMedia(remote.mc);
  const hasRealAudio = parseAudio(local.aud).valid && parseAudio(remote.aud).valid;
  const lowEntropy = !hasRealGl && !hasRealMedia && !hasRealAudio;

  const glpRatio = hasRealGl ? glParamsSimilarity(local, remote) : 0;
  const glParamsMatch = glpRatio === 1;
  const glParamsClose = glpRatio >= 0.85;
  const bothGlClean = !NON_CLEAN_GLS.has(local.gls) && !NON_CLEAN_GLS.has(remote.gls);
  const glShadersMatch = bothGlClean && local.gls === remote.gls;
  const glPrecisionMatch = hasRealGl && local.glpr === remote.glpr;
  const isaMatch = local.isa === remote.isa;

  // Cross-browser soft match prevents a 1-digit codec, MAX_SAMPLES, or WASM-FMA diff from dropping score by -60
  const softCoreMatch = mediaRatio >= 0.8 && hasRealGl && (glParamsClose || glShadersMatch || gpuSiliconMatch);
  const silRatio = lowEntropy
    ? 0
    : sameSilicon
      ? 1
      : exactHardwareCore
        ? hasRealMedia || hasRealGl
          ? 0.35
          : 0
        : softCoreMatch
          ? 0.35
          : 0;
  const hwcRatio = lowEntropy
    ? 0
    : exactHardwareCore
      ? 1
      : softCoreMatch
        ? 0.5
        : 0;

  add(26, silRatio);
  add(18, hwcRatio);
  add(16, mediaRatio);
  if (!bothGlDisabled) {
    add(12, glpRatio);
    add(
      14,
      !hasRealGl
        ? 0
        : gpuSiliconMatch
          ? 1
          : bothGlClean
            ? glShadersMatch
              ? 1
              : 0
            : glPrecisionMatch
              ? 0.5
              : 0
    );
  }
  add(6, isaMatch ? 1 : 0);
  add(4, audioRatio);

  let clockDiffMs = null;
  let clockSignal = 0.5;
  if (typeof local.clkOff === 'number' && typeof remote.clkOff === 'number') {
    clockDiffMs = Math.abs(local.clkOff - remote.clkOff);
    // Mobile CGNAT and mismatched Cloudflare colos introduce asymmetric RTT jitter
    const clockComparable =
      !local.mobIp && !remote.mobIp && (!local.colo || !remote.colo || local.colo === remote.colo);
    if (clockComparable) {
      clockSignal = clockDiffMs <= 60 ? 1 : clockDiffMs <= 150 ? 0.5 : 0;
      add(4, clockSignal);
    }
  }

  let hardwareScore = maxWeight ? Math.round((earned / maxWeight) * 100) : 0;
  if (lowEntropy) hardwareScore = Math.min(hardwareScore, 40);

  const hardwareVerdict = lowEntropy
    ? 'different'
    : sameSilicon
      ? 'same_device'
      : (exactHardwareCore && (mediaRatio >= 0.8 || glParamsClose || glPrecisionMatch)) ||
          (mediaRatio >= 0.8 && hasRealGl && glParamsClose && glShadersMatch)
        ? 'likely_same_noised'
        : 'different';

  // 2. Cross-device link score (fuzzy IP shingles + timezone + subset-overlap languages)
  const ipSimilarity = fuzzyIpSimilarity(local, remote, { cgnatPenalty: cfg.cgnatPenalty });
  const timeDeltaSec = Math.round(Math.abs((local.ts || 0) - (remote.ts || 0)) / 1000);

  const setA = new Set(local.blng || []);
  const setB = new Set(remote.blng || []);
  let sharedCount = 0;
  for (const lang of setA) {
    if (setB.has(lang)) sharedCount++;
  }

  const unionSize = new Set([...setA, ...setB]).size || 1;
  const minRawSize = Math.min(setA.size, setB.size);
  const minSize = minRawSize || 1;
  const languageJaccard = +(sharedCount / unionSize).toFixed(3);
  const languageOverlap = +(sharedCount / minSize).toFixed(3);
  const languageScore = Math.max(languageJaccard, languageOverlap * 0.85);
  const rareSharedLanguages = cfg.rareLanguages.filter((l) => setA.has(l) && setB.has(l));
  const sameTimezoneOffset = local.tzOff === remote.tzOff;

  // Prevent single-language ['en'] profiles from triggering hotspotBoost against multi-language profiles
  const langQualifiesForHotspot =
    minRawSize >= 2 ? languageOverlap >= 0.85 : minRawSize === 1 && languageJaccard >= 0.5;

  let points = ipSimilarity.score * 50;
  if (sameTimezoneOffset) points += 12;
  points += languageScore * 18;
  if (rareSharedLanguages.length > 0) points += 8;

  let hotspotBoost = false;
  if (sameSilicon && !lowEntropy && ipSimilarity.exactIp) {
    points = 100;
  } else if (
    ipSimilarity.exactIp &&
    timeDeltaSec <= cfg.hotspotWindowSec &&
    sameTimezoneOffset &&
    langQualifiesForHotspot
  ) {
    points += rareSharedLanguages.length > 0 ? 24 : 22;
    hotspotBoost = true;
  } else if (timeDeltaSec <= cfg.recentWindowSec) {
    points += 5;
  }

  const linkScore = Math.min(100, Math.round(points));
  const linkVerdict = linkScore >= 72 ? 'linked' : linkScore >= 48 ? 'partial' : 'unlinked';

  const fuzzyIpHamming = hammingHex64(
    local.fip?.slice(4).toLowerCase(),
    remote.fip?.slice(4).toLowerCase()
  );
  const simHashHamming = hammingHex64(local.sim, remote.sim);

  let hwSimHashHamming = null;
  let hwSimHashBits = 0;
  let hwSimHashSignal = 0;
  if (
    typeof local.hsh === 'string' &&
    typeof remote.hsh === 'string' &&
    VALID_HSH_RE.test(local.hsh) &&
    VALID_HSH_RE.test(remote.hsh)
  ) {
    hwSimHashHamming = hammingHex(local.hsh, remote.hsh);
    hwSimHashBits = 128;
    hwSimHashSignal = +(1 - hwSimHashHamming / 128).toFixed(3);
  } else if (
    typeof local.sim === 'string' &&
    typeof remote.sim === 'string' &&
    VALID_SIM64_RE.test(local.sim) &&
    VALID_SIM64_RE.test(remote.sim)
  ) {
    hwSimHashHamming = hammingHex64(local.sim, remote.sim);
    hwSimHashBits = 64;
    hwSimHashSignal = +(1 - hwSimHashHamming / 64).toFixed(3);
  }

  return {
    hardware: {
      score: hardwareScore,
      verdict: hardwareVerdict,
      exactSilicon,
      gpuSiliconMatch,
      exactHardwareCore,
      clockDiffMs,
    },
    link: {
      score: linkScore,
      verdict: linkVerdict,
      hotspotBoost,
      timeDeltaSec,
      sameTimezoneOffset,
      languageOverlap,
      languageJaccard,
      rareSharedLanguages,
      ipSimilarity,
      fuzzyIpHamming,
    },
    simHashHamming,
    hwSimHashHamming,
    hwSimHashBits,
    signals: {
      ip: ipSimilarity.exactIp ? 1 : ipSimilarity.rawSimilarity,
      network: local.asn && local.asn === remote.asn ? 1 : 0,
      clock: clockSignal,
      languages: +languageScore.toFixed(3),
      silicon: silRatio,
      gpuSilicon: gpuSiliconMatch ? 1 : 0,
      hardwareCore: hwcRatio,
      media: mediaRatio,
      hwSimHash: hwSimHashSignal,
      webgl: bothGlDisabled
        ? 1
        : hasRealGl && glParamsMatch && glShadersMatch
          ? 1
          : hasRealGl && glShadersMatch
            ? +Math.max(0.5, glpRatio * 0.5 + 0.5).toFixed(3)
            : hasRealGl && glParamsClose
              ? +(glpRatio * 0.5).toFixed(3)
              : 0,
    },
  };
}

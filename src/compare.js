import { hammingHex64 } from './crypto.js';
import { fuzzyIpSimilarity } from './fuzzy-ip.js';
import { decodeToken } from './token.js';
import { DEFAULT_CONFIG } from './config.js';

const NON_CLEAN_GLS = new Set(['NOISED', 'BLOCKED', 'DISABLED', 'ERR']);

function unwrapPayload(input) {
  if (typeof input === 'string') return decodeToken(input);
  if (input && typeof input === 'object') {
    return input.payload && typeof input.payload === 'object' ? input.payload : input;
  }
  throw new Error('Invalid comparison input: expected a scan result, payload object, or token string');
}

/**
 * Compares two fingerprints (scan results, payloads, or tokens) along two independent axes:
 * 1. `hardware`: probability that both snapshots came from the exact same physical machine.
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
  const mediaMatch = local.mc === remote.mc;
  const glParamsMatch = local.glp === remote.glp;
  const bothGlDisabled = local.gls === 'DISABLED' && remote.gls === 'DISABLED';
  const bothGlClean = !NON_CLEAN_GLS.has(local.gls) && !NON_CLEAN_GLS.has(remote.gls);
  const glShadersMatch = bothGlClean && local.gls === remote.gls;
  const glPrecisionMatch = local.glpr === remote.glpr;
  const isaMatch = local.isa === remote.isa;
  const audioMatch = local.aud === remote.aud;

  add(26, exactSilicon ? 1 : exactHardwareCore ? 0.35 : 0);
  add(18, exactHardwareCore ? 1 : 0);
  add(16, mediaMatch ? 1 : 0);
  if (!bothGlDisabled) {
    add(12, glParamsMatch ? 1 : 0);
    add(14, bothGlClean ? (glShadersMatch ? 1 : 0) : glPrecisionMatch ? 0.5 : 0);
  }
  add(6, isaMatch ? 1 : 0);
  add(4, audioMatch ? 1 : 0);

  let clockDiffMs = null;
  if (typeof local.clkOff === 'number' && typeof remote.clkOff === 'number') {
    clockDiffMs = Math.abs(local.clkOff - remote.clkOff);
    add(4, clockDiffMs <= 60 ? 1 : clockDiffMs <= 150 ? 0.5 : 0);
  }

  const hardwareScore = Math.round((earned / maxWeight) * 100);
  const hardwareVerdict = exactSilicon
    ? 'same_device'
    : exactHardwareCore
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
  if (exactSilicon && ipSimilarity.exactIp) {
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

  return {
    hardware: {
      score: hardwareScore,
      verdict: hardwareVerdict,
      exactSilicon,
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
    signals: {
      ip: ipSimilarity.exactIp ? 1 : ipSimilarity.rawSimilarity,
      network: local.asn && local.asn === remote.asn ? 1 : 0,
      clock: clockDiffMs === null ? 0.5 : clockDiffMs <= 60 ? 1 : clockDiffMs <= 150 ? 0.5 : 0,
      languages: +languageScore.toFixed(3),
      silicon: exactSilicon ? 1 : exactHardwareCore ? 0.4 : 0,
      hardwareCore: exactHardwareCore ? 1 : 0,
      media: mediaMatch ? 1 : 0,
      webgl: bothGlDisabled ? 1 : glParamsMatch && glShadersMatch ? 1 : glParamsMatch ? 0.5 : 0,
    },
  };
}

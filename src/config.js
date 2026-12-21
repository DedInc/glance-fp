/**
 * Default configuration for glance-fp.
 */
export const DEFAULT_CONFIG = Object.freeze({
  timeout: 3000,
  tokenPrefix: 'GFP1',
  cacheBenchmark: false,
  worker: true,
  webgl: true,
  media: true,
  audio: true,
  fonts: true,
  traps: true,
  lsh: {
    bands: 8,
  },
  network: {
    enabled: true,
    timeout: 1800,
    endpoints: {
      ipv4: 'https://api.ipify.org?format=json',
      ipv64: 'https://api64.ipify.org?format=json',
      geoPrimary: 'https://ipwho.is/',
      geoFallback: 'https://free.freeipapi.com/api/v1/json',
      cloudflareTrace: 'https://one.one.one.one/cdn-cgi/trace',
    },
  },
  webrtc: {
    enabled: true,
    timeout: 900,
    iceServers: [{ urls: 'stun:stun.l.google.com:19302' }],
  },
  compare: {
    rareLanguages: [],
    cgnatPenalty: 0.55,
    hotspotWindowSec: 300,
    recentWindowSec: 1800,
  },
});

const EMPTY_ENDPOINTS = Object.freeze({
  ipv4: null,
  ipv64: null,
  geoPrimary: null,
  geoFallback: null,
  cloudflareTrace: null,
});

function mergeNetwork(baseNet, overrideNet) {
  if (overrideNet === false) {
    return { ...baseNet, enabled: false, endpoints: { ...baseNet.endpoints } };
  }
  if (overrideNet === true || overrideNet == null) {
    return {
      ...baseNet,
      enabled: overrideNet === true ? true : baseNet.enabled,
      endpoints: { ...baseNet.endpoints },
    };
  }
  // When explicit `endpoints` are supplied, replace defaults so unlisted 3rd-party hosts are never contacted.
  const endpoints =
    overrideNet.endpoints !== undefined
      ? { ...EMPTY_ENDPOINTS, ...overrideNet.endpoints }
      : { ...baseNet.endpoints };

  return {
    ...baseNet,
    ...overrideNet,
    enabled: overrideNet.enabled !== undefined ? Boolean(overrideNet.enabled) : true,
    endpoints,
  };
}

function mergeWebRTC(baseRtc, overrideRtc) {
  if (overrideRtc === false) {
    return { ...baseRtc, enabled: false, iceServers: baseRtc.iceServers.slice() };
  }
  if (overrideRtc === true || overrideRtc == null) {
    return {
      ...baseRtc,
      enabled: overrideRtc === true ? true : baseRtc.enabled,
      iceServers: baseRtc.iceServers.slice(),
    };
  }
  return {
    ...baseRtc,
    ...overrideRtc,
    enabled: overrideRtc.enabled !== undefined ? Boolean(overrideRtc.enabled) : true,
    iceServers: overrideRtc.iceServers ? overrideRtc.iceServers.slice() : baseRtc.iceServers.slice(),
  };
}

function mergeLsh(baseLsh, overrideLsh) {
  const rawBands = overrideLsh?.bands ?? baseLsh?.bands ?? 8;
  const bands = Number.isInteger(rawBands) && rawBands > 0 && 32 % rawBands === 0 ? rawBands : 8;
  return { bands };
}

/**
 * Deeply merges user options over a base configuration (defaults to DEFAULT_CONFIG).
 * Supports boolean shorthands (`network: false`, `webrtc: false`) and strict endpoint replacement.
 */
export function resolveConfig(options = {}, base = DEFAULT_CONFIG) {
  const cmpOpt = options.compare || {};

  return {
    timeout: options.timeout ?? base.timeout,
    tokenPrefix: options.tokenPrefix ?? base.tokenPrefix,
    cacheBenchmark: options.cacheBenchmark ?? base.cacheBenchmark,
    worker: options.worker ?? base.worker,
    webgl: options.webgl ?? base.webgl,
    media: options.media ?? base.media,
    audio: options.audio ?? base.audio,
    fonts: options.fonts ?? base.fonts,
    traps: options.traps ?? base.traps,
    lsh: mergeLsh(base.lsh, options.lsh),
    network: mergeNetwork(base.network, options.network),
    webrtc: mergeWebRTC(base.webrtc, options.webrtc),
    compare: {
      ...base.compare,
      ...cmpOpt,
      rareLanguages: cmpOpt.rareLanguages ? cmpOpt.rareLanguages.slice() : base.compare.rareLanguages.slice(),
    },
  };
}

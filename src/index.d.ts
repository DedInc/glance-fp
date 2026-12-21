export interface NetworkEndpoints {
  ipv4?: string | null;
  ipv64?: string | null;
  geoPrimary?: string | null;
  geoFallback?: string | null;
  cloudflareTrace?: string | null;
}

export interface NormalizedGeo {
  ip: string;
  asn?: string | number | null;
  isp?: string | null;
  city?: string | null;
  country?: string | null;
  isMobile?: boolean | null;
  isProxy?: boolean;
  source?: string;
}

export interface NetworkOptions {
  enabled?: boolean;
  timeout?: number;
  endpoints?: NetworkEndpoints;
  transformGeo?: (raw: unknown) => Partial<NormalizedGeo> | null;
}

export interface WebRTCOptions {
  enabled?: boolean;
  timeout?: number;
  iceServers?: RTCIceServer[];
}

export interface LshOptions {
  bands?: number;
}

export interface CompareOptions {
  rareLanguages?: string[];
  cgnatPenalty?: number;
  hotspotWindowSec?: number;
  recentWindowSec?: number;
}

export interface GlanceOptions {
  timeout?: number;
  tokenPrefix?: string;
  cacheBenchmark?: boolean;
  worker?: boolean;
  webgl?: boolean;
  media?: boolean;
  audio?: boolean;
  fonts?: boolean;
  traps?: boolean;
  lsh?: LshOptions;
  network?: boolean | NetworkOptions;
  webrtc?: boolean | WebRTCOptions;
  compare?: CompareOptions;
}

export type FlagLevel = 'error' | 'warning';

export type FlagCode =
  | 'CANVAS2D_BLOCKED'
  | 'CANVAS2D_NOISE'
  | 'WEBGL_BLOCKED'
  | 'WEBGL_NOISE'
  | 'AUDIO_BLOCKED'
  | 'AUDIO_NOISE'
  | 'WEBRTC_BLOCKED'
  | 'PROTOTYPE_TAMPER'
  | 'WORKER_MISMATCH'
  | 'STUN_IP_LEAK'
  | 'MOBILE_CGNAT'
  | 'PROXY_OR_VPN'
  | 'GPU_STRING_SPOOF'
  | 'CLIENT_RECTS_NOISE'
  | 'WEBGPU_SPOOF';

export interface AuditFlag {
  code: FlagCode;
  level: FlagLevel;
  message: string;
}

export interface FingerprintPayload {
  v: number;
  ts: number;
  sil: string;
  hwc: string;
  fip: string;
  /** @deprecated Legacy 64-bit combined SimHash kept for v1.1.0 compatibility; prefer `hsh`. */
  sim: string;
  /** 128-bit hardware-only LSH SimHash (32-char lowercase hex). */
  hsh?: string;
  glp: string;
  glpv?: Array<number | number[] | null> | null;
  glpr: string;
  gls: string;
  isa: string;
  cores: number;
  cac: [number, number];
  mc: string;
  aud: string;
  scr: [number, number, number, number, number, string, string, string, string];
  tz: string;
  tzOff: number;
  clkOff: number | null;
  blng: string[];
  ipv4: string | null;
  ipv6: string | null;
  stunIps: string[];
  asn: string | null;
  isp: string | null;
  colo: string | null;
  city: string | null;
  mobIp: boolean;
  vpnIp: boolean;
  noise: boolean;
  ua: string;
  wgc?: string;
  fnt?: string;
}

export interface TrapsSignal {
  c2dNoise: boolean;
  c2dBlocked: boolean;
  c2dSolidDev: number;
  glNoise: boolean;
  glBlocked: boolean;
  glSolidDev: number;
  glSemiColors: number;
  hookTamper: boolean;
  rectsNoise: boolean;
  rectsGridErr: number;
}

export interface NetworkSignal {
  ipv4: string | null;
  ipv6: string | null;
  asn: string | null;
  isp: string | null;
  city: string | null;
  country: string | null;
  colo: string | null;
  warp: string | null;
  clockOffsetMs: number | null;
  cfRttMs: number | null;
  isMobile: boolean;
  isProxy: boolean;
  source: string;
  timedOut?: boolean;
  error?: string;
}

export interface WebRTCSignal {
  supported: boolean;
  blocked: boolean;
  srflxIps: string[];
  hostIps: string[];
  mdns: number;
  timedOut?: boolean;
  error?: string;
}

export interface WorkerSignal {
  supported: boolean;
  mismatches: string[];
  timedOut?: boolean;
  error?: string;
}

export interface WebGLSignal {
  supported: boolean;
  unmaskedRenderer: string;
  params: Record<string, number | number[] | null>;
  precision: Record<string, Record<string, [number, number, number] | null>>;
  paramsSlice: string;
  precSlice: string;
  texSlice: string;
  aluSlice: string;
  runs: number;
  error?: string;
}

export interface WebGPUSignal {
  supported: boolean;
  vendor: string;
  architecture: string;
  isFallback: boolean;
  subgroupMinSize: number | null;
  subgroupMaxSize: number | null;
  features: string[];
  featuresHash: string | null;
  featuresCount: number;
  limits: Record<string, number | null>;
  limitsHash: string | null;
  computeHash: string | null;
  computeChunks: string[];
  computeMs: number | null;
  sampleF32: number[];
  timedOut?: boolean;
  error?: string;
}

export interface CpuCacheSignal {
  r96: number;
  r256: number;
  r4M: number;
  runs: number;
}

export interface CpuSignal {
  cores: number;
  arch: string;
  hasFma: boolean;
  cache: CpuCacheSignal;
}

export interface AudioSignal {
  sampleRate: number;
  maxChannels: number;
  noiseDetected: boolean;
  noiseReason?: string;
  blocked: boolean;
  timedOut?: boolean;
  error?: string;
}

export interface FontsSignal {
  supported: boolean;
  fonts: string[];
  count: number;
  hash: string | null;
  error?: string;
}

export interface EnvSignal {
  screen: [number, number, number, number, number, string, string, string, string];
  tz: string;
  tzOff: number;
  rawLangs: string[];
  baseLangs: string[];
  uaClass: string;
}

export interface ScanSignals {
  traps: TrapsSignal;
  net: NetworkSignal;
  stun: WebRTCSignal;
  worker: WorkerSignal;
  webgl: WebGLSignal;
  webgpu: WebGPUSignal;
  cpu: CpuSignal;
  media: string;
  audio: AudioSignal;
  fonts: FontsSignal;
  env: EnvSignal;
}

export interface ScanResult {
  siliconId: string;
  hardwareId: string;
  fuzzyIpId: string;
  /** @deprecated Legacy 64-bit combined SimHash kept for v1.1.0 compatibility; prefer `hwSimHash`. */
  simHash: string;
  /** 128-bit hardware-only LSH SimHash (32-char lowercase hex). */
  hwSimHash: string;
  /** Indexed LSH bands (default 8×16-bit bands) for O(1) candidate lookup. */
  hwBands: string[];
  token: string;
  tampered: boolean;
  elapsedMs: number;
  flags: AuditFlag[];
  payload: FingerprintPayload;
  signals: ScanSignals;
}

export interface FuzzyIpSimilarityResult {
  score: number;
  rawSimilarity: number;
  exactIp: boolean;
  penalty: number;
  matchType:
    | 'none'
    | 'ipv6_64'
    | 'exact_ip'
    | 'exact_ip_shared_exit'
    | 'subnet_overlap'
    | 'different_network';
}

export interface ComparisonResult {
  hardware: {
    score: number;
    verdict: 'same_device' | 'likely_same_noised' | 'different';
    exactSilicon: boolean;
    gpuSiliconMatch: boolean;
    exactHardwareCore: boolean;
    clockDiffMs: number | null;
  };
  link: {
    score: number;
    verdict: 'linked' | 'partial' | 'unlinked';
    hotspotBoost: boolean;
    timeDeltaSec: number;
    sameTimezoneOffset: boolean;
    languageOverlap: number;
    languageJaccard: number;
    rareSharedLanguages: string[];
    ipSimilarity: FuzzyIpSimilarityResult;
    fuzzyIpHamming: number;
  };
  simHashHamming: number;
  hwSimHashHamming: number | null;
  hwSimHashBits: 0 | 64 | 128;
  signals: {
    ip: number;
    network: number;
    clock: number;
    languages: number;
    silicon: number;
    gpuSilicon: number;
    hardwareCore: number;
    media: number;
    hwSimHash: number;
    webgl: number;
  };
}

export type ComparableInput = ScanResult | FingerprintPayload | string;

export interface GlanceInstance {
  scan(overrides?: GlanceOptions): Promise<ScanResult>;
  compare(
    local: ComparableInput,
    remote: ComparableInput,
    overrides?: CompareOptions
  ): ComparisonResult;
  encode(payload: FingerprintPayload): string;
  decode(token: string): FingerprintPayload;
}

export function createGlance(options?: GlanceOptions): GlanceInstance;
export function scan(options?: GlanceOptions): Promise<ScanResult>;
export function compare(
  local: ComparableInput,
  remote: ComparableInput,
  options?: CompareOptions
): ComparisonResult;
export function encodeToken(payload: FingerprintPayload, prefix?: string): string;
export function decodeToken(token: string, expectedPrefix?: string): FingerprintPayload;
export function sha256Hex(input: string | Uint8Array): string;
export function computeSimHash64(tokens: Array<[string, number]>): string;
export function computeSimHash128(tokens: Array<[string, number]>): string;
export function hammingHex(a: string, b: string): number;
export function hammingHex64(a: string, b: string): number;
export function simHashBands(hex: string, bandCount?: number): string[];
export function buildIpShingles(profile: Partial<FingerprintPayload>): Array<[string, number]>;
export function fuzzyIpSimilarity(
  a: Partial<FingerprintPayload>,
  b: Partial<FingerprintPayload>,
  options?: { cgnatPenalty?: number }
): FuzzyIpSimilarityResult;

declare const GlanceFP: {
  createGlance: typeof createGlance;
  scan: typeof scan;
  compare: typeof compare;
  encodeToken: typeof encodeToken;
  decodeToken: typeof decodeToken;
  sha256Hex: typeof sha256Hex;
  computeSimHash64: typeof computeSimHash64;
  computeSimHash128: typeof computeSimHash128;
  hammingHex: typeof hammingHex;
  hammingHex64: typeof hammingHex64;
  simHashBands: typeof simHashBands;
  buildIpShingles: typeof buildIpShingles;
  fuzzyIpSimilarity: typeof fuzzyIpSimilarity;
};

export default GlanceFP;

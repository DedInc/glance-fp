import GlanceFP, {
  createGlance,
  scan,
  compare,
  encodeToken,
  decodeToken,
  sha256Hex,
  computeSimHash64,
  computeSimHash128,
  hammingHex,
  hammingHex64,
  simHashBands,
  fuzzyIpSimilarity,
  buildIpShingles,
  type GlanceOptions,
  type ScanResult,
  type ComparisonResult,
  type FontsSignal,
} from '../dist/index.js';

const opts: GlanceOptions = {
  network: { timeout: 1500, endpoints: { ipv4: 'https://api.ipify.org?format=json' } },
  webrtc: false,
  webgl: true,
  fonts: true,
  lsh: { bands: 8 },
  cacheBenchmark: false,
};

const glance = createGlance(opts);

async function checkTypes(): Promise<void> {
  const a: ScanResult = await scan(opts);
  const b: ScanResult = await glance.scan({ webgl: false, fonts: false });
  const cmp: ComparisonResult = compare(a, b.token);
  const cmp2: ComparisonResult = glance.compare(a.payload, decodeToken(encodeToken(b.payload)));
  const digest: string = sha256Hex('abc');
  const sim: string = computeSimHash64([['a', 1]]);
  const sim128: string = computeSimHash128([['glp:MAX_TEXTURE_SIZE:16384', 1.5]]);
  const dist64: number = hammingHex64(sim, sim);
  const dist128: number = hammingHex(sim128, sim128);
  const bands: string[] = simHashBands(sim128, 8);
  const shingles = buildIpShingles(a.payload);
  const ipSim = fuzzyIpSimilarity(a.payload, b.payload);
  const cacheRuns: number = a.signals.cpu.cache.runs;
  const uaClass: string = a.signals.env.uaClass;
  const mismatches: string[] = a.signals.worker.mismatches;
  const webgpuVendor: string = a.signals.webgpu.vendor;
  const webgpuChunks: string[] = a.signals.webgpu.computeChunks;
  const webglPrecision = a.signals.webgl.precision;
  const fonts: FontsSignal = a.signals.fonts;
  const hwSimHash: string = a.hwSimHash;
  const hwBands: string[] = a.hwBands;
  const wgc: string | undefined = a.payload.wgc;
  const hsh: string | undefined = a.payload.hsh;
  const fnt: string | undefined = a.payload.fnt;
  const gpuSiliconMatch: boolean = cmp.hardware.gpuSiliconMatch;
  const hwSimHashHamming: number | null = cmp.hwSimHashHamming;
  const hwSimHashBits: 0 | 64 | 128 = cmp.hwSimHashBits;
  const hwSimHashSignal: number = cmp.signals.hwSimHash;
  void [
    GlanceFP,
    cmp,
    cmp2,
    digest,
    dist64,
    dist128,
    bands,
    shingles,
    ipSim,
    cacheRuns,
    uaClass,
    mismatches,
    webgpuVendor,
    webgpuChunks,
    webglPrecision,
    fonts,
    hwSimHash,
    hwBands,
    wgc,
    hsh,
    fnt,
    gpuSiliconMatch,
    hwSimHashHamming,
    hwSimHashBits,
    hwSimHashSignal,
  ];
}

void checkTypes;

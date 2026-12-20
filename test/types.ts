import GlanceFP, {
  createGlance,
  scan,
  compare,
  encodeToken,
  decodeToken,
  sha256Hex,
  computeSimHash64,
  hammingHex64,
  fuzzyIpSimilarity,
  buildIpShingles,
  type GlanceOptions,
  type ScanResult,
  type ComparisonResult,
} from '../dist/index.js';

const opts: GlanceOptions = {
  network: { timeout: 1500, endpoints: { ipv4: 'https://api.ipify.org?format=json' } },
  webrtc: false,
  webgl: true,
  cacheBenchmark: false,
};

const glance = createGlance(opts);

async function checkTypes(): Promise<void> {
  const a: ScanResult = await scan(opts);
  const b: ScanResult = await glance.scan({ webgl: false });
  const cmp: ComparisonResult = compare(a, b.token);
  const cmp2: ComparisonResult = glance.compare(a.payload, decodeToken(encodeToken(b.payload)));
  const digest: string = sha256Hex('abc');
  const sim: string = computeSimHash64([['a', 1]]);
  const dist: number = hammingHex64(sim, sim);
  const shingles = buildIpShingles(a.payload);
  const ipSim = fuzzyIpSimilarity(a.payload, b.payload);
  const cacheRuns: number = a.signals.cpu.cache.runs;
  const uaClass: string = a.signals.env.uaClass;
  const mismatches: string[] = a.signals.worker.mismatches;
  const webgpuVendor: string = a.signals.webgpu.vendor;
  const wgc: string | undefined = a.payload.wgc;
  const gpuSiliconMatch: boolean = cmp.hardware.gpuSiliconMatch;
  void [
    GlanceFP,
    cmp,
    cmp2,
    digest,
    dist,
    shingles,
    ipSim,
    cacheRuns,
    uaClass,
    mismatches,
    webgpuVendor,
    wgc,
    gpuSiliconMatch,
  ];
}

void checkTypes;

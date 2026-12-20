import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
  createGlance,
  compare,
  encodeToken,
  decodeToken,
  sha256Hex,
  computeSimHash64,
  hammingHex64,
  fuzzyIpSimilarity,
} from '../src/index.js';
import { resolveConfig } from '../src/config.js';
import { evaluateFlags } from '../src/audit.js';
import { toBase64Url, fromBase64Url, sliceHash } from '../src/crypto.js';
import { normalizeGeo, probeNetwork } from '../src/probes/network.js';
import { minifyJs } from '../scripts/build.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function makePayload(overrides = {}) {
  return {
    v: 4,
    ts: 1700000000000,
    sil: 'SIL-AAAA1111-BBBB2222',
    hwc: 'HWC-CCCC3333',
    fip: 'FIP-0123456789ABCDEF',
    sim: '0123456789abcdef',
    glp: '11223344',
    glpr: '55667788',
    gls: 'aabbccdd:eeff0011',
    isa: 'x86-64/1',
    cores: 8,
    cac: [1.1, 4.5],
    mc: '333333333333',
    aud: '48000/2',
    scr: [1920, 1080, 1040, 24, 1, 'srgb', 'standard', 'no-pref', 'fine'],
    tz: 'Asia/Almaty',
    tzOff: -300,
    clkOff: 12,
    blng: ['ru', 'en', 'kk'],
    ipv4: '198.51.100.42',
    ipv6: null,
    stunIps: ['198.51.100.42'],
    asn: '9198',
    isp: 'Kazakhtelecom',
    colo: 'ALA',
    city: 'Uralsk',
    mobIp: false,
    vpnIp: false,
    noise: false,
    ua: 'Desktop/Chrome',
    ...overrides,
  };
}

test('crypto: sha256Hex matches standard NIST vectors', () => {
  assert.equal(
    sha256Hex(''),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
  );
  assert.equal(
    sha256Hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );
  assert.equal(sliceHash(sha256Hex('abc'), 'head8'), 'ba7816bf');
  assert.equal(sliceHash(sha256Hex('abc'), 'tail8'), 'f20015ad');
});

test('crypto: SimHash64, hammingHex64, and UTF-8 Base64Url roundtrip', () => {
  const h1 = computeSimHash64([['a', 5], ['b', 5], ['c', 5]]);
  const h2 = computeSimHash64([['a', 5], ['b', 5], ['d', 5]]);
  assert.equal(h1.length, 16);
  assert.equal(hammingHex64(h1, h1), 0);
  const dist = hammingHex64(h1, h2);
  assert.ok(dist > 0 && dist < 64, `Expected 0 < dist < 64, got ${dist}`);

  const unicode = 'Привет, мир! glance-fp';
  assert.equal(fromBase64Url(toBase64Url(unicode)), unicode);
});

test('config: deep merge preserves endpoints and custom endpoints do not leak defaults', () => {
  const base = resolveConfig({
    network: {
      timeout: 1000,
      endpoints: { geoPrimary: 'https://my.api/geo' },
    },
  });

  assert.equal(base.network.endpoints.geoPrimary, 'https://my.api/geo');
  assert.equal(base.network.endpoints.ipv4, null);
  assert.equal(base.network.endpoints.ipv64, null);
  assert.equal(base.network.endpoints.geoFallback, null);
  assert.equal(base.network.endpoints.cloudflareTrace, null);

  const merged = resolveConfig({ network: { timeout: 2000 } }, base);
  assert.equal(merged.network.timeout, 2000);
  assert.equal(merged.network.endpoints.geoPrimary, 'https://my.api/geo');
  assert.equal(merged.network.endpoints.ipv64, null);
});

test('token: strict GFP1 prefix validation and custom prefix support', () => {
  const payload = makePayload();
  const gfpToken = encodeToken(payload);
  assert.ok(gfpToken.startsWith('GFP1.'));
  assert.deepEqual(decodeToken(gfpToken), payload);

  // Unknown or legacy prefixes must be rejected by default
  const customToken = encodeToken(payload, 'APP2');
  assert.throws(() => decodeToken(customToken), /Unsupported token prefix/);
  assert.deepEqual(decodeToken(customToken, 'APP2'), payload);

  const customInstance = createGlance({ tokenPrefix: 'APP2' });
  assert.deepEqual(customInstance.decode(customInstance.encode(payload)), payload);

  assert.throws(() => decodeToken('INVALID'), /missing prefix/);
  assert.throws(() => decodeToken('GFP1.!!!not-json!!!'), /Corrupted token/);
});

test('network: normalizeGeo and transformGeo handle flat JSON, ipwho.is, freeipapi, and custom schemas', async () => {
  // Flat custom backend JSON
  const flat = normalizeGeo({
    ip: '198.51.100.10',
    asn: 'AS48503',
    isp: 'Tele2',
    city: 'Almaty',
    country: 'KZ',
    mobile: true,
    proxy: false,
  });
  assert.deepEqual(flat, {
    ip: '198.51.100.10',
    asn: '48503',
    isp: 'Tele2',
    city: 'Almaty',
    country: 'KZ',
    isMobile: true,
    isProxy: false,
    source: 'custom',
  });

  // ipwho.is shape
  const ipwho = normalizeGeo({
    success: true,
    ip: '198.51.100.20',
    country_code: 'KZ',
    city: 'Uralsk',
    connection: { asn: 9198, isp: 'Kazakhtelecom' },
    security: { mobile: false, vpn: true },
  }, 'ipwho.is');
  assert.equal(ipwho.asn, '9198');
  assert.equal(ipwho.isProxy, true);
  assert.equal(ipwho.source, 'ipwho.is');

  // freeipapi shape
  const freeip = normalizeGeo({
    ipAddress: '198.51.100.30',
    asn: 13335,
    asnOrganization: 'Cloudflare',
    cityName: 'Frankfurt',
    countryCode: 'DE',
    isProxy: true,
  }, 'freeipapi');
  assert.equal(freeip.ip, '198.51.100.30');
  assert.equal(freeip.isp, 'Cloudflare');
  assert.equal(freeip.city, 'Frankfurt');

  // Failed response returns null
  assert.equal(normalizeGeo({ success: false, message: 'invalid' }), null);

  // End-to-end probeNetwork with mocked fetch + transformGeo
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => ({
    ok: true,
    json: async () => ({
      client_ip: '203.0.113.55',
      meta: { asn: 48503, city: 'Almaty', cellular: true },
    }),
  });
  try {
    const cfg = resolveConfig({
      network: {
        endpoints: { geoPrimary: 'https://custom.example/geo' },
        transformGeo: (raw) => ({
          ip: raw.client_ip,
          asn: raw.meta.asn,
          city: raw.meta.city,
          isMobile: raw.meta.cellular,
        }),
      },
    });
    const res = await probeNetwork(cfg.network);
    assert.equal(res.ipv4, '203.0.113.55');
    assert.equal(res.asn, '48503');
    assert.equal(res.city, 'Almaty');
    assert.equal(res.isMobile, true);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('fuzzyIpSimilarity: exact IP, subnet overlap, IPv6 /64, and CGNAT penalty', () => {
  const a = makePayload();
  const resExact = fuzzyIpSimilarity(a, makePayload());
  assert.equal(resExact.exactIp, true);
  assert.equal(resExact.score, 1);
  assert.equal(resExact.matchType, 'exact_ip');

  const resCgnat = fuzzyIpSimilarity(a, makePayload({ mobIp: true }));
  assert.equal(resCgnat.exactIp, true);
  assert.equal(resCgnat.penalty, 0.55);
  assert.equal(resCgnat.score, 0.55);

  const resSubnet = fuzzyIpSimilarity(a, makePayload({ ipv4: '198.51.100.99', stunIps: [] }));
  assert.equal(resSubnet.exactIp, false);
  assert.ok(resSubnet.rawSimilarity > 0.35 && resSubnet.rawSimilarity < 0.7);
  assert.equal(resSubnet.matchType, 'subnet_overlap');

  const v6a = makePayload({ ipv6: '2001:db8:abcd:0012::1' });
  const v6b = makePayload({ ipv6: '2001:db8:abcd:0012::99', ipv4: '203.0.113.1' });
  assert.equal(fuzzyIpSimilarity(v6a, v6b).matchType, 'ipv6_64');
});

test('compare: same hardware, noised fallback, subset language overlap, and single-en hotspot guard', () => {
  const pc = makePayload({ blng: ['ru', 'en', 'kk', 'zh'] });
  const pcSame = makePayload({ blng: ['ru', 'en', 'kk', 'zh'] });
  const exact = compare(pc, pcSame);
  assert.equal(exact.hardware.score, 100);
  assert.equal(exact.hardware.verdict, 'same_device');
  assert.equal(exact.link.score, 100);

  const noised = makePayload({ sil: 'SIL-NOISED-0000', gls: 'NOISED' });
  const cmpNoised = compare(pc, noised);
  assert.equal(cmpNoised.hardware.verdict, 'likely_same_noised');
  assert.ok(cmpNoised.hardware.score >= 60);

  const phone = makePayload({
    sil: 'SIL-PHONE111-PHONE222',
    hwc: 'HWC-PHONE333',
    mc: '333033300000',
    glp: '99887766',
    gls: '11111111:22222222',
    isa: 'ARM/1',
    mobIp: true,
    ts: pc.ts + 45000,
    blng: ['ru', 'en'],
  });
  const cmpHotspot = compare(pc, phone);
  assert.equal(cmpHotspot.hardware.verdict, 'different');
  assert.equal(cmpHotspot.link.hotspotBoost, true);
  assert.equal(cmpHotspot.link.verdict, 'linked');
  assert.ok(cmpHotspot.link.score >= 72);

  const singleEnStranger = makePayload({
    sil: 'SIL-STRANGER-1111',
    hwc: 'HWC-STRANGER-2222',
    mc: '333033300000',
    glp: '99887766',
    gls: '11111111:22222222',
    isa: 'ARM/1',
    mobIp: true,
    ts: pc.ts + 30000,
    blng: ['en'],
  });
  const cmpSingleEn = compare(pc, singleEnStranger);
  assert.equal(cmpSingleEn.link.hotspotBoost, false);
  assert.notEqual(cmpSingleEn.link.verdict, 'linked');

  const hardSpoof = makePayload({
    sil: 'SIL-OTHER111-OTHER222',
    hwc: 'HWC-OTHER333',
    ipv4: '203.0.113.77',
    stunIps: [],
    asn: '13335',
    city: 'Frankfurt',
    tzOff: -60,
    blng: ['en'],
    ts: pc.ts + 500000,
  });
  const cmpHard = compare(pc, hardSpoof);
  assert.equal(cmpHard.link.verdict, 'unlinked');
  assert.ok(cmpHard.link.score < 48);

  assert.equal(compare(encodeToken(pc), encodeToken(pcSame)).hardware.score, 100);
});

test('audit: detects noise, hooks, worker leaks, STUN leaks, and GPU string lies', () => {
  const flags = evaluateFlags({
    traps: { c2dNoise: true, c2dBlocked: false, c2dSolidDev: 14, glNoise: true, glBlocked: false, glSemiColors: 5, hookTamper: true },
    net: { ipv4: '198.51.100.1', isMobile: true, isProxy: true },
    stun: { blocked: false, srflxIps: ['203.0.113.9'] },
    worker: { supported: true, mismatches: ['cores', 'tz'] },
    webgl: { unmaskedRenderer: 'Intel HD Graphics 400', params: { MAX_TEXTURE_SIZE: 16384 } },
    media: '333333333333',
    audio: { blocked: false, noiseDetected: true },
  });

  const codes = new Set(flags.map((f) => f.code));
  for (const expected of [
    'CANVAS2D_NOISE',
    'WEBGL_NOISE',
    'AUDIO_NOISE',
    'PROTOTYPE_TAMPER',
    'WORKER_MISMATCH',
    'STUN_IP_LEAK',
    'MOBILE_CGNAT',
    'PROXY_OR_VPN',
    'GPU_STRING_SPOOF',
  ]) {
    assert.ok(codes.has(expected), `Missing flag ${expected}`);
  }
});

test('scan & createGlance: webgl:false scores 100 while blocked WebGL scores 93', async () => {
  const glanceDisabledGl = createGlance({ network: false, webrtc: false, webgl: false, cacheBenchmark: false });
  const resDisabled = await glanceDisabledGl.scan();
  assert.equal(resDisabled.payload.gls, 'DISABLED');
  assert.equal(glanceDisabledGl.compare(resDisabled, resDisabled.token).hardware.score, 100);

  const glanceEnabledGl = createGlance({ network: false, webrtc: false, webgl: true, cacheBenchmark: false });
  const resBlocked = await glanceEnabledGl.scan();
  assert.equal(resBlocked.payload.gls, 'BLOCKED');
  assert.equal(glanceEnabledGl.compare(resBlocked, resBlocked.token).hardware.score, 93);
});

test('minifier: distinguishes division after parens/brackets from RegExp literals', () => {
  const sample = `
    function calc(a, b, arr, s) {
      const x = (a + b) / 2;
      const y = arr[0] / 4;
      const re = /foo\\/bar/i;
      return x + y + (re.test(s) ? 1 : 0);
    }
    calc(4, 6, [8], 'FOO/BAR');
  `;
  const minified = minifyJs(sample);
  const result = vm.runInNewContext(minified);
  assert.equal(result, 8);
});

test('dist bundles: ESM, CJS, UMD, minified CDN bundle, and d.ts all work', async () => {
  assert.ok(fs.existsSync(path.join(ROOT, 'dist/index.d.ts')), 'dist/index.d.ts must exist');

  const esm = await import(pathToFileURL(path.join(ROOT, 'dist/glance-fp.esm.js')).href);
  const esmRes = await esm.scan({ network: false, webrtc: false, webgl: false, cacheBenchmark: false });
  assert.ok(esmRes.token.startsWith('GFP1.'));

  const require = createRequire(import.meta.url);
  const cjs = require(path.join(ROOT, 'dist/glance-fp.cjs'));
  assert.equal(cjs.compare(esmRes.token, esmRes.token).hardware.score, 100);

  const minCode = fs.readFileSync(path.join(ROOT, 'dist/glance-fp.min.js'), 'utf8');
  const sandbox = {
    TextEncoder, TextDecoder, Uint8Array, Uint32Array, Int32Array, Float32Array, DataView,
    Date, Math, JSON, Set, Map, Promise, Error, Object, Array, Number, String, Boolean,
    RegExp, Buffer, setTimeout, clearTimeout, performance,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(minCode, sandbox);

  assert.ok(sandbox.GlanceFP, 'GlanceFP global must be exposed');
  const minRes = await sandbox.GlanceFP.scan({ network: false, webrtc: false, webgl: false, cacheBenchmark: false });
  assert.equal(sandbox.GlanceFP.compare(minRes, minRes.token).hardware.score, 100);
});

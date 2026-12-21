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
  computeSimHash128,
  hammingHex,
  hammingHex64,
  simHashBands,
  fuzzyIpSimilarity,
} from '../src/index.js';
import { resolveConfig } from '../src/config.js';
import { evaluateFlags, hasTamperFlag } from '../src/audit.js';
import { buildIpShingles, expandIpv6 } from '../src/fuzzy-ip.js';
import { toBase64Url, fromBase64Url, sliceHash } from '../src/crypto.js';
import { normalizeGeo, probeNetwork } from '../src/probes/network.js';
import { probeEnv } from '../src/probes/env.js';
import { probeAudio } from '../src/probes/audio.js';
import { probeFonts } from '../src/probes/fonts.js';
import { quantizeComputeChunks } from '../src/probes/webgpu.js';
import { buildHwSimTokens } from '../src/scanner.js';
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

function makeCleanAuditInput({ renderer = '', webgpu = { supported: false } } = {}) {
  return {
    traps: {
      c2dNoise: false,
      c2dBlocked: false,
      rectsNoise: false,
      rectsGridErr: 0,
      glNoise: false,
      glBlocked: false,
      hookTamper: false,
    },
    net: { ipv4: null, ipv6: null, isMobile: false, isProxy: false },
    stun: { blocked: false, srflxIps: [] },
    worker: { supported: true, mismatches: [] },
    webgl: { unmaskedRenderer: renderer, params: {} },
    media: '333233323332',
    audio: { blocked: false, noiseDetected: false },
    webgpu,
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

test('fuzzyIpSimilarity: exact IP, subnet overlap, IPv6 /64 expansion, and CGNAT penalty', () => {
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

  // Compressed IPv6 zero expansion & canonical shingles (never double '::')
  assert.deepEqual(expandIpv6('2001:db8::1'), ['2001', '0db8', '0000', '0000', '0000', '0000', '0000', '0001']);
  const shingles = buildIpShingles({ ipv6: '2001:db8::1' });
  const v6Shingle = shingles.find(([k]) => k.startsWith('v6_64:'));
  assert.equal(v6Shingle[0], 'v6_64:2001:0db8:0000:0000::/64');
  assert.ok(!v6Shingle[0].includes('::1::'));

  const v6a = makePayload({ ipv6: '2001:db8::1' });
  const v6b = makePayload({ ipv6: '2001:0db8:0000:0000::2', ipv4: '203.0.113.1' });
  const v6Match = fuzzyIpSimilarity(v6a, v6b);
  assert.equal(v6Match.matchType, 'ipv6_64');
  assert.equal(v6Match.score, 1);
  assert.equal(v6Match.penalty, 1);

  // IPv6 /64 must respect CGNAT / VPN damping penalty
  const v6Mob = fuzzyIpSimilarity(v6a, makePayload({ ipv6: '2001:db8::9', ipv4: '203.0.113.1', mobIp: true }));
  assert.equal(v6Mob.matchType, 'ipv6_64');
  assert.equal(v6Mob.penalty, 0.55);
  assert.equal(v6Mob.score, 0.55);
});

test('compare: matching WGC confirms GPU silicon and raises exact-IP link score', () => {
  const wgc = '0e4685e9:362821be:2e93e3be';
  const local = makePayload({
    wgc,
    ts: 1700000000000,
    blng: ['ru'],
  });
  const remote = makePayload({
    wgc,
    sil: 'SIL-DIFFERENT-12345678',
    ts: 1700006000000,
    tzOff: 60,
    blng: ['fr'],
  });

  const cmp = compare(local, remote);
  assert.equal(cmp.hardware.exactSilicon, false);
  assert.equal(cmp.hardware.gpuSiliconMatch, true);
  assert.equal(cmp.hardware.verdict, 'same_device');
  assert.equal(cmp.link.ipSimilarity.exactIp, true);
  assert.equal(cmp.link.score, 100);
});

test('compare: ignores only a one-sided complete HEVC drop', () => {
  const chrome = makePayload({ mc: '333233323332' });
  const hevcUnavailable = makePayload({ mc: '303230320302' });
  const partialHevc = makePayload({ mc: '303233323332' });

  assert.equal(compare(chrome, hevcUnavailable).signals.media, 1);
  assert.equal(compare(chrome, partialHevc).signals.media, 0.917);
});

test('compare: WebGL block caps hardware match at 88% when compared with clean WebGL', () => {
  const wgc = '0e4685e9:362821be:2e93e3be';
  const chrome = makePayload({ wgc });
  const blockedWebgl = makePayload({
    wgc,
    sil: 'SIL-DIFFERENT-12345678',
    glp: 'blocked',
    glpv: null,
    glpr: 'blocked',
    gls: 'BLOCKED',
  });

  const cmp = compare(chrome, blockedWebgl);
  assert.equal(cmp.hardware.gpuSiliconMatch, true);
  assert.equal(cmp.hardware.verdict, 'same_device');
  assert.equal(cmp.hardware.score, 88);
});

test('compare: same hardware, noised fallback, cross-browser fuzzy codec, low-entropy guard, and hotspot', () => {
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

  // Cross-browser 1-digit media codec difference must stay high (not crater by -60)
  const fx = makePayload({
    sil: 'SIL-DIFF1111-DIFF2222',
    hwc: 'HWC-DIFF3333',
    mc: '333233333333',
    aud: '48000/6',
  });
  const cmpCross = compare(pc, fx);
  assert.ok(cmpCross.hardware.score >= 70, `Expected >= 70 for 1-digit codec diff, got ${cmpCross.hardware.score}`);
  assert.equal(cmpCross.hardware.verdict, 'likely_same_noised');

  // Degenerate all-unavailable profiles must NOT claim 100/100 same_device
  const emptyA = makePayload({ gls: 'DISABLED', glp: 'disabled', mc: 'unsupported', aud: '0/0' });
  const emptyB = makePayload({ gls: 'DISABLED', glp: 'disabled', mc: 'unsupported', aud: '0/0' });
  const cmpEmpty = compare(emptyA, emptyB);
  assert.ok(cmpEmpty.hardware.score <= 40, `Expected <= 40 for empty profiles, got ${cmpEmpty.hardware.score}`);
  assert.equal(cmpEmpty.hardware.verdict, 'different');

  // Mobile CGNAT + mismatched Cloudflare colo clock jitter must not penalize hardware score
  const mobA = makePayload({ mobIp: true, colo: 'AKX', clkOff: 919 });
  const mobB = makePayload({ mobIp: true, colo: 'NQZ', clkOff: 75 });
  const cmpMobClk = compare(mobA, mobB);
  assert.equal(cmpMobClk.hardware.score, 100);
  assert.equal(cmpMobClk.hardware.clockDiffMs, 844);

  // Shared low-entropy hwc alone with mismatched mc & glp must NOT be likely_same_noised
  const diffLaptop = makePayload({
    sil: 'SIL-OTHER-9999',
    hwc: pc.hwc,
    mc: '300000000000',
    glp: 'deadbeef',
    glpr: 'cafebabe',
    gls: '99999999:88888888',
  });
  assert.equal(compare(pc, diffLaptop).hardware.verdict, 'different');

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

  // Rare languages are opt-in (empty by default)
  assert.deepEqual(cmpHotspot.link.rareSharedLanguages, []);
  const cmpRare = compare(pc, phone, { rareLanguages: ['ru'] });
  assert.deepEqual(cmpRare.link.rareSharedLanguages, ['ru']);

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

test('network: MOBILE_ISP_RE word boundaries prevent false positives on Interactive Broadband', async () => {
  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = async () => ({
      ok: true,
      json: async () => ({
        ip: '198.51.100.77',
        isp: 'Interactive Broadband LLC',
      }),
    });
    const cfg = resolveConfig({
      network: { endpoints: { geoPrimary: 'https://custom.example/geo' } },
    });
    const res1 = await probeNetwork(cfg.network);
    assert.equal(res1.isMobile, false);

    globalThis.fetch = async () => ({
      ok: true,
      json: async () => ({
        ip: '198.51.100.78',
        isp: 'Activ Mobile Telecom',
      }),
    });
    const res2 = await probeNetwork(cfg.network);
    assert.equal(res2.isMobile, true);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('network: probeCloudflareTrace stays within network.timeout budget', async () => {
  const origFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async (url, init) => {
    calls++;
    await new Promise((resolve, reject) => {
      const t = setTimeout(resolve, calls === 1 ? 260 : 500);
      init?.signal?.addEventListener('abort', () => {
        clearTimeout(t);
        reject(new Error('ABORTED'));
      });
    });
    return {
      ok: true,
      text: async () => 'ip=198.51.100.1\ncolo=ALA\nloc=KZ\nts=1700000000.0\nwarp=off\n',
    };
  };
  try {
    const start = Date.now();
    const cfg = resolveConfig({
      network: {
        timeout: 350,
        endpoints: { cloudflareTrace: 'https://cf.example/cdn-cgi/trace' },
      },
    });
    const res = await probeNetwork(cfg.network);
    const elapsed = Date.now() - start;
    assert.equal(res.colo, 'ALA');
    // Second ping has <200ms remaining, so it must be skipped rather than exceeding network.timeout
    assert.equal(calls, 1);
    assert.ok(elapsed < 600, `Expected < 600ms, got ${elapsed}ms`);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('env: uaClass accurately distinguishes Safari, Chrome, Firefox, and Mobile', () => {
  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origNav = globalThis.navigator;
  const origScreen = globalThis.screen;
  const setUa = (userAgent) => {
    Object.defineProperty(globalThis, 'window', { value: { devicePixelRatio: 2, matchMedia: () => ({ matches: false }) }, configurable: true });
    Object.defineProperty(globalThis, 'document', { value: {}, configurable: true });
    Object.defineProperty(globalThis, 'navigator', { value: { userAgent, languages: ['en-US'] }, configurable: true });
    Object.defineProperty(globalThis, 'screen', { value: { width: 1440, height: 900, availHeight: 875, colorDepth: 24 }, configurable: true });
  };
  try {
    setUa('Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15');
    assert.equal(probeEnv().uaClass, 'Desktop/Safari');

    setUa('Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1');
    assert.equal(probeEnv().uaClass, 'Mobile/Safari');

    setUa('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0');
    assert.equal(probeEnv().uaClass, 'Desktop/Edge');

    setUa('Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0');
    assert.equal(probeEnv().uaClass, 'Desktop/Firefox');
  } finally {
    if (origWindow === undefined) delete globalThis.window;
    else Object.defineProperty(globalThis, 'window', { value: origWindow, configurable: true });
    if (origDoc === undefined) delete globalThis.document;
    else Object.defineProperty(globalThis, 'document', { value: origDoc, configurable: true });
    if (origNav === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, 'navigator', { value: origNav, configurable: true });
    if (origScreen === undefined) delete globalThis.screen;
    else Object.defineProperty(globalThis, 'screen', { value: origScreen, configurable: true });
  }
});

test('audit: detects noise, hooks, worker leaks, IPv4/IPv6 STUN leaks, GPU string lies, and hasTamperFlag', () => {
  const flags = evaluateFlags({
    traps: { c2dNoise: true, c2dBlocked: false, c2dSolidDev: 14, glNoise: true, glBlocked: false, glSemiColors: 5, hookTamper: true },
    net: { ipv4: '198.51.100.1', ipv6: null, isMobile: true, isProxy: true },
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
  assert.equal(hasTamperFlag(flags), true);

  // Worker mismatch alone must mark tampered = true
  const workerOnly = evaluateFlags({
    traps: { c2dNoise: false, c2dBlocked: false, glNoise: false, glBlocked: false, hookTamper: false },
    net: { ipv4: null, ipv6: null, isMobile: false, isProxy: false },
    stun: { blocked: false, srflxIps: [] },
    worker: { supported: true, mismatches: ['cores'] },
    webgl: { unmaskedRenderer: '', params: {} },
    media: '333333333333',
    audio: { blocked: false, noiseDetected: false },
  });
  assert.equal(hasTamperFlag(workerOnly), true);

  // Network-only flags must NOT mark tampered = true
  const netOnly = evaluateFlags({
    traps: { c2dNoise: false, c2dBlocked: false, glNoise: false, glBlocked: false, hookTamper: false },
    net: { ipv4: '198.51.100.1', ipv6: null, isMobile: true, isProxy: true },
    stun: { blocked: false, srflxIps: ['198.51.100.1'] },
    worker: { supported: true, mismatches: [] },
    webgl: { unmaskedRenderer: '', params: {} },
    media: '333333333333',
    audio: { blocked: false, noiseDetected: false },
  });
  assert.equal(hasTamperFlag(netOnly), false);

  // Cross-family IPv6 STUN leak when HTTP is IPv4-only
  const v6LeakFlags = evaluateFlags({
    traps: { c2dNoise: false, c2dBlocked: false, glNoise: false, glBlocked: false, hookTamper: false },
    net: { ipv4: '198.51.100.1', ipv6: null, isMobile: false, isProxy: false },
    stun: { blocked: false, srflxIps: ['198.51.100.1', '2001:db8::42'] },
    worker: { supported: true, mismatches: [] },
    webgl: { unmaskedRenderer: '', params: {} },
    media: '333333333333',
    audio: { blocked: false, noiseDetected: false },
  });
  assert.ok(v6LeakFlags.some((f) => f.code === 'STUN_IP_LEAK'));
  assert.equal(hasTamperFlag(v6LeakFlags), true);

  // Link-local fe80:: must NOT trigger IPv6 STUN leak
  const linkLocalFlags = evaluateFlags({
    traps: { c2dNoise: false, c2dBlocked: false, glNoise: false, glBlocked: false, hookTamper: false },
    net: { ipv4: '198.51.100.1', ipv6: null, isMobile: false, isProxy: false },
    stun: { blocked: false, srflxIps: ['198.51.100.1', 'fe80::1'] },
    worker: { supported: true, mismatches: [] },
    webgl: { unmaskedRenderer: '', params: {} },
    media: '333333333333',
    audio: { blocked: false, noiseDetected: false },
  });
  assert.equal(linkLocalFlags.some((f) => f.code === 'STUN_IP_LEAK'), false);

  // Broadened GPU spoof regex catches legacy GeForce/Radeon strings
  const gpuSpoof = evaluateFlags({
    traps: { c2dNoise: false, c2dBlocked: false, glNoise: false, glBlocked: false, hookTamper: false },
    net: { ipv4: null, ipv6: null, isMobile: false, isProxy: false },
    stun: { blocked: false, srflxIps: [] },
    worker: { supported: true, mismatches: [] },
    webgl: { unmaskedRenderer: 'NVIDIA GeForce GT 610', params: { MAX_TEXTURE_SIZE: 16384 } },
    media: '333333333333',
    audio: { blocked: false, noiseDetected: false },
  });
  assert.ok(gpuSpoof.some((f) => f.code === 'GPU_STRING_SPOOF'));
});

test('audit: rejects NVIDIA and AMD subgroup sizes below 32', () => {
  for (const [vendor, renderer] of [
    ['nvidia', 'NVIDIA GeForce RTX'],
    ['amd', 'AMD Radeon Pro 5500M'],
  ]) {
    const flags = evaluateFlags(
      makeCleanAuditInput({
        renderer,
        webgpu: {
          supported: true,
          vendor,
          architecture: '',
          isFallback: false,
          subgroupMinSize: 16,
          subgroupMaxSize: 16,
        },
      })
    );
    const webgpuFlag = flags.find((flag) => flag.code === 'WEBGPU_SPOOF');
    assert.equal(webgpuFlag?.level, 'error');
    assert.equal(webgpuFlag?.message, `Impossible ${vendor.toUpperCase()} WebGPU subgroup size (16 < 32)`);
    assert.equal(hasTamperFlag(flags), true);
  }
});

test('audit: ignores the WebGPU 4/128 default subgroup bounds', () => {
  for (const [vendor, renderer] of [
    ['nvidia', 'NVIDIA GeForce RTX'],
    ['amd', 'AMD Radeon RX'],
  ]) {
    const flags = evaluateFlags(
      makeCleanAuditInput({
        renderer,
        webgpu: {
          supported: true,
          vendor,
          architecture: '',
          isFallback: false,
          subgroupMinSize: 4,
          subgroupMaxSize: 128,
        },
      })
    );
    assert.equal(flags.some((flag) => flag.code === 'WEBGPU_SPOOF'), false);
    assert.equal(hasTamperFlag(flags), false);
  }
});

test('audit: permits Intel subgroup size 16', () => {
  const flags = evaluateFlags(
    makeCleanAuditInput({
      renderer: 'Intel UHD Graphics 630',
      webgpu: {
        supported: true,
        vendor: 'intel',
        architecture: 'gen-9',
        isFallback: false,
        subgroupMinSize: 16,
        subgroupMaxSize: 16,
      },
    })
  );
  assert.equal(flags.some((flag) => flag.code === 'WEBGPU_SPOOF'), false);
  assert.equal(hasTamperFlag(flags), false);
});

test('audit: flags ClientRects noise and WebGL/WebGPU vendor mismatch', () => {
  const clean = makeCleanAuditInput();
  const rectFlags = evaluateFlags({
    ...clean,
    traps: { ...clean.traps, rectsNoise: true, rectsGridErr: 0.083 },
  });
  const rectFlag = rectFlags.find((flag) => flag.code === 'CLIENT_RECTS_NOISE');
  assert.equal(rectFlag?.level, 'warning');
  assert.match(rectFlag?.message || '', /0\.083/);
  assert.equal(hasTamperFlag(rectFlags), true);

  const vendorFlags = evaluateFlags(
    makeCleanAuditInput({
      renderer: 'NVIDIA GeForce RTX',
      webgpu: {
        supported: true,
        vendor: 'intel',
        architecture: 'gen-9',
        isFallback: false,
        subgroupMinSize: 16,
        subgroupMaxSize: 16,
      },
    })
  );
  const vendorFlag = vendorFlags.find((flag) => flag.code === 'WEBGPU_SPOOF');
  assert.equal(vendorFlag?.level, 'error');
  assert.match(vendorFlag?.message || '', /WebGPU vendor \(intel\) contradicts WebGL vendor \(nvidia\)/);
  assert.equal(hasTamperFlag(vendorFlags), true);
});

test('scan & createGlance: cacheBenchmark defaults off and unavailable Node profiles are low-entropy', async () => {
  const glanceDisabledGl = createGlance({ network: false, webrtc: false, webgl: false });
  const resDisabled = await glanceDisabledGl.scan();
  assert.equal(resDisabled.payload.gls, 'DISABLED');
  assert.equal(resDisabled.fuzzyIpId, 'FIP-OFFLINE');
  assert.equal(resDisabled.signals.cpu.cache.runs, 0);
  const cmpDisabled = glanceDisabledGl.compare(resDisabled, resDisabled.token);
  assert.ok(cmpDisabled.hardware.score <= 40);
  assert.equal(cmpDisabled.hardware.verdict, 'different');

  const glanceEnabledGl = createGlance({ network: false, webrtc: false, webgl: true });
  const resBlocked = await glanceEnabledGl.scan();
  assert.equal(resBlocked.payload.gls, 'BLOCKED');
  const cmpBlocked = glanceEnabledGl.compare(resBlocked, resBlocked.token);
  assert.ok(cmpBlocked.hardware.score <= 40);
  assert.equal(cmpBlocked.hardware.verdict, 'different');
});

test('compare: fuzzy WebGL params (glpv) keeps 13/14 match near 99% when MAX_SAMPLES is spoofed', () => {
  const chrome = makePayload({
    glp: 'd5cc9da0',
    glpv: [16384, 16384, 16384, 16, 16, 32, [32767, 32767], [1, 1024], 16, 2048, 2048, 200704, 16384, 4096],
    glpr: '9ce1cce7',
    gls: 'fb67057a:03c19050',
    mobIp: true,
    colo: 'NQZ',
    clkOff: 943,
  });
  const cloak = makePayload({
    glp: 'f88193b0',
    glpv: [16384, 16384, 16384, 16, 16, 32, [32767, 32767], [1, 1024], 8, 2048, 2048, 200704, 16384, 4096],
    glpr: '9ce1cce7',
    gls: 'fb67057a:03c19050',
    mobIp: true,
    colo: 'AKX',
    clkOff: 170,
  });
  const cmp = compare(chrome, cloak);
  assert.equal(cmp.hardware.verdict, 'same_device');
  assert.ok(cmp.hardware.score >= 95, `Expected >= 95 for 13/14 WebGL params + exact SIL/shaders, got ${cmp.hardware.score}`);
});

test('network: hedged geo fallback avoids waiting for slow primary timeout', async () => {
  const origFetch = globalThis.fetch;
  const called = [];
  globalThis.fetch = async (url, init) => {
    called.push(url);
    if (url.includes('primary')) {
      await new Promise((resolve, reject) => {
        const t = setTimeout(resolve, 1500);
        init?.signal?.addEventListener('abort', () => {
          clearTimeout(t);
          reject(new Error('ABORTED'));
        });
      });
      return { ok: true, json: async () => ({ ip: '198.51.100.1', city: 'SlowCity' }) };
    }
    return { ok: true, json: async () => ({ ip: '198.51.100.2', city: 'FastCity', source: 'freeipapi' }) };
  };
  try {
    const start = Date.now();
    const cfg = resolveConfig({
      network: {
        timeout: 1600,
        endpoints: {
          geoPrimary: 'https://primary.example/geo',
          geoFallback: 'https://fallback.example/geo',
        },
      },
    });
    const res = await probeNetwork(cfg.network);
    const elapsed = Date.now() - start;
    assert.equal(res.city, 'FastCity');
    assert.equal(called.length, 2);
    assert.ok(elapsed < 1000, `Expected hedged fallback < 1000ms, got ${elapsed}ms`);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('network: healthy fast primary geo skips fallback request', async () => {
  const origFetch = globalThis.fetch;
  const called = [];
  globalThis.fetch = async (url) => {
    called.push(url);
    return { ok: true, json: async () => ({ ip: '198.51.100.1', city: 'FastPrimary' }) };
  };
  try {
    const cfg = resolveConfig({
      network: {
        timeout: 1500,
        endpoints: {
          geoPrimary: 'https://primary.example/geo',
          geoFallback: 'https://fallback.example/geo',
        },
      },
    });
    const res = await probeNetwork(cfg.network);
    assert.equal(res.city, 'FastPrimary');
    assert.deepEqual(called, ['https://primary.example/geo']);
  } finally {
    globalThis.fetch = origFetch;
  }
});

test('audio: detects oscillator/compressor silence noise and surfaces noiseReason in audit', async () => {
  const origWindow = globalThis.window;
  const origDoc = globalThis.document;
  const origAudioBuffer = globalThis.AudioBuffer;

  let renderCount = 0;
  function FakeAudioBuffer(len) {
    const data = new Float32Array(len);
    this.length = len;
    this.getChannelData = () => data;
    this.copyFromChannel = (dst) => dst.set(data);
  }
  function FakeOAC(_ch, len) {
    let usedOsc = false;
    let usedComp = false;
    let srcBuf = null;
    this.currentTime = 0;
    this.destination = {};
    this.createBuffer = (_c, l) => new FakeAudioBuffer(l);
    this.createBufferSource = () => ({
      set buffer(b) { srcBuf = b; },
      connect() {},
      start() {},
    });
    this.createOscillator = () => {
      usedOsc = true;
      return { type: 'sine', frequency: { setValueAtTime() {} }, connect() {}, start() {} };
    };
    this.createDynamicsCompressor = () => {
      usedComp = true;
      return {
        threshold: { setValueAtTime() {} },
        knee: { setValueAtTime() {} },
        ratio: { setValueAtTime() {} },
        attack: { setValueAtTime() {} },
        release: { setValueAtTime() {} },
        connect() {},
      };
    };
    this.startRendering = async () => {
      renderCount++;
      const out = new FakeAudioBuffer(len);
      const arr = out.getChannelData(0);
      if (srcBuf && !usedComp) {
        arr.set(srcBuf.getChannelData(0)); // Clean constant 0.5 buffer
      } else if (usedComp && !usedOsc) {
        const firstVal = srcBuf ? srcBuf.getChannelData(0)[0] : 0;
        if (firstVal === 0) {
          arr[10] = 0.0001; // Seeded/constant compressor noise on silence
        } else {
          arr.fill(0.11435318);
          arr[3000] = 0.1143532; // Single non-monotonic perturbation (seeded multiplicative noise)
        }
      } else if (usedOsc) {
        arr[5] = renderCount % 2 === 0 ? 0.25 : 0.26; // Non-deterministic oscillator render
      }
      return out;
    };
  }

  try {
    Object.defineProperty(globalThis, 'window', {
      value: { OfflineAudioContext: FakeOAC },
      configurable: true,
    });
    Object.defineProperty(globalThis, 'document', { value: {}, configurable: true });
    Object.defineProperty(globalThis, 'AudioBuffer', { value: FakeAudioBuffer, configurable: true });

    const res = await probeAudio();
    assert.equal(res.noiseDetected, true);
    assert.ok(res.noiseReason.includes('compressor_silence'), `Missing compressor_silence in ${res.noiseReason}`);
    assert.ok(res.noiseReason.includes('compressor_dc_jitter'), `Missing compressor_dc_jitter in ${res.noiseReason}`);
    assert.ok(res.noiseReason.includes('oscillator_drift'), `Missing oscillator_drift in ${res.noiseReason}`);

    const flags = evaluateFlags({
      traps: { c2dNoise: false, c2dBlocked: false, glNoise: false, glBlocked: false, hookTamper: false },
      net: { ipv4: null, ipv6: null, isMobile: false, isProxy: false },
      stun: { blocked: false, srflxIps: [] },
      worker: { supported: true, mismatches: [] },
      webgl: { unmaskedRenderer: '', params: {} },
      media: '333333333333',
      audio: res,
    });
    const audioFlag = flags.find((f) => f.code === 'AUDIO_NOISE');
    assert.ok(audioFlag && audioFlag.message.includes('compressor_silence'));
  } finally {
    if (origWindow === undefined) delete globalThis.window;
    else Object.defineProperty(globalThis, 'window', { value: origWindow, configurable: true });
    if (origDoc === undefined) delete globalThis.document;
    else Object.defineProperty(globalThis, 'document', { value: origDoc, configurable: true });
    if (origAudioBuffer === undefined) delete globalThis.AudioBuffer;
    else Object.defineProperty(globalThis, 'AudioBuffer', { value: origAudioBuffer, configurable: true });
  }
});

test('audio: reports blocked OfflineAudioContext separately from audio noise', async () => {
  const origWindow = globalThis.window;
  const origDoc = globalThis.document;

  class FakeAudioContext {
    constructor() {
      this.sampleRate = 48000;
      this.destination = { maxChannelCount: 2 };
    }

    async close() {}
  }

  try {
    Object.defineProperty(globalThis, 'window', {
      value: { AudioContext: FakeAudioContext },
      configurable: true,
    });
    Object.defineProperty(globalThis, 'document', { value: {}, configurable: true });

    const res = await probeAudio();
    assert.equal(res.blocked, true);
    assert.equal(res.noiseDetected, false);

    const clean = makeCleanAuditInput();
    const flags = evaluateFlags({ ...clean, audio: res });
    assert.ok(flags.some((flag) => flag.code === 'AUDIO_BLOCKED'));
    assert.equal(flags.some((flag) => flag.code === 'AUDIO_NOISE'), false);
  } finally {
    if (origWindow === undefined) delete globalThis.window;
    else Object.defineProperty(globalThis, 'window', { value: origWindow, configurable: true });
    if (origDoc === undefined) delete globalThis.document;
    else Object.defineProperty(globalThis, 'document', { value: origDoc, configurable: true });
  }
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

  const refToken = esm.encodeToken(makePayload());

  const require = createRequire(import.meta.url);
  const cjs = require(path.join(ROOT, 'dist/glance-fp.cjs'));
  assert.equal(cjs.compare(refToken, refToken).hardware.score, 100);
  assert.equal(cjs.compare(esmRes.token, esmRes.token).hardware.verdict, 'different');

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
  assert.ok(minRes.token.startsWith('GFP1.'));
  assert.equal(sandbox.GlanceFP.compare(refToken, refToken).hardware.score, 100);
  assert.equal(sandbox.GlanceFP.compare(minRes, minRes.token).hardware.verdict, 'different');
});

test('crypto: computeSimHash128 determinism, fractional weights, bit balance, and empty guard', () => {
  assert.equal(computeSimHash128([]), '0'.repeat(32));
  assert.equal(computeSimHash128([['a', 0], ['b', -2], ['', 5]]), '0'.repeat(32));

  const tokens = [
    ['glp:MAX_TEXTURE_SIZE:16384', 1.5],
    ['mc:0:>=1', 0.6],
    ['mc:0:>=2', 0.6],
    ['mc:0:>=3', 0.6],
    ['cpu_arch:x86-64', 6],
    ['aud_sr:48000', 4],
  ];
  const h1 = computeSimHash128(tokens);
  const h2 = computeSimHash128([...tokens].reverse());
  assert.equal(h1.length, 32);
  assert.match(h1, /^[0-9a-f]{32}$/);
  assert.equal(h1, h2);

  // Fractional weights must not be truncated to 0
  const fracOnly = computeSimHash128([['font:Inter', 0.25], ['font:Roboto', 0.25]]);
  assert.notEqual(fracOnly, '0'.repeat(32));

  // Bit balance check: popcount of 128-bit hash should stay well away from all-0 / all-1
  const ones = hammingHex(h1, '0'.repeat(32));
  assert.ok(ones >= 32 && ones <= 96, `expected balanced bits, got ${ones}/128`);
});

test('crypto: hammingHex validates hex inputs and simHashBands guarantees O(1) candidate recall', () => {
  // Bug fix: non-hex characters must never return 0
  assert.equal(hammingHex64('zzzzzzzzzzzzzzzz', '0000000000000000'), 64);
  assert.equal(hammingHex('zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz', '0'.repeat(32)), 128);
  assert.equal(hammingHex('a'.repeat(32), 'a'.repeat(16)), 128);

  const base = computeSimHash128([
    ['cpu_arch:arm64', 6],
    ['glp:MAX_TEXTURE_SIZE:16384', 1.5],
    ['aud_sr:48000', 4],
  ]);
  assert.equal(hammingHex(base, base), 0);
  assert.equal(hammingHex(base.toUpperCase(), base), 0);

  const bands = simHashBands(base, 8);
  assert.equal(bands.length, 8);
  assert.equal(bands.map((b) => b.split(':')[1]).join(''), base);
  assert.throws(() => simHashBands(base, 5), RangeError);

  // Flip up to 5 bits in 128-bit hash: pigeonhole principle guarantees >= 3 exact band matches out of 8
  const flipHexBit = (hex, nibbleIndex, bitMask) => {
    const val = parseInt(hex[nibbleIndex], 16) ^ bitMask;
    return hex.slice(0, nibbleIndex) + val.toString(16) + hex.slice(nibbleIndex + 1);
  };
  let mutated = base;
  for (let i = 0; i < 5; i++) mutated = flipHexBit(mutated, i * 4, 1);
  assert.equal(hammingHex(base, mutated), 5);
  const mutatedBands = new Set(simHashBands(mutated, 8));
  const sharedBands = bands.filter((b) => mutatedBands.has(b));
  assert.ok(sharedBands.length >= 3, `expected >=3 shared LSH bands, got ${sharedBands.length}`);
});

test('scanner: hwSimHash is invariant to IP/tz/language changes and resists single-signal avalanche', () => {
  const baseProfile = {
    webgl: {
      supported: true,
      params: {
        MAX_TEXTURE_SIZE: 16384,
        MAX_RENDERBUFFER_SIZE: 16384,
        MAX_CUBE_MAP_TEXTURE_SIZE: 16384,
        MAX_VERTEX_ATTRIBS: 16,
        MAX_TEXTURE_IMAGE_UNITS: 16,
        MAX_COMBINED_TEXTURE_IMAGE_UNITS: 32,
        MAX_VIEWPORT_DIMS: [16384, 16384],
        ALIASED_POINT_SIZE_RANGE: [1, 1024],
        MAX_SAMPLES: 16,
        MAX_3D_TEXTURE_SIZE: 2048,
        MAX_ARRAY_TEXTURE_LAYERS: 2048,
        MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS: 200704,
        MAX_VERTEX_UNIFORM_COMPONENTS: 16384,
        MAX_FRAGMENT_UNIFORM_COMPONENTS: 16384,
      },
      precision: {
        VERTEX_SHADER: { HIGH_FLOAT: [127, 127, 23], MEDIUM_FLOAT: [127, 127, 23] },
        FRAGMENT_SHADER: { HIGH_FLOAT: [127, 127, 23], MEDIUM_FLOAT: [127, 127, 23] },
      },
      texSlice: '11223344',
      aluSlice: '55667788',
    },
    webgpu: {
      supported: true,
      vendor: 'nvidia',
      architecture: 'ampere',
      isFallback: false,
      subgroupMinSize: 32,
      subgroupMaxSize: 32,
      features: ['depth-clip-control', 'timestamp-query', 'texture-compression-bc'],
      limits: { maxTextureDimension2D: 16384, maxBufferSize: 268435456 },
      computeHash: 'aabbccdd',
      computeChunks: Array.from({ length: 16 }, (_, i) => `000000${i.toString(16).padStart(2, '0')}`),
    },
    media: '333333333333',
    audio: { sampleRate: 48000, maxChannels: 2, noiseDetected: false, blocked: false },
    cpu: { arch: 'x86-64', hasFma: true, cores: 16, cache: { r96: 1.4, r256: 2.1, r4M: 5.2, runs: 3 } },
    env: {
      screen: [2560, 1440, 1400, 24, 1, 'p3', 'standard', 'no-pref', 'fine'],
      tz: 'Europe/Berlin',
      tzOff: -60,
      baseLangs: ['de', 'en'],
    },
    fonts: { supported: true, fonts: ['Arial', 'Calibri', 'Consolas', 'Inter', 'Segoe UI'], count: 5, hash: 'deadbeef' },
    traps: { glBlocked: false, glNoise: false, c2dNoise: false, c2dBlocked: false },
    flags: [],
  };

  const hashA = computeSimHash128(buildHwSimTokens(baseProfile));

  // Change timezone, languages, and simulate different network: hwSimHash must be 100% identical
  const vpnProfile = {
    ...baseProfile,
    env: { ...baseProfile.env, tz: 'America/New_York', tzOff: 300, baseLangs: ['es', 'fr'] },
  };
  const hashVpn = computeSimHash128(buildHwSimTokens(vpnProfile));
  assert.equal(hammingHex(hashA, hashVpn), 0);

  // Spoof 1 of 14 WebGL params (MAX_SAMPLES: 16 -> 8): minimal Hamming shift
  const spoofedGl = {
    ...baseProfile,
    webgl: { ...baseProfile.webgl, params: { ...baseProfile.webgl.params, MAX_SAMPLES: 8 } },
  };
  const dGl = hammingHex(hashA, computeSimHash128(buildHwSimTokens(spoofedGl)));
  assert.ok(dGl < 12, `expected tiny Hamming diff on 1/14 WebGL param spoof, got ${dGl}/128`);

  // Media thermometer: 3 -> 2 on 1 codec preserves 2/3 of that codec's tokens
  const tokensBase = new Set(buildHwSimTokens(baseProfile).map(([t]) => t));
  const tokensMedia = new Set(buildHwSimTokens({ ...baseProfile, media: '233333333333' }).map(([t]) => t));
  assert.ok(tokensBase.has('mc:0:>=1') && tokensMedia.has('mc:0:>=1'));
  assert.ok(tokensBase.has('mc:0:>=2') && tokensMedia.has('mc:0:>=2'));
  assert.ok(tokensBase.has('mc:0:>=3') && !tokensMedia.has('mc:0:>=3'));
  const dMedia = hammingHex(hashA, computeSimHash128(buildHwSimTokens({ ...baseProfile, media: '233333333333' })));
  assert.ok(dMedia < 10, `expected tiny Hamming diff on 1 codec 3->2 drop, got ${dMedia}/128`);

  // Noise guards: c2dNoise drops font tokens, glNoise drops gl_tex/gl_alu, WEBGPU_SPOOF drops wgpu_*
  const noisyTokens = buildHwSimTokens({
    ...baseProfile,
    traps: { glBlocked: false, glNoise: true, c2dNoise: true, c2dBlocked: false },
    flags: [{ code: 'WEBGPU_SPOOF', level: 'error', message: 'spoof' }],
  }).map(([t]) => t);
  assert.ok(!noisyTokens.some((t) => t.startsWith('font:')));
  assert.ok(!noisyTokens.some((t) => t.startsWith('gl_tex:') || t.startsWith('gl_alu:')));
  assert.ok(!noisyTokens.some((t) => t.startsWith('wgpu_')));
});

test('webgpu: quantizeComputeChunks isolates 1-float drift to 1 of 16 chunks', () => {
  const bufA = new Float32Array(256);
  for (let i = 0; i < 256; i++) bufA[i] = Math.sin(i * 0.13) * 2.5;
  const bufB = new Float32Array(bufA);
  bufB[42] += 0.01; // Perturb 1 float in chunk #2

  const chunksA = quantizeComputeChunks(bufA, 16);
  const chunksB = quantizeComputeChunks(bufB, 16);
  assert.equal(chunksA.length, 16);
  assert.equal(chunksB.length, 16);

  let diffCount = 0;
  for (let i = 0; i < 16; i++) {
    if (chunksA[i] !== chunksB[i]) diffCount++;
  }
  assert.equal(diffCount, 1);

  // Sub-quantization noise (1e-6) is absorbed cleanly by toFixed(4)
  const bufMicro = new Float32Array(bufA);
  bufMicro[42] += 1e-6;
  assert.deepEqual(quantizeComputeChunks(bufMicro, 16), chunksA);
});

test('fonts: probeFonts is SSR/Node-safe and returns empty result without DOM', () => {
  const res = probeFonts();
  assert.equal(res.supported, false);
  assert.deepEqual(res.fonts, []);
  assert.equal(res.count, 0);
  assert.equal(res.hash, null);
});

test('compare: supports 128-bit hwSimHash and falls back cleanly on v1.1.0 tokens', () => {
  const hshA = computeSimHash128([['cpu_arch:x86-64', 6], ['aud_sr:48000', 4]]);
  const pV111A = makePayload({ hsh: hshA });
  const pV111B = makePayload({ hsh: hshA, ipv4: '8.8.8.8', tzOff: 300 });
  const cmp111 = compare(pV111A, pV111B);
  assert.equal(cmp111.hwSimHashBits, 128);
  assert.equal(cmp111.hwSimHashHamming, 0);
  assert.equal(cmp111.signals.hwSimHash, 1);

  // Mixed v1.1.1 + v1.1.0 (no hsh) falls back to 64-bit simHash without throwing
  const pV110 = makePayload();
  const cmpMixed = compare(pV111A, pV110);
  assert.equal(cmpMixed.hwSimHashBits, 64);
  assert.equal(cmpMixed.hwSimHashHamming, 0);
  assert.equal(cmpMixed.hardware.score, 100);
});

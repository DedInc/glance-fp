# glance-fp

[![npm version](https://img.shields.io/npm/v/glance-fp.svg)](https://www.npmjs.com/package/glance-fp)
[![npm downloads](https://img.shields.io/npm/dm/glance-fp.svg)](https://www.npmjs.com/package/glance-fp)
[![bundle size](https://img.shields.io/bundlephobia/minzip/glance-fp.svg)](https://bundlephobia.com/package/glance-fp)
[![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](https://www.npmjs.com/package/glance-fp)
[![TypeScript](https://img.shields.io/badge/types-included-blue.svg)](./src/index.d.ts)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](./LICENSE)

Zero-dependency browser and Node.js library for cross-browser hardware fingerprinting, 128-bit LSH hardware indexing, anti-detect auditing, and fuzzy IP device linking.

[Live Demo](https://glance-fp.vercel.app) · [npm](https://www.npmjs.com/package/glance-fp) · [GitHub](https://github.com/DedInc/glance-fp) · [Issues](https://github.com/DedInc/glance-fp/issues) · [jsDelivr](https://www.jsdelivr.com/package/npm/glance-fp) · [unpkg](https://unpkg.com/glance-fp/)

## Install

```bash
npm install glance-fp
```

### CDN

```html
<script src="https://unpkg.com/glance-fp/dist/glance-fp.min.js"></script>
<script>
  GlanceFP.scan().then(({ siliconId, hardwareId, hwSimHash, hwBands, token, flags }) => {
    console.log({ siliconId, hardwareId, hwSimHash, hwBands, token, flags });
  });
</script>
```

ES module directly from a CDN:

```html
<script type="module">
  import { scan, compare } from 'https://unpkg.com/glance-fp/dist/glance-fp.esm.js';

  const result = await scan();
  console.log(result.token);
</script>
```

## Usage

### One-shot scan

```js
import { scan } from 'glance-fp';

const fp = await scan();

console.log(fp.siliconId);   // "SIL-A1B2C3D4-E5F60718"
console.log(fp.hardwareId);  // "HWC-90ABCDEF"
console.log(fp.hwSimHash);   // "a1b2c3d4e5f60718293a4b5c6d7e8f90" (128-bit hardware-only LSH)
console.log(fp.hwBands);     // ["0:a1b2", "1:c3d4", ..., "7:8f90"] (8x16-bit LSH index bands)
console.log(fp.fuzzyIpId);   // "FIP-1234567890ABCDEF" (or "FIP-OFFLINE" when offline)
console.log(fp.tampered);    // true if a tamper/noise flag, WebGPU spoof, or ClientRects noise was caught
console.log(fp.flags);       // [{ code: "WEBGL_NOISE", level: "error", message: "..." }]
console.log(fp.token);       // "GFP1.eyJ2Ijo0LC..."
```

### Configured instance

```js
import { createGlance } from 'glance-fp';

const glance = createGlance({
  network: true,         // set to false for 100% offline/local fingerprinting
  webrtc: true,          // STUN leak & server-reflexive IP check
  fonts: true,           // canvas measureText font probe for hwSimHash entropy
  lsh: { bands: 8 },     // 8x16-bit LSH bands for O(1) candidate lookup
  cacheBenchmark: false, // skip CPU pointer-chasing for faster scans
  timeout: 2500,
});

const local = await glance.scan();
const match = glance.compare(local, remoteToken);

console.log(match.hardware);         // { score: 100, verdict: "same_device", exactSilicon: true, ... }
console.log(match.link);             // { score: 88, verdict: "linked", hotspotBoost: true, ... }
console.log(match.hwSimHashHamming); // 0..128 (or 0..64 fallback for v1.1.0 tokens)
```

### Server-side comparison & O(1) LSH lookup (Node.js)

Tokens generated in the browser can be decoded, indexed by LSH band, and compared in Node.js without any DOM or browser globals:

```js
import { compare, decodeToken, hammingHex, simHashBands } from 'glance-fp';

const payload = decodeToken(clientToken);
const bands = payload.hsh ? simHashBands(payload.hsh, 8) : [];
// Index `bands` (e.g. "0:a1b2".."7:8f90") in Redis/SQL to fetch candidates in O(1),
// then verify exact distance with `hammingHex(a.hsh, b.hsh)` and `compare(tokenA, tokenB)`.

const result = compare(tokenA, tokenB);

if (result.hardware.verdict === 'same_device') {
  // Same physical machine across browsers or profiles
}

if (result.link.verdict === 'linked') {
  // Same household network or mobile hotspot session
}
```

## Privacy & External Requests

By default, `scan()` performs client-side requests to third-party endpoints to resolve IPv4/IPv6, ASN/geo metadata, OS clock skew, and WebRTC STUN leaks:

- `https://api.ipify.org?format=json` (IPv4)
- `https://api64.ipify.org?format=json` (IPv6/IPv4)
- `https://ipwho.is/` and hedged fallback `https://free.freeipapi.com/api/v1/json` (starts after `min(450ms, timeout / 3)` or immediately on primary failure; note: free `ipwho.is` omits `security` proxy/VPN/mobile flags — use a fallback/custom backend for reliable proxy detection)
- `https://one.one.one.one/cdn-cgi/trace` (Cloudflare colo & UTC clock offset)
- `stun:stun.l.google.com:19302` (WebRTC ICE server-reflexive IP)

If your app runs under a strict `Content-Security-Policy` (`connect-src`) or you want zero outbound requests, disable both network probes:

```js
const fp = await scan({ network: false, webrtc: false });
```

To route network lookups exclusively through your own backend, pass a custom `network.endpoints` object. Passing `endpoints` **replaces** the default endpoint list, so any omitted key is left disabled and no unlisted third-party host is contacted.

`geoPrimary` / `geoFallback` automatically normalize flat JSON (`{ ip, asn, isp, city, country, mobile, proxy }`) as well as `ipwho.is` and `freeipapi.com` shapes. For any other schema, pass `network.transformGeo`:

```js
const fp = await scan({
  network: {
    timeout: 1500,
    endpoints: {
      ipv4: 'https://your-api.example.com/ip',
      geoPrimary: 'https://your-api.example.com/geo',
    },
    transformGeo: (raw) => ({
      ip: raw.client_ip,
      asn: raw.meta?.asn,
      city: raw.meta?.city,
      isMobile: raw.meta?.cellular,
    }),
  },
  webrtc: false,
});
```

## Configuration

All options are optional and can be passed to `createGlance(options)` or `scan(options)`. Per-call overrides passed to `glance.scan(overrides)` are deep-merged with the instance config.

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `timeout` | `number` | `3000` | Probe timeout ceiling in milliseconds (local async probes are capped at `min(timeout, 2500)`; network and WebRTC ceilings scale with `max(timeout, probeTimeout + 1200)`). |
| `tokenPrefix` | `string` | `'GFP1'` | Prefix used when encoding and validating tokens. |
| `cacheBenchmark` | `boolean` | `false` | Run optional CPU L1/L2/L3 pointer-chasing ratios (`payload.cac` is informational and contributes coarse bucketed tokens to `hwSimHash` when enabled). |
| `worker` | `boolean` | `true` | Spawn a transient Blob Worker to check `cores`/`platform`/`tz`/`ua` consistency. |
| `webgl` | `boolean` | `true` | Collect WebGL limits (`glpv` vector for fuzzy matching), shader precision formats, and deterministic texture/ALU shader hashes (`siliconId` excludes mutable limits). |
| `media` | `boolean` | `true` | Probe 12 hardware video decoder profiles (1080p/4K/4K HDR/8K) in parallel. |
| `audio` | `boolean` | `true` | Probe `AudioContext` specs and multi-trap `OfflineAudioContext` noise (constant buffer, double-read/`copyFromChannel`, compressor silence & DC jitter, oscillator determinism & phase cancellation). |
| `fonts` | `boolean` | `true` | Probe installed system/user fonts via zero-dependency canvas `measureText` baselines (SSR/Node-safe; skipped under Canvas2D block/noise). |
| `traps` | `boolean` | `true` | Run Canvas2D/WebGL noise traps, ClientRects subpixel-grid checks, and native prototype tampering checks. |
| `lsh` | `{ bands?: number }` | `{ bands: 8 }` | Number of LSH bands sliced from the 128-bit `hwSimHash` (must be a positive divisor of `32`, e.g. `4`, `8`, or `16`). |
| `network` | `boolean \| object` | `{ enabled: true, timeout: 1800, endpoints }` | Toggle or customize IP/ASN/geo endpoints, timeouts, and `transformGeo`. |
| `webrtc` | `boolean \| object` | `{ enabled: true, timeout: 900, iceServers }` | Toggle or customize STUN servers for WebRTC candidate probing. |
| `compare` | `object` | `{ cgnatPenalty: 0.55, hotspotWindowSec: 300, recentWindowSec: 1800, rareLanguages: [] }` | Tuning parameters for cross-device linking and opt-in rare-language weighting. |

## API

- **`scan(options?)`** — Runs enabled probes, overlapping network I/O with synchronous hardware checks, and returns `Promise<ScanResult>`.
- **`createGlance(options?)`** — Returns a reusable instance with `{ scan, compare, encode, decode }`.
- **`compare(local, remote, options?)`** — Compares two scan results, payload objects, or encoded tokens. Returns `{ hardware, link, simHashHamming, hwSimHashHamming, hwSimHashBits, signals }`.
- **`encodeToken(payload, prefix?)`** — Serializes a payload into an unsigned URL-safe base64 token (do not trust client-supplied tokens on a backend for security decisions without server-side verification or HMAC signing).
- **`decodeToken(token, expectedPrefix?)`** — Decodes and validates a token string.
- **`buildIpShingles(profile)`** — Builds weighted IPv4/IPv6 prefix, ASN, and city shingles for fuzzy network matching.
- **`fuzzyIpSimilarity(a, b, options?)`** — Computes weighted Jaccard similarity across IPv4/IPv6 prefix shingles, ASN, and city.
- **`sha256Hex(input)`** — Synchronous SHA-256 hex digest (works in insecure HTTP contexts and Node.js).
- **`computeSimHash128(tokens)`** — Computes a 128-bit weighted SimHash (`[token, weight][]`) returned as a 32-char lowercase hex string (supports fractional weights).
- **`hammingHex(a, b)`** — Validated bitwise Hamming distance between two equal-length hex strings (e.g. 64-bit or 128-bit).
- **`simHashBands(hex, bandCount?)`** — Splits a SimHash hex string into indexed LSH bands (default `8` bands of 16 bits for 128-bit hex, e.g. `["0:a1b2", ...]`) for `O(1)` database candidate lookup.
- **`computeSimHash64(tokens)`** — Computes a 64-bit weighted SimHash (`[token, weight][]`) returned as a 16-char lowercase hex string.
- **`hammingHex64(a, b)`** — Validated bitwise Hamming distance (`0..64`) between two 16-char hex strings.

### Audit Flag Codes

`result.flags` contains `{ code, level, message }` entries when anomalies are detected:

- `CANVAS2D_BLOCKED`, `CANVAS2D_NOISE`
- `CLIENT_RECTS_NOISE` (ClientRects subpixel-grid inconsistency)
- `WEBGL_BLOCKED`, `WEBGL_NOISE`
- `WEBGPU_SPOOF` (WebGL/WebGPU vendor mismatch or impossible NVIDIA/AMD subgroup minimum)
- `AUDIO_BLOCKED`, `AUDIO_NOISE` (includes diagnostic `noiseReason` when available)
- `WEBRTC_BLOCKED`, `STUN_IP_LEAK` (IPv4, IPv6, and IPv4→public-IPv6 leaks)
- `PROTOTYPE_TAMPER`, `WORKER_MISMATCH`, `GPU_STRING_SPOOF`
- `MOBILE_CGNAT`, `PROXY_OR_VPN`

Async probes (`signals.net`, `signals.stun`, `signals.worker`, `signals.audio`, `signals.webgpu`) report `timedOut` and `error` when a probe times out. A media probe timeout is returned as the string `timeout` in `signals.media`.

In v1.1.0, `signals.webgpu` reports adapter vendor, architecture, fallback status, subgroup bounds, feature/limit hashes, and a deterministic WGSL compute hash. When all three hashes are available, `payload.wgc` stores `computeHash:featuresHash:limitsHash`; older tokens without `wgc` keep the existing comparison behavior. Matching valid `wgc` signatures contribute to the silicon and shader comparison even when WebGL shader hashes differ. NVIDIA and AMD adapters with a reported `subgroupMinSize` below 32 raise `WEBGPU_SPOOF`; the WebGPU specification's `4/128` default pair is ignored, including when user agents use it for privacy. See the [WebGPU adapter info specification](https://www.w3.org/TR/webgpu/#gpuadapterinfo).

### Hardware LSH (`hwSimHash`) & Banding (v1.1.1)

In v1.1.1, hardware locality-sensitive hashing is separated from network proximity and rebuilt around atomic, non-avalanche tokens:

- **Strict separation**: `hwSimHash` (`payload.hsh`, 128-bit) hashes hardware/OS signals only and never includes IP, ASN, city, timezone, language, or User-Agent. Switching VPNs or moving between Wi-Fi and mobile produces a `0`-bit diff in `hwSimHash`, while `fuzzyIpId` (`payload.fip`) tracks network proximity independently. Legacy 64-bit `simHash` (`payload.sim`) remains populated for backward compatibility; `compare()` uses 128-bit `hwSimHash` when both tokens include `hsh` and falls back to 64-bit `sim` for v1.1.0 tokens.
- **Atomic & thermometer tokenization**: Individual WebGL limits (`14` params) and shader precision formats (`12` entries), WebGPU adapter features/limits, split audio `sampleRate`/`maxChannels`, CPU `arch`/`hasFma`/thermometer `cores`/coarse cache buckets, soft low-weight screen tokens, and capped canvas `measureText` font tokens (`signals.fonts`) are hashed independently. Each of the `12` media codec profiles uses thermometer encoding (`>=1`, `>=2`, `>=3`) so a `3 → 2` drop preserves 67% of that codec's weight instead of triggering a 100% hash avalanche.
- **Chunked WebGPU compute quantization**: The 256-float WGSL compute output is split into `16` quantized (`toFixed(4)`) chunks (`signals.webgpu.computeChunks`), isolating a single-thread float drift to `1/16`th of the compute weight.
- **Noise guards & O(1) LSH banding**: Poisoned signals (`WEBGL_NOISE`/`WEBGL_BLOCKED`, `CANVAS2D_NOISE`/`CANVAS2D_BLOCKED`, `AUDIO_NOISE`, `WEBGPU_SPOOF`) are excluded from `hwSimHash` tokenization. `hwBands` (`simHashBands(hwSimHash, 8)`) slices the 128-bit hash into `8 × 16`-bit indexed bands so `1–5` bit flips still guarantee exact band matches for `O(1)` candidate lookup before exact `hammingHex()` verification.

## Real-World Benchmarks

Try it live at [glance-fp.vercel.app](https://glance-fp.vercel.app). Each result is a comparison against stock **Chrome on the same machine**. The first two sections contain historical `v1.0.2` results; the last section contains `v1.1.0` checks.

### Browser baseline

| Browser | Configuration | Match vs. Chrome | Notes |
| --- | --- | --- | --- |
| **Chrome** | Default | `100%` | Baseline |
| **Firefox** | RFP/EFP enabled | `100%` | Exact hardware match despite RFP/EFP |
| **Edge** | Default | `100%` | Exact hardware match |

### Anti-detect profiles · historical v1.0.2

| Product | Configuration | Match vs. Chrome | Audit flags / notes |
| --- | --- | --- | --- |
| **Camoufox** | Default | `100%` | Exact hardware match |
| **Kameleo** | Default | `100%` | Exact hardware match |
| **Kameleo** | Hard profile | `55%` | `WEBGL_NOISE`, `AUDIO_NOISE`, `WEBRTC_BLOCKED` |
| **Dolphin Anty** | Default | `100%` | Exact hardware match |
| **Dolphin Anty** | Hard profile | `74%` | `WEBGL_NOISE`, `AUDIO_NOISE`, `WEBRTC_BLOCKED` |
| **CloakBrowser** | Default | `60%` | `WEBGL_NOISE`, `WEBRTC_BLOCKED` |
| **CloakBrowser** | Persistent profile | `99–100%` | Near-exact hardware match |

### Anti-detect profiles · v1.1.0

| Product | Configuration | Match vs. Chrome | Audit flags / notes |
| --- | --- | --- | --- |
| **GoLogin** | Noise enabled | `60–70%` | `CANVAS2D_NOISE`, `WEBGL_NOISE`, `AUDIO_NOISE` |
| **GoLogin** | Noise disabled | `100%` | Exact hardware match |
| **Linken Sphere 2** | Default | `100%` | Exact hardware match |
| **Linken Sphere 2** | Noise enabled + fake GPU | `20–50%` | `CANVAS2D_NOISE`, `WEBGL_NOISE`, `AUDIO_NOISE`, `CLIENT_RECTS_NOISE`, `WEBGPU_SPOOF` |
| **Linken Sphere 2** | Noise disabled + fake GPU | `80–99%` | `WEBGPU_SPOOF` detected intermittently |
| **Kameleo** | Noise enabled | `100%` | `CANVAS2D_NOISE`, `WEBGL_NOISE`, `AUDIO_NOISE` |
| **Multilogin (Mimic)** | Default | `72%` | `WEBGL_NOISE` |
| **Multilogin (Mimic)** | WebGL noise disabled; Canvas/Audio noise enabled | `90–96%` | `WEBGPU_SPOOF` detected intermittently; Canvas/Audio noise appears very weak (no flags, high match) |
| **Donut Browser (Wayfern)** | Default (only profile tested; other profiles require PRO) | `40–62%` | `WEBGL_NOISE` |

Audit flags are independent of the similarity score: a profile can still be marked `tampered: true` while retaining a high match score, as in the Kameleo result above.

## License

MIT

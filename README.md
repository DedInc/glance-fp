# glance-fp

[![npm version](https://img.shields.io/npm/v/glance-fp.svg)](https://www.npmjs.com/package/glance-fp)
[![npm downloads](https://img.shields.io/npm/dm/glance-fp.svg)](https://www.npmjs.com/package/glance-fp)
[![bundle size](https://img.shields.io/bundlephobia/minzip/glance-fp.svg)](https://bundlephobia.com/package/glance-fp)
[![dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](https://www.npmjs.com/package/glance-fp)
[![TypeScript](https://img.shields.io/badge/types-included-blue.svg)](./src/index.d.ts)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](./LICENSE)

Zero-dependency browser and Node.js library for cross-browser hardware fingerprinting, anti-detect auditing, and fuzzy IP device linking.

[Live Demo](https://glance-fp.vercel.app) · [npm](https://www.npmjs.com/package/glance-fp) · [GitHub](https://github.com/DedInc/glance-fp) · [Issues](https://github.com/DedInc/glance-fp/issues) · [jsDelivr](https://www.jsdelivr.com/package/npm/glance-fp) · [unpkg](https://unpkg.com/glance-fp/)

## Install

```bash
npm install glance-fp
```

### CDN

```html
<script src="https://unpkg.com/glance-fp/dist/glance-fp.min.js"></script>
<script>
  GlanceFP.scan().then(({ siliconId, hardwareId, token, flags }) => {
    console.log({ siliconId, hardwareId, token, flags });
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
console.log(fp.fuzzyIpId);   // "FIP-1234567890ABCDEF" (or "FIP-OFFLINE" when offline)
console.log(fp.tampered);    // true if noise, blocks, worker mismatch, prototype tamper, GPU spoof, or STUN leak were caught
console.log(fp.flags);       // [{ code: "WEBGL_NOISE", level: "error", message: "..." }]
console.log(fp.token);       // "GFP1.eyJ2Ijo0LC..."
```

### Configured instance

```js
import { createGlance } from 'glance-fp';

const glance = createGlance({
  network: true,         // set to false for 100% offline/local fingerprinting
  webrtc: true,          // STUN leak & server-reflexive IP check
  cacheBenchmark: false, // skip CPU pointer-chasing for faster scans
  timeout: 2500,
});

const local = await glance.scan();
const match = glance.compare(local, remoteToken);

console.log(match.hardware); // { score: 100, verdict: "same_device", exactSilicon: true, ... }
console.log(match.link);     // { score: 88, verdict: "linked", hotspotBoost: true, ... }
```

### Server-side comparison (Node.js)

Tokens generated in the browser can be decoded and compared in Node.js without any DOM or browser globals:

```js
import { compare, decodeToken } from 'glance-fp';

const payload = decodeToken(clientToken);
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
- `https://ipwho.is/` and hedged fallback `https://free.freeipapi.com/api/v1/json` (starts after 450ms or immediately on primary failure; note: free `ipwho.is` omits `security` proxy/VPN/mobile flags — use a fallback/custom backend for reliable proxy detection)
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
| `timeout` | `number` | `3000` | Per-probe timeout ceiling in milliseconds. |
| `tokenPrefix` | `string` | `'GFP1'` | Prefix used when encoding and validating tokens. |
| `cacheBenchmark` | `boolean` | `false` | Run optional CPU L1/L2/L3 pointer-chasing ratios (`payload.cac` is informational only and not used in ID/scoring). |
| `worker` | `boolean` | `true` | Spawn a transient Blob Worker to check `cores`/`platform`/`tz`/`ua` consistency. |
| `webgl` | `boolean` | `true` | Collect WebGL limits (`glpv` vector for fuzzy matching), shader precision, and deterministic texture/ALU shader hashes (`siliconId` excludes mutable limits). |
| `media` | `boolean` | `true` | Probe 12 hardware video decoder profiles (1080p/4K/4K HDR/8K) in parallel. |
| `audio` | `boolean` | `true` | Probe `AudioContext` specs and multi-trap `OfflineAudioContext` noise (constant buffer, double-read/`copyFromChannel`, compressor silence & DC jitter, oscillator determinism & phase cancellation). |
| `traps` | `boolean` | `true` | Run Canvas2D/WebGL noise traps and native prototype tampering checks. |
| `network` | `boolean \| object` | `{ enabled: true, timeout: 1800, endpoints }` | Toggle or customize IP/ASN/geo endpoints, timeouts, and `transformGeo`. |
| `webrtc` | `boolean \| object` | `{ enabled: true, timeout: 900, iceServers }` | Toggle or customize STUN servers for WebRTC candidate probing. |
| `compare` | `object` | `{ cgnatPenalty: 0.55, hotspotWindowSec: 300, rareLanguages: [], ... }` | Tuning parameters for cross-device linking and opt-in rare-language weighting. |

## API

- **`scan(options?)`** — Runs all enabled probes in parallel and returns `Promise<ScanResult>`.
- **`createGlance(options?)`** — Returns a reusable instance with `{ scan, compare, encode, decode }`.
- **`compare(local, remote, options?)`** — Compares two scan results, payload objects, or encoded tokens. Returns `{ hardware, link, simHashHamming, signals }`.
- **`encodeToken(payload, prefix?)`** — Serializes a payload into an unsigned URL-safe base64 token (do not trust client-supplied tokens on a backend for security decisions without server-side verification or HMAC signing).
- **`decodeToken(token, expectedPrefix?)`** — Decodes and validates a token string.
- **`fuzzyIpSimilarity(a, b, options?)`** — Computes weighted Jaccard similarity across IPv4/IPv6 prefix shingles, ASN, and city.
- **`sha256Hex(input)`** — Synchronous SHA-256 hex digest (works in insecure HTTP contexts and Node.js).
- **`computeSimHash64(tokens)`** — Computes a 64-bit weighted SimHash (`[token, weight][]`).
- **`hammingHex64(a, b)`** — Bitwise Hamming distance (`0..64`) between two 16-char hex strings.

### Audit Flag Codes

`result.flags` contains `{ code, level, message }` entries when anomalies are detected:

- `CANVAS2D_BLOCKED`, `CANVAS2D_NOISE`
- `WEBGL_BLOCKED`, `WEBGL_NOISE`
- `AUDIO_BLOCKED`, `AUDIO_NOISE` (includes diagnostic `noiseReason` when available)
- `WEBRTC_BLOCKED`, `STUN_IP_LEAK` (IPv4, IPv6, and IPv4→public-IPv6 leaks)
- `PROTOTYPE_TAMPER`, `WORKER_MISMATCH`, `GPU_STRING_SPOOF`
- `MOBILE_CGNAT`, `PROXY_OR_VPN`

Async probes (`signals.net`, `signals.stun`, `signals.worker`, `signals.audio`) also report `timedOut` and `error` when a probe times out instead of failing silently.

## Real-World Benchmarks

Hardware match scores measured with `glance-fp` **v1.0.2** on the same physical machine against stock **Chrome** (baseline). Try it live at [glance-fp.vercel.app](https://glance-fp.vercel.app).

| Browser / Anti-Detect | Profile | Match vs. Chrome | Audit Flags / Notes |
| --- | --- | --- | --- |
| **Chrome** | Default (baseline) | `100%` | Reference browser |
| **Firefox** | RFP/EFP enabled | `100%` | Exact hardware match despite RFP/EFP |
| **Edge** | Default | `100%` | Exact hardware match |
| **Camoufox** | Default | `100%` | Exact hardware match |
| **Kameleo** | Default | `100%` | Exact hardware match |
| **Kameleo** | Hard profile | `55%` | Detected: `WEBGL_NOISE`, `AUDIO_NOISE`, `WEBRTC_BLOCKED` |
| **Dolphin Anty** | Default | `100%` | Exact hardware match |
| **Dolphin Anty** | Hard profile | `74%` | Detected: `WEBGL_NOISE`, `AUDIO_NOISE`, `WEBRTC_BLOCKED` (blocked/noised) |
| **CloakBrowser** | Default | `60%` | Detected: `WEBGL_NOISE`, `WEBRTC_BLOCKED` (blocked/noised) |
| **CloakBrowser** | Persistent profile | `99–100%` | Near-exact hardware match |

Hardened profiles that inject noise or block WebRTC reduce the raw similarity score, but doing so directly trips the tamper audit flags (`tampered: true`).

## License

MIT

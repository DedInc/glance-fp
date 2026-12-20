const SHA_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA_W = new Uint32Array(64);
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

/**
 * Synchronous pure-JS SHA-256 returning a 64-char lowercase hex digest.
 * Works in insecure HTTP contexts and Node.js without async overhead.
 */
export function sha256Hex(input) {
  const bytes = typeof input === 'string' ? TEXT_ENCODER.encode(input) : input;
  const len = bytes.length;
  const paddedLen = ((len + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[len] = 0x80;

  const dv = new DataView(buf.buffer);
  dv.setUint32(paddedLen - 8, Math.floor((len * 8) / 0x100000000), false);
  dv.setUint32(paddedLen - 4, (len * 8) >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) SHA_W[i] = dv.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const x = SHA_W[i - 15];
      const y = SHA_W[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      SHA_W[i] = (SHA_W[i - 16] + s0 + SHA_W[i - 7] + s1) | 0;
    }

    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA_K[i] + SHA_W[i]) | 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;

      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }

    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
    h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => (v >>> 0).toString(16).padStart(8, '0'))
    .join('');
}

/**
 * Extracts a compact 8-hex-char projection from a SHA-256 hex digest.
 */
export function sliceHash(hex, mode = 'mid8') {
  if (!hex || hex.length < 32) return '00000000';
  switch (mode) {
    case 'mid8': return hex.slice(24, 32);
    case 'head8': return hex.slice(0, 8);
    case 'tail8': return hex.slice(-8);
    case 'evenMid': {
      let out = '';
      for (let i = 16; i < 32; i += 2) out += hex[i];
      return out;
    }
    case 'xorFold': {
      let out = '';
      for (let i = 0; i < 8; i++) {
        out += (parseInt(hex[i * 2], 16) ^ parseInt(hex[32 + i * 2], 16)).toString(16);
      }
      return out;
    }
    default:
      return hex.slice(12, 20);
  }
}

/**
 * Fast 32-bit string hash mixer.
 */
export function mix32(str, seed) {
  let h = seed >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x85ebca6b);
    h ^= h >>> 13;
    h = Math.imul(h, 0xc2b2ae35);
  }
  return (h ^ (h >>> 16)) >>> 0;
}

/**
 * Computes a 64-bit weighted SimHash returned as a 16-char lowercase hex string.
 */
export function computeSimHash64(tokens) {
  const acc = new Int32Array(64);
  for (const [token, weight] of tokens) {
    if (!token || weight <= 0) continue;
    const lo = mix32(token, 0x9e3779b9);
    const hi = mix32(token, 0x517cc1b7);
    for (let bit = 0; bit < 32; bit++) {
      acc[bit] += (lo >>> bit) & 1 ? weight : -weight;
      acc[bit + 32] += (hi >>> bit) & 1 ? weight : -weight;
    }
  }

  let hex = '';
  for (let nib = 0; nib < 16; nib++) {
    let val = 0;
    for (let k = 0; k < 4; k++) {
      if (acc[nib * 4 + k] >= 0) val |= 1 << k;
    }
    hex += val.toString(16);
  }
  return hex;
}

/**
 * Computes bitwise Hamming distance between two 64-bit hex strings (0..64).
 */
export function hammingHex64(a, b) {
  if (!a || !b || a.length !== 16 || b.length !== 16) return 64;
  let dist = 0;
  for (let i = 0; i < 16; i++) {
    let x = parseInt(a[i], 16) ^ parseInt(b[i], 16);
    while (x) {
      dist += x & 1;
      x >>= 1;
    }
  }
  return dist;
}

/**
 * UTF-8 safe Base64URL encoding (Browser + Node.js).
 */
export function toBase64Url(str) {
  const bytes = TEXT_ENCODER.encode(str);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * UTF-8 safe Base64URL decoding (Browser + Node.js).
 */
export function fromBase64Url(b64) {
  const normalized = b64.replace(/-/g, '+').replace(/_/g, '/');
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(normalized, 'base64').toString('utf8');
  }
  const bin = atob(normalized);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return TEXT_DECODER.decode(bytes);
}

import { resolveConfig } from './config.js';
import { runScan } from './scanner.js';
import { compare } from './compare.js';
import { encodeToken, decodeToken } from './token.js';
import {
  sha256Hex,
  computeSimHash64,
  computeSimHash128,
  hammingHex,
  hammingHex64,
  simHashBands,
} from './crypto.js';
import { fuzzyIpSimilarity, buildIpShingles } from './fuzzy-ip.js';

/**
 * Creates a reusable configured glance-fp instance.
 */
export function createGlance(options = {}) {
  const baseConfig = resolveConfig(options);

  return {
    /**
     * Runs a fingerprint scan using this instance's configuration with deep-merged per-call overrides.
     */
    scan(overrides) {
      return runScan(overrides ? resolveConfig(overrides, baseConfig) : baseConfig);
    },

    /**
     * Compares two scan results, payloads, or tokens using this instance's comparison settings.
     */
    compare(local, remote, overrides) {
      return compare(
        local,
        remote,
        overrides ? { ...baseConfig.compare, ...overrides } : baseConfig.compare
      );
    },

    /**
     * Encodes a payload object using this instance's token prefix.
     */
    encode(payload) {
      return encodeToken(payload, baseConfig.tokenPrefix);
    },

    /**
     * Decodes a token string using this instance's token prefix.
     */
    decode(token) {
      return decodeToken(token, baseConfig.tokenPrefix);
    },
  };
}

/**
 * One-shot fingerprint scan with optional configuration.
 */
export function scan(options) {
  return runScan(options);
}

export {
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
};

export default {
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
};

import { toBase64Url, fromBase64Url } from './crypto.js';

export const DEFAULT_TOKEN_PREFIX = 'GFP1';

/**
 * Encodes a fingerprint payload into a compact URL-safe token string.
 */
export function encodeToken(payload, prefix = DEFAULT_TOKEN_PREFIX) {
  return `${prefix}.${toBase64Url(JSON.stringify(payload))}`;
}

/**
 * Decodes a glance-fp token string back into a payload object.
 * Throws a descriptive Error if the prefix is unexpected or the token is malformed.
 */
export function decodeToken(token, expectedPrefix = DEFAULT_TOKEN_PREFIX) {
  if (typeof token !== 'string') {
    throw new Error('Invalid token: expected a string');
  }
  const trimmed = token.trim();
  const dot = trimmed.indexOf('.');
  if (dot <= 0) {
    throw new Error('Invalid token format: missing prefix separator');
  }

  const prefix = trimmed.slice(0, dot);
  if (prefix !== expectedPrefix) {
    throw new Error(`Unsupported token prefix: "${prefix}" (expected "${expectedPrefix}")`);
  }

  let payload;
  try {
    payload = JSON.parse(fromBase64Url(trimmed.slice(dot + 1)));
  } catch {
    throw new Error('Corrupted token: failed to decode base64url JSON');
  }

  if (!payload || typeof payload !== 'object' || !payload.sil) {
    throw new Error('Invalid token payload: missing silicon signature');
  }

  return payload;
}

import { isBrowser } from '../utils.js';

function matchMediaSafe(query) {
  try {
    return Boolean(window.matchMedia?.(query).matches);
  } catch {
    return false;
  }
}

function pickMediaFeature(prop, values) {
  return values.find((v) => matchMediaSafe(`(${prop}: ${v})`)) || 'none';
}

/**
 * Probes screen geometry, display gamut/HDR, timezone, and normalized language sets.
 */
export function probeEnv() {
  let tz = 'unknown';
  try {
    tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'unknown';
  } catch {}
  const tzOff = new Date().getTimezoneOffset();

  if (!isBrowser) {
    return {
      screen: [0, 0, 0, 24, 1, 'srgb', 'standard', 'no-pref', 'fine'],
      tz,
      tzOff,
      rawLangs: [],
      baseLangs: [],
      uaClass: 'Node',
    };
  }

  const rawLangs = (navigator.languages || [navigator.language || 'en']).slice(0, 8);
  const baseLangs = Array.from(
    new Set(rawLangs.map((l) => String(l).toLowerCase().split('-')[0]).filter(Boolean))
  );

  const ua = navigator.userAgent || '';
  const uaClass = ua.includes('Firefox')
    ? 'Firefox'
    : ua.includes('Mobile')
      ? 'Mobile/Chrome'
      : 'Desktop/Chrome';

  return {
    screen: [
      screen.width,
      screen.height,
      screen.availHeight,
      screen.colorDepth,
      Number((window.devicePixelRatio || 1).toFixed(2)),
      pickMediaFeature('color-gamut', ['rec2020', 'p3', 'srgb']),
      pickMediaFeature('dynamic-range', ['high', 'standard']),
      matchMediaSafe('(prefers-reduced-motion: reduce)') ? 'reduce' : 'no-pref',
      matchMediaSafe('(pointer: coarse)') ? 'coarse' : 'fine',
    ],
    tz,
    tzOff,
    rawLangs,
    baseLangs,
    uaClass,
  };
}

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

  if (typeof window === 'undefined' || typeof document === 'undefined') {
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
  const isMobileUa = /Mobile|Android|iPhone|iPad|iPod/i.test(ua);
  const browser =
    ua.includes('Firefox') || ua.includes('FxiOS')
      ? 'Firefox'
      : ua.includes('Edg/') || ua.includes('EdgiOS') || ua.includes('EdgA/')
        ? 'Edge'
        : ua.includes('OPR/') || ua.includes('Opera')
          ? 'Opera'
          : ua.includes('Chrome') || ua.includes('CriOS')
            ? 'Chrome'
            : ua.includes('Safari')
              ? 'Safari'
              : 'Other';
  const uaClass = `${isMobileUa ? 'Mobile' : 'Desktop'}/${browser}`;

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

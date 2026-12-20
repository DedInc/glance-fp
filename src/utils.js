export const isBrowser = typeof window !== 'undefined' && typeof document !== 'undefined';

/**
 * Runs a sync or async function with a hard timeout and fallback value.
 */
export async function withTimeout(fn, fallback, ms = 3000) {
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(fn),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error('TIMEOUT')), ms);
      }),
    ]);
  } catch (err) {
    return typeof fallback === 'function' ? fallback(err) : fallback;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Fetch wrapper with AbortController timeout and cache bypass.
 */
export async function fetchWithTimeout(url, { json = false, timeout = 1700 } = {}) {
  if (typeof fetch !== 'function') throw new Error('FETCH_UNAVAILABLE');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const res = await fetch(url, { signal: controller.signal, cache: 'no-store' });
    if (!res.ok) throw new Error(`HTTP_${res.status}`);
    return json ? await res.json() : await res.text();
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Returns the median of a non-empty numeric array.
 */
export function median(values) {
  const sorted = values.slice().sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

/**
 * High-resolution timestamp in milliseconds.
 */
export function nowMs() {
  return typeof performance !== 'undefined' && typeof performance.now === 'function'
    ? performance.now()
    : Date.now();
}

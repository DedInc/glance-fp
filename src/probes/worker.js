import { isBrowser } from '../utils.js';

const WORKER_SCRIPT =
  'self.onmessage=()=>{self.postMessage({cores:navigator.hardwareConcurrency,platform:navigator.platform,tz:Intl.DateTimeFormat().resolvedOptions().timeZone,ua:navigator.userAgent});};';

/**
 * Spawns a transient Blob Worker to verify consistency of cores, platform, timezone,
 * and userAgent against the main thread (detects incomplete main-thread spoofing).
 */
export async function probeWorker(timeout = 900) {
  if (!isBrowser || typeof Worker === 'undefined' || typeof Blob === 'undefined') {
    return { supported: false, mismatches: [] };
  }

  let worker = null;
  let url = null;
  let timer = null;

  try {
    url = URL.createObjectURL(new Blob([WORKER_SCRIPT], { type: 'application/javascript' }));
    worker = new Worker(url);

    const data = await new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(new Error('TIMEOUT')), timeout);
      worker.onmessage = (e) => resolve(e.data);
      worker.onerror = reject;
      worker.postMessage(1);
    });

    const mismatches = [];
    if (data.cores !== navigator.hardwareConcurrency) mismatches.push('cores');
    if (data.platform !== navigator.platform) mismatches.push('platform');
    if (data.tz !== Intl.DateTimeFormat().resolvedOptions().timeZone) mismatches.push('tz');
    if (data.ua !== navigator.userAgent) mismatches.push('ua');

    return { supported: true, mismatches };
  } catch (err) {
    const message = err?.message || 'WORKER_ERR';
    return { supported: false, mismatches: [], timedOut: message === 'TIMEOUT', error: message };
  } finally {
    clearTimeout(timer);
    try { worker?.terminate(); } catch {}
    try { if (url) URL.revokeObjectURL(url); } catch {}
  }
}

import { fetchWithTimeout, nowMs } from '../utils.js';

const MOBILE_ISP_RE = /\b(mobile|cellular|lte|4g|5g|kcell|activ|tele2|altel)\b|\bbeeline\b.*\bmobile\b/i;

const OFFLINE_NET = {
  ipv4: null,
  ipv6: null,
  asn: null,
  isp: null,
  city: null,
  country: null,
  colo: null,
  warp: null,
  clockOffsetMs: null,
  cfRttMs: null,
  isMobile: false,
  isProxy: false,
  source: 'disabled',
};

function parseTrace(text) {
  const out = {};
  for (const line of String(text || '').trim().split('\n')) {
    const idx = line.indexOf('=');
    if (idx > 0) out[line.slice(0, idx)] = line.slice(idx + 1);
  }
  return out;
}

function extractIp(raw) {
  if (!raw) return null;
  if (typeof raw === 'string') return raw.trim() || null;
  return raw.ip || raw.ipAddress || raw.clientIp || raw.query || null;
}

/**
 * Normalizes geo responses from ipwho.is, freeipapi.com, or standard flat JSON backends
 * (e.g. `{ ip, asn, isp, city, country, mobile, proxy }`).
 */
export function normalizeGeo(raw, fallbackSource = 'custom') {
  if (!raw || typeof raw !== 'object') return null;
  if (raw.success === false) return null;

  const ip = extractIp(raw);
  if (!ip) return null;

  const rawAsn = raw.asn ?? raw.connection?.asn ?? null;
  const asn = rawAsn != null ? String(rawAsn).replace(/^AS/i, '') : null;
  const isp = raw.isp || raw.org || raw.asnOrganization || raw.connection?.isp || raw.connection?.org || null;
  const city = raw.city || raw.cityName || null;
  const country = raw.country_code || raw.countryCode || raw.country || null;

  const mobileRaw = raw.isMobile ?? raw.is_mobile ?? raw.mobile ?? raw.security?.mobile ?? null;
  const isMobile = mobileRaw === null ? null : Boolean(mobileRaw);

  const isProxy = Boolean(
    raw.isProxy ??
      raw.is_proxy ??
      raw.is_vpn ??
      raw.is_tor ??
      raw.is_hosting ??
      raw.proxy ??
      raw.vpn ??
      raw.tor ??
      raw.hosting ??
      raw.security?.vpn ??
      raw.security?.proxy ??
      raw.security?.tor ??
      raw.security?.hosting
  );

  return { ip, asn, isp, city, country, isMobile, isProxy, source: raw.source || fallbackSource };
}

async function probeCloudflareTrace(url, timeout) {
  if (!url) return null;
  const deadline = nowMs() + timeout;
  try {
    const firstTimeout = Math.min(timeout, 1500);
    const tA0 = Date.now();
    const pA0 = nowMs();
    const txt1 = await fetchWithTimeout(url, { timeout: firstTimeout });
    const pA1 = nowMs();

    let data = parseTrace(txt1);
    let rtt = pA1 - pA0;
    let clientTs = tA0;

    // Second warm-connection ping only if enough budget remains within network.timeout
    const remaining = Math.floor(deadline - nowMs());
    if (remaining >= 200) {
      try {
        const tB0 = Date.now();
        const pB0 = nowMs();
        const txt2 = await fetchWithTimeout(url, { timeout: Math.min(remaining, 1100) });
        const pB1 = nowMs();
        data = parseTrace(txt2);
        rtt = pB1 - pB0;
        clientTs = tB0;
      } catch {}
    }

    const serverMs = parseFloat(data.ts) * 1000;
    const clockOffsetMs = Number.isFinite(serverMs) ? Math.round(clientTs + rtt / 2 - serverMs) : null;

    return {
      ip: data.ip || null,
      colo: data.colo || null,
      loc: data.loc || null,
      warp: data.warp || null,
      clockOffsetMs,
      rttMs: +rtt.toFixed(1),
    };
  } catch {
    return null;
  }
}

async function raceGeoEndpoints(endpoints, timeout, reqTimeout, mapGeo) {
  const primaryUrl = endpoints.geoPrimary;
  const fallbackUrl = endpoints.geoFallback;
  const primarySrc = primaryUrl?.includes('ipwho.is') ? 'ipwho.is' : 'custom';
  const fallbackSrc = fallbackUrl?.includes('freeipapi') ? 'freeipapi' : 'custom';

  if (!primaryUrl && !fallbackUrl) return null;
  if (!fallbackUrl) {
    const raw = await fetchWithTimeout(primaryUrl, { json: true, timeout }).catch(() => null);
    return mapGeo(raw, primarySrc);
  }
  if (!primaryUrl) {
    const raw = await fetchWithTimeout(fallbackUrl, { json: true, timeout: reqTimeout }).catch(() => null);
    return mapGeo(raw, fallbackSrc);
  }

  // Hedge fallback request after 450ms (or immediately if primary fails/returns invalid)
  const hedgeDelayMs = Math.min(450, Math.floor(timeout / 3));
  let hedgeTimer = null;
  let fallbackStarted = false;
  let settled = false;

  return new Promise((resolve) => {
    let pending = 2;
    const finish = (val) => {
      if (settled) return;
      settled = true;
      clearTimeout(hedgeTimer);
      resolve(val);
    };
    const miss = () => {
      pending--;
      if (pending === 0) finish(null);
    };

    const startFallback = () => {
      if (fallbackStarted || settled) return;
      fallbackStarted = true;
      clearTimeout(hedgeTimer);
      fetchWithTimeout(fallbackUrl, { json: true, timeout: reqTimeout })
        .then((raw) => {
          const mapped = mapGeo(raw, fallbackSrc);
          if (mapped) finish(mapped);
          else miss();
        })
        .catch(() => miss());
    };

    hedgeTimer = setTimeout(startFallback, hedgeDelayMs);

    fetchWithTimeout(primaryUrl, { json: true, timeout })
      .then((raw) => {
        const mapped = mapGeo(raw, primarySrc);
        if (mapped) finish(mapped);
        else {
          startFallback();
          miss();
        }
      })
      .catch(() => {
        startFallback();
        miss();
      });
  });
}

/**
 * Probes public IPv4/IPv6, ASN/ISP/geo, proxy/mobile flags, and Cloudflare UTC clock offset.
 * Primary endpoints run concurrently, with a hedged geo fallback so slow primaries don't stall scans.
 */
export async function probeNetwork(config) {
  if (!config?.enabled) return { ...OFFLINE_NET };

  const { endpoints, timeout, transformGeo } = config;
  const reqTimeout = Math.min(timeout, 1600);
  const mapGeo = (raw, src) => {
    if (!raw) return null;
    const mapped = typeof transformGeo === 'function' ? transformGeo(raw) : raw;
    return normalizeGeo(mapped, src);
  };

  const [v4Res, v64Res, geo, cf] = await Promise.all([
    endpoints.ipv4 ? fetchWithTimeout(endpoints.ipv4, { json: true, timeout: reqTimeout }).catch(() => null) : null,
    endpoints.ipv64 ? fetchWithTimeout(endpoints.ipv64, { json: true, timeout: reqTimeout }).catch(() => null) : null,
    raceGeoEndpoints(endpoints, timeout, reqTimeout, mapGeo),
    probeCloudflareTrace(endpoints.cloudflareTrace, timeout),
  ]);

  const candidates = [extractIp(v4Res), extractIp(v64Res), geo?.ip, cf?.ip].filter(Boolean);
  const ipv4 = candidates.find((ip) => ip.includes('.')) || null;
  const ipv6 = candidates.find((ip) => ip.includes(':')) || null;

  let isMobile = geo?.isMobile ?? null;
  if (isMobile === null && geo?.isp) {
    isMobile = MOBILE_ISP_RE.test(geo.isp);
  }

  return {
    ipv4,
    ipv6,
    asn: geo?.asn || null,
    isp: geo?.isp || null,
    city: geo?.city || null,
    country: geo?.country || cf?.loc || null,
    colo: cf?.colo || null,
    warp: cf?.warp || null,
    clockOffsetMs: cf?.clockOffsetMs ?? null,
    cfRttMs: cf?.rttMs ?? null,
    isMobile: Boolean(isMobile),
    isProxy: Boolean(geo?.isProxy || (cf?.warp && cf.warp !== 'off')),
    source: geo?.source || (cf ? 'cloudflare' : ipv4 ? 'ipify' : 'offline'),
  };
}

const HEX_GROUP_RE = /^[0-9a-f]{1,4}$/i;

function isValidIpv4(ip) {
  if (typeof ip !== 'string') return false;
  const parts = ip.split('.');
  return parts.length === 4 && parts.every((p) => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

/**
 * Expands a compressed or mixed IPv6 address into 8 zero-padded lowercase 4-hex-char groups.
 * Returns null if the input is not a valid IPv6 address.
 */
export function expandIpv6(raw) {
  if (typeof raw !== 'string') return null;
  let ip = raw.trim().toLowerCase();
  if (!ip || !ip.includes(':')) return null;

  // Strip zone identifier (e.g. %eth0) and brackets if present
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);

  // Only a single '::' compression is valid in IPv6
  const doubleColonParts = ip.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (side) => {
    if (!side) return [];
    const tokens = side.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        // IPv4-mapped suffix only allowed as the final token
        if (i !== tokens.length - 1 || !isValidIpv4(tok)) return null;
        const [a, b, c, d] = tok.split('.').map(Number);
        out.push(((a << 8) | b).toString(16).padStart(4, '0'));
        out.push(((c << 8) | d).toString(16).padStart(4, '0'));
      } else {
        if (!HEX_GROUP_RE.test(tok)) return null;
        out.push(tok.padStart(4, '0'));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 2) {
    const left = parseGroups(doubleColonParts[0]);
    const right = parseGroups(doubleColonParts[1]);
    if (!left || !right) return null;
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    return [...left, ...Array(missing).fill('0000'), ...right];
  }

  const full = parseGroups(ip);
  return full && full.length === 8 ? full : null;
}

export function isPublicIpv6(raw) {
  const groups = expandIpv6(raw);
  if (!groups) return false;
  const first = parseInt(groups[0], 16);
  // Exclude unspecified (::), loopback (::1), link-local (fe80::/10), ULA (fc00::/7), multicast (ff00::/8)
  if (groups.slice(0, 7).every((g) => g === '0000') && (groups[7] === '0000' || groups[7] === '0001')) {
    return false;
  }
  if ((first & 0xffc0) === 0xfe80) return false;
  if ((first & 0xfe00) === 0xfc00) return false;
  if ((first & 0xff00) === 0xff00) return false;
  return true;
}

/**
 * Builds weighted network shingles from IPv4/IPv6 prefixes, ASN, and city.
 */
export function buildIpShingles(profile) {
  const shingles = [];
  const stunIps = profile.stunIps || [];
  const v4 = profile.ipv4 || stunIps.find((ip) => ip.includes('.'));
  const v6 = profile.ipv6 || stunIps.find((ip) => ip.includes(':'));

  if (v4 && isValidIpv4(v4)) {
    const oct = v4.split('.').map(Number);
    shingles.push([`v4_32:${v4}`, 12]);
    shingles.push([`v4_24:${oct[0]}.${oct[1]}.${oct[2]}.0/24`, 7]);
    shingles.push([`v4_22:${oct[0]}.${oct[1]}.${oct[2] & 0xfc}.0/22`, 4]);
    shingles.push([`v4_16:${oct[0]}.${oct[1]}.0.0/16`, 2]);
  }

  const v6Groups = v6 ? expandIpv6(v6) : null;
  if (v6Groups) {
    shingles.push([`v6_64:${v6Groups.slice(0, 4).join(':')}::/64`, 16]);
    shingles.push([`v6_48:${v6Groups.slice(0, 3).join(':')}::/48`, 8]);
  }

  if (profile.asn) shingles.push([`asn:${profile.asn}`, 3]);
  if (profile.city) shingles.push([`city:${profile.city}`, 2]);

  return shingles;
}

function collectIpv6Prefixes64(profile) {
  const set = new Set();
  const candidates = [profile.ipv6, ...(profile.stunIps || [])].filter(Boolean);
  for (const ip of candidates) {
    const groups = expandIpv6(ip);
    if (groups) set.add(groups.slice(0, 4).join(':'));
  }
  return set;
}

/**
 * Computes weighted Jaccard similarity across IP prefix shingles with CGNAT/VPN damping.
 */
export function fuzzyIpSimilarity(a, b, { cgnatPenalty = 0.55 } = {}) {
  const mapA = new Map(buildIpShingles(a));
  const mapB = new Map(buildIpShingles(b));

  if (!mapA.size || !mapB.size) {
    return { score: 0, rawSimilarity: 0, exactIp: false, penalty: 1, matchType: 'none' };
  }

  const isSharedExit = Boolean(a.mobIp || b.mobIp || a.vpnIp || b.vpnIp);
  const penalty = isSharedExit ? cgnatPenalty : 1;

  const v6A = collectIpv6Prefixes64(a);
  const v6B = collectIpv6Prefixes64(b);
  for (const prefix of v6A) {
    if (v6B.has(prefix)) {
      return {
        score: +penalty.toFixed(3),
        rawSimilarity: 1,
        exactIp: true,
        penalty,
        matchType: 'ipv6_64',
      };
    }
  }

  const aIps = new Set([a.ipv4, ...(a.stunIps || [])].filter((ip) => ip && ip.includes('.')));
  const bIps = new Set([b.ipv4, ...(b.stunIps || [])].filter((ip) => ip && ip.includes('.')));
  let exactV4 = false;
  for (const ip of aIps) {
    if (bIps.has(ip)) {
      exactV4 = true;
      break;
    }
  }

  let intersection = 0;
  let union = 0;
  const keys = new Set([...mapA.keys(), ...mapB.keys()]);
  for (const key of keys) {
    const wA = mapA.get(key) || 0;
    const wB = mapB.get(key) || 0;
    intersection += Math.min(wA, wB);
    union += Math.max(wA, wB);
  }

  const rawSimilarity = union ? intersection / union : 0;

  const matchType = exactV4
    ? isSharedExit ? 'exact_ip_shared_exit' : 'exact_ip'
    : rawSimilarity >= 0.35 ? 'subnet_overlap' : 'different_network';

  return {
    score: +(rawSimilarity * penalty).toFixed(3),
    rawSimilarity: +rawSimilarity.toFixed(3),
    exactIp: exactV4,
    penalty,
    matchType,
  };
}

/**
 * Builds weighted network shingles from IPv4/IPv6 prefixes, ASN, and city.
 */
export function buildIpShingles(profile) {
  const shingles = [];
  const stunIps = profile.stunIps || [];
  const v4 = profile.ipv4 || stunIps.find((ip) => ip.includes('.'));
  const v6 = profile.ipv6 || stunIps.find((ip) => ip.includes(':'));

  if (v4 && v4.includes('.')) {
    const oct = v4.split('.').map(Number);
    if (oct.length === 4 && oct.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
      shingles.push([`v4_32:${v4}`, 12]);
      shingles.push([`v4_24:${oct[0]}.${oct[1]}.${oct[2]}.0/24`, 7]);
      shingles.push([`v4_22:${oct[0]}.${oct[1]}.${oct[2] & 0xfc}.0/22`, 4]);
      shingles.push([`v4_16:${oct[0]}.${oct[1]}.0.0/16`, 2]);
    }
  }

  if (v6 && v6.includes(':')) {
    const seg = v6.split(':');
    shingles.push([`v6_64:${seg.slice(0, 4).join(':')}::/64`, 16]);
    shingles.push([`v6_48:${seg.slice(0, 3).join(':')}::/48`, 8]);
  }

  if (profile.asn) shingles.push([`asn:${profile.asn}`, 3]);
  if (profile.city) shingles.push([`city:${profile.city}`, 2]);

  return shingles;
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

  const v6A = a.ipv6 ? a.ipv6.split(':').slice(0, 4).join(':') : null;
  const v6B = b.ipv6 ? b.ipv6.split(':').slice(0, 4).join(':') : null;
  if (v6A && v6B && v6A === v6B) {
    return { score: 1, rawSimilarity: 1, exactIp: true, penalty: 1, matchType: 'ipv6_64' };
  }

  const aIps = new Set([a.ipv4, ...(a.stunIps || [])].filter(Boolean));
  const bIps = new Set([b.ipv4, ...(b.stunIps || [])].filter(Boolean));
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
  const isSharedExit = Boolean(a.mobIp || b.mobIp || a.vpnIp || b.vpnIp);
  const penalty = isSharedExit ? cgnatPenalty : 1;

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

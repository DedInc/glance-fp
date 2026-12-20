import { expandIpv6, isPublicIpv6 } from './fuzzy-ip.js';

const SPOOFED_LOW_END_GPU_RE =
  /(HD Graphics (?:400|405|2000|2500|3000|4000|4400|4600|5000|5500)\b|\bGMA\b|Radeon.*(?:HD\s+[234567]\d{3}|R[57]\s+[23]\d{2})\b|GeForce\s+(?:GT\s*[24567]\d{2}|GTX\s*[2456]\d{2}|[789]\d{3})\b)/i;

const TAMPER_FLAG_CODES = new Set([
  'CANVAS2D_BLOCKED',
  'CANVAS2D_NOISE',
  'WEBGL_BLOCKED',
  'WEBGL_NOISE',
  'AUDIO_NOISE',
  'WORKER_MISMATCH',
  'PROTOTYPE_TAMPER',
  'GPU_STRING_SPOOF',
  'STUN_IP_LEAK',
  'CLIENT_RECTS_NOISE',
  'WEBGPU_SPOOF',
]);

/**
 * Returns true if any evaluated audit flag represents tampering, spoofing, noise, or an IP leak.
 */
export function hasTamperFlag(flags) {
  return Array.isArray(flags) && flags.some((f) => TAMPER_FLAG_CODES.has(f.code));
}

function ipv6Equal(a, b) {
  const ea = expandIpv6(a);
  const eb = expandIpv6(b);
  return Boolean(ea && eb && ea.join(':') === eb.join(':'));
}

function detectVendor(str) {
  const s = String(str || '').toLowerCase();
  if (s.includes('nvidia')) return 'nvidia';
  if (s.includes('intel')) return 'intel';
  if (s.includes('amd') || s.includes('radeon') || s.includes('ati')) return 'amd';
  if (s.includes('apple')) return 'apple';
  return '';
}

/**
 * Evaluates collected probe signals for tampering, noise injection, API blocks, and network anomalies.
 * Returns structured flags with stable machine-readable codes.
 */
export function evaluateFlags({ traps, net, stun, worker, webgl, media, audio, webgpu }) {
  const flags = [];
  const push = (code, level, message) => flags.push({ code, level, message });

  if (traps.c2dBlocked) {
    push('CANVAS2D_BLOCKED', 'error', 'Canvas2D API blocked');
  } else if (traps.c2dNoise) {
    push('CANVAS2D_NOISE', 'error', `Canvas2D pixel noise detected (${traps.c2dSolidDev} px)`);
  }

  if (traps.rectsNoise) {
    push('CLIENT_RECTS_NOISE', 'warning', `ClientRects subpixel noise detected (grid err ${traps.rectsGridErr})`);
  }

  if (traps.glBlocked) {
    push('WEBGL_BLOCKED', 'error', 'WebGL API blocked');
  } else if (traps.glNoise) {
    const detail = traps.glSemiColors > 1 ? `${traps.glSemiColors} shades` : `dev ${traps.glSolidDev}`;
    push('WEBGL_NOISE', 'error', `WebGL pixel noise detected (${detail})`);
  }

  if (audio.blocked) {
    push('AUDIO_BLOCKED', 'warning', 'AudioContext blocked');
  } else if (audio.noiseDetected) {
    const detail = audio.noiseReason ? ` (${audio.noiseReason})` : '';
    push('AUDIO_NOISE', 'error', `OfflineAudioContext buffer noise detected${detail}`);
  }

  if (stun.blocked) {
    push('WEBRTC_BLOCKED', 'warning', 'WebRTC STUN blocked');
  }

  if (traps.hookTamper) {
    push('PROTOTYPE_TAMPER', 'warning', 'Native prototype or navigator property tampering detected');
  }

  if (webgpu?.supported && !webgpu.isFallback) {
    const glVendor = detectVendor(webgl.unmaskedRenderer);
    const gpuVendor = detectVendor(webgpu.vendor);
    const isSpecDefaultSubgroup = webgpu.subgroupMinSize === 4 && webgpu.subgroupMaxSize === 128;

    if (glVendor && gpuVendor && glVendor !== gpuVendor) {
      push('WEBGPU_SPOOF', 'error', `WebGPU vendor (${gpuVendor}) contradicts WebGL vendor (${glVendor})`);
    } else if (
      (gpuVendor === 'nvidia' || gpuVendor === 'amd') &&
      webgpu.subgroupMinSize !== null &&
      !isSpecDefaultSubgroup &&
      webgpu.subgroupMinSize < 32
    ) {
      push(
        'WEBGPU_SPOOF',
        'error',
        `Impossible ${gpuVendor.toUpperCase()} WebGPU subgroup size (${webgpu.subgroupMinSize} < 32)`
      );
    }
  }

  if (worker.mismatches && worker.mismatches.length > 0) {
    push('WORKER_MISMATCH', 'error', `Worker consistency mismatch (${worker.mismatches.join(', ')})`);
  }

  const srflx = stun.srflxIps || [];
  const stunV4 = srflx.filter((ip) => ip.includes('.'));
  const stunV6Public = srflx.filter((ip) => isPublicIpv6(ip));

  const v4Leak = Boolean(net.ipv4 && stunV4.length > 0 && !stunV4.includes(net.ipv4));
  const v6Leak = Boolean(net.ipv6 && stunV6Public.length > 0 && !stunV6Public.some((ip) => ipv6Equal(ip, net.ipv6)));
  const crossFamilyV6Leak = Boolean(net.ipv4 && !net.ipv6 && stunV6Public.length > 0);

  if (v4Leak) {
    push('STUN_IP_LEAK', 'warning', `WebRTC STUN IPv4 differs from HTTP IP (${stunV4[0]} != ${net.ipv4})`);
  } else if (v6Leak) {
    push('STUN_IP_LEAK', 'warning', `WebRTC STUN IPv6 differs from HTTP IP (${stunV6Public[0]} != ${net.ipv6})`);
  } else if (crossFamilyV6Leak) {
    push('STUN_IP_LEAK', 'warning', `WebRTC STUN leaked public IPv6 (${stunV6Public[0]}) while HTTP used IPv4 only`);
  }

  if (net.isMobile) {
    push('MOBILE_CGNAT', 'warning', 'Mobile CGNAT network detected');
  }

  if (net.isProxy) {
    push('PROXY_OR_VPN', 'warning', 'VPN, proxy, or Cloudflare WARP detected');
  }

  if (
    SPOOFED_LOW_END_GPU_RE.test(webgl.unmaskedRenderer || '') &&
    webgl.params?.MAX_TEXTURE_SIZE >= 16384 &&
    typeof media === 'string' &&
    media.slice(8, 12).includes('3')
  ) {
    push('GPU_STRING_SPOOF', 'warning', 'Low-end GPU renderer string contradicts 8K/16K hardware capabilities');
  }

  return flags;
}

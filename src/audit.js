const SPOOFED_LOW_END_GPU_RE = /(HD Graphics 400|Radeon.*R7 360)/i;

/**
 * Evaluates collected probe signals for tampering, noise injection, API blocks, and network anomalies.
 * Returns structured flags with stable machine-readable codes.
 */
export function evaluateFlags({ traps, net, stun, worker, webgl, media, audio }) {
  const flags = [];
  const push = (code, level, message) => flags.push({ code, level, message });

  if (traps.c2dBlocked) {
    push('CANVAS2D_BLOCKED', 'error', 'Canvas2D API blocked');
  } else if (traps.c2dNoise) {
    push('CANVAS2D_NOISE', 'error', `Canvas2D pixel noise detected (${traps.c2dSolidDev}/256)`);
  }

  if (traps.glBlocked) {
    push('WEBGL_BLOCKED', 'error', 'WebGL API blocked');
  } else if (traps.glNoise) {
    push('WEBGL_NOISE', 'error', `WebGL pixel noise detected (${traps.glSemiColors} shades)`);
  }

  if (audio.blocked) {
    push('AUDIO_BLOCKED', 'warning', 'AudioContext blocked');
  } else if (audio.noiseDetected) {
    push('AUDIO_NOISE', 'error', 'OfflineAudioContext buffer noise detected');
  }

  if (stun.blocked) {
    push('WEBRTC_BLOCKED', 'warning', 'WebRTC STUN blocked');
  }

  if (traps.hookTamper) {
    push('PROTOTYPE_TAMPER', 'warning', 'Native prototype or navigator property tampering detected');
  }

  if (worker.mismatches && worker.mismatches.length > 0) {
    push('WORKER_MISMATCH', 'error', `Worker consistency mismatch (${worker.mismatches.join(', ')})`);
  }

  const stunMismatch = Boolean(
    net.ipv4 &&
      stun.srflxIps.some((ip) => ip.includes('.')) &&
      !stun.srflxIps.includes(net.ipv4)
  );
  if (stunMismatch) {
    push('STUN_IP_LEAK', 'warning', `WebRTC STUN IP differs from HTTP IP (${stun.srflxIps[0]} != ${net.ipv4})`);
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

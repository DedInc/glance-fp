/**
 * Probes WebRTC ICE candidates via STUN to detect server-reflexive IPs and proxy leaks.
 */
export async function probeWebRTC(config) {
  if (!config?.enabled) {
    return { supported: false, blocked: false, srflxIps: [], hostIps: [], mdns: 0 };
  }
  if (typeof RTCPeerConnection === 'undefined') {
    return { supported: false, blocked: typeof window !== 'undefined', srflxIps: [], hostIps: [], mdns: 0 };
  }

  let pc = null;
  let timer = null;
  const srflx = new Set();
  const host = new Set();
  let mdns = 0;

  try {
    pc = new RTCPeerConnection({ iceServers: config.iceServers });
    pc.createDataChannel('g');
    await pc.setLocalDescription(await pc.createOffer());

    await new Promise((resolve) => {
      timer = setTimeout(resolve, config.timeout || 900);
      pc.onicecandidate = (event) => {
        if (!event.candidate) {
          clearTimeout(timer);
          resolve();
          return;
        }
        const parts = (event.candidate.candidate || '').split(' ');
        const ip = parts[4];
        const typIdx = parts.indexOf('typ');
        const typ = typIdx !== -1 ? parts[typIdx + 1] : '';
        if (ip) {
          if (ip.endsWith('.local')) mdns++;
          else if (typ === 'srflx') srflx.add(ip);
          else if (typ === 'host') host.add(ip);
        }
      };
    });

    return {
      supported: true,
      blocked: false,
      srflxIps: Array.from(srflx),
      hostIps: Array.from(host),
      mdns,
    };
  } catch (err) {
    return {
      supported: false,
      blocked: true,
      error: err?.message || 'WEBRTC_BLOCKED',
      srflxIps: [],
      hostIps: [],
      mdns: 0,
    };
  } finally {
    clearTimeout(timer);
    try { pc?.close(); } catch {}
  }
}

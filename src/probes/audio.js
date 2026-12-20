import { isBrowser } from '../utils.js';

/**
 * Probes AudioContext sample rate / channel count and runs an OfflineAudioContext
 * constant-signal noise trap concurrently.
 */
export async function probeAudio() {
  if (!isBrowser) {
    return { sampleRate: 0, maxChannels: 0, noiseDetected: false, blocked: false };
  }

  const probeLive = async () => {
    try {
      const AC = window.AudioContext || window.webkitAudioContext;
      if (!AC) return { sampleRate: 0, maxChannels: 0, blocked: false };
      const ctx = new AC();
      const sampleRate = ctx.sampleRate || 0;
      const maxChannels = ctx.destination?.maxChannelCount || 0;
      await ctx.close().catch(() => {});
      return { sampleRate, maxChannels, blocked: false };
    } catch {
      return { sampleRate: 0, maxChannels: 0, blocked: true };
    }
  };

  const probeOfflineNoise = async () => {
    try {
      const OAC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (!OAC) return false;
      const oac = new OAC(1, 256, 44100);
      const buf = oac.createBuffer(1, 256, 44100);
      buf.getChannelData(0).fill(0.5);
      const src = oac.createBufferSource();
      src.buffer = buf;
      src.connect(oac.destination);
      src.start(0);
      const rendered = (await oac.startRendering()).getChannelData(0);
      for (let i = 0; i < rendered.length; i++) {
        if (Math.abs(rendered[i] - 0.5) > 1e-6) return true;
      }
      return false;
    } catch {
      return false;
    }
  };

  const [live, noiseDetected] = await Promise.all([probeLive(), probeOfflineNoise()]);
  return { ...live, noiseDetected };
}

function isNativeAudioFn(fn) {
  return typeof fn === 'function' && /\[native code\]/.test(Function.prototype.toString.call(fn));
}

function renderCompressorGraph(OAC, { oscillator = true } = {}) {
  const oac = new OAC(1, 5000, 44100);
  const compressor = oac.createDynamicsCompressor();
  compressor.threshold.setValueAtTime(-50, oac.currentTime);
  compressor.knee.setValueAtTime(40, oac.currentTime);
  compressor.ratio.setValueAtTime(12, oac.currentTime);
  compressor.attack.setValueAtTime(0, oac.currentTime);
  compressor.release.setValueAtTime(0.25, oac.currentTime);
  compressor.connect(oac.destination);

  if (oscillator) {
    const osc = oac.createOscillator();
    osc.type = 'triangle';
    osc.frequency.setValueAtTime(10000, oac.currentTime);
    osc.connect(compressor);
    osc.start(0);
  } else {
    const buf = oac.createBuffer(1, 5000, 44100);
    // Pure silence buffer: clean DynamicsCompressorNode must output exact 0.0
    const src = oac.createBufferSource();
    src.buffer = buf;
    src.connect(compressor);
    src.start(0);
  }

  return oac.startRendering();
}

function hasFloatDiff(a, b, eps = 1e-7) {
  if (!a || !b || a.length !== b.length) return true;
  for (let i = 0; i < a.length; i++) {
    if (Math.abs(a[i] - b[i]) > eps) return true;
  }
  return false;
}

/**
 * Probes AudioContext sample rate / channel count and runs multiple OfflineAudioContext
 * noise traps concurrently (constant buffer, double-read/copyFromChannel, compressor silence,
 * and two-pass oscillator+compressor determinism).
 */
export async function probeAudio() {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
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
    const reasons = [];
    try {
      const OAC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (!OAC) return { noiseDetected: false, blocked: true };

      // Distinguish an unavailable/blocked OfflineAudioContext from a clean no-noise render.
      try {
        const availabilityCheck = new OAC(1, 1, 44100);
        if (typeof availabilityCheck.startRendering !== 'function') {
          return { noiseDetected: false, blocked: true };
        }
      } catch {
        return { noiseDetected: false, blocked: true };
      }

      // Check prototype hooks on core audio readout methods
      if (typeof AudioBuffer !== 'undefined') {
        if (!isNativeAudioFn(AudioBuffer.prototype.getChannelData)) reasons.push('getChannelData_hook');
        if (
          typeof AudioBuffer.prototype.copyFromChannel === 'function' &&
          !isNativeAudioFn(AudioBuffer.prototype.copyFromChannel)
        ) {
          reasons.push('copyFromChannel_hook');
        }
      }
      if (!isNativeAudioFn(OAC.prototype.startRendering)) reasons.push('startRendering_hook');

      // Trap 1: 4096-sample constant 0.5 buffer + double-read / copyFromChannel consistency
      const constantTrap = (async () => {
        const oac = new OAC(1, 4096, 44100);
        const buf = oac.createBuffer(1, 4096, 44100);
        buf.getChannelData(0).fill(0.5);
        const src = oac.createBufferSource();
        src.buffer = buf;
        src.connect(oac.destination);
        src.start(0);
        const renderedBuf = await oac.startRendering();
        const read1 = renderedBuf.getChannelData(0);
        const copy1 = new Float32Array(read1);
        for (let i = 0; i < copy1.length; i++) {
          if (Math.abs(copy1[i] - 0.5) > 1e-6) {
            reasons.push('constant_buffer');
            break;
          }
        }
        const read2 = renderedBuf.getChannelData(0);
        if (hasFloatDiff(copy1, read2, 0)) {
          reasons.push('channel_data_drift');
        }
        if (typeof renderedBuf.copyFromChannel === 'function') {
          const copied = new Float32Array(renderedBuf.length);
          renderedBuf.copyFromChannel(copied, 0);
          if (hasFloatDiff(copy1, copied, 0)) {
            reasons.push('copy_channel_mismatch');
          }
        }
      })().catch(() => {});

      // Trap 2: Pure silence through DynamicsCompressorNode (catches seeded & random compressor noise)
      const silenceTrap = (async () => {
        const renderedBuf = await renderCompressorGraph(OAC, { oscillator: false });
        const data = renderedBuf.getChannelData(0);
        for (let i = 0; i < data.length; i++) {
          if (Math.abs(data[i]) > 1e-7) {
            reasons.push('compressor_silence');
            break;
          }
        }
      })().catch(() => {});

      // Trap 3: Two-pass Oscillator + DynamicsCompressorNode determinism
      const oscDeterminismTrap = (async () => {
        const [bufA, bufB] = await Promise.all([
          renderCompressorGraph(OAC, { oscillator: true }),
          renderCompressorGraph(OAC, { oscillator: true }),
        ]);
        const dataA = bufA.getChannelData(0);
        const copyA = new Float32Array(dataA);
        const dataB = bufB.getChannelData(0);
        if (hasFloatDiff(copyA, dataB, 0)) {
          reasons.push('oscillator_drift');
        }
        // Also check double-read on oscillator buffer (catches hooks skipping flat/constant buffers)
        const dataA2 = bufA.getChannelData(0);
        if (hasFloatDiff(copyA, dataA2, 0)) {
          reasons.push('oscillator_reread_drift');
        }
      })().catch(() => {});

      // Trap 4: Constant 0.5 through active DynamicsCompressorNode (-50dB, ratio 12, knee 0).
      // In steady state (2500..4900), a clean compressor is strictly flat or monotonic;
      // any up-and-down reversal catches deterministic seeded multiplicative C++ noise.
      const compDcTrap = (async () => {
        const oac = new OAC(1, 5000, 44100);
        const buf = oac.createBuffer(1, 5000, 44100);
        buf.getChannelData(0).fill(0.5);
        const src = oac.createBufferSource();
        src.buffer = buf;
        const comp = oac.createDynamicsCompressor();
        comp.threshold.setValueAtTime(-50, oac.currentTime);
        comp.knee.setValueAtTime(0, oac.currentTime);
        comp.ratio.setValueAtTime(12, oac.currentTime);
        comp.attack.setValueAtTime(0, oac.currentTime);
        comp.release.setValueAtTime(0.25, oac.currentTime);
        src.connect(comp);
        comp.connect(oac.destination);
        src.start(0);
        const data = (await oac.startRendering()).getChannelData(0);
        let sawUp = false;
        let sawDown = false;
        for (let i = 2501; i < 4900; i++) {
          const delta = data[i] - data[i - 1];
          if (delta > 0) sawUp = true;
          else if (delta < 0) sawDown = true;
          if (sawUp && sawDown) {
            reasons.push('compressor_dc_jitter');
            break;
          }
        }
      })().catch(() => {});

      // Trap 5: Opposite-phase identical oscillators summed to destination (must cancel to 0.0).
      const phaseCancelTrap = (async () => {
        const oac = new OAC(1, 4096, 44100);
        if (typeof oac.createGain !== 'function') return;
        const oscA = oac.createOscillator();
        const oscB = oac.createOscillator();
        const gA = oac.createGain();
        const gB = oac.createGain();
        oscA.type = 'sine';
        oscB.type = 'sine';
        oscA.frequency.setValueAtTime(1000, oac.currentTime);
        oscB.frequency.setValueAtTime(1000, oac.currentTime);
        gA.gain.setValueAtTime(1, oac.currentTime);
        gB.gain.setValueAtTime(-1, oac.currentTime);
        oscA.connect(gA);
        oscB.connect(gB);
        gA.connect(oac.destination);
        gB.connect(oac.destination);
        oscA.start(0);
        oscB.start(0);
        const data = (await oac.startRendering()).getChannelData(0);
        for (let i = 0; i < data.length; i++) {
          if (Math.abs(data[i]) > 1e-6) {
            reasons.push('oscillator_cancel');
            break;
          }
        }
      })().catch(() => {});

      await Promise.all([constantTrap, silenceTrap, oscDeterminismTrap, compDcTrap, phaseCancelTrap]);

      const unique = Array.from(new Set(reasons));
      return {
        noiseDetected: unique.length > 0,
        noiseReason: unique.join(', ') || undefined,
        blocked: false,
      };
    } catch {
      return { noiseDetected: false, blocked: false };
    }
  };

  const [live, noise] = await Promise.all([probeLive(), probeOfflineNoise()]);
  return { ...live, ...noise, blocked: Boolean(live.blocked || noise.blocked) };
}

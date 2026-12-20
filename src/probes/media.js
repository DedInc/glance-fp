const MEDIA_PROFILES = [
  ['avc1.640028', 1920, 1080, 8e6, 60, false],
  ['hev1.1.6.L93.B0', 1920, 1080, 8e6, 60, false],
  ['vp09.00.10.08', 1920, 1080, 8e6, 60, false],
  ['av01.0.08M.08', 1920, 1080, 8e6, 60, false],
  ['avc1.640033', 3840, 2160, 35e6, 60, false],
  ['hev1.1.6.L150.B0', 3840, 2160, 35e6, 60, false],
  ['vp09.00.50.08', 3840, 2160, 35e6, 60, false],
  ['av01.0.12M.08', 3840, 2160, 35e6, 60, false],
  ['hev1.2.4.L150.B0', 3840, 2160, 45e6, 60, true],
  ['vp09.02.10.10.01.09.16.09.00', 3840, 2160, 45e6, 60, true],
  ['hev1.1.6.L183.B0', 7680, 4320, 80e6, 30, false],
  ['av01.0.16M.08', 7680, 4320, 80e6, 30, false],
];

/**
 * Probes 12 hardware video decoder profiles in parallel (1080p, 4K, 4K HDR, 8K).
 * Returns a 12-char signature where each digit is 0 (unsupported), 1 (supported),
 * 2 (smooth), 3 (powerEfficient + smooth), or 'x' (error).
 */
export async function probeMedia() {
  if (typeof navigator === 'undefined' || !navigator.mediaCapabilities?.decodingInfo) {
    return 'unsupported';
  }

  const results = await Promise.all(
    MEDIA_PROFILES.map(async ([codec, width, height, bitrate, framerate, hdr]) => {
      const video = {
        contentType: `video/mp4; codecs="${codec}"`,
        width,
        height,
        bitrate,
        framerate,
      };
      if (hdr) {
        video.colorGamut = 'rec2020';
        video.transferFunction = 'pq';
        video.hdrMetadataType = 'smpteSt2086';
      }
      try {
        const info = await navigator.mediaCapabilities.decodingInfo({ type: 'media-source', video });
        if (!info.supported) return '0';
        if (info.powerEfficient && info.smooth) return '3';
        return info.smooth ? '2' : '1';
      } catch {
        return 'x';
      }
    })
  );

  return results.join('');
}

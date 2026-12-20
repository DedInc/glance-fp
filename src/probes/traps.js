import { isBrowser } from '../utils.js';

function isNativeFunction(fn) {
  return typeof fn === 'function' && /\[native code\]/.test(Function.prototype.toString.call(fn));
}

function releaseGl(gl) {
  try {
    gl?.getExtension('WEBGL_lose_context')?.loseContext();
  } catch {}
}

function makeEntropyTexture(size) {
  const u8 = new Uint8Array(size * size * 4);
  let s = 0x12345678;
  for (let i = 0; i < u8.length; i += 4) {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    u8[i] = s & 255;
    u8[i + 1] = (s >>> 8) & 255;
    u8[i + 2] = (s >>> 16) & 255;
    u8[i + 3] = 255;
  }
  return u8;
}

function compileShader(gl, type, src) {
  const sh = gl.createShader(type);
  gl.shaderSource(sh, src);
  gl.compileShader(sh);
  return sh;
}

function createQuadProgram(gl, fsSrc) {
  const vs = compileShader(gl, gl.VERTEX_SHADER, 'attribute vec2 p;void main(){gl_Position=vec4(p,0.,1.);}');
  const fs = compileShader(gl, gl.FRAGMENT_SHADER, fsSrc);
  const prog = gl.createProgram();
  gl.attachShader(prog, vs);
  gl.attachShader(prog, fs);
  gl.linkProgram(prog);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
    gl.deleteProgram(prog);
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    return null;
  }
  gl.useProgram(prog);
  const buf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buf);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
  const loc = gl.getAttribLocation(prog, 'p');
  gl.enableVertexAttribArray(loc);
  gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
  return () => {
    gl.deleteBuffer(buf);
    gl.deleteProgram(prog);
    gl.deleteShader(vs);
    gl.deleteShader(fs);
  };
}

/**
 * Runs Canvas2D & WebGL solid/alpha/multi-color/high-entropy/stroke/trig noise traps
 * and native prototype hook-tamper checks.
 */
export function probeTraps() {
  if (!isBrowser) {
    return {
      c2dNoise: false,
      c2dBlocked: false,
      c2dSolidDev: 0,
      glNoise: false,
      glBlocked: false,
      glSolidDev: 0,
      glSemiColors: 0,
      hookTamper: false,
      rectsNoise: false,
      rectsGridErr: 0,
    };
  }

  let rectsNoise = false;
  let rectsGridErr = 0;
  try {
    if (document.body) {
      const dpr = Number.isFinite(window.devicePixelRatio) && window.devicePixelRatio > 0
        ? window.devicePixelRatio
        : 1;
      const grids = [64, 60, 64 * dpr, 60 * dpr];
      const minGridErr = (value) => Math.min(...grids.map((grid) => Math.abs(value * grid - Math.round(value * grid))));

      const host = document.createElement('div');
      host.style.cssText = 'position:fixed;top:0;left:0;opacity:0;pointer-events:none;font:16px Arial;';
      const span = document.createElement('span');
      span.textContent = 'glance-fp rect probe 123';
      host.appendChild(span);

      try {
        document.body.appendChild(host);
        const spanRect = span.getBoundingClientRect();
        const range = document.createRange();
        range.selectNodeContents(span);
        const rangeRect = range.getClientRects()[0];
        const values = [spanRect.width, spanRect.height, rangeRect?.width, rangeRect?.height].filter(
          (value) => Number.isFinite(value) && value > 0
        );
        rectsGridErr = +Math.max(0, ...values.map(minGridErr)).toFixed(6);
        rectsNoise = rectsGridErr > 0.005;
      } finally {
        host.remove();
      }
    }
  } catch {}

  const size = 64;
  const entropy = makeEntropyTexture(size);

  let c2dNoise = false;
  let c2dBlocked = false;
  let c2dSolidDev = 0;

  try {
    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('NO_2D');

    // 1. Solid fillRect trap
    ctx.fillStyle = 'rgba(255, 0, 0, 1)';
    ctx.fillRect(0, 0, size, size);
    let data = ctx.getImageData(0, 0, size, size).data;
    for (let i = 0; i < data.length; i += 4) {
      if (data[i] !== 255 || data[i + 1] !== 0 || data[i + 2] !== 0 || data[i + 3] !== 255) {
        c2dSolidDev++;
      }
    }

    // 2. 2-color split fillRect trap (catches deterministic noise skipping >16px / 1-color fills)
    ctx.fillStyle = 'rgba(255, 0, 0, 1)';
    ctx.fillRect(0, 0, size / 2, size);
    ctx.fillStyle = 'rgba(0, 0, 255, 1)';
    ctx.fillRect(size / 2, 0, size / 2, size);
    data = ctx.getImageData(0, 0, size, size).data;
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        const i = (y * size + x) * 4;
        const expR = x < size / 2 ? 255 : 0;
        const expB = x < size / 2 ? 0 : 255;
        if (data[i] !== expR || data[i + 1] !== 0 || data[i + 2] !== expB || data[i + 3] !== 255) {
          c2dSolidDev++;
        }
      }
    }

    // 3. High-entropy opaque putImageData -> getImageData identity trap
    ctx.putImageData(new ImageData(new Uint8ClampedArray(entropy), size, size), 0, 0);
    data = ctx.getImageData(0, 0, size, size).data;
    for (let i = 0; i < data.length; i += 4) {
      if (
        data[i] !== entropy[i] ||
        data[i + 1] !== entropy[i + 1] ||
        data[i + 2] !== entropy[i + 2] ||
        data[i + 3] !== entropy[i + 3]
      ) {
        c2dSolidDev++;
      }
    }

    // 4. Axis-aligned stroke trap (catches subpixel stroke/lineTo jitter)
    canvas.width = 160;
    canvas.height = 60;
    ctx.strokeStyle = 'rgba(255, 0, 0, 1)';
    ctx.lineWidth = 4;
    ctx.lineCap = 'butt';
    ctx.beginPath();
    ctx.moveTo(10, 30);
    ctx.lineTo(150, 30);
    ctx.stroke();
    data = ctx.getImageData(0, 0, 160, 60).data;
    for (let y = 0; y < 60; y++) {
      for (let x = 0; x < 160; x++) {
        const i = (y * 160 + x) * 4;
        const inside = x >= 10 && x < 150 && y >= 28 && y < 32;
        if (
          inside
            ? data[i] !== 255 || data[i + 1] !== 0 || data[i + 2] !== 0 || data[i + 3] !== 255
            : data[i] || data[i + 1] || data[i + 2] || data[i + 3]
        ) {
          c2dSolidDev++;
        }
      }
    }

    // Vertical counterpart catches X-only stroke jitter
    canvas.width = 60;
    canvas.height = 160;
    ctx.strokeStyle = 'rgba(255, 0, 0, 1)';
    ctx.lineWidth = 4;
    ctx.lineCap = 'butt';
    ctx.beginPath();
    ctx.moveTo(30, 10);
    ctx.lineTo(30, 150);
    ctx.stroke();
    data = ctx.getImageData(0, 0, 60, 160).data;
    for (let y = 0; y < 160; y++) {
      for (let x = 0; x < 60; x++) {
        const i = (y * 60 + x) * 4;
        const inside = x >= 28 && x < 32 && y >= 10 && y < 150;
        if (
          inside
            ? data[i] !== 255 || data[i + 1] !== 0 || data[i + 2] !== 0 || data[i + 3] !== 255
            : data[i] || data[i + 1] || data[i + 2] || data[i + 3]
        ) {
          c2dSolidDev++;
        }
      }
    }

    c2dNoise = c2dSolidDev > 0;
  } catch {
    c2dBlocked = true;
  }

  let glNoise = false;
  let glBlocked = false;
  let glSolidDev = 0;
  let glSemiColors = 1;
  let gl = null;

  try {
    const canvas = document.createElement('canvas');
    canvas.width = size;
    canvas.height = size;
    gl = canvas.getContext('webgl2', { alpha: true }) || canvas.getContext('webgl', { alpha: true });
    if (!gl) {
      glBlocked = true;
    } else {
      gl.pixelStorei(gl.UNPACK_ALIGNMENT, 1);
      gl.pixelStorei(gl.PACK_ALIGNMENT, 1);
      gl.viewport(0, 0, size, size);

      const px = new Uint8Array(size * size * 4);

      // 1. Solid clearColor trap
      gl.clearColor(1, 0, 0, 1);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.readPixels(0, 0, size, size, gl.RGBA, gl.UNSIGNED_BYTE, px);
      for (let i = 0; i < px.length; i += 4) {
        if (px[i] !== 255 || px[i + 1] !== 0 || px[i + 2] !== 0 || px[i + 3] !== 255) {
          glSolidDev++;
        }
      }

      // 2. Flat semi-transparent shader trap
      let alphaUnique = 1;
      const killAlpha = createQuadProgram(
        gl,
        'precision highp float;void main(){gl_FragColor=vec4(0.4,0.6,0.8,0.5);}'
      );
      if (killAlpha) {
        gl.clearColor(0, 0, 0, 0);
        gl.clear(gl.COLOR_BUFFER_BIT);
        gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
        gl.readPixels(0, 0, size, size, gl.RGBA, gl.UNSIGNED_BYTE, px);
        const unique = new Set();
        for (let i = 0; i < px.length; i += 4) {
          unique.add(((px[i] << 24) | (px[i + 1] << 16) | (px[i + 2] << 8) | px[i + 3]) >>> 0);
        }
        alphaUnique = unique.size;
        killAlpha();
      }

      // 3. 2-color split trap (catches deterministic noise skipping 1-color fills)
      let splitDev = 0;
      let splitUnique = 2;
      const killSplit = createQuadProgram(
        gl,
        'precision highp float;void main(){gl_FragColor=gl_FragCoord.x<32.0?vec4(1.,0.,0.,1.):vec4(0.,0.,1.,1.);}'
      );
      if (killSplit) {
        gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
        gl.readPixels(0, 0, size, size, gl.RGBA, gl.UNSIGNED_BYTE, px);
        const unique = new Set();
        for (let y = 0; y < size; y++) {
          for (let x = 0; x < size; x++) {
            const i = (y * size + x) * 4;
            const r = px[i], g = px[i + 1], b = px[i + 2], a = px[i + 3];
            unique.add(((r << 24) | (g << 16) | (b << 8) | a) >>> 0);
            const expR = x < 32 ? 255 : 0;
            const expB = x < 32 ? 0 : 255;
            if (r !== expR || g !== 0 || b !== expB || a !== 255) splitDev++;
          }
        }
        splitUnique = unique.size;
        killSplit();
      }

      // 4. High-entropy 1:1 NEAREST texture copy trap
      let texDev = 0;
      const tex = gl.createTexture();
      gl.bindTexture(gl.TEXTURE_2D, tex);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, size, size, 0, gl.RGBA, gl.UNSIGNED_BYTE, entropy);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      const killTex = createQuadProgram(
        gl,
        'precision highp float;uniform sampler2D t;void main(){gl_FragColor=texture2D(t,gl_FragCoord.xy/64.0);}'
      );
      if (killTex) {
        gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
        gl.readPixels(0, 0, size, size, gl.RGBA, gl.UNSIGNED_BYTE, px);
        for (let i = 0; i < px.length; i += 4) {
          if (
            px[i] !== entropy[i] ||
            px[i + 1] !== entropy[i + 1] ||
            px[i + 2] !== entropy[i + 2] ||
            px[i + 3] !== entropy[i + 3]
          ) {
            texDev++;
          }
        }
        killTex();
      }
      gl.deleteTexture(tex);

      // 5. Constant-folded GLSL trig identity trap (catches ~1e-7 sin/cos perturbation)
      let trigErr = 0;
      const killTrig = createQuadProgram(
        gl,
        'precision highp float;void main(){float s0=sin(0.31),c0=cos(0.31),s1=sin(0.73),c1=cos(0.73),s2=sin(1.19),c2=cos(1.19),s3=sin(1.87),c3=cos(1.87),s4=sin(2.41),c4=cos(2.41);float m=max(max(abs(s0*s0+c0*c0-1.),abs(s1*s1+c1*c1-1.)),max(abs(s2*s2+c2*c2-1.),max(abs(s3*s3+c3*c3-1.),abs(s4*s4+c4*c4-1.))));gl_FragColor=vec4(clamp(m*1000000.,0.,1.),0.,0.,1.);}'
      );
      if (killTrig) {
        gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
        const trigPx = new Uint8Array(4);
        gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, trigPx);
        if (trigPx[0] >= 5) trigErr = trigPx[0];
        killTrig();
      }

      glSolidDev += splitDev + texDev + trigErr;
      glSemiColors = Math.max(alphaUnique, splitUnique - 1);
      glNoise = glSolidDev > 0 || glSemiColors > 1;
    }
  } catch {
    glBlocked = true;
  } finally {
    releaseGl(gl);
  }

  let hookTamper = false;
  try {
    hookTamper =
      !isNativeFunction(HTMLCanvasElement.prototype.toDataURL) ||
      !isNativeFunction(CanvasRenderingContext2D.prototype.getImageData) ||
      (typeof WebGLRenderingContext !== 'undefined' && !isNativeFunction(WebGLRenderingContext.prototype.readPixels)) ||
      (typeof WebGL2RenderingContext !== 'undefined' && !isNativeFunction(WebGL2RenderingContext.prototype.readPixels)) ||
      Object.getOwnPropertyNames(navigator).length > 0;
  } catch {
    hookTamper = true;
  }

  return {
    c2dNoise,
    c2dBlocked,
    c2dSolidDev,
    glNoise,
    glBlocked,
    glSolidDev,
    glSemiColors,
    hookTamper,
    rectsNoise,
    rectsGridErr,
  };
}

import { isBrowser } from '../utils.js';

function isNativeFunction(fn) {
  return typeof fn === 'function' && /\[native code\]/.test(Function.prototype.toString.call(fn));
}

function releaseGl(gl) {
  try {
    gl?.getExtension('WEBGL_lose_context')?.loseContext();
  } catch {}
}

/**
 * Runs Canvas2D solid-fill noise, WebGL2 solid/alpha noise, and prototype hook-tamper traps.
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
    };
  }

  let c2dNoise = false;
  let c2dBlocked = false;
  let c2dSolidDev = 0;

  try {
    const canvas = document.createElement('canvas');
    canvas.width = 16;
    canvas.height = 16;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('NO_2D');
    ctx.fillStyle = 'rgba(255, 0, 0, 1)';
    ctx.fillRect(0, 0, 16, 16);
    const data = ctx.getImageData(0, 0, 16, 16).data;
    for (let i = 0; i < data.length; i += 4) {
      if (data[i] !== 255 || data[i + 1] !== 0 || data[i + 2] !== 0 || data[i + 3] !== 255) {
        c2dSolidDev++;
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
    canvas.width = 16;
    canvas.height = 16;
    gl = canvas.getContext('webgl2', { alpha: true }) || canvas.getContext('webgl', { alpha: true });
    if (!gl) {
      glBlocked = true;
    } else {
      const px = new Uint8Array(16 * 16 * 4);
      gl.clearColor(1, 0, 0, 1);
      gl.clear(gl.COLOR_BUFFER_BIT);
      gl.readPixels(0, 0, 16, 16, gl.RGBA, gl.UNSIGNED_BYTE, px);
      for (let i = 0; i < px.length; i += 4) {
        if (px[i] !== 255 || px[i + 1] !== 0 || px[i + 2] !== 0 || px[i + 3] !== 255) {
          glSolidDev++;
        }
      }

      const compile = (type, src) => {
        const shader = gl.createShader(type);
        gl.shaderSource(shader, src);
        gl.compileShader(shader);
        return shader;
      };

      const vs = compile(gl.VERTEX_SHADER, 'attribute vec2 p;void main(){gl_Position=vec4(p,0.,1.);}');
      const fs = compile(gl.FRAGMENT_SHADER, 'precision highp float;void main(){gl_FragColor=vec4(0.4,0.6,0.8,0.5);}');
      const prog = gl.createProgram();
      gl.attachShader(prog, vs);
      gl.attachShader(prog, fs);
      gl.linkProgram(prog);

      if (gl.getProgramParameter(prog, gl.LINK_STATUS)) {
        gl.useProgram(prog);
        const buf = gl.createBuffer();
        gl.bindBuffer(gl.ARRAY_BUFFER, buf);
        gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
        const loc = gl.getAttribLocation(prog, 'p');
        gl.enableVertexAttribArray(loc);
        gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

        gl.clearColor(0, 0, 0, 0);
        gl.clear(gl.COLOR_BUFFER_BIT);
        gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
        gl.readPixels(0, 0, 16, 16, gl.RGBA, gl.UNSIGNED_BYTE, px);

        const unique = new Set();
        for (let i = 0; i < px.length; i += 4) {
          unique.add(`${px[i]},${px[i + 1]},${px[i + 2]},${px[i + 3]}`);
        }
        glSemiColors = unique.size;
        gl.deleteBuffer(buf);
      }

      gl.deleteProgram(prog);
      gl.deleteShader(vs);
      gl.deleteShader(fs);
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
  };
}

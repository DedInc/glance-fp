import { sha256Hex, sliceHash } from '../crypto.js';
import { isBrowser } from '../utils.js';

const PARAM_KEYS = [
  'MAX_TEXTURE_SIZE',
  'MAX_RENDERBUFFER_SIZE',
  'MAX_CUBE_MAP_TEXTURE_SIZE',
  'MAX_VERTEX_ATTRIBS',
  'MAX_TEXTURE_IMAGE_UNITS',
  'MAX_COMBINED_TEXTURE_IMAGE_UNITS',
  'MAX_VIEWPORT_DIMS',
  'ALIASED_POINT_SIZE_RANGE',
  'MAX_SAMPLES',
  'MAX_3D_TEXTURE_SIZE',
  'MAX_ARRAY_TEXTURE_LAYERS',
  'MAX_COMBINED_FRAGMENT_UNIFORM_COMPONENTS',
  'MAX_VERTEX_UNIFORM_COMPONENTS',
  'MAX_FRAGMENT_UNIFORM_COMPONENTS',
];

const SHADER_TYPES = ['VERTEX_SHADER', 'FRAGMENT_SHADER'];
const PRECISION_TYPES = ['LOW_FLOAT', 'MEDIUM_FLOAT', 'HIGH_FLOAT', 'LOW_INT', 'MEDIUM_INT', 'HIGH_INT'];

const VS_SRC = 'attribute vec2 p;varying vec2 v;void main(){v=p*0.5+0.5;gl_Position=vec4(p,0.,1.);}';
const TEX_FS_SRC =
  'precision highp float;uniform sampler2D t;varying vec2 v;void main(){vec2 c=v;for(int i=0;i<32;i++){vec4 s=texture2D(t,c);c=fract(c+s.rg*0.13+sin(c.yx*6.283+0.17)*0.05);}gl_FragColor=vec4(c,texture2D(t,c).b,1.);}';
const ALU_FS_SRC =
  'precision highp float;varying vec2 v;void main(){float x=v.x+0.1;float y=v.y+0.2;for(int i=0;i<48;i++){x=sin(x*1.7+y)+cos(y*1.3);y=atan(x,y+1.1)*0.5;}gl_FragColor=vec4(fract(x),fract(y),0.5,1.);}';

const WEBGL_FALLBACK = {
  supported: false,
  unmaskedRenderer: '',
  params: {},
  precision: {},
  paramsSlice: 'blocked',
  precSlice: 'blocked',
  texSlice: 'BLOCKED',
  aluSlice: 'BLOCKED',
  runs: 0,
};

/**
 * Probes WebGL2/WebGL hardware limits, shader precision formats, and deterministic GPU shader execution.
 */
export function probeWebGL(glNoiseDetected = false) {
  if (!isBrowser) return { ...WEBGL_FALLBACK };

  let gl = null;
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 64;
    canvas.height = 64;
    gl = canvas.getContext('webgl2', { antialias: true }) || canvas.getContext('webgl', { antialias: true });
    if (!gl) return { ...WEBGL_FALLBACK };

    let unmaskedRenderer = '';
    try {
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      unmaskedRenderer = dbg ? String(gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL) || '') : '';
    } catch {}

    const params = {};
    for (const key of PARAM_KEYS) {
      try {
        if (key in gl) {
          const val = gl.getParameter(gl[key]);
          params[key] = val?.buffer ? Array.from(val) : val;
        }
      } catch {}
    }

    const precision = {};
    for (const st of SHADER_TYPES) {
      precision[st] = {};
      for (const pt of PRECISION_TYPES) {
        try {
          const fmt = gl.getShaderPrecisionFormat(gl[st], gl[pt]);
          precision[st][pt] = fmt ? [fmt.rangeMin, fmt.rangeMax, fmt.precision] : null;
        } catch {
          precision[st][pt] = null;
        }
      }
    }

    const compile = (type, src) => {
      const sh = gl.createShader(type);
      gl.shaderSource(sh, src);
      gl.compileShader(sh);
      return sh;
    };

    const pixels = new Uint8Array(64 * 64 * 4);
    const runScene = (fsSrc, withTexture) => {
      const vs = compile(gl.VERTEX_SHADER, VS_SRC);
      const fs = compile(gl.FRAGMENT_SHADER, fsSrc);
      const prog = gl.createProgram();
      gl.attachShader(prog, vs);
      gl.attachShader(prog, fs);
      gl.linkProgram(prog);

      if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
        gl.deleteProgram(prog);
        gl.deleteShader(vs);
        gl.deleteShader(fs);
        return { hash: null, failed: true, runs: 0 };
      }

      gl.useProgram(prog);

      const buf = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, buf);
      gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
      const loc = gl.getAttribLocation(prog, 'p');
      gl.enableVertexAttribArray(loc);
      gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);

      let tex = null;
      if (withTexture) {
        const texData = new Uint8Array(32 * 32 * 4);
        for (let i = 0; i < texData.length; i++) texData[i] = (i * 73 + 19) & 255;
        tex = gl.createTexture();
        gl.bindTexture(gl.TEXTURE_2D, tex);
        gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, 32, 32, 0, gl.RGBA, gl.UNSIGNED_BYTE, texData);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
        gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      }

      gl.viewport(0, 0, 64, 64);
      const drawAndHash = () => {
        gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
        gl.readPixels(0, 0, 64, 64, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
        return sha256Hex(pixels);
      };

      let hash = null;
      let runs = 1;
      if (!glNoiseDetected) {
        const h1 = drawAndHash();
        const h2 = drawAndHash();
        runs = 2;
        if (h1 === h2) {
          hash = h1;
        } else {
          const h3 = drawAndHash();
          runs = 3;
          hash = h1 === h3 || h2 === h3 ? h3 : null;
        }
      }

      if (tex) gl.deleteTexture(tex);
      gl.deleteBuffer(buf);
      gl.deleteProgram(prog);
      gl.deleteShader(vs);
      gl.deleteShader(fs);
      return { hash, failed: false, runs };
    };

    const texRes = runScene(TEX_FS_SRC, true);
    const aluRes = runScene(ALU_FS_SRC, false);

    return {
      supported: true,
      unmaskedRenderer,
      params,
      precision,
      paramsSlice: sliceHash(sha256Hex(JSON.stringify(params)), 'mid8'),
      precSlice: sliceHash(sha256Hex(JSON.stringify(precision)), 'head8'),
      texSlice: texRes.failed ? 'ERR' : texRes.hash ? sliceHash(texRes.hash, 'evenMid') : 'NOISED',
      aluSlice: aluRes.failed ? 'ERR' : aluRes.hash ? sliceHash(aluRes.hash, 'xorFold') : 'NOISED',
      runs: Math.max(texRes.runs, aluRes.runs),
    };
  } catch (err) {
    return {
      ...WEBGL_FALLBACK,
      paramsSlice: 'err',
      precSlice: 'err',
      texSlice: 'ERR',
      aluSlice: 'ERR',
      error: err?.message || 'GL_ERR',
    };
  } finally {
    try {
      gl?.getExtension('WEBGL_lose_context')?.loseContext();
    } catch {}
  }
}

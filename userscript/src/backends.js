const GL_W = 1024;
const MAX_GPU_THREADS = 1 << 21; // per WebGPU dispatch (32768 groups of 64)
const MAX_GL_THREADS = GL_W * 1024;

async function createWebGPUBackend() {
  if (typeof navigator === 'undefined' || !navigator.gpu) throw new Error('no WebGPU');
  const adapter = await navigator.gpu.requestAdapter();
  if (!adapter) throw new Error('no WebGPU adapter');
  const device = await adapter.requestDevice();
  let lost = null;
  device.lost.then((i) => { lost = i; });
  const module = device.createShaderModule({ code: WGSL });
  const info = await module.getCompilationInfo();
  const errs = info.messages.filter((m) => m.type === 'error');
  if (errs.length) throw new Error('WGSL: ' + errs.map((e) => `${e.lineNum}:${e.message}`).join('; '));
  const pipeline = await device.createComputePipelineAsync({ layout: 'auto', compute: { module, entryPoint: 'main' } });
  const S = GPUBufferUsage;
  const pBuf = device.createBuffer({ size: P_WORDS * 4, usage: S.STORAGE | S.COPY_DST });
  const oBuf = device.createBuffer({ size: 16, usage: S.STORAGE | S.COPY_DST | S.COPY_SRC });
  const uBuf = device.createBuffer({ size: 16, usage: S.UNIFORM | S.COPY_DST });
  const rBuf = device.createBuffer({ size: 16, usage: S.MAP_READ | S.COPY_DST });
  const bind = device.createBindGroup({
    layout: pipeline.getBindGroupLayout(0),
    entries: [
      { binding: 0, resource: { buffer: pBuf } },
      { binding: 1, resource: { buffer: oBuf } },
      { binding: 2, resource: { buffer: uBuf } },
    ],
  });
  return {
    name: 'webgpu',
    maxThreads: MAX_GPU_THREADS,
    setParams(words) {
      if (lost) throw new Error('GPU device lost: ' + lost.message);
      device.queue.writeBuffer(pBuf, 0, words);
      device.queue.writeBuffer(oBuf, 0, new Uint32Array(4));
    },
    // runs `count` nonces starting at (lo, hi); resolves to null or {lo, hi}
    async run(lo, hi, count) {
      if (lost) throw new Error('GPU device lost: ' + lost.message);
      let done = 0;
      let base = BigInt(hi) * 4294967296n + BigInt(lo);
      while (done < count) {
        const n = Math.min(MAX_GPU_THREADS, count - done);
        device.queue.writeBuffer(uBuf, 0, new Uint32Array([Number(base & 0xffffffffn), Number(base >> 32n), n, 0]));
        const enc = device.createCommandEncoder();
        const pass = enc.beginComputePass();
        pass.setPipeline(pipeline);
        pass.setBindGroup(0, bind);
        pass.dispatchWorkgroups(Math.ceil(n / 64));
        pass.end();
        device.queue.submit([enc.finish()]);
        base += BigInt(n);
        done += n;
      }
      const enc = device.createCommandEncoder();
      enc.copyBufferToBuffer(oBuf, 0, rBuf, 0, 16);
      device.queue.submit([enc.finish()]);
      await rBuf.mapAsync(GPUMapMode.READ);
      const r = new Uint32Array(rBuf.getMappedRange().slice(0));
      rBuf.unmap();
      if (lost) throw new Error('GPU device lost: ' + lost.message);
      return r[0] ? { lo: r[1], hi: r[2] } : null;
    },
    dispose() { try { device.destroy(); } catch (e) {} },
  };
}

async function createWebGL2Backend() {
  let canvas;
  if (typeof OffscreenCanvas !== 'undefined') canvas = new OffscreenCanvas(GL_W, 1024);
  else { canvas = document.createElement('canvas'); canvas.width = GL_W; canvas.height = 1024; }
  const gl = canvas.getContext('webgl2', { antialias: false, depth: false, stencil: false, alpha: true, preserveDrawingBuffer: true, powerPreference: 'high-performance' });
  if (!gl) throw new Error('no WebGL2');
  const sh = (type, src) => {
    const s = gl.createShader(type);
    gl.shaderSource(s, src);
    gl.compileShader(s);
    if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) throw new Error('GLSL: ' + gl.getShaderInfoLog(s));
    return s;
  };
  const prog = gl.createProgram();
  gl.attachShader(prog, sh(gl.VERTEX_SHADER, `#version 300 es
void main() { vec2 p = vec2(float((gl_VertexID << 1) & 2), float(gl_VertexID & 2)); gl_Position = vec4(p * 2.0 - 1.0, 0.0, 1.0); }`));
  gl.attachShader(prog, sh(gl.FRAGMENT_SHADER, GLSL_FS));
  gl.linkProgram(prog);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) throw new Error('GL link: ' + gl.getProgramInfoLog(prog));
  gl.useProgram(prog);
  const uP = gl.getUniformLocation(prog, 'u_p');
  const uU = gl.getUniformLocation(prog, 'u_u');
  gl.disable(gl.BLEND);
  gl.disable(gl.DITHER);
  const vao = gl.createVertexArray();
  gl.bindVertexArray(vao);
  const px = new Uint8Array(GL_W * 1024 * 4);
  return {
    name: 'webgl2',
    maxThreads: MAX_GL_THREADS,
    setParams(words) {
      if (gl.isContextLost()) throw new Error('WebGL context lost');
      gl.uniform1uiv(uP, words);
    },
    async run(lo, hi, count) {
      if (gl.isContextLost()) throw new Error('WebGL context lost');
      let base = BigInt(hi) * 4294967296n + BigInt(lo);
      let done = 0;
      while (done < count) {
        const n = Math.min(MAX_GL_THREADS, count - done);
        const rows = Math.ceil(n / GL_W);
        gl.viewport(0, 0, GL_W, rows);
        gl.uniform4ui(uU, Number(base & 0xffffffffn), Number(base >> 32n), n, 0);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
        gl.readPixels(0, 0, GL_W, rows, gl.RGBA, gl.UNSIGNED_BYTE, px);
        const lim = rows * GL_W * 4;
        for (let i = 3; i < lim; i += 4) {
          if (px[i] === 255) {
            const v = px[i - 3] | (px[i - 2] << 8) | (px[i - 1] << 16);
            const nonce = base + BigInt(v - 1);
            return { lo: Number(nonce & 0xffffffffn), hi: Number(nonce >> 32n) };
          }
        }
        base += BigInt(n);
        done += n;
      }
      return null;
    },
    dispose() { try { gl.getExtension('WEBGL_lose_context')?.loseContext(); } catch (e) {} },
  };
}

// WebGPU first, then WebGL2. Throws if neither works (callers then leave the page's own solver alone).
async function createBackend(prefer) {
  const order = prefer ? [prefer] : ['webgpu', 'webgl2'];
  const errors = [];
  for (const kind of order) {
    try {
      return kind === 'webgpu' ? await createWebGPUBackend() : await createWebGL2Backend();
    } catch (e) { errors.push(`${kind}: ${e && e.message || e}`); }
  }
  throw new Error('no GPU backend (' + errors.join(' | ') + ')');
}

// Search nonces [start, limit) in adaptive batches; resolves {lo, hi, tried} or null if the range is exhausted.
async function gpuSearch(backend, task, opts = {}) {
  const { onProgress, signal } = opts;
  backend.setParams(task.params);
  let next = BigInt(task.start || 0);
  const limit = task.limit == null ? (1n << 64n) : BigInt(task.limit);
  let batch = 1 << 14;
  const targetMs = 60;
  let tried = 0;
  while (next < limit) {
    if (signal && signal.aborted) throw new DOMException('aborted', 'AbortError');
    const n = Number(limit - next < BigInt(batch) ? limit - next : BigInt(batch));
    const t0 = performance.now();
    const r = await backend.run(Number(next & 0xffffffffn), Number(next >> 32n), n);
    const dt = Math.max(1, performance.now() - t0);
    if (r) return { lo: r.lo, hi: r.hi, tried: tried + n };
    next += BigInt(n);
    tried += n;
    if (onProgress) onProgress(tried);
    batch = Math.max(1 << 12, Math.min(backend.maxThreads * 8, Math.floor(batch * Math.min(4, Math.max(0.25, targetMs / dt)))));
    if (backend.name === 'webgl2') batch = Math.min(batch, backend.maxThreads);
    // let the page breathe between batches
    await new Promise((res) => setTimeout(res, 0));
  }
  return null;
}

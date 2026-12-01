// ==UserScript==
// @name         GPU proof-of-work solver (Anubis, go-away, Cap, Altcha, Basedflare)
// @namespace    https://github.com/tuta-amb/anubis-pow
// @version      1.0.0
// @description  Solves SHA-256 proof-of-work bot walls on the GPU (WebGPU, WebGL2 fallback). If no GPU API works, the page's own solver runs untouched.
// @match        *://*/*
// @run-at       document-start
// @grant        none
// ==/UserScript==

(function () {
'use strict';
// Plain JS SHA-256. Used only to verify a GPU result before it is handed to
// the page and as the reference in tests. It never searches for solutions.
const SHA_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256(bytes) {
  const len = bytes.length;
  const blocks = ((len + 8) >> 6) + 1;
  const p = new Uint8Array(blocks << 6);
  p.set(bytes);
  p[len] = 0x80;
  const dv = new DataView(p.buffer);
  dv.setUint32(p.length - 4, (len * 8) >>> 0, false);
  dv.setUint32(p.length - 8, Math.floor((len * 8) / 4294967296), false);
  const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
  const w = new Uint32Array(64);
  for (let b = 0; b < blocks; b++) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32((b << 6) + (i << 2), false);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, bb, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const t1 = (hh + S1 + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const t2 = (S0 + ((a & bb) ^ (a & c) ^ (bb & c))) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = bb; bb = a; a = (t1 + t2) >>> 0;
    }
    h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setUint32(i * 4, h[i], false);
  return out;
}

// Param block shared by both backends (u32 words):
//  [0] prefix length in bytes   [1] suffix mode   [2] compare mode   [3] extra hash rounds
//  [4..11] mask words           [12..19] target words   [20..79] prefix (big-endian packed, zero padded, up to 240 bytes)
// suffix modes: 0 decimal ASCII of the low 32 bits, 1 u32 big-endian, 2 u32 little-endian, 3 u64 little-endian
// compare modes: 0 (hash ^ target) & mask == 0, 1 hash < target (big-endian byte order)
const PREFIX_WORDS = 60;
const P_WORDS = 20 + PREFIX_WORDS;
const KTAB = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const kList = (suffix) => KTAB.map((k) => '0x' + k.toString(16).padStart(8, '0') + suffix).join(', ');

const WGSL = `
var<private> KC: array<u32, 64> = array<u32, 64>(${kList('u')});
struct Out { found: atomic<u32>, lo: u32, hi: u32, pad: u32 };
@group(0) @binding(0) var<storage, read> P: array<u32>;
@group(0) @binding(1) var<storage, read_write> O: Out;
@group(0) @binding(2) var<uniform> U: vec4<u32>; // base lo, base hi, count, 0

fn rotr(x: u32, n: u32) -> u32 { return (x >> n) | (x << (32u - n)); }

fn setbyte(m: ptr<function, array<u32, 64>>, i: u32, b: u32) {
  (*m)[i >> 2u] = (*m)[i >> 2u] | (b << (24u - 8u * (i & 3u)));
}

fn compress(st: ptr<function, array<u32, 8>>, w: ptr<function, array<u32, 64>>) {
  for (var i = 16u; i < 64u; i++) {
    let x = (*w)[i - 15u];
    let y = (*w)[i - 2u];
    let s0 = rotr(x, 7u) ^ rotr(x, 18u) ^ (x >> 3u);
    let s1 = rotr(y, 17u) ^ rotr(y, 19u) ^ (y >> 10u);
    (*w)[i] = (*w)[i - 16u] + s0 + (*w)[i - 7u] + s1;
  }
  var a = (*st)[0]; var b = (*st)[1]; var c = (*st)[2]; var d = (*st)[3];
  var e = (*st)[4]; var f = (*st)[5]; var g = (*st)[6]; var h = (*st)[7];
  for (var i = 0u; i < 64u; i++) {
    let S1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
    let ch = (e & f) ^ (~e & g);
    let t1 = h + S1 + ch + KC[i] + (*w)[i];
    let S0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
    let mj = (a & b) ^ (a & c) ^ (b & c);
    let t2 = S0 + mj;
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  (*st)[0] += a; (*st)[1] += b; (*st)[2] += c; (*st)[3] += d;
  (*st)[4] += e; (*st)[5] += f; (*st)[6] += g; (*st)[7] += h;
}

@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
  if (gid.x >= U.z) { return; }
  if (atomicLoad(&O.found) != 0u) { return; }
  let lo = U.x + gid.x;
  let hi = U.y + select(0u, 1u, lo < U.x);
  var m: array<u32, 64>;
  for (var i = 0u; i < 60u; i++) { m[i] = P[20u + i]; }
  var L = P[0];
  let mode = P[1];
  if (mode == 0u) {
    var digs: array<u32, 10>;
    var n = lo;
    var c = 0u;
    if (n == 0u) { digs[0] = 0u; c = 1u; } else {
      loop { if (n == 0u) { break; } digs[c] = n % 10u; n = n / 10u; c++; }
    }
    for (var i = 0u; i < c; i++) { setbyte(&m, L + i, 48u + digs[c - 1u - i]); }
    L += c;
  } else if (mode == 1u) {
    setbyte(&m, L, lo >> 24u); setbyte(&m, L + 1u, (lo >> 16u) & 255u);
    setbyte(&m, L + 2u, (lo >> 8u) & 255u); setbyte(&m, L + 3u, lo & 255u);
    L += 4u;
  } else if (mode == 2u) {
    setbyte(&m, L, lo & 255u); setbyte(&m, L + 1u, (lo >> 8u) & 255u);
    setbyte(&m, L + 2u, (lo >> 16u) & 255u); setbyte(&m, L + 3u, lo >> 24u);
    L += 4u;
  } else {
    setbyte(&m, L, lo & 255u); setbyte(&m, L + 1u, (lo >> 8u) & 255u);
    setbyte(&m, L + 2u, (lo >> 16u) & 255u); setbyte(&m, L + 3u, lo >> 24u);
    setbyte(&m, L + 4u, hi & 255u); setbyte(&m, L + 5u, (hi >> 8u) & 255u);
    setbyte(&m, L + 6u, (hi >> 16u) & 255u); setbyte(&m, L + 7u, hi >> 24u);
    L += 8u;
  }
  setbyte(&m, L, 0x80u);
  let nblocks = (L + 9u + 63u) / 64u;
  m[nblocks * 16u - 1u] = L * 8u;

  var st: array<u32, 8> = array<u32, 8>(0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u);
  var w: array<u32, 64>;
  for (var b = 0u; b < nblocks; b++) {
    for (var i = 0u; i < 16u; i++) { w[i] = m[b * 16u + i]; }
    compress(&st, &w);
  }
  let rounds = P[3];
  for (var r = 1u; r < rounds; r++) {
    for (var i = 0u; i < 8u; i++) { w[i] = st[i]; }
    w[8] = 0x80000000u;
    for (var i = 9u; i < 15u; i++) { w[i] = 0u; }
    w[15] = 256u;
    st = array<u32, 8>(0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u);
    compress(&st, &w);
  }

  var ok = true;
  if (P[2] == 0u) {
    for (var i = 0u; i < 8u; i++) {
      if (((st[i] ^ P[12u + i]) & P[4u + i]) != 0u) { ok = false; break; }
    }
  } else {
    ok = false;
    for (var i = 0u; i < 8u; i++) {
      let t = P[12u + i];
      if (st[i] < t) { ok = true; break; }
      if (st[i] > t) { break; }
    }
  }
  if (ok) {
    let prev = atomicAdd(&O.found, 1u);
    if (prev == 0u) { O.lo = lo; O.hi = hi; }
  }
}
`;

// WebGL2 version: one fragment per nonce. Width is fixed at GL_W; the index is y * GL_W + x.
const GLSL_FS = `#version 300 es
precision highp float;
precision highp int;
uniform uint u_p[${P_WORDS}];
uniform uvec4 u_u; // base lo, base hi, count, 0
out vec4 o;
const uint KC[64] = uint[64](${kList('u')});

uint rotr(uint x, uint n) { return (x >> n) | (x << (32u - n)); }

void setbyte(inout uint m[64], uint i, uint b) {
  m[i >> 2u] = m[i >> 2u] | (b << (24u - 8u * (i & 3u)));
}

void compress(inout uint st[8], inout uint w[64]) {
  for (uint i = 16u; i < 64u; i++) {
    uint x = w[i - 15u];
    uint y = w[i - 2u];
    uint s0 = rotr(x, 7u) ^ rotr(x, 18u) ^ (x >> 3u);
    uint s1 = rotr(y, 17u) ^ rotr(y, 19u) ^ (y >> 10u);
    w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
  }
  uint a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
  for (uint i = 0u; i < 64u; i++) {
    uint S1 = rotr(e, 6u) ^ rotr(e, 11u) ^ rotr(e, 25u);
    uint ch = (e & f) ^ (~e & g);
    uint t1 = h + S1 + ch + KC[i] + w[i];
    uint S0 = rotr(a, 2u) ^ rotr(a, 13u) ^ rotr(a, 22u);
    uint mj = (a & b) ^ (a & c) ^ (b & c);
    uint t2 = S0 + mj;
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

void main() {
  uint idx = uint(gl_FragCoord.y) * ${1024}u + uint(gl_FragCoord.x);
  o = vec4(0.0);
  if (idx >= u_u.z) { return; }
  uint lo = u_u.x + idx;
  uint hi = u_u.y + (lo < u_u.x ? 1u : 0u);
  uint m[64];
  for (uint i = 0u; i < 64u; i++) { m[i] = i < 60u ? u_p[20u + i] : 0u; }
  uint L = u_p[0];
  uint mode = u_p[1];
  if (mode == 0u) {
    uint digs[10];
    uint n = lo;
    uint c = 0u;
    if (n == 0u) { digs[0] = 0u; c = 1u; } else {
      for (uint k = 0u; k < 10u; k++) { if (n == 0u) { break; } digs[c] = n % 10u; n = n / 10u; c++; }
    }
    for (uint i = 0u; i < c; i++) { setbyte(m, L + i, 48u + digs[c - 1u - i]); }
    L += c;
  } else if (mode == 1u) {
    setbyte(m, L, lo >> 24u); setbyte(m, L + 1u, (lo >> 16u) & 255u);
    setbyte(m, L + 2u, (lo >> 8u) & 255u); setbyte(m, L + 3u, lo & 255u);
    L += 4u;
  } else if (mode == 2u) {
    setbyte(m, L, lo & 255u); setbyte(m, L + 1u, (lo >> 8u) & 255u);
    setbyte(m, L + 2u, (lo >> 16u) & 255u); setbyte(m, L + 3u, lo >> 24u);
    L += 4u;
  } else {
    setbyte(m, L, lo & 255u); setbyte(m, L + 1u, (lo >> 8u) & 255u);
    setbyte(m, L + 2u, (lo >> 16u) & 255u); setbyte(m, L + 3u, lo >> 24u);
    setbyte(m, L + 4u, hi & 255u); setbyte(m, L + 5u, (hi >> 8u) & 255u);
    setbyte(m, L + 6u, (hi >> 16u) & 255u); setbyte(m, L + 7u, hi >> 24u);
    L += 8u;
  }
  setbyte(m, L, 0x80u);
  uint nblocks = (L + 9u + 63u) / 64u;
  m[nblocks * 16u - 1u] = L * 8u;

  uint st[8] = uint[8](0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u);
  uint w[64];
  for (uint b = 0u; b < nblocks; b++) {
    for (uint i = 0u; i < 16u; i++) { w[i] = m[b * 16u + i]; }
    compress(st, w);
  }
  uint rounds = u_p[3];
  for (uint r = 1u; r < rounds; r++) {
    for (uint i = 0u; i < 8u; i++) { w[i] = st[i]; }
    w[8] = 0x80000000u;
    for (uint i = 9u; i < 15u; i++) { w[i] = 0u; }
    w[15] = 256u;
    st = uint[8](0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u);
    compress(st, w);
  }

  bool ok = true;
  if (u_p[2] == 0u) {
    for (uint i = 0u; i < 8u; i++) {
      if (((st[i] ^ u_p[12u + i]) & u_p[4u + i]) != 0u) { ok = false; break; }
    }
  } else {
    ok = false;
    for (uint i = 0u; i < 8u; i++) {
      uint t = u_p[12u + i];
      if (st[i] < t) { ok = true; break; }
      if (st[i] > t) { break; }
    }
  }
  if (ok) {
    uint v = idx + 1u;
    o = vec4(float(v & 255u), float((v >> 8u) & 255u), float((v >> 16u) & 255u), 255.0) / 255.0;
  }
}
`;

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

const enc = new TextEncoder();
const hexToBytes = (h) => {
  if (typeof h !== 'string' || h.length % 2 || /[^0-9a-fA-F]/.test(h)) throw new Error('bad hex');
  const o = new Uint8Array(h.length / 2);
  for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16);
  return o;
};
const bytesToHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
const concat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let p = 0; for (const x of a) { o.set(x, p); p += x.length; } return o; };

// mask over the first `bits` bits of the hash
function bitMask(bits) {
  const m = new Uint32Array(8);
  for (let i = 0; i < 8; i++) {
    const b = Math.max(0, Math.min(32, bits - i * 32));
    m[i] = b === 0 ? 0 : b === 32 ? 0xffffffff : (0xffffffff << (32 - b)) >>> 0;
  }
  return m;
}
const bytesToWords = (bytes) => {
  const w = new Uint32Array(8);
  for (let i = 0; i < bytes.length && i < 32; i++) w[i >> 2] |= bytes[i] << (24 - 8 * (i & 3));
  return w;
};
const SUFFIX_MAX = { dec: 10, be32: 4, le32: 4, le64: 8 };
const SUFFIX_MODE = { dec: 0, be32: 1, le32: 2, le64: 3 };

// spec: {prefix: Uint8Array, suffix: 'dec'|'be32'|'le32'|'le64', cmp: 'mask'|'lt', mask: Uint32Array(8), target: Uint32Array(8), rounds?, start?, limit?}
function buildTask(spec) {
  const { prefix } = spec;
  if (prefix.length + SUFFIX_MAX[spec.suffix] > 4 * 4 * PREFIX_WORDS / 4 - 4 /* 236 */ || prefix.length > PREFIX_WORDS * 4) throw new Error('prefix too long for the GPU kernel');
  const p = new Uint32Array(P_WORDS);
  p[0] = prefix.length;
  p[1] = SUFFIX_MODE[spec.suffix];
  p[2] = spec.cmp === 'lt' ? 1 : 0;
  p[3] = Math.max(1, spec.rounds || 1);
  p.set(spec.mask || new Uint32Array(8), 4);
  p.set(spec.target || new Uint32Array(8), 12);
  for (let i = 0; i < prefix.length; i++) p[20 + (i >> 2)] |= prefix[i] << (24 - 8 * (i & 3));
  let limit = spec.limit;
  if (spec.suffix !== 'le64' && limit == null) limit = 1n << 32n;
  return { params: p, start: spec.start || 0n, limit, spec };
}

// Reference computation of the digest for a nonce (CPU, one hash chain) used to verify GPU answers.
function nonceBytes(suffix, nonce) {
  const n = BigInt(nonce);
  if (suffix === 'dec') return enc.encode(n.toString());
  const o = new Uint8Array(suffix === 'le64' ? 8 : 4);
  const dv = new DataView(o.buffer);
  if (suffix === 'be32') dv.setUint32(0, Number(n & 0xffffffffn), false);
  else if (suffix === 'le32') dv.setUint32(0, Number(n & 0xffffffffn), true);
  else dv.setBigUint64(0, n & 0xffffffffffffffffn, true);
  return o;
}
function digestFor(spec, nonce) {
  let d = sha256(concat(spec.prefix, nonceBytes(spec.suffix, nonce)));
  for (let i = 1; i < (spec.rounds || 1); i++) d = sha256(d);
  return d;
}
function digestOk(spec, d) {
  if (spec.cmp === 'lt') {
    const t = spec.target;
    const w = bytesToWords(d);
    for (let i = 0; i < 8; i++) { if (w[i] < t[i]) return true; if (w[i] > t[i]) return false; }
    return false;
  }
  const w = bytesToWords(d);
  for (let i = 0; i < 8; i++) if (((w[i] ^ spec.target[i]) & spec.mask[i]) >>> 0) return false;
  return true;
}

async function solveTask(backend, spec, opts) {
  const task = buildTask(spec);
  const r = await gpuSearch(backend, task, opts);
  if (!r) return null;
  const nonce = spec.suffix === 'le64' ? (BigInt(r.hi) << 32n) | BigInt(r.lo) : BigInt(r.lo);
  const digest = digestFor(spec, nonce);
  if (!digestOk(spec, digest)) throw new Error('GPU result failed CPU verification');
  return { nonce, digest, tried: r.tried };
}

// Each matcher looks at a message a page posts to a Worker. If it is a SHA-256 proof-of-work
// job it knows, it returns {key, lane, spec, progress?, reply(nonce, digest, tried)}; otherwise null.
// lane: workers with lane != 0 are silenced while the GPU is solving (lane 0 covers the whole space).
function nibbleSpec(hexTarget, extra) {
  // mask+target for "hash starts with this hex string" (odd length ok)
  const n = hexTarget.length;
  const padded = n % 2 ? hexTarget + '0' : hexTarget;
  const t = bytesToWords(hexToBytes(padded));
  return { mask: bitMask(n * 4), target: t, ...extra };
}

const PROTOCOLS = [
  { // Anubis fast / slow: sha256(randomData + decimal nonce), difficulty leading zero hex nibbles
    name: 'anubis-fast',
    match(m) {
      if (!m || typeof m !== 'object' || Array.isArray(m)) return null;
      if (typeof m.data !== 'string' || typeof m.difficulty !== 'number' || 'algorithm' in m || 'module' in m) return null;
      if (!(m.difficulty >= 1 && m.difficulty <= 64)) return null;
      const spec = { prefix: enc.encode(m.data), suffix: 'dec', cmp: 'mask', mask: bitMask(4 * m.difficulty), target: new Uint32Array(8) };
      return {
        key: 'af:' + m.data + ':' + m.difficulty, lane: m.nonce | 0, spec, progress: (n) => n,
        reply: (nonce, d) => ({ hash: bytesToHex(d), data: m.data, difficulty: m.difficulty, nonce: Number(nonce) }),
      };
    },
  },
  { // Anubis "sha256" wasm: sha256(challenge bytes + u32 nonce), LE if last challenge byte >= 128, difficulty leading zero bits
    name: 'anubis-wasm-sha256',
    match(m) {
      if (!m || typeof m !== 'object' || Array.isArray(m)) return null;
      if (m.algorithm !== 'sha256' || !m.module || typeof m.data !== 'string' || typeof m.difficulty !== 'number') return null;
      if (!(m.difficulty >= 1 && m.difficulty <= 256)) return null;
      const bytes = hexToBytes(m.data);
      if (!bytes.length) return null;
      const spec = { prefix: bytes, suffix: bytes[bytes.length - 1] >= 128 ? 'le32' : 'be32', cmp: 'mask', mask: bitMask(m.difficulty), target: new Uint32Array(8) };
      return {
        key: 'aw:' + m.data + ':' + m.difficulty, lane: m.nonce | 0, spec, progress: (n) => n,
        reply: (nonce, d) => ({ hash: bytesToHex(d), difficulty: m.difficulty, nonce: Number(nonce) }),
      };
    },
  },
  { // go-away js-pow-sha256: sha256(challenge || 8 byte LE nonce) < target
    name: 'goaway-js-pow-sha256',
    match(m) {
      if (!m || typeof m !== 'object' || Array.isArray(m)) return null;
      if (typeof m.challenge !== 'string' || typeof m.target !== 'string' || 'type' in m) return null;
      const prefix = hexToBytes(m.challenge);
      const target = hexToBytes(m.target);
      if (target.length !== 32) return null;
      const spec = { prefix, suffix: 'le64', cmp: 'lt', target: bytesToWords(target), mask: new Uint32Array(8) };
      return {
        key: 'ga:' + m.challenge, lane: 0, spec,
        reply: (nonce) => ({ result: bytesToHex(concat(prefix, nonceBytes('le64', nonce))), info: 'iterations ' + nonce }),
      };
    },
  },
  { // Cap.js (sha256 protocol): sha256(salt + decimal nonce) starts with the target hex string
    name: 'capjs-sha256',
    match(m) {
      if (!m || typeof m !== 'object' || Array.isArray(m)) return null;
      if (typeof m.salt !== 'string' || typeof m.target !== 'string' || m.kind || !/^[0-9a-fA-F]+$/.test(m.target) || m.target.length > 64) return null;
      const spec = { prefix: enc.encode(m.salt), suffix: 'dec', cmp: 'mask', ...nibbleSpec(m.target.toLowerCase()) };
      return { key: 'cap:' + m.salt + ':' + m.target, lane: 0, spec, reply: (nonce) => ({ nonce: Number(nonce), found: true }) };
    },
  },
  { // Basedflare / haproxy-protection (sha256 mode): sha256(userkey + challenge + decimal i)
    name: 'haproxy-protection-sha256',
    match(m) {
      if (!Array.isArray(m) || m.length < 7) return null;
      const [userkey, challenge, diff, diffString, opts, id, threads] = m;
      if (typeof userkey !== 'string' || typeof challenge !== 'string' || typeof diff !== 'number' || typeof diffString !== 'string') return null;
      if (!opts || typeof opts !== 'object' || opts.mode === 'argon2' || !/^0*$/.test(diffString)) return null;
      const len = diffString.length;
      if (len >= 63 || diff < 1) return null;
      // page rule: first len hex chars are '0', then (hex[len] & (0xff >> ((len+1)*8 - diff))) === 0
      const mb = new Uint8Array(32);
      for (let i = 0; i < len; i++) mb[i >> 1] |= (i & 1) ? 0x0f : 0xf0;
      const k = (len + 1) * 8 - diff;
      const nib = k >= 8 ? 0 : (0xff >> Math.max(0, k)) & 0x0f;
      mb[len >> 1] |= (len & 1) ? nib : (nib << 4);
      const spec = { prefix: enc.encode(userkey + challenge), suffix: 'dec', cmp: 'mask', mask: bytesToWords(mb), target: new Uint32Array(8) };
      return {
        key: 'hp:' + userkey + challenge + diff, lane: id | 0, spec, progress: (n) => [n],
        reply: (nonce) => [id, Number(nonce)],
      };
    },
  },
  { // ALTCHA v2 (SHA-256 key derivation): key = sha256^cost(salt || nonce || counter), starts with keyPrefix
    name: 'altcha-sha256',
    match(m) {
      if (!m || typeof m !== 'object' || m.type !== 'work' || !m.challenge || !m.challenge.parameters) return null;
      const p = m.challenge.parameters;
      if (p.algorithm !== 'SHA-256' || typeof p.salt !== 'string' || typeof p.nonce !== 'string' || typeof p.keyPrefix !== 'string') return null;
      if (!/^[0-9a-fA-F]+$/.test(p.keyPrefix)) return null;
      const keyLength = p.keyLength || 32;
      const cost = Math.max(1, p.cost | 0);
      const counterMode = m.counterMode === 'string' ? 'string' : 'uint32';
      const t0 = Date.now();
      const spec = {
        prefix: concat(hexToBytes(p.salt), hexToBytes(p.nonce)), suffix: counterMode === 'string' ? 'dec' : 'be32', cmp: 'mask',
        rounds: cost, ...nibbleSpec(p.keyPrefix.toLowerCase()),
      };
      return {
        key: 'alt:' + p.salt + p.nonce, lane: m.counterStart | 0, spec,
        reply: (nonce, d) => ({ counter: Number(nonce), derivedKey: bytesToHex(d).slice(0, keyLength * 2), time: Date.now() - t0 }),
      };
    },
  },
];

function matchProtocol(msg) {
  for (const p of PROTOCOLS) {
    let r = null;
    try { r = p.match(msg); } catch (e) { r = null; }
    if (r) { r.name = p.name; return r; }
  }
  return null;
}

const LOG = (...a) => { try { console.info('[gpu-pow]', ...a); } catch (e) {} };

let backendPromise = null;
let queue = Promise.resolve();
const groups = new Map(); // key -> [{ w, msg, transfer }]

function getBackend() {
  if (!backendPromise) backendPromise = createBackend().then((b) => { LOG('using', b.name); return b; });
  return backendPromise;
}
function withBackend(fn) {
  const run = queue.then(async () => fn(await getBackend()));
  queue = run.catch(() => {});
  return run;
}

function installHook(win) {
  const RealWorker = win.Worker;
  if (!RealWorker || RealWorker.__gpuPow) return;
  class GpuWorker extends EventTarget {
    constructor(url, opts) {
      super();
      this._real = new RealWorker(url, opts);
      this._dead = false;
      this._ctrl = null;
      this.onmessage = null; this.onerror = null; this.onmessageerror = null;
      const fwd = (type, Ctor) => this._real.addEventListener(type, (e) => {
        if (this._dead) return;
        let ev;
        try { ev = type === 'message' || type === 'messageerror' ? new MessageEvent(type, { data: e.data }) : new ErrorEvent(type, { message: e.message, filename: e.filename, lineno: e.lineno, colno: e.colno, error: e.error }); }
        catch (x) { ev = new Event(type); }
        this._emit(type, ev);
      });
      fwd('message'); fwd('messageerror'); fwd('error');
    }
    _emit(type, ev) {
      const h = this['on' + type];
      if (typeof h === 'function') { try { h.call(this, ev); } catch (e) { setTimeout(() => { throw e; }); } }
      this.dispatchEvent(ev);
    }
    _deliver(data) { if (!this._dead) this._emit('message', new MessageEvent('message', { data })); }
    terminate() { this._dead = true; if (this._ctrl) this._ctrl.abort(); this._real.terminate(); }
    postMessage(msg, transfer) {
      if (msg && typeof msg === 'object' && (msg.type === 'abort' || msg.kind === 'stop') && this._ctrl) {
        this._ctrl.abort();
        if (msg.type === 'abort') return;
      }
      const h = matchProtocol(msg);
      if (!h) return this._real.postMessage(msg, transfer);
      this._solve(h, msg, transfer);
    }
    async _solve(h, msg, transfer) {
      const fallback = () => { if (!this._dead) this._real.postMessage(msg, transfer); };
      const grp = groups.get(h.key) || [];
      if (h.lane !== 0) {
        grp.push({ w: this, msg, transfer }); groups.set(h.key, grp);
        const entry = grp[grp.length - 1];
        try { await getBackend(); } catch (e) { if (!entry.done) { entry.done = true; fallback(); } }
        return; // lane 0 covers the whole nonce space on the GPU
      }
      const ctrl = new AbortController();
      this._ctrl = ctrl;
      try {
        const res = await withBackend((b) => {
          if (ctrl.signal.aborted) throw new DOMException('aborted', 'AbortError');
          return solveTask(b, h.spec, { signal: ctrl.signal, onProgress: h.progress ? (n) => this._deliver(h.progress(n)) : undefined });
        });
        if (!res) throw new Error('nonce space exhausted');
        LOG(h.name, 'solved nonce', String(res.nonce), 'after', res.tried, 'hashes');
        this._deliver(h.reply(res.nonce, res.digest, res.tried));
      } catch (e) {
        if (e && e.name === 'AbortError') return;
        LOG(h.name, 'GPU solve failed, leaving this challenge to the page:', e && e.message || e);
        fallback();
        for (const g of groups.get(h.key) || []) if (!g.done && !g.w._dead) { g.done = true; g.w._real.postMessage(g.msg, g.transfer); }
      } finally {
        groups.delete(h.key);
        if (this._ctrl === ctrl) this._ctrl = null;
      }
    }
  }
  GpuWorker.__gpuPow = true;
  win.Worker = GpuWorker;
  return GpuWorker;
}

const api = { sha256, buildTask, solveTask, createBackend, gpuSearch, matchProtocol, installHook, hexToBytes, bytesToHex, concat, nonceBytes, digestFor, digestOk, bitMask, bytesToWords };
globalThis[Symbol.for('gpu-pow')] = api;
if (!globalThis.__GPU_POW_NO_HOOK__) installHook(globalThis);
})();

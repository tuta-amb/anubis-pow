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

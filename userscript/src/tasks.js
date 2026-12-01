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

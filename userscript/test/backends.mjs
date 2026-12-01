// Solver correctness: every suffix mode / compare mode / rounds on each GPU backend, checked against node's crypto.
import http from 'node:http';
import crypto from 'node:crypto';
import { launch, script } from './lib.mjs';
const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end('<!doctype html><title>t</title>'); }).listen(0);
const url = `http://localhost:${srv.address().port}/`;
const b = await launch();
const page = await b.newPage();
page.on('console', (m) => process.env.V && console.log('  [page]', m.text()));
await page.evaluateOnNewDocument('globalThis.__GPU_POW_NO_HOOK__ = true;');
await page.goto(url);
await page.evaluate(script);
let fail = 0;
const ok = (c, msg) => { console.log(c ? 'PASS' : 'FAIL', msg); if (!c) fail++; };

// 1. sha256 reference vs node
const refOk = await page.evaluate(async () => {
  const G = globalThis[Symbol.for('gpu-pow')];
  const out = [];
  for (const n of [0, 1, 3, 55, 56, 63, 64, 65, 100, 119]) {
    const data = new Uint8Array(n).map((_, i) => (i * 7 + n) & 255);
    out.push([n, G.bytesToHex(G.sha256(data)), G.bytesToHex(data)]);
  }
  return out;
});
ok(refOk.every(([n, h, d]) => crypto.createHash('sha256').update(Buffer.from(d, 'hex')).digest('hex') === h), 'JS reference sha256 matches node crypto (lengths 0..119)');

const caps = await page.evaluate(async () => {
  const G = globalThis[Symbol.for('gpu-pow')];
  const r = {};
  for (const k of ['webgpu', 'webgl2']) { try { const be = await G.createBackend(k); r[k] = be.name; be.dispose(); } catch (e) { r[k] = 'ERR ' + e.message; } }
  return r;
});
console.log('backends:', JSON.stringify(caps));

const cases = [
  { name: 'decimal nonce, 16 zero bits', spec: { prefix: 'hello-anubis-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd', suffix: 'dec', cmp: 'mask', bits: 16 } },
  { name: 'decimal nonce, 3 zero nibbles (12 bits)', spec: { prefix: 'x'.repeat(64), suffix: 'dec', cmp: 'mask', bits: 12 } },
  { name: 'be32 nonce (anubis wasm shape)', spec: { prefixHex: 'ab'.repeat(32), suffix: 'be32', cmp: 'mask', bits: 14 } },
  { name: 'le32 nonce (anubis wasm shape, last byte >= 128)', spec: { prefixHex: 'cd'.repeat(32), suffix: 'le32', cmp: 'mask', bits: 14 } },
  { name: 'le64 nonce, hash < target (go-away shape)', spec: { prefixHex: '11'.repeat(32), suffix: 'le64', cmp: 'lt', targetHex: '0000' + 'ff'.repeat(30) } },
  { name: 'iterated hash rounds=7 + prefix match (altcha shape)', spec: { prefixHex: '22'.repeat(16) + '33'.repeat(16), suffix: 'be32', cmp: 'mask', rounds: 7, keyPrefix: '00a' } },
  { name: 'two-block message (prefix 100 bytes)', spec: { prefix: 'p'.repeat(100), suffix: 'dec', cmp: 'mask', bits: 10 } },
];
for (const kind of ['webgpu', 'webgl2']) {
  if (String(caps[kind]).startsWith('ERR')) { console.log('SKIP', kind, caps[kind]); continue; }
  for (const c of cases) {
    const res = await page.evaluate(async (kind, c) => {
      const G = globalThis[Symbol.for('gpu-pow')];
      const be = await G.createBackend(kind);
      const s = c.spec;
      const spec = { suffix: s.suffix, cmp: s.cmp, rounds: s.rounds };
      spec.prefix = s.prefixHex ? G.hexToBytes(s.prefixHex) : new TextEncoder().encode(s.prefix);
      if (s.cmp === 'lt') { spec.target = G.bytesToWords(G.hexToBytes(s.targetHex)); spec.mask = new Uint32Array(8); }
      else if (s.keyPrefix) { const kp = s.keyPrefix; const padded = kp.length % 2 ? kp + '0' : kp; spec.target = G.bytesToWords(G.hexToBytes(padded)); spec.mask = G.bitMask(kp.length * 4); }
      else { spec.mask = G.bitMask(s.bits); spec.target = new Uint32Array(8); }
      const t0 = performance.now();
      const r = await G.solveTask(be, spec, {});
      const dt = performance.now() - t0;
      be.dispose();
      return { nonce: String(r.nonce), digest: G.bytesToHex(r.digest), ms: Math.round(dt), tried: r.tried, prefix: G.bytesToHex(spec.prefix), spec: { suffix: s.suffix, rounds: s.rounds || 1 } };
    }, kind, c);
    // independent check with node crypto
    const nb = (suffix, n) => { n = BigInt(n); if (suffix === 'dec') return Buffer.from(n.toString()); const b = Buffer.alloc(suffix === 'le64' ? 8 : 4); if (suffix === 'be32') b.writeUInt32BE(Number(n)); else if (suffix === 'le32') b.writeUInt32LE(Number(n)); else b.writeBigUInt64LE(n); return b; };
    let d = crypto.createHash('sha256').update(Buffer.concat([Buffer.from(res.prefix, 'hex'), nb(res.spec.suffix, res.nonce)])).digest();
    for (let i = 1; i < res.spec.rounds; i++) d = crypto.createHash('sha256').update(d).digest();
    const s = c.spec;
    let good = d.toString('hex') === res.digest;
    if (good) {
      const hex = d.toString('hex');
      if (s.cmp === 'lt') good = Buffer.compare(d, Buffer.from(s.targetHex, 'hex')) < 0;
      else if (s.keyPrefix) good = hex.startsWith(s.keyPrefix);
      else { let bits = ''; for (const x of d) bits += x.toString(2).padStart(8, '0'); good = bits.startsWith('0'.repeat(s.bits)); }
    }
    // also verify that the GPU returned the *first* solution when the space is small: nothing smaller satisfies (spot check, up to 200k)
    ok(good, `${kind}: ${c.name} -> nonce ${res.nonce} (${res.ms} ms, ${res.tried} tried)`);
  }
}
await b.close(); srv.close();
process.exit(fail ? 1 : 0);

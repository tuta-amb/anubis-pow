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

// Protocol tests that use the real upstream client code: the ALTCHA widget, Cap's worker.js, Basedflare's wk.js.
// Each solution is verified server-side style in node, independent of the userscript.
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { launch, script } from './lib.mjs';

const ALT = process.env.ALTCHA_DIR || '/tmp/altcha';
const CAP = process.env.CAP_DIR || '/tmp/cap';
const HAP = process.env.HAP_DIR || '/tmp/haproxy-protection';
const lib = await import(`${ALT}/dist/lib/index.js`);
const secret = 'test-secret-0123456789';
const sha = (b) => crypto.createHash('sha256').update(b).digest();
let fail = 0;
const ok = (c, msg) => { console.log(c ? 'PASS' : 'FAIL', msg); if (!c) fail++; };

const altCost = Number(process.env.ALT_COST || 200);
const challenges = new Map();
const srv = http.createServer(async (q, r) => {
  const u = new URL(q.url, 'http://x');
  const send = (type, body) => { r.setHeader('content-type', type); r.end(body); };
  if (u.pathname === '/') return send('text/html', `<!doctype html><title>t</title><body>
    <script type="module" src="/altcha.js"></script>
    <altcha-widget id="w" auto="onload" workers="4" challenge="/challenge?mode=${u.searchParams.get('mode') || 'uint32'}"></altcha-widget>
    <script>document.getElementById('w').addEventListener('verified', (e) => { window.__payload = e.detail.payload; });
    document.getElementById('w').addEventListener('error', (e) => { window.__err = String(e.detail && e.detail.error || 'err'); });</script></body>`);
  if (u.pathname === '/altcha.js') return send('text/javascript', fs.readFileSync(`${ALT}/dist/main/altcha.js`));
  if (u.pathname === '/challenge') {
    const mode = u.searchParams.get('mode');
    const c = await lib.createChallenge({ algorithm: 'SHA-256', cost: altCost, deriveKey: lib.sha.deriveKey, hmacSignatureSecret: secret, keyPrefix: '0000', keyLength: 32, counterMode: mode });
    challenges.set(c.signature, c);
    return send('application/json', JSON.stringify(c));
  }
  if (u.pathname === '/altcha-sha-worker.js') return send('text/javascript', fs.readFileSync(`${ALT}/dist/workers/sha.js`));
  if (u.pathname === '/worker-cap.js') return send('text/javascript', fs.readFileSync(`${CAP}/widget/src/src/worker.js`));
  if (u.pathname === '/wk.js') return send('text/javascript', fs.readFileSync(`${HAP}/src/js/wk.js`));
  if (u.pathname === '/blank') return send('text/html', '<!doctype html><title>blank</title>');
  r.statusCode = 404; r.end('nf');
}).listen(0);
const base = `http://localhost:${srv.address().port}`;

async function withPage(fn, { withScript = true } = {}) {
  const b = await launch();
  const page = await b.newPage();
  const logs = [];
  page.on('console', (m) => logs.push(m.text()));
  if (withScript) await page.evaluateOnNewDocument(script);
  try { return await fn(page, logs); } finally { await b.close(); }
}

// --- ALTCHA widget (real dist build) ---
for (const mode of ['uint32']) {
  const r = await withPage(async (page, logs) => {
    await page.goto(`${base}/?mode=${mode}`);
    const t0 = Date.now();
    await page.waitForFunction(() => window.__payload || window.__err, { timeout: 60000 }).catch(() => {});
    return { payload: await page.evaluate(() => window.__payload), err: await page.evaluate(() => window.__err), ms: Date.now() - t0, logs: logs.filter((l) => l.includes('[gpu-pow]')) };
  });
  let verified = false;
  if (r.payload) {
    const p = JSON.parse(Buffer.from(r.payload, 'base64').toString());
    const res = await lib.verifySolution({ challenge: p.challenge, solution: p.solution, deriveKey: lib.sha.deriveKey, hmacSignatureSecret: secret, counterMode: mode });
    verified = res.verified === true;
  }
  ok(verified && r.logs.some((l) => /altcha-sha256 solved/.test(l)), `ALTCHA widget SHA-256 cost ${altCost}, counterMode ${mode}: verified by altcha lib=${verified} ${r.ms}ms ${r.logs.join(' | ')} ${r.err || ''}`);
}

// --- ALTCHA counterMode 'string' (v1-style challenges), real dist/workers/sha.js ---
{
  const c = await lib.createChallenge({ algorithm: 'SHA-256', cost: 50, deriveKey: lib.sha.deriveKey, hmacSignatureSecret: secret, keyPrefix: '000', keyLength: 32, counterMode: 'string' });
  const r = await withPage(async (page, logs) => {
    await page.goto(`${base}/blank`);
    const out = await page.evaluate(async (base, c) => {
      const code = await (await fetch(base + '/altcha-sha-worker.js')).text();
      const w = new Worker(URL.createObjectURL(new Blob([code], { type: 'text/javascript' })));
      return await new Promise((res) => { w.onmessage = (e) => res(e.data); w.postMessage({ type: 'work', challenge: c, counterMode: 'string', counterStart: 0, counterStep: 1, timeout: 60000 }); });
    }, base, c);
    return { out, logs: logs.filter((l) => l.includes('[gpu-pow]')) };
  });
  const res = await lib.verifySolution({ challenge: c, solution: r.out, deriveKey: lib.sha.deriveKey, hmacSignatureSecret: secret, counterMode: 'string' });
  ok(res.verified && r.logs.some((l) => /altcha-sha256 solved/.test(l)), `ALTCHA sha worker, counterMode string, odd-length keyPrefix: counter ${r.out.counter} verified=${res.verified} ${r.logs.join(' | ')}`);
}

// --- Cap.js legacy sha256 worker (real worker.js) ---
{
  const salt = crypto.randomBytes(16).toString('hex'); const target = 'ab3';
  const r = await withPage(async (page, logs) => {
    await page.goto(`${base}/blank`);
    const out = await page.evaluate(async (base, salt, target) => {
      const code = await (await fetch(base + '/worker-cap.js')).text();
      const w = new Worker(URL.createObjectURL(new Blob([code], { type: 'text/javascript' })));
      return await new Promise((res) => { w.onmessage = (e) => { if (e.data && e.data.found !== undefined) res(e.data); }; w.postMessage({ salt, target }); });
    }, base, salt, target);
    return { out, logs: logs.filter((l) => l.includes('[gpu-pow]')) };
  });
  const good = r.out.found && sha(salt + r.out.nonce).toString('hex').startsWith(target);
  ok(good && r.logs.some((l) => /capjs-sha256 solved/.test(l)), `Cap.js sha256 worker, odd-length target "${target}": nonce ${r.out.nonce} valid=${good} ${r.logs.join(' | ')}`);
}

// --- Basedflare / haproxy-protection worker (real wk.js) ---
{
  const userkey = crypto.randomBytes(8).toString('hex'), challenge = crypto.randomBytes(8).toString('hex');
  const diff = 20, diffString = '0'.repeat(Math.floor(diff / 8));
  const r = await withPage(async (page, logs) => {
    await page.goto(`${base}/blank`);
    const out = await page.evaluate(async (base, a) => {
      const code = await (await fetch(base + '/wk.js')).text();
      const workers = [0, 1].map(() => new Worker(URL.createObjectURL(new Blob([code], { type: 'text/javascript' }))));
      return await new Promise((res) => {
        workers.forEach((w, id) => { w.onmessage = (e) => { if (e.data.length === 2) res(e.data); }; w.postMessage([a.userkey, a.challenge, a.diff, a.diffString, { mode: 'sha256' }, id, 2]); });
      });
    }, base, { userkey, challenge, diff, diffString });
    return { out, logs: logs.filter((l) => l.includes('[gpu-pow]')) };
  });
  const hash = sha(userkey + challenge + r.out[1]).toString('hex');
  // the page rule from wk.js
  const good = hash.startsWith(diffString) && ((parseInt(hash[diffString.length], 16) & (0xff >> (((diffString.length + 1) * 8) - diff))) === 0);
  ok(good && r.logs.some((l) => /haproxy-protection-sha256 solved/.test(l)), `Basedflare/haproxy-protection sha256 worker (diff ${diff}): i=${r.out[1]} valid=${good} ${r.logs.join(' | ')}`);
}

// --- unsupported flavours are forwarded to the page's own worker untouched ---
{
  const r = await withPage(async (page, logs) => {
    await page.goto(`${base}/blank`);
    return await page.evaluate(async () => {
      const code = 'onmessage = (e) => postMessage({ echo: e.data });';
      const w = new Worker(URL.createObjectURL(new Blob([code])));
      const probes = [
        { data: 'ab', difficulty: 4, algorithm: 'argon2id', module: {}, nonce: 0, threads: 1 }, // anubis argon2id/hashx shape
        { salt: 's', target: 't', kind: 'hashwx' },
        ['k', 'c', 20, '00', { mode: 'argon2' }, 0, 1],
        { type: 'work', challenge: { parameters: { algorithm: 'SHA-512', salt: '00', nonce: '00', keyPrefix: '00' } } },
        { type: 'work', challenge: { parameters: { algorithm: 'PBKDF2/SHA-256', salt: '00', nonce: '00', keyPrefix: '00' } } },
        { hello: 'world' },
      ];
      const got = [];
      for (const p of probes) { const r = await new Promise((res) => { w.onmessage = (e) => res(e.data); w.postMessage(p); }); got.push(!!r.echo); }
      return got;
    });
  });
  ok(r.every(Boolean), 'unsupported flavours (anubis argon2id/hashx, cap hashwx, haproxy argon2, altcha SHA-512/PBKDF2, unrelated) reach the real worker untouched');
}
srv.close();
process.exit(fail ? 1 : 0);

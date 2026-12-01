// Live tests against real Anubis v1.28.2 and go-away servers, driven by headless Chrome with the userscript injected.
import { spawn, execSync } from 'node:child_process';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { launch, script } from './lib.mjs';

const LIVE = process.env.LIVE_DIR || '/tmp/live';
const procs = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const up = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end('<!doctype html><title>UPSTREAM</title><h1 id="ok">UPSTREAM OK</h1>'); }).listen(9100, '127.0.0.1');
const key = crypto.randomBytes(32).toString('hex');
const start = (cmd, args, env) => { const p = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] }); p.stderr.on('data', () => {}); p.stdout.on('data', () => {}); procs.push(p); return p; };
start(`${LIVE}/anubis-1.28.2-linux-amd64/bin/anubis`, [], { BIND: ':8923', TARGET: 'http://127.0.0.1:9100', ED25519_PRIVATE_KEY_HEX: key, POLICY_FNAME: new URL('./fixtures/anubis-fast.yaml', import.meta.url).pathname, DIFFICULTY: '5' });
start(`${LIVE}/anubis-1.28.2-linux-amd64/bin/anubis`, [], { BIND: ':8924', TARGET: 'http://127.0.0.1:9100', ED25519_PRIVATE_KEY_HEX: key, POLICY_FNAME: new URL('./fixtures/anubis-sha256.yaml', import.meta.url).pathname });
start(`${LIVE}/go-away`, ['--bind', ':8925', '--backend', 'localhost:8925=http://127.0.0.1:9100', '--backend', '127.0.0.1:8925=http://127.0.0.1:9100', '--policy', new URL('./fixtures/goaway.yml', import.meta.url).pathname, '--client-ip-header', 'X-Real-Ip', '--policy-snippets', '/tmp/go-away/examples/snippets/'], {});
await sleep(2500);

let fail = 0;
const ok = (c, msg) => { console.log(c ? 'PASS' : 'FAIL', msg); if (!c) fail++; };

const NO_GPU = `Object.defineProperty(Navigator.prototype, 'gpu', { get() { return undefined; }, configurable: true }); for (const C of [HTMLCanvasElement, typeof OffscreenCanvas !== 'undefined' && OffscreenCanvas].filter(Boolean)) { const g = C.prototype.getContext; C.prototype.getContext = function (t, ...a) { return /webgl|gpu/.test(t) ? null : g.call(this, t, ...a); }; }`;
async function run(url, { withScript = true, args = [], timeout = 60000, noGpu = false } = {}) {
  const b = await launch(args);
  const page = await b.newPage();
  const logs = [];
  page.on('console', (m) => logs.push(m.text()));
  await page.setExtraHTTPHeaders({ 'X-Real-IP': '10.1.2.3' });
  if (noGpu === 'webgpu') await page.evaluateOnNewDocument(`Object.defineProperty(Navigator.prototype, 'gpu', { get() { return undefined; }, configurable: true });`);
  else if (noGpu) await page.evaluateOnNewDocument(NO_GPU);
  if (withScript) await page.evaluateOnNewDocument(script);
  const t0 = Date.now();
  let passed = false, err = '';
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded' });
    await page.waitForFunction(() => document.title === 'UPSTREAM', { timeout });
    passed = true;
  } catch (e) { err = String(e.message).slice(0, 200); }
  const text = await page.evaluate(() => document.body && document.body.innerText.slice(0, 300)).catch(() => '');
  await b.close();
  return { passed, ms: Date.now() - t0, logs: logs.filter((l) => l.includes('[gpu-pow]')), err, text };
}

const tests = [
  ['Anubis fast (difficulty 5), GPU', 'http://localhost:8923/', {}, /anubis-fast solved/],
  ['Anubis sha256 wasm (difficulty 18 bits), GPU', 'http://localhost:8924/', {}, /anubis-wasm-sha256 solved/],
  ['go-away js-pow-sha256 (difficulty 18), GPU', 'http://localhost:8925/', {}, /goaway-js-pow-sha256 solved/],
];
for (const [name, url, o, re] of tests) {
  const r = await run(url, o);
  ok(r.passed && r.logs.some((l) => re.test(l)), `${name}: passed=${r.passed} ${r.ms}ms ${r.logs.join(' | ')} ${r.err} ${r.passed ? '' : r.text}`);
}
// WebGL fallback only: hide WebGPU
for (const [name, url, o, re] of tests) {
  const r = await run(url, { ...o, noGpu: 'webgpu' });
  ok(r.passed, `${name} [webgpu disabled]: passed=${r.passed} ${r.ms}ms ${r.logs.join(' | ')} ${r.err}`);
}
// No GPU API at all: the page's own solver must run and pass, and the script must stay out of the way
for (const [name, url] of tests.slice(0, 1).concat(tests.slice(2))) {
  const r = await run(url, { noGpu: true, timeout: 90000 });
  ok(r.passed && !r.logs.some((l) => /solved/.test(l)), `${name} [no GPU APIs] page's own solver passes: passed=${r.passed} ${r.ms}ms ${r.logs.join(' | ')} ${r.err}`);
}
for (const p of procs) p.kill();
up.close();
process.exit(fail ? 1 : 0);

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

# gpu-pow userscript

Solves SHA-256 proof-of-work bot walls on the GPU from inside the browser.

> **Slop disclaimer.** This code was written by an AI at the account owner's request. It was tested only as
> described under [Tests](#tests) (headless Chrome 157 on a CPU-only Linux box using SwiftShader as the "GPU",
> against local copies of each server), not on real GPUs, Firefox, Safari or mobile. Read the code before you
> trust it with your browsing.

Install `dist/gpu-pow.user.js` in Tampermonkey / Violentmonkey (runs at `document-start`, `@grant none`, all sites,
all frames). Rebuild with `node build.mjs`.

## What it does

It replaces `window.Worker` with a thin wrapper. When a page posts a message to a worker that looks like one of the
supported SHA-256 jobs, the job runs on the GPU instead (WebGPU compute shader first, WebGL2 fragment shader if
there is no WebGPU). The answer is re-hashed on the CPU once before it is handed to the page, and the page's own
code carries on exactly as if its worker had answered. Anything else, including unsupported flavours of the same
walls, goes to the real worker untouched.

There is **no CPU fallback inside the script**. If neither WebGPU nor WebGL2 works, or the GPU result fails the check,
the job is forwarded to the page's own worker and the stock solver runs.

## Supported

| Wall | Flavour | Message the page posts | Source checked |
| --- | --- | --- | --- |
| Anubis | `fast`, `slow` | `{data, difficulty, nonce, threads}` | [`web/js/algorithms/fast.ts`, `web/js/worker/sha256.ts`](https://github.com/TecharoHQ/anubis/tree/v1.28.2/web/js) v1.28.2 |
| Anubis | `sha256` (wasm) | `{data, difficulty, algorithm: "sha256", module, ...}` | [`wasm/pow/sha256/src/lib.rs`](https://github.com/TecharoHQ/anubis/blob/v1.28.2/wasm/pow/sha256/src/lib.rs) |
| go-away | `js-pow-sha256` | `{challenge, target, difficulty}` | [`embed/challenge/js-pow-sha256/static/load.mjs`](https://git.gammaspectra.live/git/go-away/src/branch/master/embed/challenge/js-pow-sha256/static/load.mjs) |
| Cap.js | sha256 protocol | `{salt, target}` | [`widget/src/src/worker.js`](https://github.com/tiagozip/cap/blob/main/widget/src/src/worker.js) |
| ALTCHA | `SHA-256` (any `cost`, `uint32` and `string` counters) | `{type: "work", challenge, ...}` | [`src/pow.ts`, `src/algorithms/sha.ts`](https://github.com/altcha-org/altcha) |
| Basedflare / haproxy-protection | sha256 mode | `[userkey, challenge, diff, diffString, opts, id, threads]` | [`src/js/wk.js`](https://github.com/fatchan/haproxy-protection/blob/master/src/js/wk.js) |

Anubis `metarefresh`/`preact` and go-away's refresh/cookie/resource-load runtimes involve no hashing, so the stock page
handles them.

## Not supported, and why

- **Anubis `argon2id` and `hashx` wasm.** Memory-hard and program-hard on purpose, no plain GPU kernel. Forwarded to the page.
- **Cap.js `hashwx`** (the newer Cap protocol, a HashX-style random-program puzzle run in wasm, see `solveHashwx` in Cap's `worker.js`). Not implemented. Forwarded.
- **ALTCHA** `SHA-384`, `SHA-512`, PBKDF2, scrypt, argon2id. The kernel is SHA-256 only. ALTCHA's own README says its Argon2/Scrypt modes exist to resist GPUs.
- **Basedflare `argon2` mode.** Same reason.
- **mCaptcha.** SHA-256 PoW ([pow_sha256](https://github.com/mCaptcha/pow_sha256)) but the hashed bytes are a serialized Rust struct produced inside its wasm. Not implemented, not verified.
- **Friendly Captcha.** v1 puzzles use BLAKE2b ([friendly-pow](https://github.com/FriendlyCaptcha/friendly-pow)), solvable in principle but not implemented. v2 combines the puzzle with risk signals ([docs](https://developer.friendlycaptcha.com/docs/v2/risk-intelligence/)).
- **Anteroom.** `sha256(challenge + nonce) < threshold`, but it is solved in a service worker or on the page's main thread with WebCrypto ([`core.js`](https://github.com/radiustechsystems/anteroom/blob/main/internal/gate/assets/core.js)), so there is no `Worker` to hook.
- **Cloudflare Turnstile / challenge pages, hCaptcha.** These are not PoW. They run browser-environment checks and telemetry, and hCaptcha's payloads are encrypted and server-pinned ([Cloudflare docs](https://developers.cloudflare.com/cloudflare-challenges/concepts/how-challenges-work/), [Turnstile announcement](https://blog.cloudflare.com/turnstile-private-captcha-alternative/)). No hashing to offload.

## Limits

- Messages up to 236 bytes of prefix (4 SHA-256 blocks). Longer jobs are forwarded.
- `decimal`, `u32` nonces stop at 2^32. Difficulties that need more than that are forwarded after the space is exhausted.
- Works on pages that create the worker from the page's own JS. A strict CSP is not a problem for the GPU path (no worker is spawned for GPU jobs), but the real worker is still created eagerly by the wrapper.

## Tests

```sh
cd userscript && npm i && npm test
```

- `test/backends.mjs`: every kernel mode (decimal / u32 BE / u32 LE / u64 LE nonce, masked-prefix and less-than checks, iterated hashing, 2-block messages) on WebGPU and WebGL2, each answer re-checked with node's `crypto`.
- `test/live.mjs`: real Anubis v1.28.2 (`fast`, `sha256`) and real go-away servers behind headless Chrome, with WebGPU, with WebGL2 only, and with no GPU API (the page's own solver must pass and the script must not interfere). Needs the Anubis release binary and a go-away build in `$LIVE_DIR` (default `/tmp/live`) and go-away's `examples/snippets` in `/tmp/go-away`.
- `test/protocols.mjs`: the real ALTCHA widget (verified with ALTCHA's own `verifySolution`), ALTCHA's, Cap's and Basedflare's real worker scripts, and a check that unsupported flavours reach the real worker.

SwiftShader is a software renderer, so these runs prove correctness and the wiring, not GPU speed.

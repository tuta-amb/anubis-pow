import fs from 'node:fs';
const parts = ['sha256', 'shaders', 'backends', 'tasks', 'protocols', 'hook'].map((n) => fs.readFileSync(new URL(`./src/${n}.js`, import.meta.url), 'utf8'));
const header = fs.readFileSync(new URL('./src/header.txt', import.meta.url), 'utf8');
const body = `(function () {
'use strict';
${parts.join('\n')}
const api = { sha256, buildTask, solveTask, createBackend, gpuSearch, matchProtocol, installHook, hexToBytes, bytesToHex, concat, nonceBytes, digestFor, digestOk, bitMask, bytesToWords };
globalThis[Symbol.for('gpu-pow')] = api;
if (!globalThis.__GPU_POW_NO_HOOK__) installHook(globalThis);
})();
`;
fs.mkdirSync(new URL('./dist/', import.meta.url), { recursive: true });
fs.writeFileSync(new URL('./dist/gpu-pow.user.js', import.meta.url), header + body);
console.log('built', (header + body).length, 'bytes');

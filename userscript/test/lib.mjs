import puppeteer from 'puppeteer-core';
import fs from 'node:fs';
export const script = fs.readFileSync(new URL('../dist/gpu-pow.user.js', import.meta.url), 'utf8');
export async function launch(extra = []) {
  return puppeteer.launch({
    executablePath: '/usr/bin/google-chrome', headless: 'new',
    args: ['--no-sandbox', '--enable-unsafe-webgpu', '--enable-unsafe-swiftshader', '--use-angle=swiftshader', '--use-webgpu-adapter=swiftshader',
      '--enable-features=Vulkan,WebGPU', '--ignore-gpu-blocklist', '--allow-insecure-localhost', ...extra],
  });
}

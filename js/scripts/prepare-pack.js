#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ensureWasmBuilt } from './build-wasm.js';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(SCRIPT_DIR, '..');
const REPO_ROOT = path.resolve(PKG_ROOT, '..');

// 1. Build universal freestanding WebAssembly artifact into `js/wasm/decaf448.wasm`.
const wasmOut = ensureWasmBuilt({ distOut: true, forceRebuild: true });
console.log(`[prepack] Staged ${wasmOut} (${fs.statSync(wasmOut).size} bytes)`);

// 2. Ensure `js/LICENSE` is present inside the published tarball.
const rootLicense = path.join(REPO_ROOT, 'LICENSE');
const pkgLicense = path.join(PKG_ROOT, 'LICENSE');
if (fs.existsSync(rootLicense) && !fs.existsSync(pkgLicense)) {
  fs.copyFileSync(rootLicense, pkgLicense);
  console.log('[prepack] Copied root LICENSE into js/LICENSE');
}

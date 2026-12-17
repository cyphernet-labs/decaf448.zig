#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(SCRIPT_DIR, '..');
const REPO_ROOT = path.resolve(PKG_ROOT, '..');

const EXPORTED_SYMBOLS = [
  'decaf448_scalar_validate',
  'decaf448_scalar_reduce_wide',
  'decaf448_scalar_add',
  'decaf448_scalar_sub',
  'decaf448_scalar_mul',
  'decaf448_scalar_neg',
  'decaf448_element_identity',
  'decaf448_element_generator',
  'decaf448_element_validate',
  'decaf448_element_equal',
  'decaf448_element_add',
  'decaf448_element_sub',
  'decaf448_element_neg',
  'decaf448_element_scalarmul',
  'decaf448_element_scalarmul_base',
  'decaf448_seckey_validate',
  'decaf448_pubkey_validate',
  'decaf448_pubkey_from_seckey',
  'decaf448_seckey_tweak_add',
  'decaf448_pubkey_tweak_add',
  'decaf448_zeroize',
];

function fnv1a64Hex(input) {
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  const bytes = Buffer.from(input, 'utf8');
  for (let i = 0; i < bytes.length; i++) {
    hash ^= BigInt(bytes[i]);
    hash = (hash * prime) & mask;
  }
  return hash.toString(16).padStart(16, '0');
}

function findZigExecutable() {
  const explicit = process.env.ZIG;
  if (explicit && explicit.length > 0 && fs.existsSync(explicit)) {
    return explicit;
  }
  const pathDirs = (process.env.PATH ?? '').split(path.delimiter).filter(Boolean);
  const candidates = [...pathDirs, '/opt/homebrew/bin', '/usr/local/bin', '/usr/bin'];
  const exeName = process.platform === 'win32' ? 'zig.exe' : 'zig';
  for (const dir of candidates) {
    const full = path.join(dir, exeName);
    if (fs.existsSync(full)) {
      return full;
    }
  }
  throw new Error(
    'Failed to locate `zig` executable (install Zig 0.17.1+, set ZIG=/path/to/zig, or set DECAF448_WASM_PATH)',
  );
}

function collectSourceFingerprint(dirs) {
  const records = [];
  for (const dir of dirs) {
    if (!fs.existsSync(dir)) continue;
    const real = fs.realpathSync(dir);
    for (const entry of fs.readdirSync(real).sort()) {
      if (!entry.endsWith('.zig') && !entry.endsWith('.h')) continue;
      const full = path.join(real, entry);
      const stat = fs.statSync(full);
      if (stat.isFile()) {
        records.push(`${entry}:${stat.size}:${Math.trunc(stat.mtimeMs)}`);
      }
    }
  }
  return records.join('|');
}

function resolveSources() {
  const bundledZig = path.join(PKG_ROOT, 'zig');
  const bundledCApi = path.join(bundledZig, 'src', 'c_api.zig');
  if (fs.existsSync(bundledCApi)) {
    return {
      srcDir: fs.realpathSync(path.join(bundledZig, 'src')),
      includeDir: fs.realpathSync(path.join(bundledZig, 'include')),
    };
  }
  const repoCApi = path.join(REPO_ROOT, 'src', 'c_api.zig');
  if (fs.existsSync(repoCApi)) {
    return {
      srcDir: path.join(REPO_ROOT, 'src'),
      includeDir: path.join(REPO_ROOT, 'include'),
    };
  }
  throw new Error(
    'Zig sources not found and prebuilt wasm/decaf448.wasm is missing; run `npm run build:wasm` or set DECAF448_WASM_PATH',
  );
}

/**
 * Resolves or compiles `decaf448.wasm` on demand using Zig `0.17.1+`.
 *
 * Resolution order:
 * 1. `DECAF448_WASM_PATH` environment variable (explicit `.wasm` file path)
 * 2. `DECAF448_LIB_DIR` environment variable (`<dir>/decaf448.wasm`)
 * 3. Bundled `js/wasm/decaf448.wasm` (unless `forceRebuild` or `distOut` is set)
 * 4. Cached `wasm32-freestanding` build under `os.tmpdir()` compiled via `zig build-exe`
 */
export function ensureWasmBuilt({ distOut = false, forceRebuild = false } = {}) {
  if (!distOut && !forceRebuild) {
    const explicitWasm = process.env.DECAF448_WASM_PATH;
    if (explicitWasm && fs.existsSync(explicitWasm)) {
      return explicitWasm;
    }
    const libDir = process.env.DECAF448_LIB_DIR;
    if (libDir) {
      const candidate = path.join(libDir, 'decaf448.wasm');
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    }
    const distWasm = path.join(PKG_ROOT, 'wasm', 'decaf448.wasm');
    if (fs.existsSync(distWasm)) {
      return distWasm;
    }
  }

  const zigBin = findZigExecutable();
  const optimize = process.env.DECAF448_ZIG_OPTIMIZE || 'ReleaseSmall';
  const { srcDir, includeDir } = resolveSources();

  const fingerprint = collectSourceFingerprint([srcDir, includeDir]);
  const cacheHash = fnv1a64Hex(`decaf448-wasm-0.2.0|${optimize}|${fingerprint}`);
  const cacheDir = path.join(os.tmpdir(), `decaf448-wasm-${cacheHash}`);
  const cachedWasm = path.join(cacheDir, 'decaf448.wasm');

  const outPath = distOut ? path.join(PKG_ROOT, 'wasm', 'decaf448.wasm') : cachedWasm;

  if (!forceRebuild && fs.existsSync(outPath)) {
    return outPath;
  }

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  const localCache = path.join(cacheDir, 'zig-local-cache');
  const globalCache = path.join(cacheDir, 'zig-global-cache');
  fs.mkdirSync(localCache, { recursive: true });
  fs.mkdirSync(globalCache, { recursive: true });

  const tmpOut = `${outPath}.${process.pid}.tmp`;
  const args = [
    'build-exe',
    '-fno-entry',
    '-fstrip',
    ...EXPORTED_SYMBOLS.map((sym) => `--export=${sym}`),
    '-target',
    'wasm32-freestanding',
    `-O${optimize}`,
    `-femit-bin=${tmpOut}`,
    `-Mroot=${path.join(srcDir, 'c_api.zig')}`,
  ];

  execFileSync(zigBin, args, {
    stdio: 'inherit',
    env: {
      ...process.env,
      ZIG_LOCAL_CACHE_DIR: localCache,
      ZIG_GLOBAL_CACHE_DIR: globalCache,
    },
  });

  fs.renameSync(tmpOut, outPath);
  return outPath;
}

const isCli =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isCli) {
  const args = new Set(process.argv.slice(2));
  const distOut = args.has('--dist');
  const forceRebuild = args.has('--force');
  const out = ensureWasmBuilt({ distOut, forceRebuild });
  const sizeBytes = fs.statSync(out).size;
  console.log(`Built ${out} (${sizeBytes} bytes)`);
}

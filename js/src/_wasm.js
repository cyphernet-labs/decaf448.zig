// Low-level freestanding WebAssembly runtime, linear-memory scratch arena, and
// C ABI layout definitions for `libdecaf448` (`include/decaf448.h`), plus
// reusable `createWasmRuntime` / `ScratchArena` / `defLayout` primitives for
// downstream Decaf448 protocol packages (`x448decaf`, `schnorr448`).

export const DECAF448_SCALAR_LEN = 56;
export const DECAF448_WIDE_SCALAR_LEN = 112;
export const DECAF448_ELEMENT_LEN = 56;
export const DECAF448_PUBKEY_LEN = 56;

export const DECAF448_OK = 0;
export const DECAF448_ERR_NULL_PTR = -1;
export const DECAF448_ERR_INVALID_SCALAR = -2;
export const DECAF448_ERR_INVALID_ELEMENT = -3;
export const DECAF448_ERR_INVALID_KEY = -4;
export const DECAF448_ERR_INVALID_TWEAK = -5;
export const DECAF448_ERR_NOT_EQUAL = -6;

export const NULL_PTR = 0;

/**
 * Defines a flat, alignment-1 C ABI struct layout descriptor verified at load time.
 */
export function defLayout(name, size, fields) {
  let cursor = 0;
  for (const [, desc] of Object.entries(fields)) {
    if (desc.offset !== cursor) {
      throw new Error(`ABI layout mismatch in ${name}: expected offset ${cursor}, got ${desc.offset}`);
    }
    cursor += desc.size;
  }
  if (cursor !== size) {
    throw new Error(`ABI size mismatch in ${name}: expected ${size}, got ${cursor}`);
  }
  return Object.freeze({ name, size, align: 1, fields: Object.freeze(fields) });
}

export const LAYOUTS = Object.freeze({
  decaf448_scalar_t: defLayout('decaf448_scalar_t', 56, {
    bytes: { offset: 0, size: 56 },
  }),
  decaf448_wide_scalar_t: defLayout('decaf448_wide_scalar_t', 112, {
    bytes: { offset: 0, size: 112 },
  }),
  decaf448_element_t: defLayout('decaf448_element_t', 56, {
    bytes: { offset: 0, size: 56 },
  }),
  decaf448_seckey_t: defLayout('decaf448_seckey_t', 56, {
    bytes: { offset: 0, size: 56 },
  }),
  decaf448_pubkey_t: defLayout('decaf448_pubkey_t', 56, {
    bytes: { offset: 0, size: 56 },
  }),
  decaf448_tweak_t: defLayout('decaf448_tweak_t', 56, {
    bytes: { offset: 0, size: 56 },
  }),
});

export const REQUIRED_EXPORTS = Object.freeze([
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
]);

const WASM_PAGE_BYTES = 65536;
const DEFAULT_SCRATCH_PAGES = 2; // 128 KiB isolated above Wasm stack

function toWasmByteSource(source) {
  if (source instanceof WebAssembly.Module) {
    return source;
  }
  if (ArrayBuffer.isView(source)) {
    return new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
  }
  if (source instanceof ArrayBuffer) {
    return new Uint8Array(source);
  }
  throw new TypeError(
    'initSync expects a Uint8Array, ArrayBuffer, or compiled WebAssembly.Module',
  );
}

/**
 * Scoped bump allocator in Wasm linear memory that unconditionally wipes every
 * allocated byte via `zeroizeFn(base, used)` in a `finally` block.
 */
export class ScratchArena {
  #memory;
  #zeroizeFn;
  #base;
  #offset;
  #limit;

  constructor(memory, zeroizeFn, base, limit) {
    this.#memory = memory;
    this.#zeroizeFn = zeroizeFn;
    this.#base = base >>> 0;
    this.#offset = base >>> 0;
    this.#limit = limit >>> 0;
  }

  get base() {
    return this.#base;
  }

  get used() {
    return (this.#offset - this.#base) >>> 0;
  }

  alloc(byteLen, align = 8) {
    if (byteLen === 0) {
      return this.#offset;
    }
    const mask = align - 1;
    const aligned = (this.#offset + mask) & ~mask;
    const next = aligned + byteLen;
    if (next > this.#limit) {
      throw new RangeError(
        `Wasm scratch arena exhausted (requested ${byteLen} bytes, available ${this.#limit - aligned} bytes)`,
      );
    }
    new Uint8Array(this.#memory.buffer, aligned, byteLen).fill(0);
    this.#offset = next;
    return aligned;
  }

  allocStruct(layout) {
    return this.alloc(layout.size, Math.max(layout.align, 8));
  }

  writeBytes(bytes, align = 8) {
    if (bytes.length === 0) {
      return this.alloc(1, align);
    }
    const ptr = this.alloc(bytes.length, align);
    new Uint8Array(this.#memory.buffer, ptr, bytes.length).set(bytes);
    return ptr;
  }

  writeStructBytes(layout, bytes) {
    if (bytes.length !== layout.size) {
      throw new RangeError(
        `Expected ${layout.size} bytes for ${layout.name}, got ${bytes.length}`,
      );
    }
    return this.writeBytes(bytes, Math.max(layout.align, 8));
  }

  readBytes(ptr, byteLen) {
    const out = new Uint8Array(byteLen);
    if (byteLen > 0) {
      out.set(new Uint8Array(this.#memory.buffer, ptr, byteLen));
    }
    return out;
  }

  copyInto(ptr, target) {
    if (target.length > 0) {
      target.set(new Uint8Array(this.#memory.buffer, ptr, target.length));
    }
  }

  view(ptr, byteLen) {
    return new Uint8Array(this.#memory.buffer, ptr, byteLen);
  }

  wipeAndRelease() {
    const used = this.#offset - this.#base;
    if (used > 0) {
      this.#zeroizeFn(this.#base, used);
      this.#offset = this.#base;
    }
  }
}

/**
 * Creates an isolated freestanding Wasm FFI runtime with a scratch arena
 * allocated strictly above `__stack_pointer` so Zig C ABI stack frames and
 * JS-staged arguments never alias.
 *
 * Exported from `decaf448/wasm` so downstream packages (`x448decaf`, `schnorr448`)
 * can share the exact same Wasm instantiation and scratch-arena engine.
 */
export function createWasmRuntime({
  name = 'decaf448',
  requiredExports = REQUIRED_EXPORTS,
  zeroizeSymbol = 'decaf448_zeroize',
  scratchPages = DEFAULT_SCRATCH_PAGES,
} = {}) {
  let wasmExports = null;
  let wasmMemory = null;
  let scratchBase = 0;
  let scratchOffset = 0;
  let scratchLimit = 0;

  function initSync(wasmSource) {
    if (wasmExports !== null) {
      return wasmExports;
    }
    const input = toWasmByteSource(wasmSource);
    const mod = input instanceof WebAssembly.Module ? input : new WebAssembly.Module(input);
    const instance = new WebAssembly.Instance(mod, {});
    const exp = instance.exports;

    if (!(exp.memory instanceof WebAssembly.Memory)) {
      throw new Error(`${name}.wasm does not export WebAssembly.Memory`);
    }
    for (const sym of requiredExports) {
      if (typeof exp[sym] !== 'function') {
        throw new Error(`${name}.wasm is missing required C ABI export: ${sym}`);
      }
    }
    if (typeof exp[zeroizeSymbol] !== 'function') {
      throw new Error(`${name}.wasm is missing zeroize export: ${zeroizeSymbol}`);
    }

    const memory = exp.memory;
    const prevPages = memory.grow(scratchPages);
    const base = prevPages * WASM_PAGE_BYTES;
    const limit = memory.buffer.byteLength;

    if (exp.__stack_pointer instanceof WebAssembly.Global) {
      const sp = exp.__stack_pointer.value >>> 0;
      if (sp > base) {
        throw new Error(
          `Unexpected Wasm __stack_pointer (${sp}) above grown linear memory base (${base})`,
        );
      }
    }

    wasmMemory = memory;
    scratchBase = base;
    scratchOffset = base;
    scratchLimit = limit;
    wasmExports = exp;
    return wasmExports;
  }

  function isInitialized() {
    return wasmExports !== null;
  }

  function ensureInitialized() {
    if (wasmExports === null) {
      throw new Error(
        `${name} WebAssembly module is not initialized; call initSync(wasmBytes) first in browser/edge runtimes`,
      );
    }
    return wasmExports;
  }

  function withScratch(fn) {
    const exp = ensureInitialized();
    const savedOffset = scratchOffset;
    const arena = new ScratchArena(wasmMemory, exp[zeroizeSymbol], savedOffset, scratchLimit);
    try {
      const res = fn(arena, exp);
      scratchOffset = savedOffset + arena.used;
      return res;
    } finally {
      arena.wipeAndRelease();
      scratchOffset = savedOffset;
    }
  }

  const raw = new Proxy(
    {},
    {
      get(_target, prop) {
        if (prop === 'memory') {
          ensureInitialized();
          return wasmMemory;
        }
        const exp = ensureInitialized();
        return exp[prop];
      },
    },
  );

  return Object.freeze({
    initSync,
    isInitialized,
    ensureInitialized,
    withScratch,
    raw,
  });
}

const defaultRuntime = createWasmRuntime({
  name: 'decaf448',
  requiredExports: REQUIRED_EXPORTS,
  zeroizeSymbol: 'decaf448_zeroize',
});

export const initSync = defaultRuntime.initSync;
export const isInitialized = defaultRuntime.isInitialized;
export const ensureInitialized = defaultRuntime.ensureInitialized;
export const withScratch = defaultRuntime.withScratch;
export const raw = defaultRuntime.raw;

// Automatic synchronous initialization on Node.js, Deno, and Bun.
const isServerJsRuntime =
  typeof process !== 'undefined' &&
  process.versions != null &&
  typeof process.versions.node === 'string';

if (isServerJsRuntime && !isInitialized()) {
  const fs = await import('node:fs');
  const distUrl = new URL('../wasm/decaf448.wasm', import.meta.url);
  const explicitPath = process.env.DECAF448_WASM_PATH;

  if (explicitPath && fs.existsSync(explicitPath)) {
    initSync(fs.readFileSync(explicitPath));
  } else if (fs.existsSync(distUrl)) {
    initSync(fs.readFileSync(distUrl));
  } else {
    const { ensureWasmBuilt } = await import('../scripts/build-wasm.js');
    const wasmPath = ensureWasmBuilt({ distOut: false });
    initSync(fs.readFileSync(wasmPath));
  }
}

import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { ensureWasmBuilt } from '../scripts/build-wasm.js';
import {
  DECAF448_ELEMENT_LEN,
  DECAF448_ERR_INVALID_ELEMENT,
  DECAF448_ERR_INVALID_KEY,
  DECAF448_ERR_INVALID_SCALAR,
  DECAF448_ERR_INVALID_TWEAK,
  DECAF448_ERR_NOT_EQUAL,
  DECAF448_ERR_NULL_PTR,
  DECAF448_OK,
  DECAF448_PUBKEY_LEN,
  DECAF448_SCALAR_LEN,
  DECAF448_WIDE_SCALAR_LEN,
  LAYOUTS,
  NULL_PTR,
  REQUIRED_EXPORTS,
  createWasmRuntime,
  raw,
  withScratch,
} from '../src/_wasm.js';

test('wasm module has zero imports and exports all 21 decaf448 C ABI functions', () => {
  const wasmPath = ensureWasmBuilt({ distOut: false });
  const mod = new WebAssembly.Module(fs.readFileSync(wasmPath));
  assert.deepEqual(WebAssembly.Module.imports(mod), []);

  const exportNames = new Set(WebAssembly.Module.exports(mod).map((e) => e.name));
  assert.ok(exportNames.has('memory'));
  for (const sym of REQUIRED_EXPORTS) {
    assert.ok(exportNames.has(sym), `missing export ${sym}`);
  }
  assert.equal(REQUIRED_EXPORTS.length, 21);

  const customRuntime = createWasmRuntime();
  assert.equal(customRuntime.isInitialized(), false);
  customRuntime.initSync(mod);
  assert.equal(customRuntime.isInitialized(), true);
});

test('C ABI struct layouts, null pointer guards, aliasing, and ScratchArena zeroization', () => {
  assert.equal(DECAF448_SCALAR_LEN, 56);
  assert.equal(DECAF448_WIDE_SCALAR_LEN, 112);
  assert.equal(DECAF448_ELEMENT_LEN, 56);
  assert.equal(DECAF448_PUBKEY_LEN, 56);

  assert.equal(DECAF448_OK, 0);
  assert.equal(DECAF448_ERR_NULL_PTR, -1);
  assert.equal(DECAF448_ERR_INVALID_SCALAR, -2);
  assert.equal(DECAF448_ERR_INVALID_ELEMENT, -3);
  assert.equal(DECAF448_ERR_INVALID_KEY, -4);
  assert.equal(DECAF448_ERR_INVALID_TWEAK, -5);
  assert.equal(DECAF448_ERR_NOT_EQUAL, -6);

  assert.equal(LAYOUTS.decaf448_scalar_t.size, 56);
  assert.equal(LAYOUTS.decaf448_wide_scalar_t.size, 112);
  assert.equal(LAYOUTS.decaf448_element_t.size, 56);
  assert.equal(LAYOUTS.decaf448_seckey_t.size, 56);
  assert.equal(LAYOUTS.decaf448_pubkey_t.size, 56);
  assert.equal(LAYOUTS.decaf448_tweak_t.size, 56);

  let leakedPtr = 0;
  assert.throws(() => {
    withScratch((arena, exp) => {
      const s = arena.allocStruct(LAYOUTS.decaf448_scalar_t);
      const w = arena.allocStruct(LAYOUTS.decaf448_wide_scalar_t);
      const e = arena.allocStruct(LAYOUTS.decaf448_element_t);
      const sk = arena.allocStruct(LAYOUTS.decaf448_seckey_t);
      arena.view(sk, 56)[0] = 1;
      const pk = arena.allocStruct(LAYOUTS.decaf448_pubkey_t);
      const tw = arena.allocStruct(LAYOUTS.decaf448_tweak_t);
      arena.view(tw, 56)[0] = 2;

      assert.equal(exp.decaf448_scalar_validate(NULL_PTR), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_scalar_reduce_wide(NULL_PTR, w), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_scalar_add(NULL_PTR, s, s), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_scalar_sub(NULL_PTR, s, s), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_scalar_mul(NULL_PTR, s, s), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_scalar_neg(NULL_PTR, s), DECAF448_ERR_NULL_PTR);

      assert.equal(exp.decaf448_element_identity(NULL_PTR), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_element_generator(NULL_PTR), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_element_validate(NULL_PTR), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_element_equal(NULL_PTR, e), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_element_add(NULL_PTR, e, e), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_element_sub(NULL_PTR, e, e), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_element_neg(NULL_PTR, e), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_element_scalarmul(NULL_PTR, e, s), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_element_scalarmul_base(NULL_PTR, s), DECAF448_ERR_NULL_PTR);

      assert.equal(exp.decaf448_seckey_validate(NULL_PTR), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_pubkey_validate(NULL_PTR), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_pubkey_from_seckey(NULL_PTR, sk), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_seckey_tweak_add(NULL_PTR, sk, tw), DECAF448_ERR_NULL_PTR);
      assert.equal(exp.decaf448_pubkey_tweak_add(NULL_PTR, pk, tw), DECAF448_ERR_NULL_PTR);
      exp.decaf448_zeroize(NULL_PTR, 56);

      // In-place pointer aliasing (`out === a === b`).
      arena.view(s, 56)[0] = 5;
      assert.equal(exp.decaf448_scalar_add(s, s, s), DECAF448_OK);
      assert.equal(arena.view(s, 56)[0], 10);

      assert.equal(exp.decaf448_pubkey_from_seckey(pk, sk), DECAF448_OK);
      assert.equal(exp.decaf448_seckey_tweak_add(sk, sk, tw), DECAF448_OK);
      assert.equal(exp.decaf448_pubkey_tweak_add(pk, pk, tw), DECAF448_OK);

      leakedPtr = arena.writeBytes(new Uint8Array(56).fill(0xa5));
      throw new Error('unwind-test');
    });
  }, /unwind-test/);

  const postWipe = new Uint8Array(raw.memory.buffer, leakedPtr, 56);
  assert.deepEqual(postWipe, new Uint8Array(56));
});

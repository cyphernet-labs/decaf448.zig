# `decaf448` — JavaScript & TypeScript WebAssembly Bindings

Zero-dependency ES module (`type: "module"`) and TypeScript (`.d.ts`) package for the RFC 9496 **Decaf448** prime-order elliptic curve group, scalar field arithmetic ($\mathbb{Z}_\ell$), canonical 56-byte keys, `KeyPair`, and homomorphic additive key tweaking—compiled directly from the freestanding Zig `libdecaf448` core to a zero-import **`wasm32-freestanding`** WebAssembly module (`wasm/decaf448.wasm`).

Works identically across **Node.js 20+**, **Deno**, **Bun**, **Browsers**, and **Edge Workers** (Cloudflare Workers, Vercel Edge), and exposes `./wasm` (`createWasmRuntime`, `ScratchArena`, `defLayout`, `LAYOUTS`) so downstream Decaf448 protocol packages (`x448decaf`, `schnorr448`) share the same linear-memory FFI engine without duplicating code.

## Highlights

- **Universal Freestanding WebAssembly**: Zero host imports (`WebAssembly.Module.imports(mod).length === 0`), zero native Node-API addons, and zero npm runtime dependencies.
- **RFC 9496 Group & Scalar Field**: `Element` (`add`, `sub`, `neg`, `double`, `scalarMul`, `scalarMulBase`, `compare`) and `Scalar` (`add`, `sub`, `mul`, `neg`, `fromWideBytes`, `fromBigInt`/`toBigInt`).
- **Canonical Keys, `KeyPair`, & Homomorphic Tweaking**: `SecretKey`, `PublicKey` (`order`, `sort`), `Tweak`, and `KeyPair` (`Keypair` alias).
- **Deterministic Memory Hygiene**:
  - Every Wasm call stages inputs/outputs in a dedicated `ScratchArena` isolated above `__stack_pointer` and wipes them via `decaf448_zeroize` in a `finally` block.
  - `Scalar`, `SecretKey`, `Tweak`, and `KeyPair` support explicit `.zeroize()`, `[Symbol.dispose]()` (`using`), `FinalizationRegistry` cleanup, and redacted `toString()` / `util.inspect`.

## Quick Start

```js
import { KeyPair, Tweak } from 'decaf448';

using kp = KeyPair.fromWideBytes(new Uint8Array(112).fill(0x42));
using tweak = Tweak.fromWideBytes(new Uint8Array(112).fill(0x07));

using childKp = kp.tweakAdd(tweak);
console.assert(childKp.publicKey().equals(kp.publicKey().tweakAdd(tweak)));
```

### Browser / Edge Worker Initialization

Node.js, Deno, and Bun initialize `decaf448.wasm` automatically on import. In Browser or Edge runtimes without `node:fs`, pass the `.wasm` bytes or `WebAssembly.Module` once to `initSync`:

```js
import { initSync, KeyPair } from 'decaf448';
import wasmUrl from 'decaf448/decaf448.wasm?url';

const wasmBytes = await fetch(wasmUrl).then((r) => r.arrayBuffer());
initSync(wasmBytes);
```

## Running Tests & Packaging

```sh
cd js
npm test
npm pack --dry-run
```

## License

Apache-2.0

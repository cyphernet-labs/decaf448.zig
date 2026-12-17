export declare const DECAF448_SCALAR_LEN: 56;
export declare const DECAF448_WIDE_SCALAR_LEN: 112;
export declare const DECAF448_ELEMENT_LEN: 56;
export declare const DECAF448_PUBKEY_LEN: 56;

export declare const DECAF448_OK: 0;
export declare const DECAF448_ERR_NULL_PTR: -1;
export declare const DECAF448_ERR_INVALID_SCALAR: -2;
export declare const DECAF448_ERR_INVALID_ELEMENT: -3;
export declare const DECAF448_ERR_INVALID_KEY: -4;
export declare const DECAF448_ERR_INVALID_TWEAK: -5;
export declare const DECAF448_ERR_NOT_EQUAL: -6;

export declare const NULL_PTR: 0;

export interface FieldDescriptor {
  readonly offset: number;
  readonly size: number;
}

export interface StructLayout {
  readonly name: string;
  readonly size: number;
  readonly align: number;
  readonly fields: Readonly<Record<string, FieldDescriptor>>;
}

export declare function defLayout(
  name: string,
  size: number,
  fields: Record<string, FieldDescriptor>,
): StructLayout;

export declare const LAYOUTS: Readonly<{
  decaf448_scalar_t: StructLayout;
  decaf448_wide_scalar_t: StructLayout;
  decaf448_element_t: StructLayout;
  decaf448_seckey_t: StructLayout;
  decaf448_pubkey_t: StructLayout;
  decaf448_tweak_t: StructLayout;
}>;

export declare const REQUIRED_EXPORTS: readonly string[];

export declare class ScratchArena {
  constructor(
    memory: WebAssembly.Memory,
    zeroizeFn: (ptr: number, len: number) => void,
    base: number,
    limit: number,
  );
  readonly base: number;
  readonly used: number;
  alloc(byteLen: number, align?: number): number;
  allocStruct(layout: StructLayout): number;
  writeBytes(bytes: Uint8Array, align?: number): number;
  writeStructBytes(layout: StructLayout, bytes: Uint8Array): number;
  readBytes(ptr: number, byteLen: number): Uint8Array;
  copyInto(ptr: number, target: Uint8Array): void;
  view(ptr: number, byteLen: number): Uint8Array;
  wipeAndRelease(): void;
}

export interface WasmRuntimeOptions {
  name?: string;
  requiredExports?: readonly string[];
  zeroizeSymbol?: string;
  scratchPages?: number;
}

export interface WasmRuntime {
  initSync(wasmSource: BufferSource | WebAssembly.Module): WebAssembly.Exports;
  isInitialized(): boolean;
  ensureInitialized(): WebAssembly.Exports;
  withScratch<T>(fn: (arena: ScratchArena, exports: Record<string, any>) => T): T;
  readonly raw: Record<string, any>;
}

export declare function createWasmRuntime(options?: WasmRuntimeOptions): WasmRuntime;

export declare function initSync(
  wasmSource: BufferSource | WebAssembly.Module,
): WebAssembly.Exports;
export declare function isInitialized(): boolean;
export declare function ensureInitialized(): WebAssembly.Exports;
export declare function withScratch<T>(
  fn: (arena: ScratchArena, exports: Record<string, any>) => T,
): T;
export declare const raw: Record<string, any>;

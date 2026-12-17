export declare const SCALAR_LEN = 56;
export declare const WIDE_SCALAR_LEN = 112;
export declare const ELEMENT_LEN = 56;
export declare const SECRET_KEY_LEN = 56;
export declare const PUBLIC_KEY_LEN = 56;
export declare const TWEAK_LEN = 56;

export declare const ErrorCode: Readonly<{
  INVALID_SCALAR: 'INVALID_SCALAR';
  INVALID_ELEMENT: 'INVALID_ELEMENT';
  INVALID_SECRET_KEY: 'INVALID_SECRET_KEY';
  INVALID_PUBLIC_KEY: 'INVALID_PUBLIC_KEY';
  INVALID_TWEAK: 'INVALID_TWEAK';
  INVALID_LENGTH: 'INVALID_LENGTH';
  INVALID_HEX: 'INVALID_HEX';
}>;

export type ErrorCodeValue = (typeof ErrorCode)[keyof typeof ErrorCode];

export declare class Decaf448Error extends Error {
  readonly code: string;
  readonly expected?: number;
  readonly actual?: number;
  constructor(
    code: string,
    message?: string,
    details?: { expected?: number; actual?: number },
  );
  static invalidLength(expected: number, actual: number): Decaf448Error;
  static fromStatus(rc: number, keyIsPublic?: boolean): Decaf448Error;
}

export declare function initSync(
  wasmSource: BufferSource | WebAssembly.Module,
): WebAssembly.Exports;
export declare function isInitialized(): boolean;

export declare const CUSTOM_INSPECT: symbol;
export declare const secretFinalizer: FinalizationRegistry<Uint8Array> | null;
export declare function zeroize(buf: ArrayBufferView): void;
export declare function requireUint8Array(value: unknown, label?: string): Uint8Array;
export declare function requireFixedBytes(
  value: unknown,
  expectedLen: number,
  label?: string,
  ErrorClass?: typeof Decaf448Error,
): Uint8Array;
export declare function ctEq(a: Uint8Array, b: Uint8Array): boolean;
export declare function ctIsZero(a: Uint8Array): boolean;
export declare function compareBytesLex(a: Uint8Array, b: Uint8Array): -1 | 0 | 1;
export declare function encodeHex(bytes: Uint8Array, uppercase?: boolean): string;
export declare function encodeHexLower(bytes: Uint8Array): string;
export declare function encodeHexUpper(bytes: Uint8Array): string;
export declare function decodeHex(
  str: string,
  expectedByteLen?: number,
  wipeOnErr?: boolean,
): Uint8Array;

export declare class Scalar {
  static readonly LEN = 56;
  static readonly WIDE_LEN = 112;
  static zero(): Scalar;
  static one(): Scalar;
  static fromBigInt(value: bigint): Scalar;
  static fromInt(value: number | bigint): Scalar;
  static validate(bytes: Uint8Array): void;
  static fromBytes(bytes: Uint8Array): Scalar;
  static fromSlice(bytes: Uint8Array): Scalar;
  static fromWideBytes(wideBytes: Uint8Array): Scalar;
  static fromBytesWide(wideBytes: Uint8Array): Scalar;
  static fromHex(hex: string): Scalar;
  isZero(): boolean;
  toBytes(): Uint8Array;
  toBigInt(): bigint;
  toHex(): string;
  toUpperHex(): string;
  clone(): Scalar;
  add(rhs: Scalar): Scalar;
  addMod(rhs: Scalar): Scalar;
  sub(rhs: Scalar): Scalar;
  subMod(rhs: Scalar): Scalar;
  mul(rhs: Scalar): Scalar;
  mul(rhs: Element): Element;
  mulMod(rhs: Scalar): Scalar;
  neg(): Scalar;
  negMod(): Scalar;
  equals(other: unknown): boolean;
  zeroize(): void;
  [Symbol.dispose](): void;
  toString(): string;
}

export declare class Element {
  static readonly LEN = 56;
  static identity(): Element;
  static generator(): Element;
  static validate(bytes: Uint8Array): void;
  static decode(bytes: Uint8Array): Element;
  static fromBytes(bytes: Uint8Array): Element;
  static fromSlice(bytes: Uint8Array): Element;
  static fromHex(hex: string): Element;
  static scalarMulBase(scalar: Scalar): Element;
  isIdentity(): boolean;
  encode(): Uint8Array;
  toBytes(): Uint8Array;
  toHex(): string;
  toUpperHex(): string;
  double(): Element;
  scalarMul(scalar: Scalar): Element;
  add(rhs: Element): Element;
  sub(rhs: Element): Element;
  neg(): Element;
  equals(other: unknown): boolean;
  compare(other: Element): -1 | 0 | 1;
  toString(): string;
}

export declare class Tweak {
  static readonly LEN = 56;
  static readonly WIDE_LEN = 112;
  static zero(): Tweak;
  static validate(bytes: Uint8Array): void;
  static fromBytes(bytes: Uint8Array): Tweak;
  static fromSlice(bytes: Uint8Array): Tweak;
  static fromWideBytes(wideBytes: Uint8Array): Tweak;
  static fromBytesWide(wideBytes: Uint8Array): Tweak;
  static fromScalar(scalar: Scalar): Tweak;
  static fromHex(hex: string): Tweak;
  toScalar(): Scalar;
  isZero(): boolean;
  toBytes(): Uint8Array;
  toHex(): string;
  toUpperHex(): string;
  clone(): Tweak;
  equals(other: unknown): boolean;
  zeroize(): void;
  [Symbol.dispose](): void;
  toString(): string;
}

export declare class SecretKey {
  static readonly LEN = 56;
  static readonly WIDE_LEN = 112;
  static validate(bytes: Uint8Array): void;
  static fromBytes(bytes: Uint8Array): SecretKey;
  static fromSlice(bytes: Uint8Array): SecretKey;
  static fromWideBytes(wideBytes: Uint8Array): SecretKey;
  static fromBytesWide(wideBytes: Uint8Array): SecretKey;
  static fromScalar(scalar: Scalar): SecretKey;
  static fromHex(hex: string): SecretKey;
  toScalar(): Scalar;
  toBytes(): Uint8Array;
  toHex(): string;
  toUpperHex(): string;
  clone(): SecretKey;
  publicKey(): PublicKey;
  keyPair(): KeyPair;
  keypair(): KeyPair;
  tweakAdd(tweak: Tweak): SecretKey;
  equals(other: unknown): boolean;
  zeroize(): void;
  [Symbol.dispose](): void;
  toString(): string;
}

export declare class PublicKey {
  static readonly LEN = 56;
  static validate(bytes: Uint8Array): void;
  static fromSecretKey(secretKey: SecretKey): PublicKey;
  static fromBytes(bytes: Uint8Array): PublicKey;
  static fromSlice(bytes: Uint8Array): PublicKey;
  static fromHex(hex: string): PublicKey;
  static fromElement(elem: Element): PublicKey;
  static tryFromElement(elem: Element): PublicKey;
  static order(a: PublicKey, b: PublicKey): [PublicKey, PublicKey];
  static sort(pubkeys: PublicKey[]): PublicKey[];
  toElement(): Element;
  toBytes(): Uint8Array;
  toHex(): string;
  toUpperHex(): string;
  tweakAdd(tweak: Tweak): PublicKey;
  equals(other: unknown): boolean;
  compare(other: PublicKey): -1 | 0 | 1;
  toString(): string;
}

export declare class KeyPair {
  static fromSecretKey(secretKey: SecretKey): KeyPair;
  static fromBytes(bytes: Uint8Array): KeyPair;
  static fromSlice(bytes: Uint8Array): KeyPair;
  static fromWideBytes(wideBytes: Uint8Array): KeyPair;
  static fromBytesWide(wideBytes: Uint8Array): KeyPair;
  static fromHex(hex: string): KeyPair;
  secretKey(): SecretKey;
  publicKey(): PublicKey;
  tweakAdd(tweak: Tweak): KeyPair;
  clone(): KeyPair;
  equals(other: unknown): boolean;
  zeroize(): void;
  [Symbol.dispose](): void;
  toString(): string;
}

export declare const Keypair: typeof KeyPair;

export declare function orderPublicKeys(a: PublicKey, b: PublicKey): [PublicKey, PublicKey];
export declare function sortPublicKeys(pubkeys: PublicKey[]): PublicKey[];

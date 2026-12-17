import Foundation
import _CDecaf448

/// Canonical Decaf448 secret key length in bytes (`56`).
public let secretKeyLength: Int = Int(DECAF448_SCALAR_LEN)

/// Canonical Decaf448 public key length in bytes (`56`).
public let publicKeyLength: Int = Int(DECAF448_PUBKEY_LEN)

/// Canonical Decaf448 additive tweak length in bytes (`56`).
public let tweakLength: Int = Int(DECAF448_SCALAR_LEN)

/// Canonical 56-byte additive key tweak scalar in `[0, l - 1]`.
///
/// Automatically wiped via `decaf448_zeroize` when deallocated and redacted in `debugDescription`.
public struct Tweak: Equatable, Sendable, CustomDebugStringConvertible {
    public static let byteCount: Int = tweakLength
    public static let wideByteCount: Int = wideScalarLength

    internal let storage: SecretBox<decaf448_tweak_t>

    internal init(takingValidBox box: SecretBox<decaf448_tweak_t>) {
        self.storage = box
    }

    /// Identity tweak `0 mod l`.
    public static var zero: Tweak {
        Tweak(takingValidBox: SecretBox<decaf448_tweak_t>())
    }

    /// Validates that `bytes` is 56 bytes long and encodes a canonical tweak in `[0, l - 1]`.
    public static func validate(_ bytes: some ContiguousBytes) throws(Decaf448Error) {
        let scalarBox = SecretBox<decaf448_scalar_t>()
        try copyFixedBytes(
            bytes,
            into: &scalarBox.pointer.pointee,
            expectedLength: tweakLength,
            wipeOnFailure: true
        )
        guard decaf448_scalar_validate(scalarBox.pointer) == DECAF448_OK.rawValue else {
            throw .invalidTweak
        }
    }

    /// Validates and constructs a ``Tweak`` from 56 canonical little-endian bytes.
    public init(bytes: some ContiguousBytes) throws(Decaf448Error) {
        let scalarBox = SecretBox<decaf448_scalar_t>()
        try copyFixedBytes(
            bytes,
            into: &scalarBox.pointer.pointee,
            expectedLength: tweakLength,
            wipeOnFailure: true
        )
        guard decaf448_scalar_validate(scalarBox.pointer) == DECAF448_OK.rawValue else {
            throw .invalidTweak
        }
        let tweakBox = SecretBox<decaf448_tweak_t>()
        Swift.withUnsafeBytes(of: &scalarBox.pointer.pointee) { src in
            withUnsafeMutableBytes(of: &tweakBox.pointer.pointee) { dst in
                if let srcBase = src.baseAddress, let dstBase = dst.baseAddress {
                    dstBase.copyMemory(from: srcBase, byteCount: tweakLength)
                }
            }
        }
        self.storage = tweakBox
    }

    /// Parses a 112-character hexadecimal string as a canonical ``Tweak``.
    public init(hex: String) throws(Decaf448Error) {
        var decoded = try decodeHex(hex, expectedByteLength: tweakLength, wipeOnError: true)
        defer { zeroize(&decoded) }
        try self.init(bytes: decoded)
    }

    /// Converts a canonical ``Scalar`` into a ``Tweak``.
    public init(scalar: Scalar) {
        let box = SecretBox<decaf448_tweak_t>()
        scalar.withUnsafeBytes { src in
            withUnsafeMutableBytes(of: &box.pointer.pointee) { dst in
                if let srcBase = src.baseAddress, let dstBase = dst.baseAddress {
                    dstBase.copyMemory(from: srcBase, byteCount: tweakLength)
                }
            }
        }
        self.storage = box
    }

    /// Uniformly reduces 112 bytes modulo `l` (RFC 9496 §5.4) into a canonical ``Tweak``.
    public static func fromWideBytes(_ wideBytes: some ContiguousBytes) throws(Decaf448Error) -> Tweak {
        Tweak(scalar: try Scalar.fromWideBytes(wideBytes))
    }

    /// Alias for ``fromWideBytes(_:)`` matching Rust/Python naming.
    @inlinable
    public static func fromBytesWide(_ wideBytes: some ContiguousBytes) throws(Decaf448Error) -> Tweak {
        try fromWideBytes(wideBytes)
    }

    /// Converts this tweak into a canonical ``Scalar``.
    public func toScalar() -> Scalar {
        let box = SecretBox<decaf448_scalar_t>()
        storage.withUnsafeBytes { src in
            withUnsafeMutableBytes(of: &box.pointer.pointee) { dst in
                if let srcBase = src.baseAddress, let dstBase = dst.baseAddress {
                    dstBase.copyMemory(from: srcBase, byteCount: scalarLength)
                }
            }
        }
        return Scalar(takingValidBox: box)
    }

    /// Returns `true` if `self == 0` in constant time.
    public var isZero: Bool {
        toScalar().isZero
    }

    /// Invokes `body` with a read-only raw buffer view over the 56 canonical bytes.
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try storage.withUnsafeBytes(body)
    }

    /// Returns a copy of the canonical 56-byte little-endian tweak encoding.
    public var bytes: [UInt8] {
        storage.toBytes()
    }

    /// Formats this tweak as a 112-character hexadecimal string.
    public func hexString(uppercase: Bool = false) -> String {
        var raw = storage.toBytes()
        defer { zeroize(&raw) }
        return encodeHex(raw, uppercase: uppercase)
    }

    public static func == (lhs: Tweak, rhs: Tweak) -> Bool {
        lhs.withUnsafeBytes { a in
            rhs.withUnsafeBytes { b in
                constantTimeEqual(a, b)
            }
        }
    }

    public var debugDescription: String {
        "Tweak([REDACTED])"
    }
}

/// Canonical 56-byte Decaf448 secret key scalar strictly in `[1, l - 1]`.
///
/// Automatically wiped via `decaf448_zeroize` when deallocated and redacted in `debugDescription`.
public struct SecretKey: Equatable, Sendable, CustomDebugStringConvertible {
    public static let byteCount: Int = secretKeyLength
    public static let wideByteCount: Int = wideScalarLength

    internal let storage: SecretBox<decaf448_seckey_t>

    internal init(takingValidBox box: SecretBox<decaf448_seckey_t>) {
        self.storage = box
    }

    /// Validates that `bytes` is 56 bytes long and encodes a canonical non-zero secret key in `[1, l - 1]`.
    public static func validate(_ bytes: some ContiguousBytes) throws(Decaf448Error) {
        let box = SecretBox<decaf448_seckey_t>()
        try copyFixedBytes(
            bytes,
            into: &box.pointer.pointee,
            expectedLength: secretKeyLength,
            wipeOnFailure: true
        )
        guard decaf448_seckey_validate(box.pointer) == DECAF448_OK.rawValue else {
            throw .invalidSecretKey
        }
    }

    /// Validates and constructs a ``SecretKey`` from 56 canonical little-endian bytes.
    public init(bytes: some ContiguousBytes) throws(Decaf448Error) {
        let box = SecretBox<decaf448_seckey_t>()
        try copyFixedBytes(
            bytes,
            into: &box.pointer.pointee,
            expectedLength: secretKeyLength,
            wipeOnFailure: true
        )
        guard decaf448_seckey_validate(box.pointer) == DECAF448_OK.rawValue else {
            throw .invalidSecretKey
        }
        self.storage = box
    }

    /// Parses a 112-character hexadecimal string as a canonical ``SecretKey``.
    public init(hex: String) throws(Decaf448Error) {
        var decoded = try decodeHex(hex, expectedByteLength: secretKeyLength, wipeOnError: true)
        defer { zeroize(&decoded) }
        try self.init(bytes: decoded)
    }

    /// Converts a non-zero ``Scalar`` into a ``SecretKey``.
    public init(scalar: Scalar) throws(Decaf448Error) {
        if scalar.isZero {
            throw .invalidSecretKey
        }
        let box = SecretBox<decaf448_seckey_t>()
        scalar.withUnsafeBytes { src in
            withUnsafeMutableBytes(of: &box.pointer.pointee) { dst in
                if let srcBase = src.baseAddress, let dstBase = dst.baseAddress {
                    dstBase.copyMemory(from: srcBase, byteCount: secretKeyLength)
                }
            }
        }
        self.storage = box
    }

    /// Uniformly reduces 112 bytes modulo `l` (RFC 9496 §5.4) into a ``SecretKey``.
    public static func fromWideBytes(_ wideBytes: some ContiguousBytes) throws(Decaf448Error) -> SecretKey {
        try SecretKey(scalar: try Scalar.fromWideBytes(wideBytes))
    }

    /// Alias for ``fromWideBytes(_:)`` matching Rust/Python naming.
    @inlinable
    public static func fromBytesWide(_ wideBytes: some ContiguousBytes) throws(Decaf448Error) -> SecretKey {
        try fromWideBytes(wideBytes)
    }

    /// Converts this secret key into a canonical ``Scalar``.
    public func toScalar() -> Scalar {
        let box = SecretBox<decaf448_scalar_t>()
        storage.withUnsafeBytes { src in
            withUnsafeMutableBytes(of: &box.pointer.pointee) { dst in
                if let srcBase = src.baseAddress, let dstBase = dst.baseAddress {
                    dstBase.copyMemory(from: srcBase, byteCount: scalarLength)
                }
            }
        }
        return Scalar(takingValidBox: box)
    }

    /// Invokes `body` with a read-only raw buffer view over the 56 canonical secret key bytes.
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try storage.withUnsafeBytes(body)
    }

    /// Returns a copy of the canonical 56-byte little-endian secret key encoding.
    ///
    /// Callers are responsible for calling ``zeroize(_:)-([UInt8])`` on the returned array.
    public var bytes: [UInt8] {
        storage.toBytes()
    }

    /// Formats this secret key as a 112-character hexadecimal string.
    public func hexString(uppercase: Bool = false) -> String {
        var raw = storage.toBytes()
        defer { zeroize(&raw) }
        return encodeHex(raw, uppercase: uppercase)
    }

    /// Derives the corresponding canonical ``PublicKey`` (`P = sk * G`) in constant time.
    public var publicKey: PublicKey {
        var pk = decaf448_pubkey_t()
        let rc = decaf448_pubkey_from_seckey(&pk, storage.pointer)
        precondition(rc == DECAF448_OK.rawValue)
        return PublicKey(validated: pk)
    }

    /// Bundles this secret key with its precomputed ``PublicKey``.
    public var keyPair: KeyPair {
        KeyPair(secretKey: self)
    }

    /// Alias for ``keyPair`` matching `schnorr448` conventions.
    @inlinable
    public var keypair: KeyPair {
        keyPair
    }

    /// Computes the additively tweaked secret key `(self + tweak) mod l` in constant time.
    ///
    /// Throws ``Decaf448Error/invalidSecretKey`` if `(self + tweak) mod l == 0`.
    public func tweakAdd(_ tweak: Tweak) throws(Decaf448Error) -> SecretKey {
        let outBox = SecretBox<decaf448_seckey_t>()
        let rc = decaf448_seckey_tweak_add(outBox.pointer, storage.pointer, tweak.storage.pointer)
        guard rc == DECAF448_OK.rawValue else {
            throw Decaf448Error.fromStatus(rc, keyIsPublic: false)
        }
        return SecretKey(takingValidBox: outBox)
    }

    public static func == (lhs: SecretKey, rhs: SecretKey) -> Bool {
        lhs.withUnsafeBytes { a in
            rhs.withUnsafeBytes { b in
                constantTimeEqual(a, b)
            }
        }
    }

    public var debugDescription: String {
        "SecretKey([REDACTED])"
    }
}

/// Canonical 56-byte non-identity RFC 9496 Decaf448 public key (`P = sk * G != I`).
public struct PublicKey: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public static let byteCount: Int = publicKeyLength

    internal var raw: decaf448_pubkey_t

    internal init(validated raw: decaf448_pubkey_t) {
        self.raw = raw
    }

    /// Derives the canonical ``PublicKey`` from `secretKey` in constant time.
    @inlinable
    public init(secretKey: SecretKey) {
        self = secretKey.publicKey
    }

    /// Validates that `bytes` is 56 bytes long and encodes a canonical non-identity Decaf448 public key.
    public static func validate(_ bytes: some ContiguousBytes) throws(Decaf448Error) {
        var pk = decaf448_pubkey_t()
        try copyFixedBytes(bytes, into: &pk, expectedLength: publicKeyLength)
        let rc = withUnsafePointer(to: &pk) { ptr in
            decaf448_pubkey_validate(ptr)
        }
        guard rc == DECAF448_OK.rawValue else {
            throw .invalidPublicKey
        }
    }

    /// Validates and constructs a ``PublicKey`` from 56 canonical RFC 9496 bytes.
    public init(bytes: some ContiguousBytes) throws(Decaf448Error) {
        var pk = decaf448_pubkey_t()
        try copyFixedBytes(bytes, into: &pk, expectedLength: publicKeyLength)
        let rc = withUnsafePointer(to: &pk) { ptr in
            decaf448_pubkey_validate(ptr)
        }
        guard rc == DECAF448_OK.rawValue else {
            throw .invalidPublicKey
        }
        self.raw = pk
    }

    /// Parses a 112-character hexadecimal string as a canonical ``PublicKey``.
    public init(hex: String) throws(Decaf448Error) {
        let decoded = try decodeHex(hex, expectedByteLength: publicKeyLength)
        try self.init(bytes: decoded)
    }

    /// Converts a non-identity Decaf448 ``Element`` into a ``PublicKey``.
    public init(element: Element) throws(Decaf448Error) {
        if element.isIdentity {
            throw .invalidPublicKey
        }
        var pk = decaf448_pubkey_t()
        var elemRaw = element.raw
        Swift.withUnsafeBytes(of: &elemRaw) { src in
            withUnsafeMutableBytes(of: &pk) { dst in
                if let srcBase = src.baseAddress, let dstBase = dst.baseAddress {
                    dstBase.copyMemory(from: srcBase, byteCount: publicKeyLength)
                }
            }
        }
        self.raw = pk
    }

    /// Returns this public key as a Decaf448 group ``Element``.
    public func toElement() -> Element {
        var elem = decaf448_element_t()
        var pkRaw = raw
        Swift.withUnsafeBytes(of: &pkRaw) { src in
            withUnsafeMutableBytes(of: &elem) { dst in
                if let srcBase = src.baseAddress, let dstBase = dst.baseAddress {
                    dstBase.copyMemory(from: srcBase, byteCount: elementLength)
                }
            }
        }
        return Element(validated: elem)
    }

    /// Invokes `body` with a read-only raw buffer view over the canonical 56-byte encoding.
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        var copy = raw
        return try Swift.withUnsafeBytes(of: &copy, body)
    }

    /// Returns the canonical 56-byte RFC 9496 encoding of this public key.
    public var bytes: [UInt8] {
        var copy = raw
        return Swift.withUnsafeBytes(of: &copy) { Array($0) }
    }

    /// Formats this public key as a 112-character hexadecimal string.
    public func hexString(uppercase: Bool = false) -> String {
        encodeHex(bytes, uppercase: uppercase)
    }

    /// Computes the additively tweaked public key `self + tweak * G`.
    ///
    /// Throws ``Decaf448Error/invalidPublicKey`` if the result cancels to identity.
    public func tweakAdd(_ tweak: Tweak) throws(Decaf448Error) -> PublicKey {
        var out = decaf448_pubkey_t()
        var pkCopy = raw
        let rc = withUnsafePointer(to: &pkCopy) { pkPtr in
            decaf448_pubkey_tweak_add(&out, pkPtr, tweak.storage.pointer)
        }
        guard rc == DECAF448_OK.rawValue else {
            throw Decaf448Error.fromStatus(rc, keyIsPublic: true)
        }
        return PublicKey(validated: out)
    }

    /// Branchlessly orders two public keys in ascending unsigned byte-lexicographical order.
    public static func order(_ a: PublicKey, _ b: PublicKey) -> (lo: PublicKey, hi: PublicKey) {
        orderPublicKeys(a, b)
    }

    /// Sorts `pubkeys` in-place in ascending unsigned byte-lexicographical order.
    @inlinable
    public static func sort(_ pubkeys: inout [PublicKey]) {
        sortPublicKeys(&pubkeys)
    }

    public static func == (lhs: PublicKey, rhs: PublicKey) -> Bool {
        lhs.withUnsafeBytes { a in
            rhs.withUnsafeBytes { b in
                constantTimeEqual(a, b)
            }
        }
    }

    public static func < (lhs: PublicKey, rhs: PublicKey) -> Bool {
        compareUnsignedLex(lhs.bytes, rhs.bytes) < 0
    }

    public func hash(into hasher: inout Hasher) {
        var copy = raw
        Swift.withUnsafeBytes(of: &copy) { buf in
            hasher.combine(bytes: buf)
        }
    }

    public var description: String {
        hexString()
    }

    public var debugDescription: String {
        "PublicKey(\(hexString()))"
    }
}

/// Validated Decaf448 key pair bundling a ``SecretKey`` with its derived ``PublicKey``.
public struct KeyPair: Equatable, Sendable, CustomDebugStringConvertible {
    public let secretKey: SecretKey
    public let publicKey: PublicKey

    /// Constructs a ``KeyPair`` from `secretKey` by deriving `publicKey = secretKey * G`.
    public init(secretKey: SecretKey) {
        self.secretKey = secretKey
        self.publicKey = secretKey.publicKey
    }

    /// Validates 56 canonical secret key bytes and derives the paired ``PublicKey``.
    public init(bytes: some ContiguousBytes) throws(Decaf448Error) {
        self.init(secretKey: try SecretKey(bytes: bytes))
    }

    /// Parses a 112-character hex secret key and derives the paired ``PublicKey``.
    public init(hex: String) throws(Decaf448Error) {
        self.init(secretKey: try SecretKey(hex: hex))
    }

    /// Uniformly reduces 112 seed bytes modulo `l` (RFC 9496 §5.4) into a ``KeyPair``.
    public static func fromWideBytes(_ wideBytes: some ContiguousBytes) throws(Decaf448Error) -> KeyPair {
        KeyPair(secretKey: try SecretKey.fromWideBytes(wideBytes))
    }

    /// Alias for ``fromWideBytes(_:)`` matching Rust/Python naming.
    @inlinable
    public static func fromBytesWide(_ wideBytes: some ContiguousBytes) throws(Decaf448Error) -> KeyPair {
        try fromWideBytes(wideBytes)
    }

    /// Returns a new additively tweaked key pair `(sk + tweak mod l, pk + tweak * G)`.
    public func tweakAdd(_ tweak: Tweak) throws(Decaf448Error) -> KeyPair {
        let newSk = try secretKey.tweakAdd(tweak)
        let newPk = try publicKey.tweakAdd(tweak)
        return KeyPair(secretKey: newSk, validatedPublicKey: newPk)
    }

    private init(secretKey: SecretKey, validatedPublicKey: PublicKey) {
        self.secretKey = secretKey
        self.publicKey = validatedPublicKey
    }

    public static func == (lhs: KeyPair, rhs: KeyPair) -> Bool {
        let skEq = lhs.secretKey == rhs.secretKey
        let pkEq = lhs.publicKey == rhs.publicKey
        return skEq && pkEq
    }

    public var debugDescription: String {
        "KeyPair(secretKey: \(secretKey.debugDescription), publicKey: \(publicKey.debugDescription))"
    }
}

/// Naming alias matching `schnorr448`'s `Keypair`.
public typealias Keypair = KeyPair

/// Branchlessly orders two ``PublicKey`` values in ascending unsigned byte-lexicographical order.
public func orderPublicKeys(_ a: PublicKey, _ b: PublicKey) -> (lo: PublicKey, hi: PublicKey) {
    let ab = a.bytes
    let bb = b.bytes
    var gt: UInt32 = 0
    var eq: UInt32 = 1
    for i in 0..<publicKeyLength {
        let ai = UInt32(ab[i])
        let bi = UInt32(bb[i])
        let aGtB = (bi &- ai) >> 31
        let aLtB = (ai &- bi) >> 31
        let neq = aGtB | aLtB
        gt |= eq & aGtB
        eq &= 1 ^ neq
    }
    var swap: UInt32 = 0 &- gt
    let mask = UInt8(truncatingIfNeeded: withUnsafePointer(to: &swap) { $0.pointee })
    var lo = decaf448_pubkey_t()
    var hi = decaf448_pubkey_t()
    withUnsafeMutableBytes(of: &lo) { loBuf in
        withUnsafeMutableBytes(of: &hi) { hiBuf in
            for i in 0..<publicKeyLength {
                let diff = (ab[i] ^ bb[i]) & mask
                loBuf[i] = ab[i] ^ diff
                hiBuf[i] = bb[i] ^ diff
            }
        }
    }
    return (PublicKey(validated: lo), PublicKey(validated: hi))
}

/// Sorts `pubkeys` in-place in ascending unsigned byte-lexicographical order.
@inlinable
public func sortPublicKeys(_ pubkeys: inout [PublicKey]) {
    pubkeys.sort()
}

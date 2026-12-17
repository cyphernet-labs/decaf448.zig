import Foundation
import _CDecaf448

/// Canonical encoded Decaf448 scalar length in bytes (`56`).
public let scalarLength: Int = Int(DECAF448_SCALAR_LEN)

/// Wide scalar input length in bytes (`112`, RFC 9496 §5.4).
public let wideScalarLength: Int = Int(DECAF448_WIDE_SCALAR_LEN)

/// Canonical encoded RFC 9496 Decaf448 group element length in bytes (`56`).
public let elementLength: Int = Int(DECAF448_ELEMENT_LEN)

/// Canonical element of the Decaf448 scalar field `Z_l` (`[0, l - 1]`).
///
/// Stored in a reference-counted ``SecretBox`` that securely wipes its 56-byte
/// buffer via `decaf448_zeroize` on deallocation, compares in constant time, and
/// redacts its value in `debugDescription`.
public struct Scalar: Equatable, Sendable, CustomDebugStringConvertible {
    public static let byteCount: Int = scalarLength
    public static let wideByteCount: Int = wideScalarLength

    internal let storage: SecretBox<decaf448_scalar_t>

    internal init(validated raw: decaf448_scalar_t) {
        self.storage = SecretBox(raw)
    }

    internal init(takingValidBox box: SecretBox<decaf448_scalar_t>) {
        self.storage = box
    }

    /// Additive identity `0 mod l`.
    public static var zero: Scalar {
        Scalar(takingValidBox: SecretBox<decaf448_scalar_t>())
    }

    /// Multiplicative identity `1 mod l`.
    public static var one: Scalar {
        let box = SecretBox<decaf448_scalar_t>()
        withUnsafeMutableBytes(of: &box.pointer.pointee) { buf in
            buf[0] = 1
        }
        return Scalar(takingValidBox: box)
    }

    /// Constructs a canonical ``Scalar`` from an unsigned 64-bit integer.
    public init(_ value: UInt64) {
        let box = SecretBox<decaf448_scalar_t>()
        var le = value.littleEndian
        Swift.withUnsafeBytes(of: &le) { src in
            withUnsafeMutableBytes(of: &box.pointer.pointee) { dst in
                for i in 0..<8 {
                    dst[i] = src[i]
                }
            }
        }
        self.storage = box
    }

    /// Validates that `bytes` is 56 bytes long and encodes a canonical scalar in `[0, l - 1]`.
    public static func validate(_ bytes: some ContiguousBytes) throws(Decaf448Error) {
        let box = SecretBox<decaf448_scalar_t>()
        try copyFixedBytes(bytes, into: &box.pointer.pointee, expectedLength: scalarLength, wipeOnFailure: true)
        let rc = decaf448_scalar_validate(box.pointer)
        guard rc == DECAF448_OK.rawValue else {
            throw .invalidScalar
        }
    }

    /// Validates and constructs a canonical 56-byte little-endian ``Scalar`` in `[0, l - 1]`.
    public init(bytes: some ContiguousBytes) throws(Decaf448Error) {
        let box = SecretBox<decaf448_scalar_t>()
        try copyFixedBytes(bytes, into: &box.pointer.pointee, expectedLength: scalarLength, wipeOnFailure: true)
        let rc = decaf448_scalar_validate(box.pointer)
        guard rc == DECAF448_OK.rawValue else {
            throw .invalidScalar
        }
        self.storage = box
    }

    /// Parses a 112-character hexadecimal string as a canonical ``Scalar``.
    public init(hex: String) throws(Decaf448Error) {
        var decoded = try decodeHex(hex, expectedByteLength: scalarLength, wipeOnError: true)
        defer { zeroize(&decoded) }
        try self.init(bytes: decoded)
    }

    /// Uniformly reduces a 112-byte little-endian integer modulo `l` (RFC 9496 §5.4).
    public static func fromWideBytes(_ wideBytes: some ContiguousBytes) throws(Decaf448Error) -> Scalar {
        let wideBox = SecretBox<decaf448_wide_scalar_t>()
        try copyFixedBytes(
            wideBytes,
            into: &wideBox.pointer.pointee,
            expectedLength: wideScalarLength,
            wipeOnFailure: true
        )
        let outBox = SecretBox<decaf448_scalar_t>()
        let rc = decaf448_scalar_reduce_wide(outBox.pointer, wideBox.pointer)
        precondition(rc == DECAF448_OK.rawValue)
        return Scalar(takingValidBox: outBox)
    }

    /// Alias for ``fromWideBytes(_:)`` matching Rust/Python naming.
    @inlinable
    public static func fromBytesWide(_ wideBytes: some ContiguousBytes) throws(Decaf448Error) -> Scalar {
        try fromWideBytes(wideBytes)
    }

    /// Returns `true` if `self == 0` in constant time.
    public var isZero: Bool {
        storage.withUnsafeBytes { buf in
            var acc: UInt8 = 0
            for i in 0..<buf.count {
                acc |= buf[i]
            }
            return withUnsafePointer(to: &acc) { $0.pointee == 0 }
        }
    }

    /// Invokes `body` with a read-only raw buffer view over the 56 canonical bytes.
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try storage.withUnsafeBytes(body)
    }

    /// Returns a copy of the canonical 56-byte little-endian encoding.
    ///
    /// Callers handling secret scalars should wipe the returned array with ``zeroize(_:)-([UInt8])``.
    public var bytes: [UInt8] {
        storage.toBytes()
    }

    /// Formats this scalar as a 112-character hexadecimal string.
    public func hexString(uppercase: Bool = false) -> String {
        var raw = storage.toBytes()
        defer { zeroize(&raw) }
        return encodeHex(raw, uppercase: uppercase)
    }

    /// Computes `(self + rhs) mod l` in constant time.
    public func adding(_ rhs: Scalar) -> Scalar {
        let outBox = SecretBox<decaf448_scalar_t>()
        let rc = decaf448_scalar_add(outBox.pointer, storage.pointer, rhs.storage.pointer)
        precondition(rc == DECAF448_OK.rawValue)
        return Scalar(takingValidBox: outBox)
    }

    /// Computes `(self - rhs) mod l` in constant time.
    public func subtracting(_ rhs: Scalar) -> Scalar {
        let outBox = SecretBox<decaf448_scalar_t>()
        let rc = decaf448_scalar_sub(outBox.pointer, storage.pointer, rhs.storage.pointer)
        precondition(rc == DECAF448_OK.rawValue)
        return Scalar(takingValidBox: outBox)
    }

    /// Computes `(self * rhs) mod l` in constant time.
    public func multiplied(by rhs: Scalar) -> Scalar {
        let outBox = SecretBox<decaf448_scalar_t>()
        let rc = decaf448_scalar_mul(outBox.pointer, storage.pointer, rhs.storage.pointer)
        precondition(rc == DECAF448_OK.rawValue)
        return Scalar(takingValidBox: outBox)
    }

    /// Computes `(-self) mod l` in constant time.
    public var negated: Scalar {
        let outBox = SecretBox<decaf448_scalar_t>()
        let rc = decaf448_scalar_neg(outBox.pointer, storage.pointer)
        precondition(rc == DECAF448_OK.rawValue)
        return Scalar(takingValidBox: outBox)
    }

    public static func + (lhs: Scalar, rhs: Scalar) -> Scalar { lhs.adding(rhs) }
    public static func - (lhs: Scalar, rhs: Scalar) -> Scalar { lhs.subtracting(rhs) }
    public static func * (lhs: Scalar, rhs: Scalar) -> Scalar { lhs.multiplied(by: rhs) }
    public static prefix func - (operand: Scalar) -> Scalar { operand.negated }

    public static func += (lhs: inout Scalar, rhs: Scalar) { lhs = lhs.adding(rhs) }
    public static func -= (lhs: inout Scalar, rhs: Scalar) { lhs = lhs.subtracting(rhs) }
    public static func *= (lhs: inout Scalar, rhs: Scalar) { lhs = lhs.multiplied(by: rhs) }

    public static func == (lhs: Scalar, rhs: Scalar) -> Bool {
        lhs.withUnsafeBytes { a in
            rhs.withUnsafeBytes { b in
                constantTimeEqual(a, b)
            }
        }
    }

    public var debugDescription: String {
        "Scalar([REDACTED])"
    }
}

/// Canonical RFC 9496 **Decaf448** prime-order elliptic curve group element (`56` bytes).
public struct Element: Equatable, Hashable, Comparable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public static let byteCount: Int = elementLength

    internal var raw: decaf448_element_t

    internal init(validated raw: decaf448_element_t) {
        self.raw = raw
    }

    /// Group identity element (all-zero 56-byte encoding).
    public static var identity: Element {
        var elem = decaf448_element_t()
        let rc = decaf448_element_identity(&elem)
        precondition(rc == DECAF448_OK.rawValue)
        return Element(validated: elem)
    }

    /// Canonical RFC 9496 Section 5 Decaf448 generator `G`.
    public static var generator: Element {
        var elem = decaf448_element_t()
        let rc = decaf448_element_generator(&elem)
        precondition(rc == DECAF448_OK.rawValue)
        return Element(validated: elem)
    }

    /// Validates that `bytes` is 56 bytes long and a canonical RFC 9496 Section 5.3.1 encoding.
    public static func validate(_ bytes: some ContiguousBytes) throws(Decaf448Error) {
        var elem = decaf448_element_t()
        try copyFixedBytes(bytes, into: &elem, expectedLength: elementLength)
        let rc = withUnsafePointer(to: &elem) { ptr in
            decaf448_element_validate(ptr)
        }
        guard rc == DECAF448_OK.rawValue else {
            throw .invalidElement
        }
    }

    /// Validates and constructs a canonical 56-byte RFC 9496 Decaf448 ``Element``.
    public init(bytes: some ContiguousBytes) throws(Decaf448Error) {
        var elem = decaf448_element_t()
        try copyFixedBytes(bytes, into: &elem, expectedLength: elementLength)
        let rc = withUnsafePointer(to: &elem) { ptr in
            decaf448_element_validate(ptr)
        }
        guard rc == DECAF448_OK.rawValue else {
            throw .invalidElement
        }
        self.raw = elem
    }

    /// Alias for ``init(bytes:)`` matching RFC 9496 `Decode`.
    @inlinable
    public static func decode(_ bytes: some ContiguousBytes) throws(Decaf448Error) -> Element {
        try Element(bytes: bytes)
    }

    /// Parses a 112-character hexadecimal string as a canonical ``Element``.
    public init(hex: String) throws(Decaf448Error) {
        let decoded = try decodeHex(hex, expectedByteLength: elementLength)
        try self.init(bytes: decoded)
    }

    /// Computes `[scalar]G` in constant time with respect to `scalar`.
    public static func scalarMulBase(_ scalar: Scalar) -> Element {
        var out = decaf448_element_t()
        let rc = decaf448_element_scalarmul_base(&out, scalar.storage.pointer)
        precondition(rc == DECAF448_OK.rawValue)
        return Element(validated: out)
    }

    /// Returns `true` if this element is the group identity in constant time.
    public var isIdentity: Bool {
        var id = decaf448_element_t()
        _ = decaf448_element_identity(&id)
        var copy = raw
        return withUnsafePointer(to: &copy) { a in
            withUnsafePointer(to: &id) { b in
                decaf448_element_equal(a, b) == DECAF448_OK.rawValue
            }
        }
    }

    /// Invokes `body` with a read-only raw buffer view over the canonical 56-byte encoding.
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        var copy = raw
        return try Swift.withUnsafeBytes(of: &copy, body)
    }

    /// Returns the canonical 56-byte RFC 9496 encoding of this element.
    public var bytes: [UInt8] {
        var copy = raw
        return Swift.withUnsafeBytes(of: &copy) { Array($0) }
    }

    /// Alias for ``bytes`` matching RFC 9496 `Encode`.
    @inlinable
    public func encode() -> [UInt8] {
        bytes
    }

    /// Formats this element as a 112-character hexadecimal string.
    public func hexString(uppercase: Bool = false) -> String {
        encodeHex(bytes, uppercase: uppercase)
    }

    /// Computes `2 * self` in the Decaf448 group.
    @inlinable
    public func double() -> Element {
        adding(self)
    }

    /// Computes `[scalar]self` in constant time with respect to `scalar`.
    public func scalarMul(_ scalar: Scalar) -> Element {
        var out = decaf448_element_t()
        var selfCopy = raw
        let rc = withUnsafePointer(to: &selfCopy) { pPtr in
            decaf448_element_scalarmul(&out, pPtr, scalar.storage.pointer)
        }
        precondition(rc == DECAF448_OK.rawValue)
        return Element(validated: out)
    }

    /// Computes `self + rhs` in the Decaf448 group.
    public func adding(_ rhs: Element) -> Element {
        var out = decaf448_element_t()
        var a = raw
        var b = rhs.raw
        let rc = withUnsafePointer(to: &a) { aPtr in
            withUnsafePointer(to: &b) { bPtr in
                decaf448_element_add(&out, aPtr, bPtr)
            }
        }
        precondition(rc == DECAF448_OK.rawValue)
        return Element(validated: out)
    }

    /// Computes `self - rhs` in the Decaf448 group.
    public func subtracting(_ rhs: Element) -> Element {
        var out = decaf448_element_t()
        var a = raw
        var b = rhs.raw
        let rc = withUnsafePointer(to: &a) { aPtr in
            withUnsafePointer(to: &b) { bPtr in
                decaf448_element_sub(&out, aPtr, bPtr)
            }
        }
        precondition(rc == DECAF448_OK.rawValue)
        return Element(validated: out)
    }

    /// Computes `-self` in the Decaf448 group.
    public var negated: Element {
        var out = decaf448_element_t()
        var a = raw
        let rc = withUnsafePointer(to: &a) { aPtr in
            decaf448_element_neg(&out, aPtr)
        }
        precondition(rc == DECAF448_OK.rawValue)
        return Element(validated: out)
    }

    public static func + (lhs: Element, rhs: Element) -> Element { lhs.adding(rhs) }
    public static func - (lhs: Element, rhs: Element) -> Element { lhs.subtracting(rhs) }
    public static prefix func - (operand: Element) -> Element { operand.negated }
    public static func * (lhs: Element, rhs: Scalar) -> Element { lhs.scalarMul(rhs) }
    public static func * (lhs: Scalar, rhs: Element) -> Element { rhs.scalarMul(lhs) }

    public static func += (lhs: inout Element, rhs: Element) { lhs = lhs.adding(rhs) }
    public static func -= (lhs: inout Element, rhs: Element) { lhs = lhs.subtracting(rhs) }
    public static func *= (lhs: inout Element, rhs: Scalar) { lhs = lhs.scalarMul(rhs) }

    public static func == (lhs: Element, rhs: Element) -> Bool {
        var a = lhs.raw
        var b = rhs.raw
        return withUnsafePointer(to: &a) { aPtr in
            withUnsafePointer(to: &b) { bPtr in
                decaf448_element_equal(aPtr, bPtr) == DECAF448_OK.rawValue
            }
        }
    }

    public static func < (lhs: Element, rhs: Element) -> Bool {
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
        "Element(\(hexString()))"
    }
}

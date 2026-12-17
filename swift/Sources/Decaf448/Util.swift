import Foundation
import _CDecaf448

/// Heap-allocated, reference-counted container for fixed-size C secret structs
/// (`decaf448_scalar_t`, `decaf448_seckey_t`, `decaf448_tweak_t`, or downstream
/// protocol secret structs) that securely wipes its storage via
/// `decaf448_zeroize` on `deinit`.
///
/// Exposed publicly so downstream Swift packages (`x448decaf`, `schnorr448`) can
/// store fixed-size C secret structs without duplicating zeroizing allocation logic.
public final class SecretBox<T>: @unchecked Sendable {
    public let pointer: UnsafeMutablePointer<T>

    public init(_ initial: T) {
        let ptr = UnsafeMutablePointer<T>.allocate(capacity: 1)
        ptr.initialize(to: initial)
        self.pointer = ptr
    }

    public init(zeroed: T.Type = T.self) {
        let raw = UnsafeMutableRawPointer.allocate(
            byteCount: MemoryLayout<T>.size,
            alignment: max(MemoryLayout<T>.alignment, 1)
        )
        raw.initializeMemory(as: UInt8.self, repeating: 0, count: MemoryLayout<T>.size)
        self.pointer = raw.assumingMemoryBound(to: T.self)
    }

    deinit {
        decaf448_zeroize(pointer, MemoryLayout<T>.size)
        pointer.deinitialize(count: 1)
        pointer.deallocate()
    }

    /// Invokes `body` with a read-only raw buffer view over the stored secret struct.
    @inlinable
    public func withUnsafeBytes<R>(_ body: (UnsafeRawBufferPointer) throws -> R) rethrows -> R {
        try body(UnsafeRawBufferPointer(start: pointer, count: MemoryLayout<T>.size))
    }

    /// Copies the raw bytes of the stored secret struct into a new `[UInt8]` array.
    ///
    /// Callers are responsible for calling ``zeroize(_:)-([UInt8])`` on the returned array.
    public func toBytes() -> [UInt8] {
        Array(UnsafeRawBufferPointer(start: pointer, count: MemoryLayout<T>.size))
    }
}

/// Securely overwrites all bytes in `buffer` with zeros via `decaf448_zeroize`
/// (volatile memory barrier preventing dead-store elimination).
@inlinable
public func zeroize(_ buffer: UnsafeMutableRawBufferPointer) {
    guard let base = buffer.baseAddress, !buffer.isEmpty else { return }
    decaf448_zeroize(base, buffer.count)
}

/// Securely overwrites all bytes in `bytes` with zeros in place.
public func zeroize(_ bytes: inout [UInt8]) {
    guard !bytes.isEmpty else { return }
    bytes.withUnsafeMutableBytes { buf in
        zeroize(buf)
    }
}

/// Securely overwrites all bytes in `data` with zeros in place.
public func zeroize(_ data: inout Data) {
    guard !data.isEmpty else { return }
    data.withUnsafeMutableBytes { buf in
        zeroize(buf)
    }
}

/// Compares two raw byte buffers in constant time with respect to their contents
/// when their lengths match.
public func constantTimeEqual(_ a: UnsafeRawBufferPointer, _ b: UnsafeRawBufferPointer) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<a.count {
        diff |= a[i] ^ b[i]
    }
    return withUnsafePointer(to: &diff) { ptr in
        let raw = UnsafeRawPointer(ptr).assumingMemoryBound(to: UInt8.self)
        return raw.pointee == 0
    }
}

/// Compares two contiguous byte buffers in constant time when their lengths match.
public func constantTimeEqual(_ a: some ContiguousBytes, _ b: some ContiguousBytes) -> Bool {
    a.withUnsafeBytes { aBuf in
        b.withUnsafeBytes { bBuf in
            constantTimeEqual(aBuf, bBuf)
        }
    }
}

/// Checks whether all bytes in `bytes` equal zero in constant time.
public func constantTimeIsZero(_ bytes: some ContiguousBytes) -> Bool {
    bytes.withUnsafeBytes { buf in
        var acc: UInt8 = 0
        for i in 0..<buf.count {
            acc |= buf[i]
        }
        return withUnsafePointer(to: &acc) { ptr in
            ptr.pointee == 0
        }
    }
}

/// Compares two equal-length byte collections in unsigned lexicographical order,
/// returning `-1` (`a < b`), `0` (`a == b`), or `+1` (`a > b`).
public func compareUnsignedLex(_ a: some Collection<UInt8>, _ b: some Collection<UInt8>) -> Int {
    var ia = a.startIndex
    var ib = b.startIndex
    while ia != a.endIndex && ib != b.endIndex {
        let ba = a[ia]
        let bb = b[ib]
        if ba != bb {
            return ba < bb ? -1 : 1
        }
        a.formIndex(after: &ia)
        b.formIndex(after: &ib)
    }
    if ia == a.endIndex && ib == b.endIndex {
        return 0
    }
    return ia == a.endIndex ? -1 : 1
}

private let hexLowerTable: [UInt8] = Array("0123456789abcdef".utf8)
private let hexUpperTable: [UInt8] = Array("0123456789ABCDEF".utf8)

/// Encodes `bytes` as lowercase (`uppercase == false`) or uppercase hexadecimal.
public func encodeHex(_ bytes: some Sequence<UInt8>, uppercase: Bool = false) -> String {
    let table = uppercase ? hexUpperTable : hexLowerTable
    var chars: [UInt8] = []
    for b in bytes {
        chars.append(table[Int(b >> 4)])
        chars.append(table[Int(b & 0x0F)])
    }
    return String(decoding: chars, as: UTF8.self)
}

@inline(__always)
private func decodeNibble(_ ascii: UInt8) -> UInt8? {
    switch ascii {
    case 0x30...0x39:
        return ascii - 0x30
    case 0x61...0x66:
        return ascii - 0x61 + 10
    case 0x41...0x46:
        return ascii - 0x41 + 10
    default:
        return nil
    }
}

/// Decodes a hexadecimal string of exact expected byte length.
///
/// If `wipeOnError` is `true`, partially decoded bytes are wiped via `decaf448_zeroize`
/// before throwing ``Decaf448Error/invalidHex``.
public func decodeHex(
    _ hex: String,
    expectedByteLength: Int,
    wipeOnError: Bool = false
) throws(Decaf448Error) -> [UInt8] {
    let utf8 = Array(hex.utf8)
    guard utf8.count == expectedByteLength * 2 else {
        throw .invalidHex
    }
    var out = [UInt8](repeating: 0, count: expectedByteLength)
    for i in 0..<expectedByteLength {
        guard let hi = decodeNibble(utf8[2 * i]),
              let lo = decodeNibble(utf8[2 * i + 1])
        else {
            if wipeOnError {
                zeroize(&out)
            }
            throw .invalidHex
        }
        out[i] = (hi << 4) | lo
    }
    return out
}

/// Decodes an even-length hexadecimal string into `[UInt8]`.
public func decodeHex(
    _ hex: String,
    wipeOnError: Bool = false
) throws(Decaf448Error) -> [UInt8] {
    let utf8 = Array(hex.utf8)
    guard utf8.count.isMultiple(of: 2) else {
        throw .invalidHex
    }
    return try decodeHex(hex, expectedByteLength: utf8.count / 2, wipeOnError: wipeOnError)
}

internal func copyFixedBytes<T>(
    _ input: some ContiguousBytes,
    into target: inout T,
    expectedLength: Int,
    wipeOnFailure: Bool = false
) throws(Decaf448Error) {
    precondition(MemoryLayout<T>.size == expectedLength)
    var actualLength = 0
    let matched = input.withUnsafeBytes { src -> Bool in
        actualLength = src.count
        guard src.count == expectedLength else { return false }
        withUnsafeMutableBytes(of: &target) { dst in
            if let srcBase = src.baseAddress, let dstBase = dst.baseAddress {
                dstBase.copyMemory(from: srcBase, byteCount: expectedLength)
            }
        }
        return true
    }
    if !matched {
        if wipeOnFailure {
            withUnsafeMutableBytes(of: &target) { dst in
                zeroize(dst)
            }
        }
        throw .invalidLength(expected: expectedLength, actual: actualLength)
    }
}

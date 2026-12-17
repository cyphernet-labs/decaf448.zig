import _CDecaf448

/// Errors thrown by `Decaf448` scalar, group element, key, tweak, and hex operations.
public enum Decaf448Error: Error, Equatable, Hashable, Sendable, CustomStringConvertible {
    /// Scalar encoding is not canonical (`>= l`).
    case invalidScalar
    /// Group element is not a canonical RFC 9496 Section 5.3.1 Decaf448 encoding.
    case invalidElement
    /// Secret key is zero, non-canonical (`>= l`), or cancelled to zero under tweaking.
    case invalidSecretKey
    /// Public key is not a valid encoding, is the identity element, or cancelled to identity under tweaking.
    case invalidPublicKey
    /// Additive tweak encoding is not a canonical scalar (`>= l`).
    case invalidTweak
    /// A byte collection had an unexpected byte length.
    case invalidLength(expected: Int, actual: Int)
    /// Hexadecimal string had an unexpected length or invalid hex digit.
    case invalidHex

    public var description: String {
        switch self {
        case .invalidScalar:
            return "non-canonical Decaf448 scalar encoding (>= l)"
        case .invalidElement:
            return "invalid canonical RFC 9496 Decaf448 element encoding"
        case .invalidSecretKey:
            return "invalid Decaf448 secret key (zero, >= l, or tweak cancellation)"
        case .invalidPublicKey:
            return "invalid Decaf448 public key (invalid encoding, identity, or tweak cancellation)"
        case .invalidTweak:
            return "non-canonical Decaf448 tweak scalar (>= l)"
        case .invalidLength(let expected, let actual):
            return "invalid byte length: expected \(expected) bytes, got \(actual)"
        case .invalidHex:
            return "invalid hexadecimal string"
        }
    }

    /// Maps a non-zero `libdecaf448` C ABI status code to a typed ``Decaf448Error``.
    public static func fromStatus(_ rc: Int32, keyIsPublic: Bool = false) -> Decaf448Error {
        switch rc {
        case DECAF448_ERR_INVALID_SCALAR.rawValue:
            return .invalidScalar
        case DECAF448_ERR_INVALID_ELEMENT.rawValue:
            return .invalidElement
        case DECAF448_ERR_INVALID_KEY.rawValue:
            return keyIsPublic ? .invalidPublicKey : .invalidSecretKey
        case DECAF448_ERR_INVALID_TWEAK.rawValue:
            return .invalidTweak
        default:
            preconditionFailure("unexpected libdecaf448 C ABI status code: \(rc)")
        }
    }
}

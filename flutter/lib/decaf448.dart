/// Idiomatic Flutter and Dart bindings for the RFC 9496 **Decaf448** prime-order
/// elliptic curve group, scalar field arithmetic (`Z_l`), canonical 56-byte keys,
/// [KeyPair], and homomorphic additive key tweaking—backed by `libdecaf448`.
library;

export 'src/decaf448_impl.dart' show Element, Scalar;
export 'src/error.dart'
    show
        Decaf448ErrorCode,
        Decaf448Exception,
        InvalidElementException,
        InvalidHexException,
        InvalidLengthException,
        InvalidPublicKeyException,
        InvalidScalarException,
        InvalidSecretKeyException,
        InvalidTweakException;
export 'src/ffi.dart'
    show
        Decaf448ElementStruct,
        Decaf448Ffi,
        Decaf448Layouts,
        Decaf448Native,
        Decaf448PlatformInfo,
        Decaf448PubkeyStruct,
        Decaf448ScalarStruct,
        Decaf448SeckeyStruct,
        Decaf448TweakStruct,
        Decaf448WideScalarStruct,
        decaf448AssetId,
        decaf448ErrInvalidElement,
        decaf448ErrInvalidKey,
        decaf448ErrInvalidScalar,
        decaf448ErrInvalidTweak,
        decaf448ErrNotEqual,
        decaf448ErrNullPtr,
        decaf448Ok,
        elementLen,
        publicKeyLen,
        scalarLen,
        secretKeyLen,
        tweakLen,
        wideScalarLen;
export 'src/keys.dart'
    show
        KeyPair,
        Keypair,
        PublicKey,
        SecretKey,
        Tweak,
        orderPublicKeys,
        sortPublicKeys,
        sortPublicKeysInPlace;
export 'src/util.dart'
    show
        ScratchArena,
        SecretPointer,
        compareUnsignedLex,
        ctEq,
        ctIsZero,
        decodeHex,
        encodeHex,
        encodeHexLower,
        encodeHexUpper,
        requireFixedBytes,
        withWipedScratch,
        zeroize,
        zeroizeBytes,
        zeroizePointer;

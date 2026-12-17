use core::str::FromStr;
use decaf448::{
    ELEMENT_LEN, Element, Error, KeyPair, Keypair, PUBLIC_KEY_LEN, PublicKey, SCALAR_LEN,
    SECRET_KEY_LEN, Scalar, SecretKey, StackSeckey, TWEAK_LEN, Tweak, WIDE_SCALAR_LEN, ct_eq,
    ct_is_zero, hex, order_public_keys, sort_public_keys, zeroize,
};

fn hex56(hex: &str) -> [u8; 56] {
    let cleaned: String = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    assert_eq!(cleaned.len(), 112);
    let mut out = [0u8; 56];
    for i in 0..56 {
        out[i] = u8::from_str_radix(&cleaned[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn deterministic_scalar_bytes(mul_step: usize, add_bias: usize, msb: u8) -> [u8; 56] {
    let mut out = [0u8; 56];
    for (i, byte) in out.iter_mut().enumerate().take(55) {
        *byte = (i * mul_step + add_bias) as u8;
    }
    out[55] = msb;
    out
}

const SCALAR_L_MINUS_1_HEX: &str = concat!(
    "f24458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c",
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f"
);
const SCALAR_L_HEX: &str = concat!(
    "f34458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c",
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f"
);
const SCALAR_L_PLUS_1_HEX: &str = concat!(
    "f44458ab 92c27823 558fc58d 72c26c21 9036d6ae 49db4ec4 e923ca7c",
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffff3f"
);
const FIELD_P_HEX: &str = concat!(
    "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    "feffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"
);

// RFC 9496 Appendix B.1: Multiples 0..15 of the canonical Decaf448 generator.
const RFC9496_B1_MULTIPLES: [&str; 16] = [
    "00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000",
    "66666666 66666666 66666666 66666666 66666666 66666666 66666666 33333333 33333333 33333333 33333333 33333333 33333333 33333333",
    "c898eb4f 87f97c56 4c6fd61f c7e49689 314a1f81 8ec85eeb 3bd5514a c816d387 78f69ef3 47a89fca 817e66de fdedce17 8c7cc709 b2116e75",
    "a0c09bf2 ba7208fd a0f4bfe3 d0f5b29a 54301230 6d43831b 5adc6fe7 f8596fa3 08763db1 5468323b 11cf6e4a eb8c18fe 44678f44 545a69bc",
    "b46f1836 aa287c0a 5a5653f0 ec5ef9e9 03f436e2 1c1570c2 9ad9e5f5 96da97ee af17150a e30bcb31 74d04bc2 d712c8c7 789d7cb4 fda138f4",
    "1c5bbecf 4741dfaa e79db72d face00ea aac502c2 060934b6 eaaeca6a 20bd3da9 e0be8777 f7d02033 d1b15884 232281a4 1fc7f80e ed04af5e",
    "86ff0182 d40f7f9e db786251 5821bd67 bfd6165a 3c44de95 d7df79b8 779ccf64 60e3c68b 70c16aaa 280f2d7b 3f22d745 b97a8990 6cfc476c",
    "502bcb68 42eb06f0 e49032ba e87c554c 031d6d4d 2d7694ef bf9c468d 48220c50 f8ca2884 3364d70c ee92d6fe 246e6144 8f9db980 8b3b2408",
    "0c9810f1 e2ebd389 caa78937 4d780079 74ef4d17 227316f4 0e578b33 6827da3f 6b482a47 94eb6a39 75b971b5 e1388f52 e91ea2f1 bcb0f912",
    "20d41d85 a18d5657 a2964032 1563bbd0 4c2ffbd0 a37a7ba4 3a4f7d26 3ce26faf 4e1f74f9 f4b590c6 9229ae57 1fe37fa6 39b5b8eb 48bd9a55",
    "e6b4b8f4 08c7010d 0601e7ed a0c309a1 a42720d6 d06b5759 fdc4e1ef e22d076d 6c44d42f 508d67be 462914d2 8b8edce3 2e709430 5164af17",
    "be88bbb8 6c59c13d 8e9d09ab 98105f69 c2d1dd13 4dbcd3b0 863658f5 3159db64 c0e139d1 80f3c89b 8296d0ae 324419c0 6fa87fc7 daaf34c1",
    "a456f936 9769e8f0 8902124a 0314c7a0 6537a06e 32411f4f 93415950 a17badfa 7442b621 7434a3a0 5ef45be5 f10bd7b2 ef8ea00c 431edec5",
    "186e452c 4466aa43 83b4c002 10d52e79 22dbf977 1e8b47e2 29a9b7b7 3c8d10fd 7ef0b6e4 1530f91f 24a3ed9a b71fa38b 98b2fe47 46d51d68",
    "4ae7fdca e9453f19 5a8ead5c be1a7b96 99673b52 c40ab279 27464887 be53237f 7f3a21b9 38d40d0e c9e15b1d 5130b13f fed81373 a53e2b43",
    "841981c3 bfeec3f6 0cfeca75 d9d8dc17 f46cf010 6f2422b5 9aec580a 58f34227 2e3a5e57 5a055ddb 051390c5 4c24c6ec b1e0aceb 075f6056",
];

// RFC 9496 Appendix B.2: All 21 invalid decaf448 encodings.
const RFC9496_B2_INVALID: [&str; 21] = [
    "8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    "86fcc721 2bd4a0b9 80928666 dc28c444 a605ef38 e09fb569 e28d4443 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    "866d54bd 4c4ff41a 55d4eefd beca73cb d653c7bd 3135b383 708ec0bd ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    "4a380ccd ab9c8636 4a89e77a 464d64f9 157538cf dfa686ad c0d5ece4 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    "f22d9d4c 945dd44d 11e0b1d3 d3d358d9 59b4844d 83b08c44 e659d79f ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    "8cdffc68 1aa99e9c 818c8ef4 c3808b58 e86acdef 1ab68c84 77af185b ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    "0e1c12ac 7b5920ef fbd044e8 97c57634 e2d05b5c 27f8fa3d f8a086a1 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff",
    "15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795",
    "455d3802 38434ab7 40a56267 f4f46b7d 2eb2dd8e e905e51d 7b0ae8a6 cb2bae50 1e67df34 ab21fa45 946068c9 f233939b 1d9521a9 98b7cb93",
    "810b1d8e 8bf3a9c0 23294bbf d3d905a9 7531709b dc0f4239 0feedd70 10f77e98 686d400c 9c86ed25 0ceecd9d e0a18888 ffecda0f 4ea1c60d",
    "d3af9cc4 1be0e5de 83c0c627 3bedcb93 51970110 044a9a41 c7b9b226 7cdb9d7b f4dc9c2f db8bed32 87818460 4f1d9944 305a8df4 274ce301",
    "9312bcab 09009e43 30ff89c4 bc1e9e00 0d863efc 3c863d3b 6c507a40 fd2cdefd e1bf0892 b4b5ed97 80b91ed1 398fb4a7 344c605a a5efda74",
    "53d11bce 9e62a29d 63ed82ae 93761bdd 76e38c21 e2822d6e bee5eb1c 5b8a03ea f9df749e 2490eda9 d8ac27d1 f71150de 93668074 d18d1c3a",
    "697c1aed 3cd88585 15d4be8a c158b229 fe184d79 cb2b06e4 9210a6f3 a7cd537b cd9bd390 d96c4ab6 a4406da5 d9364072 6285370c fa95df80",
    "58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0",
    "8ca37ee2 b15693f0 6e910cf4 3c4e32f1 d5551dda 8b1e48cb 6ddd55e4 40dbc7b2 96b60191 9a4e4069 f59239ca 247ff693 f7daa42f 086122b1",
    "982c0ec7 f43d9f97 c0a74b36 db0abd9c a6bfb981 23a90782 787242c8 a523cdc7 6df14a91 0d544711 27e7662a 1059201f 902940cd 39d57af5",
    "baa9ab82 d07ca282 b968a911 a6c3728d 74bf2fe2 58901925 787f03ee 4be7e3cb 6684fd1b cfe5071a 9a974ad2 49a4aaa8 ca812642 16c68574",
    "2ed9ffe2 ded67a37 2b181ac5 24996402 c4297062 9db03f5e 8636cbaf 6074b523 d154a7a8 c4472c4c 353ab88c d6fec7da 7780834c c5bd5242",
    "f063769e 4241e76d 815800e4 933a3a14 4327a30e c40758ad 3723a788 388399f7 b3f5d45b 6351eb8e ddefda7d 5bff4ee9 20d338a8 b89d8b63",
    "5a0104f1 f55d152c eb68bc13 81824998 91d90ee8 f09b4003 8ccc1e07 cb621fd4 62f781d0 45732a4f 0bda73f0 b2acf943 55424ff0 388d4b9c",
];

#[test]
fn constants_and_lengths() {
    assert_eq!(Scalar::LEN, 56);
    assert_eq!(Scalar::WIDE_LEN, 112);
    assert_eq!(Element::LEN, 56);
    assert_eq!(SecretKey::LEN, 56);
    assert_eq!(SecretKey::WIDE_LEN, 112);
    assert_eq!(PublicKey::LEN, 56);
    assert_eq!(Tweak::LEN, 56);
    assert_eq!(Tweak::WIDE_LEN, 112);
    assert!(Element::IDENTITY.is_identity());
    assert!(!Element::GENERATOR.is_identity());
    assert_eq!(Element::GENERATOR.encode(), hex56(RFC9496_B1_MULTIPLES[1]));
}

#[test]
fn rfc9496_appendix_b1_generator_multiples() {
    let mut acc = Element::IDENTITY;
    for (k, expected_hex) in RFC9496_B1_MULTIPLES.iter().enumerate() {
        let expected_bytes = hex56(expected_hex);
        let expected_elem = Element::decode(expected_bytes).unwrap();

        let s = Scalar::from(k as u64);
        assert_eq!(acc, expected_elem);
        assert_eq!(acc.encode(), expected_bytes);
        assert_eq!(Element::scalar_mul_base(&s), expected_elem);
        assert_eq!(Element::GENERATOR * &s, expected_elem);
        assert_eq!(&s * Element::GENERATOR, expected_elem);

        acc += Element::GENERATOR;
    }
}

#[test]
fn rfc9496_appendix_b2_invalid_encodings_rejected() {
    for bad_hex in RFC9496_B2_INVALID {
        let bad_bytes = hex56(bad_hex);
        assert_eq!(Element::validate(&bad_bytes), Err(Error::InvalidElement));
        assert_eq!(Element::decode(bad_bytes), Err(Error::InvalidElement));
        assert_eq!(PublicKey::validate(&bad_bytes), Err(Error::InvalidPublicKey));
        assert_eq!(PublicKey::from_bytes(bad_bytes), Err(Error::InvalidPublicKey));
    }
    assert_eq!(Element::decode(hex56(FIELD_P_HEX)), Err(Error::InvalidElement));
    assert_eq!(Element::decode([0xFF; 56]), Err(Error::InvalidElement));
}

#[test]
fn scalar_boundaries_arithmetic_and_wide_reduction() {
    let l_minus_1 = Scalar::from_bytes(hex56(SCALAR_L_MINUS_1_HEX)).unwrap();
    Scalar::validate(&hex56(SCALAR_L_MINUS_1_HEX)).unwrap();
    assert_eq!(Scalar::validate(&hex56(SCALAR_L_HEX)), Err(Error::InvalidScalar));
    assert_eq!(Scalar::from_bytes(hex56(SCALAR_L_HEX)), Err(Error::InvalidScalar));
    assert_eq!(
        Scalar::from_bytes(hex56(SCALAR_L_PLUS_1_HEX)),
        Err(Error::InvalidScalar)
    );
    assert_eq!(Scalar::from_bytes([0xFF; 56]), Err(Error::InvalidScalar));
    assert_eq!(
        Scalar::from_slice(&[0u8; 55]),
        Err(Error::InvalidLength {
            expected: 56,
            actual: 55
        })
    );

    assert!(Scalar::ZERO.is_zero());
    assert!(!Scalar::ONE.is_zero());
    assert_eq!(-Scalar::ZERO, Scalar::ZERO);
    assert_eq!(-Scalar::ONE, l_minus_1);
    assert_eq!(&l_minus_1 + Scalar::ONE, Scalar::ZERO);
    assert_eq!(&l_minus_1 + Scalar::from(2u8), Scalar::ONE);
    assert_eq!(Scalar::ZERO - Scalar::ONE, l_minus_1);
    assert_eq!(&l_minus_1 * &l_minus_1, Scalar::ONE);

    let a = Scalar::from_bytes(deterministic_scalar_bytes(37, 13, 0x2a)).unwrap();
    let b = Scalar::from_bytes(deterministic_scalar_bytes(71, 97, 0x3b)).unwrap();
    let c = Scalar::from_bytes(deterministic_scalar_bytes(19, 53, 0x15)).unwrap();

    // Distributivity and associativity.
    assert_eq!(&a * (&b + &c), (&a * &b) + (&a * &c));
    assert_eq!((&a * &b) * &c, &a * (&b * &c));
    assert_eq!((&a + &b) - &b, a);

    // Wide reduction consistency: reducing `a || 0` equals `a`.
    let mut wide_low = [0u8; 112];
    wide_low[..56].copy_from_slice(a.as_bytes());
    assert_eq!(Scalar::from_bytes_wide(&wide_low), a);

    // Non-trivial 112-byte reduction produces a valid canonical scalar.
    let mut wide = [0u8; 112];
    for (i, byte) in wide.iter_mut().enumerate() {
        *byte = (i * 59 + 11) as u8;
    }
    let mut reduced = Scalar::from_slice_wide(&wide).unwrap();
    assert_eq!(Scalar::from_bytes(reduced.to_bytes()).unwrap(), reduced);
    reduced.zeroize();
    assert!(reduced.is_zero());
}

#[test]
fn group_laws_and_hex_roundtrip() {
    let g = Element::GENERATOR;
    let b2 = g.double();
    assert_eq!(b2.encode(), hex56(RFC9496_B1_MULTIPLES[2]));
    assert_eq!(b2 - g, g);
    assert_eq!(g - g, Element::IDENTITY);
    assert_eq!(g + (-g), Element::IDENTITY);

    let l_minus_1 = Scalar::from_bytes(hex56(SCALAR_L_MINUS_1_HEX)).unwrap();
    assert_eq!(Element::scalar_mul_base(&l_minus_1), -g);
    assert_eq!(Element::scalar_mul_base(&l_minus_1) + g, Element::IDENTITY);

    // Hex formatting and FromStr roundtrip.
    let hex_str = format!("{b2}");
    assert_eq!(hex_str.len(), 112);
    let parsed = Element::from_str(&hex_str).unwrap();
    assert_eq!(parsed, b2);
    assert_eq!(Element::from_str(&format!("{b2:X}")).unwrap(), b2);
    assert_eq!(Element::from_str("abcd"), Err(Error::InvalidHex));
}

#[test]
fn keys_tweaking_homomorphism_cancellation_and_redaction() {
    // Reject 0 and >= l for secret keys; reject identity for public keys.
    assert_eq!(SecretKey::from_bytes([0u8; 56]), Err(Error::InvalidSecretKey));
    assert_eq!(
        SecretKey::from_bytes(hex56(SCALAR_L_HEX)),
        Err(Error::InvalidSecretKey)
    );
    assert_eq!(
        PublicKey::from_bytes([0u8; 56]),
        Err(Error::InvalidPublicKey)
    );
    assert_eq!(
        PublicKey::from_element(Element::IDENTITY),
        Err(Error::InvalidPublicKey)
    );

    let sk_bytes = deterministic_scalar_bytes(41, 17, 0x25);
    SecretKey::validate(&sk_bytes).unwrap();
    let sk = SecretKey::from_bytes(sk_bytes).unwrap();
    let pk = sk.public_key();
    PublicKey::validate(pk.as_bytes()).unwrap();
    assert_eq!(PublicKey::from(&sk), pk);
    assert_eq!(PublicKey::from_secret_key(&sk), pk);

    // Debug output redacts secret key and tweak contents.
    assert_eq!(format!("{sk:?}"), "SecretKey([REDACTED])");
    let tw = Tweak::from_bytes(deterministic_scalar_bytes(67, 103, 0x19)).unwrap();
    Tweak::validate(tw.as_bytes()).unwrap();
    assert_eq!(format!("{tw:?}"), "Tweak([REDACTED])");

    // Zero tweak is identity tweak.
    assert_eq!(sk.tweak_add(&Tweak::ZERO).unwrap(), sk);
    assert_eq!(pk.tweak_add(&Tweak::ZERO).unwrap(), pk);

    // Homomorphic additive tweaking: pubkey(sk + t) == pubkey(sk) + t * G.
    let child_sk = sk.tweak_add(&tw).unwrap();
    let child_pk = pk.tweak_add(&tw).unwrap();
    assert_eq!(child_sk.public_key(), child_pk);

    // Multi-step tweaking commutativity and associativity.
    let mut tw2 = Tweak::from_bytes_wide(&[0x5Au8; 112]);
    let pk_12 = pk.tweak_add(&tw).unwrap().tweak_add(&tw2).unwrap();
    let pk_21 = pk.tweak_add(&tw2).unwrap().tweak_add(&tw).unwrap();
    let combined_tweak = Tweak::from(tw.to_scalar() + tw2.to_scalar());
    assert_eq!(pk_12, pk_21);
    assert_eq!(pk.tweak_add(&combined_tweak).unwrap(), pk_12);

    // Tweak cancellation (tweak == -sk mod l) fails cleanly.
    let cancel_tweak = Tweak::from(-sk.to_scalar());
    assert_eq!(sk.tweak_add(&cancel_tweak), Err(Error::InvalidSecretKey));
    assert_eq!(pk.tweak_add(&cancel_tweak), Err(Error::InvalidPublicKey));

    // Invalid tweak (>= l) fails with InvalidTweak.
    assert_eq!(
        Tweak::validate(&hex56(SCALAR_L_HEX)),
        Err(Error::InvalidTweak)
    );
    assert_eq!(
        Tweak::from_bytes(hex56(SCALAR_L_HEX)),
        Err(Error::InvalidTweak)
    );

    // Explicit zeroize methods on secret-bearing types.
    child_sk.zeroize();
    assert!(!tw2.is_zero());
    tw2.zeroize();
    assert!(tw2.is_zero());
}

#[test]
fn keypair_ordering_sorting_ct_and_hex_helpers() {
    assert_eq!(SCALAR_LEN, 56);
    assert_eq!(WIDE_SCALAR_LEN, 112);
    assert_eq!(ELEMENT_LEN, 56);
    assert_eq!(SECRET_KEY_LEN, 56);
    assert_eq!(PUBLIC_KEY_LEN, 56);
    assert_eq!(TWEAK_LEN, 56);

    let kp_a = KeyPair::from_bytes_wide(&[0x33u8; 112]).unwrap();
    let kp_b = Keypair::from_slice_wide(&[0x77u8; 112]).unwrap();
    assert_eq!(kp_a.secret_key().public_key(), *kp_a.public_key());
    assert_eq!(kp_a.secret_key().key_pair(), kp_a);
    assert_eq!(kp_a.secret_key().keypair(), kp_a);
    assert_eq!(
        KeyPair::from_bytes(kp_a.secret_key().to_bytes()).unwrap(),
        kp_a
    );
    assert_eq!(
        KeyPair::from_secret_key_slice(kp_a.secret_key().as_bytes()).unwrap(),
        kp_a
    );
    assert!(format!("{kp_a:?}").contains("[REDACTED]"));

    let tweak = Tweak::from_bytes_wide(&[0x19u8; 112]);
    let tweaked = kp_a.tweak_add(&tweak).unwrap();
    assert_eq!(
        tweaked.public_key(),
        &kp_a.public_key().tweak_add(&tweak).unwrap()
    );
    let cancel = Tweak::from(-kp_a.secret_key().to_scalar());
    assert_eq!(kp_a.tweak_add(&cancel), Err(Error::InvalidSecretKey));

    let (lo1, hi1) = order_public_keys(kp_a.public_key(), kp_b.public_key());
    let (lo2, hi2) = order_public_keys(kp_b.public_key(), kp_a.public_key());
    assert_eq!((lo1, hi1), (lo2, hi2));
    assert!(lo1 <= hi1);

    let mut pks = [
        PublicKey::from_bytes(hex56(RFC9496_B1_MULTIPLES[3])).unwrap(),
        PublicKey::from_bytes(hex56(RFC9496_B1_MULTIPLES[1])).unwrap(),
        PublicKey::from_bytes(hex56(RFC9496_B1_MULTIPLES[2])).unwrap(),
    ];
    sort_public_keys(&mut pks);
    assert!(pks[0] <= pks[1] && pks[1] <= pks[2]);

    let mut raw = [0xAAu8; 16];
    assert!(!ct_is_zero(&raw));
    assert!(ct_eq(&raw, &[0xAAu8; 16]));
    assert!(!ct_eq(&raw, &[0xABu8; 16]));
    zeroize(&mut raw);
    assert!(ct_is_zero(&raw));

    let decoded: [u8; 4] = hex::decode_hex("deadBEEF", true).unwrap();
    assert_eq!(decoded, [0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(hex::decode_hex::<4>("deadzzef", true), Err(Error::InvalidHex));

    let mut staged = StackSeckey::zeroed();
    staged.copy_from_bytes(kp_a.secret_key().as_bytes());
    assert!(!staged.as_ptr().is_null());
    drop(staged);

    let (sk_owned, pk_owned) = tweaked.into_parts();
    assert_eq!(sk_owned.public_key(), pk_owned);
    kp_a.zeroize();
}

#[test]
fn repr_transparent_ffi_roundtrip_and_canonical_ordering() {
    let sk1 = SecretKey::from_bytes(deterministic_scalar_bytes(13, 7, 0x11)).unwrap();
    let sk2 = SecretKey::from_bytes(deterministic_scalar_bytes(29, 3, 0x22)).unwrap();
    let pk1 = sk1.public_key();
    let pk2 = sk2.public_key();
    let tw = Tweak::from_bytes_wide(&[0x33u8; 112]);
    let sc = sk1.to_scalar();
    let el = pk1.to_element();

    // SAFETY: each FFI value is obtained from a validated wrapper via `as_ffi()`.
    unsafe {
        assert_eq!(SecretKey::from_ffi_unchecked(*sk1.as_ffi()), sk1);
        assert_eq!(PublicKey::from_ffi_unchecked(*pk1.as_ffi()), pk1);
        assert_eq!(Tweak::from_ffi_unchecked(*tw.as_ffi()), tw);
        assert_eq!(Scalar::from_ffi_unchecked(*sc.as_ffi()), sc);
        assert_eq!(Element::from_ffi_unchecked(*el.as_ffi()), el);
    }

    // Lexicographical byte ordering on PublicKey and Element matches `.as_bytes()`.
    assert_eq!(pk1.cmp(&pk2), pk1.as_bytes().cmp(pk2.as_bytes()));
    assert_eq!(
        pk1.to_element().cmp(&pk2.to_element()),
        pk1.as_bytes().cmp(pk2.as_bytes())
    );
}

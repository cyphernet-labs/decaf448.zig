import unittest

import decaf448
from decaf448 import (
    ELEMENT_LEN,
    PUBLIC_KEY_LEN,
    SCALAR_LEN,
    SECRET_KEY_LEN,
    TWEAK_LEN,
    WIDE_SCALAR_LEN,
    Decaf448Error,
    Element,
    InvalidElementError,
    InvalidPublicKeyError,
    InvalidScalarError,
    InvalidSecretKeyError,
    InvalidTweakError,
    KeyPair,
    Keypair,
    PublicKey,
    Scalar,
    SecretKey,
    Tweak,
    ct_eq,
    ct_is_zero,
    order_public_keys,
    sort_public_keys,
    zeroize,
)

GROUP_ORDER_L = (
    2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
)
FIELD_PRIME_P = 2**448 - 2**224 - 1


def hex56(s: str) -> bytes:
    cleaned = "".join(s.split())
    assert len(cleaned) == 112
    return bytes.fromhex(cleaned)


RFC9496_B1_MULTIPLES = [
    hex56(
        "00000000 00000000 00000000 00000000 00000000 00000000 00000000"
        "00000000 00000000 00000000 00000000 00000000 00000000 00000000"
    ),
    hex56(
        "66666666 66666666 66666666 66666666 66666666 66666666 66666666"
        "33333333 33333333 33333333 33333333 33333333 33333333 33333333"
    ),
    hex56(
        "c898eb4f 87f97c56 4c6fd61f c7e49689 314a1f81 8ec85eeb 3bd5514a"
        "c816d387 78f69ef3 47a89fca 817e66de fdedce17 8c7cc709 b2116e75"
    ),
    hex56(
        "a0c09bf2 ba7208fd a0f4bfe3 d0f5b29a 54301230 6d43831b 5adc6fe7"
        "f8596fa3 08763db1 5468323b 11cf6e4a eb8c18fe 44678f44 545a69bc"
    ),
    hex56(
        "b46f1836 aa287c0a 5a5653f0 ec5ef9e9 03f436e2 1c1570c2 9ad9e5f5"
        "96da97ee af17150a e30bcb31 74d04bc2 d712c8c7 789d7cb4 fda138f4"
    ),
    hex56(
        "1c5bbecf 4741dfaa e79db72d face00ea aac502c2 060934b6 eaaeca6a"
        "20bd3da9 e0be8777 f7d02033 d1b15884 232281a4 1fc7f80e ed04af5e"
    ),
    hex56(
        "86ff0182 d40f7f9e db786251 5821bd67 bfd6165a 3c44de95 d7df79b8"
        "779ccf64 60e3c68b 70c16aaa 280f2d7b 3f22d745 b97a8990 6cfc476c"
    ),
    hex56(
        "502bcb68 42eb06f0 e49032ba e87c554c 031d6d4d 2d7694ef bf9c468d"
        "48220c50 f8ca2884 3364d70c ee92d6fe 246e6144 8f9db980 8b3b2408"
    ),
    hex56(
        "0c9810f1 e2ebd389 caa78937 4d780079 74ef4d17 227316f4 0e578b33"
        "6827da3f 6b482a47 94eb6a39 75b971b5 e1388f52 e91ea2f1 bcb0f912"
    ),
    hex56(
        "20d41d85 a18d5657 a2964032 1563bbd0 4c2ffbd0 a37a7ba4 3a4f7d26"
        "3ce26faf 4e1f74f9 f4b590c6 9229ae57 1fe37fa6 39b5b8eb 48bd9a55"
    ),
    hex56(
        "e6b4b8f4 08c7010d 0601e7ed a0c309a1 a42720d6 d06b5759 fdc4e1ef"
        "e22d076d 6c44d42f 508d67be 462914d2 8b8edce3 2e709430 5164af17"
    ),
    hex56(
        "be88bbb8 6c59c13d 8e9d09ab 98105f69 c2d1dd13 4dbcd3b0 863658f5"
        "3159db64 c0e139d1 80f3c89b 8296d0ae 324419c0 6fa87fc7 daaf34c1"
    ),
    hex56(
        "a456f936 9769e8f0 8902124a 0314c7a0 6537a06e 32411f4f 93415950"
        "a17badfa 7442b621 7434a3a0 5ef45be5 f10bd7b2 ef8ea00c 431edec5"
    ),
    hex56(
        "186e452c 4466aa43 83b4c002 10d52e79 22dbf977 1e8b47e2 29a9b7b7"
        "3c8d10fd 7ef0b6e4 1530f91f 24a3ed9a b71fa38b 98b2fe47 46d51d68"
    ),
    hex56(
        "4ae7fdca e9453f19 5a8ead5c be1a7b96 99673b52 c40ab279 27464887"
        "be53237f 7f3a21b9 38d40d0e c9e15b1d 5130b13f fed81373 a53e2b43"
    ),
    hex56(
        "841981c3 bfeec3f6 0cfeca75 d9d8dc17 f46cf010 6f2422b5 9aec580a"
        "58f34227 2e3a5e57 5a055ddb 051390c5 4c24c6ec b1e0aceb 075f6056"
    ),
]

RFC9496_B2_INVALID = [
    hex56("8e24f838 059ee9fe f1e20912 6defe53d cd74ef9b 6304601c 6966099e ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex56("86fcc721 2bd4a0b9 80928666 dc28c444 a605ef38 e09fb569 e28d4443 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex56("866d54bd 4c4ff41a 55d4eefd beca73cb d653c7bd 3135b383 708ec0bd ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex56("4a380ccd ab9c8636 4a89e77a 464d64f9 157538cf dfa686ad c0d5ece4 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex56("f22d9d4c 945dd44d 11e0b1d3 d3d358d9 59b4844d 83b08c44 e659d79f ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex56("8cdffc68 1aa99e9c 818c8ef4 c3808b58 e86acdef 1ab68c84 77af185b ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex56("0e1c12ac 7b5920ef fbd044e8 97c57634 e2d05b5c 27f8fa3d f8a086a1 ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff"),
    hex56("15141bd2 121837ef 71a0016b d11be757 507221c2 6542244f 23806f3f d3496b7d 4c368262 76f3bf5d eea2c60c 4fa4cec6 9946876d a497e795"),
    hex56("455d3802 38434ab7 40a56267 f4f46b7d 2eb2dd8e e905e51d 7b0ae8a6 cb2bae50 1e67df34 ab21fa45 946068c9 f233939b 1d9521a9 98b7cb93"),
    hex56("810b1d8e 8bf3a9c0 23294bbf d3d905a9 7531709b dc0f4239 0feedd70 10f77e98 686d400c 9c86ed25 0ceecd9d e0a18888 ffecda0f 4ea1c60d"),
    hex56("d3af9cc4 1be0e5de 83c0c627 3bedcb93 51970110 044a9a41 c7b9b226 7cdb9d7b f4dc9c2f db8bed32 87818460 4f1d9944 305a8df4 274ce301"),
    hex56("9312bcab 09009e43 30ff89c4 bc1e9e00 0d863efc 3c863d3b 6c507a40 fd2cdefd e1bf0892 b4b5ed97 80b91ed1 398fb4a7 344c605a a5efda74"),
    hex56("53d11bce 9e62a29d 63ed82ae 93761bdd 76e38c21 e2822d6e bee5eb1c 5b8a03ea f9df749e 2490eda9 d8ac27d1 f71150de 93668074 d18d1c3a"),
    hex56("697c1aed 3cd88585 15d4be8a c158b229 fe184d79 cb2b06e4 9210a6f3 a7cd537b cd9bd390 d96c4ab6 a4406da5 d9364072 6285370c fa95df80"),
    hex56("58ad4871 5c9a1025 69b68b88 362a4b06 45781f5a 19eb7e59 c6a4686f d0f0750f f42e3d7a f1ab38c2 9d69b670 f3125891 9c9fdbf6 093d06c0"),
    hex56("8ca37ee2 b15693f0 6e910cf4 3c4e32f1 d5551dda 8b1e48cb 6ddd55e4 40dbc7b2 96b60191 9a4e4069 f59239ca 247ff693 f7daa42f 086122b1"),
    hex56("982c0ec7 f43d9f97 c0a74b36 db0abd9c a6bfb981 23a90782 787242c8 a523cdc7 6df14a91 0d544711 27e7662a 1059201f 902940cd 39d57af5"),
    hex56("baa9ab82 d07ca282 b968a911 a6c3728d 74bf2fe2 58901925 787f03ee 4be7e3cb 6684fd1b cfe5071a 9a974ad2 49a4aaa8 ca812642 16c68574"),
    hex56("2ed9ffe2 ded67a37 2b181ac5 24996402 c4297062 9db03f5e 8636cbaf 6074b523 d154a7a8 c4472c4c 353ab88c d6fec7da 7780834c c5bd5242"),
    hex56("f063769e 4241e76d 815800e4 933a3a14 4327a30e c40758ad 3723a788 388399f7 b3f5d45b 6351eb8e ddefda7d 5bff4ee9 20d338a8 b89d8b63"),
    hex56("5a0104f1 f55d152c eb68bc13 81824998 91d90ee8 f09b4003 8ccc1e07 cb621fd4 62f781d0 45732a4f 0bda73f0 b2acf943 55424ff0 388d4b9c"),
]


class TestDecaf448(unittest.TestCase):
    def test_constants_and_exception_hierarchy(self) -> None:
        self.assertEqual(Scalar.LEN, 56)
        self.assertEqual(Scalar.WIDE_LEN, 112)
        self.assertEqual(Element.LEN, 56)
        self.assertEqual(SecretKey.LEN, 56)
        self.assertEqual(SecretKey.WIDE_LEN, 112)
        self.assertEqual(PublicKey.LEN, 56)
        self.assertEqual(Tweak.LEN, 56)
        self.assertEqual(Tweak.WIDE_LEN, 112)
        self.assertEqual(SCALAR_LEN, 56)
        self.assertEqual(WIDE_SCALAR_LEN, 112)
        self.assertEqual(ELEMENT_LEN, 56)
        self.assertEqual(SECRET_KEY_LEN, 56)
        self.assertEqual(PUBLIC_KEY_LEN, 56)
        self.assertEqual(Tweak.LEN, TWEAK_LEN)
        self.assertIs(Keypair, KeyPair)
        self.assertEqual(decaf448.__version__, "0.2.0")

        self.assertTrue(issubclass(Decaf448Error, ValueError))
        for sub in (
            InvalidScalarError,
            InvalidElementError,
            InvalidSecretKeyError,
            InvalidPublicKeyError,
            InvalidTweakError,
        ):
            self.assertTrue(issubclass(sub, Decaf448Error))
            self.assertTrue(issubclass(sub, ValueError))

    def test_rfc9496_appendix_b1_generator_multiples(self) -> None:
        acc = Element.identity()
        gen = Element.generator()
        self.assertTrue(acc.is_identity())
        self.assertFalse(bool(acc))
        self.assertFalse(gen.is_identity())
        self.assertTrue(bool(gen))

        for k, expected_bytes in enumerate(RFC9496_B1_MULTIPLES):
            expected_elem = Element.decode(expected_bytes)
            s = Scalar.from_int(k)
            self.assertEqual(acc, expected_elem)
            self.assertEqual(bytes(acc), expected_bytes)
            self.assertEqual(Element.scalar_mul_base(s), expected_elem)
            self.assertEqual(gen * s, expected_elem)
            self.assertEqual(s * gen, expected_elem)
            acc = acc + gen

    def test_rfc9496_appendix_b2_invalid_encodings(self) -> None:
        for bad in RFC9496_B2_INVALID:
            with self.assertRaises(InvalidElementError):
                Element.validate(bad)
            with self.assertRaises(InvalidElementError):
                Element.decode(bad)
            with self.assertRaises(InvalidPublicKeyError):
                PublicKey.validate(bad)
            with self.assertRaises(InvalidPublicKeyError):
                PublicKey.from_bytes(bad)

        with self.assertRaises(InvalidElementError):
            Element.decode(FIELD_PRIME_P.to_bytes(56, "little"))
        with self.assertRaises(InvalidElementError):
            Element.decode(b"\xff" * 56)
        with self.assertRaises(InvalidElementError):
            Element.decode(b"\x00" * 55)

    def test_scalar_arithmetic_wide_reduction_and_conversions(self) -> None:
        s0 = Scalar.zero()
        s1 = Scalar.one()
        s_lm1 = Scalar.from_int(GROUP_ORDER_L - 1)

        self.assertTrue(s0.is_zero())
        self.assertFalse(bool(s0))
        self.assertTrue(bool(s1))
        self.assertEqual(len(s1), 56)
        self.assertEqual(int(s0), 0)
        self.assertEqual(int(s1), 1)
        self.assertEqual(int(s_lm1), GROUP_ORDER_L - 1)

        self.assertEqual(-s0, s0)
        self.assertEqual(-s1, s_lm1)
        self.assertEqual(s_lm1 + s1, s0)
        self.assertEqual(s0 - s1, s_lm1)
        self.assertEqual(s_lm1 * s_lm1, s1)
        self.assertEqual(s1 + s1, Scalar.from_int(2))
        self.assertEqual(s1, s1)

        wide_seed = bytes((i * 73 + 29) & 0xFF for i in range(112))
        reduced = Scalar.from_bytes_wide(wide_seed)
        expected_int = int.from_bytes(wide_seed, "little") % GROUP_ORDER_L
        self.assertEqual(reduced.to_int(), expected_int)
        self.assertEqual(Scalar.from_hex(reduced.to_hex()), reduced)
        reduced.zeroize()
        self.assertTrue(reduced.is_zero())

        with self.assertRaises(InvalidScalarError):
            Scalar.from_int(-1)
        with self.assertRaises(InvalidScalarError):
            Scalar.from_int(GROUP_ORDER_L)
        with self.assertRaises(InvalidScalarError):
            Scalar.from_int(2**500)
        with self.assertRaises(InvalidScalarError):
            Scalar.validate(GROUP_ORDER_L.to_bytes(56, "little"))
        with self.assertRaises(InvalidScalarError):
            Scalar.from_bytes(GROUP_ORDER_L.to_bytes(56, "little"))
        with self.assertRaises(InvalidScalarError):
            Scalar.from_bytes(b"\x00" * 55)

        with self.assertRaises(TypeError):
            _ = s1 * "not_a_scalar_or_element"  # type: ignore[operator]

    def test_group_laws_and_hashing(self) -> None:
        g = Element.generator()
        b2 = g.double()
        self.assertEqual(bytes(b2), RFC9496_B1_MULTIPLES[2])
        self.assertEqual(b2 - g, g)
        self.assertEqual(g - g, Element.identity())
        self.assertEqual(g + (-g), Element.identity())
        self.assertEqual(Element.from_hex(b2.to_hex()), b2)

        s = {g, b2, Element.decode(RFC9496_B1_MULTIPLES[2])}
        self.assertEqual(len(s), 2)

    def test_keys_tweaking_homomorphism_cancellation_and_zeroize(self) -> None:
        with self.assertRaises(InvalidSecretKeyError):
            SecretKey.from_bytes(b"\x00" * 56)
        with self.assertRaises(InvalidSecretKeyError):
            SecretKey.from_bytes(GROUP_ORDER_L.to_bytes(56, "little"))
        with self.assertRaises(InvalidPublicKeyError):
            PublicKey.from_bytes(b"\x00" * 56)
        with self.assertRaises(InvalidPublicKeyError):
            PublicKey.from_element(Element.identity())

        seed = bytes((i * 43 + 19) & 0xFF for i in range(112))
        sk = SecretKey.from_bytes_wide(seed)
        pk = sk.public_key()

        self.assertEqual(repr(sk), "SecretKey([REDACTED])")
        SecretKey.validate(bytes(sk))
        PublicKey.validate(bytes(pk))
        self.assertEqual(PublicKey.from_secret_key(sk), pk)
        self.assertEqual(PublicKey.from_hex(pk.to_hex()), pk)
        self.assertEqual(SecretKey.from_hex(sk.to_hex()), sk)

        tweak = Tweak.from_bytes_wide(bytes((i * 29 + 101) & 0xFF for i in range(112)))
        Tweak.validate(bytes(tweak))
        self.assertEqual(repr(tweak), "Tweak([REDACTED])")
        self.assertFalse(tweak.is_zero())
        self.assertTrue(Tweak.zero().is_zero())

        # Identity tweak
        self.assertEqual(sk.tweak_add(Tweak.zero()), sk)
        self.assertEqual(pk.tweak_add(Tweak.zero()), pk)

        # Homomorphic additive tweaking (both Tweak object and raw 56-byte buffer)
        child_sk = sk.tweak_add(tweak)
        child_pk = pk.tweak_add(tweak)
        self.assertEqual(child_sk.public_key(), child_pk)
        self.assertEqual(sk.tweak_add(bytes(tweak)), child_sk)
        self.assertEqual(pk.tweak_add(bytes(tweak)), child_pk)

        # Tweak cancellation (-sk mod l)
        cancel_tweak = Tweak.from_scalar(-sk.to_scalar())
        with self.assertRaises(InvalidSecretKeyError):
            sk.tweak_add(cancel_tweak)
        with self.assertRaises(InvalidPublicKeyError):
            pk.tweak_add(cancel_tweak)

        # Non-canonical tweak (>= l)
        bad_tweak = GROUP_ORDER_L.to_bytes(56, "little")
        with self.assertRaises(InvalidTweakError):
            Tweak.validate(bad_tweak)
        with self.assertRaises(InvalidTweakError):
            Tweak.from_bytes(bad_tweak)
        with self.assertRaises(InvalidTweakError):
            sk.tweak_add(bad_tweak)
        with self.assertRaises(InvalidTweakError):
            pk.tweak_add(bad_tweak)

        # Explicit zeroize methods on Tweak and SecretKey
        self.assertEqual(sk, sk)
        self.assertEqual(tweak, tweak)
        tweak.zeroize()
        self.assertTrue(tweak.is_zero())

        child_sk.zeroize()
        self.assertEqual(repr(child_sk), "SecretKey([ZEROIZED])")
        self.assertNotEqual(child_sk, sk)
        with self.assertRaises(InvalidSecretKeyError):
            child_sk.public_key()
        with self.assertRaises(InvalidSecretKeyError):
            bytes(child_sk)

    def test_keypair_ordering_context_managers_and_helpers(self) -> None:
        kp_a = KeyPair.from_bytes_wide(bytes([0x33]) * 112)
        kp_b = Keypair.from_wide_bytes(bytes([0x77]) * 112)
        self.assertEqual(repr(kp_a), "KeyPair([REDACTED])")
        self.assertEqual(kp_a.secret_key().public_key(), kp_a.public_key())
        self.assertEqual(kp_a.secret_key().key_pair(), kp_a)
        self.assertEqual(kp_a.secret_key().keypair(), kp_a)
        self.assertEqual(KeyPair.from_secret_key(kp_a.secret_key()), kp_a)
        self.assertEqual(KeyPair.from_secret_key(bytes(kp_a.secret_key())), kp_a)
        self.assertEqual(KeyPair.from_hex(kp_a.secret_key().to_hex()), kp_a)

        with Tweak.from_wide_bytes(bytes([0x19]) * 112) as tw:
            tweaked = kp_a.tweak_add(tw)
            self.assertEqual(tweaked.public_key(), kp_a.public_key().tweak_add(tw))
        self.assertTrue(tw.is_zero())

        lo1, hi1 = order_public_keys(kp_a.public_key(), kp_b.public_key())
        lo2, hi2 = order_public_keys(kp_b.public_key(), kp_a.public_key())
        self.assertEqual((lo1, hi1), (lo2, hi2))
        self.assertLessEqual(lo1, hi1)

        pks = [
            PublicKey.from_bytes(RFC9496_B1_MULTIPLES[3]),
            PublicKey.from_bytes(RFC9496_B1_MULTIPLES[1]),
            PublicKey.from_bytes(RFC9496_B1_MULTIPLES[2]),
        ]
        sorted_pks = sort_public_keys(pks)
        self.assertEqual(sorted_pks, sorted(pks))

        buf = bytearray(b"\xaa" * 16)
        self.assertFalse(ct_is_zero(buf))
        self.assertTrue(ct_eq(buf, b"\xaa" * 16))
        self.assertFalse(ct_eq(buf, b"\xab" * 16))
        zeroize(buf)
        self.assertTrue(ct_is_zero(buf))

        with kp_a.clone() as temp_kp:
            self.assertEqual(temp_kp, kp_a)
        self.assertEqual(repr(temp_kp), "KeyPair([ZEROIZED])")
        with self.assertRaises(InvalidSecretKeyError):
            temp_kp.secret_key()


if __name__ == "__main__":
    unittest.main()

"""Comprehensive compatibility and cross-verification tests against public ``gmssl``."""

from __future__ import annotations

import os
import unittest

import fast_gmssld
from fast_gmssld import IV, GmsslUtil, func, sm2, sm3, sm4

try:
    from gmssl import func as ref_func
    from gmssl import sm2 as ref_sm2
    from gmssl import sm3 as ref_sm3
    from gmssl import sm4 as ref_sm4

    HAS_REF_GMSSL = True
except ImportError:
    HAS_REF_GMSSL = False


SAMPLE_KEY_HEX = "0123456789abcdeffedcba9876543210"
SAMPLE_KEY_BYTES = bytes.fromhex(SAMPLE_KEY_HEX)
ZERO_IV_BYTES = b"\x00" * 16
CUSTOM_IV_HEX = "000102030405060708090a0b0c0d0e0f"


def _ref_sm3_hmac(key: bytes, data: bytes) -> str:
    """Standard RFC 2104 HMAC-SM3 computed via reference ``gmssl.sm3``."""
    block_size = 64
    if len(key) > block_size:
        key = bytes.fromhex(ref_sm3.sm3_hash(ref_func.bytes_to_list(key)))
    if len(key) < block_size:
        key = key.ljust(block_size, b"\x00")
    k_ipad = bytes(b ^ 0x36 for b in key)
    k_opad = bytes(b ^ 0x5C for b in key)
    inner = bytes.fromhex(ref_sm3.sm3_hash(ref_func.bytes_to_list(k_ipad + data)))
    return ref_sm3.sm3_hash(ref_func.bytes_to_list(k_opad + inner))


class TestPublicExports(unittest.TestCase):
    def test_exports_and_default_iv_override(self):
        self.assertEqual(fast_gmssld.__all__, ["GmsslUtil", "IV", "sm2", "sm3", "sm4", "func"])
        self.assertEqual(IV, ZERO_IV_BYTES)
        self.assertEqual(GmsslUtil.get_default_iv(), ZERO_IV_BYTES)

        # Runtime default IV override takes effect on omitted iv calls
        try:
            updated = GmsslUtil.set_default_iv(CUSTOM_IV_HEX)
            self.assertEqual(updated, bytes.fromhex(CUSTOM_IV_HEX))
            self.assertEqual(fast_gmssld.IV, updated)
            self.assertEqual(GmsslUtil.get_default_iv(), updated)

            ct_default = GmsslUtil.sm4_enc_cbc(b"iv-override-test", SAMPLE_KEY_HEX)
            ct_explicit = GmsslUtil.sm4_enc_cbc(
                b"iv-override-test", SAMPLE_KEY_HEX, iv=CUSTOM_IV_HEX
            )
            self.assertEqual(ct_default, ct_explicit)
            self.assertEqual(GmsslUtil.sm4_dec_cbc(ct_default, SAMPLE_KEY_HEX), b"iv-override-test")

            with self.assertRaises(ValueError):
                GmsslUtil.set_default_iv(b"short")
        finally:
            GmsslUtil.set_default_iv(ZERO_IV_BYTES)
            self.assertEqual(fast_gmssld.IV, ZERO_IV_BYTES)


class TestSm3Compatibility(unittest.TestCase):
    def test_sm3_hash_vectors_and_input_types(self):
        # GB/T 32905-2016 Appendix A.1 standard vector
        self.assertEqual(
            GmsslUtil.sm3_hash(b"abc"),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
        )
        payloads = [
            b"",
            b"abc",
            b"abcd" * 16,
            os.urandom(31),
            os.urandom(64),
            os.urandom(1025),
        ]
        for data in payloads:
            got = GmsslUtil.sm3_hash(data)
            self.assertEqual(len(got), 64)
            self.assertEqual(GmsslUtil.sm3_hash(data.hex()), got)
            self.assertEqual(GmsslUtil.sm3_hash(bytearray(data)), got)
            self.assertEqual(GmsslUtil.sm3_hash(memoryview(data)), got)
            self.assertEqual(sm3.sm3_hash(data), got)
            self.assertEqual(sm3.sm3_hash(list(data)), got)
            self.assertEqual(sm3.sm3_hash(tuple(data)), got)
            if HAS_REF_GMSSL:
                self.assertEqual(got, ref_sm3.sm3_hash(ref_func.bytes_to_list(data)))

    def test_sm3_hmac_various_keys_and_sizes(self):
        keys = [
            SAMPLE_KEY_HEX,
            "00" * 16,
            os.urandom(16),
            os.urandom(64),
            os.urandom(100),  # > 64 bytes triggers SM3 key compression
        ]
        datas = [b"", b"short", os.urandom(63), os.urandom(64), os.urandom(2048)]
        for k in keys:
            k_bytes = bytes.fromhex(k) if isinstance(k, str) else k
            for d in datas:
                got = GmsslUtil.sm3_hmac(k, d)
                self.assertEqual(len(got), 64)
                if isinstance(k, bytes):
                    self.assertEqual(sm3.sm3_hmac(k, d), got)
                if HAS_REF_GMSSL:
                    self.assertEqual(got, _ref_sm3_hmac(k_bytes, d))

    def test_sm3_kdf(self):
        seed_hex = b"0123456789abcdefdeadbeefcafebabe"
        for klen in (1, 16, 32, 48, 65):
            got = sm3.sm3_kdf(seed_hex, klen)
            self.assertEqual(len(got), klen * 2)
            if HAS_REF_GMSSL:
                self.assertEqual(got, ref_sm3.sm3_kdf(seed_hex, klen))


class TestSm4Compatibility(unittest.TestCase):
    def test_sm4_ecb_and_cbc_pkcs7(self):
        samples = [b"", b"a", b"0123456789abcdef", os.urandom(17), os.urandom(1024)]
        for plain in samples:
            ct_cbc = GmsslUtil.sm4_enc_cbc(plain, SAMPLE_KEY_HEX)
            self.assertEqual(GmsslUtil.sm4_dec_cbc(ct_cbc, SAMPLE_KEY_HEX), plain)
            self.assertEqual(GmsslUtil.sm4_dec_cbc(ct_cbc.hex(), SAMPLE_KEY_HEX), plain)

            ct_custom = GmsslUtil.sm4_enc_cbc(plain, SAMPLE_KEY_BYTES, CUSTOM_IV_HEX)
            self.assertEqual(
                GmsslUtil.sm4_dec_cbc(ct_custom, SAMPLE_KEY_BYTES, CUSTOM_IV_HEX), plain
            )

            ct_ecb = GmsslUtil.sm4_enc_ecb(plain, SAMPLE_KEY_HEX)
            self.assertEqual(GmsslUtil.sm4_dec_ecb(ct_ecb, SAMPLE_KEY_HEX), plain)

            if HAS_REF_GMSSL:
                ref_enc = ref_sm4.CryptSM4()
                ref_enc.set_key(SAMPLE_KEY_BYTES, ref_sm4.SM4_ENCRYPT)
                self.assertEqual(ct_cbc, ref_enc.crypt_cbc(IV, plain))
                self.assertEqual(
                    ct_custom, ref_enc.crypt_cbc(bytes.fromhex(CUSTOM_IV_HEX), plain)
                )
                self.assertEqual(ct_ecb, ref_enc.crypt_ecb(plain))

    def test_crypt_sm4_zero_padding_and_errors(self):
        plain = b"zero_padding_payload_123"
        enc = sm4.CryptSM4(mode=sm4.SM4_ENCRYPT, padding_mode=sm4.ZERO)
        enc.set_key(SAMPLE_KEY_BYTES, sm4.SM4_ENCRYPT)
        ct_cbc = enc.crypt_cbc(IV, plain)
        ct_ecb = enc.crypt_ecb(plain)

        dec = sm4.CryptSM4(mode=sm4.SM4_DECRYPT, padding_mode=sm4.ZERO)
        dec.set_key(SAMPLE_KEY_BYTES, sm4.SM4_DECRYPT)
        self.assertEqual(dec.crypt_cbc(IV, ct_cbc), plain)
        self.assertEqual(dec.crypt_ecb(ct_ecb), plain)

        if HAS_REF_GMSSL:
            # Upstream gmssl==3.2.2 hardcodes PKCS7 inside crypt_cbc; verify our zero-padded
            # blocks match upstream raw block encryption on the zero-padded plaintext.
            zero_padded = bytes(func.zero_padding(plain, 16))
            ref_enc = ref_sm4.CryptSM4()
            ref_enc.set_key(SAMPLE_KEY_BYTES, ref_sm4.SM4_ENCRYPT)
            self.assertEqual(ct_cbc, ref_enc.crypt_cbc(IV, zero_padded)[: len(zero_padded)])
            self.assertEqual(ct_ecb, ref_enc.crypt_ecb(zero_padded)[: len(zero_padded)])

        with self.assertRaises(ValueError):
            enc.set_key(b"short", sm4.SM4_ENCRYPT)
        with self.assertRaises(ValueError):
            GmsslUtil.sm4("enc", "cbc", b"abc", key=None)


class TestSm2Compatibility(unittest.TestCase):
    def setUp(self):
        self.priv_hex, self.pub_hex = GmsslUtil.sm2_generate_keypair()
        self.pub_04_hex = "04" + self.pub_hex

    def test_sm2_encrypt_decrypt_interop_both_modes(self):
        plain_hex = "0123456789abcdef0123456789abcdef"
        plain_bytes = bytes.fromhex(plain_hex)

        ct = GmsslUtil.sm2_enc(plain_hex, pub=self.pub_04_hex, priv="")
        self.assertIsNotNone(ct)
        # 64B C1 (no 0x04 prefix) + 32B C3 + 16B C2
        self.assertEqual(len(ct), 64 + 32 + 16)
        self.assertEqual(GmsslUtil.sm2_dec(ct, self.pub_hex, self.priv_hex), plain_bytes)
        self.assertEqual(GmsslUtil.sm2_dec(ct.hex(), None, self.priv_hex), plain_bytes)

        if HAS_REF_GMSSL:
            for mode in (1, 0):
                ref_ctx = ref_sm2.CryptSM2(self.priv_hex, self.pub_hex, mode=mode)
                new_ctx = sm2.CryptSM2(self.priv_hex, self.pub_hex, mode=mode)

                ref_ct = ref_ctx.encrypt(plain_bytes)
                self.assertEqual(new_ctx.decrypt(ref_ct), plain_bytes)

                new_ct = new_ctx.encrypt(plain_bytes)
                self.assertEqual(ref_ctx.decrypt(new_ct), plain_bytes)

    def test_sm2_sign_verify_interop_raw_and_asn1(self):
        msg = b"fast-gmssld sm2 signature verification payload"
        sig = GmsslUtil.sm2_sign(msg, self.pub_hex, self.priv_hex)
        self.assertIsNotNone(sig)
        self.assertEqual(len(sig), 128)
        self.assertTrue(GmsslUtil.sm2_verify(msg, self.pub_hex, sig))
        self.assertTrue(GmsslUtil.sm2_verify(msg, self.pub_04_hex, sig.encode("ascii")))
        self.assertFalse(GmsslUtil.sm2_verify(b"tampered", self.pub_hex, sig))

        with self.assertRaises(ValueError):
            GmsslUtil.sm2("verify", msg, pub=self.pub_hex)

        if HAS_REF_GMSSL:
            ref_ctx = ref_sm2.CryptSM2(self.priv_hex, self.pub_hex)
            self.assertTrue(ref_ctx.verify_with_sm3(sig, msg))

            ref_sig = ref_ctx.sign_with_sm3(msg, ref_func.random_hex(64))
            self.assertTrue(GmsslUtil.sm2_verify(msg, self.pub_hex, ref_sig))

            # Deterministic k exact bit-for-bit equality (raw and ASN.1 DER)
            k_hex = "6cb28d99385c175c94f94e934817663fc176d925dd72b727260dbaae1fb2f96f"
            for asn1 in (False, True):
                r_ctx = ref_sm2.CryptSM2(self.priv_hex, self.pub_hex, asn1=asn1)
                n_ctx = sm2.CryptSM2(self.priv_hex, self.pub_hex, asn1=asn1)

                r_sig = r_ctx.sign_with_sm3(msg, k_hex)
                n_sig = n_ctx.sign_with_sm3(msg, k_hex)
                self.assertEqual(n_sig, r_sig, f"Mismatch for asn1={asn1}")
                self.assertTrue(n_ctx.verify_with_sm3(r_sig, msg))
                self.assertTrue(r_ctx.verify_with_sm3(n_sig, msg))


class TestAsyncAndFunc(unittest.IsolatedAsyncioTestCase):
    async def test_async_methods_small_and_large_payloads(self):
        priv_hex, pub_hex = GmsslUtil.sm2_generate_keypair()
        small = b"frame_payload_32_bytes_012345678"
        large = os.urandom(128 * 1024)  # > 64 KiB exercises thread-pool offload

        for payload in (small, large):
            ct = await GmsslUtil.sm4_enc_cbc_async(payload, SAMPLE_KEY_HEX)
            pt = await GmsslUtil.sm4_dec_cbc_async(ct, SAMPLE_KEY_HEX)
            self.assertEqual(pt, payload)

            ct_e = await GmsslUtil.sm4_enc_ecb_async(payload, SAMPLE_KEY_HEX)
            pt_e = await GmsslUtil.sm4_dec_ecb_async(ct_e, SAMPLE_KEY_HEX)
            self.assertEqual(pt_e, payload)

            h = await GmsslUtil.sm3_hash_async(payload)
            self.assertEqual(h, GmsslUtil.sm3_hash(payload))

            mac = await GmsslUtil.sm3_hmac_async(SAMPLE_KEY_HEX, payload)
            self.assertEqual(mac, GmsslUtil.sm3_hmac(SAMPLE_KEY_HEX, payload))

        ct2 = await GmsslUtil.sm2_enc_async(small, pub_hex, "")
        self.assertEqual(await GmsslUtil.sm2_dec_async(ct2, pub_hex, priv_hex), small)
        sig2 = await GmsslUtil.sm2_sign_async(small, pub_hex, priv_hex)
        self.assertTrue(await GmsslUtil.sm2_verify_async(small, pub_hex, sig2))

    def test_func_helpers(self):
        self.assertEqual(func.xor([0xAA, 0x0F], [0x55, 0xF0]), [0xFF, 0xFF])
        self.assertEqual(func.rotl(0x80000001, 1), 0x00000003)
        self.assertEqual(func.put_uint32_be(0x01020304), [1, 2, 3, 4])
        self.assertEqual(func.get_uint32_be([1, 2, 3, 4]), 0x01020304)
        self.assertEqual(len(func.random_hex(64)), 64)
        padded = func.pkcs7_padding(b"abc", 16)
        self.assertEqual(len(padded), 16)
        self.assertEqual(func.pkcs7_unpadding(padded), list(b"abc"))


if __name__ == "__main__":
    unittest.main(verbosity=2)

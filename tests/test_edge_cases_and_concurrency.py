"""Edge cases, error paths, input types, env overrides, and concurrency tests."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import os
import subprocess
import sys
import sysconfig
import unittest

import fast_gmssld
from fast_gmssld import GmsslUtil, _fast_gmssld, func, sm2, sm3, sm4

SAMPLE_KEY_HEX = "0123456789abcdeffedcba9876543210"
SAMPLE_KEY_BYTES = bytes.fromhex(SAMPLE_KEY_HEX)
SAMPLE_IV_HEX = "000102030405060708090a0b0c0d0e0f"
SAMPLE_IV_BYTES = bytes.fromhex(SAMPLE_IV_HEX)
ZERO_IV_BYTES = b"\x00" * 16


class TestInputTypesAndBoundaries(unittest.TestCase):
    def test_hex_and_buffer_input_variants(self):
        raw = b"fast-gmssld-buffer-test-0123456789"
        spaced_upper_hex = " ".join(raw.hex().upper()[i : i + 4] for i in range(0, len(raw) * 2, 4))
        padded_buf = b"XXXXX" + raw + b"YYYYY"
        sliced_mv = memoryview(padded_buf)[5 : 5 + len(raw)]

        expected_hash = GmsslUtil.sm3_hash(raw)
        for variant in (raw, raw.hex(), spaced_upper_hex, bytearray(raw), memoryview(raw), sliced_mv):
            self.assertEqual(GmsslUtil.sm3_hash(variant), expected_hash)

        expected_mac = GmsslUtil.sm3_hmac(SAMPLE_KEY_BYTES, raw)
        key_spaced = "0123 4567\n89AB CDEF\tFEDC BA98 7654 3210"
        for k in (SAMPLE_KEY_HEX, key_spaced, SAMPLE_KEY_BYTES, bytearray(SAMPLE_KEY_BYTES), memoryview(SAMPLE_KEY_BYTES)):
            for d in (raw, spaced_upper_hex, bytearray(raw), sliced_mv):
                self.assertEqual(GmsslUtil.sm3_hmac(k, d), expected_mac)

        expected_ct = GmsslUtil.sm4_enc_cbc(raw, SAMPLE_KEY_BYTES, SAMPLE_IV_BYTES)
        iv_mv = memoryview(b"ZZ" + SAMPLE_IV_BYTES + b"ZZ")[2:18]
        self.assertEqual(GmsslUtil.sm4_enc_cbc(spaced_upper_hex, key_spaced, iv_mv), expected_ct)
        self.assertEqual(GmsslUtil.sm4_enc_cbc(sliced_mv, bytearray(SAMPLE_KEY_BYTES), SAMPLE_IV_HEX.upper()), expected_ct)
        self.assertEqual(GmsslUtil.sm4_dec_cbc(memoryview(expected_ct), key_spaced, iv_mv), raw)

        # Nested, empty, readonly-over-bytearray, strided, and large memoryviews
        nested_mv = memoryview(memoryview(b"AA" + raw + b"BB")[1:-1])[1:-1]
        self.assertEqual(GmsslUtil.sm3_hash(nested_mv), expected_hash)
        self.assertEqual(GmsslUtil.sm3_hash(memoryview(raw)[2:2]), GmsslUtil.sm3_hash(b""))

        large_raw = os.urandom(70_000)
        large_mv_slice = memoryview(b"HEAD" + large_raw + b"TAIL")[4:-4]
        self.assertEqual(GmsslUtil.sm3_hash(large_mv_slice), GmsslUtil.sm3_hash(large_raw))
        large_ba_ro = memoryview(bytearray(large_raw)).toreadonly()
        self.assertEqual(GmsslUtil.sm3_hash(large_ba_ro), GmsslUtil.sm3_hash(large_raw))

        small_ba_ro = memoryview(bytearray(raw)).toreadonly()
        self.assertEqual(GmsslUtil.sm3_hash(small_ba_ro), expected_hash)

        # Non-contiguous (strided) memoryview falls back cleanly
        interleaved = bytes(b for x in raw for b in (x, 0xFF))
        strided_mv = memoryview(interleaved)[::2]
        self.assertFalse(strided_mv.c_contiguous)
        self.assertEqual(GmsslUtil.sm3_hash(strided_mv), expected_hash)

        # Released memoryview raises ValueError; multi-byte cast raises error on raw path
        released = memoryview(b"abc")
        released.release()
        with self.assertRaises(ValueError):
            GmsslUtil.sm3_hash(released)

        # Long hex string (> 512 chars) with whitespace
        long_raw = os.urandom(300)
        long_hex_ws = " \n".join(long_raw.hex()[i : i + 16] for i in range(0, 600, 16))
        self.assertEqual(GmsslUtil.sm3_hash(long_hex_ws), GmsslUtil.sm3_hash(long_raw))

    def test_sm3_invalid_inputs_and_kdf_edges(self):
        with self.assertRaises(ValueError):
            GmsslUtil.sm3_hash("abc")  # odd length hex
        with self.assertRaises(ValueError):
            GmsslUtil.sm3_hash("zzzz")  # non-hex chars
        with self.assertRaises(ValueError):
            GmsslUtil.sm3_hash(12345)  # type: ignore[arg-type]
        with self.assertRaises((OverflowError, ValueError, TypeError)):
            sm3.sm3_hash([256])
        with self.assertRaises((OverflowError, ValueError, TypeError)):
            sm3.sm3_hash([-1])

        # KDF edge cases
        self.assertEqual(sm3.sm3_kdf(b"0123", 0), "")
        self.assertEqual(sm3.sm3_kdf(b"0123", -4), "")
        kdf_int = sm3.sm3_kdf(b"deadbeef", 32)
        self.assertEqual(sm3.sm3_kdf(b"deadbeef", 32.0), kdf_int)
        self.assertEqual(sm3.sm3_kdf(bytearray(b"deadbeef"), 32), kdf_int)
        self.assertEqual(sm3.sm3_kdf(memoryview(b"deadbeef"), 32), kdf_int)
        with self.assertRaises(ValueError):
            sm3.sm3_kdf(b"\xff\xfe", 16)
        with self.assertRaises(ValueError):
            sm3.sm3_kdf(b"not-hex!", 16)

        # Low-level raw 32-byte digest across GIL threshold (512B)
        for size in (0, 32, 511, 512, 1024):
            payload = os.urandom(size)
            digest = _fast_gmssld.sm3_digest_bytes(payload)
            self.assertEqual(len(digest), 32)
            self.assertEqual(digest.hex(), GmsslUtil.sm3_hash(payload))

    def test_boundary_sizes_across_block_gil_and_offload_thresholds(self):
        sizes = (0, 1, 15, 16, 17, 63, 64, 65, 511, 512, 513, 4096, 65535, 65536, 65537)
        for size in sizes:
            payload = os.urandom(size)
            h = GmsslUtil.sm3_hash(payload)
            self.assertEqual(len(h), 64)
            self.assertEqual(sm3.sm3_hash(payload), h)

            mac = GmsslUtil.sm3_hmac(SAMPLE_KEY_BYTES, payload)
            self.assertEqual(len(mac), 64)
            self.assertEqual(sm3.sm3_hmac(SAMPLE_KEY_BYTES, payload), mac)

            ct_cbc = GmsslUtil.sm4_enc_cbc(payload, SAMPLE_KEY_BYTES, SAMPLE_IV_BYTES)
            self.assertEqual(len(ct_cbc), (size // 16 + 1) * 16)
            self.assertEqual(GmsslUtil.sm4_dec_cbc(ct_cbc, SAMPLE_KEY_BYTES, SAMPLE_IV_BYTES), payload)

            ct_ecb = GmsslUtil.sm4_enc_ecb(payload, SAMPLE_KEY_BYTES)
            self.assertEqual(len(ct_ecb), (size // 16 + 1) * 16)
            self.assertEqual(GmsslUtil.sm4_dec_ecb(ct_ecb, SAMPLE_KEY_BYTES), payload)


class TestSm4EdgeCases(unittest.TestCase):
    def test_gmssl_util_sm4_error_paths(self):
        with self.assertRaises(ValueError):
            GmsslUtil.sm4("enc", "cbc", b"abc", key=None)
        with self.assertRaises(ValueError):
            GmsslUtil.sm4("invalid", "cbc", b"abc", key=SAMPLE_KEY_HEX)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            GmsslUtil.sm4("enc", "cfb", b"abc", key=SAMPLE_KEY_HEX)  # type: ignore[arg-type]

        for bad_len in (0, 15, 17):
            with self.assertRaises(ValueError):
                GmsslUtil.sm4_enc_ecb(b"abc", b"\x01" * bad_len)
            with self.assertRaises(ValueError):
                GmsslUtil.sm4_enc_cbc(b"abc", SAMPLE_KEY_BYTES, iv=b"\x01" * bad_len)
            with self.assertRaises(ValueError):
                GmsslUtil.sm4_dec_cbc(b"\x01" * 16, SAMPLE_KEY_BYTES, iv=b"\x01" * bad_len)

        # Empty ciphertext decrypt returns empty bytes
        self.assertEqual(GmsslUtil.sm4_dec_ecb(b"", SAMPLE_KEY_HEX), b"")
        self.assertEqual(GmsslUtil.sm4_dec_cbc(b"", SAMPLE_KEY_HEX), b"")

        # Unaligned ciphertext fails decryption
        for bad_ct_len in (1, 15, 17):
            with self.assertRaises(ValueError):
                GmsslUtil.sm4_dec_ecb(b"\xaa" * bad_ct_len, SAMPLE_KEY_HEX)
            with self.assertRaises(ValueError):
                GmsslUtil.sm4_dec_cbc(b"\xaa" * bad_ct_len, SAMPLE_KEY_HEX)

        # Corrupted ciphertext / PKCS#7 padding fails decryption
        ct = GmsslUtil.sm4_enc_cbc(b"hello-pkcs7", SAMPLE_KEY_HEX, SAMPLE_IV_HEX)
        tampered = bytes([ct[0] ^ 0xFF]) + ct[1:]
        with self.assertRaises(ValueError):
            GmsslUtil.sm4_dec_cbc(tampered, SAMPLE_KEY_HEX, SAMPLE_IV_HEX)

    def test_crypt_sm4_lifecycle_properties_and_unpadded_mode(self):
        cipher = sm4.CryptSM4()
        self.assertEqual(cipher.mode, sm4.SM4_ENCRYPT)
        self.assertEqual(cipher.padding_mode, sm4.PKCS7)

        # Must set key before encrypting/decrypting
        with self.assertRaises(ValueError):
            cipher.crypt_ecb(b"0123456789abcdef")
        with self.assertRaises(ValueError):
            cipher.crypt_cbc(SAMPLE_IV_BYTES, b"0123456789abcdef")

        # Set key via bytearray and toggle mode/padding properties in place
        cipher.set_key(bytearray(SAMPLE_KEY_BYTES), sm4.SM4_ENCRYPT)
        cipher.padding_mode = 2  # PaddingMode::None (raw aligned blocks)
        self.assertEqual(cipher.padding_mode, 2)

        aligned = bytes(range(32))
        ct_ecb = cipher.crypt_ecb(memoryview(aligned))
        ct_cbc = cipher.crypt_cbc(memoryview(SAMPLE_IV_BYTES), aligned)
        self.assertEqual(len(ct_ecb), 32)
        self.assertEqual(len(ct_cbc), 32)

        with self.assertRaises(ValueError):
            cipher.crypt_ecb(b"unaligned-15-by")
        with self.assertRaises(ValueError):
            cipher.crypt_cbc(SAMPLE_IV_BYTES, b"unaligned-17-byte")

        cipher.mode = sm4.SM4_DECRYPT
        self.assertEqual(cipher.mode, sm4.SM4_DECRYPT)
        self.assertEqual(cipher.crypt_ecb(ct_ecb), aligned)
        self.assertEqual(cipher.crypt_cbc(SAMPLE_IV_BYTES, ct_cbc), aligned)

        # Helper methods consistency
        self.assertEqual(GmsslUtil._to_bytes(SAMPLE_KEY_HEX), SAMPLE_KEY_BYTES)
        self.assertEqual(GmsslUtil._to_bytes(bytearray(SAMPLE_KEY_BYTES)), SAMPLE_KEY_BYTES)
        enc_ctx = GmsslUtil._sm4_ctx(SAMPLE_KEY_BYTES, "enc")
        dec_ctx = GmsslUtil._sm4_ctx(SAMPLE_KEY_BYTES, "dec")
        self.assertEqual(dec_ctx.crypt_ecb(enc_ctx.crypt_ecb(b"ctx-check")), b"ctx-check")


class TestSm2EdgeCases(unittest.TestCase):
    def setUp(self):
        self.priv_hex, self.pub_hex = GmsslUtil.sm2_generate_keypair()
        self.priv_bytes = bytes.fromhex(self.priv_hex)
        self.pub_bytes = bytes.fromhex(self.pub_hex)
        self.pub_04_bytes = b"\x04" + self.pub_bytes
        self.pub_04_hex = "04" + self.pub_hex

    def test_gmssl_util_sm2_key_formats_and_errors(self):
        msg = b"sm2-key-format-interop"

        # Encrypt with multiple public key representations
        for pub_variant in (
            self.pub_hex,
            self.pub_04_hex,
            self.pub_hex.encode("ascii"),
            self.pub_04_hex.encode("ascii"),
            self.pub_bytes,
            self.pub_04_bytes,
            bytearray(self.pub_bytes),
            memoryview(self.pub_04_bytes),
        ):
            ct = GmsslUtil.sm2_enc(msg, pub=pub_variant)
            self.assertIsNotNone(ct)
            assert ct is not None
            # Decrypt with multiple private key representations
            for priv_variant in (
                self.priv_hex,
                self.priv_hex.encode("ascii"),
                self.priv_bytes,
                bytearray(self.priv_bytes),
                memoryview(self.priv_bytes),
            ):
                self.assertEqual(GmsslUtil.sm2_dec(ct, None, priv_variant), msg)

        # Raw 64-byte binary signature verifies alongside hex str & ASCII hex bytes
        sig_hex = GmsslUtil.sm2_sign(msg, self.pub_hex, self.priv_bytes)
        assert sig_hex is not None
        sig_raw = bytes.fromhex(sig_hex)
        self.assertTrue(GmsslUtil.sm2_verify(msg, self.pub_bytes, sig_raw))
        self.assertTrue(GmsslUtil.sm2_verify(msg, self.pub_04_bytes, memoryview(sig_raw)))
        self.assertFalse(GmsslUtil.sm2_verify(msg, self.pub_hex, "deadbeef"))

        # Helper conversion coverage
        self.assertIsNone(GmsslUtil._to_sm2_key_hex(None))
        self.assertEqual(GmsslUtil._to_sm2_key_hex(self.pub_hex), self.pub_hex)
        self.assertEqual(GmsslUtil._to_sm2_key_hex(self.pub_hex.encode("ascii")), self.pub_hex)
        self.assertEqual(GmsslUtil._to_sm2_key_hex(self.pub_bytes), self.pub_hex)
        cached_ctx = GmsslUtil._sm2_ctx(self.priv_hex, self.pub_hex)
        self.assertEqual(cached_ctx.public_key, self.pub_hex)

        # Error paths
        with self.assertRaises(ValueError):
            GmsslUtil.sm2("unknown", msg, pub=self.pub_hex)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            GmsslUtil.sm2("verify", msg, pub=self.pub_hex, sig=None)
        with self.assertRaises(ValueError):
            GmsslUtil.sm2_enc(b"", pub=self.pub_hex)
        with self.assertRaises(ValueError):
            GmsslUtil.sm2("enc", msg, pub=None, priv=None)
        with self.assertRaises(ValueError):
            GmsslUtil.sm2("sign", msg, pub=self.pub_hex, priv=None)
        with self.assertRaises(ValueError):
            GmsslUtil.sm2_dec(b"\x00" * 32, self.pub_hex, self.priv_hex)

        other_priv, _other_pub = GmsslUtil.sm2_generate_keypair()
        ct = GmsslUtil.sm2_enc(msg, pub=self.pub_hex)
        assert ct is not None
        with self.assertRaises(ValueError):
            GmsslUtil.sm2_dec(ct, None, other_priv)

    def test_crypt_sm2_edge_cases_and_prehash(self):
        with self.assertRaises(ValueError):
            sm2.CryptSM2(self.priv_hex, self.pub_hex, mode=2)
        with self.assertRaises(ValueError):
            sm2.CryptSM2(self.priv_hex, self.pub_hex, mode=-1)

        # Regression test: 128-char pubkey starting with "04" must NOT have "04" stripped
        fake_128_starting_04 = "04" + "ab" * 63
        self.assertEqual(len(fake_128_starting_04), 128)
        self.assertEqual(sm2._normalize_pub_str(fake_128_starting_04), fake_128_starting_04)
        self.assertEqual(sm2._normalize_pub_str("04" + self.pub_hex), self.pub_hex)
        self.assertEqual(sm2._normalize_pub_str("04" + self.pub_hex.upper()), self.pub_hex.upper())

        # Private-only CryptSM2 auto-derives public_key
        priv_only = sm2.CryptSM2(self.priv_hex, None)
        self.assertEqual(priv_only.public_key, self.pub_hex)

        # Raw bytes keys in CryptSM2 constructor
        ctx_bytes = sm2.CryptSM2(self.priv_bytes, self.pub_04_bytes)
        self.assertEqual(ctx_bytes.public_key, self.pub_hex)
        ct = ctx_bytes.encrypt(b"raw-bytes-key-test")
        assert ct is not None
        self.assertEqual(ctx_bytes.decrypt(ct), b"raw-bytes-key-test")

        # Public-only rejects private-key ops; empty rejects encrypt
        pub_only = sm2.CryptSM2(None, self.pub_hex)
        with self.assertRaises(ValueError):
            pub_only.sign(b"\x11" * 32)
        with self.assertRaises(ValueError):
            pub_only.sign_with_sm3(b"msg")
        with self.assertRaises(ValueError):
            pub_only.decrypt(ct)

        empty_ctx = sm2.CryptSM2(None, None)
        with self.assertRaises(ValueError):
            empty_ctx.encrypt(b"msg")

        # CryptSM2.decrypt returns None on tampered/truncated/wrong-key ciphertext
        self.assertIsNone(ctx_bytes.decrypt(b"\x00" * 10))
        tampered = ct[:-1] + bytes([ct[-1] ^ 0x01])
        self.assertIsNone(ctx_bytes.decrypt(tampered))
        other_priv, other_pub = sm2.CryptSM2.generate_keypair()
        other_ctx = sm2.CryptSM2(other_priv, other_pub)
        self.assertIsNone(other_ctx.decrypt(ct))

        # Prehash sign/verify (RFC 6979 & custom k, raw & DER, short & 32-byte digests)
        k_hex = "6cb28d99385c175c94f94e934817663fc176d925dd72b727260dbaae1fb2f96f"
        for asn1 in (False, True):
            ctx = sm2.CryptSM2(self.priv_hex, self.pub_hex, asn1=asn1)
            for digest in (b"short-hash", bytes.fromhex(sm3.sm3_hash(b"prehash-msg"))):
                for k in (None, k_hex):
                    sig = ctx.sign(digest, k)
                    assert sig is not None
                    self.assertTrue(ctx.verify(sig, digest))
                    self.assertTrue(ctx.verify(bytes.fromhex(sig), digest))
                    self.assertFalse(ctx.verify(sig, b"wrong-digest"))


class TestDefaultIvAndEnvOverride(unittest.TestCase):
    def test_set_default_iv_variants_and_rollback(self):
        original = GmsslUtil.get_default_iv()
        try:
            for variant in (
                SAMPLE_IV_HEX,
                "0001 0203\n0405 0607 0809 0a0b 0c0d 0e0f",
                SAMPLE_IV_BYTES,
                bytearray(SAMPLE_IV_BYTES),
                memoryview(SAMPLE_IV_BYTES),
            ):
                updated = GmsslUtil.set_default_iv(variant)
                self.assertEqual(updated, SAMPLE_IV_BYTES)
                self.assertEqual(fast_gmssld.IV, SAMPLE_IV_BYTES)
                self.assertEqual(GmsslUtil.get_default_iv(), SAMPLE_IV_BYTES)

            # Invalid IV updates must raise and leave active IV intact
            for bad_iv in ("", "0011", "zzzz" * 8, b"\x00" * 15, b"\x00" * 17):
                with self.assertRaises(ValueError):
                    GmsslUtil.set_default_iv(bad_iv)
                self.assertEqual(GmsslUtil.get_default_iv(), SAMPLE_IV_BYTES)
        finally:
            GmsslUtil.set_default_iv(original)
            self.assertEqual(fast_gmssld.IV, original)

    def test_env_var_default_iv_in_fresh_subprocesses(self):
        custom_iv_hex = "00112233445566778899aabbccddeeff"
        env_valid = os.environ.copy()
        env_valid["FAST_GMSSLD_DEFAULT_IV"] = f"  {custom_iv_hex.upper()}  "

        code_valid = (
            "import fast_gmssld; from fast_gmssld import GmsslUtil, IV; "
            f"exp = bytes.fromhex('{custom_iv_hex}'); "
            "assert IV == exp, f'IV mismatch: {IV.hex()}'; "
            "assert GmsslUtil.get_default_iv() == exp; "
            f"k = '{SAMPLE_KEY_HEX}'; "
            "c1 = GmsslUtil.sm4_enc_cbc(b'env-iv-test', k); "
            "c2 = GmsslUtil.sm4_enc_cbc(b'env-iv-test', k, iv=exp); "
            "assert c1 == c2; "
            "assert GmsslUtil.sm4_dec_cbc(c1, k) == b'env-iv-test'"
        )
        res = subprocess.run(
            [sys.executable, "-c", code_valid],
            env=env_valid,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=f"stderr:\n{res.stderr}")

        # Invalid env value falls back cleanly to 16 zero bytes
        env_invalid = os.environ.copy()
        env_invalid["FAST_GMSSLD_DEFAULT_IV"] = "not-valid-iv"
        code_invalid = (
            "from fast_gmssld import GmsslUtil, IV; "
            "assert IV == b'\\x00' * 16; "
            "assert GmsslUtil.get_default_iv() == b'\\x00' * 16"
        )
        res_bad = subprocess.run(
            [sys.executable, "-c", code_invalid],
            env=env_invalid,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_bad.returncode, 0, msg=f"stderr:\n{res_bad.stderr}")


class TestFuncHelpersComplete(unittest.TestCase):
    def test_bitwise_and_conversion_helpers(self):
        self.assertEqual(func.xor([], []), [])
        self.assertEqual(func.xor([0xFF, 0x0F, 0xAA], [0x0F, 0xF0]), [0xF0, 0xFF])

        self.assertEqual(func.rotl(0x12345678, 0), 0x12345678)
        self.assertEqual(func.rotl(0x12345678, 32), 0x12345678)
        self.assertEqual(func.rotl(0x1_0000_0001, 1), 0x00000002)
        self.assertEqual(func.rotl(0x80000000, 1), 0x00000001)

        for val in (0, 1, 0x01020304, 0xFFFFFFFF):
            be = func.put_uint32_be(val)
            self.assertEqual(len(be), 4)
            self.assertEqual(func.get_uint32_be(be), val)

        self.assertEqual(func.list_to_bytes(i for i in range(4)), b"\x00\x01\x02\x03")
        self.assertEqual(func.bytes_to_list(b"\x01\x02"), [1, 2])
        self.assertEqual(func.bytes_to_list(bytearray(b"\x03\x04")), [3, 4])
        self.assertEqual(func.bytes_to_list(memoryview(b"\x05\x06")), [5, 6])

        self.assertEqual(func.random_hex(0), "")
        self.assertEqual(func.random_hex(-10), "")
        for n in (1, 15, 32, 64):
            r = func.random_hex(n)
            self.assertEqual(len(r), n)
            self.assertTrue(all(ch in func.HEX_ALPHABET for ch in r))

    def test_padding_helpers(self):
        # PKCS#7 valid cases including empty, aligned, and custom block size
        for block in (8, 16):
            for size in (0, 1, block - 1, block, block + 1):
                src = list(range(1, size + 1))
                padded = func.pkcs7_padding(src, block)
                self.assertEqual(len(padded) % block, 0)
                self.assertGreater(len(padded), len(src))
                self.assertEqual(func.pkcs7_unpadding(padded), src)

        self.assertEqual(func.pkcs7_unpadding([]), [])
        with self.assertRaises(ValueError):
            func.pkcs7_padding(b"abc", 0)
        with self.assertRaises(ValueError):
            func.pkcs7_padding(b"abc", -1)
        with self.assertRaises(ValueError):
            func.pkcs7_unpadding([1, 2, 3, 0])  # pad == 0
        with self.assertRaises(ValueError):
            func.pkcs7_unpadding([1, 2, 3, 5])  # pad > len
        with self.assertRaises(ValueError):
            func.pkcs7_unpadding([1, 2, 0xFF, 2])  # inconsistent pad bytes

        # Zero padding valid & edge cases
        self.assertEqual(func.zero_padding(b"", 16), [0] * 16)
        self.assertEqual(func.zero_unpadding([0] * 16), [])
        self.assertEqual(func.zero_unpadding([]), [])
        aligned_nz = [1] * 16
        zp = func.zero_padding(aligned_nz, 16)
        self.assertEqual(len(zp), 32)
        self.assertEqual(func.zero_unpadding(zp), aligned_nz)
        with self.assertRaises(ValueError):
            func.zero_padding(b"abc", 0)


class TestConcurrencyAndCacheStress(unittest.TestCase):
    def test_multithreaded_crypto_and_cache_eviction(self):
        priv_hex, pub_hex = GmsslUtil.sm2_generate_keypair()

        def worker(tid: int) -> None:
            # Generate 300 distinct keys per thread -> 2400 total > MAX_CACHE_ENTRIES (2048)
            for i in range(300):
                key = f"{tid:08x}{i:024x}"
                payload = f"thread-{tid}-item-{i}-payload".encode()
                ct = GmsslUtil.sm4_enc_cbc(payload, key, SAMPLE_IV_HEX)
                self.assertEqual(GmsslUtil.sm4_dec_cbc(ct, key, SAMPLE_IV_HEX), payload)

                mac = GmsslUtil.sm3_hmac(key, payload)
                self.assertEqual(len(mac), 64)
                self.assertEqual(GmsslUtil.sm3_hmac(key, payload), mac)

            # Large payload triggers GIL release across threads simultaneously
            large = bytes([tid & 0xFF]) * 4096
            ct_big = GmsslUtil.sm4_enc_ecb(large, SAMPLE_KEY_HEX)
            self.assertEqual(GmsslUtil.sm4_dec_ecb(ct_big, SAMPLE_KEY_HEX), large)
            self.assertEqual(len(GmsslUtil.sm3_hash(large)), 64)

            # Concurrent SM2 encrypt/decrypt & sign/verify
            msg = f"sm2-thread-{tid}".encode()
            sm2_ct = GmsslUtil.sm2_enc(msg, pub_hex)
            assert sm2_ct is not None
            self.assertEqual(GmsslUtil.sm2_dec(sm2_ct, pub_hex, priv_hex), msg)
            sig = GmsslUtil.sm2_sign(msg, pub_hex, priv_hex)
            assert sig is not None
            self.assertTrue(GmsslUtil.sm2_verify(msg, pub_hex, sig))

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(worker, tid) for tid in range(8)]
            for fut in futures:
                fut.result()

    def test_shared_crypt_sm4_and_sm2_concurrent_threads(self):
        """Verify frozen RustSm4 / RustSm2 instances can be shared across threads safely."""
        priv_hex, pub_hex = GmsslUtil.sm2_generate_keypair()
        shared_enc = sm4.CryptSM4(mode=sm4.SM4_ENCRYPT, padding_mode=sm4.PKCS7)
        shared_enc.set_key(SAMPLE_KEY_BYTES, sm4.SM4_ENCRYPT)
        shared_dec = sm4.CryptSM4(mode=sm4.SM4_DECRYPT, padding_mode=sm4.PKCS7)
        shared_dec.set_key(SAMPLE_KEY_BYTES, sm4.SM4_DECRYPT)
        shared_sm2 = sm2.CryptSM2(priv_hex, pub_hex, mode=1)

        def worker(tid: int) -> None:
            for i in range(60):
                payload = f"shared-ctx-{tid}-{i}".encode() * (1 if i % 5 else 64)
                ct = shared_enc.crypt_cbc(SAMPLE_IV_BYTES, payload)
                self.assertEqual(shared_dec.crypt_cbc(SAMPLE_IV_BYTES, ct), payload)
                ct_e = shared_enc.crypt_ecb(payload)
                self.assertEqual(shared_dec.crypt_ecb(ct_e), payload)

            msg = f"shared-sm2-{tid}".encode()
            sm2_ct = shared_sm2.encrypt(msg)
            assert sm2_ct is not None
            self.assertEqual(shared_sm2.decrypt(sm2_ct), msg)
            sig = shared_sm2.sign_with_sm3(msg)
            assert sig is not None
            self.assertTrue(shared_sm2.verify_with_sm3(sig, msg))

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(worker, tid) for tid in range(8)]
            for fut in futures:
                fut.result()

    def test_concurrent_readonly_memoryview_over_mutating_bytearray(self):
        """memoryview(bytearray).toreadonly() must snapshot safely under concurrent mutation."""
        buf = bytearray(os.urandom(1024))
        ro_view = memoryview(buf).toreadonly()
        stop = False

        def mutator() -> None:
            i = 0
            while not stop:
                buf[i & 1023] = (i * 37) & 0xFF
                i += 1

        def reader() -> None:
            for _ in range(500):
                digest = GmsslUtil.sm3_hash(ro_view)
                self.assertEqual(len(digest), 64)
                mac = GmsslUtil.sm3_hmac(SAMPLE_KEY_BYTES, ro_view)
                self.assertEqual(len(mac), 64)

        with ThreadPoolExecutor(max_workers=4) as pool:
            m = pool.submit(mutator)
            readers = [pool.submit(reader) for _ in range(3)]
            for r in readers:
                r.result()
            stop = True
            m.result()

    def test_free_threaded_gil_remains_disabled(self):
        """On Python 3.14t/3.15t, importing & using fast_gmssld must not re-enable the GIL."""
        if sysconfig.get_config_var("Py_GIL_DISABLED") != 1:
            self.skipTest("Only applicable on free-threaded Python builds (Py_GIL_DISABLED=1)")

        code = (
            "import sys, warnings; "
            "warnings.simplefilter('error', RuntimeWarning); "
            "assert hasattr(sys, '_is_gil_enabled') and not sys._is_gil_enabled(); "
            "from fast_gmssld import GmsslUtil, sm2, sm4; "
            "assert not sys._is_gil_enabled(), 'Importing fast_gmssld re-enabled the GIL!'; "
            "k = '0123456789abcdeffedcba9876543210'; "
            "ct = GmsslUtil.sm4_enc_cbc(b'no-gil-test', k); "
            "assert GmsslUtil.sm4_dec_cbc(ct, k) == b'no-gil-test'; "
            "assert len(GmsslUtil.sm3_hash(b'abc')) == 64; "
            "priv, pub = GmsslUtil.sm2_generate_keypair(); "
            "sig = GmsslUtil.sm2_sign(b'hi', pub, priv); "
            "assert GmsslUtil.sm2_verify(b'hi', pub, sig); "
            "assert not sys._is_gil_enabled(), 'Using fast_gmssld re-enabled the GIL!'"
        )
        res = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=f"stderr:\n{res.stderr}")


class TestAsyncConcurrency(unittest.IsolatedAsyncioTestCase):
    async def test_concurrent_mixed_sizes_and_live_default_iv(self):
        priv_hex, pub_hex = GmsslUtil.sm2_generate_keypair()
        original_iv = GmsslUtil.get_default_iv()
        try:
            GmsslUtil.set_default_iv(SAMPLE_IV_HEX)

            async def roundtrip_sm4_sm3(idx: int) -> None:
                # Mix inline (<64 KiB) and offloaded (>=64 KiB) frames
                size = 64 if idx % 4 != 0 else 70_000
                data = bytes([(idx + j) & 0xFF for j in range(size)])
                ct = await GmsslUtil.sm4_enc_cbc_async(data, SAMPLE_KEY_HEX)
                # Confirm omitted IV used live default IV
                expected_ct = GmsslUtil.sm4_enc_cbc(data, SAMPLE_KEY_HEX, iv=SAMPLE_IV_HEX)
                self.assertEqual(ct, expected_ct)
                self.assertEqual(await GmsslUtil.sm4_dec_cbc_async(ct, SAMPLE_KEY_HEX), data)

                ct_ecb = await GmsslUtil.sm4_enc_ecb_async(data, SAMPLE_KEY_HEX)
                self.assertEqual(await GmsslUtil.sm4_dec_ecb_async(ct_ecb, SAMPLE_KEY_HEX), data)

                h = await GmsslUtil.sm3_hash_async(data)
                self.assertEqual(h, GmsslUtil.sm3_hash(data))
                mac = await GmsslUtil.sm3_hmac_async(SAMPLE_KEY_HEX, data)
                self.assertEqual(mac, GmsslUtil.sm3_hmac(SAMPLE_KEY_HEX, data))

            async def roundtrip_sm2(idx: int) -> None:
                msg = f"async-sm2-msg-{idx}".encode()
                ct = await GmsslUtil.sm2_enc_async(msg, pub_hex)
                assert ct is not None
                self.assertEqual(await GmsslUtil.sm2_dec_async(ct, pub_hex, priv_hex), msg)
                sig = await GmsslUtil.sm2_sign_async(msg, pub_hex, priv_hex)
                assert sig is not None
                self.assertTrue(await GmsslUtil.sm2_verify_async(msg, pub_hex, sig))

            await asyncio.gather(
                *(roundtrip_sm4_sm3(i) for i in range(24)),
                *(roundtrip_sm2(i) for i in range(8)),
            )
        finally:
            GmsslUtil.set_default_iv(original_iv)


if __name__ == "__main__":
    unittest.main(verbosity=2)

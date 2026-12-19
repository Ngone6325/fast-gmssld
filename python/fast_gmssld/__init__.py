from __future__ import annotations

import asyncio
from functools import lru_cache
from typing import Any, Callable, Literal, TypeVar

from . import _fast_gmssld, func, sm2, sm3, sm4

__all__ = ["GmsslUtil", "IV", "sm2", "sm3", "sm4", "func"]

HexBytes = str | bytes | bytearray | memoryview
MaybeHexBytes = HexBytes | None
SM2Op = Literal["enc", "dec", "sign", "verify"]
SM4Op = Literal["enc", "dec"]
SM4Mode = Literal["ecb", "cbc"]

IV: bytes = _fast_gmssld.get_default_iv()
HEX_CHARS = frozenset("0123456789abcdefABCDEF")

# Threshold above which async SM3/SM4 methods offload to a worker thread.
# Below 64 KiB, Rust finishes in ~0.3-40 us (faster than a thread-pool hop).
_ASYNC_OFFLOAD_THRESHOLD = 65_536

_T = TypeVar("_T")

try:
    from anyio import to_thread as _anyio_to_thread
except ImportError:  # pragma: no cover - optional dependency
    _anyio_to_thread = None


async def _run_in_thread(fn: Callable[..., _T], *args: Any) -> _T:
    if _anyio_to_thread is not None:
        return await _anyio_to_thread.run_sync(fn, *args)
    return await asyncio.to_thread(fn, *args)


def _should_offload(data: HexBytes) -> bool:
    return len(data) >= _ASYNC_OFFLOAD_THRESHOLD


class GmsslUtil:
    """High-performance Rust-backed wrappers for SM2, SM3 and SM4 operations.

    Compatible with Python ``gmssl`` cryptographic conventions with sync & async helpers.
    """

    @staticmethod
    @lru_cache(maxsize=2048)
    def _hex_to_bytes(hex_text: str) -> bytes:
        return bytes.fromhex(hex_text)

    @staticmethod
    def _to_bytes(data: HexBytes) -> bytes:
        if isinstance(data, str):
            return GmsslUtil._hex_to_bytes(data)
        if isinstance(data, bytes):
            return data
        return bytes(data)

    @staticmethod
    def _to_sm2_key_hex(key: MaybeHexBytes) -> str | None:
        if key is None:
            return None
        if isinstance(key, str):
            return key

        key_bytes = bytes(key)
        try:
            text = key_bytes.decode("ascii")
        except UnicodeDecodeError:
            return key_bytes.hex()

        if text and (len(text) % 2 == 0) and all(ch in HEX_CHARS for ch in text):
            return text
        return key_bytes.hex()

    @staticmethod
    @lru_cache(maxsize=256)
    def _sm2_ctx(priv_hex: str | None, pub_hex: str | None) -> sm2.CryptSM2:
        return sm2.CryptSM2(priv_hex, pub_hex, mode=1)

    @staticmethod
    @lru_cache(maxsize=512)
    def _sm4_ctx(key_bytes: bytes, op: SM4Op) -> sm4.CryptSM4:
        mode = sm4.SM4_ENCRYPT if op == "enc" else sm4.SM4_DECRYPT
        ctx = sm4.CryptSM4(mode=mode, padding_mode=sm4.PKCS7)
        ctx.set_key(key_bytes, mode)
        return ctx

    # ── SM2 ───────────────────────────────────────────────────────────────────

    @staticmethod
    def sm2(
        op: SM2Op,
        data: HexBytes,
        pub: MaybeHexBytes = None,
        priv: MaybeHexBytes = None,
        sig: MaybeHexBytes = None,
    ) -> bytes | str | bool | None:
        if op == "verify" and sig is None:
            raise ValueError("sig is required when op='verify'")
        return _fast_gmssld.sm2_util(op, data, pub, priv, sig, 1, False)

    @staticmethod
    def sm2_enc(
        data: HexBytes,
        pub: HexBytes,
        priv: MaybeHexBytes = None,
    ) -> bytes | None:
        return _fast_gmssld.sm2_util("enc", data, pub, priv, None, 1, False)

    @staticmethod
    def sm2_dec(
        data: HexBytes,
        pub: MaybeHexBytes,
        priv: HexBytes,
    ) -> bytes | None:
        return _fast_gmssld.sm2_util("dec", data, pub, priv, None, 1, False)

    @staticmethod
    def sm2_sign(
        data: HexBytes,
        pub: MaybeHexBytes,
        priv: HexBytes,
    ) -> str | None:
        return _fast_gmssld.sm2_util("sign", data, pub, priv, None, 1, False)

    @staticmethod
    def sm2_verify(
        data: HexBytes,
        pub: HexBytes,
        sig: HexBytes,
    ) -> bool:
        return bool(_fast_gmssld.sm2_util("verify", data, pub, None, sig, 1, False))

    @staticmethod
    async def sm2_enc_async(
        data: HexBytes,
        pub: HexBytes,
        priv: MaybeHexBytes = None,
    ) -> bytes | None:
        return await _run_in_thread(GmsslUtil.sm2_enc, data, pub, priv)

    @staticmethod
    async def sm2_dec_async(
        data: HexBytes,
        pub: MaybeHexBytes,
        priv: HexBytes,
    ) -> bytes | None:
        return await _run_in_thread(GmsslUtil.sm2_dec, data, pub, priv)

    @staticmethod
    async def sm2_sign_async(
        data: HexBytes,
        pub: MaybeHexBytes,
        priv: HexBytes,
    ) -> str | None:
        return await _run_in_thread(GmsslUtil.sm2_sign, data, pub, priv)

    @staticmethod
    async def sm2_verify_async(
        data: HexBytes,
        pub: HexBytes,
        sig: HexBytes,
    ) -> bool:
        return await _run_in_thread(GmsslUtil.sm2_verify, data, pub, sig)

    @staticmethod
    def sm2_generate_keypair() -> tuple[str, str]:
        """Generate a random SM2 keypair ``(private_hex_64, public_hex_128_xy)``."""
        return _fast_gmssld.sm2_generate_keypair()

    # ── SM3 ───────────────────────────────────────────────────────────────────

    @staticmethod
    def sm3_hash(data: HexBytes) -> str:
        return _fast_gmssld.sm3_hash_util(data)

    @staticmethod
    async def sm3_hash_async(data: HexBytes) -> str:
        if _should_offload(data):
            return await _run_in_thread(_fast_gmssld.sm3_hash_util, data)
        return _fast_gmssld.sm3_hash_util(data)

    @staticmethod
    def sm3_hmac(key: HexBytes, data: HexBytes) -> str:
        return _fast_gmssld.sm3_hmac_util(key, data)

    @staticmethod
    async def sm3_hmac_async(key: HexBytes, data: HexBytes) -> str:
        if _should_offload(data):
            return await _run_in_thread(_fast_gmssld.sm3_hmac_util, key, data)
        return _fast_gmssld.sm3_hmac_util(key, data)

    # ── SM4 ───────────────────────────────────────────────────────────────────

    @staticmethod
    def get_default_iv() -> bytes:
        """Return the active default 16-byte SM4-CBC IV."""
        return _fast_gmssld.get_default_iv()

    @staticmethod
    def set_default_iv(iv: HexBytes) -> bytes:
        """Set the process-wide default 16-byte SM4-CBC IV (32-char hex str or 16-byte buffer)."""
        global IV
        updated = _fast_gmssld.set_default_iv(iv)
        IV = updated
        return updated

    @staticmethod
    def sm4(
        op: SM4Op,
        mode: SM4Mode,
        data: HexBytes,
        key: MaybeHexBytes = None,
        iv: MaybeHexBytes = None,
    ) -> bytes:
        if key is None:
            raise ValueError("key is required for SM4 operations")
        return _fast_gmssld.sm4_util(op, mode, data, key, iv, sm4.PKCS7)

    @staticmethod
    def sm4_enc_ecb(data: HexBytes, key: HexBytes) -> bytes:
        return _fast_gmssld.sm4_util("enc", "ecb", data, key, None, sm4.PKCS7)

    @staticmethod
    def sm4_enc_cbc(
        data: HexBytes, key: HexBytes, iv: MaybeHexBytes = None
    ) -> bytes:
        return _fast_gmssld.sm4_util("enc", "cbc", data, key, iv, sm4.PKCS7)

    @staticmethod
    def sm4_dec_ecb(data: HexBytes, key: HexBytes) -> bytes:
        return _fast_gmssld.sm4_util("dec", "ecb", data, key, None, sm4.PKCS7)

    @staticmethod
    def sm4_dec_cbc(
        data: HexBytes, key: HexBytes, iv: MaybeHexBytes = None
    ) -> bytes:
        return _fast_gmssld.sm4_util("dec", "cbc", data, key, iv, sm4.PKCS7)

    @staticmethod
    async def sm4_enc_ecb_async(data: HexBytes, key: HexBytes) -> bytes:
        if _should_offload(data):
            return await _run_in_thread(
                _fast_gmssld.sm4_util, "enc", "ecb", data, key, None, sm4.PKCS7
            )
        return _fast_gmssld.sm4_util("enc", "ecb", data, key, None, sm4.PKCS7)

    @staticmethod
    async def sm4_enc_cbc_async(
        data: HexBytes, key: HexBytes, iv: MaybeHexBytes = None
    ) -> bytes:
        if _should_offload(data):
            return await _run_in_thread(
                _fast_gmssld.sm4_util, "enc", "cbc", data, key, iv, sm4.PKCS7
            )
        return _fast_gmssld.sm4_util("enc", "cbc", data, key, iv, sm4.PKCS7)

    @staticmethod
    async def sm4_dec_ecb_async(data: HexBytes, key: HexBytes) -> bytes:
        if _should_offload(data):
            return await _run_in_thread(
                _fast_gmssld.sm4_util, "dec", "ecb", data, key, None, sm4.PKCS7
            )
        return _fast_gmssld.sm4_util("dec", "ecb", data, key, None, sm4.PKCS7)

    @staticmethod
    async def sm4_dec_cbc_async(
        data: HexBytes, key: HexBytes, iv: MaybeHexBytes = None
    ) -> bytes:
        if _should_offload(data):
            return await _run_in_thread(
                _fast_gmssld.sm4_util, "dec", "cbc", data, key, iv, sm4.PKCS7
            )
        return _fast_gmssld.sm4_util("dec", "cbc", data, key, iv, sm4.PKCS7)

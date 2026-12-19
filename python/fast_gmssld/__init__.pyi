from __future__ import annotations

from typing import Literal

from . import func, sm2, sm3, sm4

__all__ = ["GmsslUtil", "IV", "sm2", "sm3", "sm4", "func"]

HexBytes = str | bytes | bytearray | memoryview
MaybeHexBytes = HexBytes | None
SM2Op = Literal["enc", "dec", "sign", "verify"]
SM4Op = Literal["enc", "dec"]
SM4Mode = Literal["ecb", "cbc"]

IV: bytes
HEX_CHARS: frozenset[str]

class GmsslUtil:
    @staticmethod
    def _hex_to_bytes(hex_text: str) -> bytes: ...
    @staticmethod
    def _to_bytes(data: HexBytes) -> bytes: ...
    @staticmethod
    def _to_sm2_key_hex(key: MaybeHexBytes) -> str | None: ...
    @staticmethod
    def _sm2_ctx(priv_hex: str | None, pub_hex: str | None) -> sm2.CryptSM2: ...
    @staticmethod
    def _sm4_ctx(key_bytes: bytes, op: SM4Op) -> sm4.CryptSM4: ...
    @staticmethod
    def sm2(
        op: SM2Op,
        data: HexBytes,
        pub: MaybeHexBytes = None,
        priv: MaybeHexBytes = None,
        sig: MaybeHexBytes = None,
    ) -> bytes | str | bool | None: ...
    @staticmethod
    def sm2_enc(
        data: HexBytes, pub: HexBytes, priv: MaybeHexBytes = None
    ) -> bytes | None: ...
    @staticmethod
    def sm2_dec(
        data: HexBytes, pub: MaybeHexBytes, priv: HexBytes
    ) -> bytes | None: ...
    @staticmethod
    def sm2_sign(
        data: HexBytes, pub: MaybeHexBytes, priv: HexBytes
    ) -> str | None: ...
    @staticmethod
    def sm2_verify(data: HexBytes, pub: HexBytes, sig: HexBytes) -> bool: ...
    @staticmethod
    async def sm2_enc_async(
        data: HexBytes, pub: HexBytes, priv: MaybeHexBytes = None
    ) -> bytes | None: ...
    @staticmethod
    async def sm2_dec_async(
        data: HexBytes, pub: MaybeHexBytes, priv: HexBytes
    ) -> bytes | None: ...
    @staticmethod
    async def sm2_sign_async(
        data: HexBytes, pub: MaybeHexBytes, priv: HexBytes
    ) -> str | None: ...
    @staticmethod
    async def sm2_verify_async(data: HexBytes, pub: HexBytes, sig: HexBytes) -> bool: ...
    @staticmethod
    def sm2_generate_keypair() -> tuple[str, str]: ...
    @staticmethod
    def sm3_hash(data: HexBytes) -> str: ...
    @staticmethod
    async def sm3_hash_async(data: HexBytes) -> str: ...
    @staticmethod
    def sm3_hmac(key: HexBytes, data: HexBytes) -> str: ...
    @staticmethod
    async def sm3_hmac_async(key: HexBytes, data: HexBytes) -> str: ...
    @staticmethod
    def get_default_iv() -> bytes: ...
    @staticmethod
    def set_default_iv(iv: HexBytes) -> bytes: ...
    @staticmethod
    def sm4(
        op: SM4Op,
        mode: SM4Mode,
        data: HexBytes,
        key: MaybeHexBytes = None,
        iv: MaybeHexBytes = None,
    ) -> bytes: ...
    @staticmethod
    def sm4_enc_ecb(data: HexBytes, key: HexBytes) -> bytes: ...
    @staticmethod
    def sm4_enc_cbc(
        data: HexBytes, key: HexBytes, iv: MaybeHexBytes = None
    ) -> bytes: ...
    @staticmethod
    def sm4_dec_ecb(data: HexBytes, key: HexBytes) -> bytes: ...
    @staticmethod
    def sm4_dec_cbc(
        data: HexBytes, key: HexBytes, iv: MaybeHexBytes = None
    ) -> bytes: ...
    @staticmethod
    async def sm4_enc_ecb_async(data: HexBytes, key: HexBytes) -> bytes: ...
    @staticmethod
    async def sm4_enc_cbc_async(
        data: HexBytes, key: HexBytes, iv: MaybeHexBytes = None
    ) -> bytes: ...
    @staticmethod
    async def sm4_dec_ecb_async(data: HexBytes, key: HexBytes) -> bytes: ...
    @staticmethod
    async def sm4_dec_cbc_async(
        data: HexBytes, key: HexBytes, iv: MaybeHexBytes = None
    ) -> bytes: ...

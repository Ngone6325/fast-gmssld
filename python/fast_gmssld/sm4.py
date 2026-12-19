from __future__ import annotations

from . import _fast_gmssld

SM4_ENCRYPT = 0
SM4_DECRYPT = 1

PKCS7 = 0
ZERO = 1

SM4_FK = (0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC)
SM4_CK = (
    0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269,
    0x70777E85, 0x8C939AA1, 0xA8AFB6BD, 0xC4CBD2D9,
    0xE0E7EEF5, 0xFC030A11, 0x181F262D, 0x343B4249,
    0x50575E65, 0x6C737A81, 0x888F969D, 0xA4ABB2B9,
    0xC0C7CED5, 0xDCE3EAF1, 0xF8FF060D, 0x141B2229,
    0x30373E45, 0x4C535A61, 0x686F767D, 0x848B9299,
    0xA0A7AEB5, 0xBCC3CAD1, 0xD8DFE6ED, 0xF4FB0209,
    0x10171E25, 0x2C333A41, 0x484F565D, 0x646B7279,
)


class CryptSM4:
    """Rust-backed SM4 cipher compatible with ``gmssl.sm4.CryptSM4``."""

    def __init__(self, mode: int = SM4_ENCRYPT, padding_mode: int = PKCS7) -> None:
        self._inner = _fast_gmssld.RustSm4(mode, padding_mode)

    @property
    def mode(self) -> int:
        return self._inner.mode

    @mode.setter
    def mode(self, value: int) -> None:
        self._inner.mode = value

    @property
    def padding_mode(self) -> int:
        return self._inner.padding_mode

    @padding_mode.setter
    def padding_mode(self, value: int) -> None:
        self._inner.padding_mode = value

    def set_key(self, key: bytes | bytearray | memoryview, mode: int) -> None:
        """Set 16-byte SM4 key and expand round keys in Rust."""
        self._inner.set_key(key, mode)

    def crypt_ecb(self, input_data: bytes | bytearray | memoryview) -> bytes:
        """Encrypt or decrypt data in ECB mode."""
        return self._inner.crypt_ecb(input_data)

    def crypt_cbc(
        self,
        iv: bytes | bytearray | memoryview,
        input_data: bytes | bytearray | memoryview,
    ) -> bytes:
        """Encrypt or decrypt data in CBC mode."""
        return self._inner.crypt_cbc(iv, input_data)

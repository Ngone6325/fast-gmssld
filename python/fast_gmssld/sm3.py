from __future__ import annotations

from typing import Sequence

from . import _fast_gmssld

WORD_MASK = 0xFFFFFFFF
SM3_BLOCK_SIZE = 64
HMAC_IPAD = bytes([0x36] * SM3_BLOCK_SIZE)
HMAC_OPAD = bytes([0x5C] * SM3_BLOCK_SIZE)

IV: tuple[int, ...] = (
    1937774191,
    1226093241,
    388252375,
    3666478592,
    2842636476,
    372324522,
    3817729613,
    2969243214,
)

T_j: tuple[int, ...] = (2043430169,) * 16 + (2055708042,) * 48


def sm3_hash(msg: Sequence[int] | bytes | bytearray | memoryview) -> str:
    """Compute SM3 digest and return 64-char lowercase hex string."""
    return _fast_gmssld.sm3_hash_raw(msg)


def sm3_kdf(z: bytes | bytearray | memoryview, klen: int | float) -> str:
    """SM3 key derivation function compatible with ``gmssl.sm3.sm3_kdf``."""
    return _fast_gmssld.sm3_kdf(z, float(klen))


def sm3_hmac(
    key: bytes | bytearray | memoryview,
    data: bytes | bytearray | memoryview,
) -> str:
    """Compute HMAC-SM3 digest and return 64-char lowercase hex string."""
    return _fast_gmssld.sm3_hmac_raw(key, data)

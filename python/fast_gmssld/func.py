from __future__ import annotations

import secrets
from typing import Iterable, Sequence

HEX_ALPHABET = "0123456789abcdef"
UINT32_MASK = 0xFFFFFFFF


def xor(a: Sequence[int], b: Sequence[int]) -> list[int]:
    return [x ^ y for x, y in zip(a, b)]


def rotl(x: int, n: int) -> int:
    x &= UINT32_MASK
    n &= 31
    if n == 0:
        return x
    return ((x << n) & UINT32_MASK) | (x >> (32 - n))


def get_uint32_be(key_data: Sequence[int]) -> int:
    return (
        ((key_data[0] & 0xFF) << 24)
        | ((key_data[1] & 0xFF) << 16)
        | ((key_data[2] & 0xFF) << 8)
        | (key_data[3] & 0xFF)
    )


def put_uint32_be(n: int) -> list[int]:
    return [
        (n >> 24) & 0xFF,
        (n >> 16) & 0xFF,
        (n >> 8) & 0xFF,
        n & 0xFF,
    ]


def pkcs7_padding(data: Sequence[int], block: int = 16) -> list[int]:
    if block <= 0:
        raise ValueError("block must be positive")
    data_list = list(data)
    pad = block - (len(data_list) % block)
    return data_list + [pad] * pad


def zero_padding(data: Sequence[int], block: int = 16) -> list[int]:
    if block <= 0:
        raise ValueError("block must be positive")
    data_list = list(data)
    pad = block - (len(data_list) % block)
    return data_list + [0] * pad


def pkcs7_unpadding(data: Sequence[int]) -> list[int]:
    data_list = list(data)
    if not data_list:
        return data_list
    pad = data_list[-1]
    if pad <= 0 or pad > len(data_list) or any(b != pad for b in data_list[-pad:]):
        raise ValueError("invalid PKCS#7 padding")
    return data_list[:-pad]


def zero_unpadding(data: Sequence[int]) -> list[int]:
    data_list = list(data)
    end = len(data_list)
    while end > 0 and data_list[end - 1] == 0:
        end -= 1
    return data_list[:end]


def list_to_bytes(data: Iterable[int]) -> bytes:
    return bytes(data)


def bytes_to_list(data: bytes | bytearray | memoryview) -> list[int]:
    return list(data)


def random_hex(length: int) -> str:
    if length <= 0:
        return ""
    return secrets.token_hex((length + 1) // 2)[:length]

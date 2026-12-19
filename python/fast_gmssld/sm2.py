from __future__ import annotations

from typing import Mapping

from . import _fast_gmssld

ECCTable = Mapping[str, str]

DEFAULT_ECC_TABLE: dict[str, str] = {
    "n": "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123",
    "p": "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF",
    "g": (
        "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7"
        "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0"
    ),
    "a": "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC",
    "b": "28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93",
}


def _normalize_pub_str(raw: str) -> str:
    # Safely remove a single uncompressed '04' prefix (130 hex chars -> 128 hex chars).
    if len(raw) == 130 and raw.lower().startswith("04"):
        return raw[2:]
    return raw


class CryptSM2:
    """Rust-backed SM2 public-key cryptography compatible with ``gmssl.sm2.CryptSM2``."""

    def __init__(
        self,
        private_key: str | bytes | None,
        public_key: str | bytes | None,
        ecc_table: ECCTable | None = None,
        mode: int = 1,
        asn1: bool = False,
    ) -> None:
        if mode not in (0, 1):
            raise ValueError("mode must be one of (0, 1)")

        private_key_str = (
            private_key.hex() if isinstance(private_key, (bytes, bytearray)) else (private_key or "")
        )
        public_key_str = (
            public_key.hex() if isinstance(public_key, (bytes, bytearray)) else (public_key or "")
        )

        self.private_key = private_key_str
        self.public_key = _normalize_pub_str(public_key_str)
        self.ecc_table = dict(ecc_table or DEFAULT_ECC_TABLE)
        self.para_len = len(self.ecc_table["n"])
        self.mode = mode
        self.asn1 = asn1

        self._inner = _fast_gmssld.RustSm2(
            private_key_str or None,
            public_key_str or None,
            mode,
            asn1,
        )
        if not self.public_key:
            derived = self._inner.public_key_xy_hex()
            if derived:
                self.public_key = derived

    def verify(self, sign: str | bytes, data: bytes) -> bool:
        """Verify SM2 signature against pre-hashed digest bytes."""
        return self._inner.verify(sign, data)

    def sign(self, data: bytes, k_hex: str | None = None) -> str | None:
        """Sign pre-hashed digest bytes with SM2 private key."""
        if not self.private_key:
            raise ValueError("private key is required for signing")
        return self._inner.sign(data, k_hex)

    def encrypt(self, data: bytes) -> bytes | None:
        """Encrypt plain bytes with SM2 public key (64-byte C1, compatible with gmssl)."""
        if not self.public_key:
            raise ValueError("public key is required for encryption")
        return self._inner.encrypt(data)

    def decrypt(self, data: bytes) -> bytes | None:
        """Decrypt SM2 cipher bytes with private key."""
        if not self.private_key:
            raise ValueError("private key is required for decryption")
        try:
            return self._inner.decrypt(data)
        except ValueError:
            return None

    def sign_with_sm3(
        self, data: bytes, random_hex_str: str | None = None
    ) -> str | None:
        """Sign raw message bytes using SM3-with-SM2 (``e = SM3(Z_A || M)``)."""
        if not self.private_key:
            raise ValueError("private key is required for signing")
        return self._inner.sign_with_sm3(data, random_hex_str)

    def verify_with_sm3(self, sign: str | bytes, data: bytes) -> bool:
        """Verify raw message signature using SM3-with-SM2."""
        return self._inner.verify_with_sm3(sign, data)

    @staticmethod
    def generate_keypair() -> tuple[str, str]:
        """Generate a random SM2 keypair ``(private_hex_64, public_hex_128_xy)``."""
        return _fast_gmssld.sm2_generate_keypair()

# fast-gmssld

[![CI](https://github.com/Ngone6325/fast-gmssld/actions/workflows/ci.yml/badge.svg)](https://github.com/Ngone6325/fast-gmssld/actions/workflows/ci.yml)
[![Release](https://github.com/Ngone6325/fast-gmssld/actions/workflows/release.yml/badge.svg)](https://github.com/Ngone6325/fast-gmssld/actions/workflows/release.yml)
[![PyPI](https://img.shields.io/pypi/v/fast-gmssld.svg)](https://pypi.org/project/fast-gmssld/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README_CN.md)

A **high-performance Rust GuoMi (SM2 / SM3 / SM4) cryptography library** powered by **RustCrypto**, shipped as both a **pure-Rust crate** (`fast-gmssld-core`) and a **zero-dependency, GIL-releasing PyO3 Python package** (`fast-gmssld`).

`fast-gmssld` provides a clean `gmssl`-compatible Python API (both sync and `async`), achieving **16x – 1,493x** faster single-thread cryptography and **402x** higher async round-trip throughput compared to pure-Python `gmssl`.

---

## Why `fast-gmssld`?

Pure-Python GuoMi implementations (`gmssl` and wrappers around it) hit severe production bottlenecks under high concurrency (FastAPI, asyncio gateways, IoT device protocols, microservices):

1. **Interpreter loop overhead** — Running SM4's 32-round S-box transforms, SM3's 64-round compression, and SM2 elliptic-curve scalar multiplication in Python burns milliseconds per message.
2. **GIL contention in `async` services** — Offloading pure-Python crypto to `anyio.to_thread` / `asyncio.to_thread` still contends on the GIL while adding ~30–100 µs of thread-pool dispatch tax on every small packet.
3. **Heavy transitive dependencies** — Pure-Python SM2 ASN.1 encoding often requires pulling in `pycryptodomex`.

`fast-gmssld` eliminates all three:

```text
Python Caller (sync / asyncio / FastAPI / anyio)
  ├─ fast_gmssld (GmsslUtil, sm2, sm3, sm4, func + PEP 484 .pyi stubs)
  │    ├─ Small SM3/SM4 payloads (< 64 KiB): inline Rust call (~0.5–10 µs, 0 thread-hop tax)
  │    └─ SM2 & large payloads (>= 64 KiB): worker thread + py.detach() (0 GIL blocking)
  ▼
[ PyO3 Extension (_fast_gmssld) ]
  ├─ 16-shard Clock (approx-LRU) bitset caches: expanded SM4 round keys, HMAC-SM3 pads, SM2 Z_A
  └─ Zero-copy bytes/immutable memoryview, 64B stack snapshots & zero-alloc hex decoding in Rust
  ▼
[ fast-gmssld-core (Pure Rust, zero C dependencies) ]
  ├─ SM3 + HMAC-SM3 + KDF  (RustCrypto sm3 0.5 + hmac 0.13)
  ├─ SM4 ECB / CBC         (RustCrypto sm4 0.6 + cbc 0.2 + ecb 0.2, PKCS#7 & Zero padding)
  └─ SM2 PKE + DSA         (RustCrypto sm2 0.14, fiat-crypto + precomputed tables + DER)
```

### Key Features

- **16x – 1,493x faster than pure-Python `gmssl`**: Built on formally verified `fiat-crypto` SM2 field arithmetic, precomputed basepoint tables, 16-shard Clock bitset caches (SM4 round keys, pre-compressed HMAC-SM3 states, SM2 `Z_A`), stack-inline hex/buffer decoding, and zero-copy immutable `memoryview` reads.
- **Zero Python runtime dependencies**: Pure Rust compiled to native extension — no OpenSSL, no GmSSL C library, and no `pycryptodomex`.
- **Dual-use architecture**: Import `fast-gmssld-core` directly in Rust services (no PyO3 dependency) or install `fast-gmssld` wheels in Python `3.10–3.15` including **free-threaded `3.14t` / `3.15t`** (`gil_used = false`, Linux `x86_64`/`aarch64`, Windows `x64`, macOS `arm64`/`x86_64`).
- **Full `gmssl` interoperability**:
  - **SM2**: Both `mode=1` (`C1C3C2`, default) and `mode=0` (`C1C2C3`); raw 64-byte `C1` (no `0x04` prefix, matching Python `gmssl`) with automatic decryption fallback for 65-byte `0x04`-prefixed ciphertexts; both raw 64-byte `r||s` and ASN.1 DER (`asn1=True`) signatures.
  - **SM3**: Standard `GB/T 32905-2016` hash, RFC 2104 `HMAC-SM3`, and `GB/T 32918.4` KDF.
  - **SM4**: `ECB` and `CBC` modes with `PKCS7` and `ZERO` padding; clean all-zero default IV (`b"\x00" * 16`) with optional runtime (`GmsslUtil.set_default_iv`) or environment (`FAST_GMSSLD_DEFAULT_IV`) override.
- **Async & Free-Threaded (no-GIL) ready**: Declares `#[pymodule(gil_used = false)]` with `frozen` thread-safe classes so Python `3.14t` / `3.15t` stays truly GIL-free, releases the GIL (`py.detach`) for SM2 and multi-kilobyte payloads on standard CPython, and executes sub-microsecond small SM3/SM4 frames inline in `*_async` helpers to avoid thread-pool latency.

---

## Installation

### Python (PyPI / source)

```bash
# Install prebuilt wheel from PyPI (pip or uv)
pip install fast-gmssld
# or build from source
pip install maturin
maturin develop --release
```

Optional extras:

```bash
# Optional anyio integration for async thread offload (falls back to stdlib asyncio.to_thread automatically)
pip install "fast-gmssld[async]"
```

### Rust (`fast-gmssld-core`)

```toml
[dependencies]
fast-gmssld-core = { git = "https://github.com/Ngone6325/fast-gmssld.git" }
```

---

## 30-Second Quickstart

```python
from fast_gmssld import GmsslUtil, sm2, sm3, sm4

key_hex = "0123456789abcdeffedcba9876543210"
iv_hex = "000102030405060708090a0b0c0d0e0f"

# 1. SM4-CBC & SM3-HMAC (accepts hex str or bytes / bytearray / memoryview)
ciphertext = GmsslUtil.sm4_enc_cbc(b"hello fast-gmssld", key_hex, iv=iv_hex)
plaintext = GmsslUtil.sm4_dec_cbc(ciphertext, key_hex, iv=iv_hex)
mac = GmsslUtil.sm3_hmac(key_hex, ciphertext)
digest = GmsslUtil.sm3_hash(b"abc")

# 2. SM2 encryption & signing
priv_hex, pub_hex = GmsslUtil.sm2_generate_keypair()
ct = GmsslUtil.sm2_enc(b"session-key", pub=pub_hex)
pt = GmsslUtil.sm2_dec(ct, pub=pub_hex, priv=priv_hex)

sig = GmsslUtil.sm2_sign(b"message", pub=pub_hex, priv=priv_hex)
assert GmsslUtil.sm2_verify(b"message", pub=pub_hex, sig=sig)
```

---

## Usage Recipes

### Async / FastAPI Usage

All `GmsslUtil` methods have `*_async` counterparts designed for high-concurrency `asyncio` / FastAPI services:

```python
from fast_gmssld import GmsslUtil

async def protect_frame(payload: bytes, key_hex: str, iv_hex: str) -> bytes:
    cipher = await GmsslUtil.sm4_enc_cbc_async(payload, key_hex, iv=iv_hex)
    mac_hex = await GmsslUtil.sm3_hmac_async(key_hex, cipher)
    return cipher + bytes.fromhex(mac_hex)
```

### Configuring a Process-Wide Default SM4-CBC IV

When `iv` is omitted in `sm4_enc_cbc` / `sm4_dec_cbc`, `fast-gmssld` defaults to 16 zero bytes (`b"\x00" * 16`). If your protocol uses a fixed default IV, configure it once at startup instead of hardcoding it in the library:

```python
from fast_gmssld import GmsslUtil

# Option A: programmatic setup at application startup
GmsslUtil.set_default_iv("000102030405060708090a0b0c0d0e0f")

# Option B: set environment variable before import
# export FAST_GMSSLD_DEFAULT_IV=000102030405060708090a0b0c0d0e0f
```

### Low-Level `gmssl`-Compatible Classes (`CryptSM2`, `CryptSM4`, `sm3`)

```python
from fast_gmssld import sm2, sm3, sm4

# SM4 with PKCS7 or ZERO padding
enc = sm4.CryptSM4(mode=sm4.SM4_ENCRYPT, padding_mode=sm4.PKCS7)
enc.set_key(bytes.fromhex("0123456789abcdeffedcba9876543210"), sm4.SM4_ENCRYPT)
ct = enc.crypt_ecb(b"hello world")

# SM2 with C1C2C3 or ASN.1 DER signatures
priv_hex, pub_hex = sm2.CryptSM2.generate_keypair()
ctx = sm2.CryptSM2(priv_hex, pub_hex, mode=1, asn1=True)
der_sig = ctx.sign_with_sm3(b"payload")
assert ctx.verify_with_sm3(der_sig, b"payload")

# SM3 raw helpers
h = sm3.sm3_hash(b"abc")
mac = sm3.sm3_hmac(b"secret-key", b"payload")
derived = sm3.sm3_kdf(b"0123456789abcdef", 32)
```

### Pure Rust Usage (`fast-gmssld-core`)

```rust
use fast_gmssld_core::sm2::{Sm2Context, Sm2Mode};
use fast_gmssld_core::sm3::{Sm3HmacKey, sm3_hash_hex};
use fast_gmssld_core::sm4::{PaddingMode, Sm4Key};

let key = [0x01u8; 16];
let iv = [0x02u8; 16];

let digest = sm3_hash_hex(b"abc");
let sm4_key = Sm4Key::new(&key)?;
let ct = sm4_key.encrypt_cbc(&iv, b"hello", PaddingMode::Pkcs7)?;
let pt = sm4_key.decrypt_cbc(&iv, &ct, PaddingMode::Pkcs7)?;

let hmac_key = Sm3HmacKey::new(&key);
let tag_hex = hmac_key.compute_hex(&ct);

let (priv_hex, pub_hex) = Sm2Context::generate_keypair_hex();
let sm2_ctx = Sm2Context::from_hex(Some(&priv_hex), Some(&pub_hex), Sm2Mode::C1C3C2, false, None)?;
let sig = sm2_ctx.sign_with_sm3(b"hello", None)?;
assert!(sm2_ctx.verify_with_sm3(sig.as_bytes(), b"hello")?);
```

---

## Benchmarks (`fast-gmssld` vs `gmssl==3.2.2`)

Measured with `python benchmarks/bench_vs_gmssl.py` using fresh random payloads per iteration.

**Test Machine Configuration:**

- **CPU**: AMD Ryzen 7 7840HS (8 physical cores / 16 threads, 3.80 GHz base)
- **RAM**: 24 GB
- **OS**: Windows 11 Pro (64-bit, Build 26300)
- **Rust**: `rustc 1.100.1` (`--release`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`)
- **Python**: CPython 3.13.3
- **Baseline**: `gmssl==3.2.2` (Pure Python)

| Operation | `gmssl==3.2.2` (Pure Python) | `fast-gmssld` (RustCrypto) | Speedup |
| :--- | ---: | ---: | :---: |
| SM3 hash (32B) | 213.42 µs | **0.46 µs** | **468.4x** |
| SM3 HMAC (32B) | 876.74 µs | **0.75 µs** | **1,161.5x** |
| SM3 HMAC (1KB) | 4,284.99 µs | **2.87 µs** | **1,493.3x** |
| SM4-CBC encrypt (32B) | 156.28 µs | **0.74 µs** | **210.1x** |
| SM4-CBC encrypt (1KB) | 3,342.48 µs | **9.16 µs** | **364.9x** |
| SM4-CBC decrypt (32B) | 142.39 µs | **0.73 µs** | **195.2x** |
| SM4-CBC decrypt (1KB) | 3,097.43 µs | **8.52 µs** | **363.4x** |
| SM2 sign (32B) | 4,530.82 µs | **67.08 µs** | **67.5x** |
| SM2 verify (32B) | 7,438.60 µs | **169.60 µs** | **43.9x** |
| SM2 encrypt (32B) | 7,238.81 µs | **315.40 µs** | **23.0x** |
| SM2 decrypt (32B) | 4,349.29 µs | **272.41 µs** | **16.0x** |
| **Async GM roundtrip (300 conc.)** | **319.3 ops/s** | **128,519.6 ops/s** | **402.5x** |

### Pure-Rust Comparison (`fast-gmssld-core` vs crates.io GuoMi Crates)

Measured on the same machine (`rustc 1.100.1`, `--release`, `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, median of 5 runs after warmup; GB/T 32905 & GB/T 32907 vectors verified before timing):

| Operation | `fast-gmssld-core` (0.3.0) | `libsm` (0.6.1) | `libsmx` (0.3.0) | `gm-sm*` (0.13 / 0.10) | `smcrypto` (0.3.1) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SM3 hash (32B) | **146.7 ns** (208.1 MB/s) | 358.4 ns | 192.8 ns | 266.0 ns | 624.0 ns |
| SM3 hash (1KB) | **2.15 µs** (454.5 MB/s) | 4.03 µs | 3.12 µs | 3.48 µs | 7.90 µs |
| SM3 hash (64KB) | **128.86 µs** (485.0 MB/s) | 224.52 µs | 187.11 µs | 207.86 µs | 499.42 µs |
| HMAC-SM3 (32B)¹ | **300.7 ns** (101.5 MB/s) | — | 765.0 ns | — | — |
| HMAC-SM3 (1KB)¹ | **2.38 µs** (410.9 MB/s) | — | 3.72 µs | — | — |
| SM4 block (16B, pre-expanded)² | 123.2 ns (123.8 MB/s) | **118.3 ns** | 676.8 ns | 149.4 ns | — |
| SM4-CBC enc (1KB)² | 9.06 µs (PKCS#7) / **8.71 µs** (raw) | **8.90 µs** | 44.18 µs | 10.43 µs | 25.16 µs |
| SM2 sign (32B)³ | **67.04 µs** | 76.55 µs | 700.31 µs | 188.85 µs | 1,245.54 µs |
| SM2 verify (32B)³ | **180.04 µs** | 358.77 µs | 483.51 µs | 422.12 µs | 2,438.95 µs |
| SM2 encrypt (32B)³ | **317.98 µs** | 385.65 µs | 958.18 µs | 684.32 µs | 2,356.17 µs |
| SM2 decrypt (32B)³ | **271.61 µs** | 341.58 µs | 634.88 µs | 585.26 µs | 1,186.01 µs |
| SM2 keypair gen⁴ | 46.10 µs | **36.54 µs** | 318.98 µs | 46.11 µs | 1,179.73 µs |

> ¹ `fast-gmssld-core` reuses pre-hashed `ipad`/`opad` states (`Sm3HmacKey`); `libsmx::sm3::hmac_sm3` is one-shot (the other crates do not ship native HMAC-SM3).  
> ² `libsmx` uses a constant-time, table-free SM4 to resist cache-timing side channels, and its `sm4_encrypt_cbc` helper re-expands the round keys on every call without PKCS#7 padding.  
> ³ `fast-gmssld-core` (RustCrypto `sm2 0.14`) uses constant-time `fiat-crypto` field arithmetic with precomputed basepoint tables and cached `Z_A`; `libsm` uses `num-bigint` (non-constant-time).  
> ⁴ `Sm2Context::generate_keypair_hex` also hex-encodes both keys into `String`s.

---

## Building from Source & Running Tests

Requirements: Rust toolchain (`1.85+`, edition 2024) and Python `3.10–3.15` (including free-threaded `3.14t` / `3.15t`, `uv` / `maturin` / `pytest`).

```bash
# 1. Run Rust formatting, clippy, and unit tests
cargo fmt --all -- --check
cargo clippy -p fast-gmssld-core --all-targets -- -D warnings
cargo clippy -p fast-gmssld-py --features extension-module -- -D warnings
cargo test -p fast-gmssld-core --release

# 2. Build & install Python extension in release mode
maturin develop --release

# 3. Run cross-verification tests against gmssl
pytest -v

# 4. Run benchmarks
python benchmarks/bench_vs_gmssl.py

# 5. Build multi-version release wheels
# Linux / macOS:
bash scripts/build_linux_wheels.sh 3.11 3.12 3.13
# Windows PowerShell:
powershell -ExecutionPolicy Bypass -File .\scripts\build_wheels.ps1
```

---

## License

MIT — see [LICENSE](LICENSE).

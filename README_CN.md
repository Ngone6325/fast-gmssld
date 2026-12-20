# fast-gmssld

[![CI](https://github.com/Ngone6325/fast-gmssld/actions/workflows/ci.yml/badge.svg)](https://github.com/Ngone6325/fast-gmssld/actions/workflows/ci.yml)
[![Release](https://github.com/Ngone6325/fast-gmssld/actions/workflows/release.yml/badge.svg)](https://github.com/Ngone6325/fast-gmssld/actions/workflows/release.yml)
[![PyPI](https://img.shields.io/pypi/v/fast-gmssld.svg)](https://pypi.org/project/fast-gmssld/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

基于 **RustCrypto** 构建的高性能国密（SM2 / SM3 / SM4）密码学库，同时提供 **纯 Rust 核心 Crate**（`fast-gmssld-core`）与 **零第三方依赖、支持脱 GIL 的 PyO3 Python 扩展包**（`fast-gmssld`）。

`fast-gmssld` 提供与 `gmssl` 兼容的同步与异步 Python 接口，相比纯 Python `gmssl`，单线程加解密与签名提速 **16x ～ 1,493x**，高并发异步国密往返吞吐提升 **402x**。

---

## 为什么选择 `fast-gmssld`？

在高并发 Python 服务（FastAPI、asyncio 网关、物联网设备接入、微服务）中使用纯 Python 国密库通常面临三个瓶颈：

1. **解释器循环开销大** — 用纯 Python 执行 SM4 32 轮 S-box 变换、SM3 64 轮压缩以及 SM2 椭圆曲线标量乘，单条报文往往耗费毫秒级 CPU。
2. **异步服务中的 GIL 争抢** — 把纯 Python 加解密扔进 `anyio.to_thread` / `asyncio.to_thread` 依然争抢 GIL，且每条小报文还会额外付出 30～100 µs 的线程池调度延迟。
3. **重型传递依赖** — 纯 Python 实现的 SM2 ASN.1 编解码往往还需要额外依赖 `pycryptodomex`。

`fast-gmssld` 通过 Rust 原生实现 + 智能异步路径彻底解决上述问题：

```text
Python 调用方（同步 / asyncio / FastAPI / anyio）
  ├─ fast_gmssld（GmsslUtil、sm2、sm3、sm4、func + PEP 484 .pyi 类型存根）
  │    ├─ SM3 / SM4 小报文 (< 64 KiB)：内联直调 Rust（约 0.5～10 µs，零线程切换开销）
  │    └─ SM2 与大报文 (>= 64 KiB)：工作线程 + py.detach() 释放 GIL（多核真并行）
  ▼
[ PyO3 原生扩展 (_fast_gmssld) ]
  ├─ 16 分片 Clock（近似 LRU）位图缓存：SM4 展开轮密钥、HMAC-SM3 预压缩 ipad/opad、SM2 Z_A
  └─ 零拷贝 bytes / 不可变 memoryview、64B 栈快照与 Rust 侧零堆分配十六进制解码
  ▼
[ fast-gmssld-core（纯 Rust，零 C 依赖）]
  ├─ SM3 + HMAC-SM3 + KDF  (RustCrypto sm3 0.5 + hmac 0.13)
  ├─ SM4 ECB / CBC         (RustCrypto sm4 0.6 + cbc 0.2 + ecb 0.2，支持 PKCS#7 / Zero 填充)
  └─ SM2 PKE + DSA         (RustCrypto sm2 0.14，fiat-crypto 有限域 + 基点预计算表 + DER)
```

### 核心特性

- **16x ～ 1,493x 性能跃升**：底层基于形式化验证的 `fiat-crypto` SM2 域算术、预计算基点表、16 分片 Clock 位图缓存（SM4 轮密钥、预压缩 HMAC-SM3 状态、SM2 `Z_A`）、栈内联 hex/短缓冲解码与不可变 `memoryview` 零拷贝读取。
- **零 Python 运行时依赖**：无需安装 OpenSSL、GmSSL C 库或 `pycryptodomex`，单个 wheel 开箱即用。
- **Rust / Python 双端复用**：Rust 项目可直接依赖 `fast-gmssld-core`（零 PyO3 依赖）；Python 提供 `3.10–3.15`（含自由线程 **`3.14t` / `3.15t`**）跨平台预编译 wheel（Linux `x86_64`/`aarch64`、Windows `x64`、macOS `arm64`/`x86_64`）。
- **完整兼容 `gmssl` 协议细节**：
  - **SM2**：支持 `mode=1`（`C1C3C2`，默认）与 `mode=0`（`C1C2C3`）；密文默认 64 字节无 `0x04` 前缀的 `C1` 格式（与 Python `gmssl` 一致），解密同时自动兼容 65 字节 `0x04` 前缀格式；签名支持裸 64 字节 `r||s` 与 ASN.1 DER（`asn1=True`）。
  - **SM3**：支持国标 `GB/T 32905-2016` 摘要、RFC 2104 `HMAC-SM3` 及 `GB/T 32918.4` KDF。
  - **SM4**：支持 `ECB` / `CBC` 模式与 `PKCS7` / `ZERO` 填充；默认全零 IV（`b"\x00" * 16`），支持运行时 `GmsslUtil.set_default_iv(...)` 或环境变量 `FAST_GMSSLD_DEFAULT_IV` 统一覆盖。
- **异步与自由线程（Free-Threaded / 无 GIL）原生支持**：模块声明 `#[pymodule(gil_used = false)]` 且内部类均为线程安全 `frozen` 实现，在 Python `3.14t` / `3.15t` 下保持真正无 GIL 并行；在常规 CPython 下 SM2 与大报文自动释放 GIL，小报文异步调用内联执行，避免线程池切换放大延迟。

---

## 安装

### Python（PyPI / 源码安装）

```bash
# 从 PyPI 安装对应平台预编译 wheel（pip 或 uv）
pip install fast-gmssld

# 或从源码编译安装
pip install maturin
maturin develop --release
```

可选依赖：

```bash
# 可选启用 anyio 异步线程池（未安装时自动回退至标准库 asyncio.to_thread）
pip install "fast-gmssld[async]"
```

### Rust (`fast-gmssld-core`)

```toml
[dependencies]
fast-gmssld-core = { git = "https://github.com/Ngone6325/fast-gmssld.git" }
```

---

## 30 秒快速上手

```python
from fast_gmssld import GmsslUtil

key_hex = "0123456789abcdeffedcba9876543210"
iv_hex = "000102030405060708090a0b0c0d0e0f"

# 1. SM4-CBC 与 SM3-HMAC（入参自动兼容 hex str 或 bytes / bytearray / memoryview）
ciphertext = GmsslUtil.sm4_enc_cbc(b"hello fast-gmssld", key_hex, iv=iv_hex)
plaintext = GmsslUtil.sm4_dec_cbc(ciphertext, key_hex, iv=iv_hex)
mac = GmsslUtil.sm3_hmac(key_hex, ciphertext)
digest = GmsslUtil.sm3_hash(b"abc")

# 2. SM2 加解密与签名验签
priv_hex, pub_hex = GmsslUtil.sm2_generate_keypair()
ct = GmsslUtil.sm2_enc(b"session-key", pub=pub_hex)
pt = GmsslUtil.sm2_dec(ct, pub=pub_hex, priv=priv_hex)

sig = GmsslUtil.sm2_sign(b"message", pub=pub_hex, priv=priv_hex)
assert GmsslUtil.sm2_verify(b"message", pub=pub_hex, sig=sig)
```

---

## 常见用法

### 异步 / FastAPI 场景

所有 `GmsslUtil` 静态方法均提供对应的 `*_async` 版本：

```python
from fast_gmssld import GmsslUtil

async def protect_frame(payload: bytes, key_hex: str, iv_hex: str) -> bytes:
    cipher = await GmsslUtil.sm4_enc_cbc_async(payload, key_hex, iv=iv_hex)
    mac_hex = await GmsslUtil.sm3_hmac_async(key_hex, cipher)
    return cipher + bytes.fromhex(mac_hex)
```

### 配置进程级默认 SM4-CBC IV

当调用 `sm4_enc_cbc` / `sm4_dec_cbc` 未显式传入 `iv` 时，默认使用 16 字节全零 `b"\x00" * 16`。如果你的协议约定使用固定默认 IV，可在应用启动时统一配置：

```python
from fast_gmssld import GmsslUtil

# 方式 A：启动时代码配置
GmsslUtil.set_default_iv("000102030405060708090a0b0c0d0e0f")

# 方式 B：通过环境变量在导入前配置
# export FAST_GMSSLD_DEFAULT_IV=000102030405060708090a0b0c0d0e0f
```

### 兼容 `gmssl` 原生类接口（`CryptSM2`、`CryptSM4`、`sm3`）

```python
from fast_gmssld import sm2, sm3, sm4

# SM4（支持 PKCS7 与 ZERO 填充）
enc = sm4.CryptSM4(mode=sm4.SM4_ENCRYPT, padding_mode=sm4.PKCS7)
enc.set_key(bytes.fromhex("0123456789abcdeffedcba9876543210"), sm4.SM4_ENCRYPT)
ct = enc.crypt_ecb(b"hello world")

# SM2（支持 C1C3C2 / C1C2C3 与 ASN.1 DER 签名）
priv_hex, pub_hex = sm2.CryptSM2.generate_keypair()
ctx = sm2.CryptSM2(priv_hex, pub_hex, mode=1, asn1=True)
der_sig = ctx.sign_with_sm3(b"payload")
assert ctx.verify_with_sm3(der_sig, b"payload")

# SM3 底层函数
h = sm3.sm3_hash(b"abc")
mac = sm3.sm3_hmac(b"secret-key", b"payload")
derived = sm3.sm3_kdf(b"0123456789abcdef", 32)
```

### 纯 Rust 项目调用（`fast-gmssld-core`）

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

## 性能对比（`fast-gmssld` vs `gmssl==3.2.2`）

运行 `python benchmarks/bench_vs_gmssl.py`（每次迭代均为动态随机载荷）测得以下结果。

**测试机器配置：**

- **CPU**：AMD Ryzen 7 7840HS（8 核 16 线程，基础频率 3.80 GHz）
- **内存**：24 GB
- **操作系统**：Windows 11 Pro（64 位，Build 26300）
- **Rust 编译器**：`rustc 1.100.1`（`--release`，`opt-level = 3`，`lto = "thin"`，`codegen-units = 1`）
- **Python 环境**：CPython 3.13.3
- **对比基准**：`gmssl==3.2.2`（纯 Python 实现）

| 场景 | `gmssl==3.2.2`（纯 Python） | `fast-gmssld`（RustCrypto） | 提速倍数 |
| :--- | ---: | ---: | :---: |
| SM3 hash (32B) | 213.42 µs | **0.46 µs** | **468.4x** |
| SM3 HMAC (32B) | 876.74 µs | **0.75 µs** | **1,161.5x** |
| SM3 HMAC (1KB) | 4,284.99 µs | **2.87 µs** | **1,493.3x** |
| SM4-CBC 加密 (32B) | 156.28 µs | **0.74 µs** | **210.1x** |
| SM4-CBC 加密 (1KB) | 3,342.48 µs | **9.16 µs** | **364.9x** |
| SM4-CBC 解密 (32B) | 142.39 µs | **0.73 µs** | **195.2x** |
| SM4-CBC 解密 (1KB) | 3,097.43 µs | **8.52 µs** | **363.4x** |
| SM2 签名 (32B) | 4,530.82 µs | **67.08 µs** | **67.5x** |
| SM2 验签 (32B) | 7,438.60 µs | **169.60 µs** | **43.9x** |
| SM2 加密 (32B) | 7,238.81 µs | **315.40 µs** | **23.0x** |
| SM2 解密 (32B) | 4,349.29 µs | **272.41 µs** | **16.0x** |
| **异步国密往返（300 并发）** | **319.3 次/s** | **128,519.6 次/s** | **402.5x** |

### 纯 Rust 横向对比（`fast-gmssld-core` vs 同类 crates.io 国密库）

同机环境（`rustc 1.100.1`、`--release`、`opt-level = 3`、`lto = "thin"`、`codegen-units = 1`，预热后取 5 轮中位数；计时前均通过 `GB/T 32905` 与 `GB/T 32907` 标准向量自检）：

| 操作 | `fast-gmssld-core` (0.3.0) | `libsm` (0.6.1) | `libsmx` (0.3.0) | `gm-sm*` (0.13 / 0.10) | `smcrypto` (0.3.1) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SM3 hash (32B) | **146.7 ns** (208.1 MB/s) | 358.4 ns | 192.8 ns | 266.0 ns | 624.0 ns |
| SM3 hash (1KB) | **2.15 µs** (454.5 MB/s) | 4.03 µs | 3.12 µs | 3.48 µs | 7.90 µs |
| SM3 hash (64KB) | **128.86 µs** (485.0 MB/s) | 224.52 µs | 187.11 µs | 207.86 µs | 499.42 µs |
| HMAC-SM3 (32B)¹ | **300.7 ns** (101.5 MB/s) | — | 765.0 ns | — | — |
| HMAC-SM3 (1KB)¹ | **2.38 µs** (410.9 MB/s) | — | 3.72 µs | — | — |
| SM4 单块 16B（预展开密钥）² | 123.2 ns (123.8 MB/s) | **118.3 ns** | 676.8 ns | 149.4 ns | — |
| SM4-CBC 加密 (1KB)² | 9.06 µs (PKCS#7) / **8.71 µs** (无填充) | **8.90 µs** | 44.18 µs | 10.43 µs | 25.16 µs |
| SM2 签名 (32B)³ | **67.04 µs** | 76.55 µs | 700.31 µs | 188.85 µs | 1,245.54 µs |
| SM2 验签 (32B)³ | **180.04 µs** | 358.77 µs | 483.51 µs | 422.12 µs | 2,438.95 µs |
| SM2 加密 (32B)³ | **317.98 µs** | 385.65 µs | 958.18 µs | 684.32 µs | 2,356.17 µs |
| SM2 解密 (32B)³ | **271.61 µs** | 341.58 µs | 634.88 µs | 585.26 µs | 1,186.01 µs |
| SM2 密钥对生成⁴ | 46.10 µs | **36.54 µs** | 318.98 µs | 46.11 µs | 1,179.73 µs |

> ¹ `fast-gmssld-core` 复用了预压缩 `ipad`/`opad` 的 `Sm3HmacKey`；`libsmx::sm3::hmac_sm3` 为一次性接口（其余三家未提供原生 HMAC-SM3）。  
> ² `libsmx` 为抵御缓存时序侧信道采用无查表恒定时间 SM4 实现，且其 `sm4_encrypt_cbc` 每次调用都会重算轮密钥且无 PKCS#7 填充。  
> ³ `fast-gmssld-core`（RustCrypto `sm2 0.14`）采用基于 `fiat-crypto` 的恒定时间域算术、预计算基点表与缓存 `Z_A`；`libsm` 底层基于 `num-bigint`（非常数时间）。  
> ⁴ `Sm2Context::generate_keypair_hex` 额外包含了公私钥十六进制 `String` 编码开销。

---

## 本地构建与测试

依赖环境：Rust 工具链（`1.85+`，edition 2024）与 Python `3.10–3.15`（含自由线程 `3.14t` / `3.15t`，`uv` / `maturin` / `pytest`）。

```bash
# 1. Rust 格式检查、Clippy 与单元测试
cargo fmt --all -- --check
cargo clippy -p fast-gmssld-core --all-targets -- -D warnings
cargo clippy -p fast-gmssld-py --features extension-module -- -D warnings
cargo test -p fast-gmssld-core --release

# 2. 编译并安装 release 扩展
maturin develop --release

# 3. 运行与公开 gmssl 的交叉一致性测试
pytest -v

# 4. 运行性能对比压测
python benchmarks/bench_vs_gmssl.py

# 5. 打包多版本 release wheels
# Linux / macOS:
bash scripts/build_linux_wheels.sh 3.11 3.12 3.13
# Windows PowerShell:
powershell -ExecutionPolicy Bypass -File .\scripts\build_wheels.ps1
```

---

## License

MIT — 详见 [LICENSE](LICENSE)。

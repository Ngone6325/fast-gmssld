"""Head-to-head sync & async benchmark: fast_gmssld vs pure-Python gmssl."""

from __future__ import annotations

import asyncio
import importlib.metadata
import os
import platform
import subprocess
import sys
import time

import anyio
from gmssl import func as ref_func
from gmssl import sm2 as ref_sm2
from gmssl import sm3 as ref_sm3
from gmssl import sm4 as ref_sm4

import fast_gmssld
from fast_gmssld import IV, GmsslUtil

KEY_HEX = "0123456789abcdeffedcba9876543210"
KEY_BYTES = bytes.fromhex(KEY_HEX)
PAYLOAD_32B = os.urandom(32)


def _ref_sm3_hmac(key: bytes, data: bytes) -> str:
    block_size = 64
    if len(key) > block_size:
        key = bytes.fromhex(ref_sm3.sm3_hash(ref_func.bytes_to_list(key)))
    if len(key) < block_size:
        key = key.ljust(block_size, b"\x00")
    k_ipad = bytes(b ^ 0x36 for b in key)
    k_opad = bytes(b ^ 0x5C for b in key)
    inner = bytes.fromhex(ref_sm3.sm3_hash(ref_func.bytes_to_list(k_ipad + data)))
    return ref_sm3.sm3_hash(ref_func.bytes_to_list(k_opad + inner))


def bench_sync(name: str, old_fn, new_fn, old_iters: int, new_iters: int) -> None:
    for _ in range(min(30, old_iters)):
        old_fn()
    for _ in range(min(200, new_iters)):
        new_fn()

    t0 = time.perf_counter()
    for _ in range(old_iters):
        old_fn()
    old_us = (time.perf_counter() - t0) * 1e6 / old_iters

    t0 = time.perf_counter()
    for _ in range(new_iters):
        new_fn()
    new_us = (time.perf_counter() - t0) * 1e6 / new_iters

    speedup = old_us / new_us
    print(
        f"{name:<32} | gmssl: {old_us:>9.2f} us | fast_gmssld: {new_us:>7.2f} us | {speedup:>7.1f}x"
    )


async def bench_async_frame_roundtrip(total_ops: int = 2400, concurrency: int = 300) -> None:
    """Simulate high-concurrency GM packet roundtrip (SM4-CBC enc + HMAC + HMAC + SM4-CBC dec)."""
    payloads = [os.urandom(32) for _ in range(total_ops)]

    ref_enc = ref_sm4.CryptSM4()
    ref_enc.set_key(KEY_BYTES, ref_sm4.SM4_ENCRYPT)
    ref_dec = ref_sm4.CryptSM4()
    ref_dec.set_key(KEY_BYTES, ref_sm4.SM4_DECRYPT)

    async def run_gmssl_one(data: bytes) -> None:
        ct = await anyio.to_thread.run_sync(ref_enc.crypt_cbc, IV, data)
        _m1 = await anyio.to_thread.run_sync(_ref_sm3_hmac, KEY_BYTES, ct)
        _m2 = await anyio.to_thread.run_sync(_ref_sm3_hmac, KEY_BYTES, ct)
        pt = await anyio.to_thread.run_sync(ref_dec.crypt_cbc, IV, ct)
        assert pt == data

    async def run_fast_one(data: bytes) -> None:
        ct = await GmsslUtil.sm4_enc_cbc_async(data, KEY_HEX)
        _m1 = await GmsslUtil.sm3_hmac_async(KEY_HEX, ct)
        _m2 = await GmsslUtil.sm3_hmac_async(KEY_HEX, ct)
        pt = await GmsslUtil.sm4_dec_cbc_async(ct, KEY_HEX)
        assert pt == data

    async def run_suite(fn, count: int) -> tuple[float, float]:
        sem = asyncio.Semaphore(concurrency)

        async def worker(d: bytes) -> None:
            async with sem:
                await fn(d)

        t0 = time.perf_counter()
        await asyncio.gather(*(worker(payloads[i]) for i in range(count)))
        dt = time.perf_counter() - t0
        return dt, count / dt

    old_count = 600
    old_dt, old_rps = await run_suite(run_gmssl_one, old_count)
    new_dt, new_rps = await run_suite(run_fast_one, total_ops)
    print(
        "\n=== Async GM Roundtrip (SM4-CBC enc + HMAC + HMAC + SM4-CBC dec, concurrency=300) ==="
    )
    print(f"gmssl       ({old_count:>4} ops): {old_dt:.3f}s -> {old_rps:>10.1f} roundtrips/s")
    print(f"fast_gmssld ({total_ops:>4} ops): {new_dt:.3f}s -> {new_rps:>10.1f} roundtrips/s")
    print(f"Async Speedup: {new_rps / old_rps:.1f}x")


def _detect_cpu_model() -> str:
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                if isinstance(val, str) and val.strip():
                    return val.strip()
        except OSError:
            pass
    elif sys.platform == "darwin":
        try:
            out = subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"], text=True, timeout=2
            ).strip()
            if out:
                return out
        except (OSError, subprocess.SubprocessError):
            pass
    elif sys.platform.startswith("linux"):
        try:
            with open("/proc/cpuinfo", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if line.lower().startswith("model name"):
                        _, _, name = line.partition(":")
                        if name.strip():
                            return name.strip()
        except OSError:
            pass
    return platform.processor() or platform.machine() or "unknown"


def _pkg_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def print_environment() -> None:
    cpu = _detect_cpu_model()
    threads = os.cpu_count() or 0
    os_desc = f"{platform.system()} {platform.release()} ({platform.version()}, {platform.machine()})"
    py_desc = f"{platform.python_implementation()} {platform.python_version()}"
    print("=== Benchmark Environment ===")
    print(f"CPU         : {cpu} ({threads} logical threads)")
    print(f"OS          : {os_desc}")
    print(f"Python      : {py_desc}")
    print(f"fast-gmssld : {_pkg_version('fast-gmssld')}")
    print(f"gmssl       : {_pkg_version('gmssl')}\n")


def main() -> None:
    print_environment()
    priv_hex, pub_hex = GmsslUtil.sm2_generate_keypair()
    sm2_ct = GmsslUtil.sm2_enc(PAYLOAD_32B, pub_hex, "")
    sm2_sig = GmsslUtil.sm2_sign(PAYLOAD_32B, pub_hex, priv_hex)

    ref_sm2_ctx = ref_sm2.CryptSM2(priv_hex, pub_hex, mode=1)
    ref_sm4_enc = ref_sm4.CryptSM4()
    ref_sm4_enc.set_key(KEY_BYTES, ref_sm4.SM4_ENCRYPT)
    ref_sm4_dec = ref_sm4.CryptSM4()
    ref_sm4_dec.set_key(KEY_BYTES, ref_sm4.SM4_DECRYPT)

    v32 = [os.urandom(32) for _ in range(2048)]
    v1k = [os.urandom(1024) for _ in range(1024)]
    c32 = [GmsslUtil.sm4_enc_cbc(x, KEY_HEX) for x in v32[:512]]
    c1k = [GmsslUtil.sm4_enc_cbc(x, KEY_HEX) for x in v1k[:256]]
    idx = [0]

    def next_32() -> bytes:
        i = idx[0] & 2047
        idx[0] = i + 1
        return v32[i]

    def next_1k() -> bytes:
        i = idx[0] & 1023
        idx[0] = i + 1
        return v1k[i]

    def next_c32() -> bytes:
        i = idx[0] & 511
        idx[0] = i + 1
        return c32[i]

    def next_c1k() -> bytes:
        i = idx[0] & 255
        idx[0] = i + 1
        return c1k[i]

    print("=== Sync Single-Thread Benchmark (fast_gmssld vs gmssl) ===")
    bench_sync(
        "SM3 hash (32B)",
        lambda: ref_sm3.sm3_hash(ref_func.bytes_to_list(next_32())),
        lambda: GmsslUtil.sm3_hash(next_32()),
        old_iters=500,
        new_iters=50_000,
    )
    bench_sync(
        "SM3 HMAC (32B)",
        lambda: _ref_sm3_hmac(KEY_BYTES, next_32()),
        lambda: GmsslUtil.sm3_hmac(KEY_HEX, next_32()),
        old_iters=300,
        new_iters=50_000,
    )
    bench_sync(
        "SM3 HMAC (1KB)",
        lambda: _ref_sm3_hmac(KEY_BYTES, next_1k()),
        lambda: GmsslUtil.sm3_hmac(KEY_HEX, next_1k()),
        old_iters=100,
        new_iters=20_000,
    )
    bench_sync(
        "SM4-CBC enc (32B)",
        lambda: ref_sm4_enc.crypt_cbc(IV, next_32()),
        lambda: GmsslUtil.sm4_enc_cbc(next_32(), KEY_HEX),
        old_iters=500,
        new_iters=50_000,
    )
    bench_sync(
        "SM4-CBC enc (1KB)",
        lambda: ref_sm4_enc.crypt_cbc(IV, next_1k()),
        lambda: GmsslUtil.sm4_enc_cbc(next_1k(), KEY_HEX),
        old_iters=100,
        new_iters=10_000,
    )
    bench_sync(
        "SM4-CBC dec (32B)",
        lambda: ref_sm4_dec.crypt_cbc(IV, next_c32()),
        lambda: GmsslUtil.sm4_dec_cbc(next_c32(), KEY_HEX),
        old_iters=500,
        new_iters=50_000,
    )
    bench_sync(
        "SM4-CBC dec (1KB)",
        lambda: ref_sm4_dec.crypt_cbc(IV, next_c1k()),
        lambda: GmsslUtil.sm4_dec_cbc(next_c1k(), KEY_HEX),
        old_iters=100,
        new_iters=10_000,
    )
    bench_sync(
        "SM2 sign (32B)",
        lambda: ref_sm2_ctx.sign_with_sm3(PAYLOAD_32B, ref_func.random_hex(64)),
        lambda: GmsslUtil.sm2_sign(PAYLOAD_32B, pub_hex, priv_hex),
        old_iters=10,
        new_iters=500,
    )
    bench_sync(
        "SM2 verify (32B)",
        lambda: ref_sm2_ctx.verify_with_sm3(sm2_sig, PAYLOAD_32B),
        lambda: GmsslUtil.sm2_verify(PAYLOAD_32B, pub_hex, sm2_sig),
        old_iters=10,
        new_iters=300,
    )
    bench_sync(
        "SM2 encrypt (32B)",
        lambda: ref_sm2_ctx.encrypt(PAYLOAD_32B),
        lambda: GmsslUtil.sm2_enc(PAYLOAD_32B, pub_hex, ""),
        old_iters=10,
        new_iters=200,
    )
    bench_sync(
        "SM2 decrypt (32B)",
        lambda: ref_sm2_ctx.decrypt(sm2_ct),
        lambda: GmsslUtil.sm2_dec(sm2_ct, pub_hex, priv_hex),
        old_iters=10,
        new_iters=200,
    )

    asyncio.run(bench_async_frame_roundtrip())


if __name__ == "__main__":
    main()

mod cache;

use std::mem::MaybeUninit;
use std::sync::{Arc, LazyLock};

use cache::{DEFAULT_SHARD_CAPACITY, ShardedClockCache};
use fast_gmssld_core::sm2::{Sm2Context, Sm2Mode};
use fast_gmssld_core::sm3::{Sm3HmacKey, sm3_hash, sm3_hash_hex, sm3_kdf_hex};
use fast_gmssld_core::sm4::{PaddingMode, Sm4Key};
use fast_gmssld_core::{DEFAULT_IV, GmError};
use parking_lot::RwLock;
use pyo3::buffer::PyBuffer;
use pyo3::exceptions::PyValueError;
use pyo3::ffi;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::sync::critical_section::with_critical_section;
use pyo3::types::{PyByteArray, PyBytes, PyMemoryView, PyString};

const GIL_RELEASE_THRESHOLD: usize = 512;
const INLINE_BUF_CAP: usize = 64;

static SM4_KEY_CACHE: LazyLock<ShardedClockCache<[u8; 16], Sm4Key>> =
    LazyLock::new(|| ShardedClockCache::with_shard_capacity(DEFAULT_SHARD_CAPACITY));

static SM3_HMAC_CACHE: LazyLock<ShardedClockCache<Vec<u8>, Sm3HmacKey>> =
    LazyLock::new(|| ShardedClockCache::with_shard_capacity(DEFAULT_SHARD_CAPACITY));

type Sm2CacheKey = (Option<String>, Option<String>, i32, bool);
static SM2_CTX_CACHE: LazyLock<ShardedClockCache<Sm2CacheKey, Arc<Sm2Context>>> =
    LazyLock::new(|| ShardedClockCache::with_shard_capacity(DEFAULT_SHARD_CAPACITY));

static CURRENT_DEFAULT_IV: LazyLock<RwLock<[u8; 16]>> = LazyLock::new(|| {
    let initial = std::env::var("FAST_GMSSLD_DEFAULT_IV")
        .ok()
        .and_then(|s| hex::decode(s.trim()).ok())
        .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
        .unwrap_or(DEFAULT_IV);
    RwLock::new(initial)
});

fn map_err(err: GmError) -> PyErr {
    PyValueError::new_err(err.to_string())
}

fn get_or_insert_sm4_key(key: &[u8]) -> PyResult<Sm4Key> {
    let key_arr: [u8; 16] = key
        .try_into()
        .map_err(|_| PyValueError::new_err("SM4 key must be exactly 16 bytes"))?;
    SM4_KEY_CACHE
        .get_or_try_insert_with(key_arr, || Sm4Key::new(&key_arr))
        .map_err(map_err)
}

fn get_or_insert_hmac_key(key: &[u8]) -> Sm3HmacKey {
    SM3_HMAC_CACHE.get_or_insert_with_borrowed(key, || key.to_vec(), || Sm3HmacKey::new(key))
}

fn get_or_insert_sm2_ctx(
    priv_hex: Option<String>,
    pub_hex: Option<String>,
    mode: i32,
    asn1: bool,
) -> PyResult<Arc<Sm2Context>> {
    let cache_key = (priv_hex, pub_hex, mode, asn1);
    SM2_CTX_CACHE
        .get_or_try_insert_with(cache_key.clone(), || {
            let sm2_mode = Sm2Mode::from_int(mode)?;
            Ok(Arc::new(Sm2Context::from_hex(
                cache_key.0.as_deref(),
                cache_key.1.as_deref(),
                sm2_mode,
                asn1,
                None,
            )?))
        })
        .map_err(map_err)
}

/// Stack-allocated RAII guard for a readonly, C-contiguous `Py_buffer` backed by an immutable `PyBytes`.
///
/// SAFETY: `raw` is acquired while attached to Python, verified to be backed by an exact `PyBytes`
/// (immutable and never resized), and dropped strictly after any `py.detach` closure completes.
struct PinnedBytesBuffer {
    raw: ffi::Py_buffer,
}

unsafe impl Send for PinnedBytesBuffer {}

impl PinnedBytesBuffer {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        let len = self.raw.len;
        if len <= 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.raw.buf.cast::<u8>(), len as usize) }
        }
    }
}

impl Drop for PinnedBytesBuffer {
    fn drop(&mut self) {
        unsafe { ffi::PyBuffer_Release(&mut self.raw) };
    }
}

/// Byte input representation avoiding heap allocation on hot paths:
/// - `Borrowed`: zero-copy slice from immutable `bytes` or stack IV buffer.
/// - `Pinned`: zero-copy view over a C-contiguous `memoryview` backed by exact `bytes`.
/// - `Inline`: stack snapshot (up to `INLINE_BUF_CAP` bytes) for short `bytearray`,
///   writable `memoryview`, and hex strings (no `malloc`, race-free under `3.14t`/`3.15t`).
/// - `Owned`: single heap allocation for large mutable buffers, strided views, or long hex strings.
enum RawBytes<'a> {
    Borrowed(&'a [u8]),
    Pinned(PinnedBytesBuffer),
    Inline {
        buf: [u8; INLINE_BUF_CAP],
        len: usize,
    },
    Owned(Vec<u8>),
}

impl RawBytes<'_> {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            RawBytes::Borrowed(s) => s,
            RawBytes::Pinned(p) => p.as_slice(),
            RawBytes::Inline { buf, len } => &buf[..*len],
            RawBytes::Owned(v) => v.as_slice(),
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.as_slice().len()
    }
}

#[inline]
fn snapshot_slice(slice: &[u8]) -> RawBytes<'static> {
    if slice.len() <= INLINE_BUF_CAP {
        let mut buf = [0u8; INLINE_BUF_CAP];
        buf[..slice.len()].copy_from_slice(slice);
        RawBytes::Inline {
            buf,
            len: slice.len(),
        }
    } else {
        RawBytes::Owned(slice.to_vec())
    }
}

fn copy_pybuffer(py: Python<'_>, buf: &PyBuffer<u8>) -> PyResult<RawBytes<'static>> {
    let len = buf.item_count();
    if len <= INLINE_BUF_CAP {
        let mut stack = [0u8; INLINE_BUF_CAP];
        buf.copy_to_slice(py, &mut stack[..len])?;
        Ok(RawBytes::Inline { buf: stack, len })
    } else {
        Ok(RawBytes::Owned(buf.to_vec(py)?))
    }
}

fn extract_memoryview<'py>(obj: &Bound<'py, PyAny>) -> PyResult<RawBytes<'py>> {
    let py = obj.py();
    let mut raw = MaybeUninit::<ffi::Py_buffer>::uninit();
    // Try acquiring a readonly C-contiguous view directly on the stack (no Box allocation).
    let rc =
        unsafe { ffi::PyObject_GetBuffer(obj.as_ptr(), raw.as_mut_ptr(), ffi::PyBUF_CONTIG_RO) };
    if rc == 0 {
        let pinned = PinnedBytesBuffer {
            raw: unsafe { raw.assume_init() },
        };
        if pinned.raw.itemsize == 1 && pinned.raw.len >= 0 {
            let base = obj.getattr(intern!(py, "obj"))?;
            // Only borrow zero-copy when the underlying owner is an exact immutable `bytes`.
            // `memoryview(bytearray).toreadonly()` reports readonly=True yet can still mutate concurrently.
            if base.is_exact_instance_of::<PyBytes>() && pinned.raw.readonly != 0 {
                return Ok(RawBytes::Pinned(pinned));
            }
            let copied = with_critical_section(&base, || snapshot_slice(pinned.as_slice()));
            return Ok(copied);
        }
        // Non-byte element format: drop `pinned` before delegating to PyBuffer<u8>.
        drop(pinned);
    } else {
        // Clear BufferError (e.g., non-C-contiguous slice) and let PyBuffer<u8> handle or report it.
        let _ = PyErr::take(py);
    }

    let buf = PyBuffer::<u8>::get(obj)?;
    if let Ok(base) = obj.getattr(intern!(py, "obj")) {
        return with_critical_section(&base, || copy_pybuffer(py, &buf));
    }
    copy_pybuffer(py, &buf)
}

/// Extract bytes from `bytes | bytearray | memoryview` without unnecessary heap allocations.
fn extract_raw_bytes<'a, 'py>(obj: &'a Bound<'py, PyAny>) -> PyResult<RawBytes<'a>> {
    if let Ok(b) = obj.cast::<PyBytes>() {
        return Ok(RawBytes::Borrowed(b.as_bytes()));
    }
    if let Ok(ba) = obj.cast::<PyByteArray>() {
        // SAFETY: Critical section prevents concurrent mutation/resize on free-threaded Python.
        return Ok(with_critical_section(ba, || {
            snapshot_slice(unsafe { ba.as_bytes() })
        }));
    }
    if obj.is_instance_of::<PyMemoryView>() {
        return extract_memoryview(obj);
    }
    if let Ok(buf) = PyBuffer::<u8>::get(obj) {
        return copy_pybuffer(obj.py(), &buf);
    }
    Err(PyValueError::new_err(
        "expected bytes, bytearray, or memoryview",
    ))
}

#[inline]
fn decode_hex_bytes_no_ws(raw: &[u8], err_prefix: &str) -> PyResult<RawBytes<'static>> {
    if !raw.len().is_multiple_of(2) {
        return Err(PyValueError::new_err(format!("{err_prefix}: odd length")));
    }
    let out_len = raw.len() / 2;
    if out_len <= INLINE_BUF_CAP {
        let mut buf = [0u8; INLINE_BUF_CAP];
        hex::decode_to_slice(raw, &mut buf[..out_len])
            .map_err(|e| PyValueError::new_err(format!("{err_prefix}: {e}")))?;
        Ok(RawBytes::Inline { buf, len: out_len })
    } else {
        let decoded =
            hex::decode(raw).map_err(|e| PyValueError::new_err(format!("{err_prefix}: {e}")))?;
        Ok(RawBytes::Owned(decoded))
    }
}

/// Normalize `HexBytes` (`str` -> hex decode without redundant allocation, `bytes | bytearray | memoryview` -> raw bytes).
fn extract_hex_or_bytes<'a, 'py>(obj: &'a Bound<'py, PyAny>) -> PyResult<RawBytes<'a>> {
    if let Ok(s) = obj.cast::<PyString>() {
        let raw = s.to_str()?.as_bytes();
        // Fast path: skip whitespace stripping allocation when no ASCII whitespace is present.
        if !raw.iter().any(u8::is_ascii_whitespace) {
            return decode_hex_bytes_no_ws(raw, "non-hexadecimal number found");
        }
        if raw.len() <= INLINE_BUF_CAP * 2 {
            let mut stripped = [0u8; INLINE_BUF_CAP * 2];
            let mut n = 0usize;
            for &b in raw {
                if !b.is_ascii_whitespace() {
                    stripped[n] = b;
                    n += 1;
                }
            }
            return decode_hex_bytes_no_ws(&stripped[..n], "non-hexadecimal number found");
        }
        let stripped: Vec<u8> = raw
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        return decode_hex_bytes_no_ws(&stripped, "non-hexadecimal number found");
    }
    extract_raw_bytes(obj)
}

/// Normalize `Sequence[int] | bytes | bytearray | memoryview` (for `sm3.sm3_hash`).
fn extract_bytes_or_int_seq<'a, 'py>(obj: &'a Bound<'py, PyAny>) -> PyResult<RawBytes<'a>> {
    if let Ok(raw) = extract_raw_bytes(obj) {
        return Ok(raw);
    }
    let vec: Vec<u8> = obj.extract()?;
    Ok(RawBytes::Owned(vec))
}

/// Normalize SM2 key (`str | bytes | bytearray | memoryview | None`) matching `GmsslUtil._to_sm2_key_hex`.
fn extract_sm2_key_hex(obj: Option<&Bound<'_, PyAny>>) -> PyResult<Option<String>> {
    let Some(val) = obj else {
        return Ok(None);
    };
    if val.is_none() {
        return Ok(None);
    }
    if let Ok(s) = val.cast::<PyString>() {
        let text = s.to_str()?;
        return Ok(if text.is_empty() {
            None
        } else {
            Some(text.to_string())
        });
    }
    let raw = extract_raw_bytes(val)?;
    let slice = raw.as_slice();
    if slice.is_empty() {
        return Ok(None);
    }
    if let Ok(ascii) = std::str::from_utf8(slice)
        && ascii.len().is_multiple_of(2)
        && ascii.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Ok(Some(ascii.to_string()));
    }
    Ok(Some(hex::encode(slice)))
}

// ── SM3 functions ────────────────────────────────────────────────────────────

/// Compute SM3 hash for `bytes | bytearray | memoryview | Sequence[int]`, returning 64-char hex.
#[pyfunction]
fn sm3_hash_raw(py: Python<'_>, msg: &Bound<'_, PyAny>) -> PyResult<String> {
    let data = extract_bytes_or_int_seq(msg)?;
    let slice = data.as_slice();
    if slice.len() >= GIL_RELEASE_THRESHOLD {
        Ok(py.detach(|| sm3_hash_hex(slice)))
    } else {
        Ok(sm3_hash_hex(slice))
    }
}

/// Compute SM3 hash for `HexBytes` (`str` hex-decoded or bytes-like), returning 64-char hex.
#[pyfunction]
fn sm3_hash_util(py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<String> {
    let bytes = extract_hex_or_bytes(data)?;
    let slice = bytes.as_slice();
    if slice.len() >= GIL_RELEASE_THRESHOLD {
        Ok(py.detach(|| sm3_hash_hex(slice)))
    } else {
        Ok(sm3_hash_hex(slice))
    }
}

/// Compute HMAC-SM3 for raw `bytes`-like key and data, returning 64-char lowercase hex.
#[pyfunction]
fn sm3_hmac_raw(
    py: Python<'_>,
    key: &Bound<'_, PyAny>,
    data: &Bound<'_, PyAny>,
) -> PyResult<String> {
    let key_bytes = extract_raw_bytes(key)?;
    let data_bytes = extract_raw_bytes(data)?;
    let hmac_key = get_or_insert_hmac_key(key_bytes.as_slice());
    let slice = data_bytes.as_slice();
    if slice.len() >= GIL_RELEASE_THRESHOLD {
        Ok(py.detach(|| hmac_key.compute_hex(slice)))
    } else {
        Ok(hmac_key.compute_hex(slice))
    }
}

/// Compute HMAC-SM3 for `HexBytes` key and data (`str` hex-decoded or bytes-like).
#[pyfunction]
fn sm3_hmac_util(
    py: Python<'_>,
    key: &Bound<'_, PyAny>,
    data: &Bound<'_, PyAny>,
) -> PyResult<String> {
    let key_bytes = extract_hex_or_bytes(key)?;
    let data_bytes = extract_hex_or_bytes(data)?;
    let hmac_key = get_or_insert_hmac_key(key_bytes.as_slice());
    let slice = data_bytes.as_slice();
    if slice.len() >= GIL_RELEASE_THRESHOLD {
        Ok(py.detach(|| hmac_key.compute_hex(slice)))
    } else {
        Ok(hmac_key.compute_hex(slice))
    }
}

/// SM3 KDF compatible with `gmssl.sm3.sm3_kdf(z: bytes, klen: int | float) -> str`.
/// Note: `z` is ASCII hex bytes (e.g. `b"deadbeef"`), decoded to raw bytes before hashing.
#[pyfunction]
fn sm3_kdf(z: &Bound<'_, PyAny>, klen: f64) -> PyResult<String> {
    let klen_int = klen as isize;
    if klen_int <= 0 {
        return Ok(String::new());
    }
    let z_raw = extract_raw_bytes(z)?;
    let z_str = std::str::from_utf8(z_raw.as_slice())
        .map_err(|e| PyValueError::new_err(format!("invalid UTF-8 hex bytes in sm3_kdf: {e}")))?;
    let z_bytes = decode_hex_bytes_no_ws(z_str.as_bytes(), "invalid hex in sm3_kdf")?;
    Ok(sm3_kdf_hex(z_bytes.as_slice(), klen_int as usize))
}

// ── SM4 functions & class ────────────────────────────────────────────────────

/// High-level SM4 entry point for `GmsslUtil.sm4` (`HexBytes` for data, key, iv).
#[pyfunction]
#[pyo3(signature = (op, mode, data, key=None, iv=None, padding=0))]
fn sm4_util<'py>(
    py: Python<'py>,
    op: &str,
    mode: &str,
    data: &Bound<'py, PyAny>,
    key: Option<&Bound<'py, PyAny>>,
    iv: Option<&Bound<'py, PyAny>>,
    padding: i32,
) -> PyResult<Bound<'py, PyBytes>> {
    let key_obj = key.ok_or_else(|| PyValueError::new_err("key is required for SM4 operations"))?;
    if key_obj.is_none() {
        return Err(PyValueError::new_err("key is required for SM4 operations"));
    }
    let key_bytes = extract_hex_or_bytes(key_obj)?;
    let sm4_key = get_or_insert_sm4_key(key_bytes.as_slice())?;
    let data_bytes = extract_hex_or_bytes(data)?;
    let pad = PaddingMode::from_int(padding);

    let is_enc = match op {
        "enc" => true,
        "dec" => false,
        _ => return Err(PyValueError::new_err(format!("unsupported SM4 op: {op}"))),
    };

    let iv_arr_buf: [u8; 16];
    let iv_bytes: Option<RawBytes<'_>> = match mode {
        "ecb" => None,
        "cbc" => match iv {
            Some(iv_obj) if !iv_obj.is_none() => Some(extract_hex_or_bytes(iv_obj)?),
            _ => {
                iv_arr_buf = *CURRENT_DEFAULT_IV.read();
                Some(RawBytes::Borrowed(&iv_arr_buf[..]))
            }
        },
        _ => {
            return Err(PyValueError::new_err(format!(
                "unsupported SM4 mode: {mode}"
            )));
        }
    };

    let data_slice = data_bytes.as_slice();
    let iv_slice_opt = iv_bytes.as_ref().map(RawBytes::as_slice);
    let run = || -> fast_gmssld_core::Result<Vec<u8>> {
        match (is_enc, iv_slice_opt) {
            (true, None) => sm4_key.encrypt_ecb(data_slice, pad),
            (false, None) => sm4_key.decrypt_ecb(data_slice, pad),
            (true, Some(iv_slice)) => sm4_key.encrypt_cbc(iv_slice, data_slice, pad),
            (false, Some(iv_slice)) => sm4_key.decrypt_cbc(iv_slice, data_slice, pad),
        }
    };

    let out = if data_slice.len() >= GIL_RELEASE_THRESHOLD {
        py.detach(run)
    } else {
        run()
    }
    .map_err(map_err)?;

    Ok(PyBytes::new(py, &out))
}

struct RustSm4State {
    key: Option<Sm4Key>,
    mode: i32,
    padding_mode: i32,
}

/// Reusable pre-expanded SM4 cipher held by `fast_gmssld.sm4.CryptSM4`.
///
/// Declared `frozen` with an internal `RwLock` so concurrent free-threaded Python
/// callers (`3.14t` / `3.15t`) can share instances without PyClass borrow locks.
#[pyclass(frozen)]
struct RustSm4 {
    state: RwLock<RustSm4State>,
}

#[pymethods]
impl RustSm4 {
    #[new]
    #[pyo3(signature = (mode=0, padding_mode=0))]
    fn new(mode: i32, padding_mode: i32) -> Self {
        Self {
            state: RwLock::new(RustSm4State {
                key: None,
                mode,
                padding_mode,
            }),
        }
    }

    #[getter]
    fn mode(&self) -> i32 {
        self.state.read().mode
    }

    #[setter]
    fn set_mode(&self, value: i32) {
        self.state.write().mode = value;
    }

    #[getter]
    fn padding_mode(&self) -> i32 {
        self.state.read().padding_mode
    }

    #[setter]
    fn set_padding_mode(&self, value: i32) {
        self.state.write().padding_mode = value;
    }

    fn set_key(&self, key: &Bound<'_, PyAny>, mode: i32) -> PyResult<()> {
        let key_bytes = extract_raw_bytes(key)?;
        let sm4_key = get_or_insert_sm4_key(key_bytes.as_slice())?;
        let mut guard = self.state.write();
        guard.key = Some(sm4_key);
        guard.mode = mode;
        Ok(())
    }

    fn crypt_ecb<'py>(
        &self,
        py: Python<'py>,
        input_data: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (sm4_key, is_enc, pad) = {
            let guard = self.state.read();
            let sm4_key = guard
                .key
                .clone()
                .ok_or_else(|| PyValueError::new_err("SM4 key has not been set"))?;
            (
                sm4_key,
                guard.mode == 0,
                PaddingMode::from_int(guard.padding_mode),
            )
        };
        let data = extract_raw_bytes(input_data)?;
        let data_slice = data.as_slice();
        let run = || {
            if is_enc {
                sm4_key.encrypt_ecb(data_slice, pad)
            } else {
                sm4_key.decrypt_ecb(data_slice, pad)
            }
        };
        let out = if data_slice.len() >= GIL_RELEASE_THRESHOLD {
            py.detach(run)
        } else {
            run()
        }
        .map_err(map_err)?;
        Ok(PyBytes::new(py, &out))
    }

    fn crypt_cbc<'py>(
        &self,
        py: Python<'py>,
        iv: &Bound<'py, PyAny>,
        input_data: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let (sm4_key, is_enc, pad) = {
            let guard = self.state.read();
            let sm4_key = guard
                .key
                .clone()
                .ok_or_else(|| PyValueError::new_err("SM4 key has not been set"))?;
            (
                sm4_key,
                guard.mode == 0,
                PaddingMode::from_int(guard.padding_mode),
            )
        };
        let iv_bytes = extract_raw_bytes(iv)?;
        let data = extract_raw_bytes(input_data)?;
        let iv_slice = iv_bytes.as_slice();
        let data_slice = data.as_slice();
        let run = || {
            if is_enc {
                sm4_key.encrypt_cbc(iv_slice, data_slice, pad)
            } else {
                sm4_key.decrypt_cbc(iv_slice, data_slice, pad)
            }
        };
        let out = if data_slice.len() >= GIL_RELEASE_THRESHOLD {
            py.detach(run)
        } else {
            run()
        }
        .map_err(map_err)?;
        Ok(PyBytes::new(py, &out))
    }
}

// ── SM2 functions & class ────────────────────────────────────────────────────

/// High-level SM2 entry point for `GmsslUtil.sm2` (cached context + GIL release).
#[pyfunction]
#[pyo3(signature = (op, data, pub_key=None, priv_key=None, sig=None, mode=1, asn1=false))]
#[allow(clippy::too_many_arguments)]
fn sm2_util(
    py: Python<'_>,
    op: &str,
    data: &Bound<'_, PyAny>,
    pub_key: Option<&Bound<'_, PyAny>>,
    priv_key: Option<&Bound<'_, PyAny>>,
    sig: Option<&Bound<'_, PyAny>>,
    mode: i32,
    asn1: bool,
) -> PyResult<Py<PyAny>> {
    let data_bytes = extract_hex_or_bytes(data)?;
    let data_slice = data_bytes.as_slice();
    let pub_hex = extract_sm2_key_hex(pub_key)?;
    let priv_hex = extract_sm2_key_hex(priv_key)?;
    let ctx = get_or_insert_sm2_ctx(priv_hex, pub_hex, mode, asn1)?;

    match op {
        "enc" => {
            let ct = py
                .detach(|| ctx.encrypt(data_slice, false))
                .map_err(map_err)?;
            Ok(PyBytes::new(py, &ct).into_any().unbind())
        }
        "dec" => {
            let pt = py.detach(|| ctx.decrypt(data_slice)).map_err(map_err)?;
            Ok(PyBytes::new(py, &pt).into_any().unbind())
        }
        "sign" => {
            let s = py
                .detach(|| ctx.sign_with_sm3(data_slice, None))
                .map_err(map_err)?;
            Ok(PyString::new(py, &s).into_any().unbind())
        }
        "verify" => {
            let sig_obj =
                sig.ok_or_else(|| PyValueError::new_err("sig is required when op='verify'"))?;
            if sig_obj.is_none() {
                return Err(PyValueError::new_err("sig is required when op='verify'"));
            }
            let sig_buf = if let Ok(s) = sig_obj.cast::<PyString>() {
                RawBytes::Borrowed(s.to_str()?.as_bytes())
            } else {
                extract_raw_bytes(sig_obj)?
            };
            let sig_slice = sig_buf.as_slice();
            let ok = py
                .detach(|| ctx.verify_with_sm3(sig_slice, data_slice))
                .map_err(map_err)?;
            Ok(ok.into_pyobject(py)?.to_owned().into_any().unbind())
        }
        _ => Err(PyValueError::new_err(format!("unsupported SM2 op: {op}"))),
    }
}

/// Reusable SM2 context backing `fast_gmssld.sm2.CryptSM2`.
///
/// Declared `frozen` for lock-free concurrent use in free-threaded Python (`3.14t` / `3.15t`).
#[pyclass(frozen)]
struct RustSm2 {
    ctx: Arc<Sm2Context>,
}

#[pymethods]
impl RustSm2 {
    #[new]
    #[pyo3(signature = (private_key=None, public_key=None, mode=1, asn1=false))]
    fn new(
        private_key: Option<&Bound<'_, PyAny>>,
        public_key: Option<&Bound<'_, PyAny>>,
        mode: i32,
        asn1: bool,
    ) -> PyResult<Self> {
        let priv_hex = extract_sm2_key_hex(private_key)?;
        let pub_hex = extract_sm2_key_hex(public_key)?;
        let ctx = get_or_insert_sm2_ctx(priv_hex, pub_hex, mode, asn1)?;
        Ok(Self { ctx })
    }

    fn encrypt<'py>(
        &self,
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let raw = extract_raw_bytes(data)?;
        let slice = raw.as_slice();
        let ct = py
            .detach(|| self.ctx.encrypt(slice, false))
            .map_err(map_err)?;
        Ok(PyBytes::new(py, &ct))
    }

    fn decrypt<'py>(
        &self,
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let raw = extract_raw_bytes(data)?;
        let slice = raw.as_slice();
        let pt = py.detach(|| self.ctx.decrypt(slice)).map_err(map_err)?;
        Ok(PyBytes::new(py, &pt))
    }

    #[pyo3(signature = (data, k_hex=None))]
    fn sign(
        &self,
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
        k_hex: Option<&str>,
    ) -> PyResult<String> {
        let raw = extract_raw_bytes(data)?;
        let slice = raw.as_slice();
        py.detach(|| self.ctx.sign_prehash(slice, k_hex))
            .map_err(map_err)
    }

    fn verify(
        &self,
        py: Python<'_>,
        sign: &Bound<'_, PyAny>,
        data: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        let sig_buf = if let Ok(s) = sign.cast::<PyString>() {
            RawBytes::Borrowed(s.to_str()?.as_bytes())
        } else {
            extract_raw_bytes(sign)?
        };
        let raw = extract_raw_bytes(data)?;
        let sig_slice = sig_buf.as_slice();
        let slice = raw.as_slice();
        py.detach(|| self.ctx.verify_prehash(sig_slice, slice))
            .map_err(map_err)
    }

    #[pyo3(signature = (data, random_hex_str=None))]
    fn sign_with_sm3(
        &self,
        py: Python<'_>,
        data: &Bound<'_, PyAny>,
        random_hex_str: Option<&str>,
    ) -> PyResult<String> {
        let raw = extract_raw_bytes(data)?;
        let slice = raw.as_slice();
        py.detach(|| self.ctx.sign_with_sm3(slice, random_hex_str))
            .map_err(map_err)
    }

    fn verify_with_sm3(
        &self,
        py: Python<'_>,
        sign: &Bound<'_, PyAny>,
        data: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        let sig_buf = if let Ok(s) = sign.cast::<PyString>() {
            RawBytes::Borrowed(s.to_str()?.as_bytes())
        } else {
            extract_raw_bytes(sign)?
        };
        let raw = extract_raw_bytes(data)?;
        let sig_slice = sig_buf.as_slice();
        let slice = raw.as_slice();
        py.detach(|| self.ctx.verify_with_sm3(sig_slice, slice))
            .map_err(map_err)
    }

    fn sm3_z_hex(&self, data: &Bound<'_, PyAny>) -> PyResult<String> {
        let raw = extract_raw_bytes(data)?;
        let digest = self.ctx.sm3_z_digest(raw.as_slice()).map_err(map_err)?;
        Ok(hex::encode(digest))
    }

    fn public_key_xy_hex(&self) -> Option<String> {
        self.ctx.public_key_xy_hex()
    }
}

/// Generate a fresh SM2 keypair `(private_hex_64, public_hex_128_xy)`.
#[pyfunction]
fn sm2_generate_keypair(py: Python<'_>) -> (String, String) {
    py.detach(Sm2Context::generate_keypair_hex)
}

/// Expose raw SM3 digest bytes (32 bytes) for advanced callers.
#[pyfunction]
fn sm3_digest_bytes<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyAny>,
) -> PyResult<Bound<'py, PyBytes>> {
    let raw = extract_raw_bytes(data)?;
    let slice = raw.as_slice();
    let out = if slice.len() >= GIL_RELEASE_THRESHOLD {
        py.detach(|| sm3_hash(slice))
    } else {
        sm3_hash(slice)
    };
    Ok(PyBytes::new(py, &out))
}

/// Get the current process-wide default 16-byte SM4-CBC IV.
#[pyfunction]
fn get_default_iv<'py>(py: Python<'py>) -> Bound<'py, PyBytes> {
    let iv = *CURRENT_DEFAULT_IV.read();
    PyBytes::new(py, &iv)
}

/// Set the process-wide default 16-byte SM4-CBC IV (accepts 16-byte bytes-like or 32-char hex str).
#[pyfunction]
fn set_default_iv<'py>(py: Python<'py>, iv: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyBytes>> {
    let raw = extract_hex_or_bytes(iv)?;
    let arr: [u8; 16] = raw.as_slice().try_into().map_err(|_| {
        PyValueError::new_err(format!(
            "SM4 IV must be exactly 16 bytes, got {}",
            raw.len()
        ))
    })?;
    *CURRENT_DEFAULT_IV.write() = arr;
    Ok(PyBytes::new(py, &arr))
}

#[pymodule(gil_used = false)]
fn _fast_gmssld(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(sm3_hash_raw, m)?)?;
    m.add_function(wrap_pyfunction!(sm3_hash_util, m)?)?;
    m.add_function(wrap_pyfunction!(sm3_hmac_raw, m)?)?;
    m.add_function(wrap_pyfunction!(sm3_hmac_util, m)?)?;
    m.add_function(wrap_pyfunction!(sm3_kdf, m)?)?;
    m.add_function(wrap_pyfunction!(sm3_digest_bytes, m)?)?;
    m.add_function(wrap_pyfunction!(sm4_util, m)?)?;
    m.add_function(wrap_pyfunction!(get_default_iv, m)?)?;
    m.add_function(wrap_pyfunction!(set_default_iv, m)?)?;
    m.add_function(wrap_pyfunction!(sm2_util, m)?)?;
    m.add_function(wrap_pyfunction!(sm2_generate_keypair, m)?)?;
    m.add_class::<RustSm4>()?;
    m.add_class::<RustSm2>()?;
    Ok(())
}

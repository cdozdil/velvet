//! `libvelvet_wasmhost.a`: the C ABI in front of [`host`].
//!
//! Rules every export follows, so the Blood side needs no `std.Unsafe`:
//!
//! - Only scalars, `(pointer, length)` pairs and opaque handles cross. Input
//!   slices are read during the call and never kept.
//! - The return value is a status: `>= 0` succeeded, `< 0` is a [`Fault`].
//!   Results and error text both come back as a buffer handle through
//!   `out_buf` (0 when there is nothing to say), which the caller copies out
//!   with `vwh_buf_copy` and frees with `vwh_buf_free`.
//! - Every body runs under `catch_unwind`; a panic is [`Fault::Panic`].
//! - Nothing here calls into the embedder.
//!
//! A handle is a `Box` address. Blood wraps each in a `linear struct`, so it is
//! freed exactly once and never used by two threads at a time.

// The contract above is the safety section of every export.
#![allow(clippy::missing_safety_doc)]

mod codec;
pub mod host;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Duration;

use host::{Call, Failure, Fault, Host, Loaded, Step};

const DONE: i32 = 0;
const NEED_HTTP: i32 = 1;
const YIELDED: i32 = 2;

fn boxed<T>(value: T) -> u64 {
    Box::into_raw(Box::new(value)) as usize as u64
}

/// # Safety
/// `handle` came from [`boxed::<T>`] and has not been freed.
unsafe fn borrowed<'a, T>(handle: u64) -> Result<&'a mut T, Failure> {
    // SAFETY: forwarded to the caller; the only invalid value it may pass is 0.
    unsafe { (handle as usize as *mut T).as_mut() }
        .ok_or_else(|| Failure::new(Fault::Invalid, "null handle"))
}

/// # Safety
/// As [`borrowed`]; the handle is dead afterwards. 0 is ignored.
unsafe fn freed<T>(handle: u64) {
    if handle != 0 {
        // A `Drop` that panics must not unwind into C.
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: forwarded to the caller.
            drop(unsafe { Box::from_raw(handle as usize as *mut T) });
        }));
    }
}

/// # Safety
/// `ptr` is readable for `len` bytes, or `len` is 0.
unsafe fn slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        return &[];
    }
    // SAFETY: forwarded to the caller.
    unsafe { std::slice::from_raw_parts(ptr, len) }
}

unsafe fn text(ptr: *const u8, len: usize) -> Result<String, Failure> {
    // SAFETY: forwarded to the caller.
    let bytes = unsafe { slice(ptr, len) };
    String::from_utf8(bytes.to_vec()).map_err(|_| Failure::new(Fault::Invalid, "name is not UTF-8"))
}

/// Run `body` and report its status, its bytes or its error text.
fn export(out_buf: &mut u64, body: impl FnOnce() -> Result<(i32, Vec<u8>), Failure>) -> i32 {
    *out_buf = 0;
    let outcome = catch_unwind(AssertUnwindSafe(body))
        .unwrap_or_else(|_| Err(Failure::new(Fault::Panic, "wasm host panicked")));
    let (status, bytes) = match outcome {
        Ok(done) => done,
        Err(failure) => (failure.fault as i32, failure.message.into_bytes()),
    };
    if !bytes.is_empty() {
        *out_buf = boxed(bytes);
    }
    status
}

#[unsafe(no_mangle)]
pub extern "C" fn vwh_abi_version() -> u32 {
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_buf_len(buf: u64) -> u64 {
    // SAFETY: the ABI contract.
    unsafe { borrowed::<Vec<u8>>(buf) }.map_or(0, |b| b.len() as u64)
}

/// Copies `min(len, buffer length)` bytes and returns that number.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_buf_copy(buf: u64, out: *mut u8, len: usize) -> u64 {
    // SAFETY: the ABI contract.
    let Ok(bytes) = (unsafe { borrowed::<Vec<u8>>(buf) }) else {
        return 0;
    };
    let n = bytes.len().min(len);
    if n > 0 {
        // SAFETY: `out` is writable for `len >= n` bytes and is the caller's own.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, n) };
    }
    n as u64
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_buf_free(buf: u64) {
    // SAFETY: the ABI contract.
    unsafe { freed::<Vec<u8>>(buf) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_engine_new(
    pool_slots: u32,
    out_engine: &mut u64,
    out_buf: &mut u64,
) -> i32 {
    *out_engine = 0;
    export(out_buf, || {
        *out_engine = boxed(Host::new(pool_slots)?);
        Ok((DONE, Vec::new()))
    })
}

/// Components and calls keep what they need of it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_engine_free(engine: u64) {
    // SAFETY: the ABI contract.
    unsafe { freed::<Host>(engine) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_engine_identity(engine: u64, out_buf: &mut u64) -> i32 {
    // SAFETY: the ABI contract.
    export(out_buf, || {
        Ok((DONE, unsafe { borrowed::<Host>(engine) }?.identity()))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_compile(
    engine: u64,
    wasm: *const u8,
    wasm_len: usize,
    out_buf: &mut u64,
) -> i32 {
    // SAFETY: the ABI contract.
    export(out_buf, || unsafe {
        Ok((
            DONE,
            borrowed::<Host>(engine)?.compile(slice(wasm, wasm_len))?,
        ))
    })
}

/// `artifact` is native code: the caller has authenticated it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_component_load(
    engine: u64,
    artifact: *const u8,
    artifact_len: usize,
    out_component: &mut u64,
    out_buf: &mut u64,
) -> i32 {
    *out_component = 0;
    // SAFETY: the ABI contract, including the artifact's provenance.
    export(out_buf, || unsafe {
        let loaded = borrowed::<Host>(engine)?.load(slice(artifact, artifact_len))?;
        *out_component = boxed(loaded);
        Ok((DONE, Vec::new()))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_component_free(component: u64) {
    // SAFETY: the ABI contract.
    unsafe { freed::<Loaded>(component) }
}

/// Another handle on the same code, for another thread. 0 for a null handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_component_clone(component: u64) -> u64 {
    // SAFETY: the ABI contract. A clone only counts references.
    unsafe { borrowed::<Loaded>(component) }.map_or(0, |c| boxed(c.clone()))
}

/// Prepare `interface#function(args)`. The guest first runs in `vwh_call_step`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_call_start(
    component: u64,
    interface: *const u8,
    interface_len: usize,
    function: *const u8,
    function_len: usize,
    args: *const u8,
    args_len: usize,
    out_call: &mut u64,
    out_buf: &mut u64,
) -> i32 {
    *out_call = 0;
    // SAFETY: the ABI contract.
    export(out_buf, || unsafe {
        let component = borrowed::<Loaded>(component)?;
        let call = component.call(
            text(interface, interface_len)?,
            text(function, function_len)?,
            slice(args, args_len).to_vec(),
        );
        *out_call = boxed(call);
        Ok((DONE, Vec::new()))
    })
}

/// Run the guest for up to `slice_ms`: 0 finished (result in `out_buf`), 1 it
/// waits for the HTTP request in `out_buf`, 2 the slice ran out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_call_step(call: u64, slice_ms: u32, out_buf: &mut u64) -> i32 {
    export(out_buf, || {
        // SAFETY: the ABI contract.
        let call = unsafe { borrowed::<Call>(call) }?;
        Ok(match call.step(Duration::from_millis(slice_ms.into()))? {
            Step::Done(result) => (DONE, result),
            Step::NeedHttp(request) => (NEED_HTTP, request),
            Step::Yielded => (YIELDED, Vec::new()),
        })
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_call_respond(
    call: u64,
    frame: *const u8,
    frame_len: usize,
    out_buf: &mut u64,
) -> i32 {
    // SAFETY: the ABI contract.
    export(out_buf, || unsafe {
        borrowed::<Call>(call)?.respond(slice(frame, frame_len).to_vec())?;
        Ok((DONE, Vec::new()))
    })
}

/// The `wasmtime::Trap` discriminant that ended the call, or -1.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_call_trap_code(call: u64) -> i32 {
    // SAFETY: the ABI contract.
    unsafe { borrowed::<Call>(call) }.map_or(-1, |c| c.trap)
}

/// Freeing an unfinished call unwinds its suspended guest.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_call_free(call: u64) {
    // SAFETY: the ABI contract.
    unsafe { freed::<Call>(call) }
}

/// Test hook: proves `catch_unwind` holds at this boundary.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vwh_test_panic(out_buf: &mut u64) -> i32 {
    export(out_buf, || panic!("vwh_test_panic"))
}

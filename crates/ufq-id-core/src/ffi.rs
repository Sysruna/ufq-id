use std::ffi::CString;
use std::os::raw::c_char;
use std::slice;

use crate::ratchet::derive_step;

/// C ABI helper: derives `ufq1_...` identifier and writes 32-byte `next_seed_out`.
/// Caller must free returned C string via `ufq_free_string`.
///
/// # Safety
/// `seed_ptr` and `next_seed_out` must point to valid 32-byte buffers.
#[no_mangle]
pub unsafe extern "C" fn ufq_derive_step_c(
    seed_ptr: *const u8,
    time_bucket_tb: u64,
    counter_n: u64,
    next_seed_out: *mut u8,
) -> *mut c_char {
    if seed_ptr.is_null() || next_seed_out.is_null() {
        return std::ptr::null_mut();
    }
    let seed_slice = slice::from_raw_parts(seed_ptr, 32);
    let mut seed = [0u8; 32];
    seed.copy_from_slice(seed_slice);

    let (id_n, next_seed) = derive_step(&seed, time_bucket_tb, counter_n);
    let out_slice = slice::from_raw_parts_mut(next_seed_out, 32);
    out_slice.copy_from_slice(next_seed.as_bytes());

    match CString::new(id_n) {
        Ok(cs) => cs.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Frees a string allocated by `ufq_derive_step_c`.
///
/// # Safety
/// `ptr` must have been returned by `ufq_derive_step_c`.
#[no_mangle]
pub unsafe extern "C" fn ufq_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

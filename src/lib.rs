//! Somnium's Blizzard MPQ reader as a WebAssembly module (ABI v4): the reader `mpq`, formats 1 to 4, and the decoder
//! `mpq`, one compressed piece of an MPQ file (its compression byte, then zlib or bzip2). A translation of the client's
//! `Unpackers/Mpq/*.cs`. Its only import is `dp_host.read`, the container being listed.

mod host;
mod inflate_walk;
mod lines;
mod mpq;
mod zlib;

use std::alloc::{alloc, dealloc, Layout};
use std::cell::UnsafeCell;

const ABI_VERSION: u32 = 4;
const DESCRIPTION: &[u8] = br#"{"readers":["mpq"],"decoders":["mpq"],"layered":["mpq"]}"#;
const ALIGN: usize = 16;

const CORRUPT: i64 = -1;
const UNSUPPORTED: i64 = -2;

struct State(UnsafeCell<Vec<u8>>);

// The module is single-threaded: one instance, one call at a time.
unsafe impl Sync for State {}

static LISTING: State = State(UnsafeCell::new(Vec::new()));

#[no_mangle]
pub extern "C" fn dp_abi() -> u32 {
    ABI_VERSION
}

#[no_mangle]
pub extern "C" fn dp_alloc(len: u32) -> u32 {
    if len == 0 {
        return 0;
    }
    match Layout::from_size_align(len as usize, ALIGN) {
        Ok(layout) => unsafe { alloc(layout) as usize as u32 },
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn dp_free(ptr: u32, len: u32) {
    if ptr == 0 || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len as usize, ALIGN) {
        unsafe { dealloc(ptr as usize as *mut u8, layout) }
    }
}

#[no_mangle]
pub extern "C" fn dp_decode(name_ptr: u32, name_len: u32, in_ptr: u32, in_len: u32, out_ptr: u32, out_len: u32) -> i64 {
    if (name_ptr == 0 && name_len != 0) || (in_ptr == 0 && in_len != 0) || (out_ptr == 0 && out_len != 0) || out_len > i32::MAX as u32 {
        return host::BAD_ARGUMENTS;
    }
    let name: &[u8] = if name_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(name_ptr as usize as *const u8, name_len as usize) } };
    let input: &[u8] = if in_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(in_ptr as usize as *const u8, in_len as usize) } };
    let output: &mut [u8] = if out_len == 0 { &mut [] } else { unsafe { std::slice::from_raw_parts_mut(out_ptr as usize as *mut u8, out_len as usize) } };
    if name != b"mpq" {
        output.fill(0);
        return UNSUPPORTED;
    }
    match mpq::file_bytes::decompress(input, output) {
        Ok(()) => out_len as i64,
        Err(problem) => {
            output.fill(0);
            if problem.starts_with(mpq::unpack::OTHER_CODEC) {
                UNSUPPORTED
            } else {
                CORRUPT
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn dp_list(container_len: i64) -> i64 {
    let listing = unsafe { &mut *LISTING.0.get() };
    *listing = Vec::new();
    if container_len < 0 {
        return host::BAD_ARGUMENTS;
    }
    match lines::list_mpq(&host::Container::new(container_len)) {
        Ok(made) => {
            *listing = made;
            listing.len() as i64
        }
        Err(refused) => refused.0,
    }
}

#[no_mangle]
pub extern "C" fn dp_output() -> u32 {
    unsafe { (*LISTING.0.get()).as_ptr() as usize as u32 }
}

/// What this module answers, in its own words, at dp_output until the next dp_list or dp_describe.
#[no_mangle]
pub extern "C" fn dp_describe() -> i64 {
    let listing = unsafe { &mut *LISTING.0.get() };
    *listing = DESCRIPTION.to_vec();
    listing.len() as i64
}

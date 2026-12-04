//! Somnium's Blizzard MPQ reader as a WebAssembly module (ABI v4): the reader `mpq`, formats 1 to 4, and the decoder
//! `mpq`, one compressed piece of an MPQ file (its compression byte, then zlib or bzip2), and the decoder `mpq-encrypted`,
//! one block of an encrypted file, decrypted with the entry's param (the file's key) plus the block's index before it is
//! decoded as `mpq` decodes, or, for a file in one piece over 64 MiB, streamed as a solid. A translation of the client's `Unpackers/Mpq/*.cs`. Its only import is `dp_host.read`, the
//! container being listed.

mod host;
mod inflate_walk;
mod lines;
mod mpq;
mod stream;
mod zlib;

use std::alloc::{alloc, dealloc, Layout};
use std::cell::UnsafeCell;

const ABI_VERSION: u32 = 4;
const DESCRIPTION: &[u8] = br#"{"readers":["mpq"],"decoders":["mpq","mpq-encrypted"],"layered":["mpq"]}"#;
const ALIGN: usize = 16;

const CORRUPT: i64 = -1;
const UNSUPPORTED: i64 = -2;
const MOST_KEY: i64 = u32::MAX as i64;

struct State(UnsafeCell<Vec<u8>>);

// The module is single-threaded: one instance, one call at a time.
unsafe impl Sync for State {}

static LISTING: State = State(UnsafeCell::new(Vec::new()));

struct Streaming(UnsafeCell<Option<stream::Stream>>);

// As LISTING: one instance, one call at a time.
unsafe impl Sync for Streaming {}

static STREAM: Streaming = Streaming(UnsafeCell::new(None));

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

/// Without a param only `mpq` decodes: an encrypted block has no key here, so `mpq-encrypted` is refused, never misread.
#[no_mangle]
pub extern "C" fn dp_decode(name_ptr: u32, name_len: u32, in_ptr: u32, in_len: u32, out_ptr: u32, out_len: u32) -> i64 {
    decode(name_ptr, name_len, in_ptr, in_len, out_ptr, out_len, None)
}

/// An entry's block with its param: for `mpq-encrypted` the file's key, the block decrypted with the key plus `block`.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn dp_decode_with(name_ptr: u32, name_len: u32, in_ptr: u32, in_len: u32, out_ptr: u32, out_len: u32, param: i64, block: i64) -> i64 {
    if !(0..=MOST_KEY).contains(&param) || !(0..=MOST_KEY).contains(&block) {
        return decode(name_ptr, name_len, in_ptr, in_len, out_ptr, out_len, Some(Err(())));
    }
    let key = (param as u32).wrapping_add(block as u32);
    decode(name_ptr, name_len, in_ptr, in_len, out_ptr, out_len, Some(Ok(key)))
}

fn decode(name_ptr: u32, name_len: u32, in_ptr: u32, in_len: u32, out_ptr: u32, out_len: u32, key: Option<Result<u32, ()>>) -> i64 {
    if (name_ptr == 0 && name_len != 0) || (in_ptr == 0 && in_len != 0) || (out_ptr == 0 && out_len != 0) || out_len > i32::MAX as u32 {
        return host::BAD_ARGUMENTS;
    }
    let name: &[u8] = if name_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(name_ptr as usize as *const u8, name_len as usize) } };
    let input: &[u8] = if in_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(in_ptr as usize as *const u8, in_len as usize) } };
    let output: &mut [u8] = if out_len == 0 { &mut [] } else { unsafe { std::slice::from_raw_parts_mut(out_ptr as usize as *mut u8, out_len as usize) } };
    let decoded = match (name, key) {
        (_, Some(Err(()))) => Err(host::BAD_ARGUMENTS),
        (b"mpq", _) => mpq::file_bytes::decompress(input, output).map_err(|problem| answer(&problem)),
        (b"mpq-encrypted", Some(Ok(key))) => mpq::file_bytes::keyed(input, key, output).map_err(|problem| problem.map_or(host::TOO_LARGE, |p| answer(&p))),
        _ => Err(UNSUPPORTED),
    };
    match decoded {
        Ok(()) => out_len as i64,
        Err(refused) => {
            output.fill(0);
            refused
        }
    }
}

fn answer(problem: &str) -> i64 {
    if problem.starts_with(mpq::unpack::OTHER_CODEC) {
        UNSUPPORTED
    } else {
        CORRUPT
    }
}

/// A solid of `mpq-encrypted`: its param is the file's key; it decodes to `size` bytes, which arrive as they lie.
#[no_mangle]
pub extern "C" fn dp_stream_begin(name_ptr: u32, name_len: u32, size: i64, param: i64) -> i64 {
    let state = unsafe { &mut *STREAM.0.get() };
    *state = None;
    if name_ptr == 0 && name_len != 0 {
        return host::BAD_ARGUMENTS;
    }
    let name: &[u8] = if name_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(name_ptr as usize as *const u8, name_len as usize) } };
    if name != b"mpq-encrypted" {
        return UNSUPPORTED;
    }
    if !(0..=MOST_KEY).contains(&param) || size < 0 {
        return host::BAD_ARGUMENTS;
    }
    if size > i32::MAX as i64 {
        return host::TOO_LARGE;
    }
    *state = Some(stream::Stream::new(param as u32, size as u64));
    0
}

#[no_mangle]
pub extern "C" fn dp_stream_next(in_ptr: u32, in_len: u32, out_ptr: u32, out_cap: u32) -> i64 {
    let state = unsafe { &mut *STREAM.0.get() };
    let stream = match state.as_mut() {
        Some(stream) => stream,
        None => return host::BAD_ARGUMENTS,
    };
    if (in_ptr == 0 && in_len != 0) || (out_ptr == 0 && out_cap != 0) || out_cap > i32::MAX as u32 {
        *state = None;
        return host::BAD_ARGUMENTS;
    }
    let input: &[u8] = if in_len == 0 { &[] } else { unsafe { std::slice::from_raw_parts(in_ptr as usize as *const u8, in_len as usize) } };
    let output: &mut [u8] = if out_cap == 0 { &mut [] } else { unsafe { std::slice::from_raw_parts_mut(out_ptr as usize as *mut u8, out_cap as usize) } };
    match stream.next(input, output) {
        Ok(n) => n as i64,
        Err(refused) => {
            *state = None;
            refused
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

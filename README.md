# Dreamport module: Blizzard .mpq

A fork of [SomniumSpace/dreamport](https://github.com/SomniumSpace/dreamport) that offers the reader `mpq` (every
file a Blizzard MPQ archive, formats 1 to 4, names in its own `(listfile)`, and where its bytes lie), the decoder
`mpq` (one compressed piece of an MPQ file: its compression byte, then zlib or bzip2) and the decoder `mpq-encrypted`
(one block of an encrypted file, decrypted with its key, then kept or decoded as `mpq` decodes). It is a Rust
translation of Somnium's C# reader (`Unpackers/Mpq`) and of the contract's zlib, checked file by file and byte by
byte against them. It is not Blizzard's code.

## This fork's reader and decoders

`src/lib.rs` exports the ABI and `src/lines.rs` writes the listing; `src/mpq/` holds one Rust file per file of the
C# reader (the header, the hash and block tables, the cipher, the listfile, the size checks, locating a file, and
bzip2), and `src/zlib.rs` and `src/inflate_walk.rs` translate the contract's `DreamportZlib` and
`DreamportInflateWalk`. The archive is read only through `src/host.rs`, the one import.

**What it lists.** The archive line proves the hash, block and hi-block tables (`indexAt`, `indexLength`) and has no
mount (`""`). Each file the `(listfile)` names is listed once, in the listfile's order, with `/` for the archive's
`\`, one character per byte. A name in two locales is the neutral one. A file that does not exist, a patch file and
an imploded file are left out, as the C# reader leaves them out.

- A file kept as it lies, or of no bytes, is one range: `method` 0, `decoder` `stored`, exactly as the C# reader.
- A file in one compressed piece is one block of the decoder `mpq` (`blockSize` its size, `blocks` its stored length);
  kept whole when its stored length is its size, then `stored`.
- A file in sectors is its sectors, read from its offset table: `offset` where the first sector starts, `blockSize`
  the archive's sector size, `blocks` each sector's length, and `storedBlocks` the sectors kept as they lie. When every
  sector is kept, the file is one `stored` range. `method` is the file's flags, as the C# reader writes them.
- An encrypted file names `mpq-encrypted` for every block, compressed or not, and carries its key as `"param"`: the
  key of its name, turned by where it lies and its size when the archive says so (the C# reader's `MpqCrypt.KeyOf`).
  A file in sectors lists them from its offset table, which the module decrypts while listing (the key less one); a
  file kept in sectors is each sector as it lies; a file in one piece is block 0. No block is `stored`, since each
  must be decrypted.
- An encrypted file in one piece over 64 MiB, more than one block a host decodes at once, is a solid of its own: the
  archive line's `solids` names its stored bytes, `mpq-encrypted`, its size and its key as `param`, and its entry is
  `{"path":"...","solid":k,"at":0,"size":n}`. Hosts read solids in extract mode only. Such a piece is only decrypted,
  never decompressed: the C# reader decodes no compressed piece over 64 MiB, so it is a piece kept as it lies, even when
  its flags say compressed.
- A delete marker is `{"path":"...","deleted":true}`: it removes that file from the archives before this one.
- A file whose sizes or place the C# reader refuses, or whose offset table does not lie inside it in order, is a
  problem line with the C# reader's sentence, among them a compressed piece over 64 MiB. Which files a world takes, the
  order between archives and the limits stay in the host.

**The decoder `mpq`.** It takes a sector or a one-piece file whole, its first byte naming the compression: `0x02` zlib
(with or without its Adler-32, as the contract's `DreamportZlib` reads it) and `0x10` bzip2 (one stream, randomised
blocks refused). Any other compression byte (Huffman, ADPCM, sparse, LZMA, PKWARE, or a mix) is refused as not
supported (-2), as the C# reader refuses it; anything that does not decode to exactly its size is refused (-1).

**The decoder `mpq-encrypted`.** Only through `dp_decode_with(name, in, out, param, block)`: block `block` is
decrypted with the key `param + block` (32 bits, wrapping), as MPQ encrypts sector `block` of a file; then, when it is
as long as it decodes to, it is kept, otherwise it is decoded as `mpq` decodes. A `param` or `block` outside 0 to
2^32 - 1 is refused (-5). Plain `dp_decode` refuses `mpq-encrypted` (-2), so a host that does not know `param` never
reads an encrypted file's bytes wrongly; it refuses the entry instead. As a solid, through `dp_stream_begin(name,
size, param)` and `dp_stream_next`: the bytes are decrypted as they arrive, the module holding the cipher, up to three
bytes of a word not yet whole and what one call could not give back, never the whole file. More input than `size` is
refused (-1); any name but `mpq-encrypted` (-2).

**Refusals.** `dp_list` refuses a whole archive with -2 when it is something this reader does not open: another
format (5 and later), sectors over 16 MiB, no hash and block tables (HET and BET only), tables over 4,194,304
entries, or a `(listfile)` over 64 MiB or compressed in a way it does not decode. It refuses with -1 for the rest: no
MPQ header, a short header, tables outside the archive, a hash entry pointing past the block table, a `(listfile)`
that cannot be read. Tables more than 64 MiB apart are listed, each table read on its own. The C# reader proves no region
over 64 MiB (it refuses such an archive in index mode), so the archive line then proves the block table, with the
hi-block table when both fit in 64 MiB; otherwise it proves every table, as the C# reader does.

Measured 2026-12-04 in Wasmtime 48 from .NET 10 against the C# reader (`prototypes/ModuleOracles/Mpq`): the 92
archives the C# suite writes or checks, each refusal it checks, an archive whose tables lie 65 MiB apart, one with two
encrypted pieces of 65 MiB, and 1,000 damaged copies give the same refusals, archive lines, paths, problem lines and
delete markers, and each encrypted file's param is the C# reader's key; every file C# extracts, 767 of them encrypted
(2 as solids), reads back through the host to the same bytes, with no gaps. The decoders answer as the C# reader's on
3,223 pieces and 1,946 encrypted blocks, valid and damaged, and the stream on 200 streams fed in pieces of 1 to 9,000
bytes.

### Several archives

The module describes `mpq` as `layered`: when a source finds several archives, the later one by name replaces the
earlier one's files, a file keeps the spelling it was first seen with, and a later archive's delete marker removes
the file from the earlier ones. On 305 folders of two to four archives (encrypted files, delete markers, names in
other cases), a host applying `layered` and `deleted` as ABI v4 says writes the same files, path and bytes, as the C#
reader. A host older than `deleted` refuses such a listing.

## From the base module

A **module** is code a Somnium world can ask the client to use when it reads a game's files. It is
a WebAssembly module that offers **decoders** (bytes in, bytes out), **readers** (it lists the entries of
one container, such as an Unreal `.pak`), or both, in one `.wasm` with one SHA-256 and one consent. The
client runs it **isolated**: it cannot open files, use the network or see anything of the player's machine.
A reader can read the one container it is listing, through the host, and nothing else.

This repository is the base. **To make a module, fork it**, put your code in `src/`, say what it offers in
`dp_describe` and `module.json`, and push a tag of your own name (`v1-lz4`, ...). The release workflow builds
`module.wasm` and publishes it with its SHA-256.

**Somnium keeps no list of formats.** A module answers the names its author chooses, `oodle`, `bsa` or a format
Somnium has never heard of, and a world can use it without Somnium updating anything. A world's pattern names a
module by **its repository, its release tag and the SHA-256 of `module.wasm`**, on each source that uses it:

```
module=Owner/repo@tag#sha256
```

The client asks the player before downloading it, keeps one copy per SHA-256, and refuses a file whose hash
differs. A module you change gets a new tag and a new hash; patterns that name the old one keep working.

## The ABI (version 4)

`module.json`:

```json
{ "abi": 4, "decoders": ["oodle"], "readers": ["unrealpak"] }
```

`decoders` and `readers` are the names the module answers, any you choose: lowercase letters, digits and inner
hyphens, at most 32 characters. A source's `reader` in a pattern is one of them (or one Somnium ships), and each
entry a reader lists names its decoder. `module.json` is for people and for the module search; the client trusts
only what the module itself says in `dp_describe`, since the hash covers the `.wasm` and not `module.json`, so keep
the two the same. The host runs only version 4: `dp_abi` must answer 4.

### Exports

| Export | Signature | Meaning |
|---|---|---|
| `memory` | memory | the module's memory |
| `dp_abi` | `() -> i32` | 4 |
| `dp_describe` | `() -> i64` | writes `{"readers":[...],"decoders":[...]}` (UTF-8 JSON, at most 64 KiB) at `dp_output()` and returns its length |
| `dp_alloc` | `(len: u32) -> u32` | a block of `len` bytes in the module's memory, 16-byte aligned; 0 when it cannot |
| `dp_free` | `(ptr: u32, len: u32)` | gives back a block from `dp_alloc`, with the same `len` |
| `dp_decode` | `(name_ptr: u32, name_len: u32, in_ptr: u32, in_len: u32, out_ptr: u32, out_len: u32) -> i64` | decodes `in_len` bytes into exactly `out_len` bytes with the decoder named (UTF-8, one of `decoders`); returns `out_len`, or a negative refusal |
| `dp_list` | `(container_len: i64) -> i64` | lists the one container the host has open; returns the listing's length in bytes, or a negative refusal |
| `dp_output` | `() -> i32` | where the bytes of the last `dp_describe` or `dp_list` lie; valid until the next of either |

`dp_decode`'s input and output blocks must not overlap, and a refused call must leave zeros in the output.
Refusals are negative: -1 corrupt, -2 not supported (a decoder name it does not offer, encrypted, unknown
version, unknown codec), -3 too large, -5 bad arguments. The client gives each call a time limit and caps the module's memory; a module that
traps or runs out of time is treated as a refusal.

### The one import, for readers only

```
(import "dp_host" "read" (func (param i64 i32 i32) (result i32)))   ;; read(offset, dst_ptr, len) -> bytes read or negative
```

- It reads from **the container being listed, and nothing else**: there is no handle, no path and no file
  name, so a module cannot even name another file.
- The host refuses (-5) any read outside `[0, container_len)`, any `len` over 16 MiB, and more than 1 GiB in
  total per `dp_list`. Outside a `dp_list` call it always returns -5.
- A module importing anything else, or importing `dp_host.read` without declaring a reader, is refused before
  it runs. A module used only as a decoder gets an import that always returns -5.

`src/host.rs` wraps it safely: `Container::read` fills a buffer in reads of at most 16 MiB, and
`Container::at` returns `None` for bytes outside the container without asking the host. A module that never
calls it imports nothing.

### The listing (UTF-8 JSON Lines)

The first line describes the container; `indexAt` and `indexLength` are the region the host hashes to tell
one game build from another:

```json
{"archive":{"indexAt":123,"indexLength":456,"mount":"../../../"}}
```

Then one line per entry, **every entry, in the container's own order** (selection stays in the host). The
path is the container's own, before any mount strip; `decoder` is `stored`, `zlib`, `oodle`, ...:

```json
{"path":"Engine/Content/x.uasset","offset":1,"length":2,"method":1,"size":3,"decoder":"oodle","blockSize":65536,"blocks":[100,200]}
```

An entry the reader can name but not locate is `{"path":"...","problem":"..."}`; the host refuses the
container only if the pattern selects that entry.

## Making a module, step by step

1. **Fork this repository** on GitHub. An account (or organisation) can hold one fork of it, so a second module
   of yours needs another owner.
2. **Write your code** in `src/`: `decode` for a decoder, `dp_list` with `host::Container` for a reader. Keep
   `rust-toolchain.toml` as it is, so everyone builds with the same compiler.
3. **Say what it offers**, the same in `dp_describe` (in `src/lib.rs`) and in `module.json`: the readers and decoders
   it answers, by names you choose. A reader can be a format Somnium has never heard of; a world names it as its
   source's `reader`.
4. **Push a tag with your own name**, such as `v1-lz4`, never a bare `v1`. A fork inherits the base's tags, so `v1`
   already exists in your fork and pushing it again builds nothing.
5. **Take the SHA-256 from the release**, from `module.wasm.sha256` beside `module.wasm`, not from your own build.
   GitHub builds on Linux; a build on Windows differs by a few bytes of file paths inside panic messages, so its
   hash is not the one players download. Test the released file, not your local one.
6. **Add the module topic** named in Somnium's creator guide to your repository (About, the gear, Topics), so
   Somnium's module search finds it. GitHub does not copy topics to forks or to repositories made from a template.
7. **Name it in a pattern** with that tag and that hash: `module=<you>/<repo>@<tag>#<sha256>`. A source may name
   several modules (for example a `bsa` reader from one and an `lz4` decoder from another); two different modules of
   one pattern may not answer the same name.

**You are responsible for your module.** Somnium does not write, review or host modules: it only runs, isolated,
the exact file a pattern names by its hash.

## Build

```bash
rustup target add wasm32-unknown-unknown
cargo build --release --target wasm32-unknown-unknown
```

The result is `target/wasm32-unknown-unknown/release/dream_module.wasm`. Use no crate that needs an
import (no `wasm-bindgen`, no WASI).

## License

MIT with the Commons Clause (see `LICENSE`): you may use, copy, modify and share this module and your fork of it,
but you may not sell it, or sell a product or service whose value comes mainly from it. A world that uses a module
is not selling the module.

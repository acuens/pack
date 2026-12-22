# Acuens / pack

[中文](README_CN.md)

Compression, archives, hashes and content-defined chunking in pure C99, from scratch: no zlib, no
libzstd, no libarchive, no third-party code, not even libm. One static library (`libacuens_pack.a`),
one header (`include/acuens_pack.h`, which includes only `<stddef.h>` and `<stdint.h>`), one CLI
(`acuens-pack`, about 165 KB), and the same sources as a wasm32 module of about 95 KB that imports
nothing: a web page can open, unpack and make archives without uploading them.

* **Deflate, zlib, gzip** (RFC 1951, 1950, 1952): levels 0 to 9 with hash chains, lazy matching and
  dynamic Huffman codes, as small as zlib's; strict decoding (over- and under-subscribed codes,
  distances before the start, every checksum and length), concatenated gzip members.
* **PNG and TIFF predictors** (2, 10 to 15) for PNG images and PDF `/FlateDecode`: 1 to 16 bits.
* **Zstandard** (RFC 8878), complete both ways: Huffman and FSE entropy coding, repeat offsets,
  long windows, checksums, skippable frames, several frames, raw and trained dictionaries (`zstd -D`).
  Files of `zstd -1` to `--ultra -22` decode; every file written here passes `zstd -t`.
* **ZIP and ZIP64**: Store, Deflate and Zstandard (method 93), entries over 4 GiB and more than
  65,535 of them, data descriptors, UTF-8 names (the Unicode path field and CP437 too).
* **TAR**: ustar, PAX and GNU headers, names of any length, files over 8 GiB; `.tar.gz` and
  `.tar.zst` in one pass, without a temporary file.
* **Safe on hostile input**: `max_out`, `max_window`, per-entry and total limits against bombs; no
  entry leaves the target directory (`..`, absolute paths, drive letters, NUL bytes, links, Windows
  device names); output files appear only when complete. Sizes are checked before they are
  multiplied or added, on 32-bit targets as well.
* **Hashes**: BLAKE3 (hash, keyed, derive_key, any output length), XXH64, CRC-32, CRC-32C, Adler-32.
* **FastCDC** chunking: after an insertion the boundaries fall back into step, so more than 90 % of
  the chunks of a changed file are known already. No allocation.
* **Reproducible**: `--deterministic` archives and all compressed output are the same bytes from
  every compiler and system.

## Install

Take the file for your system from the [releases](https://github.com/acuens/pack/releases), check it
against `SHA256SUMS.txt`, and run it. Nothing to install: Windows needs KERNEL32 and the UCRT, Linux
glibc 2.34 or newer, macOS 12 or newer on Apple silicon.

## Use

```sh
acuens-pack compress data.csv -o data.csv.zst -l 6
acuens-pack decompress data.csv.zst -o data.csv --max-out 1000000000
acuens-pack create -o site.tar.zst --deterministic public/
acuens-pack create -o photos.zip --method zstd -l 9 photos/
acuens-pack list photos.zip
acuens-pack extract site.tar.zst -C out/ public/index.html
acuens-pack hash disk.img
acuens-pack chunk disk.img --avg 65536 --max 262144 --json
acuens-pack --selftest
acuens-pack --bench
```

Every command but `--help` and `--version` takes `--json` anywhere (`"schema": "acuens-pack/1"`, one
object on one line, errors too); exit status 0 success, 1 error, 2 bad arguments. Options, fields and
the C API in practice: [`skills/acuens-pack/SKILL.md`](skills/acuens-pack/SKILL.md); the inside:
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## In C

```c
#include "acuens_pack.h"

uint8_t *z, *back;
size_t zn, n;
if (apack_zstd_compress(data, size, 3, 1, NULL, &z, &zn) != APACK_OK) return -1;
int rc = apack_zstd_decompress(z, zn, NULL, 0, 100 << 20, &back, &n); /* at most 100 MiB */
if (rc < 0) puts(apack_strerror(rc));                                 /* back is NULL then */
apack_free(z);
apack_free(back);
```

Archives read and write through `apack_io`, three members: `read_at`, `write` and `size`. Files on
disk (`apack_file_open`), memory (`apack_io_memory`, `apack_io_buffer`) or a callback of your own:

```c
apack_file *f;
apack_zip *zip;
apack_entry e;
if (!apack_file_open(&f, "photos.zip") && !apack_zip_open(&zip, apack_file_io(f), NULL)) {
    for (size_t i = 0; i < apack_zip_count(zip); i++)
        if (!apack_zip_entry(zip, i, &e) && !e.unsafe) apack_zip_extract_to(zip, i, "out");
    apack_zip_close(zip);
}
apack_file_close(f);
```

Link `libacuens_pack.a`; it needs the C library and nothing else.

## In a web page

`./build.sh wasm` makes `build/acuens_pack.wasm`. It has no import: instantiate it with `{}`, take
buffers from `apack_alloc`, copy bytes in, call, copy the result out. A reader over a `File` or an
OPFS handle goes into the exported function table. [`test/wasm_host.mjs`](test/wasm_host.mjs) does
all of it in 200 lines.

## Speed and size

One core of a desktop CPU, `acuens-pack --bench`: BLAKE3 900 MB/s, Inflate 720, Deflate level 6 49,
Zstandard decoding 1,050 and level 3 190, FastCDC 2,900 MB/s. The code is plain C99: no SIMD, no
threads, no assembly.

## Build and check

`./build.sh` builds, tests, benchmarks and audits. The tests: known answers, files made by the
reference tools, bombs, every allocation and every disk write failing in turn, mutation fuzzing,
sanitizers, the CLI contract, GCC against Clang byte for byte, and 1,900 comparisons with Python,
zstd, gzip, tar, bsdtar, zip and unzip where they are installed. The audit: size, imports, symbols,
sources, workflows, privacy, ARM64, wasm32. GCC or Clang on Linux, macOS or Windows (MSYS2
MinGW-w64). MIT License.

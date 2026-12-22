---
name: acuens-pack
description: Compress, decompress, list, extract and create archives (zstd, gzip, zlib, raw Deflate, ZIP / ZIP64, TAR, tar.gz, tar.zst), hash files (BLAKE3, CRC-32, CRC-32C, Adler-32, XXH64) and cut them into content-defined chunks with the single-file CLI acuens-pack, its C library or its WebAssembly module. Use for packing or unpacking files, safe extraction of untrusted archives, reproducible archives, checksums and deduplication.
---

# acuens-pack

One program, no dependency, no network, no configuration. Every command reads files and answers on
stdout. Always pass `--json`: one object on one line, errors too, stderr empty.

## Commands

```sh
acuens-pack compress INPUT -o OUT [-f auto|zstd|gzip|zlib|deflate] [-l 0..9] [--dict DICT]
                     [--no-checksum] [--deterministic]
acuens-pack decompress INPUT -o OUT [-f auto|zstd|gzip|zlib|deflate] [--dict DICT] [--max-out BYTES]
acuens-pack list ARCHIVE [-f auto|zip|tar|tar.gz|tar.zst]
acuens-pack extract ARCHIVE -C DIR [-f FORMAT] [--max-out BYTES] [--max-total BYTES] [MEMBER ...]
acuens-pack create -o ARCHIVE [-f FORMAT] [-l 0..9] [--method store|deflate|zstd] [--deterministic] PATH ...
acuens-pack hash INPUT [-a blake3|crc32|crc32c|adler32|xxh64] [--xof N]
acuens-pack chunk INPUT [--min N] [--avg N] [--max N]
acuens-pack --selftest | --bench | --version | --help
```

## Rules that save a second try

- **Exit codes**: 0 done; 1 a file, its data, a checksum, a limit or an unsafe path; 2 the command
  line (unknown or repeated option, bad number, missing value). Fix the command on 2, not the file.
- **`-f auto`**: `compress` goes by OUT's extension (`.zst .zstd .gz .zz .zlib .deflate`), else zstd;
  `create` by `.zip .tar .tar.gz .tgz .tar.zst .tzst`, else exit code 2: pass `-f`. Reading goes by the
  data; raw Deflate has no magic number and needs `-f deflate` or the extension `.deflate`.
- **Levels**: 3 for Zstandard, 6 for Deflate when `-l` is missing; 0 stores. `--method` is for ZIP only
  (default deflate); `--dict` and `--no-checksum` for zstd only.
- **`-o` is required**, never `-` for stdout. OUT is replaced only by a complete file; on an error the
  old file is still there. OUT may be INPUT.
- **Paths starting with `-`** go behind `--`. After it everything is a path, `--json` too.
- **`extract`** needs `-C DIR` (made when missing). MEMBER is an exact name as `list` shows it, or a
  folder. Existing files are replaced. One unsafe name in a ZIP stops it before anything is written; a
  TAR is read once, front to back: entries before the unsafe one are out already.
- **Limits**: `--max-out` is per output or entry (default 16 GiB), `--max-total` per archive (64 GiB;
  of a TAR its headers count too). Set both for archives from strangers.
- **Links**: symbolic links that leave DIR are refused, and hard links to anything but a file in DIR.
  On Windows symbolic links are not made; `skipped` counts them.
- **`create`** stores names relative to what you pass: `create -o a.zip src` holds `src/...`,
  `cd src && create -o ../a.zip .` holds the content. Sorted by name, duplicates once, the archive itself left out.
- **`--deterministic`**: no times, owners or odd permissions, and the same bytes on every system.
- Not supported (exit code 1, "not supported"): encrypted or split ZIPs, methods other than 0, 8, 93,
  sparse TAR files, zlib preset dictionaries.

## JSON

Every object starts with `"schema":"acuens-pack/1","version","command","ok"`; `"ok":false` comes with
`"error"`. Sizes are bytes, times seconds since 1970 (UTC), `mode` is a decimal number (420 is 0644).

| Command | Fields |
| --- | --- |
| `compress` | `input output format level input_bytes output_bytes` |
| `decompress` | `input output format input_bytes output_bytes` |
| `list` | `archive format entries[] count total_bytes`; an entry: `name type size mtime mode unsafe`, in a ZIP `packed method crc32`, of a link `link` |
| `extract` | `archive format directory files directories links skipped bytes` |
| `create` | `archive format files directories links skipped bytes archive_bytes` |
| `hash` | `input algorithm hash bytes` |
| `chunk` | `input chunks[] count bytes min avg max`; a chunk: `offset length blake3` |
| `--selftest` | `tests[]` |
| `--bench` | `results[]` (`name mb_per_s gate`), `gates_met` |

`type` is `file`, `dir`, `symlink`, `hardlink` or `other`; `unsafe` marks what `extract` refuses.

## Recipes

```sh
# look before unpacking something from a stranger, then unpack it with limits
acuens-pack list upload.zip --json
acuens-pack extract upload.zip -C work/ --max-out 100000000 --max-total 1000000000 --json
# the same release archive from every machine
acuens-pack create -o app-1.0.tar.gz --deterministic -l 9 app-1.0 --json
# what changed between two versions: chunks of the new one whose blake3 the old one has not
acuens-pack chunk old.img --json > old.json; acuens-pack chunk new.img --json > new.json
# many small similar files: a dictionary from `zstd --train`, or any sample file
acuens-pack compress row.json -o row.zst --dict rows.dict --json
```

## C library

`#include "acuens_pack.h"`, link `libacuens_pack.a`. The header documents every function.

- 0 is success, negative an error (`apack_strerror`), `APACK_END` (1) the end of a stream or archive.
- One call: `apack_deflate / apack_inflate`, `apack_zstd_compress / apack_zstd_decompress`; free the
  output with `apack_free`. Pass `max_out` (0: 1 GiB). A known size: the `_into` variants.
- Streams: `*_new`, `*_run` until `APACK_END` (repeat `finish = 1` with the last input), `*_free`.
- Archives: fill an `apack_io` with `apack_file_io(f)`, `apack_io_memory`, `apack_io_buffer` or your
  callbacks. ZIP by index (`apack_zip_read`), TAR in order (`apack_tar_next`, `apack_tar_read`).
- Files made with `apack_file_create` exist only after `apack_file_commit`; call `apack_file_close` always.
- One object, one thread at a time; no global state.

## WebAssembly

`acuens_pack.wasm` has no import and exports `memory`, the function table and every function but
those for files on disk. 64-bit parameters are BigInt; `size_t` and pointers are 32-bit numbers.
Read `memory.buffer` again after every call: it moves when memory grows. `test/wasm_host.mjs` is a
complete example, with a `read_at` callback in the table.

# Architecture

About 8,000 lines of C99 in eleven files, one public header, no dependency. The hashes and FastCDC
use nothing else; the codecs use the hashes; the archives use the codecs; memory and files come from
`apk_os.c`.

| File | What it holds |
| --- | --- |
| `src/apk_internal.h` | shared helpers: little-endian access, bit counting, the codec union |
| `src/apk_util.c` | allocation (counted and made to fail in test builds), path checks, UTF-8, dates, memory I/O, sorting, one call for either codec |
| `src/apk_hash.c` | CRC-32, CRC-32C, Adler-32, XXH64, BLAKE3 |
| `src/apk_cdc.c` | FastCDC |
| `src/apk_deflate.c` | Deflate, zlib, gzip, predictors |
| `src/apk_zstd.c` | Zstandard, dictionaries |
| `src/apk_zip.c`, `src/apk_tar.c` | archives over `apack_io` |
| `src/apk_self.c` | the self-test, part of the library |
| `src/apk_os.c` | files, directories, extraction below a directory; the only one with system headers |
| `src/apk_wasm.c` | instead of `apk_os.c` for wasm32: `memcpy` and friends, an allocator |
| `src/apk_cli.c` | the program |

## Two ways through each codec, one implementation

The one-call functions and the streams share their decoders and encoders. A decoder always writes to
a linear buffer that holds its own history: for one call that is the output itself, which grows
geometrically up to `max_out`; for a stream it is a window that slides. So matches are plain copies
with no wrap-around, and the output limit is checked in one place.

Streams give the same bytes however input and output are cut. The Deflate decoder takes a symbol only
when all of its bits are there. The Zstandard decoder collects one block, then decodes it whole. The
encoders start only when enough input lies ahead (258 bytes for Deflate, a block of 128 KiB for
Zstandard) or the input has ended. The tests run each stream one byte at a time and compare.

## Deflate

Decoding: tables of 11 and 9 bits with second-level tables, a 64-bit bit buffer, a fast loop while
input and output have room and a careful one near the ends. Code lengths must form a complete code;
the exceptions zlib allows (one distance code) are allowed, nothing else. Accepting and refusing was
compared with zlib over millions of mutated streams.

Encoding: hash chains over a 32 KiB window; levels 1 to 3 take the first good match, 4 to 9 look one
byte further before they decide. Each block is costed three ways (dynamic, fixed, stored) and
written the cheapest. Code lengths come from a Huffman tree limited to 15 bits.

## Zstandard

Decoding follows RFC 8878 to the letter: every FSE table must add up, every bit stream must end
exactly at its first bit, repeat codes and treeless literals need a table to repeat, offsets must lie
in the window or the dictionary, frame sizes and checksums must match. That is
stricter than the reference decoder, which on damaged data lets three things pass: four-stream
literals that do not end exactly (its fast path does not look), a last block of no bytes in a frame
that promised more, and a compressed block of size 0. In millions of mutated frames nothing was
accepted here that libzstd refuses, and what both accept decodes to the same bytes. A window is
allocated as data arrives, never because a header asks for it, and at most `max_window` (128 MiB) and
`max_out` are used.

Encoding: levels 1 to 3 use one or two hash tables, 4 to 9 hash chains with lazy matching, all of
them trying the last offsets first. Literals and the three sequence codes each take the cheapest of
their modes, repeated tables included. A block that does not shrink is stored raw or as RLE.

## Archives

`apack_io` has a random read, a sequential write and a size. ZIP needs the random read; TAR reads front
to back through it, plain or through a decoder. Writers never seek.

**ZIP reading** trusts the central directory and checks it: the end record must reach exactly to the
end of the file, entries must not overlap, sizes of 2^32 - 1 need their ZIP64 field, the local header
must carry the same name and method, compressed data must be used up exactly, size and CRC-32 must
match. The length of a local header's extra field is known only when an entry is read; its data must
then end before the next entry starts, or many entries could share one piece of data. **ZIP writing**
compresses entries up to 4 MiB in memory, so that their headers are complete and incompressible ones
are stored; larger ones stream, with a data descriptor. ZIP64 fields appear only where a number needs
them.

**TAR reading** knows ustar, PAX (`x` and `g`), GNU `L` and `K` and base-256 numbers, in headers summed
with signed or unsigned bytes; metadata is limited to 1 MiB. After the last entry the rest of a
compressed stream is read (at most 16 MiB) so that its checksum counts. **TAR writing** makes plain
ustar headers and adds a PAX header only for what they cannot hold.

## Writing below a directory

A name must pass `apack_path_check`: relative, no `..`, no drive, no NUL. Then the path is walked one
component at a time. POSIX: `openat` with `O_NOFOLLOW`, so a link planted earlier, by the same archive or
by someone else, is refused and not followed. Windows: every component is checked for reparse points,
and names the system would bend (`NUL`, `COM1`, `a:b`, trailing dots or spaces) are refused. A symbolic
link's target may contain `..` only in front and may not climb above the root of the extraction. Name
and target are read both ways, with `\` as a separator and as part of a name, and must pass both: the
link `a\b\l` lies in `a/b` on Windows and in the root on POSIX. A hard link's target must be a regular
file: a second name for a symbolic link would take its target to another depth.

Files are written as `.apk-<16 hex digits>.t` next to their place and renamed when complete, with
their time and permissions set (never setuid or setgid). An interrupted or failed run leaves the old
file.

## 32 bits

Lengths of data that may pass 4 GiB are `uint64_t` on every target. A size that will be allocated is
compared with `APK_ALLOC_MAX` (a little under half of `SIZE_MAX`) before it is converted or added to;
products are computed in `uint64_t` or checked by a division. The wasm32 module runs the self-test,
round trips and sizes at the edge of 32 bits in `test/wasm_host.mjs`.

## FastCDC

A 64-bit Gear hash with the usual table, two masks around the average size (normalized chunking, level
2), taken from the hash's top bits, which depend on the last 64 bytes. Hashing starts 64 bytes before
the minimum size, so a boundary depends on content alone. The parameters allow a minimum of 64 bytes
and a maximum of 1 GiB.

## Tests

| Test | What it shows |
| --- | --- |
| `test/test_pack.c` | known answers, files of the reference tools (`test/vectors/`), every level and cut, hostile archives, bombs, ZIP64 and TAR sizes over 4 and 8 GiB without a disk, each allocation failing once with nothing leaked, six groups of mutation fuzzing |
| `test/cli_fault_test.c` | the CLI in process with each file write and each allocation failing: old files stay, no temporary file, no leak |
| `test/embed_test.c` | the header and the archive alone |
| `test/cli_test.py` | options, JSON, exit codes, limits, hostile archives; 310 outputs against `test/golden.json` and a second compiler's build |
| `test/interop_parity.py` | both ways with Python's modules, zstd, gzip, tar, bsdtar, zip, unzip |
| `test/wasm_host.mjs` | the module in V8 against Node's own zlib |
| `test/audit.py` | size, imports, hardening, symbols, headers, workflows, privacy |

They run plain, under Clang's trapping UBSan, and on Linux under ASan, UBSan and LSan.

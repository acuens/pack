# Changelog

All notable user-facing changes to this project are documented here.

## v1.0.0

- **Initial release**: compression, archives, hashes and content-defined chunking in pure C99 with no
  dependency: one static library, one header, one CLI of about 165 KB, and the same sources as a
  wasm32 module of about 95 KB with no import.
- **Deflate, zlib and gzip** at levels 0 to 9 with lazy matching and dynamic Huffman codes; strict
  decoders with output limits; streams that may be cut anywhere; PNG and TIFF predictors.
- **Zstandard** (RFC 8878) complete both ways, levels 0 to 9, raw and trained dictionaries, checked
  against zstd 1.6.0 from `--fast` to `--ultra -22`.
- **ZIP and ZIP64** with Store, Deflate and Zstandard entries, and **TAR** (ustar, PAX, GNU), `.tar.gz`
  and `.tar.zst` without a temporary file; hostile paths, links and bombs are refused.
- **BLAKE3** (hash, keyed, derive_key, extendable output), XXH64, CRC-32, CRC-32C and Adler-32;
  **FastCDC** chunking without allocations.
- **Reproducible output**: the same bytes from every compiler and system; `--deterministic` archives.

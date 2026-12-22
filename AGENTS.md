# AGENTS.md: working on acuens/pack

acuens/pack is Deflate, Zstandard, ZIP, TAR, BLAKE3 and FastCDC in pure C99: `libacuens_pack.a`,
`include/acuens_pack.h`, the CLI `acuens-pack`, a wasm32 module. Using it rather than changing it?
Read `skills/acuens-pack/SKILL.md`. How it works inside: `docs/ARCHITECTURE.md`.

## Hard rules

- **Pure C99, nothing added**: no third-party code or header, no `<math.h>`, no network, no thread, no
  other program started. The public header includes `<stddef.h>` and `<stdint.h>` only. New includes
  go on `ALLOWED` in `test/audit.py`.
- **Platform code lives in `src/apk_os.c` only** (and the CLI's `wmain`). `src/apk_wasm.c` takes its
  place under `__wasm__`. Memory goes through `apk_malloc` / `apk_free`, which tests can make fail.
- **Global symbols are `apack_*` (public) or `apk_*`**; the archive has no `main`.
- **Every size is hostile**: check with a division or in `uint64_t` before multiplying or adding; think
  of a 32-bit `size_t`. Never allocate what a header promises before the data is there. Every decoder
  has `max_out`; every path goes through `apack_path_check` before a file is made.
- **Output never changes by accident**: `test/golden.json` holds the hash of 310 outputs. A better
  encoder may change them (`test/cli_test.py --update-golden`), a refactoring must not. Files under
  `test/vectors/` come from the reference tools (`test/make_vectors.py`); never edit them.
- **Zero warnings** with `-std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -ffp-contract=off`: GCC, Clang,
  `aarch64-w64-mingw32`, wasm32. Sources are ASCII with LF line ends; `build.sh` runs in Bash 3.2.
- **Size gates**: the CLI at most 190,000 B (Windows GCC), 230,000 (Windows Clang), 180,000 (Linux GCC),
  220,000 (Linux Clang, macOS); the wasm32 module 112,640 B with no import.
- **CLI contract**: table-driven options in `apk_cli.c`; `--json` anywhere; exit 2 for the command line,
  1 for everything else; with `--json` one line on stdout and nothing on stderr.
- **No private data** in files, commits or remotes (`./build.sh audit privacy`).

## Commands

```sh
./build.sh build               # build/acuens-pack, build/libacuens_pack.a
./build.sh test [PART]         # unit, sanitize, cli, interop; all of them side by side (about a minute)
./build.sh bench               # --bench with its gates
./build.sh audit [PART]        # binaries, source, workflows, privacy, arm64, wasm
```

Environment: `CC`, `PYTHON`, `FUZZ` (mutations per group, default 2000), `SANITIZE=0`, `INTEROP=--big`,
`NODE`, `REQUIRE_WASM=1`, `BENCH_GATE=0`, `AUDIT_IDENTITY=0`; `build.sh` explains them.

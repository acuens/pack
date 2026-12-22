#!/usr/bin/env bash
# Builds, tests, benchmarks and audits acuens/pack. Linux, macOS, Windows (MSYS2 or Git Bash with
# MinGW-w64). Runs under Bash 3.2 (macOS /bin/bash) to 5.x.
#
#   ./build.sh                 build, test, bench, audit
#   ./build.sh build           build/acuens-pack (the CLI, one stripped file) and build/libacuens_pack.a
#   ./build.sh test [PART]     PART: unit      test_pack (every algorithm, bombs, allocation failures, mutation
#                                              fuzzing), embed_test (the public header and the archive alone),
#                                              cli_fault_test (disk write failures, no half-written file)
#                                    sanitize  test_pack and cli_fault_test under Clang's trapping UBSan, and
#                                              under ASan + UBSan + LSan on Linux
#                                    cli       --selftest and test/cli_test.py (the CLI contract, GCC against
#                                              Clang output byte for byte where both exist)
#                                    interop   test/interop_parity.py (Python, zstd, gzip, tar, zip, unzip)
#                                    all (default): these four, side by side
#   ./build.sh bench           the CLI's --bench; fails when a gate is missed (BENCH_GATE=0: only reports)
#   ./build.sh wasm            build/acuens_pack.wasm: the library for wasm32 with no C library, no import
#   ./build.sh audit [PART]    hard gates; PART: binaries, source, workflows, privacy, arm64, wasm or all (default)
#
# Environment (all optional):
#   CC          C compiler. Default: cc (gcc on Windows)
#   AR          archiver. Default: ar (llvm-ar where there is no ar)
#   PYTHON      Python 3.8+. Default: .venv's python, then python3, then python
#   SANITIZE=0  skip the sanitizer builds
#   FUZZ        mutations per fuzz group in test_pack. Default: 2000
#   INTEROP     more arguments for test/interop_parity.py, such as --big (a ZIP64 entry over 4 GiB)
#   NODE        the node for test/wasm_host.mjs (audit wasm). Default: node on PATH (none: skipped)
#   REQUIRE_WASM=1  audit wasm fails when there is no clang with a wasm32 target (CI and releases)
#   AUDIT_IDENTITY=0  audit privacy without checking commit authors
set -euo pipefail
cd "$(dirname "$0")"

# the CLI's size in bytes, at most: Windows GCC / Clang, Linux GCC / Clang, macOS; the wasm32 library
MAX_WIN_GCC=190000
MAX_WIN_CLANG=230000
MAX_LINUX_GCC=180000
MAX_LINUX_CLANG=220000
MAX_MACOS=220000
MAX_WASM=112640
MACOS_MIN=12.0
GLIBC_MAX=2.34
WARN=(-std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -ffp-contract=off -Iinclude -Isrc)
CORE_SRC=(src/apk_util.c src/apk_hash.c src/apk_deflate.c src/apk_zstd.c src/apk_zip.c src/apk_tar.c src/apk_cdc.c src/apk_self.c)
LIB_SRC=("${CORE_SRC[@]}" src/apk_os.c)
SAN=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all)
TRAP=(-O1 -g -fsanitize=undefined -fsanitize-trap=all)

die() { echo "build.sh: $*" >&2; exit 1; }

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) OS=windows EXE=.exe ;;
    Darwin) OS=macos EXE='' ;;
    Linux) OS=linux EXE='' ;;
    *) die "unsupported system $(uname -s)" ;;
esac
CLI=build/acuens-pack$EXE
LIB=build/libacuens_pack.a

find_python() {
    local c
    for c in "${PYTHON:-}" .venv/bin/python .venv/Scripts/python.exe python3 python; do
        [ -n "$c" ] || continue
        # a python on PATH can be a stub that does not start: run it
        if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

compiler() {
    local cc=${CC:-cc}
    if [ "$OS" = windows ]; then
        cc=${CC:-gcc}
        "$cc" -dumpmachine 2>/dev/null | grep -Eq 'mingw|windows-gnu' ||
            die "on Windows, CC must be a MinGW-w64 gcc or clang (got $("$cc" -dumpmachine 2>&1))"
    fi
    echo "$cc"
}

# a compiler for this machine's programs, as compiler() requires of CC: on Windows a MinGW-w64
# target, never the MSVC-target clang.exe a hosted runner may have on PATH (other headers and CRT)
is_host_cc() {
    command -v "$1" >/dev/null 2>&1 || return 1
    [ "$OS" != windows ] || "$1" -dumpmachine 2>/dev/null | grep -Eq 'mingw|windows-gnu'
}

is_clang() {
    local defs
    # read whole before matching: no `| grep -q` under pipefail
    defs=$("$1" -dM -E -x c - </dev/null 2>/dev/null || true)
    case $defs in *__clang__*) return 0 ;; *) return 1 ;; esac
}

# code generation for size: no unrolling, no jump tables; GCC keeps small and called-once
# functions out of line and packs code (alignment 1), Clang does not inline or vectorize
size_flags() {
    if is_clang "$1"; then
        echo -fno-unroll-loops -fno-jump-tables -fno-inline-functions -fno-vectorize -fno-slp-vectorize
    else
        echo -fno-unroll-loops -fno-jump-tables -fno-inline-small-functions -fno-inline-functions-called-once \
            -falign-functions=1 -falign-jumps=1 -falign-loops=1 -falign-labels=1
    fi
}

# objects of the library and the tests: position-independent and hardened where it matters
target_flags() {
    case $OS in
        # No _GNU_SOURCE anywhere: glibc 2.38+ would redirect symbols past GLIBC_2.34. -U first:
        # some distributions' gcc already define _FORTIFY_SOURCE=3.
        linux) echo -fPIE -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 ;;
        macos) echo "-mmacosx-version-min=$MACOS_MIN" -fstack-protector-strong ;;
        # No -fstack-protector on Windows: MinGW's libssp imports ADVAPI32.
        windows) ;;
    esac
}

# the program's link: static runtime pieces on Windows (KERNEL32 and the UCRT only), PIE, RELRO,
# BIND_NOW and no executable stack on Linux; link-time optimization; no unwind tables (C without
# exceptions or longjmp)
link_flags() {
    local cc=$1 f
    case $OS in
        linux)
            f="-pie -fno-asynchronous-unwind-tables -fno-unwind-tables -ffunction-sections -fdata-sections -Wl,--gc-sections"
            f="$f -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -s"
            if ! is_clang "$cc"; then f="$f -flto -flto-partition=one -fipa-pta"; fi
            echo "$f" ;;
        macos) echo "-flto -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,-dead_strip" ;;
        windows)
            f="-static -s -Wl,--gc-sections -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va -flto -municode"
            f="$f -fno-asynchronous-unwind-tables -fno-unwind-tables"
            if is_clang "$cc"; then
                f="$f -fuse-ld=lld -Wl,-Xlink=-merge:.eh_frame=.rdata -Wl,-Xlink=-merge:.pdata=.rdata -Wl,-Xlink=-merge:.tls=.rdata"
            else
                f="$f -flto-partition=one -fipa-pta"
            fi
            echo "$f" ;;
    esac
}

cli_max() {
    case $OS in
        windows) if is_clang "$1"; then echo $MAX_WIN_CLANG; else echo $MAX_WIN_GCC; fi ;;
        linux) if is_clang "$1"; then echo $MAX_LINUX_CLANG; else echo $MAX_LINUX_GCC; fi ;;
        macos) echo $MAX_MACOS ;;
    esac
}

archiver() {
    local ar=${AR:-ar}
    command -v "$ar" >/dev/null 2>&1 || ar=llvm-ar
    command -v "$ar" >/dev/null 2>&1 || die "no archiver (set AR)"
    echo "$ar"
}

build_cli() {
    local cc flags=()
    cc=$(compiler)
    mkdir -p build
    # plain flags without spaces: split on purpose
    # shellcheck disable=SC2207
    flags=("${WARN[@]}" $(size_flags "$cc") $(target_flags) $(link_flags "$cc"))
    "$cc" "${flags[@]}" -o "$CLI" "${LIB_SRC[@]}" src/apk_cli.c
    if [ "$OS" = macos ]; then
        strip "$CLI"
        codesign --force --sign - "$CLI" # strip invalidates the ad-hoc signature Apple silicon requires
    fi
    echo "cli: $CLI $(wc -c <"$CLI" | tr -d ' ') bytes ($("$CLI" --version))"
}

build_lib() {
    local cc ar src obj objs=() extra=()
    cc=$(compiler)
    ar=$(archiver)
    mkdir -p build/obj
    # shellcheck disable=SC2207
    extra=($(size_flags "$cc") $(target_flags))
    for src in "${LIB_SRC[@]}"; do
        obj=build/obj/$(basename "${src%.c}").o
        "$cc" "${WARN[@]}" ${extra[@]+"${extra[@]}"} -ffunction-sections -fdata-sections -c -o "$obj" "$src"
        objs+=("$obj")
    done
    rm -f "$LIB"
    "$ar" rcs "$LIB" "${objs[@]}"
    echo "lib: $LIB $(wc -c <"$LIB" | tr -d ' ') bytes, ${#objs[@]} objects"
}

build() {
    build_cli
    build_lib
}

# a test program from the library's sources, every allocation counted; extra flags follow
build_test() {
    local cc=$1 out=$2 main=$3 extra=()
    shift 3
    if [ $# -gt 0 ]; then extra=("$@"); fi
    # shellcheck disable=SC2207
    extra+=($(target_flags))
    "$cc" "${WARN[@]}" ${extra[@]+"${extra[@]}"} -DAPK_TRACK_ALLOC -o "$out" "$main" "${LIB_SRC[@]}"
}

sanitizer_works() {
    local cc=$1
    shift
    echo 'int main(void){return 0;}' >build/san_probe.c
    "$cc" "$@" -o "build/san_probe$EXE" build/san_probe.c >/dev/null 2>&1 && "./build/san_probe$EXE"
}

# the other compiler of this machine, for the GCC-against-Clang determinism check
other_compiler() {
    local cc c
    cc=$(compiler)
    if is_clang "$cc"; then
        for c in gcc cc; do if is_host_cc "$c" && ! is_clang "$c"; then echo "$c"; return 0; fi; done
    else
        if is_host_cc clang && is_clang clang; then echo clang; return 0; fi
    fi
    return 1
}

# a clang for this machine's programs: the tests under the trapping UBSan
host_clang() {
    local c
    for c in "${CC:-}" clang; do
        if [ -n "$c" ] && is_host_cc "$c" && is_clang "$c"; then echo "$c"; return 0; fi
    done
    return 1
}

# any clang, whatever its host target: --target=wasm32 -nostdlib needs no host header or CRT
a_clang() {
    local c
    for c in "${CC:-}" clang; do
        if [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && is_clang "$c"; then echo "$c"; return 0; fi
    done
    return 1
}

test_unit() {
    local cc
    cc=$(compiler)
    build_test "$cc" "build/test_pack$EXE" test/test_pack.c
    "./build/test_pack$EXE" --vectors test/vectors --work build/unit --fuzz "${FUZZ:-2000}"
    build_test "$cc" "build/cli_fault_test$EXE" test/cli_fault_test.c
    "./build/cli_fault_test$EXE" build/fault
    build_lib
    "$cc" -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -o "build/embed_test$EXE" test/embed_test.c "$LIB"
    "./build/embed_test$EXE"
}

# test_pack or cli_fault_test (main, name) from compiler cc with a sanitizer's flags, built and run
sanitized() {
    local cc=$1 main=$2 kind=$3 out=build/$2_$3 rc=0
    shift 3
    build_test "$cc" "$out$EXE" "test/$main.c" "$@"
    if [ "$main" = test_pack ]; then
        "./$out$EXE" --vectors test/vectors --work "$out.d" --fuzz "${FUZZ:-2000}" >"$out.log" 2>&1 || rc=$?
    else
        "./$out$EXE" "$out.d" >"$out.log" 2>&1 || rc=$?
    fi
    if [ "$rc" != 0 ]; then cat "$out.log"; echo "$main ($kind): exit code $rc"; return 1; fi
    if [ "$kind" = asan ]; then kind="ASan + UBSan + LSan"; else kind="UBSan (trap)"; fi
    echo "$kind: $(tail -n 1 "$out.log")"
}

test_sanitize() {
    local cc clang pids="" pid bad=0 t
    if [ "${SANITIZE:-1}" = 0 ]; then echo "sanitizers: skipped (SANITIZE=0)"; return 0; fi
    cc=$(compiler)
    mkdir -p build
    if clang=$(host_clang) && sanitizer_works "$clang" "${TRAP[@]}"; then
        for t in test_pack cli_fault_test; do sanitized "$clang" $t ubsan "${TRAP[@]}" & pids="$pids $!"; done
    else
        echo "UBSan (trap): skipped (no clang for this host that builds -fsanitize-trap=all; on Windows a MinGW-w64 clang)"
    fi
    if [ "$OS" = linux ]; then
        sanitizer_works "$cc" -fsanitize=address,undefined ||
            die "test: the compiler cannot build with -fsanitize=address,undefined (SANITIZE=0 to skip)"
        export ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:quarantine_size_mb=64 UBSAN_OPTIONS=print_stacktrace=1
        for t in test_pack cli_fault_test; do sanitized "$cc" $t asan "${SAN[@]}" & pids="$pids $!"; done
    fi
    for pid in $pids; do wait "$pid" || bad=1; done
    [ "$bad" = 0 ]
}

test_cli() {
    local py occ alt=""
    py=$(find_python) || die "test: needs Python 3.8+ (set PYTHON)"
    "$CLI" --selftest | tail -n 1
    # the same program from the other compiler, not optimized for size: its output must match byte for byte
    if occ=$(other_compiler); then
        # shellcheck disable=SC2046
        "$occ" "${WARN[@]}" $(target_flags) $([ "$OS" = windows ] && echo -municode) -o "build/acuens-pack-alt$EXE" "${LIB_SRC[@]}" src/apk_cli.c
        alt="--cli2 build/acuens-pack-alt$EXE"
    else
        echo "acuens-pack-alt: skipped (no other compiler for this host; on Windows a MinGW-w64 one)"
    fi
    # shellcheck disable=SC2086
    "$py" -I test/cli_test.py --cli "$CLI" --work build/cli --golden test/golden.json $alt
}

test_interop() {
    local py
    py=$(find_python) || die "test: needs Python 3.8+ (set PYTHON)"
    # shellcheck disable=SC2086
    "$py" -I test/interop_parity.py --cli "$CLI" --work build/parity --json build/parity.json ${INTEROP:-}
}

run_tests() {
    local part pids="" bad=0 pid
    mkdir -p build
    case ${1:-all} in
        unit) test_unit; return ;;
        sanitize) test_sanitize; return ;;
        cli) build_cli; test_cli; return ;;
        interop) build_cli; test_interop; return ;;
        all) ;;
        *) die "test: unknown part $1 (unit, sanitize, cli, interop, all)" ;;
    esac
    build_cli # never test a stale program
    # they share nothing but the program just built: side by side, each with its output in one piece
    for part in unit sanitize cli interop; do
        ("test_$part") >"build/test-$part.log" 2>&1 &
        pids="$pids $!:$part"
    done
    for pid in $pids; do
        part=${pid#*:}
        if wait "${pid%%:*}"; then echo "--- test $part: PASS"; else echo "--- test $part: FAIL"; bad=1; fi
        cat "build/test-$part.log"
    done
    [ "$bad" = 0 ] || die "test: failures above"
}

bench() {
    local text
    text=$("$CLI" --bench)
    echo "$text"
    case $text in
        *"all gates met"*) ;;
        *) [ "${BENCH_GATE:-1}" = 0 ] || die "bench: a gate was missed (BENCH_GATE=0 on a shared machine)" ;;
    esac
}

# the library for wasm32: no C library (no header beyond the compiler's own), every public function
# but those for files on disk exported, nothing imported. Returns 0 with a fresh
# build/acuens_pack.wasm; 2 when there is no clang or the probe shows it has no wasm32 target; 1 on
# any other failure (never a stale file)
build_wasm() {
    local c exports=() f
    mkdir -p build || return 1
    rm -f build/acuens_pack.wasm build/wasm_probe.c build/wasm_probe.o || return 1
    c=$(a_clang) || { echo "wasm: skipped (no clang)"; return 2; }
    if ! echo 'int f(void){return 0;}' >build/wasm_probe.c; then echo "wasm: cannot write build/wasm_probe.c" >&2; return 1; fi
    if ! "$c" --target=wasm32 -nostdlib -c -o build/wasm_probe.o build/wasm_probe.c >/dev/null 2>&1; then
        rm -f build/wasm_probe.c build/wasm_probe.o
        echo "wasm: skipped ($c has no wasm32 target)"
        return 2
    fi
    rm -f build/wasm_probe.c build/wasm_probe.o
    for f in $(grep -oE '\bapack_[a-z0-9_]+\(' include/acuens_pack.h | tr -d '(' | sort -u); do
        case $f in apack_file_* | *_extract_to) ;; *) exports+=("-Wl,--export=$f") ;; esac
    done
    if ! "$c" --target=wasm32 -nostdlib "${WARN[@]}" -Oz -flto -mbulk-memory -fvisibility=hidden \
        -Wl,--no-entry -Wl,-z,stack-size=262144 -Wl,--gc-sections -Wl,--strip-all -Wl,--export-table -Wl,--growable-table \
        "${exports[@]}" -o build/acuens_pack.wasm "${CORE_SRC[@]}" src/apk_wasm.c; then
        rm -f build/acuens_pack.wasm
        echo "wasm: the wasm32 build failed" >&2
        return 1
    fi
    if [ ! -s build/acuens_pack.wasm ]; then echo "wasm: no build/acuens_pack.wasm" >&2; return 1; fi
    echo "wasm: build/acuens_pack.wasm $(wc -c <build/acuens_pack.wasm | tr -d ' ') bytes, ${#exports[@]} exported functions"
}

# ARM64: the sources compile for Windows on ARM (Clang, -Werror), the same C as everywhere. Without
# an aarch64 sysroot the MinGW CRT headers next to clang serve: they are the same for both CPUs.
# The probe includes windows.h: a Linux clang finds some stdlib.h but no Windows header.
arm64_check() {
    local c d inc="" sys=()
    for c in clang "${CC:-}"; do
        [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && is_clang "$c" || continue
        if ! echo '#include <windows.h>' | "$c" --target=aarch64-w64-mingw32 -x c -fsyntax-only - >/dev/null 2>&1; then
            d=$(dirname "$(command -v "$c")")
            for inc in "$d/../aarch64-w64-mingw32/include" "$d/../include" "$d/../x86_64-w64-mingw32/include" /usr/x86_64-w64-mingw32/include; do
                [ -f "$inc/windows.h" ] && break
            done
            [ -f "$inc/windows.h" ] || { echo "audit arm64: skipped (no MinGW headers for clang)"; return 0; }
            if command -v cygpath >/dev/null 2>&1; then inc=$(cygpath -m "$inc"); fi
            sys=(-isystem "$inc")
        fi
        "$c" --target=aarch64-w64-mingw32 ${sys[@]+"${sys[@]}"} "${WARN[@]}" -fsyntax-only "${LIB_SRC[@]}" src/apk_cli.c src/apk_wasm.c test/embed_test.c
        "$c" --target=aarch64-w64-mingw32 ${sys[@]+"${sys[@]}"} "${WARN[@]}" -DAPK_TRACK_ALLOC -fsyntax-only test/test_pack.c test/cli_fault_test.c
        echo "audit arm64: ${#LIB_SRC[@]} library sources, the CLI and the tests compile for aarch64-w64-mingw32 with -Werror"
        return 0
    done
    echo "audit arm64: skipped (no clang)"
}

wasm_check() {
    local py rc=0
    py=$(find_python) || die "audit: needs Python 3.8+"
    build_wasm || rc=$?
    if [ "$rc" = 1 ]; then echo "audit wasm: FAIL (the wasm32 module was not built)" >&2; return 1; fi
    if [ "$rc" = 2 ]; then
        if [ "${REQUIRE_WASM:-0}" = 1 ]; then echo "audit wasm: FAIL (REQUIRE_WASM=1 and no clang with a wasm32 target)" >&2; return 1; fi
        return 0
    fi
    "$py" -I test/audit.py --wasm build/acuens_pack.wasm --wasm-max "$MAX_WASM"
    # the module in a real engine: every codec, archives in memory, sizes at the 32-bit edge
    if command -v "${NODE:-node}" >/dev/null 2>&1; then "${NODE:-node}" test/wasm_host.mjs build/acuens_pack.wasm
    else echo "wasm_host: skipped (no node: set NODE)"; fi
}

audit() {
    local py
    py=$(find_python) || die "audit: needs Python 3.8+"
    case ${1:-all} in
        binaries)
            [ -x "$CLI" ] || build_cli
            [ -f "$LIB" ] || build_lib
            "$py" -I test/audit.py --binaries build --os "$OS" --cli-max "$(cli_max "$(compiler)")" --glibc-max "$GLIBC_MAX" ;;
        source) "$py" -I test/audit.py --source . ;;
        workflows) "$py" -I test/audit.py --workflows .github/workflows ;;
        privacy)
            if [ "${AUDIT_IDENTITY:-1}" = 0 ]; then "$py" -I test/audit.py --privacy . --any-author
            else "$py" -I test/audit.py --privacy .; fi ;;
        arm64) arm64_check ;;
        wasm) wasm_check ;;
        all)
            audit binaries
            "$py" -I test/audit.py --source . --workflows .github/workflows
            audit privacy
            arm64_check
            wasm_check
            echo "audit: all gates PASS" ;;
        *) die "audit: unknown part $1 (binaries, source, workflows, privacy, arm64, wasm, all)" ;;
    esac
}

case ${1:-all} in
    build) build ;;
    test) run_tests "${2:-all}" ;;
    bench) [ -x "$CLI" ] || build_cli; bench ;;
    wasm) build_wasm ;;
    audit) audit "${2:-all}" ;;
    all) build; run_tests; bench; audit all ;;
    *) die "unknown command $1 (build, test, bench, wasm, audit)" ;;
esac

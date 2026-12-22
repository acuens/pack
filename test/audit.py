#!/usr/bin/env python3
"""audit.py - the hard gates of acuens/pack, Python standard library only.

    audit.py --binaries build --os windows|linux|macos --cli-max N [--glibc-max 2.34]
    audit.py --source .            layout, includes, no libm / socket / network / third-party code, ASCII and LF
    audit.py --workflows .github/workflows
    audit.py --privacy . [--any-author]
                                   --any-author (CI, release, other clones): any commit author, and remotes
                                   allowed when their URLs carry no token, password, user path or e-mail
    audit.py --wasm build/acuens_pack.wasm --wasm-max N
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

FAILS = []


def check(ok, msg):
    if not ok:
        FAILS.append(msg)
        print("FAIL " + msg)
    return ok


def read(path):
    with open(path, "rb") as f:
        return f.read()


def run(*cmd):
    p = subprocess.run(list(cmd), capture_output=True)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def tool(*names):
    for n in names:
        for d in os.environ.get("PATH", "").split(os.pathsep):
            for ext in ("", ".exe"):
                if os.path.isfile(os.path.join(d, n + ext)):
                    return n
    return None


def tracked(root):
    rc, out, _ = run("git", "-C", root, "ls-files", "-z")
    if rc == 0 and out:
        return [f for f in out.split("\0") if f]
    files = []
    for d, dirs, fs in os.walk(root):
        dirs[:] = [x for x in dirs if x not in (".git", "build", ".venv", "__pycache__")]
        files += [os.path.relpath(os.path.join(d, f), root).replace("\\", "/") for f in fs]
    return files


def code_only(text):
    """C source without comments and string literals"""
    out, i, n = [], 0, len(text)
    while i < n:
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text[i] in "\"'":
            q, j = text[i], i + 1
            while j < n and text[j] != q:
                j += 2 if text[j] == "\\" else 1
            out.append(q + q)
            i = j + 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


# ---------------------------------------------------------------- binaries

ALLOWED_DLL = re.compile(r"(?i)kernel32\.dll|api-ms-win-crt-[a-z0-9-]+\.dll")
BANNED_DLL = re.compile(r"(?i)^(ws2_32|wsock32|winhttp|wininet|schannel|secur32|crypt32|bcrypt|advapi32|ole32|shell32|zlib|libzstd|libgcc|libwinpthread|libssl|libcrypto)")


def audit_binaries(d, osname, cli_max, glibc_max):
    exe = os.path.join(d, "acuens-pack" + (".exe" if osname == "windows" else ""))
    lib = os.path.join(d, "libacuens_pack.a")
    if not check(os.path.isfile(exe), "binaries: %s missing" % exe):
        return
    size = os.path.getsize(exe)
    check(size <= cli_max, "binaries: %s is %d bytes, limit %d" % (exe, size, cli_max))
    note = ""
    if osname == "windows":
        od = tool("objdump", "llvm-objdump")
        rc, pe, _ = run(od, "-p", exe)
        dlls = re.findall(r"DLL Name: (\S+)", pe)
        bad = [x for x in dlls if not ALLOWED_DLL.fullmatch(x)]
        check(dlls and not bad, "binaries: imports %s (allowed: KERNEL32 and the UCRT)" % bad)
        check(not any(BANNED_DLL.search(x) for x in dlls), "binaries: a socket, HTTP, COM, crypto, compression or runtime DLL in the import table")
        for flag in ("DYNAMIC_BASE", "HIGH_ENTROPY_VA", "NX_COMPAT"):
            check(flag in pe, "binaries: %s missing" % flag)
        ucrt = len([x for x in dlls if x.lower().startswith("api-ms-win-crt")])
        note = "imports %s and %d UCRT sets only, " \
               "DYNAMIC_BASE HIGH_ENTROPY_VA NX_COMPAT" % (" + ".join(sorted(x for x in dlls if not x.lower().startswith("api-ms"))), ucrt)
    elif osname == "linux":
        re_ = tool("readelf", "llvm-readelf")
        _, dyn, _ = run(re_, "-dW", exe)
        _, hdr, _ = run(re_, "-hW", exe)
        _, seg, _ = run(re_, "-lW", exe)
        _, syms, _ = run(re_, "--dyn-syms", "-W", exe)
        needed = re.findall(r"\(NEEDED\).*\[(.*)\]", dyn)
        check(needed == ["libc.so.6"], "binaries: NEEDED %s (allowed: libc.so.6)" % needed)
        check("DYN" in hdr and "PIE" in dyn, "binaries: not a PIE")
        check("GNU_RELRO" in seg and ("BIND_NOW" in dyn or "NOW" in dyn), "binaries: no full RELRO")
        stack = [ln for ln in seg.splitlines() if "GNU_STACK" in ln]
        check(stack and "RWE" not in stack[0], "binaries: executable stack")
        check(not re.search(r" (socket|connect|bind|listen|accept|getaddrinfo|gethostbyname|send|recv|dlopen)(@|\s|$)", syms),
              "binaries: socket or dlopen symbols imported")
        vers = sorted({tuple(int(x) for x in v.split(".")) for v in re.findall(r"GLIBC_([0-9.]+)", syms)})
        newest = ".".join(str(x) for x in vers[-1]) if vers else "none"
        check(not vers or vers[-1] <= tuple(int(x) for x in glibc_max.split(".")), "binaries: needs GLIBC_%s" % newest)
        note = "NEEDED libc.so.6 only, PIE, full RELRO, NX stack, newest GLIBC_%s, no socket import" % newest
    elif osname == "macos":
        rc, libs, _ = run("otool", "-L", exe)
        deps = [ln.strip().split()[0] for ln in libs.splitlines()[1:] if ln.strip()]
        check(deps and all(x == "/usr/lib/libSystem.B.dylib" for x in deps), "binaries: links %s (allowed: libSystem)" % deps)
        rc, cmds, _ = run("otool", "-l", exe)
        least = re.search(r"\bminos ([0-9.]+)|LC_VERSION_MIN_MACOSX(?:.*\n){1,3}?\s*version ([0-9.]+)", cmds)
        check(least and (least.group(1) or least.group(2)).split(".")[0] == "12", "binaries: the oldest macOS is not 12")
        check(run("codesign", "--verify", exe)[0] == 0, "binaries: no valid (ad-hoc) signature")
        note = "links %s only, macOS 12.0 or later, signed ad hoc" % ", ".join(deps)
    rc, out, _ = run(exe, "--selftest")
    check(rc == 0 and out.count("ok   ") == 8 and "FAIL" not in out, "binaries: --selftest failed:\n" + out)
    if os.path.isfile(lib):
        nm = tool("nm", "llvm-nm")
        rc, out, _ = run(nm, "-g", "--defined-only", lib)
        out = out.replace(chr(13), "")
        syms = re.findall(r"^[0-9a-fA-F]+ [TDRBCS] (\S+)$", out, re.M)
        bad = [s for s in syms if not re.match(r"_?(?:apack|apk)_[a-z0-9_]+$", s)]
        check(len(syms) > 80 and not bad, "binaries: library symbols outside apack_ and apk_: %s" % bad[:10])
        check(not any(re.fullmatch(r"_?main|_?wmain", s) for s in syms), "binaries: the library defines main")
        rc, out, _ = run(tool("ar", "llvm-ar"), "t", lib)
        objs = [x.strip() for x in out.splitlines() if x.strip() and not x.startswith("__.SYMDEF")]  # Darwin's table of contents
        want = sorted("apk_%s.o" % x for x in ("util", "os", "hash", "deflate", "zstd", "zip", "tar", "cdc", "self"))
        check(sorted(objs) == want, "binaries: objects %s in the library, want %s" % (objs, want))
        note += "; %s: %d objects, %d global symbols, all apack_ or apk_, no main" % (os.path.basename(lib), len(objs), len(syms))
    if not FAILS:
        print("audit binaries (%s): %s %d B (limit %d, %d to spare); %s; --selftest PASS" % (osname, os.path.basename(exe), size, cli_max,
                                                                                          cli_max - size, note))


# ---------------------------------------------------------------- wasm

def leb(b, i):
    r = s = 0
    while True:
        x = b[i]
        i += 1
        r |= (x & 0x7f) << s
        s += 7
        if x < 0x80:
            return r, i


def audit_wasm(path, maxb, header):
    if not check(os.path.isfile(path), "wasm: %s missing" % path):
        return
    b = read(path)
    check(b[:8] == b"\0asm\x01\0\0\0", "wasm: not a WebAssembly 1 module")
    secs, i = {}, 8
    while i < len(b):
        sid = b[i]
        n, i = leb(b, i + 1)
        secs[sid] = (i, n)
        i += n
    imports = 0
    if 2 in secs:
        imports, _ = leb(b, secs[2][0])
    exports = []
    if 7 in secs:
        j = secs[7][0]
        cnt, j = leb(b, j)
        for _ in range(cnt):
            ln, j = leb(b, j)
            exports.append(b[j:j + ln].decode())
            j += ln + 1
            _, j = leb(b, j)
    want = sorted(set(re.findall(r"\b(apack_[a-z0-9_]+)\(", read(header).decode())))
    want = [f for f in want if not f.startswith("apack_file_") and not f.endswith("_extract_to")]  # files on disk
    missing = [f for f in want if f not in exports]
    check(len(b) <= maxb, "wasm: %d bytes, limit %d" % (len(b), maxb))
    check(imports == 0, "wasm: %d imports (want none)" % imports)
    check(not missing, "wasm: public functions not exported: %s" % missing[:8])
    check(not [e for e in exports if e not in ("memory", "__indirect_function_table") and not e.startswith("apack_")], "wasm: exports outside apack_")
    check("memory" in exports and "apack_alloc" in exports and "apack_free" in exports, "wasm: memory, apack_alloc and apack_free")
    if not FAILS:
        print("audit wasm: %s %d B (limit %d, %d to spare), 0 imports, %d exports (memory, the function table and every public function of acuens_pack.h but those for files on disk); "
              "built with --target=wasm32 -nostdlib: no C library, no OS header" % (os.path.basename(path), len(b), maxb, maxb - len(b),
                                                                                    len(exports)))


# ---------------------------------------------------------------- source

LAYOUT = ["LICENSE", "README.md", "README_CN.md", "CHANGELOG.md", "AGENTS.md", "build.sh", ".github/workflows/ci.yml",
          ".github/workflows/release.yml", "docs/ARCHITECTURE.md", "skills/acuens-pack/SKILL.md", "include/acuens_pack.h",
          "src/apk_internal.h", "src/apk_util.c", "src/apk_os.c", "src/apk_hash.c", "src/apk_deflate.c", "src/apk_zstd.c",
          "src/apk_zip.c", "src/apk_tar.c", "src/apk_cdc.c", "src/apk_self.c", "src/apk_wasm.c", "src/apk_cli.c",
          "test/test_pack.c", "test/embed_test.c", "test/cli_fault_test.c", "test/cli_test.py", "test/interop_parity.py",
          "test/make_vectors.py", "test/audit.py", "test/wasm_host.mjs", "test/golden.json", "test/vectors/index.txt", "test/vectors/blake3.txt"]
ALLOWED = {
    "include/acuens_pack.h": {"stddef.h", "stdint.h"},
    "src/apk_internal.h": {"acuens_pack.h", "string.h"},
    "src/apk_os.c": {"apk_internal.h", "stdlib.h", "windows.h", "dirent.h", "errno.h", "fcntl.h", "stdio.h", "sys/stat.h", "time.h", "unistd.h"},
    "src/apk_cli.c": {"apk_internal.h", "stdio.h", "stdlib.h", "fcntl.h", "io.h", "windows.h"},
    "test/test_pack.c": {"apk_internal.h", "stdio.h", "stdlib.h"},
    "test/cli_fault_test.c": {"../src/apk_cli.c"},
    "test/embed_test.c": {"acuens_pack.h", "stdio.h", "stdlib.h", "string.h"},
}
LIBM = re.compile(r"#\s*include\s*<(?:math|tgmath|complex|fenv)\.h>")
CALLS = re.compile(r"(?<![\w.>])(?:sqrtf?|sinf?|cosf?|tanf?|expf?|exp2f?|logf?|log2f?|log10f?|powf?|floorf?|ceilf?|fabsf?|roundf?|lrintf?|fmodf?)\s*\(")
NETWORK = re.compile(r"#\s*include\s*[<\"](?:winsock2?\.h|ws2tcpip\.h|ws2def\.h|mswsock\.h|sys/socket\.h|netinet/|arpa/|netdb\.h|winhttp\.h|wininet\.h|"
                     r"objbase\.h|ole2\.h|unknwn\.h|curl/|zlib\.h|zstd\w*\.h|miniz|minizip|archive\w*\.h|blake3\w*\.h|xxhash\.h|lz4|bzlib\.h|lzma\.h)", re.I)
NET_CALLS = re.compile(r"(?<![\w.>])(?:socket|connect|bind|listen|accept|getaddrinfo|gethostbyname|WSAStartup|InternetOpen\w*|WinHttpOpen|"
                       r"CoCreateInstance\w*|CoInitialize\w*|LoadLibrary\w*|GetProcAddress|dlopen|system|popen|CreateProcess\w*)\s*\(")


def banned_words():
    """names of private code: they must never appear"""
    return [("fro" + "st"), ("iz" + "an")]


def audit_source(root):
    files = tracked(root)
    n = 0
    for f in LAYOUT:
        n += 1
        check(f in files or os.path.isfile(os.path.join(root, f)), "source: %s missing" % f)
    words = banned_words()
    for f in files:
        b = read(os.path.join(root, f))
        n += 1
        low = b.lower()
        for wd in words:
            check(wd.encode() not in low, "source: %s mentions private code (%s...)" % (f, wd[:2]))
        if not re.search(r"\.(c|h|py|sh|md|yml|txt|mjs|json)$|^LICENSE$|^\.git", f):
            continue
        check(b"\r\n" not in b, "source: %s has CRLF line endings" % f)
        if f.startswith(("src/", "include/", ".github/")) or f.endswith((".c", ".h", ".py", ".sh", ".mjs", ".json", ".txt")):
            check(all(c < 128 for c in b), "source: %s has non-ASCII bytes" % f)
        else:
            try:
                b.decode("utf-8")
            except UnicodeDecodeError:
                check(False, "source: %s is not UTF-8" % f)
    for f in [x for x in files if x.endswith((".c", ".h"))]:
        text = read(os.path.join(root, f)).decode("utf-8")
        code = code_only(text)
        inc = re.findall(r"^\s*#\s*include\s*[<\"]([^>\"]+)[>\"]", text, re.M)
        allow = ALLOWED.get(f, {"apk_internal.h"})
        n += 5
        check(not [i for i in inc if i not in allow], "source: %s includes %s" % (f, [i for i in inc if i not in allow]))
        check(not LIBM.search(text) and not CALLS.search(code), "source: %s uses libm" % f)
        check(not NETWORK.search(text) and not NET_CALLS.search(code), "source: %s uses the network, COM, another library or another program" % f)
        check("_GNU_SOURCE" not in text and "__int128" not in code, "source: %s defines _GNU_SOURCE or uses __int128" % f)
        check(not (f.startswith("src/") and f not in ("src/apk_os.c", "src/apk_cli.c") and re.search(r"(?<![\w.>])(?:f?printf|fopen|malloc|calloc|realloc|free|time)\s*\(", code)),
              "source: %s calls the C library directly (only apk_os.c and the CLI may)" % f)
    h = read(os.path.join(root, "include/acuens_pack.h")).decode()
    check('#define APACK_VERSION "1.0.0"' in h and '#define APACK_SCHEMA "acuens-pack/1"' in h and 'extern "C"' in h, "source: version, schema, extern C")
    for fn in ("apack_adler32", "apack_alloc", "apack_blake3", "apack_blake3_derive_key", "apack_blake3_final",
               "apack_blake3_final_xof", "apack_blake3_init", "apack_blake3_init_derive_key", "apack_blake3_init_keyed",
               "apack_blake3_keyed", "apack_blake3_update", "apack_cdc_feed", "apack_cdc_init", "apack_crc32",
               "apack_crc32c", "apack_deflate", "apack_fastcdc", "apack_file_close", "apack_file_commit",
               "apack_file_create", "apack_file_io", "apack_file_open", "apack_free", "apack_inflate", "apack_inflate_into",
               "apack_io_buffer", "apack_io_memory", "apack_link_check", "apack_path_check", "apack_predict_decode",
               "apack_predict_encode", "apack_predict_size", "apack_selftest", "apack_strerror", "apack_tar_add",
               "apack_tar_close", "apack_tar_compression", "apack_tar_extract_to", "apack_tar_finish", "apack_tar_next",
               "apack_tar_open", "apack_tar_read", "apack_tar_writer_free", "apack_tar_writer_new", "apack_version",
               "apack_xxh64", "apack_xxh64_final", "apack_xxh64_init", "apack_xxh64_update", "apack_zdec_free",
               "apack_zdec_new", "apack_zdec_run", "apack_zenc_free", "apack_zenc_gzip_meta", "apack_zenc_new",
               "apack_zenc_run", "apack_zip_add", "apack_zip_close", "apack_zip_count", "apack_zip_entry",
               "apack_zip_extract", "apack_zip_extract_to", "apack_zip_finish", "apack_zip_open", "apack_zip_read",
               "apack_zip_writer_free", "apack_zip_writer_new", "apack_zstd_compress", "apack_zstd_dec_free",
               "apack_zstd_dec_new", "apack_zstd_dec_run", "apack_zstd_decompress", "apack_zstd_decompress_into",
               "apack_zstd_dict_free", "apack_zstd_dict_id", "apack_zstd_dict_new", "apack_zstd_enc_free",
               "apack_zstd_enc_new", "apack_zstd_enc_run"):
        n += 1
        check(re.search(r"\b%s\(" % fn, h), "source: acuens_pack.h lacks %s" % fn)
    sh = read(os.path.join(root, "build.sh")).decode()
    for pat, what in ((r"declare -A", "associative arrays"), (r"\$\{\w+,,\}|\$\{\w+\^\^\}", "case conversion"), (r"\bmapfile\b|\breadarray\b", "mapfile"),
                      (r"\|&|&>>", "|& or &>>"), (r"(?<![\w-])-lm\b", "-lm"), (r"/home/|[A-Za-z]:[\\/]", "a machine path"), (r"\bcoproc\b", "coproc")):
        n += 1
        check(not re.search(pat, sh), "source: build.sh uses %s (Bash 3.2 / hygiene)" % what)
    check(sh.startswith("#!/usr/bin/env bash") and "set -euo pipefail" in sh, "source: build.sh header")
    check("-std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -ffp-contract=off" in sh and "-march=native" not in sh, "source: build.sh warning flags")
    check("-fsanitize=undefined -fsanitize-trap=all" in sh and "-fsanitize=address,undefined" in sh and "detect_leaks=1:abort_on_error=1" in sh and
          "--target=wasm32 -nostdlib" in sh and "aarch64-w64-mingw32" in sh and "#include <windows.h>" in sh,
          "source: build.sh sanitizers, wasm32 and ARM64 checks")
    codes = dict(re.findall(r"(APACK_[A-Z_]+) = (-?[0-9]+)", h))
    for name, v in (("OK", 0), ("ERR", -1), ("ERR_ARG", -2), ("ERR_NOMEM", -3), ("ERR_CORRUPT", -4), ("ERR_LIMIT", -5), ("ERR_UNSUPPORTED", -6),
                    ("ERR_IO", -7), ("ERR_PATH", -8), ("ERR_CHECKSUM", -9)):
        n += 1
        check(codes.get("APACK_" + name) == str(v), "source: APACK_%s is not %d" % (name, v))
    check(not os.path.exists(os.path.join(root, "third_party")), "source: third_party/ exists")
    rc, out, _ = run("git", "-C", root, "ls-files", "-s", "--", "build.sh", "*.py")
    if rc == 0 and out.strip():
        for line in out.splitlines():
            mode, path = line.split()[0], line.split("\t", 1)[1]
            n += 1
            first = read(os.path.join(root, path))[:2]
            check(mode == "100755" or first != b"#!", "source: %s starts with #! but is mode %s in git (git update-index --chmod=+x)" % (path, mode))
    skill = read(os.path.join(root, "skills/acuens-pack/SKILL.md")).decode()
    check(80 <= skill.count("\n") <= 130, "source: SKILL.md has %d lines (80 to 130)" % skill.count("\n"))
    log = read(os.path.join(root, "CHANGELOG.md")).decode()
    check(re.search(r"^## v1\.0\.0\b", log, re.M), "source: CHANGELOG.md lacks ## v1.0.0")
    if not FAILS:
        print("audit source: layout of %d files; headers on the allow-list (the public header: stddef.h and stdint.h); no math.h, libm call "
              "or -lm; no network, COM, other library's header or call, no other program started; no third_party/; no C library call in "
              "the library outside apk_os.c; no __int128; the public API and its error codes complete; Bash 3.2-safe build.sh, scripts "
              "executable in git; ASCII sources, UTF-8 documents, LF everywhere (%d checks)" % (len(LAYOUT), n))


# ---------------------------------------------------------------- workflows

PINS = {"actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
        "actions/attest-build-provenance": "4d101475d8b20a2381f78447822ac1eab6504dd8"}


def yaml_lines_ok(text, name):
    ok = True
    stack_block = None
    for i, line in enumerate(text.split("\n"), 1):
        if "\t" in line:
            ok = check(False, "workflows: %s:%d has a tab" % (name, i))
        s = line.strip()
        ind = len(line) - len(line.lstrip(" "))
        if stack_block is not None:
            if s and ind <= stack_block:
                stack_block = None
            else:
                continue
        if not s or s.startswith("#"):
            continue
        if ind % 2:
            ok = check(False, "workflows: %s:%d odd indentation" % (name, i))
        m = re.match(r"^(?:- )?([A-Za-z0-9_.-]+|'[^']*'|\"[^\"]*\"):(?:\s+(.*))?$", s)
        if m and m.group(2):
            v = re.sub(r"\s+#.*$", "", m.group(2))
            if v in ("|", ">", "|-", ">-"):
                stack_block = ind
            elif not (v[0] in "'\"[{" or re.match(r"^\$\{\{.*\}\}$", v)) and ": " in v:
                ok = check(False, "workflows: %s:%d an unquoted value with ': '" % (name, i))
    return ok


def audit_workflows(d):
    ci = read(os.path.join(d, "ci.yml")).decode()
    rel = read(os.path.join(d, "release.yml")).decode()
    for name, t in (("ci.yml", ci), ("release.yml", rel)):
        yaml_lines_ok(t, name)
        check(re.search(r"^on:\n  workflow_dispatch:", t, re.M) and not re.search(r"^\s+(push|pull_request|schedule):", t, re.M),
              "workflows: %s must start by hand only" % name)
        for use in re.findall(r"uses: (\S+)", t):
            act, _, ref = use.partition("@")
            check(act in PINS and ref == PINS[act], "workflows: %s uses %s not pinned to the agreed commit" % (name, use))
        check("ubuntu-24.04" in t and "macos-26" in t and "windows-latest" in t, "workflows: %s runners" % name)
        check("retention-days: 1" in t and "persist-credentials: false" in t, "workflows: %s artifact retention / credentials" % name)
        check(not re.search(r"(?i)pwsh|powershell|\.ps1\b|shell: cmd", t), "workflows: %s uses PowerShell or cmd" % name)
        check(re.search(r"^defaults:\n  run:\n    shell: bash$", t, re.M) or len(re.findall(r"^\s+(?:- )?run:", t, re.M)) == len(re.findall(r"^\s+shell: bash$", t, re.M)),
              "workflows: %s has a step without shell: bash" % name)
        check(re.search(r"^permissions:(?: \{\}|\n  contents: read)$", t, re.M), "workflows: %s must start with read-only permissions or none" % name)
    check("all_platforms" in ci and "CC: clang" in ci, "workflows: ci (Clang, all_platforms)")
    guard = "if: ${{ !inputs.dry_run && !github.event.repository.private }}"
    check(re.search(re.escape(guard) + r"\n\s+uses: actions/attest-build-provenance@", rel), "workflows: the attestation step lacks its guard: " + guard)
    check("REQUIRE_WASM: 1" in ci and "REQUIRE_WASM=1 ./build.sh audit wasm" in rel and "REQUIRE_WASM: 1" in rel,
          "workflows: the wasm32 audits must run with REQUIRE_WASM=1 (no green run without the module)")
    for needle in ("Extract release highlights", "### What's changed", "### Highlights", "**Full Changelog**", "release-changelog",
                   "SHA256SUMS.txt", "acuens-release.json", "attest-build-provenance", "dry_run", "APACK_VERSION",
                   "git archive", "gh release create", "acuens_pack-$TAG.wasm"):
        check(needle in rel, "workflows: release.yml lacks %r" % needle)
    try:
        import yaml  # noqa: F401  (only where installed)
        for name, t in (("ci.yml", ci), ("release.yml", rel)):
            yaml.safe_load(t)
        parsed = "PyYAML parses both"
    except ImportError:
        parsed = "PyYAML not installed: line checks only"
    if not FAILS:
        print("audit workflows: ci.yml and release.yml start by hand only, actions pinned to the agreed commits, ubuntu-24.04 / "
              "macos-26 / windows-latest, every step in bash, read-only by default, artifacts kept 1 day; release notes standard (CHANGELOG section, git log fallback, Full "
              "Changelog), SHA256SUMS.txt, acuens-release.json, the wasm32 module, SLSA attestation for public repositories; %s" % parsed)


# ---------------------------------------------------------------- privacy

PRIV = [("a Windows user directory", re.compile(rb"(?i)\b[a-z]:[/\\]+(?:users|home)[/\\]+[a-z0-9._-]+")),
        ("an MSYS drive path to a user directory", re.compile(rb"(?i)/[a-z]/(?:users|home)/[a-z0-9._-]+")),
        ("a Unix home directory", re.compile(rb"/(?:home|Users)/[a-z][a-z0-9._-]+/")),
        ("a GitHub token", re.compile(rb"github_pat_[A-Za-z0-9_]{20,}|\bgh[pousr]_[A-Za-z0-9]{30,}")),
        ("a private key", re.compile(rb"-----BEGIN [A-Z ]*PRIV" + rb"ATE KEY-----")),
        ("an API key", re.compile(rb"\bsk-[A-Za-z0-9]{32,}|\bAKIA[0-9A-Z]{16}\b"))]
EMAIL = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
EMAIL_OK = re.compile(rb"[0-9]+\+[a-z0-9-]+@users\.noreply\.github\.com|noreply@github\.com")
IDENTITY = "Acuens <367625276+acuens@users.noreply.github.com>"


def leaks(data):
    out = [what for what, rx in PRIV if rx.search(data)]
    out += ["an e-mail address %s" % m.group(0).decode("utf-8", "replace") for m in EMAIL.finditer(data) if not EMAIL_OK.fullmatch(m.group(0))]
    low = data.lower()
    out += ["the name of private code" for wd in banned_words() if wd.encode() in low]
    return out


def audit_privacy(root, any_author):
    nfiles = nobj = 0
    remotes = []
    for f in tracked(root):
        p = os.path.join(root, f)
        if os.path.isfile(p):
            nfiles += 1
            for what in leaks(read(p)):
                check(False, "privacy: %s in %s" % (what, f))
    rc, out, _ = run("git", "-C", root, "cat-file", "--batch-all-objects", "--batch-check")
    if rc == 0:
        for line in out.splitlines():
            sha = line.split()[0]
            rc2, body, _ = run("git", "-C", root, "cat-file", "-p", sha)
            nobj += 1
            for what in leaks(body.encode("utf-8", "replace")):
                check(False, "privacy: %s in git object %s" % (what, sha))
        rc, who, _ = run("git", "-C", root, "log", "--all", "--format=%an <%ae>%n%cn <%ce>")
        if not any_author:
            for w in set(who.split("\n")) - {""}:
                check(w == IDENTITY, "privacy: commit identity %s (want %s)" % (w, IDENTITY))
        rc, rem, _ = run("git", "-C", root, "remote", "-v")
        for name, url in sorted({tuple(ln.split()[:2]) for ln in rem.splitlines() if len(ln.split()) >= 2}):
            why = remote_problem(url, any_author)
            remotes.append(name if why else "%s %s" % (name, url))
            check(why is None, "privacy: remote %s: %s" % (name, why))  # the URL itself is never printed
    if not FAILS:
        print("audit privacy: %d tracked files and %d git objects without personal paths, tokens, keys, e-mail addresses other "
              "than GitHub noreply or the names of private code; %s; remotes: %s" % (nfiles, nobj, "any author accepted" if any_author else
                                                                                   "every commit by " + IDENTITY, ", ".join(remotes) or "none"))


OFFICIAL = re.compile(r"https://github\.com/acuens/pack(?:\.git)?/?")
CLEAN_URL = re.compile(r"(https://|ssh://git@|git@)[A-Za-z0-9.-]+(?::[0-9]+)?[:/][A-Za-z0-9._~/-]*")


def remote_problem(url, any_author):
    """None for a remote that may stay, else what is wrong with it"""
    if OFFICIAL.fullmatch(url):
        return None
    if not any_author:
        return "only https://github.com/acuens/pack before the first push (AUDIT_IDENTITY=0 for other clones)"
    m = CLEAN_URL.fullmatch(url)
    if not m:
        return "not a plain https:// or git@ URL (credentials, a query, a local path?)"
    found = leaks(url[len(m.group(1)):].encode("utf-8"))
    return found[0] if found else None


def remote_selftest():
    """the privacy audit on a throwaway repository with clean and with leaking remotes: exit codes as expected"""
    if not tool("git"):
        print("audit privacy remotes: self-test skipped (no git)")
        return
    token, at, gh, users, home = "ghp_" + "Z" * 36, "@", "github.com/acuens/pack", "/Us" + "ers/someone/", "/ho" + "me/someone/"
    cases = [(None, False, 0), ("https://%s.git" % gh, False, 0), ("https://%s.git" % gh, True, 0), ("https://" + gh, True, 0),
             ("https://github.com/someone/fork.git", True, 0), ("git" + at + "github.com:acuens/pack.git", True, 0),
             ("https://github.com/someone/fork.git", False, 1), ("https://x-access-token:" + token + at + gh, True, 1),
             ("https://" + token + at + gh, True, 1), ("https://user:secret" + at + gh, True, 1),
             ("https://%s.git?access_token=%s" % (gh, token), True, 1), ("C:" + users + "pack", True, 1),
             (home + "pack.git", True, 1), ("file:///srv/git/pack.git", True, 1), ("../pack", True, 1),
             ("https://github.com/someone" + at + "example.com/pack", True, 1)]
    base = os.path.abspath("build")
    os.makedirs(base, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="remote-audit-", dir=base)
    name, mail = IDENTITY[:-1].split(" <")
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME=name, GIT_AUTHOR_EMAIL=mail,
               GIT_COMMITTER_NAME=name, GIT_COMMITTER_EMAIL=mail)
    bad = 0
    try:
        with open(os.path.join(tmp, "README"), "w") as f:
            f.write("remote audit fixture" + chr(10))
        for cmd in (["init", "-q"], ["add", "README"], ["commit", "-q", "-m", "fixture"]):
            subprocess.run(["git", "-C", tmp] + cmd, env=env, check=True, capture_output=True)
        for url, aa, want in cases:
            subprocess.run(["git", "-C", tmp, "remote", "remove", "origin"], env=env, capture_output=True)
            if url:
                subprocess.run(["git", "-C", tmp, "remote", "add", "origin", url], env=env, check=True, capture_output=True)
            p = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--privacy", tmp, "--no-selftest"] +
                               (["--any-author"] if aa else []), env=env, capture_output=True)
            got = 0 if p.returncode == 0 else 1
            leaked = token.encode() in p.stdout + p.stderr
            if got != want or leaked:
                bad += 1
                check(False, "privacy self-test: remote case %d (%s) exit %d, want %d%s" % (
                    cases.index((url, aa, want)) + 1, "--any-author" if aa else "default", got, want, ", token printed" if leaked else ""))
    finally:
        def unlock(fn, path, _):
            os.chmod(path, 0o700)
            fn(path)
        shutil.rmtree(tmp, onerror=unlock)
    if not bad:
        print("audit privacy remotes: %d cases on a scratch repository: no remote and https://github.com/acuens/pack(.git) pass, "
              "with --any-author clean https:// and git@ remotes pass; tokens, passwords, queries, local paths and e-mail "
              "addresses fail (exit 1, the URL never printed)" % len(cases))


def main(argv):
    a = argv[1:]
    if not a:
        print(__doc__)
        return 2
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    i = 0
    any_author = "--any-author" in a
    while i < len(a):
        if a[i] == "--binaries":
            osname = a[a.index("--os") + 1]
            cli_max = int(a[a.index("--cli-max") + 1])
            gmax = a[a.index("--glibc-max") + 1] if "--glibc-max" in a else "2.34"
            audit_binaries(a[i + 1], osname, cli_max, gmax)
            i += 2
        elif a[i] == "--source":
            audit_source(a[i + 1])
            i += 2
        elif a[i] == "--workflows":
            audit_workflows(a[i + 1])
            i += 2
        elif a[i] == "--privacy":
            audit_privacy(a[i + 1], any_author)
            if "--no-selftest" not in a:
                remote_selftest()
            i += 2
        elif a[i] == "--wasm":
            audit_wasm(a[i + 1], int(a[a.index("--wasm-max") + 1]), os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "include",
                                                                                 "acuens_pack.h"))
            i += 2
        else:
            i += 1
    if FAILS:
        print("audit: %d failures" % len(FAILS))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

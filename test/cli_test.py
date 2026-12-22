#!/usr/bin/env python3
"""The acuens-pack command line: options, --json anywhere, exit codes 0 / 1 / 2, limits, hostile
archives, files that stay whole; and the same bytes from every build: each output against
test/golden.json (one file for all systems and compilers) and against a second build (--cli2).

  python -I test/cli_test.py --cli build/acuens-pack [--cli2 build/acuens-pack-alt] [--work build/cli]
                             [--golden test/golden.json] [--update-golden] [--jobs N]
"""
import argparse
import concurrent.futures
import gzip
import hashlib
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import threading
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
WINDOWS = os.name == "nt"
LOCK = threading.Lock()
CHECKS = [0]
FAILS = []
CLI = [""]
WORK = [""]


def check(ok, what):
    with LOCK:
        CHECKS[0] += 1
        if not ok:
            FAILS.append(what)
            print("FAIL " + what)
    return ok


def run(*args, cli=None, cwd=None):
    p = subprocess.run([cli or CLI[0]] + [str(a) for a in args], stdin=subprocess.DEVNULL, capture_output=True, timeout=300, cwd=cwd)
    return p.returncode, p.stdout, p.stderr


def no_dup(pairs):
    d = dict(pairs)
    assert len(d) == len(pairs), "a key twice"
    return d


def answer(rc, out, err, want, what):
    """one RFC 8259 object on one line and nothing on stderr"""
    try:
        text = out.decode("utf-8")
        assert text.endswith("}\n") and text.count("\n") == 1 and "\r" not in text and err == b"" and not any(ord(c) < 32 for c in text[:-1])
        j = json.loads(text, object_pairs_hook=no_dup, parse_constant=lambda c: 1 / 0)
        assert list(j)[:4] == ["schema", "version", "command", "ok"] and j["schema"] == "acuens-pack/1" and j["version"] == "1.0.0"
        assert j["ok"] is (rc == 0) and ("error" in j) == (rc != 0) and (rc == 0 or (isinstance(j["error"], str) and j["error"]))
    except (AssertionError, ValueError, ZeroDivisionError, UnicodeDecodeError) as e:
        check(False, "%s: exit %d, %r, stderr %r: %s" % (what, rc, out[:300], err[:200], e))
        return {}
    check(rc == want, "%s: exit %d, want %d: %s" % (what, rc, want, j.get("error", "")))
    return j


def ask(*args, want=0, cli=None, cwd=None):
    """with --json; the object"""
    return answer(*run(*args, "--json", cli=cli, cwd=cwd), want, " ".join(str(a) for a in args)[-160:])


def path(*names):
    p = os.path.join(WORK[0], *names)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    return p


def write(p, data):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)
    return p


def read(p):
    with open(p, "rb") as f:
        return f.read()


def tree(d):
    return sorted(os.path.relpath(os.path.join(a, f), d).replace(os.sep, "/") for a, _, fs in os.walk(d) for f in fs)


def corpora():
    """the same on every system: no library's random numbers"""
    x = 12345
    text, rec, noise = bytearray(), bytearray(), bytearray()
    words = [w.encode() for w in "the chunk store keeps every page once and names it by its hash \u4e2d\u6587 \u6570\u636e 0x7f3a return static const uint8_t size_t if for while".split(" ")]
    while len(text) < 1300000:
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        text += words[(x >> 12) % len(words)] + (b"\n" if x >> 27 == 3 else b" ")
    for i in range(20000):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        rec += i.to_bytes(4, "little") + bytes(6) + (x >> 20).to_bytes(2, "little") + b"\x01\x00\xff\xff"
    for i in range(40000):
        x = (x * 1103515245 + 12345) & 0x7FFFFFFF
        noise.append(x >> 16 & 255)
    return {"text": bytes(text), "records": bytes(rec), "noise": bytes(noise), "zeros": bytes(500000), "small": bytes(text[:700]), "one": b"1", "empty": b""}


# ---------------------------------------------------------------- the command line

def test_usage():
    f = write(path("usage", "in.txt"), b"some text " * 50)
    o, z = path("usage", "out"), path("usage", "a.zip")
    ask("create", "-o", z, f)
    bad = [[], ["bogus"], ["--bogus"], ["-x"], ["hash"], ["compress", f], ["compress", "-o", o], ["compress", f, "-o"], ["compress", f, f, "-o", o],
           ["compress", f, "-o", o, "-o", o], ["compress", f, "-o", o, "-l", "10"], ["compress", f, "-o", o, "-l", "-1"], ["compress", f, "-o", o, "-l", "x"],
           ["compress", f, "-o", o, "-l", ""], ["compress", f, "-o", o, "-l", "3x"], ["compress", f, "-o", o, "-l", "99999999999999999999999"],
           ["compress", f, "-o", o, "-l", "3", "--level", "3"], ["compress", f, "-o", o, "-f", "zip"], ["compress", f, "-o", o, "-f", "lz4"],
           ["compress", f, "-o", o, "--max-out", "5"], ["compress", f, "-o", "-o"], ["compress", f, "-o", "-"], ["compress", f, "-o", o, "-f", "gzip", "--dict", f],
           ["compress", f, "-o", o, "-f", "gzip", "--no-checksum"], ["compress", "", "-o", o], ["decompress", f, "-o", o, "--max-out", "0"],
           ["decompress", f, "-o", o, "--max-out", "1.5"], ["decompress", f, "-o", o, "-l", "3"], ["decompress", f, "-o", o, "-f", "tar"],
           ["decompress", f, "-o", o, "-f", "gzip", "--dict", f], ["list"], ["list", z, z], ["list", z, "-f", "gzip"], ["list", z, "-C", "x"], ["extract", z], ["extract", "-C", "x"],
           ["extract", z, "-C"], ["create", f], ["create", "-o", z], ["create", "-o", o, f], ["create", "-o", z + ".tar", "--method", "zstd", f],
           ["create", "-o", z, "--method", "lzma", f], ["hash", f, "-a", "md5"], ["hash", f, "-a", "crc32", "--xof", "64"], ["hash", f, "--xof", "0"],
           ["hash", f, f], ["chunk", f, "--min", "63"], ["chunk", f, "--min", "70000"], ["chunk", f, "--avg", "4", "--min", "64"],
           ["chunk", f, "--max", "4294967296"], ["chunk", f, "--max", "1073741825"], ["--selftest", "x"], ["--bench", "x"], ["compress", "--", f, "-o", o]]
    for a in bad:
        rc, out, err = run(*a)
        check(rc == 2 and out == b"" and err.startswith(b"acuens-pack: ") and err.count(b"\n") == 1 and b"\r" not in err, "%s: exit %d, %r, %r" % (a, rc, out[:80], err[:200]))
        ask(*(["--json"] + a if "--" in a else a), want=2) if "--" not in a else answer(*run("--json", *a), 2, str(a))
    check(not os.path.exists(o), "a command line error wrote a file")
    for a in ("--version", "-V"):
        for more in ([], ["--json"]):
            check(run(a, *more) == (0, b"acuens-pack 1.0.0\n", b"") and run(*more, a)[1] == b"acuens-pack 1.0.0\n", a)
    for a in ("--help", "-h"):
        rc, out, err = run(a)
        check(rc == 0 and err == b"" and all(c in out for c in (b"compress", b"decompress", b"list", b"extract", b"create", b"hash", b"chunk", b"--selftest", b"--bench")), a)
    # --json wherever it stands gives the same answer
    for a in (["hash", f, "-a", "xxh64"], ["compress", f, "-o", o, "-f", "gzip", "-l", "9"], ["chunk", f, "--avg", "300", "--min", "64"], ["list", z], ["hash", "missing"],
              ["compress", f, "-o", o, "-l", "77"]):
        seen = {run(*a[:i], "--json", *a[i:])[:2] for i in range(len(a) + 1) if i == 0 or a[i - 1] not in ("-a", "-o", "-f", "-l", "--avg", "--min")}
        check(len(seen) == 1, "--json at any place: %s: %s" % (a, seen))
    check(run("hash", "--json", "--json", f)[0] in (0, 2), "--json twice")
    # after -- everything is a path; a value may not start with -
    d = path("usage", "dash", "x")
    write(os.path.join(os.path.dirname(d), "-l"), b"dash")
    write(os.path.join(os.path.dirname(d), "--json"), b"json")
    j = ask("hash", "-a", "crc32", cwd=os.path.dirname(d), want=2)
    check("no input" in j.get("error", ""), "no input")
    for name, data in (("-l", b"dash"), ("--json", b"json")):
        rc, out, err = run("hash", "-a", "crc32", "--", name, cwd=os.path.dirname(d))
        check((rc, out) == (0, b"%08x  %s\n" % (zlib.crc32(data), name.encode())), "hash -- %s" % name)
    j = answer(*run("--json", "create", "-o", "x.zip", "--", "-l", "--json", cwd=os.path.dirname(d)), 0, "create -- -l --json")
    check(zipfile.ZipFile(os.path.join(os.path.dirname(d), "x.zip")).namelist() == ["--json", "-l"], "names that look like options")


def test_codecs(data):
    dic = os.path.join(HERE, "vectors", "trained.dict")
    unpack = {"gzip": gzip.decompress, "zlib": zlib.decompress, "deflate": lambda b: zlib.decompress(b, -15)}
    for name, d in data.items():
        f = write(path("codec", name), d)
        for fmt, ext in (("zstd", ".zst"), ("gzip", ".gz"), ("zlib", ".zz"), ("deflate", ".deflate")):
            z, back = path("codec", name + ext), path("codec", name + ext + ".back")
            j = ask("compress", f, "-o", z)  # by extension
            check(j.get("format") == fmt and j.get("level") == (3 if fmt == "zstd" else 6) and j.get("input_bytes") == len(d) and j.get("output_bytes") == os.path.getsize(z),
                  "compress %s: %s" % (name + ext, j))
            if fmt in unpack:
                check(unpack[fmt](read(z)) == d, "Python reads our %s" % (name + ext))
            j = ask("decompress", z, "-o", back)  # by content, raw Deflate by extension
            check(j.get("format") == fmt and j.get("output_bytes") == len(d) and read(back) == d, "decompress %s: %s" % (name + ext, j))
            if len(d) > 1:
                os.remove(back)
                ask("decompress", z, "-o", back, "--max-out", len(d) - 1, want=1)
                check(not os.path.exists(back), "a file is left after --max-out")
                ask("decompress", z, "-o", back, "--max-out", len(d))
    z, back = path("codec", "d.zst"), path("codec", "d.back")
    small = path("codec", "small")
    ask("compress", small, "-o", z, "--dict", dic)
    n = os.path.getsize(z)
    ask("decompress", z, "-o", back, "--dict", dic)
    check(read(back) == data["small"], "with a dictionary")
    ask("decompress", z, "-o", back, want=1)
    check(read(back) == data["small"], "the old output stays after a failure")
    ask("compress", small, "-o", z, "--no-checksum")
    ask("compress", small, "-o", back)
    check(os.path.getsize(z) == os.path.getsize(back) - 4 and n != os.path.getsize(z), "--no-checksum")
    # errors: exit 1, and no output file
    text = path("codec", "text")
    bad = read(path("codec", "text.gz"))
    for what, b in (("cut", bad[:-9]), ("trailer", bad[:-8] + b"\0\0\0\0" + bad[-4:]), ("garbage behind", bad + b"x"), ("empty", b""), ("text", b"no archive at all")):
        b = write(path("codec", "bad.gz"), b)
        o = path("codec", "never")
        for a in ([], ["-f", "gzip"]):
            ask("decompress", b, "-o", o, *a, want=1)
            rc, out, err = run("decompress", b, "-o", o, *a)
            check(rc == 1 and not out and err.startswith(b"acuens-pack: ") and not os.path.exists(o), "decompress %s: %d %r" % (what, rc, err))
    ask("compress", path("codec", "missing"), "-o", path("codec", "never"), want=1)
    ask("compress", text, "-o", path("codec", "no", "such") + os.sep + "dir" + os.sep + "x", want=1)
    ask("compress", WORK[0], "-o", path("codec", "never"), want=1)
    ask("compress", text, "-o", WORK[0], want=1)
    ask("compress", small, "-o", path("codec", "never"), "--dict", path("codec", "empty"), want=1)
    ask("compress", small, "-o", path("codec", "never"), "--dict", path("codec", "missing"), want=1)
    check(not os.path.exists(path("codec", "never")), "an output after an error")
    same = write(path("codec", "same"), data["text"])  # the output may be the input
    ask("compress", same, "-o", same)
    ask("decompress", same, "-o", same)
    check(read(same) == data["text"], "in place")
    # gzip keeps name and time; with --deterministic it does not
    ask("compress", small, "-o", z, "-f", "gzip")
    b = read(z)
    check(b[3] == 8 and b[10:16] == b"small\0" and b[4:8] != bytes(4), "gzip header")
    ask("compress", small, "-o", z, "-f", "gzip", "--deterministic")
    check(read(z)[:10] == b"\x1f\x8b\x08\0\0\0\0\0\0\xff" or read(z)[3:8] == bytes(5), "gzip header, deterministic: %r" % read(z)[:10])
    if not WINDOWS and os.path.exists("/dev/full"):
        ask("compress", text, "-o", "/dev/full", want=1)
        ask("compress", text, "-o", "/dev/null")
        with open("/dev/full", "wb") as full:
            check(subprocess.run([CLI[0], "hash", text], stdout=full, stderr=subprocess.DEVNULL).returncode == 1, "stdout on a full disk")
    elif WINDOWS:
        ask("compress", text, "-o", "NUL")


def test_hash(data):
    import binascii
    for name, d in data.items():
        f = write(path("hash", name), d)
        for alg, want in (("crc32", "%08x" % binascii.crc32(d)), ("adler32", "%08x" % zlib.adler32(d))):
            check(ask("hash", f, "-a", alg).get("hash") == want and run("hash", f, "-a", alg)[1] == ("%s  %s\n" % (want, f)).encode(), "%s of %s" % (alg, name))
    rows = {int(r.split()[0]): r.split()[1] for r in open(os.path.join(HERE, "vectors", "blake3.txt"))}
    for n, want in rows.items():
        f = write(path("hash", "v%d" % n), bytes(i % 251 for i in range(n)))
        check(ask("hash", f).get("hash") == want[:64] and ask("hash", f, "--xof", 131).get("hash") == want, "BLAKE3 of %d bytes" % n)
    f = write(path("hash", "check"), b"123456789")
    check(ask("hash", f, "-a", "crc32c").get("hash") == "e3069283", "CRC-32C")
    f = write(path("hash", "abc"), b"abc")
    check(ask("hash", f, "-a", "xxh64").get("hash") == "44bc2cf5ad770999", "XXH64")
    check(len(ask("hash", f, "--xof", 1 << 20).get("hash", "")) == 2 << 20, "1 MiB of BLAKE3 output")
    f = path("hash", "text")
    j = ask("chunk", f)
    at = 0
    for c in j.get("chunks", []):
        check(c["offset"] == at and 0 < c["length"] <= 65536, "a chunk at %d" % at)
        at += c["length"]
    check(at == len(data["text"]) == j.get("bytes") and j.get("count") == len(j.get("chunks", [])) and (j.get("min"), j.get("avg"), j.get("max")) == (4096, 16384, 65536), "chunks add up")
    first = write(path("hash", "first"), data["text"][:j["chunks"][0]["length"]])
    check(ask("hash", first).get("hash") == j["chunks"][0]["blake3"], "a chunk's BLAKE3")
    moved = ask("chunk", write(path("hash", "moved"), data["text"][:5000] + b"!" + data["text"][5000:]))
    old = {c["blake3"] for c in j["chunks"]}
    kept = sum(c["length"] for c in moved["chunks"] if c["blake3"] in old)
    check(kept * 100 >= len(data["text"]) * 90, "one byte more: %d of %d bytes in chunks known already" % (kept, len(data["text"])))
    check(ask("chunk", path("hash", "empty")).get("count") == 0, "no chunk of nothing")


# ---------------------------------------------------------------- archives

FILES = {"b/two.txt": b"two " * 1000, "a.txt": b"a", "b/c/\u4e2d\u6587 \u540d.txt": b"\xe4\xb8\xad" * 300, "empty": b"", "B.txt": b"capital"}


def make_tree(d, when=1600000000):
    for n in (list(FILES) if when % 2 else reversed(list(FILES))):  # another order on disk
        p = write(os.path.join(d, *n.split("/")), FILES[n])
        os.utime(p, (when, when))
    os.makedirs(os.path.join(d, "void"), exist_ok=True)
    return d


def test_archives():
    for ext, args in ((".zip", []), (".zip", ["--method", "zstd", "-l", "9"]), (".zip", ["--method", "store"]), (".tar", []), (".tar.gz", ["-l", "9"]), (".tgz", []), (".tar.zst", []),
                      (".tzst", ["-l", "1"])):
        base = path("arc", "%s%d" % (ext[1:], len(args)), "x")
        base = os.path.dirname(base)
        src = make_tree(os.path.join(base, "src"))
        a = os.path.join(base, "a" + ext)
        j = ask("create", "-o", a, *args, "src", cwd=base)
        check((j.get("files"), j.get("directories"), j.get("archive_bytes")) == (5, 4, os.path.getsize(a)), "create %s: %s" % (ext, j))
        j = ask("list", a)
        names = [e["name"] for e in j.get("entries", [])]
        check(sorted(n for n in names if n[-1] != "/") == sorted("src/" + n for n in FILES) and names == sorted(names, key=lambda n: n.encode()) and
              all(e["mtime"] in (1600000000,) for e in j["entries"] if e["type"] == "file" and ".zip" not in ext) and j.get("count") == 9, "list %s: %s" % (ext, names))
        check(run("list", a)[1].count(b"\n") == 10, "list as text")
        out = os.path.join(base, "out")
        j = ask("extract", a, "-C", out)
        check(j.get("files") == 5 and all(read(os.path.join(out, "src", *n.split("/"))) == d for n, d in FILES.items()) and os.path.isdir(os.path.join(out, "src", "void")),
              "extract %s: %s" % (ext, j))
        check(abs(os.path.getmtime(os.path.join(out, "src", "a.txt")) - 1600000000) <= 2, "the time of an extracted file, %s" % ext)
        one = os.path.join(base, "one")
        ask("extract", a, "-C", one, "src/b")
        check(tree(one) == sorted("src/" + n for n in FILES if n.startswith("b/")), "extract a folder: %s" % tree(one))
        two = os.path.join(base, "two")
        ask("extract", a, "-C", two, "src/a.txt", "src/empty")
        check(tree(two) == ["src/a.txt", "src/empty"], "extract members: %s" % tree(two))
        ask("extract", a, "-C", two, "src/a", want=1)
        big = os.path.join(base, "big")
        ask("extract", a, "-C", big, "--max-out", 3999, want=1)
        ask("extract", a, "-C", big, "--max-total", 4800, want=1)
        ask("extract", a, "-C", big, "--max-out", 4000, "--max-total", 4908 if ".zip" == ext else 30000)  # of a TAR its headers count too
        check(not [n for n in tree(base) if ".apk-" in n], "temporary files")
        b = read(a)
        ask("create", "-o", a, *args, "src", "a" + ext, cwd=base)  # the archive itself is left out
        check(len(ask("list", a).get("entries", [])) == 9, "an archive inside itself")
        write(a + ".cut" + ext, b[:len(b) // 2])
        ask("list", a + ".cut" + ext, want=1)
        shutil.rmtree(src)
    ask("list", path("codec", "text"), want=1)
    ask("list", path("arc", "missing.zip"), want=1)
    ask("create", "-o", path("arc", "never.zip"), path("arc", "missing"), want=1)
    check(not os.path.exists(path("arc", "never.zip")), "an archive after an error")
    # .. and drives in the paths given are cut off, never stored
    d = os.path.dirname(write(path("arc", "up", "in", "f"), b"f"))
    ask("create", "-o", path("arc", "up.zip"), os.path.join("..", "in", "f"), cwd=d)
    names = zipfile.ZipFile(path("arc", "up.zip")).namelist()
    check(names and not any(".." in n or ":" in n or n[0] in "/\\" for n in names), "names from ..: %s" % names)


def hostile(kind, name, target=None, data=b"evil"):
    b = io.BytesIO()
    if kind == "zip":
        with zipfile.ZipFile(b, "w") as z:
            i = zipfile.ZipInfo("x")
            i.filename = name  # past ZipInfo's own cleaning
            i.create_system = 3
            i.external_attr = ((stat.S_IFLNK | 0o777) if target is not None else (stat.S_IFREG | 0o644)) << 16
            z.writestr(i, target if target is not None else data)
    else:
        with tarfile.open(fileobj=b, mode="w:gz" if kind == "tar.gz" else "w", format=tarfile.PAX_FORMAT) as t:
            i = tarfile.TarInfo(name)
            if target is not None:
                i.type, i.linkname = tarfile.SYMTYPE, target
                t.addfile(i)
            else:
                i.size = len(data)
                t.addfile(i, io.BytesIO(data))
    return b.getvalue()


def linked(kind, entries):
    """an archive of links: (type, name, target)"""
    b = io.BytesIO()
    if kind == "zip":
        with zipfile.ZipFile(b, "w") as z:
            for _, name, target in entries:
                i = zipfile.ZipInfo("x")
                i.filename, i.create_system, i.external_attr = name, 3, (stat.S_IFLNK | 0o777) << 16
                z.writestr(i, target)
    else:
        with tarfile.open(fileobj=b, mode="w:gz" if kind == "tar.gz" else "w", format=tarfile.USTAR_FORMAT) as t:
            for kind_of, name, target in entries:
                i = tarfile.TarInfo(name)
                i.type, i.linkname = kind_of, target
                t.addfile(i)
    return b.getvalue()


def shared_zip(n):
    """n entries in a row, as the directory tells; the local headers put the data of each at the end"""
    plain = bytes(1 << 20)
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    data = c.compress(plain) + c.flush()
    crc, step = zlib.crc32(plain), 30 + 3 + len(data)
    body, directory = b"", b""
    for i in range(n):
        name = b"%03d" % i
        same = struct.pack("<HHHHHIIIHH", 20, 0, 8, 0, 33, crc, len(data), len(plain), 3, 0)
        body += b"PK\3\4" + same[:-2] + struct.pack("<H", (n - 1 - i) * step) + name + data
        directory += b"PK\1\2" + struct.pack("<H", 0x314) + same + struct.pack("<HHHII", 0, 0, 0, 0o100644 << 16, i * step) + name
    return body + directory + b"PK\5\6" + struct.pack("<HHHHIIH", 0, 0, n, n, len(directory), len(body), 0)


def test_hostile():
    names = ["../evil", "a/../../evil", "/evil", "..\\evil", "C:\\evil", "C:evil", "\\\\host\\share\\evil", "\\evil", "a/.."]
    for kind in ("zip", "tar", "tar.gz"):
        for i, n in enumerate(names):
            a = write(path("evil", kind, "%d" % i, "a." + kind), hostile(kind, n))
            out = os.path.join(os.path.dirname(a), "in", "out")
            j = ask("list", a)
            check(j.get("entries", [{}])[0].get("unsafe") is True, "list marks %r in %s" % (n, kind))
            ask("extract", a, "-C", out, want=1)
            check(tree(os.path.dirname(a)) == ["a." + kind], "%r in %s: %s" % (n, kind, tree(os.path.dirname(a))))
        a = write(path("evil", kind, "link", "a." + kind), hostile(kind, "link", "../../outside"))
        ask("extract", a, "-C", path("evil", kind, "link", "out", "x"), want=1)
        check(tree(path("evil", kind, "link", "x")[:-2]) == ["a." + kind], "a link out of the archive")
        a = write(path("evil", kind, "good", "a." + kind), hostile(kind, "d/link", "../inside"))
        j = ask("extract", a, "-C", path("evil", kind, "good", "out", "x"))
        check((j.get("links"), j.get("skipped")) == ((0, 1) if WINDOWS else (1, 0)), "a link inside: %s" % j)
    # links that POSIX and Windows place at different depths, and a hard link that would move one up
    sym, hard, deep = tarfile.SYMTYPE, tarfile.LNKTYPE, "a/b/c/sym"
    for i, (what, entries, kinds) in enumerate((
            ("a link named with backslashes", [(sym, "a\\b\\c\\sym", "../../../secret")], ("zip", "tar", "tar.gz")),
            ("a link named .\\", [(sym, "d/.\\", "../secret")], ("zip", "tar")),
            ("a link through one named .\\", [(sym, "d/k", ".."), (sym, "d/.\\", "k"), (sym, "d/leak", ".\\/../secret")], ("zip", "tar")),
            ("a hard link to a link", [(sym, deep, "../../../secret"), (hard, "leak", deep)], ("tar", "tar.gz")),
            ("a hard link to a link that was there", [(hard, "leak", "there")], ("tar",)),
            ("a hard link to a directory", [(hard, "leak", "real")], ("tar",)))):
        for kind in kinds:
            base = path("evil", "links", "%d-%s" % (i, kind), "secret")
            write(base, b"secret")
            base = os.path.dirname(base)
            out = os.path.join(base, "out")
            os.makedirs(os.path.join(out, "real"))
            if not WINDOWS:
                os.symlink("../secret", os.path.join(out, "there"))
            a = write(os.path.join(base, "a." + kind), linked(kind, entries))
            j = ask("extract", a, "-C", out, want=1)
            if not WINDOWS:
                check("unsafe path" in j.get("error", ""), "%s in %s: %s" % (what, kind, j))
            made = [os.path.join(d, n) for d, ds, fs in os.walk(out) for n in ds + fs]
            leaks = [os.path.relpath(p, out) for p in made if os.path.realpath(p) == os.path.realpath(os.path.join(base, "secret")) and os.path.basename(p) != "there"]
            check(not leaks and not os.path.lexists(os.path.join(out, "leak")), "%s in %s leads out: %s" % (what, kind, leaks))
    # 60 entries whose local extra fields all end at one and the same MiB of zeros
    a = write(path("evil", "shared.zip"), shared_zip(60))
    check(len(ask("list", a).get("entries", [])) == 60, "the directory of a quadratic bomb")
    ask("extract", a, "-C", path("evil", "shared", "x")[:-2], want=1)
    check(not tree(path("evil", "shared", "x")[:-2]), "a quadratic bomb: %s" % tree(path("evil", "shared", "x")[:-2]))
    bomb = write(path("evil", "bomb.zip"), b"")
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as z:
        for i in range(5):
            z.writestr("%d" % i, bytes(20 << 20))
    ask("extract", bomb, "-C", path("evil", "bomb", "x"), "--max-out", 1 << 20, want=1)
    ask("extract", bomb, "-C", path("evil", "bomb", "x"), "--max-total", 50 << 20, want=1)
    check(sum(os.path.getsize(os.path.join(path("evil", "bomb", "x"), n)) for n in tree(path("evil", "bomb", "x"))) <= 50 << 20, "a bomb wrote more than --max-total")
    if not WINDOWS:  # through a link that is there already, and permissions
        d = path("evil", "through", "out", "x")[:-2]
        os.makedirs(os.path.join(d, "in"), exist_ok=True)
        os.makedirs(path("evil", "through", "target", "x")[:-2], exist_ok=True)
        os.symlink("../target", os.path.join(d, "door"))
        ask("extract", write(path("evil", "through", "a.tar"), hostile("tar", "door/evil")), "-C", d, want=1)
        check(not tree(path("evil", "through", "target", "x")[:-2]), "a file through a link")
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w") as t:
            for n, mode in (("run", 0o4755), ("private", 0o600)):
                i = tarfile.TarInfo(n)
                i.mode = mode
                t.addfile(i)
        ask("extract", write(path("evil", "mode.tar"), b.getvalue()), "-C", path("evil", "mode", "x")[:-2])
        modes = [stat.S_IMODE(os.stat(path("evil", "mode", n)).st_mode) for n in ("run", "private")]
        check(modes[0] & 0o4000 == 0 and modes[0] & 0o100 and modes[1] == 0o600, "modes %s" % [oct(m) for m in modes])


def test_reports():
    j = ask("--selftest")
    check(len(j.get("tests", [])) == 8, "--selftest")
    rc, out, err = run("--selftest")
    check(rc == 0 and out.count(b"ok   ") == 8 and b"FAIL" not in out and err == b"", "--selftest as text")
    j = ask("--bench")
    check([r["name"] for r in j.get("results", [])] == ["blake3", "deflate-6", "inflate", "zstd-3", "unzstd", "fastcdc"] and isinstance(j.get("gates_met"), bool), "--bench: %s" % j)


# ---------------------------------------------------------------- the same bytes from every build

def outputs(data, cli2):
    """name -> BLAKE3 of what this build writes, the second build's compared on the way"""
    jobs = []
    for name in data:
        f = write(path("golden", "in", name), data[name])
        for fmt in ("zstd", "gzip", "zlib", "deflate"):
            for level in range(10):
                jobs.append(("compress %s %s %d" % (name, fmt, level), ["compress", f, "-f", fmt, "-l", level, "--deterministic"]))
        if len(data[name]) < 100000:
            for level in (1, 3, 5, 9):
                jobs.append(("compress %s zstd %d dictionary" % (name, level), ["compress", f, "-l", level, "--dict", os.path.join(HERE, "vectors", "trained.dict")]))
    one, two = make_tree(path("golden", "one", "x")[:-2], 1600000000), make_tree(path("golden", "two", "x")[:-2], 1700000001)
    for d in (one, two):
        write(os.path.join(d, "text"), data["text"])
        write(os.path.join(d, "large"), data["text"] * 4)  # a ZIP entry over 4 MiB streams
    for fmt, methods in (("zip", ("store", "deflate", "zstd")), ("tar", (None,)), ("tar.gz", (None,)), ("tar.zst", (None,))):
        for m in methods:
            for level in ((None,) if fmt == "tar" or m == "store" else (1, 6, 9)):
                a = ["create", "-f", fmt, "--deterministic"] + (["--method", m] if m else []) + (["-l", level] if level else [])
                jobs.append(("create %s %s %s" % (fmt, m or "-", level or "-"), a))

    def job(k):
        what, a = jobs[k]
        seen = []
        for i, (cli, d) in enumerate(((CLI[0], one), (cli2 or CLI[0], two))):
            if i and not cli2 and a[0] == "compress":
                break
            o = path("golden", "out", "%d.%d" % (k, i))
            if a[0] == "create":  # other times, another order on disk
                r = run(*a, "-o", o, ".", cli=cli, cwd=d)
            else:
                r = run(*a, "-o", o, cli=cli)
            if not check(r[0] == 0, "%s: %r" % (what, r[2])):
                return what, ""
            seen.append(hashlib.sha256(read(o)).hexdigest())
            if i == 0:
                size = os.path.getsize(o)
            os.remove(o)
        check(len(set(seen)) == 1, "%s: the two builds or two runs differ" % what)
        return what, "%d %s" % (size, seen[0][:32])
    with concurrent.futures.ThreadPoolExecutor(ARGS.jobs) as pool:
        return dict(pool.map(job, range(len(jobs))))


def main():
    global ARGS
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--cli2")
    ap.add_argument("--work", default="build/cli")
    ap.add_argument("--golden", default=os.path.join(HERE, "golden.json"))
    ap.add_argument("--update-golden", action="store_true")
    ap.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 2))
    ARGS = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    CLI[0], WORK[0] = os.path.abspath(ARGS.cli), os.path.abspath(ARGS.work)
    cli2 = os.path.abspath(ARGS.cli2) if ARGS.cli2 else None
    shutil.rmtree(WORK[0], ignore_errors=True)
    os.makedirs(WORK[0])
    data = corpora()
    write(path("codec", "text"), data["text"])
    with concurrent.futures.ThreadPoolExecutor(ARGS.jobs) as pool:
        for f in [pool.submit(test_usage), pool.submit(test_codecs, data), pool.submit(test_hash, data), pool.submit(test_archives), pool.submit(test_hostile), pool.submit(test_reports)]:
            f.result()
    made = outputs(data, cli2)
    if ARGS.update_golden:
        with open(ARGS.golden, "w", newline="\n") as f:
            f.write("{\n" + ",\n".join('  %s: %s' % (json.dumps(k), json.dumps(v)) for k, v in made.items()) + "\n}\n")
    with open(ARGS.golden) as f:
        golden = json.load(f)
    check(set(golden) == set(made), "golden.json has other cases")
    for k, v in made.items():
        check(golden.get(k) == v, "%s: %s, golden.json has %s" % (k, v, golden.get(k)))
    left = [n for n in tree(WORK[0]) if ".apk-" in n]
    check(not left, "temporary files: %s" % left[:3])
    print("cli_test: %d checks, %d failures; %d outputs as in golden.json%s" %
          (CHECKS[0], len(FAILS), len(made), ", and byte for byte the same from both compilers' builds" if cli2 else ""))
    if not FAILS:
        shutil.rmtree(WORK[0], ignore_errors=True)
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())

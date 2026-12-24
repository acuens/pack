#!/usr/bin/env python3
"""acuens-pack against other implementations, both ways, compared by SHA-256.

Python's zlib, gzip, zipfile and tarfile always take part; compression.zstd (Python 3.14) and the
programs zstd, gzip, tar, bsdtar, zip and unzip where this machine has them. What is missing is
named in the summary, never passed over in silence.

  python -I test/interop_parity.py --cli build/acuens-pack [--work DIR] [--json FILE] [--jobs N] [--big]

--big adds a ZIP64 archive with an entry of more than 4 GiB (needs about 9 GB of disk, some minutes).
"""
import argparse
import concurrent.futures
import gzip
import hashlib
import io
import json
import os
import random
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import threading
import zipfile
import zlib

try:
    from compression import zstd as pyzstd  # Python 3.14
except ImportError:
    pyzstd = None

WINDOWS = os.name == "nt"
ZSTD_ZIP = getattr(zipfile, "ZIP_ZSTANDARD", None)


class Failure(Exception):
    pass


class Env:
    def __init__(self, cli, work):
        self.cli, self.work = cli, work
        self.rows, self.lock, self.serial = {}, threading.Lock(), 0
        self.tools = {t: shutil.which(t) for t in ("zstd", "gzip", "tar", "bsdtar", "zip", "unzip")}

    def path(self, name):
        with self.lock:
            self.serial += 1
            return os.path.join(self.work, "%05d-%s" % (self.serial, name))

    def count(self, row, n=1):
        with self.lock:
            self.rows[row] = self.rows.get(row, 0) + n

    def run(self, *args, ok=(0,), stdin=None, cwd=None):
        p = subprocess.run([str(a) for a in args], stdin=subprocess.DEVNULL if stdin is None else None, input=stdin, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, cwd=cwd, timeout=600)
        if p.returncode not in ok:
            raise Failure("%s: exit %d: %s" % (" ".join(str(a) for a in args)[:300], p.returncode, (p.stderr or p.stdout)[-300:].decode("utf-8", "replace")))
        return p.stdout

    def ours(self, *args, cwd=None):
        out = self.run(self.cli, "--json", *args, cwd=cwd)
        o = json.loads(out.decode("utf-8"))
        if o["ok"] is not True:
            raise Failure("not ok: %s" % out)
        return o


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(p):
    with open(p, "rb") as f:
        return f.read()


def write(p, b):
    with open(p, "wb") as f:
        f.write(b)
    return p


def same(what, got, want):
    if len(got) != len(want) or sha(got) != sha(want):
        raise Failure("%s: %d bytes, SHA-256 %s; expected %d, %s" % (what, len(got), sha(got)[:16], len(want), sha(want)[:16]))


def corpus():
    r = random.Random(20260101)
    words = [bytes(r.choice(b"etaoinshrdlucmfwypvbgk") for _ in range(r.randint(2, 9))) for _ in range(3000)]
    text = b" ".join(words[min(int(r.paretovariate(0.7)) - 1, 2999)] + (b".\n" if i % 13 == 0 else b"") for i in range(900000))
    csv = b"".join(b"%d,2026-%02d-%02d,%s,%.3f\n" % (i, i % 12 + 1, i % 28 + 1, words[i * 7 % 500], r.random() * 1000) for i in range(16000))
    recs = b"".join(struct.pack("<IHHdI", i, i % 7, 0xFFFF, i * 0.25, r.getrandbits(32) & 0xFF00FF) for i in range(110000))
    noise = r.randbytes(300000)
    c = {
        "empty": b"", "one": b"x", "tiny": b"abcabcabcabc", "small": text[:700], "zeros": bytes(1 << 20), "noise": noise,
        "text": text[:5 << 20], "csv": csv, "records": recs, "utf8": ("\u538b\u7f29\u4e0e\u5f52\u6863 \u2014 na\u00efve caf\u00e9 \U0001f600\n" * 3000).encode("utf-8"),
        "mixed": (text[:200000] + noise[:150000] + bytes(90000)) * 4 + text[200000:900000],
        "far": noise[:200000] + bytes(3000000) + noise[:200000],  # a match 3 MB back
    }
    assert len(c["text"]) > 4 << 20
    return c


# ------------------------------------------------------------------ streams


def inflate_any(fmt, z):
    return gzip.decompress(z) if fmt == "gzip" else zlib.decompress(z, {"zlib": 15, "deflate": -15}[fmt])


def deflate_group(e, name, data):
    src = write(e.path(name), data)
    for fmt in ("gzip", "zlib", "deflate"):
        for level in range(10):
            if len(data) > 3 << 20 and fmt != "gzip" and level not in (1, 6, 9):
                continue
            z = e.path("%s.%s.%d" % (name, fmt, level))
            e.ours("compress", src, "-o", z, "-f", fmt, "-l", level, *(["--deterministic"] if level % 2 else []))
            packed = read(z)
            same("Python %s of ours, level %d, %s" % (fmt, level, name), inflate_any(fmt, packed), data)
            e.count("acuens-pack %s -> Python %s" % (fmt, "gzip" if fmt == "gzip" else "zlib"))
            if fmt == "gzip" and e.tools["gzip"] and level in (0, 1, 3, 6, 9):
                same("gzip -dc", e.run(e.tools["gzip"], "-dc", stdin=packed), data)
                e.count("acuens-pack gzip -> gzip -dc")
            os.remove(z)
            o = zlib.compressobj(level, zlib.DEFLATED, {"gzip": 31, "zlib": 15, "deflate": -15}[fmt], random.Random(level).randint(1, 9), level % 5)
            write(z, o.compress(data) + o.flush())
            back = e.path(name + ".back")
            e.ours("decompress", z, "-o", back, "-f", fmt)
            same("ours of Python %s, level %d, %s" % (fmt, level, name), read(back), data)
            e.count("Python zlib -> acuens-pack %s" % fmt)
            os.remove(z), os.remove(back)
    if e.tools["gzip"]:
        for level in (1, 6, 9):
            z = write(e.path(name + ".gz"), e.run(e.tools["gzip"], "-%d" % level, "-c", src))
            back = e.path(name + ".back")
            e.ours("decompress", z, "-o", back)
            same("ours of gzip -%d" % level, read(back), data)
            e.count("gzip -> acuens-pack")
            os.remove(z), os.remove(back)


def gzip_members(e, c):
    parts = [c["small"], b"", c["csv"], c["zeros"], c["utf8"]]
    whole = b"".join(parts)
    z = write(e.path("members.gz"), b"".join(gzip.compress(p, 1 + 2 * i) for i, p in enumerate(parts)))
    back = e.path("members")
    e.ours("decompress", z, "-o", back)
    same("members made by Python", read(back), whole)
    ours = b""
    for i, p in enumerate(parts):
        s, d = write(e.path("part"), p), e.path("part.gz")
        e.ours("compress", s, "-o", d, "-l", i * 2)
        ours += read(d)
    same("members made by us", gzip.decompress(ours), whole)
    if e.tools["gzip"]:
        same("members through gzip -dc", e.run(e.tools["gzip"], "-dc", stdin=ours), whole)
    # every optional field of RFC 1952
    head = b"\x1f\x8b\x08\x1e" + struct.pack("<I", 1700000000) + b"\x00\x03" + struct.pack("<H", 6) + b"AP\x02\x00hi" + b"name\0" + b"comment\0"
    head += struct.pack("<H", zlib.crc32(head) & 0xFFFF)
    o = zlib.compressobj(6, zlib.DEFLATED, -15)
    body = o.compress(c["csv"]) + o.flush()
    full = head + body + struct.pack("<II", zlib.crc32(c["csv"]), len(c["csv"]))
    same("our test's header, in Python", gzip.decompress(full), c["csv"])
    e.ours("decompress", write(z, full), "-o", back)
    same("FEXTRA, FNAME, FCOMMENT, FHCRC", read(back), c["csv"])
    e.count("multi-member .gz and header fields, both ways", 4)


def zstd_decoders(e, dic=None):
    """name, function(frame bytes) -> data"""
    if e.tools["zstd"]:
        extra = ["-D", dic] if dic else []

        def tool(z):
            f = write(e.path("t.zst"), z)
            e.run(e.tools["zstd"], "-q", "-t", *extra, f)
            out = e.run(e.tools["zstd"], "-q", "-dc", *extra, f)
            os.remove(f)
            return out
        yield "zstd -t, zstd -d", tool
    if pyzstd:
        yield "Python compression.zstd", lambda z: pyzstd.decompress(z, **({"zstd_dict": pyzstd.ZstdDict(read(dic), is_raw=read(dic)[:4] != b"\x37\xa4\x30\xec")} if dic else {}))


def zstd_ours(e, name, data, level):
    src, z = write(e.path(name), data), e.path("%s.%d.zst" % (name, level))
    for flags in ([], ["--no-checksum"]):
        e.ours("compress", src, "-o", z, "-l", level, *flags)
        packed = read(z)
        for tool, decode in zstd_decoders(e):
            same("%s of ours, level %d, %s" % (tool, level, name), decode(packed), data)
            e.count("acuens-pack zstd -> %s" % tool)
    os.remove(src), os.remove(z)


def zstd_theirs(e, name, data, level):
    src, back = write(e.path(name), data), e.path(name + ".back")
    if e.tools["zstd"]:
        variants = [["--single-thread"], ["--no-check"]] if level <= 19 else [["--ultra"]]
        for flags in variants:
            z = write(e.path("x.zst"), e.run(e.tools["zstd"], "-q", "-c", "-%d" % level, *flags, src))
            e.ours("decompress", z, "-o", back)
            same("ours of zstd -%d %s, %s" % (level, flags, name), read(back), data)
            e.count("zstd -1 .. -19, --ultra -22 -> acuens-pack")
            os.remove(z), os.remove(back)
    elif pyzstd:
        z = write(e.path("x.zst"), pyzstd.compress(data, level))
        e.ours("decompress", z, "-o", back)
        same("ours of compression.zstd %d, %s" % (level, name), read(back), data)
        e.count("Python compression.zstd -> acuens-pack")
    os.remove(src)


def zstd_special(e, c):
    if not e.tools["zstd"]:
        return
    z, back = e.path("s.zst"), e.path("s")
    tool = [e.tools["zstd"], "-q", "-c"]
    parts = [c["small"], b"", c["csv"], c["zeros"], c["noise"]]
    srcs = [write(e.path("p%d" % i), p) for i, p in enumerate(parts)]
    frames = [e.run(*tool, "-%d" % (1 + 4 * i), s) for i, s in enumerate(srcs)]
    skip = b"\x5a\x2a\x4d\x18\x05\x00\x00\x00hello"
    write(z, frames[0] + skip + b"".join(frames[1:]) + skip)
    e.ours("decompress", z, "-o", back)
    same("frames and skippable frames", read(back), b"".join(parts))
    e.count("zstd: several frames, skippable frames -> acuens-pack")
    ours = b""
    for i, s in enumerate(srcs):
        e.ours("compress", s, "-o", z, "-l", 2 * i + 1)
        ours += read(z)
    for name, decode in zstd_decoders(e):
        same("our frames in " + name, decode(ours), b"".join(parts))
        e.count("acuens-pack: several frames -> zstd")
    for flags in (["--fast=5"], ["--long=24"], ["-T4", "-B1048576"], ["--rsyncable"], ["--no-content-size"], ["-19", "--long=27"], ["--target-compressed-block-size=1500"]):
        for name in ("text", "mixed", "far"):
            data = c[name]
            write(z, e.run(*tool, *flags, stdin=data) if flags == ["--no-content-size"] else e.run(*tool, *flags, write(e.path("f"), data)))
            e.ours("decompress", z, "-o", back)
            same("zstd %s, %s" % (flags, name), read(back), data)
            e.count("zstd --fast, --long, -T4, --rsyncable, piped ... -> acuens-pack")


def zstd_dicts(e, c):
    if not e.tools["zstd"]:
        return
    r = random.Random(5)
    d = e.path("samples")
    os.mkdir(d)
    text = c["text"]
    names = [write(os.path.join(d, "%04d" % i), text[i * 1500:i * 1500 + r.randint(300, 1500)]) for i in range(1500)]
    trained, raw = e.path("trained.dict"), write(e.path("raw.dict"), text[3000000:3060000])
    e.run(e.tools["zstd"], "-q", "--train", "-r", d, "--maxdict=40000", "-o", trained)
    if read(trained)[:4] != b"\x37\xa4\x30\xec":
        raise Failure("zstd --train made no formatted dictionary")
    z, back = e.path("d.zst"), e.path("d")
    big = write(e.path("big"), text[:1200000])
    for dic in (trained, raw):
        for i, src in enumerate(names[:4] + [big]):
            data = read(src)
            for level in (1, 3, 5, 9, 19):
                write(z, e.run(e.tools["zstd"], "-q", "-c", "-%d" % level, "-D", dic, src))
                e.ours("decompress", z, "-o", back, "--dict", dic)
                same("ours of zstd -D, level %d" % level, read(back), data)
                e.count("zstd -D (trained, raw) -> acuens-pack --dict")
                if level > 9:
                    continue
                e.ours("compress", src, "-o", z, "--dict", dic, "-l", level)
                for name, decode in zstd_decoders(e, dic):
                    same("%s of our --dict, level %d" % (name, level), decode(read(z)), data)
                    e.count("acuens-pack --dict -> %s" % name.replace("zstd -t, zstd -d", "zstd -D"))
        if dic == trained:  # without the dictionary it must fail cleanly
            e.run(e.cli, "decompress", z, "-o", back + ".x", ok=(1,))


# ------------------------------------------------------------------ archives


def tree(e, c):
    """a directory with awkward names and sizes; returns its path and {name: bytes}"""
    root = e.path("tree")
    files = {
        "empty.txt": b"", "a/one": b"x", "a/b/text.txt": c["text"][:900000], "a/b/zeros.bin": c["zeros"], "noise.bin": c["noise"],
        "\u4e2d\u6587/\u6587\u4ef6\u540d \u2014 \u6d4b\u8bd5.txt": c["utf8"], "\u4e2d\u6587/\u540d\u5b57\u5f88\u957f\u7684\u76ee\u5f55" + "\u957f" * 20 + "/" + "\u6570\u636e" * 25 + ".csv": c["csv"],
        "long/" + "d" * 90 + "/" + "e" * 120 + "/" + "f" * 60 + ".bin": c["records"][:50000], "e" * 99: b"99", "g" * 100: b"100", "h" * 101: b"101",
        "big.txt": c["text"], "spaces and 'quotes'.txt": c["small"],
    }
    for name, data in files.items():
        p = os.path.join(root, *name.split("/"))
        if WINDOWS:
            p = "\\\\?\\" + os.path.abspath(p)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        write(p, data)
        os.utime(p, (1700000000, 1700000000))
    os.makedirs(os.path.join(root, "empty-dir"))
    return root, files


def on_disk(root):
    out = {}
    base = "\\\\?\\" + os.path.abspath(root) if WINDOWS else root
    for d, _, names in os.walk(base):
        for n in names:
            p = os.path.join(d, n)
            out[os.path.relpath(p, base).replace(os.sep, "/")] = read(p)
    return out


def compare(what, got, want):
    if sorted(got) != sorted(want):
        raise Failure("%s: names differ: %s" % (what, sorted(set(got) ^ set(want))[:4]))
    for n in want:
        same("%s: %s" % (what, n[:60]), got[n], want[n])


def remove(p):
    if WINDOWS:
        p = "\\\\?\\" + os.path.abspath(p)
    shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)


def extract_ours(e, archive, want, what):
    d = e.path("x")
    e.ours("extract", archive, "-C", d)
    compare(what, on_disk(d), want)
    remove(d)


def zip_ours(e, root, files, method, level):
    z = e.path("%s-%d.zip" % (method, level))
    flags = ["--deterministic"] if level % 2 else []
    e.ours("create", "-o", z, "--method", method, "-l", level, *flags, ".", cwd=root)
    need = {"store": 0, "deflate": 8, "zstd": 93}[method]
    if need != 93 or ZSTD_ZIP:
        with zipfile.ZipFile(z) as f:
            if f.testzip():
                raise Failure("zipfile.testzip")
            compare("zipfile of ours, %s %d" % (method, level), {i.filename: f.read(i) for i in f.infolist() if not i.is_dir()}, files)
            if "empty-dir/" not in f.namelist() or not any(i.compress_type == need for i in f.infolist()):
                raise Failure("%s: methods or directories" % z)
            if not flags and f.getinfo("a/one").date_time[:3] != (2023, 11, 14):
                raise Failure("%s: time %s" % (z, f.getinfo("a/one").date_time))
        e.count("acuens-pack zip %s -> Python zipfile" % method)
    if need != 93 and e.tools["unzip"]:
        d = e.path("unzip")
        e.run(e.tools["unzip"], "-q", "-t", z)
        if not WINDOWS:  # its Windows build writes neither long nor every UTF-8 name
            e.run(e.tools["unzip"], "-q", z, "-d", d)
            compare("unzip of ours", on_disk(d), files)
            remove(d)
        e.count("acuens-pack zip %s -> unzip" % method)
    extract_ours(e, z, files, "our zip %s %d" % (method, level))
    e.count("acuens-pack zip %s -> itself" % method)


class Pipe(io.RawIOBase):
    """a file without seek(): zipfile then writes data descriptors"""

    def __init__(self):
        self.b = bytearray()

    def writable(self):
        return True

    def write(self, b):
        self.b += b
        return len(b)


def zip_theirs(e, root, files):
    kinds = [("stored", zipfile.ZIP_STORED), ("deflated", zipfile.ZIP_DEFLATED)] + ([("zstandard", ZSTD_ZIP)] if ZSTD_ZIP else [])
    for name, kind in kinds:
        for how in ("plain", "zip64", "pipe", "prefix"):
            sink = Pipe() if how == "pipe" else io.BytesIO()
            if how == "prefix":
                sink.write(b"#!/bin/sh\nexit 0\n" * 500)
            with zipfile.ZipFile(sink, "w", kind) as f:
                f.comment = b"a comment, PK\5\6 inside" * (how == "plain")
                for n, data in files.items():
                    i = zipfile.ZipInfo(n, (2024, 5, 6, 7, 8, 10))
                    i.compress_type = kind
                    with f.open(i, "w", force_zip64=how == "zip64") as w:
                        w.write(data)
                f.writestr("empty-dir/", b"")
            z = write(e.path("py-%s-%s.zip" % (name, how)), bytes(sink.b) if how == "pipe" else sink.getvalue())
            extract_ours(e, z, files, "zipfile %s %s" % (name, how))
            rows = e.ours("list", z)["entries"]
            if any(r["mtime"] != 1714979290 for r in rows if r["type"] == "file") or [r["name"] for r in rows if r["type"] == "file"] != list(files):
                raise Failure("list of zipfile %s %s" % (name, how))
            e.count("Python zipfile (%s; ZIP64, data descriptors, bytes in front) -> acuens-pack" % name)
    if e.tools["zip"]:
        for flags in (["-6"], ["-0"], ["-9", "-fd"], ["-fz"]):
            z = e.path("info.zip")
            e.run(e.tools["zip"], "-q", "-r", *flags, z, ".", cwd=root)
            extract_ours(e, z, files, "zip %s" % flags)
            e.count("zip (Info-ZIP) -> acuens-pack")


def zip_many(e):
    """over 65535 entries: ZIP64's other limit"""
    n = 66000
    z = e.path("many.zip")
    with zipfile.ZipFile(z, "w") as f:
        for i in range(n):
            f.writestr(zipfile.ZipInfo("d%d/%d" % (i // 1000, i)), b"%d" % i)
    o = e.ours("list", z)
    if o["count"] != n:
        raise Failure("many entries: %d" % o["count"])
    d = e.path("many")
    e.ours("extract", z, "-C", d, "d65")
    if len(on_disk(d)) != 1000:
        raise Failure("one directory of many entries")
    e.count("Python zipfile with 66000 entries -> acuens-pack")
    os.makedirs(os.path.join(d, "all"))
    for i in range(66000):
        open(os.path.join(d, "all", str(i)), "wb").close()
    e.ours("create", "-o", z, "all", cwd=d)
    with zipfile.ZipFile(z) as f:
        if len(f.namelist()) != 66001:
            raise Failure("our 66001 entries: %d" % len(f.namelist()))
    e.count("acuens-pack zip with 66001 entries -> Python zipfile")
    remove(d)


def tar_ours(e, root, files, kind, level):
    t = e.path("ours." + kind)
    e.ours("create", "-o", t, "-l", level, *(["--deterministic"] if level % 2 else []), ".", cwd=root)
    raw = read(t)
    if kind == "tar.zst":
        raw = next((decode(raw) for _, decode in zstd_decoders(e)), None)
    elif kind == "tar.gz":
        raw = gzip.decompress(raw)
    if raw is not None:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as f:
            compare("tarfile of our " + kind, {m.name: f.extractfile(m).read() for m in f.getmembers() if m.isreg()}, files)
        e.count("acuens-pack %s -> Python tarfile" % kind)
    for tool in ("tar", "bsdtar"):
        if e.tools[tool] and raw is not None:
            d = e.path(tool)
            os.mkdir(d)
            e.run(e.tools[tool], "-tf" if WINDOWS else "-xf", "-", stdin=raw, cwd=d)
            if not WINDOWS:  # their Windows builds cannot write paths this long: listed only
                compare("%s of our %s" % (tool, kind), on_disk(d), files)
            remove(d)
            e.count("acuens-pack %s -> %s" % (kind, tool))
    extract_ours(e, t, files, "our " + kind)
    e.count("acuens-pack %s -> itself" % kind)


def tar_theirs(e, root, files):
    for name, fmt in (("ustar", tarfile.USTAR_FORMAT), ("gnu", tarfile.GNU_FORMAT), ("pax", tarfile.PAX_FORMAT)):
        b = io.BytesIO()
        want = {}
        with tarfile.open(fileobj=b, mode="w", format=fmt, encoding="utf-8", pax_headers={"comment": "global"} if name == "pax" else None) as f:
            for n, data in files.items():
                i = tarfile.TarInfo(n)
                i.size, i.mtime, i.mode, i.uid = len(data), 1700000000.5 if name == "pax" else 1700000000, 0o640, 3000000 if name != "ustar" else 1000
                try:
                    f.addfile(i, io.BytesIO(data))
                    want[n] = data
                except ValueError:  # ustar cannot hold this name
                    if name != "ustar":
                        raise
            i = tarfile.TarInfo("hard")
            i.type, i.linkname = tarfile.LNKTYPE, "a/one"
            f.addfile(i)
        want["hard"] = files["a/one"]
        packed = {"tar": b.getvalue(), "tar.gz": gzip.compress(b.getvalue(), 6)}
        if pyzstd:
            packed["tar.zst"] = pyzstd.compress(b.getvalue(), 5)
        elif e.tools["zstd"]:
            packed["tar.zst"] = e.run(e.tools["zstd"], "-q", "-c", stdin=b.getvalue())
        for kind, data in packed.items():
            t = write(e.path("py-%s.%s" % (name, kind)), data)
            extract_ours(e, t, want, "tarfile %s %s" % (name, kind))
            row = [r for r in e.ours("list", t)["entries"] if r["name"] == "a/b/text.txt"][0]
            if (row["mtime"], row["mode"], row["size"]) != (1700000000, 0o640, 900000):
                raise Failure("list of tarfile %s: %s" % (name, row))
            e.count("Python tarfile (%s) -> acuens-pack %s" % (name, kind))
    for tool in ("tar", "bsdtar"):
        if e.tools[tool]:
            # macOS and Windows call bsdtar "tar" as well; its name for GNU's format is gnutar
            bsd = any(s in e.run(e.tools[tool], "--version") for s in (b"bsdtar", b"libarchive"))
            for fmt in ("ustar", "gnutar" if bsd else "gnu", "pax"):
                if fmt == "ustar":
                    names = [n for n in files if len(n.encode()) < 90 and n.isascii()]
                else:
                    names = list(files)
                if WINDOWS:  # their Windows builds cannot read paths this long
                    names = [n for n in names if len(n.encode()) < 100 and n.isascii()]
                t = write(e.path("%s-%s.tar" % (tool, fmt)), e.run(e.tools[tool], "--format=" + fmt, "-cf", "-", *names, cwd=root))
                extract_ours(e, t, {n: files[n] for n in names}, "%s --format=%s" % (tool, fmt))
                e.count("%s --format=ustar, gnu, pax -> acuens-pack" % tool)
    # links: extracted where the system has them, and never followed outside
    if not WINDOWS:
        d = e.path("links")
        os.makedirs(os.path.join(d, "sub"))
        write(os.path.join(d, "sub", "file"), b"data")
        os.symlink("sub/file", os.path.join(d, "link"))
        os.symlink("../sub", os.path.join(d, "sub", "up"))
        os.chmod(os.path.join(d, "sub", "file"), 0o755)
        for kind in ("tar", "tar.gz", "zip"):
            t, x = e.path("links." + kind), e.path("links-x")
            e.ours("create", "-o", t, ".", cwd=d)
            e.ours("extract", t, "-C", x)
            if os.readlink(os.path.join(x, "link")) != "sub/file" or os.readlink(os.path.join(x, "sub", "up")) != "../sub" or \
                    stat.S_IMODE(os.stat(os.path.join(x, "sub", "file")).st_mode) & 0o700 != 0o700:
                raise Failure("links in " + kind)
            if kind != "zip":
                with tarfile.open(t) as f:
                    if f.getmember("link").linkname != "sub/file":
                        raise Failure("tarfile: our link")
            e.count("symbolic links and modes, both ways")


def hashes(e, c):
    for name, data in c.items():
        p = write(e.path(name), data)
        for alg, want in (("crc32", "%08x" % zlib.crc32(data)), ("adler32", "%08x" % zlib.adler32(data))):
            if e.ours("hash", p, "-a", alg)["hash"] != want:
                raise Failure("%s of %s" % (alg, name))
            e.count("hash crc32, adler32 = Python zlib")


def huge(e):
    """an entry over 4 GiB, both ways (Zstandard and Deflate; its data repeats, the archive is small)"""
    p = e.path("huge.bin")
    block = random.Random(1).randbytes(1 << 20)
    size = (4 << 30) + 12345
    h = hashlib.sha256()
    with open(p, "wb") as f:
        left = size
        while left:
            b = block[:min(left, 1 << 20)]
            f.write(b), h.update(b)
            left -= len(b)
    z = e.path("huge.zip")
    for method in ("store", "zstd") if ZSTD_ZIP else ("store", "deflate"):
        e.ours("create", "-o", z, "--method", method, "-l", "1", os.path.basename(p), cwd=e.work)
        got = hashlib.sha256()
        with zipfile.ZipFile(z) as f, f.open(f.infolist()[0]) as r:
            for b in iter(lambda: r.read(1 << 20), b""):
                got.update(b)
        if got.digest() != h.digest():
            raise Failure("huge entry, " + method)
        d = e.path("huge-x")
        e.ours("extract", z, "-C", d)
        got = hashlib.sha256()
        with open(os.path.join(d, os.path.basename(p)), "rb") as r:
            for b in iter(lambda: r.read(1 << 20), b""):
                got.update(b)
        if got.digest() != h.digest():
            raise Failure("huge entry, extracted, " + method)
        remove(d), os.remove(z)
        e.count("ZIP64 entry of more than 4 GiB, both ways")
    os.remove(p)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--cli", required=True)
    a.add_argument("--work", default="build/parity")
    a.add_argument("--json")
    a.add_argument("--jobs", type=int, default=max(2, min(12, (os.cpu_count() or 4) * 3 // 4)))
    a.add_argument("--big", action="store_true")
    a = a.parse_args()
    work = os.path.abspath(a.work)
    if os.path.isdir(work):
        remove(work)
    os.makedirs(work)
    e = Env(os.path.abspath(a.cli), work)
    c = corpus()
    root, files = tree(e, c)
    jobs = [(deflate_group, n, d) for n, d in c.items()] + [(gzip_members, c), (zstd_special, c), (zstd_dicts, c), (hashes, c)]
    if e.tools["zstd"] or pyzstd:
        jobs += [(zstd_ours, n, d, lv) for n, d in c.items() for lv in range(10)]
        jobs += [(zstd_theirs, n, d, lv) for n, d in c.items() for lv in list(range(1, 20)) + [22]]
    jobs += [(zip_ours, root, files, m, lv) for m, lvs in (("store", (0,)), ("deflate", (0, 1, 3, 6, 9)), ("zstd", (0, 1, 3, 6, 9))) for lv in lvs]
    jobs += [(zip_theirs, root, files), (zip_many,), (tar_theirs, root, files)]
    jobs += [(tar_ours, root, files, k, lv) for k in ("tar", "tar.gz", "tar.zst") for lv in (1, 4, 6)]
    if a.big:
        jobs.append((huge,))
    bad = 0
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        futures = {pool.submit(j[0], e, *j[1:]): j for j in jobs}
        for f in concurrent.futures.as_completed(futures):
            x = f.exception()
            if x:
                bad += 1
                j = futures[f]
                print("FAIL %s %s: %s: %s" % (j[0].__name__, [v for v in j[1:] if isinstance(v, (int, str))], type(x).__name__, x), file=sys.stderr)
    missing = [t for t, p in e.tools.items() if not p] + ([] if pyzstd else ["Python compression.zstd"])
    for row in sorted(e.rows):
        print("%6d  %s" % (e.rows[row], row))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump({"rows": e.rows, "missing": missing, "failures": bad}, f, indent=1, sort_keys=True)
    remove(work)
    print("interop_parity: %d comparisons, %d failures%s" % (sum(e.rows.values()), bad, "; not on this machine: " + ", ".join(missing) if missing else ""))
    return bad != 0


if __name__ == "__main__":
    sys.exit(main())

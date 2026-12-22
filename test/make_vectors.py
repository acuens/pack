#!/usr/bin/env python3
"""Makes test/vectors: small files written by the reference tools, so that every build, sanitizer
builds included, reads them on machines without those tools. Not part of the build: the files are
in the repository. Needs zstd, gzip, GNU tar, bsdtar, zip and Python 3.14.

  python -I test/make_vectors.py test_vectors.json

test_vectors.json is BLAKE3's official list (CC0, github.com/BLAKE3-team/BLAKE3, test_vectors/). It
has no 65536-byte case: that row comes from the plain implementation of the paper below, which
must first reproduce every official row.

blake3.txt: length, then hash, keyed hash and derive_key output, 131 bytes each, in hex.
index.txt:  file, kind, dictionary or -, size, BLAKE3 of what it holds (of an archive: name, NUL,
            data of each regular file in order).
"""
import gzip
import io
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib
from compression import zstd

HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vectors")

IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
M32 = 0xFFFFFFFF
START, END, PARENT, ROOT, KEYED, CONTEXT, MATERIAL = (1 << i for i in range(7))


def compress(cv, block, count, n, flags):
    m = list(struct.unpack("<16I", block.ljust(64, b"\0")))
    v = cv + IV[:4] + [count & M32, count >> 32, n, flags]

    def g(a, b, c, d, x, y):
        v[a] = (v[a] + v[b] + x) & M32
        v[d] = ((v[d] ^ v[a]) >> 16 | (v[d] ^ v[a]) << 16) & M32
        v[c] = (v[c] + v[d]) & M32
        v[b] = ((v[b] ^ v[c]) >> 12 | (v[b] ^ v[c]) << 20) & M32
        v[a] = (v[a] + v[b] + y) & M32
        v[d] = ((v[d] ^ v[a]) >> 8 | (v[d] ^ v[a]) << 24) & M32
        v[c] = (v[c] + v[d]) & M32
        v[b] = ((v[b] ^ v[c]) >> 7 | (v[b] ^ v[c]) << 25) & M32
    for _ in range(7):
        for i, (a, b, c, d) in enumerate(((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                                          (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))):
            g(a, b, c, d, m[2 * i], m[2 * i + 1])
        m = [m[p] for p in PERM]
    return [v[i] ^ v[i + 8] for i in range(8)] + [v[i + 8] ^ cv[i] for i in range(8)]


def blake3(data, n=32, key=IV, mode=0):
    def node(d, index):  # the arguments of the last compression of the tree over d
        if len(d) <= 1024:
            cv, blocks = key, [d[i:i + 64] for i in range(0, len(d), 64)] or [b""]
            for i, b in enumerate(blocks[:-1]):
                cv = compress(cv, b, index, 64, mode | (START if i == 0 else 0))[:8]
            return cv, blocks[-1], index, len(blocks[-1]), mode | END | (START if len(blocks) == 1 else 0)
        left = 1024
        while left * 2 < len(d):
            left *= 2
        a, b = compress(*node(d[:left], index))[:8], compress(*node(d[left:], index + left // 1024))[:8]
        return key, struct.pack("<16I", *a, *b), 0, 64, mode | PARENT
    cv, block, _, size, flags = node(data, 0)
    return b"".join(struct.pack("<16I", *compress(cv, block, i, size, flags | ROOT)) for i in range((n + 63) // 64))[:n]


def rows(official):
    v = json.load(open(official, encoding="utf-8"))
    key = list(struct.unpack("<8I", v["key"].encode()))
    ctx = list(struct.unpack("<8I", blake3(v["context_string"].encode(), 32, IV, CONTEXT)))

    def row(n):
        d = bytes(i % 251 for i in range(n))
        return [blake3(d, 131).hex(), blake3(d, 131, key, KEYED).hex(), blake3(d, 131, ctx, MATERIAL).hex()]
    out = {}
    for c in v["cases"]:
        out[c["input_len"]] = [c["hash"], c["keyed_hash"], c["derive_key"]]
        assert out[c["input_len"]] == row(c["input_len"]), c["input_len"]
    out[65536] = row(65536)
    return "".join("%d %s\n" % (n, " ".join(out[n])) for n in sorted(out))


def sample(seed, n):
    """log lines: long matches, short ones, numbers, and stretches of noise"""
    r = random.Random(seed)
    names = ["%s-%d" % (r.choice(("node", "disk", "mail", "cache")), i) for i in range(30)]
    out = bytearray()
    while len(out) < n:
        if r.random() < 0.004:
            out += r.randbytes(r.randint(20, 150))
        out += b"2026-01-%02d %s service=%s status=%s ms=%d\n" % (len(out) * 28 // n + 1, r.choice(names).encode(), r.choice((b"index", b"store", b"fetch")),
                                                                 r.choice((b"ok",) * 9 + (b"retry",)), int(r.expovariate(0.02)))
    return bytes(out[:n])


def main():
    blake = rows(sys.argv[1])
    shutil.rmtree(HERE, ignore_errors=True)
    os.makedirs(HERE)
    index = []

    def save(name, blob, kind, content, dic="-"):
        with open(os.path.join(HERE, name), "wb") as f:
            f.write(blob)
        index.append("%s %s %s %d %s\n" % (name, kind, dic, len(content), blake3(content).hex()))

    def run(*cmd, stdin=None, cwd=None):
        cmd = (shutil.which(cmd[0]),) + cmd[1:]  # by PATH, not from the system directory
        return subprocess.run(cmd, input=stdin, stdout=subprocess.PIPE, check=True, cwd=cwd).stdout
    with open(os.path.join(HERE, "blake3.txt"), "w", newline="\n") as f:
        f.write(blake)
    tmp = tempfile.mkdtemp()
    small, big = sample(1, 9000), sample(2, 300000)
    path = os.path.join(tmp, "big")
    open(path, "wb").write(big)
    spath = os.path.join(tmp, "small")
    open(spath, "wb").write(small)
    for name, args in (("1", ["-1"]), ("3-nocheck", ["-3", "--no-check"]), ("9", ["-9"]), ("22", ["--ultra", "-22"])):
        save("big-%s.zst" % name, run("zstd", "-q", "-c", *args, path), "zstd", big)
    save("small-fast5.zst", run("zstd", "-q", "-c", "--fast=5", spath), "zstd", small)
    save("small-19-piped.zst", run("zstd", "-q", "-c", "-19", stdin=small), "zstd", small)
    frames = [b"", b"a", bytes(300000), small, b"ab" * 40000]
    skip = b"\x5f\x2a\x4d\x18\x03\0\0\0xyz"
    save("frames.zst", skip + b"".join(zstd.compress(p, 3 + i) + skip for i, p in enumerate(frames)), "zstd", b"".join(frames))
    d = os.path.join(tmp, "s")
    os.mkdir(d)
    for i in range(400):
        open(os.path.join(d, "%d" % i), "wb").write(sample(100 + i, 700))
    trained = os.path.join(tmp, "trained")
    run("zstd", "-q", "--train", "-r", d, "--maxdict=4000", "-o", trained)
    blob = open(trained, "rb").read()
    assert blob[:4] == b"\x37\xa4\x30\xec"
    open(os.path.join(HERE, "trained.dict"), "wb").write(blob)
    open(os.path.join(HERE, "raw.dict"), "wb").write(sample(3, 2000))
    for name, args in (("trained", ["-3"]), ("trained", ["-19"]), ("raw", ["-5"])):
        save("small-%s%s.zst" % (name, args[0]), run("zstd", "-q", "-c", *args, "-D", os.path.join(HERE, name + ".dict"), spath), "zstd", small, name + ".dict")
    save("two-members.gz", run("gzip", "-9", "-c", spath) + gzip.compress(b"second", 1), "gzip", small + b"second")
    save("small.zz", zlib.compress(small, 9), "zlib", small)

    files = {"dir/small.log": small, "\u4e2d\u6587/\u540d\u5b57 \u2014 1.txt": b"utf-8\n", "empty": b"", "n" * 120 + "/" + "m" * 120: b"long name\n", "zeros": bytes(70000)}
    names = b"".join(n.encode() + b"\0" + c for n, c in files.items())
    for method, how in ((zipfile.ZIP_DEFLATED, "deflate"), (zipfile.ZIP_ZSTANDARD, "zstd"), (zipfile.ZIP_STORED, "zip64")):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", method) as z:
            for n, c in files.items():
                if how != "zip64" or len(c) < 1000:
                    with z.open(zipfile.ZipInfo(n) if how == "zip64" else n, "w", force_zip64=how == "zip64") as f:
                        f.write(c)
        content = names if how != "zip64" else b"".join(n.encode() + b"\0" + c for n, c in files.items() if len(c) < 1000)
        save("python-%s.zip" % how, b.getvalue(), "zip", content)
    src = os.path.join(tmp, "t")
    ascii_only = {n: c for n, c in files.items() if n.isascii() and len(n) < 100}
    for n, c in ascii_only.items():
        p = os.path.join(src, n)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(c)
        os.utime(p, (1700000000, 1700000000))
    content = b"".join(n.encode() + b"\0" + c for n, c in ascii_only.items())
    z = os.path.join(tmp, "i.zip")
    run("zip", "-q", "-9", "-fd", z, *ascii_only, cwd=src)
    save("info-zip.zip", open(z, "rb").read(), "zip", content)
    save("gnu.tar.gz", gzip.compress(run("tar", "--format=gnu", "--owner=0", "--group=0", "--numeric-owner", "-cf", "-", *ascii_only, cwd=src), 9, mtime=0), "tar", content)
    save("bsd-pax.tar.zst", zstd.compress(run("bsdtar", "--format=pax", "--uid=0", "--gid=0", "-cf", "-", *ascii_only, cwd=src), 19), "tar", content)
    for name, fmt in (("gnu", tarfile.GNU_FORMAT), ("pax", tarfile.PAX_FORMAT)):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w", format=fmt, encoding="utf-8") as t:
            for n, c in files.items():
                i = tarfile.TarInfo(n)
                i.size = len(c)
                t.addfile(i, io.BytesIO(c))
        save("python-%s.tar.zst" % name, zstd.compress(b.getvalue(), 19), "tar", names)
    shutil.rmtree(tmp)
    with open(os.path.join(HERE, "index.txt"), "w", newline="\n") as f:
        f.writelines(index)


if __name__ == "__main__":
    main()

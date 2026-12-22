// wasm_host.mjs - acuens_pack.wasm in a real WebAssembly engine (Node's V8), the way a page uses
// it: no import object, buffers from apack_alloc, archives in linear memory or read through a
// function of the page's own. Results are compared with Node's zlib (and its Zstandard, where
// this Node has it). Then sizes at the edge of 32 bits, bombs, and memory that must not grow.
//
//   node test/wasm_host.mjs build/acuens_pack.wasm
import { readFileSync } from "node:fs";
import { freemem } from "node:os";
import zlib from "node:zlib";

const bytes = readFileSync(process.argv[2]);
const module = await WebAssembly.compile(bytes);
const fails = [];
let checks = 0;
const check = (ok, what) => { checks++; if (!ok) { fails.push(what); console.log("FAIL " + what); } };
check(WebAssembly.Module.imports(module).length === 0, "the module imports nothing");
const { exports: e } = await WebAssembly.instantiate(module, {});
const mem = () => new Uint8Array(e.memory.buffer), view = () => new DataView(e.memory.buffer);
const NOMEM = -3, CORRUPT = -4, LIMIT = -5, PATH = -8, CHECKSUM = -9, NONE = 0xffffffffffffffffn;

// ---- small helpers a page would have
const put = (b) => { const p = e.apack_alloc(b.length || 1); if (!p) throw new Error("no memory"); mem().set(b, p); return p; };
const get = (p, n) => mem().slice(p, p + n);
const same = (a, b) => a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;
const text = (p, n) => new TextDecoder("utf-8", { fatal: true }).decode(get(p, n));
const cell = e.apack_alloc(16); // two output parameters: a pointer or handle, a size
const u32 = (p) => view().getUint32(p, true);
// call(...args, &out, &n) for the functions that return a new buffer
const buffer = (f, ...args) => {
  const rc = f(...args, cell, cell + 4);
  if (rc) return rc;
  const out = get(u32(cell), u32(cell + 4));
  e.apack_free(u32(cell));
  return out;
};
const deflate = (b, format, level) => { const p = put(b), r = buffer(e.apack_deflate, p, b.length, format, level); e.apack_free(p); return r; };
const inflate = (b, format, max = 0n) => {
  const p = put(b), rc = e.apack_inflate(p, b.length, format, max, cell, cell + 4, 0);
  const r = rc || get(u32(cell), u32(cell + 4));
  if (!rc) e.apack_free(u32(cell));
  e.apack_free(p);
  return r;
};
const zstd = (b, level) => { const p = put(b), r = buffer(e.apack_zstd_compress, p, b.length, level, 1, 0); e.apack_free(p); return r; };
const unzstd = (b, max = 0n, window = 0n) => { const p = put(b), r = buffer(e.apack_zstd_decompress, p, b.length, 0, window, max); e.apack_free(p); return r; };
// apack_io in linear memory: ctx, read_at, write, (4 bytes), size: 24 bytes; apack_buf: p, n, cap, max
const IO = 24;
const memoryIo = (b) => { const p = put(b), io = e.apack_alloc(IO); e.apack_io_memory(io, p, b.length); return { io, free() { e.apack_free(p); e.apack_free(io); } }; };
const bufferIo = () => {
  const b = put(new Uint8Array(16)), io = e.apack_alloc(IO);
  e.apack_io_buffer(io, b);
  return { io, take() { const r = get(u32(b), u32(b + 4)); e.apack_free(u32(b)); e.apack_free(b); e.apack_free(io); return r; } };
};
const ENTRY = 72; // name, name_len, link, link_len, size, packed, mtime (64 bits), mode, uid, gid, crc32, type, method, unsafe
const makeEntry = (name, type = 0) => {
  const n = new TextEncoder().encode(name), s = put(n), p = put(new Uint8Array(ENTRY));
  view().setUint32(p, s, true), view().setUint32(p + 4, n.length, true), view().setUint32(p + 56, type, true);
  return { p, free() { e.apack_free(s); e.apack_free(p); } };
};
const readEntry = (p) => ({ name: text(u32(p), u32(p + 4)), size: Number(view().getBigUint64(p + 16, true)), type: u32(p + 56), method: u32(p + 60), unsafe: u32(p + 64) });

// ---- the self-test, in WebAssembly
const rep = e.apack_alloc(2000);
const selftest = e.apack_selftest(rep, 2000);
const report = text(rep, mem().indexOf(0, rep) - rep);
check(selftest === 0 && report.includes("ok ") && !report.includes("FAIL"), "apack_selftest:\n" + report);
e.apack_free(rep);

// ---- codecs against Node's
const words = "the page unpacks archives locally and uploads nothing at all \u4e2d\u6587 ".split(" ");
let s = "";
for (let i = 0, x = 7; s.length < 400000; i++, x = (x * 48271) % 2147483647) s += words[x % words.length] + (i % 17 ? " " : "\n");
const data = { empty: new Uint8Array(0), text: new TextEncoder().encode(s), zeros: new Uint8Array(3 << 20),
  noise: Uint8Array.from({ length: 70000 }, (_, i) => (Math.imul(i, 2654435761) >>> 13) & 255) };
const NODE = [[0, "deflateRawSync", "inflateRawSync"], [1, "deflateSync", "inflateSync"], [2, "gzipSync", "gunzipSync"]];
for (const [name, d] of Object.entries(data)) {
  for (const [format, pack, unpack] of NODE)
    for (const level of [0, 1, 6, 9]) {
      check(same(zlib[unpack](deflate(d, format, level)), d), `zlib.${unpack} of ours, ${name}, level ${level}`);
      check(same(inflate(zlib[pack](d, { level }), format), d), `ours of zlib.${pack}, ${name}, level ${level}`);
    }
  for (const level of [0, 1, 3, 6, 9]) {
    const z = zstd(d, level);
    check(same(unzstd(z), d), `Zstandard round trip, ${name}, level ${level}`);
    if (zlib.zstdDecompressSync) check(same(zlib.zstdDecompressSync(z), d), `zlib.zstdDecompressSync of ours, ${name}, level ${level}`);
  }
  if (zlib.zstdCompressSync) check(same(unzstd(zlib.zstdCompressSync(d)), d), `ours of zlib.zstdCompressSync, ${name}`);
  const p = put(d);
  check(e.apack_crc32(0, p, d.length) >>> 0 === (zlib.crc32 ? zlib.crc32(d) : e.apack_crc32(0, p, d.length) >>> 0), "CRC-32 of " + name);
  e.apack_free(p);
}
const h = e.apack_alloc(32);
e.apack_blake3(h, 0, h);
check(Buffer.from(get(h, 32)).toString("hex") === "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", "BLAKE3 of nothing");

// ---- ZIP and TAR in memory
const files = { "\u4e2d\u6587/\u540d\u5b57.txt": data.text, "zeros.bin": data.zeros, "noise.bin": data.noise, "empty": data.empty };
const writeArchive = (make, add, finish, free) => {
  const out = bufferIo();
  check(make(cell, out.io) === 0, "a writer");
  const w = u32(cell);
  for (const [name, d] of Object.entries(files)) {
    const src = memoryIo(d), en = makeEntry(name);
    check(add(w, en.p, src.io) === 0, "add " + name);
    src.free(), en.free();
  }
  const bad = makeEntry("../evil");
  check(add(w, bad.p, 0) === PATH, "a path out of the archive is refused");
  bad.free();
  check(finish(w) === 0, "finish");
  free(w);
  return out.take();
};
const entry = e.apack_alloc(ENTRY);
const readZip = (io, what) => {
  const rc = e.apack_zip_open(cell, io, 0);
  if (rc) return check(false, `${what}: ${rc}`);
  const z = u32(cell);
  check(e.apack_zip_count(z) === 4, what + ": count");
  Object.entries(files).forEach(([name, d], i) => {
    check(e.apack_zip_entry(z, i, entry) === 0, what);
    const en = readEntry(entry);
    check(en.name === name && en.size === d.length && !en.unsafe && same(buffer(e.apack_zip_read, z, i), d), `${what}: ${name}`);
  });
  e.apack_zip_close(z);
};
let zip;
for (const method of [0, 8, 93]) {
  zip = writeArchive((c, io) => e.apack_zip_writer_new(c, io, 1), (w, en, io) => e.apack_zip_add(w, en, io, method, 5), e.apack_zip_finish, e.apack_zip_writer_free);
  const src = memoryIo(zip);
  readZip(src.io, "ZIP, method " + method);
  src.free();
}
// the same through a function of the page: nothing but what is asked for enters linear memory
const shim = new WebAssembly.Instance(new WebAssembly.Module(Uint8Array.of(0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 9, 1, 0x60, 4, 0x7f, 0x7e, 0x7f, 0x7f, 1, 0x7f,
  2, 7, 1, 1, 0x65, 1, 0x66, 0, 0, 7, 5, 1, 1, 0x66, 0, 0)), { e: { f: (ctx, off, dst, n) => { mem().set(zip.subarray(Number(off), Number(off) + n), dst); return 0; } } });
const slot = e.__indirect_function_table.grow(1);
e.__indirect_function_table.set(slot, shim.exports.f);
const own = put(new Uint8Array(IO));
view().setUint32(own + 4, slot, true), view().setBigUint64(own + 16, BigInt(zip.length), true);
readZip(own, "ZIP through the page's read_at");
const readTar = (tar, kind) => {
  const src = memoryIo(tar);
  check(e.apack_tar_open(cell, src.io, 0, 0) === 0 && e.apack_tar_compression(u32(cell)) === kind, "tar open " + kind);
  const t = u32(cell), buf = e.apack_alloc(100000);
  for (const [name, d] of Object.entries(files)) {
    check(e.apack_tar_next(t, entry) === 0 && readEntry(entry).name === name, "tar entry " + name);
    const parts = [];
    while (e.apack_tar_read(t, buf, 100000, cell) === 0 && u32(cell)) parts.push(get(buf, u32(cell)));
    check(same(Buffer.concat(parts), d), "tar data " + name);
  }
  check(e.apack_tar_next(t, entry) === 1, "tar end");
  e.apack_tar_close(t), e.apack_free(buf), src.free();
};
for (const kind of [1, 2, 3])
  readTar(writeArchive((c, io) => e.apack_tar_writer_new(c, io, kind, 4, 1), e.apack_tar_add, e.apack_tar_finish, e.apack_tar_writer_free), kind);

// ---- FastCDC
let at = 0, chunks = 0;
const dp = put(data.text);
while (at < data.text.length) {
  check(e.apack_fastcdc(dp + at, data.text.length - at, 0, cell) === 0 && u32(cell) > 0 && u32(cell) <= 65536, "a chunk");
  at += u32(cell), chunks++;
}
check(at === data.text.length && chunks > 5, "chunks add up");
e.apack_free(dp);

// ---- 32 bits: sizes that would wrap, bombs, damage
for (const n of [-1, -16, -17, 0x7fffffff, 0x7ffe0001 | 0, 0x80000000 | 0]) check(e.apack_alloc(n) === 0, "apack_alloc(" + (n >>> 0) + ") must fail");
for (const [columns, colors, bits] of [[-1, 32, 16], [0x10000000, 4, 8], [0x08000001, 32, 16], [0x7fffffff, 1, 16]])
  for (const p of [2, 12, 15]) {
    check(e.apack_predict_size(p, colors, bits, columns, 64, 1, cell) < 0, "a predictor row over 32 bits");
    check(e.apack_predict_decode(p, colors, bits, columns, h, 32, h, 32, cell) < 0, "decoding it");
  }
const bomb = zlib.deflateSync(new Uint8Array(200 << 20), { level: 9 });
check(inflate(bomb, 1, 1n << 20n) === LIMIT, "200 MiB from 200 KiB, max_out 1 MiB");
const huge = Uint8Array.of(0x28, 0xb5, 0x2f, 0xfd, 0xc0, 0xa0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0); // says 2^40 bytes, has none
check([LIMIT, CORRUPT].includes(unzstd(huge)) && [LIMIT, CORRUPT, NOMEM].includes(unzstd(huge, NONE, NONE)), "a frame of 2^40 bytes that is not there");
check(unzstd(Uint8Array.of(0x28, 0xb5, 0x2f, 0xfd, 0, 0xff, 1, 0, 0)) === LIMIT, "a window of 3.75 TiB");
const rle = new Uint8Array(6 + 4 * 40000); // Zstandard: 40000 blocks of 128 KiB each from 4 bytes: 5 GB
rle.set([0x28, 0xb5, 0x2f, 0xfd, 0, 0x38]);
for (let i = 0; i < 40000; i++) rle.set([2, 0, 0x10, 0], 6 + 4 * i);
const roomy = freemem() > 8 * 2 ** 30; // it grows until 32 bits have no more
if (roomy) check([LIMIT, NOMEM].includes(unzstd(rle, NONE)), "5 GB of output without max_out in 32 bits");
check(unzstd(rle, 1n << 24n) === LIMIT, "the same with max_out");
// whole frames of 4 GiB, which is 0 in a size_t, and of the first size too large for a buffer: a limit, not damage
const frame = (size, blocks) => { // blocks of 128 KiB in 4 bytes each
  const b = new Uint8Array(14 + 4 * blocks);
  b.set([0x28, 0xb5, 0x2f, 0xfd, 0xc0, 0x38]), new DataView(b.buffer).setBigUint64(6, size, true);
  for (let i = 0; i < blocks; i++) b.set([i === blocks - 1 ? 3 : 2, 0, 0x10, 0], 14 + 4 * i);
  return b;
};
const MOST = 2n ** 31n - 1n - 65536n - 32n; // APK_ALLOC_MAX less the slack behind a block
check(unzstd(frame(2n ** 32n, 32768), NONE) === LIMIT, "a sound frame of 4 GiB in 32 bits");
for (const size of [MOST + 1n, 2n ** 32n - 32n, 2n ** 32n - 1n, 2n ** 32n + 1n, 2n ** 63n]) check(unzstd(frame(size, 1), NONE) === LIMIT, `a frame that says ${size} bytes`);
check(unzstd(frame(MOST, 1), NONE) === CORRUPT, "the largest size that fits, and 128 KiB of it");
if (roomy) { // so much input that 4 GiB are believable: a skippable frame behind
  const f = frame(2n ** 32n, 32768), n = 270 * 2 ** 20, p = e.apack_alloc(n) >>> 0;
  check(p !== 0, "270 MiB");
  mem().set(f, p), view().setUint32(p + f.length, 0x184d2a50, true), view().setUint32(p + f.length + 4, n - f.length - 8, true);
  check(e.apack_zstd_decompress(p, n, 0, 0n, NONE, cell, cell + 4) === LIMIT, "the same in front of 270 MiB");
  e.apack_free(p);
}
const flipped = zstd(data.text, 3);
flipped[flipped.length - 1] ^= 1;
check(unzstd(flipped) === CHECKSUM, "a wrong checksum");
for (const at of [22, 24, 28, 42]) { // sizes and offsets of the first central header set to 2^32 - 1 (no ZIP64 field)
  const b = zip.slice(), dir = new DataView(b.buffer).getUint32(b.length - 6, true);
  b.set([255, 255, 255, 255], dir + (at === 22 ? 20 : at)); // 28: the name's and extra field's length
  const src = memoryIo(b), rc = e.apack_zip_open(cell, src.io, 0);
  check(rc < 0 || at === 24, "a central header with 2^32 - 1 at " + at + ": " + rc);
  if (!rc) e.apack_zip_close(u32(cell));
  src.free();
}

// ---- nothing leaks: the memory's size stays put
const round = () => { inflate(deflate(data.text, 2, 6), 2); unzstd(zstd(data.text, 5)); const m = memoryIo(zip); readZip(m.io, "again"); m.free(); };
for (let i = 0; i < 3; i++) round();
const before = e.memory.buffer.byteLength;
for (let i = 0; i < 30; i++) round();
check(e.memory.buffer.byteLength === before, `memory grew from ${before} to ${e.memory.buffer.byteLength}`);

// ---- the last byte of 4 GiB handed out: the allocator must know that it is full, not start again
// (an instance of its own; the pages are never touched, so this needs address space, not memory)
const full = await (async () => {
  const { exports: f } = await WebAssembly.instantiate(module, {}), TOP = 2 ** 32, HEAD = 16;
  const alloc = (n) => f.apack_alloc(n) >>> 0, at = (p, n) => new Uint8Array(f.memory.buffer, p, n);
  const first = alloc(1008);
  at(first, 1008).fill(0xaa);
  let top = first + 1008, last = first, lastSize = 1008;
  while (top < TOP) {
    const n = Math.min(TOP - top - HEAD, 2 ** 30), p = alloc(n);
    if (!p) return roomy ? check(false, "4 GiB of memory: stopped at " + top) : false;
    check(p === top + HEAD, "blocks follow each other");
    last = p, lastSize = n, top = p + n;
  }
  at(last + lastSize - 1, 1)[0] = 0x77;
  const intact = () => at(first - HEAD, 4)[0] === (1008 + HEAD & 255) && at(first, 1008).every((b) => b === 0xaa) && at(last + lastSize - 1, 1)[0] === 0x77;
  check(f.memory.buffer.byteLength === TOP && top === TOP, "all 65536 pages, to the last byte");
  for (const n of [64, 1, 1008, 65536, 2 ** 30]) check(alloc(n) === 0, `apack_alloc(${n}) with 4 GiB in use must fail`);
  check(intact(), "the first and the last block after that");
  f.apack_free(last); // what is given back can be had again, and no more
  const again = alloc(lastSize - 4096), rest = alloc(64);
  check(again === last && rest > last && rest < TOP && alloc(2 ** 30) === 0, "memory from the list");
  f.apack_free(rest), f.apack_free(again);
  check(alloc(lastSize) === last && alloc(64) === 0 && intact(), "the whole last block again");
  return true;
})();

if (fails.length) {
  console.log("wasm_host: " + fails.length + " failures");
  process.exit(1);
}
console.log(`wasm_host: ${bytes.length} bytes in V8 ${process.versions.v8}, no import; ${checks} checks: self-test, Deflate, zlib, gzip` +
  `${zlib.zstdCompressSync ? ", Zstandard" : ""} against Node both ways, ZIP (3 methods), tar, tar.gz, tar.zst, a read_at of the page's own, FastCDC, ` +
  `32-bit sizes and bombs${roomy ? ", 5 GB into 4 GiB" : " (5 GB into 4 GiB: skipped, needs 8 GiB free)"}, no memory growth, ` +
  `${full ? "4 GiB handed out to the last byte" : "(4 GiB handed out: skipped, no room)"}`);

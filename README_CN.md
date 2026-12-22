# Acuens / pack

[English](README.md)

用纯 C99 从零写成的压缩、归档、哈希与内容定义分块库：不用 zlib、libzstd、libarchive，没有任何第三方代码，
连 libm 也不用。一个静态库（`libacuens_pack.a`）、一个头文件（`include/acuens_pack.h`，只包含
`<stddef.h>` 与 `<stdint.h>`）、一个命令行程序（`acuens-pack`，约 165 KB）；同一份源码还能编译成约 95 KB、
零导入的 wasm32 模块，网页不上传文件就能打开、解压和制作归档。

* **Deflate、zlib、gzip**（RFC 1951、1950、1952）：0 到 9 级，哈希链、懒惰匹配加动态 Huffman 编码，压缩后大小
  与 zlib 相当；解码严格（过订阅与欠订阅的码表、越过开头的距离、全部校验和与长度），支持多成员拼接的 gzip。
* **PNG 与 TIFF 预测器**（2、10 到 15），用于 PNG 图像和 PDF `/FlateDecode`：每分量 1 到 16 位。
* **Zstandard**（RFC 8878）完整的编码与解码：Huffman 与 FSE 熵编码、重复偏移、长窗口、校验和、可跳过帧、多帧、
  原始字典与训练字典（`zstd -D`）。`zstd -1` 到 `--ultra -22` 的文件都能解；这里写出的文件都能通过 `zstd -t`。
* **ZIP 与 ZIP64**：Store、Deflate、Zstandard（方法 93），支持超过 4 GiB 的条目和多于 65,535 个条目、数据描述符、
  UTF-8 文件名（也认 Unicode 路径字段与 CP437）。
* **TAR**：ustar、PAX、GNU 头，任意长度的文件名，超过 8 GiB 的文件；`.tar.gz` 与 `.tar.zst` 一遍完成，不产生临时文件。
* **面对恶意输入也安全**：`max_out`、`max_window`、单条目与总量上限防解压炸弹；任何条目都出不了目标目录
  （`..`、绝对路径、盘符、NUL 字节、链接、Windows 设备名）；输出文件写完整后才出现。所有长度在相乘或相加之前
  先检查，32 位目标同样如此。
* **哈希**：BLAKE3（哈希、带密钥、derive_key、任意输出长度）、XXH64、CRC-32、CRC-32C、Adler-32。
* **FastCDC 分块**：插入数据后分块边界会重新对齐，文件改动后 90% 以上的块仍是已知的。不分配内存。
* **可复现**：`--deterministic` 归档和所有压缩输出，在任何编译器和系统上都逐字节相同。

## 安装

从 [releases](https://github.com/acuens/pack/releases) 下载对应系统的文件，用 `SHA256SUMS.txt` 核对后直接运行，
无需安装。Windows 只需要 KERNEL32 与 UCRT，Linux 需要 glibc 2.34 或更新，macOS 需要 Apple 芯片与 12 或更新。

## 使用

```sh
acuens-pack compress data.csv -o data.csv.zst -l 6
acuens-pack decompress data.csv.zst -o data.csv --max-out 1000000000
acuens-pack create -o site.tar.zst --deterministic public/
acuens-pack create -o photos.zip --method zstd -l 9 photos/
acuens-pack list photos.zip
acuens-pack extract site.tar.zst -C out/ public/index.html
acuens-pack hash disk.img
acuens-pack chunk disk.img --avg 65536 --max 262144 --json
acuens-pack --selftest
acuens-pack --bench
```

除 `--help` 与 `--version` 外，每个命令都可在任意位置加 `--json`（`"schema": "acuens-pack/1"`，单行一个对象，
出错时也一样）。退出码：0 成功，1 出错，2 参数错误。选项、字段和 C API 的实际用法见
[`skills/acuens-pack/SKILL.md`](skills/acuens-pack/SKILL.md)，内部结构见
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

## 在 C 里使用

```c
#include "acuens_pack.h"

uint8_t *z, *back;
size_t zn, n;
if (apack_zstd_compress(data, size, 3, 1, NULL, &z, &zn) != APACK_OK) return -1;
int rc = apack_zstd_decompress(z, zn, NULL, 0, 100 << 20, &back, &n); /* 最多 100 MiB */
if (rc < 0) puts(apack_strerror(rc));                                 /* 此时 back 为 NULL */
apack_free(z);
apack_free(back);
```

归档通过 `apack_io` 读写，它只有 `read_at`、`write` 与 `size`：可以是磁盘文件（`apack_file_open`）、内存
（`apack_io_memory`、`apack_io_buffer`），也可以是你自己的回调：

```c
apack_file *f;
apack_zip *zip;
apack_entry e;
if (!apack_file_open(&f, "photos.zip") && !apack_zip_open(&zip, apack_file_io(f), NULL)) {
    for (size_t i = 0; i < apack_zip_count(zip); i++)
        if (!apack_zip_entry(zip, i, &e) && !e.unsafe) apack_zip_extract_to(zip, i, "out");
    apack_zip_close(zip);
}
apack_file_close(f);
```

链接 `libacuens_pack.a` 即可，除 C 标准库外不需要别的。

## 在网页里使用

`./build.sh wasm` 生成 `build/acuens_pack.wasm`。它没有导入：用 `{}` 实例化，从 `apack_alloc` 取缓冲区，拷入数据，
调用，再拷出结果。要读取 `File` 或 OPFS 句柄，把读取函数放进导出的函数表即可。
[`test/wasm_host.mjs`](test/wasm_host.mjs) 用 200 行演示了全部用法。

## 速度

桌面 CPU 单核，`acuens-pack --bench`：BLAKE3 900 MB/s，Inflate 720，Deflate 6 级 49，Zstandard 解码 1,050、
3 级压缩 190，FastCDC 2,900 MB/s。代码是普通 C99：没有 SIMD、线程或汇编。

## 构建与检查

`./build.sh` 依次构建、测试、跑基准并审计。测试包括：已知答案、参考工具生成的文件、解压炸弹、逐个让内存分配和磁盘
写入失败、变异 fuzz、sanitizer、命令行契约、GCC 与 Clang 输出逐字节比较，以及与本机已安装的 Python、zstd、gzip、
tar、bsdtar、zip、unzip 的 1,900 多项对拍。审计包括体积、导入、符号、源码、工作流、隐私、ARM64 与 wasm32。
支持 Linux、macOS、Windows（MSYS2 MinGW-w64）上的 GCC 或 Clang。MIT 许可证。

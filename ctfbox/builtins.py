"""内置分析能力：不依赖外部程序，跨平台即开即用。

每个操作接收 BuiltinContext，返回可直接展示的文本。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
import math
import os
import re
import struct
import zlib
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable

MAX_PREVIEW = 4000


# --------------------------------------------------------------------------- #
# 上下文与注册表
# --------------------------------------------------------------------------- #
@dataclass
class BuiltinContext:
    path: str
    outdir: str
    params: dict = field(default_factory=dict)
    inputs: dict = field(default_factory=dict)
    data: bytes | None = None
    label: str = ""

    @property
    def source_name(self) -> str:
        if self.label:
            return self.label
        if self.path:
            return str(self.path)
        return "内联文本"

    def read(self, limit: int | None = None) -> bytes:
        if self.data is not None:
            return self.data if limit is None else self.data[:limit]
        return _read(self.path, limit)

    def p(self, key: str, default=None):
        if key in self.inputs and str(self.inputs[key]).strip() != "":
            return self.inputs[key]
        return self.params.get(key, default)

    def pi(self, key: str, default: int = 0) -> int:
        try:
            return int(str(self.p(key, default)).strip(), 0)
        except (TypeError, ValueError):
            return default


@dataclass(frozen=True)
class OpSpec:
    title: str
    func: Callable[[BuiltinContext], str]
    defaults: dict = field(default_factory=dict)
    desc: str = ""
    accepts_text: bool = False


# --------------------------------------------------------------------------- #
# 通用工具
# --------------------------------------------------------------------------- #
def _read(path: str, limit: int | None = None) -> bytes:
    with open(path, "rb") as fh:
        return fh.read() if limit is None else fh.read(limit)


def parse_inline_text(text: str) -> bytes:
    """把内联输入转成字节，支持 hex: / 0x 前缀与 \\x41 转义写法。"""
    raw = text
    stripped = raw.strip().lower()
    if stripped.startswith("hex:"):
        body = re.sub(r"\s+", "", raw.strip()[4:])
        return bytes.fromhex(body)
    if stripped.startswith("0x") and len(stripped) > 2:
        body = re.sub(r"\s+", "", raw.strip()[2:])
        if len(body) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", body):
            return bytes.fromhex(body)
    data = raw.encode("utf-8")
    if b"\\x" not in data:
        return data
    out = bytearray()
    i = 0
    while i < len(data):
        chunk = data[i + 2 : i + 4]
        if data[i : i + 2] == b"\\x" and len(chunk) == 2 and re.fullmatch(rb"[0-9a-fA-F]{2}", chunk):
            out.append(int(chunk, 16))
            i += 4
        else:
            out.append(data[i])
            i += 1
    return bytes(out)


def fmt_size(n: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(n)
    for unit in units:
        if value < 1024 or unit == units[-1]:
            return f"{value:.1f} {unit}" if unit != "B" else f"{n} B"
        value /= 1024
    return f"{n} B"


def hexdump(data: bytes, base: int = 0, width: int = 16) -> str:
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off : off + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + off:08x}  {hexpart}  |{text}|")
    return "\n".join(lines)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    return good / len(data)


def preview(data: bytes, limit: int = 240) -> str:
    text = data[:limit].decode("utf-8", "replace")
    text = "".join(ch if ch in "\n\t" or 32 <= ord(ch) < 127 or ord(ch) > 0x2E80 else "." for ch in text)
    return text


FLAG_RE = re.compile(rb"(?i)(?:flag|ctf|key|secret)\s*[\{:=]\s*[^\s\r\n]{2,120}")


def flag_hits(data: bytes) -> list[str]:
    hits = []
    for m in FLAG_RE.finditer(data):
        item = m.group(0).decode("latin-1", "replace")
        if item not in hits:
            hits.append(item)
    return hits


def _text_score(data: bytes) -> float:
    if not data:
        return -1.0
    counts = Counter(data)
    n = len(data)
    printable = sum(c for b, c in counts.items() if 32 <= b < 127 or b in (9, 10, 13))
    score = printable / n
    common = sum(counts.get(c, 0) for c in b" etaoinshrdluETAOINSHRDLU")
    score += min(0.35, common / n * 0.7)
    if FLAG_RE.search(data):
        score += 0.8
    return score


# --------------------------------------------------------------------------- #
# 文件类型识别
# --------------------------------------------------------------------------- #
def detect_type(data: bytes) -> tuple[str, str, str]:
    """返回 (类型名, 扩展名, 说明)。"""
    head = data[:4096]
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG 图片", "png", "支持内置结构审计与 LSB 提取"
    if head.startswith(b"\xff\xd8\xff"):
        return "JPEG 图片", "jpg", "常见隐写载体，建议配合 exiftool / steghide"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "GIF 图片", "gif", "多帧图片，注意帧间差异"
    if head[:2] == b"BM":
        return "BMP 位图", "bmp", "无压缩位图，适合 LSB / 调色板分析"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "WebP 图片", "webp", ""
    if head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "WAV 音频", "wav", "可尝试频谱图 / LSB 音频隐写"
    if head[:4] == b"RIFF" and head[8:12] == b"AVI ":
        return "AVI 视频", "avi", ""
    if head[:4] == b"PK\x03\x04":
        return "ZIP 容器", "zip", "可能是 zip / jar / apk / docx / xlsx / pptx"
    if head[:4] == b"PK\x05\x06":
        return "空 ZIP 归档", "zip", "只有中央目录，通常异常"
    if head[:6] == b"Rar!\x1a\x07":
        return "RAR 压缩包", "rar", ""
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z 压缩包", "7z", ""
    if head[:2] == b"\x1f\x8b":
        return "GZIP 压缩", "gz", ""
    if head[:3] == b"BZh":
        return "BZIP2 压缩", "bz2", ""
    if head[:6] == b"\xfd7zXZ\x00":
        return "XZ 压缩", "xz", ""
    if head[:5] == b"%PDF-":
        return "PDF 文档", "pdf", ""
    if head[:4] == b"\x7fELF":
        return "ELF 可执行 / 目标文件", "elf", "用 readelf / objdump 进一步分析"
    if head[:2] == b"MZ":
        return "Windows PE 可执行文件", "exe", "用 PE 工具 / strings 进一步分析"
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "OLE 复合文档", "doc", "Office 97-2003 / MSI 等旧格式"
    if head[:16] == b"SQLite format 3\x00":
        return "SQLite 数据库", "sqlite", "可用 sqlite3 查询表结构"
    if head[4:8] == b"ftyp":
        return "MP4 / MOV 视频", "mp4", ""
    if head[:4] == b"OggS":
        return "OGG 媒体", "ogg", ""
    if head[:3] == b"ID3":
        return "MP3 音频 (ID3)", "mp3", ""
    if head[:4] == b"fLaC":
        return "FLAC 音频", "flac", ""
    if head[:4] == b"\x1aE\xdf\xa3":
        return "Matroska / WebM", "mkv", ""
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1"):
        return "PCAP 流量包", "pcap", "用 tshark 分析协议与对象"
    if head[:4] == b"\x0a\x0d\x0d\x0a":
        return "PCAPNG 流量包", "pcapng", "用 tshark 分析协议与对象"
    if head[257:262] == b"ustar":
        return "TAR 归档", "tar", ""
    if b"-----BEGIN" in head[:2048]:
        return "PEM 文本", "pem", "证书 / 私钥 / 公钥"
    if head[:5] in (b"<?xml", b"<!DOC") or head[:6] == b"<html>":
        return "XML / HTML 文本", "xml", ""
    if printable_ratio(head[:4096]) > 0.95:
        return "纯文本", "txt", ""
    return "未知 / 二进制数据", "", ""


MAGIC_TABLE = [
    (b"\x89PNG\r\n\x1a\n", "PNG 图片", True),
    (b"\xff\xd8\xff", "JPEG 图片", True),
    (b"GIF87a", "GIF 图片", True),
    (b"GIF89a", "GIF 图片", True),
    (b"PK\x03\x04", "ZIP 局部头", True),
    (b"PK\x05\x06", "ZIP 中央目录结束", True),
    (b"Rar!\x1a\x07", "RAR 压缩包", True),
    (b"7z\xbc\xaf\x27\x1c", "7z 压缩包", True),
    (b"\x1f\x8b\x08", "GZIP 压缩", True),
    (b"BZh", "BZIP2 压缩", True),
    (b"\xfd7zXZ\x00", "XZ 压缩", True),
    (b"%PDF-", "PDF 文档", True),
    (b"\x7fELF", "ELF 文件", True),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "OLE 复合文档", True),
    (b"SQLite format 3\x00", "SQLite 数据库", True),
    (b"\x1aE\xdf\xa3", "Matroska / WebM", True),
    (b"\x0a\x0d\x0d\x0a", "PCAPNG 流量包", True),
    (b"\xd4\xc3\xb2\xa1", "PCAP 流量包", True),
    (b"-----BEGIN", "PEM 文本", True),
    (b"MZ", "PE 可执行文件", False),
    (b"BM", "BMP 位图", False),
    (b"ID3", "MP3 音频", False),
    (b"fLaC", "FLAC 音频", False),
    (b"OggS", "OGG 媒体", True),
]


def _zip_overview(data: bytes) -> str:
    import zipfile

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            bad = zf.testzip()
    except RuntimeError as exc:
        if "encrypted" in str(exc).lower() or "password" in str(exc).lower():
            return "ZIP 解析失败: 条目带加密标志。（可能是伪加密，运行「ZIP 结构与伪加密检测」确认）"
        return f"ZIP 解析失败: {exc}"
    except Exception as exc:
        return f"ZIP 解析失败: {exc}（可能被加密或结构异常，试试「ZIP 结构与伪加密检测」）"
    lines = [f"ZIP 条目数: {len(names)}"]
    for name in names[:15]:
        lines.append(f"    {name}")
    if len(names) > 15:
        lines.append(f"    ... 另有 {len(names) - 15} 个条目")
    kinds = {n.split("/")[0].lower() for n in names}
    if "androidmanifest.xml" in kinds or any(n.endswith(".dex") for n in names):
        lines.append("推断: Android APK")
    elif "word" in kinds or any(n.startswith("word/") for n in names):
        lines.append("推断: DOCX 文档")
    elif "xl" in kinds or any(n.startswith("xl/") for n in names):
        lines.append("推断: XLSX 表格")
    elif "ppt" in kinds or any(n.startswith("ppt/") for n in names):
        lines.append("推断: PPTX 演示文稿")
    elif "meta-inf" in kinds:
        lines.append("推断: JAR / Java 归档")
    if bad:
        lines.append(f"CRC 校验失败条目: {bad}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# 基础分析操作
# --------------------------------------------------------------------------- #
def op_filetype(ctx: BuiltinContext) -> str:
    path = ctx.path
    size = os.path.getsize(path)
    data = _read(path, limit=32 * 1024 * 1024)
    kind, ext, hint = detect_type(data)
    lines = [
        f"文件      : {path}",
        f"大小      : {size:,} 字节 ({fmt_size(size)})",
        f"类型      : {kind}" + (f"  (扩展名 .{ext})" if ext else ""),
    ]
    if hint:
        lines.append(f"说明      : {hint}")

    if size > 32 * 1024 * 1024:
        with open(path, "rb") as fh:
            fh.seek(-16, os.SEEK_END)
            data_tail = fh.read(16)
    else:
        data_tail = data[-16:]
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    lines += [
        f"MD5       : {md5.hexdigest()}",
        f"SHA1      : {sha1.hexdigest()}",
        f"SHA256    : {sha256.hexdigest()}",
    ]

    sample = data[: 2 * 1024 * 1024]
    ent = entropy(sample)
    lines.append(f"熵        : {ent:.4f} / 8.0000" + ("   ← 高熵，可能是加密/压缩/随机数据" if ent > 7.5 else ""))
    lines.append(f"可打印比例: {printable_ratio(data[:65536]):.1%}  (前 64 KiB)")
    lines.append(f"头 16 字节: {data[:16].hex(' ')}")
    lines.append(f"尾 16 字节: {data_tail.hex(' ')}")

    if data[:4] == b"PK\x03\x04":
        lines.append("")
        lines.append(_zip_overview(data))
    if data[:8] == b"\x89PNG\r\n\x1a\n" and len(data) >= 24:
        width, height = struct.unpack(">II", data[16:24])
        depth, color = data[24], data[25]
        lines.append(f"PNG 尺寸  : {width} x {height}, 位深 {depth}, 颜色类型 {color}")
    hits = flag_hits(data)
    if hits:
        lines.append("")
        lines.append("疑似 Flag / 关键字:")
        for hit in hits[:10]:
            lines.append(f"    {hit}")
    if size > 32 * 1024 * 1024:
        lines.append("")
        lines.append("提示: 文件较大，本操作只读取前 32 MiB 做类型与熵判断（哈希为全文件）。")
    return "\n".join(lines)


def op_strings(ctx: BuiltinContext) -> str:
    data = ctx.read()
    min_len = max(3, ctx.pi("min_len", 4))
    max_count = max(10, ctx.pi("max_count", 3000))
    mode = str(ctx.p("encoding", "ascii")).lower()

    found: list[tuple[int, str]] = []
    pattern = re.compile(rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}")
    for m in pattern.finditer(data):
        found.append((m.start(), m.group(0).decode("ascii", "replace")))
        if len(found) >= max_count * 2:
            break

    if mode in ("both", "utf16", "unicode"):
        utf16 = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(min_len).encode() + rb",}")
        for m in utf16.finditer(data):
            try:
                text = m.group(0).decode("utf-16-le")
            except UnicodeDecodeError:
                continue
            found.append((m.start(), text))
            if len(found) >= max_count * 2:
                break

    found.sort(key=lambda item: item[0])
    truncated = len(found) > max_count
    found = found[:max_count]
    lines = [f"[可打印字符串] 最小长度 {min_len}，共 {len(found)} 条" + ("（已截断）" if truncated else "")]
    for offset, text in found:
        lines.append(f"{offset:08x}  {text}")
    if not found:
        lines.append("（没有找到符合长度的可打印字符串，试试更小的 min_len）")
    return "\n".join(lines)


def op_magic(ctx: BuiltinContext) -> str:
    data = ctx.read()
    hits: list[tuple[int, str]] = []
    for sig, name, anywhere in MAGIC_TABLE:
        start = 0
        if not anywhere:
            if data.startswith(sig):
                hits.append((0, name))
            continue
        while True:
            idx = data.find(sig, start)
            if idx < 0:
                break
            hits.append((idx, name))
            start = idx + 1
            if len(hits) > 400:
                break
    # 去重并排序
    seen = set()
    unique = []
    for offset, name in sorted(hits):
        key = (offset, name)
        if key in seen:
            continue
        seen.add(key)
        unique.append((offset, name))

    lines = [f"[特征扫描] 命中 {len(unique)} 处（按偏移排序）"]
    for offset, name in unique[:200]:
        lines.append(f"0x{offset:08x}  {offset:>10}  {name}")
    if len(unique) > 200:
        lines.append(f"... 另有 {len(unique) - 200} 处未显示")

    lines.append("")
    lines.append("[尾部 / 结构检查]")
    lines.extend(_structure_checks(data))
    if len(unique) <= 1:
        lines.append("提示: 只有一处特征命中，文件可能是单一格式；若怀疑嵌套，可用「可打印字符串」和「熵值分布」。")
    return "\n".join(lines)


def _structure_checks(data: bytes) -> list[str]:
    out: list[str] = []
    checks = [
        ("PNG", b"IEND", b"\x89PNG\r\n\x1a\n", 8),
        ("JPEG", b"\xff\xd9", b"\xff\xd8\xff", 2),
        ("PDF", b"%%EOF", b"%PDF-", 5),
    ]
    for name, end_sig, start_sig, end_len in checks:
        if not data.startswith(start_sig):
            continue
        idx = data.rfind(end_sig)
        if idx < 0:
            out.append(f"{name}: 未找到结束标记，文件可能被截断")
            continue
        end = idx + end_len
        extra = len(data) - end
        if extra > 0:
            tail = data[end : end + 256]
            out.append(f"{name}: 结束标记在 0x{idx:08x}，其后有 {extra} 字节附加数据")
            out.append("  附加内容预览: " + preview(tail, 200).replace("\n", " "))
            out.append(hexdump(tail[:64], base=end))
        else:
            out.append(f"{name}: 结构完整，无尾部附加数据")

    if data.startswith(b"PK\x03\x04"):
        idx = data.rfind(b"PK\x05\x06")
        if idx >= 0 and idx + 22 <= len(data):
            comment_len = int.from_bytes(data[idx + 20 : idx + 22], "little")
            end = idx + 22 + comment_len
            extra = len(data) - end
            if extra > 0:
                out.append(f"ZIP: EOCD 在 0x{idx:08x}，其后有 {extra} 字节附加数据")
                out.append(hexdump(data[end : end + 64], base=end))
            else:
                out.append("ZIP: EOCD 结束位置与文件末尾一致")
    return out


def op_entropy(ctx: BuiltinContext) -> str:
    data = ctx.read()
    block = max(256, ctx.pi("block", 4096))
    total_blocks = max(1, (len(data) + block - 1) // block)
    step = 1
    if total_blocks > 256:
        step = math.ceil(total_blocks / 256)
    lines = [
        f"[熵值分布] 文件 {len(data):,} 字节，块大小 {block}，整体熵 {entropy(data[: 4 * 1024 * 1024]):.4f}",
        f"{'偏移':>10}  {'熵':>6}  {'分布':<20} 说明",
    ]
    high_ranges: list[tuple[int, int]] = []
    for index in range(0, total_blocks, step):
        start = index * block
        chunk = data[start : start + block]
        if not chunk:
            break
        value = entropy(chunk)
        bar = "#" * int(round(value / 8 * 20))
        note = "高熵（压缩/加密）" if value > 7.5 else ("低熵（文本/填充）" if value < 4 else "")
        lines.append(f"0x{start:08x}  {value:6.3f}  {bar:<20} {note}")
        if value > 7.5:
            if high_ranges and high_ranges[-1][1] == start:
                high_ranges[-1] = (high_ranges[-1][0], start + len(chunk))
            else:
                high_ranges.append((start, start + len(chunk)))
    if high_ranges:
        lines.append("")
        lines.append("高熵区间:")
        for start, end in high_ranges[:20]:
            lines.append(f"  0x{start:08x} - 0x{end:08x}  ({end - start:,} 字节)")
    if step > 1:
        lines.append(f"（块数过多，已按每 {step} 块抽样显示）")
    return "\n".join(lines)


def op_hexdump(ctx: BuiltinContext) -> str:
    data = ctx.read()
    offset = ctx.pi("offset", 0)
    length = max(16, ctx.pi("length", 256))
    if offset < 0:
        offset = max(0, len(data) + offset)
    chunk = data[offset : offset + length]
    header = f"[十六进制预览] offset={offset} length={len(chunk)}（文件共 {len(data):,} 字节）"
    return header + "\n" + (hexdump(chunk, base=offset) or "（空）")


def op_hash(ctx: BuiltinContext) -> str:
    path = ctx.path
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    sha512 = hashlib.sha512()
    crc = 0
    size = 0
    if ctx.data is not None:
        chunk = ctx.data
        size = len(chunk)
        md5.update(chunk)
        sha1.update(chunk)
        sha256.update(chunk)
        sha512.update(chunk)
        crc = zlib.crc32(chunk, crc)
    else:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                md5.update(chunk)
                sha1.update(chunk)
                sha256.update(chunk)
                sha512.update(chunk)
                crc = zlib.crc32(chunk, crc)
    return "\n".join(
        [
            f"来源  : {ctx.source_name}",
            f"大小  : {size:,} 字节 ({fmt_size(size)})",
            f"MD5   : {md5.hexdigest()}",
            f"SHA1  : {sha1.hexdigest()}",
            f"SHA256: {sha256.hexdigest()}",
            f"SHA512: {sha512.hexdigest()}",
            f"CRC32 : {crc & 0xFFFFFFFF:08x}",
        ]
    )


def op_flagscan(ctx: BuiltinContext) -> str:
    data = ctx.read()
    patterns = [
        ("flag/ctf", re.compile(rb"(?i)(?:flag|ctf)\{[^}\r\n]{1,120}\}")),
        ("关键字赋值", re.compile(rb"(?i)(?:flag|ctf|key|secret|token|passwd|password)\s*[:=]\s*[^\s\r\n]{2,120}")),
        ("可疑花括号", re.compile(rb"(?i)[a-z0-9_]{2,16}\{[^{}\r\n]{2,120}\}")),
        ("Base64 片段", re.compile(rb"[A-Za-z0-9+/]{24,}={0,2}")),
        ("长十六进制", re.compile(rb"(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])")),
    ]
    results: dict[str, list[str]] = {}
    positions: dict[str, int] = {}
    for label, pattern in patterns:
        for m in pattern.finditer(data):
            item = m.group(0).decode("latin-1", "replace").strip()
            if len(item) < 4:
                continue
            bucket = results.setdefault(label, [])
            if item not in bucket:
                bucket.append(item)
                positions.setdefault(item, m.start())
            if len(bucket) >= 40:
                break

    lines = [f"[Flag / 线索扫描] {ctx.path}"]
    if not results:
        lines.append("没有命中常见 flag 格式；可尝试: 内置 Base 解码 / XOR 爆破 / 查看熵值分布。")
        return "\n".join(lines)
    for label, items in results.items():
        lines.append("")
        lines.append(f"== {label} ({len(items)}) ==")
        for item in items:
            offset = positions.get(item, 0)
            lines.append(f"0x{offset:08x}  {item[:200]}")
    lines.append("")
    lines.append("提示: 扫描结果只是线索，Base64/十六进制片段需要进一步解码验证。")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# PNG 结构 / LSB
# --------------------------------------------------------------------------- #
PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _png_chunks(data: bytes) -> tuple[list[dict], int]:
    if not data.startswith(PNG_SIG):
        raise ValueError("不是 PNG 文件（签名不匹配）")
    pos = 8
    chunks: list[dict] = []
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos : pos + 4], "big")
        ctype = data[pos + 4 : pos + 8]
        if pos + 12 + length > len(data):
            chunks.append(
                {
                    "type": ctype,
                    "length": length,
                    "data": data[pos + 8 :],
                    "crc_ok": None,
                    "truncated": True,
                    "offset": pos,
                }
            )
            return chunks, len(data)
        payload = data[pos + 8 : pos + 8 + length]
        stored = int.from_bytes(data[pos + 8 + length : pos + 12 + length], "big")
        calc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
        chunks.append(
            {
                "type": ctype,
                "length": length,
                "data": payload,
                "crc_ok": stored == calc,
                "truncated": False,
                "offset": pos,
            }
        )
        pos += 12 + length
        if ctype == b"IEND":
            break
    return chunks, pos


def _png_text(chunk: dict) -> str:
    ctype = chunk["type"]
    payload = chunk.get("payload", chunk.get("data", b""))
    try:
        if ctype == b"tEXt":
            keyword, _, text = payload.partition(b"\x00")
            return f"{keyword.decode('latin-1')} = {text.decode('latin-1')}"
        if ctype == b"zTXt":
            keyword, _, rest = payload.partition(b"\x00")
            if not rest:
                return keyword.decode("latin-1")
            text = zlib.decompress(rest[1:]).decode("latin-1", "replace")
            return f"{keyword.decode('latin-1')} = {text}"
        if ctype == b"iTXt":
            parts = payload.split(b"\x00", 5)
            if len(parts) < 6:
                return ""
            keyword = parts[0].decode("latin-1")
            compressed = parts[1] == b"\x01"
            text = parts[5]
            if compressed:
                text = zlib.decompress(text)
            return f"{keyword} = {text.decode('utf-8', 'replace')}"
    except Exception as exc:
        return f"（解析失败: {exc}）"
    return ""


def _non_png_hint(data: bytes) -> str:
    png_offset = bytes(data).find(PNG_SIG)
    if png_offset > 0:
        return (
            f"不是从 0 开始的 PNG：偏移 0x{png_offset:x} 处找到 PNG 数据（可能是 JPEG 头/前缀 + PNG 的多格式文件）。\n"
            "请用「图片格式转换」（会自动找内嵌 PNG）或「按偏移雕刻文件」提取。"
        )
    try:
        kind, _detail, _confidence = detect_type(data[:4096])
    except Exception:
        kind = "未知类型"
    if "JPEG" in kind or "JPG" in kind:
        return (
            "不是 PNG 文件：文件头实际是 JPEG。\n"
            "请改用「JPEG 结构审计」看 EOI 后附加数据，或用「图片通道 / 位平面」继续。"
        )
    if "GIF" in kind:
        return "不是 PNG 文件：文件头实际是 GIF。请改用「GIF 帧提取」。"
    if "BMP" in kind:
        return "不是 PNG 文件：文件头实际是 BMP。请改用「BMP 信息」或「图片通道 / 位平面」。"
    return f"不是 PNG 文件：实际类型是 {kind}。请先用「文件识别与指纹」确认类型，再选对应工具。"


def op_image_convert(ctx: BuiltinContext) -> str:
    try:
        from PIL import Image
    except ImportError:
        return "需要 Pillow 才能转换图片。"
    fmt = str(ctx.p("format", "png")).strip().lower().lstrip(".")
    if fmt == "jpeg":
        fmt = "jpg"
    aliases = {
        "png": ("PNG", "png"),
        "jpg": ("JPEG", "jpg"),
        "bmp": ("BMP", "bmp"),
        "gif": ("GIF", "gif"),
        "tiff": ("TIFF", "tiff"),
        "tif": ("TIFF", "tiff"),
        "webp": ("WEBP", "webp"),
        "ico": ("ICO", "ico"),
    }
    if fmt not in aliases:
        return "format 可选 png / jpg / bmp / gif / tiff / webp / ico"
    pil_format, ext = aliases[fmt]
    quality = max(1, min(100, ctx.pi("quality", 95)))
    frame = max(0, ctx.pi("frame", 0))
    source_note = ""
    try:
        image = Image.open(ctx.path)
        if getattr(image, "n_frames", 1) > 1:
            image.seek(min(frame, image.n_frames - 1))
        image.load()
    except Exception as first_error:
        # 兼容 JPEG 头 + PNG 等“多格式/前缀干扰”文件：在文件内找图片签名再打开
        import io

        raw = Path(ctx.path).read_bytes()
        found = False
        for signature, label in (
            (PNG_SIG, "PNG"),
            (b"\xff\xd8\xff", "JPEG"),
            (b"GIF8", "GIF"),
            (b"BM", "BMP"),
        ):
            offset = raw.find(signature)
            if offset > 0:
                try:
                    image = Image.open(io.BytesIO(raw[offset:]))
                    if getattr(image, "n_frames", 1) > 1:
                        image.seek(min(frame, image.n_frames - 1))
                    image.load()
                    source_note = f"文件头不是 {label}，但在偏移 0x{offset:x} 找到 {label} 数据，已按内嵌图片处理。"
                    found = True
                    break
                except Exception:
                    continue
        if not found:
            return f"打开图片失败: {first_error}\n文件头: {raw[:16].hex(' ')}"

    width, height = image.size
    source_format = image.format or Path(ctx.path).suffix.lstrip(".").upper()
    try:
        if fmt == "jpg":
            if image.mode in ("RGBA", "LA", "P"):
                rgba = image.convert("RGBA")
                background = Image.new("RGB", rgba.size, (255, 255, 255))
                background.paste(rgba, mask=rgba.split()[-1])
                image = background
            else:
                image = image.convert("RGB")
        elif fmt in ("bmp",):
            image = image.convert("RGB") if image.mode not in ("RGB", "L", "P") else image
        elif fmt == "gif":
            image = image.convert("P")
        elif fmt == "ico":
            image = image.convert("RGBA")

        stem = Path(ctx.path).stem
        out = Path(ctx.outdir) / f"{stem}_converted.{ext}"
        index = 2
        while out.exists():
            out = Path(ctx.outdir) / f"{stem}_converted_{index}.{ext}"
            index += 1
        kwargs = {}
        if fmt == "jpg":
            kwargs = {"quality": quality, "optimize": True}
        elif fmt == "webp":
            kwargs = {"quality": quality}
        elif fmt == "ico":
            kwargs = {"sizes": [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]}
        image.save(out, format=pil_format, **kwargs)
    except Exception as exc:
        return f"转换失败: {exc}"

    return "\n".join(
        [
            f"[图片格式转换] {ctx.path}",
            f"源格式: {source_format}   尺寸: {width} x {height}",
            *([source_note] if source_note else []),
            f"输出: {out}   ({out.stat().st_size:,} 字节)",
            f"格式: {pil_format}" + (f"   质量: {quality}" if fmt in ("jpg", "webp") else ""),
            "提示: JPEG 是有损格式，转成 PNG 不会恢复已经丢失的 LSB 数据。",
        ]
    )


def op_png_check(ctx: BuiltinContext) -> str:
    data = _read(ctx.path)
    if not data.startswith(PNG_SIG):
        return "跳过 PNG 结构审计。\n" + _non_png_hint(data)
    try:
        chunks, end = _png_chunks(data)
    except ValueError as exc:
        return f"PNG 结构审计失败: {exc}"
    lines = [f"[PNG 结构审计] {ctx.path}", f"文件大小: {len(data):,} 字节"]
    for chunk in chunks:
        if chunk["type"] == b"IHDR" and len(chunk["data"]) >= 13:
            width, height = struct.unpack(">II", chunk["data"][:8])
            depth, color, comp, filt, inter = struct.unpack(">BBBBB", chunk["data"][8:13])
            lines.append(
                f"IHDR: {width} x {height}, 位深 {depth}, 颜色类型 {color}, "
                f"压缩 {comp}, 过滤 {filt}, 隔行 {inter}"
            )
            break
    lines.append("")
    lines.append(f"{'序号':>4} {'类型':<6} {'长度':>8} {'偏移':>10}  CRC")
    for index, chunk in enumerate(chunks):
        ctype = chunk["type"].decode("latin-1", "replace")
        crc = "截断" if chunk["crc_ok"] is None else ("OK" if chunk["crc_ok"] else "错误")
        lines.append(f"{index:>4} {ctype:<6} {chunk['length']:>8} 0x{chunk['offset']:08x}  {crc}")

    texts = [c for c in chunks if c["type"] in (b"tEXt", b"zTXt", b"iTXt")]
    if texts:
        lines.append("")
        lines.append("文本块:")
        for chunk in texts:
            lines.append("    " + _png_text(chunk)[:500])

    bad = [c for c in chunks if c["crc_ok"] is False]
    if bad:
        lines.append("")
        lines.append(f"警告: {len(bad)} 个数据块 CRC 校验失败，可能被隐写工具修改过。")
    unknown = [
        c
        for c in chunks
        if c["type"].isalpha()
        and c["type"] not in (b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"zTXt", b"iTXt", b"tRNS", b"gAMA", b"pHYs", b"sRGB", b"bKGD", b"tIME", b"iCCP", b"sBIT", b"cHRM", b"eXIf")
    ]
    if unknown:
        lines.append("")
        lines.append("非常规数据块（注意隐写）:")
        for chunk in unknown:
            lines.append(f"    {chunk['type'].decode('latin-1')}  长度 {chunk['length']}  偏移 0x{chunk['offset']:08x}")

    lines.append("")
    if end < len(data):
        extra = data[end:]
        lines.append(f"IEND 结束于 0x{end:08x}，其后有 {len(extra):,} 字节附加数据（常见隐写手法）:")
        lines.append(hexdump(extra[:128], base=end))
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in extra[:512])
        lines.append(f"可打印预览: {text}")
        hits = flag_hits(extra)
        if hits:
            lines.append("命中: " + " | ".join(hits))
    else:
        lines.append("IEND 正好在文件末尾，没有尾部附加数据。")
    return "\n".join(lines)


def _lsb_from_array(arr, plane: int, channels: str, max_bytes: int, bitorder: str = "msb") -> bytes:
    import numpy as np

    index = {"R": 0, "G": 1, "B": 2, "A": 3}
    picked = [index[c] for c in channels if c in index]
    if not picked:
        picked = [0, 1, 2]
    flat = arr[:, :, picked].reshape(-1, len(picked))
    take = min(len(flat), max_bytes * 8)
    bits = ((flat[:take] >> plane) & 1).astype("uint8").reshape(-1)[: max_bytes * 8]
    out = np.packbits(bits).tobytes()
    if bitorder == "lsb":
        out = bytes(int(f"{byte:08b}"[::-1], 2) for byte in out)
    return out


def _lsb_pure(path: str, plane: int, channels: str, max_bytes: int, bitorder: str = "msb") -> bytes:
    from PIL import Image

    img = Image.open(path).convert("RGBA")
    index = {"R": 0, "G": 1, "B": 2, "A": 3}
    picked = [index[c] for c in channels if c in index] or [0, 1, 2]
    raw = img.tobytes()
    bits: list[int] = []
    need = max_bytes * 8
    for pos in range(0, len(raw), 4):
        for idx in picked:
            bits.append((raw[pos + idx] >> plane) & 1)
            if len(bits) >= need:
                break
        if len(bits) >= need:
            break
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        value = 0
        for bit in bits[i : i + 8]:
            value = (value << 1) | bit
        out.append(value)
    return bytes(out)


def _lsb_report(payload: bytes) -> tuple[float, str]:
    ratio = printable_ratio(payload[:512]) if payload else 0.0
    text = preview(payload, 300).replace("\n", " ")
    return ratio, text


def op_png_lsb(ctx: BuiltinContext) -> str:
    try:
        from PIL import Image
    except ImportError:
        return "需要 Pillow 才能做 LSB 提取: pip install pillow"
    try:
        img = Image.open(ctx.path).convert("RGBA")
    except Exception as exc:
        return f"打开图片失败: {exc}"

    max_bytes = max(64, ctx.pi("max_bytes", 4096))
    mode = str(ctx.p("mode", "auto")).lower()
    bitorder = str(ctx.p("bitorder", "msb")).lower()
    if bitorder not in ("msb", "lsb"):
        bitorder = "msb"
    try:
        import numpy as np

        arr = np.asarray(img, dtype="uint8")
        extract_raw = lambda plane, channels, order, limit: _lsb_from_array(arr, plane, channels, limit, order)
    except ImportError:
        np = None
        extract_raw = lambda plane, channels, order, limit: _lsb_pure(ctx.path, plane, channels, limit, order)

    image_exts = {"png", "jpg", "gif", "bmp", "webp", "tif", "tiff"}
    lines = [f"[PNG LSB 提取] {ctx.path}", f"图片尺寸: {img.width} x {img.height}，最多提取 {max_bytes} 字节"]
    stem = Path(ctx.path).stem

    def extract_payload(plane: int, channels: str, order: str) -> bytes:
        payload = extract_raw(plane, channels, order, max_bytes)
        kind, ext, _ = detect_type(payload)
        if ext in image_exts and len(payload) >= max_bytes:
            picked = sum(1 for c in channels if c in "RGBA")
            capacity = max(max_bytes, img.width * img.height * max(1, picked) // 8)
            capacity = min(capacity, 8 * 1024 * 1024)
            payload = extract_raw(plane, channels, order, capacity)
        return payload

    def save(payload: bytes, tag: str) -> str:
        kind, ext, _ = detect_type(payload)
        suffix = ext if ext in image_exts else "bin"
        out = Path(ctx.outdir) / f"lsb_{stem}_{tag}.{suffix}"
        out.write_bytes(payload)
        return str(out)

    if mode != "auto":
        plane = max(0, min(7, ctx.pi("plane", 0)))
        channels = str(ctx.p("channel", "RGB")).upper()
        payload = extract_payload(plane, channels, bitorder)
        kind, ext, _ = detect_type(payload)
        is_image = ext in image_exts
        ratio, text = _lsb_report(payload)
        path = save(payload, f"p{plane}_{channels}_{bitorder}")
        lines += [
            f"参数: plane={plane}（0=最低位）, channels={channels}, bitorder={bitorder}",
            f"可打印比例: {ratio:.1%}",
            f"提取类型: {kind or '未知 / 二进制数据'}" + ("（图片已保存，可直接预览）" if is_image else ""),
            f"预览: {text}",
            f"完整数据已保存: {path}",
        ]
        if not np:
            lines.append("（未安装 numpy，使用纯 Python 提取，速度较慢）")
        return "\n".join(lines)

    channels_list = ["RGB", "R", "G", "B", "A", "BGR"]
    candidates = []
    for plane in range(8):
        for channels in channels_list:
            for order in ("msb", "lsb"):
                payload = extract_payload(plane, channels, order)
                kind, ext, _ = detect_type(payload)
                is_image = ext in image_exts
                score = _text_score(payload)
                ratio, text = _lsb_report(payload)
                if is_image:
                    score += 5.0
                if FLAG_RE.search(payload):
                    score += 2.0
                candidates.append((score, plane, channels, order, payload, ratio, text, is_image, kind))
    candidates.sort(key=lambda item: item[0], reverse=True)

    shown = 0
    lines.append("")
    lines.append("自动扫描 bit plane 0-7 × 通道组合 × 位序（msb/lsb），按可读性和图片签名排序:")
    for score, plane, channels, order, payload, ratio, text, is_image, kind in candidates:
        if shown >= 12:
            break
        if not is_image and ratio < 0.80 and not FLAG_RE.search(payload):
            continue
        shown += 1
        label = f"图片={kind}" if is_image else f"可打印 {ratio:5.1%}"
        lines.append(
            f"  plane={plane} channel={channels:<3} bitorder={order:<3} {label:<16} 预览: {text[:100]}"
        )
    if not shown:
        lines.append("  没有发现明显的可读文本。可尝试手动指定 plane / channel / bitorder，或换用 zsteg。")

    best = candidates[0]
    if best[0] > 0.9 or FLAG_RE.search(best[4]) or best[7]:
        path = save(best[4], f"best_p{best[1]}_{best[2]}_{best[3]}")
        lines.append("")
        lines.append(
            ("最佳候选（图片）已保存: " if best[7] else "最佳候选已保存: ") + path
        )
        hits = flag_hits(best[4])
        if hits:
            lines.append("命中: " + " | ".join(hits))
    return "\n".join(lines)

# --------------------------------------------------------------------------- #
# ZIP 结构 / 伪加密
# --------------------------------------------------------------------------- #
@dataclass
class ZipEntry:
    name: str
    flag: int
    method: int
    crc: int
    csize: int
    usize: int
    local_offset: int
    local_flag: int | None = None
    data_start: int | None = None
    central_flag_pos: int | None = None
    local_flag_pos: int | None = None
    aes: bool = False
    status: str = ""
    pseudo: bool = False


def _zip_find_eocd(data: bytes) -> int:
    start = max(0, len(data) - 65557)
    idx = data.rfind(b"PK\x05\x06", start)
    while idx >= 0:
        if idx + 22 <= len(data):
            comment_len = int.from_bytes(data[idx + 20 : idx + 22], "little")
            if idx + 22 + comment_len <= len(data):
                return idx
        idx = data.rfind(b"PK\x05\x06", start, idx)
    return -1


def _zip_parse(data: bytes) -> tuple[list[ZipEntry], dict]:
    info = {"eocd": -1, "count": 0, "cd_offset": 0, "cd_size": 0, "comment": b"", "zip64": False}
    eocd = _zip_find_eocd(data)
    if eocd < 0:
        raise ValueError("找不到 ZIP 中央目录结束标记（可能不是完整 ZIP）")
    info["eocd"] = eocd
    count = int.from_bytes(data[eocd + 10 : eocd + 12], "little")
    cd_size = int.from_bytes(data[eocd + 12 : eocd + 16], "little")
    cd_offset = int.from_bytes(data[eocd + 16 : eocd + 20], "little")
    comment_len = int.from_bytes(data[eocd + 20 : eocd + 22], "little")
    info["comment"] = data[eocd + 22 : eocd + 22 + comment_len]

    if count == 0xFFFF or cd_offset == 0xFFFFFFFF:
        loc = data.rfind(b"PK\x06\x06", 0, eocd)
        if loc >= 0 and loc + 56 <= len(data):
            count = int.from_bytes(data[loc + 32 : loc + 40], "little")
            cd_size = int.from_bytes(data[loc + 40 : loc + 48], "little")
            cd_offset = int.from_bytes(data[loc + 48 : loc + 56], "little")
            info["zip64"] = True

    info["count"] = count
    info["cd_offset"] = cd_offset
    info["cd_size"] = cd_size

    entries: list[ZipEntry] = []
    pos = cd_offset
    for _ in range(count):
        if data[pos : pos + 4] != b"PK\x01\x02":
            break
        (
            _ver_made, _ver_need, flag, method, _mtime, _mdate, crc, csize, usize,
            nlen, elen, clen, _disk, _iattr, _eattr, lho,
        ) = struct.unpack_from("<HHHHHHIIIHHHHHII", data, pos + 4)
        raw_name = data[pos + 46 : pos + 46 + nlen]
        name = raw_name.decode("utf-8", "replace") if flag & 0x800 else raw_name.decode("gbk", "replace")
        extra = data[pos + 46 + nlen : pos + 46 + nlen + elen]
        entry = ZipEntry(
            name=name,
            flag=flag,
            method=method,
            crc=crc,
            csize=csize,
            usize=usize,
            local_offset=lho,
            central_flag_pos=pos + 8,
        )
        entry.aes = b"\x01\x99" in extra or b"\x99\x01" in extra
        if data[lho : lho + 4] == b"PK\x03\x04":
            (
                _lv, lflag, lmethod, _lt, _ld, _lcrc, _lcs, _lus, lnlen, lelen,
            ) = struct.unpack_from("<HHHHHIIIHH", data, lho + 4)
            entry.local_flag = lflag
            entry.local_flag_pos = lho + 6
            entry.data_start = lho + 30 + lnlen + lelen
            if lmethod != method:
                entry.status = "本地头与中央目录的压缩方法不一致"
        else:
            entry.status = "本地文件头损坏（偏移错误）"
        entries.append(entry)
        pos += 46 + nlen + elen + clen
    return entries, info


METHOD_NAMES = {0: "存储", 8: "Deflate", 9: "Deflate64", 12: "BZIP2", 14: "LZMA", 93: "Zstd", 99: "AES"}


def _zip_diagnose(entry: ZipEntry, data: bytes) -> None:
    if entry.aes:
        entry.status = "AES 加密（需要密码）"
        return
    if not (entry.flag & 1):
        entry.status = "正常"
        return
    raw = b""
    if entry.data_start is not None and entry.csize > 0:
        raw = data[entry.data_start : entry.data_start + entry.csize]
    if entry.method == 0 and len(raw) == entry.usize:
        entry.status = "伪加密（无 12 字节加密头，可修复）"
        entry.pseudo = True
        return
    if entry.method == 8 and raw:
        try:
            plain = zlib.decompressobj(-15).decompress(raw)
            if len(plain) == entry.usize and (zlib.crc32(plain) & 0xFFFFFFFF) == entry.crc:
                entry.status = "伪加密（数据可正常解压，可修复）"
                entry.pseudo = True
                return
        except zlib.error:
            pass
    entry.status = "加密（需要密码）"


def op_zip_check(ctx: BuiltinContext) -> str:
    data = _read(ctx.path)
    if not data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "不是 ZIP/APK/JAR/DOCX 容器，跳过 ZIP 结构检测。（可先用「文件识别与指纹」确认类型）"
    try:
        entries, info = _zip_parse(data)
    except ValueError as exc:
        return f"ZIP 结构检测失败: {exc}"
    for entry in entries:
        _zip_diagnose(entry, data)

    lines = [
        f"[ZIP 结构检测] {ctx.path}",
        f"文件大小: {len(data):,} 字节 | 条目数: {len(entries)}"
        + (" | ZIP64" if info["zip64"] else ""),
        f"中央目录: 偏移 0x{info['cd_offset']:08x}, 大小 {info['cd_size']:,} 字节",
    ]
    if info["comment"]:
        lines.append(f"注释: {info['comment'][:200].decode('latin-1', 'replace')}")
    lines.append("")
    lines.append(f"{'名称':<40} {'方法':<8} {'压缩后':>10} {'原始':>10}  结论")
    pseudo_count = 0
    for entry in entries:
        name = entry.name if len(entry.name) <= 38 else entry.name[:35] + "..."
        method = METHOD_NAMES.get(entry.method, str(entry.method))
        lines.append(f"{name:<40} {method:<8} {entry.csize:>10} {entry.usize:>10}  {entry.status}")
        if entry.pseudo:
            pseudo_count += 1

    lines.append("")
    if pseudo_count:
        lines.append(f"检测到 {pseudo_count} 个伪加密条目，运行「ZIP 伪加密修复」可直接生成可解压副本。")
    else:
        lines.append("未发现伪加密条目。")
    notes = []
    for entry in entries:
        if entry.local_flag is not None and (entry.local_flag & 1) != (entry.flag & 1):
            notes.append(f"  {entry.name}: 本地头 flag=0x{entry.local_flag:04x}，中央目录 flag=0x{entry.flag:04x}（不一致，常见于伪加密）")
    if notes:
        lines.append("")
        lines.append("标志位不一致:")
        lines.extend(notes[:20])

    if info["eocd"] + 22 + len(info["comment"]) < len(data):
        extra = len(data) - (info["eocd"] + 22 + len(info["comment"]))
        lines.append("")
        lines.append(f"EOCD 之后附加了 {extra} 字节数据:")
        lines.append(hexdump(data[info["eocd"] + 22 + len(info["comment"]) :][:64]))
    return "\n".join(lines)


def op_zip_fix(ctx: BuiltinContext) -> str:
    data = _read(ctx.path)
    if not data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "不是 ZIP 容器，无需修复。"
    try:
        entries, info = _zip_parse(data)
    except ValueError as exc:
        return f"修复失败: {exc}"
    for entry in entries:
        _zip_diagnose(entry, data)
    targets = [entry for entry in entries if entry.pseudo]
    if not targets:
        return "没有检测到伪加密条目，无需修复。\n（如果 ZIP 确实打不开，可能是真加密或数据损坏，可尝试 7z / bkcrack。）"

    buf = bytearray(data)
    for entry in targets:
        if entry.central_flag_pos is not None:
            buf[entry.central_flag_pos] = buf[entry.central_flag_pos] & 0xFE
        if entry.local_flag_pos is not None and entry.local_flag is not None:
            buf[entry.local_flag_pos] = buf[entry.local_flag_pos] & 0xFE

    out = Path(ctx.outdir) / f"{Path(ctx.path).stem}_fixed.zip"
    out.write_bytes(bytes(buf))

    lines = [f"[ZIP 伪加密修复] 已修复 {len(targets)} 个条目", f"输出文件: {out}"]
    for entry in targets:
        lines.append(f"    修复: {entry.name}")
    lines.append("")
    lines.append("[验证] 重新打开并读取所有条目:")
    try:
        import zipfile

        with zipfile.ZipFile(out) as zf:
            bad = zf.testzip()
            lines.append(f"    条目数: {len(zf.namelist())}")
            for name in zf.namelist()[:20]:
                try:
                    payload = zf.read(name)
                    lines.append(f"    OK  {name}  ({len(payload)} 字节)")
                except Exception as exc:
                    lines.append(f"    FAIL {name}  {exc}")
            if bad:
                lines.append(f"    CRC 失败条目: {bad}")
    except Exception as exc:
        lines.append(f"    验证失败: {exc}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# XOR
# --------------------------------------------------------------------------- #
_FREQ = {
    " ": 12.0, "e": 10.0, "t": 9.0, "a": 8.2, "o": 7.5, "i": 7.0, "n": 6.7,
    "s": 6.3, "h": 6.1, "r": 6.0, "d": 4.3, "l": 4.0, "u": 2.8, "c": 2.8,
    "m": 2.4, "f": 2.2, "w": 2.0, "g": 2.0, "y": 2.0, "p": 1.9, "b": 1.5,
    "v": 1.0, "k": 0.8, "j": 0.15, "x": 0.15, "q": 0.1, "z": 0.07,
}


def _char_score(b: int) -> float:
    if b in (9, 10, 13):
        return 1.0
    if 32 <= b < 127:
        return _FREQ.get(chr(b).lower(), 0.0) + 0.5
    return -4.0


def _column_score(data: bytes) -> float:
    return sum(_char_score(b) for b in data) / max(1, len(data))


def _xor_single_best(data: bytes, top: int = 8) -> list[tuple[float, int, bytes]]:
    results = []
    for key in range(256):
        table = bytes(b ^ key for b in range(256))
        plain = data.translate(table)
        results.append((_text_score(plain), key, plain))
    results.sort(key=lambda item: item[0], reverse=True)
    return results[:top]


def op_xor_single(ctx: BuiltinContext) -> str:
    data = ctx.read()
    sample = data[: min(len(data), 65536)]
    results = _xor_single_best(sample, top=8)
    lines = [f"[单字节 XOR 爆破] {ctx.source_name}", f"参与评分: {len(sample):,} 字节（最多 65536）", ""]
    for rank, (score, key, plain) in enumerate(results, 1):
        text = preview(plain, 120).replace("\n", " ")
        lines.append(f"第 {rank} 名  key=0x{key:02x} ({key:3d} {chr(key) if 32 <= key < 127 else '.'})  评分 {score:.3f}")
        lines.append(f"    {text}")
        hits = flag_hits(plain)
        if hits:
            lines.append(f"    ★ 命中: {' | '.join(hits)}")
        lines.append("")
    lines.append("提示: 评分只按可读性排序，真正结果需要人工确认；可用「重复密钥 XOR」处理多字节密钥。")
    return "\n".join(lines)


def _hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def _xor_key_lengths(sample: bytes, max_len: int, top: int = 3) -> list[tuple[float, int]]:
    scores = []
    for size in range(1, max_len + 1):
        if len(sample) < size * 4:
            break
        blocks = [sample[i * size : (i + 1) * size] for i in range(4)]
        distances = []
        for i in range(len(blocks) - 1):
            distances.append(_hamming(blocks[i], blocks[i + 1]) / size)
        if distances:
            scores.append((sum(distances) / len(distances), size))
    scores.sort()
    return scores[:top]


def _xor_repeat_decode(data: bytes, key: bytes) -> bytes:
    if not key:
        return data
    if len(key) == 1:
        return data.translate(bytes(b ^ key[0] for b in range(256)))
    try:
        import numpy as np

        arr = np.frombuffer(data, dtype=np.uint8)
        stream = (key * (len(data) // len(key) + 1))[: len(data)]
        return (arr ^ np.frombuffer(stream, dtype=np.uint8)).tobytes()
    except Exception:
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def op_xor_repeat(ctx: BuiltinContext) -> str:
    data = ctx.read()
    raw_key = str(ctx.p("key", "") or "").strip()
    lines = [f"[重复密钥 XOR] {ctx.source_name}"]

    if raw_key:
        if raw_key.startswith(("0x", "0X")):
            key = bytes.fromhex(raw_key[2:])
        elif raw_key.startswith("\\x"):
            key = bytes.fromhex(raw_key.replace("\\x", ""))
        else:
            key = raw_key.encode("utf-8", "replace")
        plain = _xor_repeat_decode(data, key)
        lines.append(f"使用密钥: {key!r}")
        lines.append("")
        if printable_ratio(plain[:4096]) > 0.8:
            lines.append(preview(plain, MAX_PREVIEW))
        else:
            lines.append(hexdump(plain[:512]))
        hits = flag_hits(plain)
        if hits:
            lines.append("")
            lines.append("命中: " + " | ".join(hits))
        return "\n".join(lines)

    max_len = max(2, min(64, ctx.pi("max_key_len", 32)))
    sample = data[: min(len(data), 8192)]
    candidates = _xor_key_lengths(sample, max_len, top=3)
    if not candidates:
        return "\n".join(lines + ["文件太短，无法推断密钥长度。"])

    lines.append(f"候选密钥长度（按汉明距离）: " + ", ".join(f"{size}({dist:.2f})" for dist, size in candidates))
    attempts = []
    score_table = [_char_score(value) for value in range(256)]
    for _dist, size in candidates:
        key = bytearray()
        for column in range(size):
            counts = Counter(data[column::size][:4096])
            best_score, best_byte = -1e9, 0
            for byte in range(256):
                score = sum(count * score_table[value ^ byte] for value, count in counts.items())
                if score > best_score:
                    best_score, best_byte = score, byte
            key.append(best_byte)
        plain = _xor_repeat_decode(data, bytes(key))
        attempts.append((_text_score(plain[:8192]), bytes(key), plain))

    attempts.sort(key=lambda item: item[0], reverse=True)
    lines.append("")
    for rank, (score, key, plain) in enumerate(attempts, 1):
        printable_key = "".join(chr(b) if 32 <= b < 127 else "." for b in key)
        lines.append(f"候选 {rank}: key={key.hex()}  (\"{printable_key}\")  评分 {score:.3f}")
        lines.append("    " + preview(plain[:300], 300).replace("\n", " "))
        hits = flag_hits(plain)
        if hits:
            lines.append(f"    ★ 命中: {' | '.join(hits)}")
        lines.append("")
    lines.append("如果密钥已知，在运行前填入 key（支持 0x 开头的十六进制）。")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# 编码 / 古典密码
# --------------------------------------------------------------------------- #
def _decode_step(name: str, payload: bytes) -> bytes:
    text = payload.decode("latin-1")
    compact = re.sub(r"\s+", "", text)
    if name in ("hex", "base16", "b16"):
        return bytes.fromhex(compact)
    if name in ("base64", "b64"):
        padded = compact + "=" * (-len(compact) % 4)
        return base64.b64decode(padded)
    if name in ("base32", "b32"):
        padded = compact.upper() + "=" * (-len(compact.upper()) % 8)
        return base64.b32decode(padded)
    if name in ("base85", "b85", "ascii85"):
        return base64.b85decode(compact)
    if name in ("url", "urlencode"):
        import urllib.parse

        return urllib.parse.unquote_to_bytes(compact)
    if name in ("rot13",):
        import codecs

        return codecs.decode(text, "rot_13").encode("latin-1")
    if name in ("reverse", "rev"):
        return payload[::-1]
    raise ValueError(f"不支持的解码方式: {name}")


def _sniff_encoding(payload: bytes) -> str | None:
    text = payload.decode("latin-1", "replace").strip()
    compact = re.sub(r"\s+", "", text)
    if len(compact) < 8:
        return None
    if re.search(r"%[0-9A-Fa-f]{2}", compact) and re.fullmatch(r"[0-9A-Za-z%._~!$&'()*+,;=:@/?-]+", compact):
        return "url"
    if len(compact) >= 16 and len(compact) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", compact):
        return "hex"
    if len(compact) >= 16 and len(compact) % 8 == 0 and re.fullmatch(r"[A-Z2-7]+=*", compact):
        return "base32"
    if (
        len(compact) >= 16
        and len(compact) % 4 == 0
        and re.fullmatch(r"[A-Za-z0-9+/]+=*", compact)
        and re.search(r"[A-Z]", compact)
        and re.search(r"[a-z]", compact)
        and (re.search(r"[0-9+/=]", compact) or len(compact) >= 24)
    ):
        return "base64"
    return None


def op_base_codec(ctx: BuiltinContext) -> str:
    data = ctx.read()
    mode = str(ctx.p("mode", "decode")).lower()
    chain = str(ctx.p("chain", "auto"))
    steps = [part.strip().lower() for part in re.split(r"[,> ]+", chain) if part.strip()]
    lines = [f"[Base / 编码处理] {ctx.source_name}", f"模式: {mode}，链: {chain or 'auto'}"]

    payload = data
    if mode == "encode":
        for name in steps:
            try:
                text = payload.decode("latin-1")
                if name in ("base64", "b64"):
                    payload = base64.b64encode(payload)
                elif name in ("base32", "b32"):
                    payload = base64.b32encode(payload)
                elif name in ("hex", "base16"):
                    payload = payload.hex().encode()
                elif name in ("base85", "b85"):
                    payload = base64.b85encode(payload)
                elif name in ("url",):
                    import urllib.parse

                    payload = urllib.parse.quote_from_bytes(payload).encode()
                elif name in ("rot13",):
                    import codecs

                    payload = codecs.encode(text, "rot_13").encode("latin-1")
                elif name in ("reverse", "rev"):
                    payload = payload[::-1]
                else:
                    raise ValueError(f"不支持的编码方式: {name}")
            except Exception as exc:
                return "\n".join(lines + [f"编码失败: {exc}"])
            lines.append(f"  步骤 {name}: -> {len(payload)} 字节")
        lines.append("")
        lines.append(payload.decode("utf-8", "replace")[:MAX_PREVIEW])
        return "\n".join(lines)

    if not steps or steps == ["auto"]:
        steps = []
        for depth in range(1, 5):
            name = _sniff_encoding(payload)
            if not name:
                if depth == 1:
                    lines.append("没有自动识别出常见编码（base64 / base32 / hex / url）。")
                break
            try:
                decoded = _decode_step(name, payload)
            except Exception as exc:
                lines.append(f"  步骤 {depth} {name}: 解码失败 {exc}")
                break
            ratio = printable_ratio(decoded[:4096])
            lines.append(f"  步骤 {depth}: {name} -> {len(decoded)} 字节，可打印 {ratio:.1%}")
            lines.append("      " + preview(decoded, 160).replace("\n", " "))
            if ratio < 0.70 and not FLAG_RE.search(decoded):
                lines.append("      （结果不像文本，停止自动链）")
                payload = decoded
                break
            payload = decoded
            steps.append(name)
    else:
        for name in steps:
            try:
                payload = _decode_step(name, payload)
            except Exception as exc:
                lines.append(f"  步骤 {name}: 失败 {exc}")
                break
            lines.append(f"  步骤 {name}: -> {len(payload)} 字节")

    lines.append("")
    lines.append(f"[结果] {len(payload)} 字节")
    if printable_ratio(payload[:4096]) > 0.7:
        text = payload.decode("utf-8", "replace")
        lines.append(text[:MAX_PREVIEW])
        if len(text) > MAX_PREVIEW:
            lines.append(f"...（共 {len(text)} 字符，已截断）")
        hits = flag_hits(payload)
        if hits:
            lines.append("命中: " + " | ".join(hits))
    else:
        lines.append(hexdump(payload[:512]))
        stem = Path(ctx.path).stem if ctx.path else "inline"
        out = Path(ctx.outdir) / f"{stem}_decoded.bin"
        out.write_bytes(payload)
        lines.append(f"二进制结果已保存: {out}")
    return "\n".join(lines)


def op_caesar(ctx: BuiltinContext) -> str:
    data = ctx.read()
    text = data.decode("latin-1")
    sample = text[:200000]
    results = []
    for shift in range(26):
        decoded = "".join(
            chr((ord(ch) - 65 - shift) % 26 + 65) if "A" <= ch <= "Z"
            else chr((ord(ch) - 97 - shift) % 26 + 97) if "a" <= ch <= "z"
            else ch
            for ch in sample
        )
        encoded = decoded.encode("latin-1", "replace")
        results.append((_text_score(encoded), shift, decoded))
    results.sort(key=lambda item: item[0], reverse=True)
    lines = [f"[凯撒 / ROT13 分析] {ctx.source_name}", ""]
    best = results[0][0]
    shown = 0
    for score, shift, decoded in results:
        if shown >= 6 and score < best - 0.05:
            break
        shown += 1
        lines.append(f"移位 {shift:>2}  (ROT{shift})  评分 {score:.3f}")
        lines.append("    " + preview(decoded.encode("latin-1", "replace"), 200).replace("\n", " "))
        hits = flag_hits(decoded.encode("latin-1", "replace"))
        if hits:
            lines.append(f"    ★ 命中: {' | '.join(hits)}")
        lines.append("")

    rot13 = "".join(
        chr((ord(ch) - 65 + 13) % 26 + 65) if "A" <= ch <= "Z"
        else chr((ord(ch) - 97 + 13) % 26 + 97) if "a" <= ch <= "z"
        else ch
        for ch in text
    )
    lines.append("ROT13 直接结果:")
    lines.append(preview(rot13.encode("latin-1", "replace"), 300))
    atbash = "".join(
        chr(219 - ord(ch)) if "a" <= ch <= "z" else chr(155 - ord(ch)) if "A" <= ch <= "Z" else ch
        for ch in text
    )
    lines.append("")
    lines.append("Atbash 直接结果:")
    lines.append(preview(atbash.encode("latin-1", "replace"), 300))
    return "\n".join(lines)



# --------------------------------------------------------------------------- #
# 文本 / 古典密码小工具
# --------------------------------------------------------------------------- #
MORSE = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..", "E": ".", "F": "..-.",
    "G": "--.", "H": "....", "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.", "Q": "--.-", "R": ".-.",
    "S": "...", "T": "-", "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..",
    "0": "-----", "1": ".----", "2": "..---", "3": "...--", "4": "....-",
    "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
}
MORSE_REV = {value: key for key, value in MORSE.items()}

BACON_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # 经典 24 字母（I/J、U/V 合并）


def _text_of(ctx: BuiltinContext) -> str:
    return ctx.read().decode("utf-8", "replace")


def _text_warn(text: str) -> str:
    sample = text[:4096]
    if not sample:
        return ""
    good = sum(1 for ch in sample if ch.isprintable() or ch in "\n\r\t")
    if good / len(sample) < 0.75:
        return "\n提示: 输入看起来不像文本，结果可能没有意义。"
    return ""


def op_sqlite_browse(ctx: BuiltinContext) -> str:
    import sqlite3

    try:
        path = Path(ctx.path).resolve()
        connection = sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True)
    except Exception as exc:
        return f"SQLite 打开失败: {exc}"
    try:
        cur = connection.cursor()
        tables = [
            row[0]
            for row in cur.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table','view') ORDER BY name"
            )
        ]
        lines = [f"[SQLite] {ctx.path}", f"表/视图数量: {len(tables)}", "", "表: " + (", ".join(tables) if tables else "(无)")]
        selected = str(ctx.p("table", "")).strip()
        if selected:
            if selected not in tables:
                return "\n".join(lines + ["", f"找不到表: {selected}"])
            targets = [selected]
        else:
            targets = tables
        limit = max(1, min(ctx.pi("limit", 20), 200))
        for name in targets:
            quote = '"' + name.replace('"', '""') + '"'
            columns = [row[1] for row in cur.execute(f"PRAGMA table_info({quote})")]
            count = cur.execute(f"SELECT COUNT(*) FROM {quote}").fetchone()[0]
            lines.extend(["", f"== {name} ==", f"列: {', '.join(columns)}", f"行数: {count}"])
            rows = cur.execute(f"SELECT * FROM {quote} LIMIT ?", (limit,)).fetchall()
            for row in rows:
                values = []
                for value in row:
                    if isinstance(value, bytes):
                        values.append(f"<BLOB {len(value)}B {value[:32].hex()}{'...' if len(value) > 32 else ''}>")
                    elif value is None:
                        values.append("NULL")
                    else:
                        values.append(str(value).replace("\n", "\\n")[:300])
                lines.append("  " + " | ".join(values))
            if count > limit:
                lines.append(f"  ... 仅显示前 {limit} 行")
        return "\n".join(lines)
    finally:
        connection.close()


def op_office_dump(ctx: BuiltinContext) -> str:
    import html
    import zipfile

    try:
        archive = zipfile.ZipFile(ctx.path)
    except Exception as exc:
        return f"不是可读取的 Office/ODF 文档: {exc}"
    try:
        names = archive.namelist()
        kind = "Office 文档"
        if "word/document.xml" in names:
            kind = "DOCX 文档"
        elif "xl/workbook.xml" in names:
            kind = "XLSX 表格"
        elif "ppt/presentation.xml" in names:
            kind = "PPTX 演示文稿"
        lines = [f"[{kind}] {ctx.path}", "", f"条目数量: {len(names)}"]
        for name in names[:80]:
            lines.append(f"  {name}")
        if len(names) > 80:
            lines.append(f"  ... 其余 {len(names) - 80} 个条目")
        targets = [
            name
            for name in names
            if name in ("word/document.xml", "xl/sharedStrings.xml")
            or (name.startswith("xl/worksheets/") and name.endswith(".xml"))
            or (name.startswith("ppt/slides/slide") and name.endswith(".xml"))
        ]
        for name in targets:
            try:
                content = archive.read(name).decode("utf-8", "replace")
            except Exception:
                continue
            text = re.sub(r"<[^>]+>", " ", content)
            text = html.unescape(text)
            text = re.sub(r"\s+", " ", text).strip()
            if text:
                lines.extend(["", f"== {name} ==", text[:4000]])
                if len(text) > 4000:
                    lines.append(f"... 文本过长，仅显示前 4000 字符")
        extract = str(ctx.p("extract", "0")).lower() not in ("0", "false", "no", "")
        if extract:
            target_dir = Path(ctx.outdir) / f"{Path(ctx.path).stem}_media"
            target_dir.mkdir(parents=True, exist_ok=True)
            saved = []
            for name in names:
                if "/media/" not in name:
                    continue
                try:
                    data = archive.read(name)
                except Exception:
                    continue
                output = target_dir / Path(name).name
                output.write_bytes(data)
                saved.append(str(output))
            lines.extend(["", "已提取媒体:" if saved else "未发现媒体文件"])
            lines.extend("  " + item for item in saved[:80])
            if len(saved) > 80:
                lines.append(f"  ... 其余 {len(saved) - 80} 个文件")
        return "\n".join(lines)
    finally:
        archive.close()


def op_text_transform(ctx: BuiltinContext) -> str:
    mode = str(ctx.p("mode", "reverse")).strip().lower()
    text = _text_of(ctx)
    if mode in ("reverse", "rev", "倒序", "反转"):
        result = text[::-1]
        desc = "字符倒序"
    elif mode in ("lines", "line", "行倒序"):
        result = "\n".join(reversed(text.splitlines()))
        desc = "按行倒序"
    elif mode in ("words", "word", "词倒序"):
        parts = text.split()
        result = " ".join(reversed(parts))
        desc = "按词倒序"
    elif mode in ("swapcase", "大小写互换"):
        result = text.swapcase()
        desc = "大小写互换"
    elif mode in ("upper", "大写"):
        result = text.upper()
        desc = "转大写"
    elif mode in ("lower", "小写"):
        result = text.lower()
        desc = "转小写"
    elif mode in ("trim", "去空白"):
        result = "\n".join(line.strip() for line in text.splitlines())
        desc = "去掉每行首尾空白"
    elif mode in ("drop_empty", "删除空行"):
        result = "\n".join(line for line in text.splitlines() if line.strip())
        desc = "删除空行"
    elif mode in ("sort", "排序"):
        result = "\n".join(sorted(text.splitlines()))
        desc = "按行排序"
    elif mode in ("unique", "去重"):
        seen = set()
        lines = []
        for line in text.splitlines():
            if line not in seen:
                seen.add(line)
                lines.append(line)
        result = "\n".join(lines)
        desc = "按行去重"
    else:
        return f"未知模式: {mode}\n可用: reverse / lines / words / swapcase / upper / lower / trim / drop_empty / sort / unique"
    body = result if len(result) <= MAX_PREVIEW else result[:MAX_PREVIEW] + f"\n...（共 {len(result)} 字符，已截断）"
    return f"[文本变换] {desc}（{mode}）\n来源: {ctx.source_name}\n\n{body}{_text_warn(result)}"


def op_rot47(ctx: BuiltinContext) -> str:
    text = _text_of(ctx)
    result = "".join(
        chr(33 + ((ord(ch) - 33 + 47) % 94)) if 33 <= ord(ch) <= 126 else ch for ch in text
    )
    return f"[ROT47] {ctx.source_name}\n\n{result[:MAX_PREVIEW]}"


def op_morse(ctx: BuiltinContext) -> str:
    mode = str(ctx.p("mode", "decode")).strip().lower()
    text = _text_of(ctx).strip()
    if mode in ("encode", "编码"):
        words = []
        for word in text.upper().split():
            words.append(" ".join(MORSE.get(ch, ch) for ch in word))
        result = " / ".join(words)
        a1 = "摩尔斯编码"
    else:
        normalized = (
            text.replace("·", ".").replace("−", "-").replace("—", "-").replace("_", "-")
        )
        normalized = normalized.replace("/", " / ")
        out = []
        for token in normalized.split():
            if token == "/":
                out.append(" ")
            else:
                out.append(MORSE_REV.get(token, "?"))
        result = "".join(out)
        a1 = "摩尔斯解码"
    return f"[{a1}] {ctx.source_name}\n\n{result[:MAX_PREVIEW]}"


def op_a1z26(ctx: BuiltinContext) -> str:
    mode = str(ctx.p("mode", "decode")).strip().lower()
    text = _text_of(ctx).strip()
    if mode in ("encode", "编码"):
        result = "-".join(str(ord(ch.upper()) - 64) for ch in text if "A" <= ch.upper() <= "Z")
        label = "A1Z26 编码"
    else:
        numbers = [int(item) for item in re.findall(r"\d+", text)]
        result = "".join(chr(64 + n) if 1 <= n <= 26 else "?" for n in numbers)
        label = "A1Z26 解码"
    return f"[{label}] {ctx.source_name}\n\n{result[:MAX_PREVIEW]}"


def op_bacon(ctx: BuiltinContext) -> str:
    mode = str(ctx.p("mode", "decode")).strip().lower()
    text = _text_of(ctx).strip()
    if mode in ("encode", "编码"):
        chunks = []
        for ch in text.upper():
            if ch in BACON_ALPHABET:
                index = BACON_ALPHABET.index(ch)
                chunks.append("".join("B" if (index >> bit) & 1 else "A" for bit in range(4, -1, -1)))
        result = " ".join(chunks)
        label = "培根密码编码（24 字母）"
    else:
        letters = re.findall(r"[ABab]", text)
        result_chars = []
        for i in range(0, len(letters) - 4, 5):
            bits = "".join(letters[i : i + 5]).upper()
            index = int(bits.replace("A", "0").replace("B", "1"), 2)
            result_chars.append(BACON_ALPHABET[index] if index < len(BACON_ALPHABET) else "?")
        result = "".join(result_chars)
        label = "培根密码解码（24 字母）"
    return f"[{label}] {ctx.source_name}\n\n{result[:MAX_PREVIEW]}"


def _rail_fence_encode(text: str, rails: int) -> str:
    if rails <= 1 or rails >= len(text):
        return text
    rows = [""] * rails
    rail, step = 0, 1
    for ch in text:
        rows[rail] += ch
        if rail == 0:
            step = 1
        elif rail == rails - 1:
            step = -1
        rail += step
    return "".join(rows)


def _rail_fence_decode(text: str, rails: int) -> str:
    if rails <= 1 or rails >= len(text):
        return text
    pattern = []
    rail, step = 0, 1
    for _ in range(len(text)):
        pattern.append(rail)
        if rail == 0:
            step = 1
        elif rail == rails - 1:
            step = -1
        rail += step
    counts = [pattern.count(r) for r in range(rails)]
    rows = []
    index = 0
    for count in counts:
        rows.append(list(text[index : index + count]))
        index += count
    result = []
    cursors = [0] * rails
    for rail in pattern:
        result.append(rows[rail][cursors[rail]])
        cursors[rail] += 1
    return "".join(result)


def op_railfence(ctx: BuiltinContext) -> str:
    mode = str(ctx.p("mode", "decode")).strip().lower()
    rails = max(2, min(20, ctx.pi("rails", 3)))
    text = _text_of(ctx).strip("\n")
    if mode in ("encode", "编码"):
        result = _rail_fence_encode(text, rails)
        label = "栅栏密码编码"
    else:
        result = _rail_fence_decode(text, rails)
        label = "栅栏密码解码"
    return f"[{label}] {ctx.source_name}  rails={rails}\n\n{result[:MAX_PREVIEW]}"


def op_vigenere(ctx: BuiltinContext) -> str:
    mode = str(ctx.p("mode", "decode")).strip().lower()
    key = "".join(ch for ch in str(ctx.p("key", "")).upper() if "A" <= ch <= "Z")
    if not key:
        return "维吉尼亚密码需要一个字母密钥，请在参数 key 中填写。"
    text = _text_of(ctx)
    result = []
    key_index = 0
    for ch in text:
        if "A" <= ch.upper() <= "Z":
            shift = ord(key[key_index % len(key)]) - 65
            base = 65 if ch.isupper() else 97
            offset = ord(ch) - base
            if mode in ("encode", "编码"):
                offset = (offset + shift) % 26
            else:
                offset = (offset - shift) % 26
            result.append(chr(base + offset))
            key_index += 1
        else:
            result.append(ch)
    label = "维吉尼亚编码" if mode in ("encode", "编码") else "维吉尼亚解码"
    return f"[{label}] key={key}\n\n{''.join(result)[:MAX_PREVIEW]}"


def op_escape_decode(ctx: BuiltinContext) -> str:
    mode = str(ctx.p("mode", "mixed")).strip().lower()
    text = _text_of(ctx)
    steps = []
    if mode in ("mixed", "unicode"):
        text = re.sub(
            r"\\u([0-9a-fA-F]{4})",
            lambda m: chr(int(m.group(1), 16)),
            text,
        )
        text = re.sub(
            r"\\x([0-9a-fA-F]{2})",
            lambda m: chr(int(m.group(1), 16)),
            text,
        )
        steps.append("unicode")
    if mode in ("mixed", "html"):
        import html as html_module

        text = html_module.unescape(text)
        steps.append("html")
    if mode in ("mixed", "url"):
        import urllib.parse

        text = urllib.parse.unquote(text)
        steps.append("url")
    return f"[转义解码] {' + '.join(steps) or mode}\n\n{text[:MAX_PREVIEW]}"


def op_hash_id(ctx: BuiltinContext) -> str:
    text = _text_of(ctx).strip()
    token = text.split()[0] if text.split() else ""
    guesses = []
    if re.fullmatch(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}", token):
        guesses.append("bcrypt")
    if re.fullmatch(r"\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}", token):
        guesses.append("MD5 crypt")
    if re.fullmatch(r"\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}", token):
        guesses.append("SHA512 crypt")
    if re.fullmatch(r"[0-9a-fA-F]{16}", token):
        guesses.append("MySQL / 半截 hash（16 位 hex）")
    if re.fullmatch(r"[0-9a-fA-F]{32}", token):
        guesses += ["MD5", "NTLM", "MD4"]
    if re.fullmatch(r"[0-9a-fA-F]{40}", token):
        guesses += ["SHA1", "MySQL5"]
    if re.fullmatch(r"[0-9a-fA-F]{56}", token):
        guesses.append("SHA224")
    if re.fullmatch(r"[0-9a-fA-F]{64}", token):
        guesses.append("SHA256")
    if re.fullmatch(r"[0-9a-fA-F]{96}", token):
        guesses.append("SHA384")
    if re.fullmatch(r"[0-9a-fA-F]{128}", token):
        guesses.append("SHA512")
    if not guesses:
        guesses.append("无法从长度/前缀确定（可能是加盐或自定义格式）")
    return "\n".join(
        [
            f"[哈希识别] {ctx.source_name}",
            f"长度: {len(token)}",
            "可能类型: " + " / ".join(dict.fromkeys(guesses)),
            "",
            "提示: 最终类型仍需结合题目上下文；ZIP/office 等哈希可先用 zip2john。",
        ]
    )


# --------------------------------------------------------------------------- #
# 图片小工具
# --------------------------------------------------------------------------- #
def _image_variants(img):
    from PIL import Image, ImageOps

    variants = {
        "mirror": ("水平镜像", ImageOps.mirror(img)),
        "flip": ("垂直翻转", ImageOps.flip(img)),
        "rotate180": ("旋转 180°", img.rotate(180, expand=True)),
        "rotate90": ("旋转 90°", img.rotate(90, expand=True)),
        "rotate270": ("旋转 270°", img.rotate(270, expand=True)),
        "invert": ("反色", ImageOps.invert(img.convert("RGB"))),
        "gray": ("灰度", img.convert("L")),
    }
    return variants


def op_image_transform(ctx: BuiltinContext) -> str:
    try:
        from PIL import Image
    except ImportError:
        return "需要 Pillow 才能处理图片: pip install pillow"
    try:
        img = Image.open(ctx.path)
        img.load()
    except Exception as exc:
        return f"打开图片失败: {exc}"

    mode = str(ctx.p("mode", "mirror")).strip().lower()
    variants = _image_variants(img)
    stem = Path(ctx.path).stem
    lines = [f"[图片变换] {ctx.path}", f"原图: {img.width} x {img.height}, 模式 {img.mode}"]
    if mode in ("all", "全部"):
        selected = list(variants.items())
    elif mode in variants:
        selected = [(mode, variants[mode])]
    else:
        return "未知模式: " + mode + "\n可用: mirror / flip / rotate90 / rotate180 / rotate270 / invert / gray / all"
    for key, (label, result) in selected:
        out = Path(ctx.outdir) / f"{stem}_{key}.png"
        result.save(out)
        lines.append(f"  {label:<10} -> {out}")
    lines.append("")
    lines.append("二维码/条码题可以先生成 mirror、rotate180、invert 再逐个扫。")
    return "\n".join(lines)


CHANNEL_COMBOS = {
    "R": (0,), "G": (1,), "B": (2,), "A": (3,),
    "RGB": (0, 1, 2), "BGR": (2, 1, 0),
    "RG": (0, 1), "GB": (1, 2), "RB": (0, 2),
    "RGBA": (0, 1, 2, 3), "ABGR": (3, 2, 1, 0),
}


def op_bitstream_search(ctx: BuiltinContext) -> str:
    try:
        import numpy as np
        from PIL import Image
    except ImportError:
        return "需要 Pillow 和 numpy 才能做位流搜索。"
    try:
        image = Image.open(ctx.path).convert("RGBA")
        image.load()
    except Exception as exc:
        return f"打开图片失败: {exc}"
    arr = np.asarray(image, dtype="uint8")
    height, width, _ = arr.shape
    channel_arg = str(ctx.p("channels", "all")).upper().replace(" ", "")
    if channel_arg in ("ALL", "全部", ""):
        combos = list(CHANNEL_COMBOS.items())
    else:
        names = [item for item in channel_arg.replace("/", ",").split(",") if item]
        combos = [(name, CHANNEL_COMBOS[name]) for name in names if name in CHANNEL_COMBOS]
    if not combos:
        return "channels 可选 R/G/B/A/RGB/BGR/RG/GB/RB/RGBA/ABGR，或 all"
    planes_arg = str(ctx.p("planes", "01234567"))
    planes = [int(ch) for ch in planes_arg if ch.isdigit() and 0 <= int(ch) <= 7] or list(range(8))
    orders_arg = str(ctx.p("order", "both")).lower()
    orders = ["row", "col"] if orders_arg in ("both", "all", "全部") else [orders_arg]
    bit_arg = str(ctx.p("bitorder", "both")).lower()
    bit_orders = ["msb", "lsb"] if bit_arg in ("both", "all", "全部") else [bit_arg]
    max_hits = max(1, min(100, ctx.pi("max_hits", 20)))
    save = str(ctx.p("save", "1")).strip().lower() in ("1", "true", "yes", "on")
    signatures = [
        (b"flag", "flag"), (b"FLAG", "FLAG"), (b"ctf", "ctf"), (b"CTF", "CTF"),
        (PNG_SIG, "PNG"), (b"IHDR", "IHDR"), (b"IDAT", "IDAT"),
        (b"PK\x03\x04", "ZIP"), (b"http://", "http"), (b"https://", "https"),
    ]
    hits = []
    saved = []
    for combo_name, indices in combos:
        selected = arr[:, :, list(indices)]
        for order in orders:
            pixels = selected if order == "row" else selected.transpose(1, 0, 2)
            for plane in planes:
                bits = ((pixels >> plane) & 1).astype("uint8").reshape(-1)
                for bit_order in bit_orders:
                    packed = np.packbits(bits, bitorder="big" if bit_order == "msb" else "little").tobytes()
                    for pattern, label in signatures:
                        start = 0
                        while True:
                            offset = packed.find(pattern, start)
                            if offset < 0:
                                break
                            start = offset + 1
                            hits.append((offset, label, combo_name, plane, order, bit_order, packed))
                            if len(hits) >= max_hits:
                                break
                        if len(hits) >= max_hits:
                            break
                    if len(hits) >= max_hits:
                        break
                if len(hits) >= max_hits:
                    break
            if len(hits) >= max_hits:
                break
        if len(hits) >= max_hits:
            break

    if not hits:
        return (
            f"[位流搜索] {ctx.path}\n"
            f"尺寸: {width} x {height}\n"
            f"已尝试 {len(combos)} 种通道组合 × {len(planes)} 个位平面 × "
            f"{len(orders)} 种遍历 × {len(bit_orders)} 种位序，没有命中。"
        )

    lines = [
        f"[位流搜索] {ctx.path}",
        f"尺寸: {width} x {height}",
        f"尝试: {len(combos)} 通道组合 × {len(planes)} 位平面 × {len(orders)} 遍历 × {len(bit_orders)} 位序",
        f"命中 {len(hits)} 条:",
    ]
    for index, (offset, label, combo_name, plane, order, bit_order, packed) in enumerate(hits):
        line = f"  [{index + 1}] 0x{offset:x}  {label:<4}  {combo_name} bit{plane} {order} {bit_order}"
        if save:
            safe = f"{Path(ctx.path).stem}_bits_{combo_name}_p{plane}_{order}_{bit_order}.bin"
            out = Path(ctx.outdir) / safe
            if not out.exists():
                out.write_bytes(packed)
                saved.append(out)
            line += f"  -> {out.name}"
        lines.append(line)
    if any(hit[1] == "PNG" for hit in hits):
        lines.append("")
        lines.append("检测到 PNG 魔数：可保存位流后，用「PNG CRC / 宽高修复」勾选 embedded=1 修复内嵌 PNG。")
    if saved:
        lines.append("")
        lines.append(f"已保存 {len(saved)} 个候选位流到输入目录。")
    return "\n".join(lines)


def op_image_bitplanes(ctx: BuiltinContext) -> str:
    try:
        from PIL import Image
        import numpy as np
    except ImportError:
        return "需要 Pillow 和 numpy 才能提取位平面。"
    try:
        image = Image.open(ctx.path).convert("L")
        image.load()
    except Exception as exc:
        return f"打开图片失败: {exc}"
    arr = np.asarray(image, dtype="uint8")
    stem = Path(ctx.path).stem
    outputs = []
    for bit in range(8):
        plane = (((arr >> bit) & 1) * 255).astype("uint8")
        out = Path(ctx.outdir) / f"{stem}_bit{bit}.png"
        Image.fromarray(plane, mode="L").save(out)
        outputs.append(out)
    return "\n".join(
        [f"[位平面提取] {ctx.path}", f"尺寸: {image.width} x {image.height}"]
        + [f"bit {index}: {path}" for index, path in enumerate(outputs)]
        + ["", "已在工作区预览全部 8 个位平面；点击缩略图保存到输入目录。"]
    )


def op_image_channel(ctx: BuiltinContext) -> str:
    try:
        from PIL import Image
        import numpy as np
    except ImportError:
        return "需要 Pillow 和 numpy 才能做通道/位平面提取。"
    try:
        img = Image.open(ctx.path).convert("RGBA")
    except Exception as exc:
        return f"打开图片失败: {exc}"
    arr = np.asarray(img, dtype="uint8")
    channel = str(ctx.p("channel", "R")).upper()
    plane = ctx.pi("plane", -1)
    index = {"R": 0, "G": 1, "B": 2, "A": 3}
    if channel in index:
        data = arr[:, :, index[channel]]
        label = f"{channel} 通道"
    elif channel in ("GRAY", "L"):
        data = (arr[:, :, 0].astype("uint16") + arr[:, :, 1] + arr[:, :, 2]).astype("uint8") // 3
        label = "灰度"
    else:
        return "channel 可选 R / G / B / A / GRAY"
    if plane >= 0:
        data = ((data >> plane) & 1).astype("uint8") * 255
        label += f" 位平面 {plane}"
    out = Path(ctx.outdir) / f"{Path(ctx.path).stem}_{channel.lower()}_p{plane}.png"
    Image.fromarray(data, mode="L").save(out)
    return "\n".join(
        [
            f"[图片通道提取] {ctx.path}",
            f"提取: {label}",
            f"输出: {out}",
            "",
            "位平面 0 是 LSB；plane=-1 表示保留完整通道。",
        ]
    )


# --------------------------------------------------------------------------- #
# 文件雕刻
# --------------------------------------------------------------------------- #
def op_file_carve(ctx: BuiltinContext) -> str:
    data = _read(ctx.path)
    offset = ctx.pi("offset", 0)
    length = ctx.pi("length", 0)
    if offset < 0:
        offset = max(0, len(data) + offset)
    if offset >= len(data):
        return f"偏移 {offset} 超出文件大小 {len(data)}"
    end = len(data) if length <= 0 else min(len(data), offset + length)
    chunk = data[offset:end]
    out = Path(ctx.outdir) / f"{Path(ctx.path).stem}_carved.bin"
    out.write_bytes(chunk)
    return "\n".join(
        [
            f"[文件雕刻] {ctx.path}",
            f"范围: 0x{offset:x} - 0x{end:x}（{len(chunk)} 字节）",
            f"输出: {out}",
            "",
            hexdump(chunk[:128], base=offset),
        ]
    )



# --------------------------------------------------------------------------- #
# PNG CRC / 宽高修复
# --------------------------------------------------------------------------- #
def _png_scan_chunks(data: bytes):
    if not data.startswith(PNG_SIG):
        raise ValueError("不是 PNG 文件")
    pos = 8
    chunks = []
    truncated = False
    while pos + 8 <= len(data):
        length = int.from_bytes(data[pos : pos + 4], "big")
        ctype = data[pos + 4 : pos + 8]
        end = pos + 12 + length
        if end > len(data):
            truncated = True
            break
        payload = data[pos + 8 : pos + 8 + length]
        stored = int.from_bytes(data[pos + 8 + length : end], "big")
        calc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
        chunks.append(
            {
                "offset": pos,
                "length": length,
                "type": ctype,
                "data_start": pos + 8,
                "crc_pos": pos + 8 + length,
                "payload": payload,
                "crc_stored": stored,
                "crc_calc": calc,
            }
        )
        pos = end
        if ctype == b"IEND":
            break
    return chunks, pos, truncated


def _png_raw_len(chunks) -> tuple[int | None, int, int, int]:
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if not chunks or chunks[0]["type"] != b"IHDR" or len(chunks[0]["payload"]) < 13:
        return None, 0, 0, 0
    ihdr = chunks[0]["payload"]
    depth, color, _comp, _filt, interlace = struct.unpack(">BBBBB", ihdr[8:13])
    idat = b"".join(chunk["payload"] for chunk in chunks if chunk["type"] == b"IDAT")
    if not idat or interlace != 0:
        return None, depth, color, interlace
    try:
        raw = zlib.decompress(idat)
    except zlib.error:
        return None, depth, color, interlace
    return len(raw), depth, color, interlace


def _png_expected_len(width: int, height: int, depth: int, color: int):
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(color)
    if not channels:
        return None
    row = (width * channels * depth + 7) // 8
    return height * (1 + row)


def op_png_crc_repair(ctx: BuiltinContext) -> str:
    original = bytearray(_read(ctx.path))
    embedded = str(ctx.p("embedded", "0")).strip().lower() in ("1", "true", "yes", "on")
    if not bytes(original).startswith(PNG_SIG):
        if embedded:
            offset = bytes(original).find(PNG_SIG)
            if offset >= 0:
                original = bytearray(bytes(original)[offset:])
            else:
                return "PNG 修复失败：没有找到内嵌 PNG 签名。"
        else:
            return "PNG 修复失败。\n" + _non_png_hint(bytes(original))
    try:
        chunks, end, truncated = _png_scan_chunks(bytes(original))
    except ValueError as exc:
        return f"PNG 修复失败: {exc}"
    if not chunks:
        return "PNG 修复失败: 没有可解析的数据块"
    if truncated:
        return "PNG 被截断，无法安全修复。请先补全文件。"

    mode = str(ctx.p("mode", "both")).strip().lower()
    trim_tail = str(ctx.p("trim_tail", "0")).strip().lower() in ("1", "true", "yes", "on")
    trailing = max(0, len(original) - end)
    max_dim = max(16, min(8192, ctx.pi("max_dim", 2048)))
    raw_len, depth, color, interlace = _png_raw_len(chunks)
    ihdr = chunks[0]
    if ihdr["type"] != b"IHDR" or len(ihdr["payload"]) != 13:
        return "PNG 修复失败: 第一个数据块不是合法 IHDR"
    stored_crc = ihdr["crc_stored"]
    width, height = struct.unpack(">II", ihdr["payload"][:8])
    tail = bytes(ihdr["payload"][8:])

    def crc_of(w: int, h: int) -> int:
        return zlib.crc32(b"IHDR" + struct.pack(">II", w, h) + tail) & 0xFFFFFFFF

    found = None
    note = ""
    if mode in ("ihdr", "both"):
        if crc_of(width, height) == stored_crc:
            found = (width, height, "CRC 本来就和宽高匹配")
        else:
            if raw_len is not None:
                for h in range(1, max_dim + 1):
                    if _png_expected_len(width, h, depth, color) == raw_len and crc_of(width, h) == stored_crc:
                        found = (width, h, "固定宽度，按 CRC + IDAT 长度匹配高度")
                        break
            else:
                for h in range(1, max_dim + 1):
                    if crc_of(width, h) == stored_crc:
                        found = (width, h, "固定宽度匹配高度")
                        break
            if found is None:
                if raw_len is not None:
                    for w in range(1, max_dim + 1):
                        if _png_expected_len(w, height, depth, color) == raw_len and crc_of(w, height) == stored_crc:
                            found = (w, height, "固定高度，按 CRC + IDAT 长度匹配宽度")
                            break
                else:
                    for w in range(1, max_dim + 1):
                        if crc_of(w, height) == stored_crc:
                            found = (w, height, "固定高度匹配宽度")
                            break
            if found is None and raw_len is not None:
                for w in range(1, max_dim + 1):
                    for h in range(1, max_dim + 1):
                        if _png_expected_len(w, h, depth, color) != raw_len:
                            continue
                        if crc_of(w, h) == stored_crc:
                            found = (w, h, "宽高都坏，按 CRC + IDAT 长度联合搜索")
                            break
                    if found:
                        break
            if found is None:
                note = f"在 1..{max_dim} 内没找到匹配 CRC 的宽高（可能 IHDR 其它字节也被改过）"

    fixed = bytearray(original)
    changed = False
    if found is not None and (found[0] != width or found[1] != height):
        fixed[ihdr["data_start"] : ihdr["data_start"] + 8] = struct.pack(">II", found[0], found[1])
        changed = True
    if found is not None and crc_of(found[0], found[1]) != stored_crc:
        # 上面的 found 必然匹配 CRC；这里只是防御
        pass

    # 重新扫描（IHDR 尺寸可能已改），修正所有 CRC
    fixed_chunks, _end2, _trunc = _png_scan_chunks(bytes(fixed))
    bad = 0
    lines = [
        f"[PNG CRC / 宽高修复] {ctx.path}",
        f"原始尺寸: {width} x {height}，IHDR CRC: {'OK' if ihdr['crc_calc'] == stored_crc else '错误'}",
    ]
    if trailing:
        lines.append(f"IEND 后附加数据: {trailing} 字节（TweakPNG 会提示 invalid chunk / garbage）")
    if found is not None:
        lines.append(f"匹配结果: {found[0]} x {found[1]}（{found[2]}）")
    elif note:
        lines.append(note)

    for chunk in fixed_chunks:
        if chunk["crc_calc"] == chunk["crc_stored"]:
            continue
        new_crc = zlib.crc32(chunk["type"] + chunk["payload"]) & 0xFFFFFFFF
        fixed[chunk["crc_pos"] : chunk["crc_pos"] + 4] = struct.pack(">I", new_crc)
        bad += 1
        lines.append(f"  修正 CRC: {chunk['type'].decode('latin-1')} @0x{chunk['offset']:08x}")
    if bad:
        changed = True
    elif found is None:
        lines.append("所有数据块 CRC 均正常。")
    if trailing and trim_tail:
        fixed = fixed[:end]
        changed = True
        lines.append(f"已截断 IEND 后 {trailing} 字节（尾部隐写数据会丢失）")

    if not changed:
        note = "没有需要修复的内容。"
        if trailing:
            note += " 如需让 TweakPNG 不再提示，请把 trim_tail 设为 1 输出截断副本。"
        return "\n".join(lines + [note])

    out = Path(ctx.outdir) / f"{Path(ctx.path).stem}_crcfixed.png"
    out.write_bytes(bytes(fixed))
    verify, _v_end, _v_trunc = _png_scan_chunks(bytes(fixed))
    still_bad = [c["type"].decode("latin-1") for c in verify if c["crc_calc"] != c["crc_stored"]]
    lines += [
        "",
        f"输出: {out}",
        f"修复后 CRC 校验: {'全部通过' if not still_bad else '仍有问题: ' + ', '.join(still_bad)}",
        "提示: 如果宽高被改过，修复后还要确认 IDAT 数据与新尺寸一致，否则图片可能仍无法显示。",
    ]
    return "\n".join(lines)

# --------------------------------------------------------------------------- #
# 图片拼图（gaps 风格）
# --------------------------------------------------------------------------- #
def _edge_profile(arr, side: str, samples: int = 12, depth: int = 2):
    import numpy as np

    if side == "left":
        strip = arr[:, :depth, :].mean(axis=1)
    elif side == "right":
        strip = arr[:, -depth:, :].mean(axis=1)
    elif side == "top":
        strip = arr[:depth, :, :].mean(axis=0)
    else:
        strip = arr[-depth:, :, :].mean(axis=0)
    if len(strip) == 0:
        return np.zeros(samples * 3, dtype="float32")
    index = np.linspace(0, len(strip) - 1, samples).astype(int)
    return strip[index].astype("float32").reshape(-1)


def _edge_cost(a, b) -> float:
    import numpy as np

    return float(np.mean(np.abs(a - b)))


def _solve_jigsaw(tiles, rows: int, cols: int, beam_width: int):
    import numpy as np

    count = len(tiles)
    arrays = [np.asarray(tile.convert("RGB"), dtype="float32") for tile in tiles]
    left = [_edge_profile(arr, "left") for arr in arrays]
    right = [_edge_profile(arr, "right") for arr in arrays]
    top = [_edge_profile(arr, "top") for arr in arrays]
    bottom = [_edge_profile(arr, "bottom") for arr in arrays]

    r2l = np.zeros((count, count), dtype="float32")
    b2t = np.zeros((count, count), dtype="float32")
    for i in range(count):
        for j in range(count):
            if i == j:
                r2l[i, j] = 1e6
                b2t[i, j] = 1e6
                continue
            r2l[i, j] = _edge_cost(right[i], left[j])
            b2t[i, j] = _edge_cost(bottom[i], top[j])

    beam = [((), frozenset(), 0.0)]
    for position in range(rows * cols):
        row, col = divmod(position, cols)
        candidates = []
        for order, used, cost in beam:
            for index in range(count):
                if index in used:
                    continue
                extra = 0.0
                if col > 0:
                    extra += float(r2l[order[position - 1], index])
                if row > 0:
                    extra += float(b2t[order[position - cols], index])
                candidates.append((order + (index,), used | {index}, cost + extra))
        candidates.sort(key=lambda item: item[2])
        beam = candidates[:beam_width]
        if not beam:
            break
    return beam[0] if beam else None


def _jigsaw_from_grid(img, rows: int, cols: int, crop: int, beam_width: int):
    from PIL import Image

    width, height = img.size
    tile_w, tile_h = width // cols, height // rows
    if tile_w <= 4 or tile_h <= 4:
        raise ValueError("格子太小，检查行数/列数")
    if crop * 2 >= min(tile_w, tile_h):
        raise ValueError("crop 太大")
    tiles = []
    for row in range(rows):
        for col in range(cols):
            box = (col * tile_w, row * tile_h, (col + 1) * tile_w, (row + 1) * tile_h)
            tile = img.crop(box).convert("RGB")
            if crop:
                tile = tile.crop((crop, crop, tile.width - crop, tile.height - crop))
            tiles.append(tile)
    solved = _solve_jigsaw(tiles, rows, cols, beam_width)
    if solved is None:
        raise ValueError("搜索失败")
    order, _used, cost = solved
    cell_w, cell_h = tiles[0].size
    canvas = Image.new("RGB", (cell_w * cols, cell_h * rows))
    for position, index in enumerate(order):
        row, col = divmod(position, cols)
        canvas.paste(tiles[index], (col * cell_w, row * cell_h))
    return canvas, order, cost


def op_image_jigsaw(ctx: BuiltinContext) -> str:
    try:
        from PIL import Image
    except ImportError:
        return "需要 Pillow 才能拼图: pip install pillow"
    try:
        img = Image.open(ctx.path).convert("RGB")
        img.load()
    except Exception as exc:
        return f"打开图片失败: {exc}"

    grid = str(ctx.p("grid", "3x3")).strip().lower()
    crop = max(0, ctx.pi("crop", 0))
    beam_width = max(10, ctx.pi("beam", 120))
    stem = Path(ctx.path).stem
    lines = [f"[图片拼图] {ctx.path}", f"原图: {img.width} x {img.height}"]

    candidates: list[tuple[int, int]] = []
    if grid in ("auto", "自动"):
        for rows, cols in ((2, 2), (3, 3), (3, 2), (2, 3), (4, 4), (4, 3), (3, 4), (5, 5)):
            if img.width % cols == 0 and img.height % rows == 0 and rows * cols <= 25:
                if (img.width // cols) > 20 and (img.height // rows) > 20:
                    candidates.append((rows, cols))
        if not candidates:
            return "图片尺寸无法被常见行列数整除，请手动指定 grid，例如 3x3。"
        lines.append(f"自动尝试: {', '.join(f'{r}x{c}' for r, c in candidates)}")
    else:
        match = re.fullmatch(r"(\d+)\s*[x*]\s*(\d+)", grid)
        if not match:
            return "grid 格式应为 3x3 或 auto"
        rows, cols = int(match.group(1)), int(match.group(2))
        if rows < 1 or cols < 1 or rows * cols > 36:
            return "行列数不合法（最多 36 块）"
        if img.width % cols or img.height % rows:
            return f"图片 {img.width}x{img.height} 不能被 {cols}x{rows} 整除，请调整 grid。"
        candidates = [(rows, cols)]

    results = []
    for rows, cols in candidates:
        width = beam_width if len(candidates) == 1 else min(beam_width, 50)
        try:
            canvas, order, cost = _jigsaw_from_grid(img, rows, cols, crop, width)
        except Exception as exc:
            lines.append(f"  {rows}x{cols}: 失败 {exc}")
            continue
        joins = max(1, rows * (cols - 1) + (rows - 1) * cols)
        score = cost / joins
        out = Path(ctx.outdir) / f"{stem}_solved_{rows}x{cols}.png"
        canvas.save(out)
        results.append((score, rows, cols, order, cost, out))
        lines.append(f"  {rows}x{cols}: 代价 {cost:.2f} / {joins} 条接缝 = {score:.2f}  -> {out.name}")

    if not results:
        return "\n".join(lines + ["没有成功拼接的组合。"])

    results.sort(key=lambda item: item[0])
    score, rows, cols, order, cost, out = results[0]
    if len(results) > 1:
        lines.append("")
        lines.append(f"推荐: {rows}x{cols}（接缝平均代价 {score:.2f}）")
        lines.append("自动判断可能不准，建议把下面几个候选都打开对比：")
        for item in results:
            lines.append(f"  {item[1]}x{item[2]}  {item[5]}")
    else:
        lines.append("")
        lines.append(f"采用: {rows}x{cols}，匹配代价 {cost:.2f}")

    lines += ["顺序（0 开始，按行）:"]
    for row in range(rows):
        lines.append("  " + " ".join(f"{order[row * cols + col]:2d}" for col in range(cols)))
    lines += [
        "",
        f"推荐输出: {out}",
        "提示: 如果碎片带明显边框/间隙，把 crop 调大（例如 2-5）再试；",
        "      原图若不是打乱的拼图，结果会是无意义的排列。",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# RSA / 仿射 / 逆向基础
# --------------------------------------------------------------------------- #
def _parse_ints(text: str) -> dict:
    values = {}
    for match in re.finditer(r"(?i)\b(n|e|c|p|q|d|phi)\s*[=:]\s*(0x[0-9a-f]+|\d+)", text):
        key = match.group(1).lower()
        raw = match.group(2)
        values[key] = int(raw, 16) if raw.lower().startswith("0x") else int(raw)
    return values


def _int_root(value: int, degree: int) -> int:
    if value < 0:
        return 0
    if value in (0, 1):
        return value
    low, high = 0, 1 << ((value.bit_length() + degree - 1) // degree)
    while low < high:
        mid = (low + high + 1) // 2
        if mid**degree <= value:
            low = mid
        else:
            high = mid - 1
    return low


def _int_to_bytes(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def _factor_small(n: int, limit: int = 200000):
    if n % 2 == 0:
        return 2, n // 2
    divisor = 3
    while divisor <= limit and divisor * divisor <= n:
        if n % divisor == 0:
            return divisor, n // divisor
        divisor += 2
    return None


def _factor_fermat(n: int, rounds: int = 20000):
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(rounds):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None


def op_rsa(ctx: BuiltinContext) -> str:
    text = _text_of(ctx)
    values = _parse_ints(text)
    n = values.get("n")
    e = values.get("e")
    c = values.get("c")
    p = values.get("p")
    q = values.get("q")
    d = values.get("d")
    phi = values.get("phi")
    if not any((n, e, c, p, q, d)):
        return "没有识别到 n/e/c/p/q/d。请粘贴 n=... e=... c=... 形式，支持 0x 前缀。"

    lines = ["[RSA 工具]"]
    if n:
        lines.append(f"n = {n}  ({n.bit_length()} bit)")
    if e is not None:
        lines.append(f"e = {e}")
    if c is not None:
        lines.append(f"c = {c}")

    factors = None
    if p and q:
        factors = (p, q)
        lines.append("已知 p / q")
    elif n and p:
        factors = (p, n // p)
        lines.append("由 p 求 q")
    elif n and q:
        factors = (n // q, q)
        lines.append("由 q 求 p")
    elif n:
        factors = _factor_small(n)
        if factors:
            lines.append("小因子分解成功")
        else:
            factors = _factor_fermat(n)
            if factors:
                lines.append("Fermat 分解成功（p、q 接近）")

    if factors and factors[0] and factors[1]:
        p, q = factors
        lines.append(f"p = {p}")
        lines.append(f"q = {q}")
        if not n:
            n = p * q
        if phi is None:
            phi = (p - 1) * (q - 1)
        if e and d is None:
            try:
                d = pow(e, -1, phi)
                lines.append(f"d = {d}")
            except ValueError:
                lines.append("d 不存在：e 与 phi 不互素")

    message = None
    if c is not None and d is not None and n is not None:
        message = pow(c, d, n)
        lines.append("已用 d 解密")
    elif c is not None and e and n:
        # 小指数直接开方
        if e <= 11:
            root = _int_root(c, e)
            if root**e == c:
                message = root
                lines.append(f"小指数 e={e}，直接开方成功")

    if message is not None:
        payload = _int_to_bytes(message)
        lines.append(f"m (dec) = {message}")
        lines.append(f"m (hex) = {payload.hex()}")
        if printable_ratio(payload) > 0.8:
            lines.append("明文: " + payload.decode("utf-8", "replace"))
        else:
            lines.append("明文未通过可打印检查，可能是二进制")
    elif not factors:
        lines.append("未能分解 n；可尝试补充 p/q/d，或用 yafu/factor 等工具。")

    return "\n".join(lines)


def op_affine(ctx: BuiltinContext) -> str:
    mode = str(ctx.p("mode", "decode")).strip().lower()
    a = ctx.pi("a", 5) % 26
    b = ctx.pi("b", 8) % 26
    text = _text_of(ctx)
    if mode in ("brute", "爆破"):
        candidates = []
        for aa in (1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25):
            inverse = pow(aa, -1, 26)
            for bb in range(26):
                decoded = "".join(
                    chr(((inverse * (ord(ch.upper()) - 65 - bb)) % 26) + 65)
                    if "A" <= ch.upper() <= "Z"
                    else ch
                    for ch in text
                )
                score = _text_score(decoded.encode("latin-1", "replace"))
                candidates.append((score, aa, bb, decoded))
        candidates.sort(reverse=True, key=lambda item: item[0])
        lines = ["[仿射密码爆破] a 必须与 26 互素，按可读性排序", ""]
        for score, aa, bb, decoded in candidates[:10]:
            lines.append(f"a={aa:2d} b={bb:2d} score={score:.3f}  {decoded[:120]}")
        return "\n".join(lines)

    if math.gcd(a, 26) != 1:
        return f"a={a} 与 26 不互素，无法解密。"
    inverse = pow(a, -1, 26)
    result = []
    for ch in text:
        if "A" <= ch.upper() <= "Z":
            base = 65 if ch.isupper() else 97
            value = ord(ch) - base
            if mode in ("encode", "编码"):
                value = (a * value + b) % 26
            else:
                value = (inverse * (value - b)) % 26
            result.append(chr(base + value))
        else:
            result.append(ch)
    label = "仿射编码" if mode in ("encode", "编码") else "仿射解码"
    return f"[{label}] a={a} b={b}\n\n{''.join(result)[:MAX_PREVIEW]}"


# --------------------------------------------------------------------------- #
# 逆向：checksec / PE 信息
# --------------------------------------------------------------------------- #
def _checksec_elf(data: bytes) -> list[str]:
    import struct as _struct

    is64 = data[4] == 2
    endian = "<" if data[5] == 1 else ">"
    e_type = _struct.unpack_from(endian + "H", data, 16)[0]
    if is64:
        phoff = _struct.unpack_from(endian + "Q", data, 32)[0]
        phentsize = _struct.unpack_from(endian + "H", data, 54)[0]
        phnum = _struct.unpack_from(endian + "H", data, 56)[0]
    else:
        phoff = _struct.unpack_from(endian + "I", data, 28)[0]
        phentsize = _struct.unpack_from(endian + "H", data, 42)[0]
        phnum = _struct.unpack_from(endian + "H", data, 44)[0]
    stack_exec = None
    relro = False
    for index in range(phnum):
        offset = phoff + index * phentsize
        if offset + phentsize > len(data):
            break
        p_type = _struct.unpack_from(endian + "I", data, offset)[0]
        if is64:
            p_flags = _struct.unpack_from(endian + "I", data, offset + 4)[0]
        else:
            p_flags = _struct.unpack_from(endian + "I", data, offset + 24)[0]
        if p_type == 0x6474E551:  # GNU_STACK
            stack_exec = bool(p_flags & 0x1)
        if p_type == 0x6474E552:  # GNU_RELRO
            relro = True
    bind_now = b"BIND_NOW" in data or b"FLAGS_1" in data
    canary = b"__stack_chk_fail" in data
    nx = "禁用（可执行栈）" if stack_exec else ("启用" if stack_exec is False else "未知")
    relro_text = "Full RELRO" if relro and bind_now else ("Partial RELRO" if relro else "No RELRO")
    pie = "PIE" if e_type == 3 else ("No PIE（固定地址）" if e_type == 2 else f"未知 e_type={e_type}")
    return [
        f"架构: ELF {'64' if is64 else '32'}-bit",
        f"PIE: {pie}",
        f"NX: {nx}",
        f"Canary: {'启用' if canary else '未发现'}",
        f"RELRO: {relro_text}",
    ]


def _checksec_pe(path: str) -> list[str]:
    try:
        import pefile
    except ImportError:
        return ["未安装 pefile，无法分析 PE（pip install pefile）"]
    pe = pefile.PE(path)
    dll = pe.OPTIONAL_HEADER.DllCharacteristics
    aslr = bool(dll & 0x40)
    dep = bool(dll & 0x100)
    cfg = bool(dll & 0x400)
    high_entropy_va = bool(dll & 0x20)
    canary = "未知"
    try:
        config = pe.DIRECTORY_ENTRY_LOAD_CONFIG.struct
        canary = "启用" if getattr(config, "SecurityCookie", 0) else "未发现"
    except Exception:
        canary = "未发现 Load Config"
    wx = []
    for section in pe.sections:
        flags = section.Characteristics
        if flags & 0x20000000 and flags & 0x80000000:
            wx.append(section.Name.rstrip(b"\x00").decode("latin-1", "replace"))
    return [
        f"架构: PE {pe.FILE_HEADER.Machine:#x}",
        f"ASLR: {'启用' if aslr else '关闭'}",
        f"DEP/NX: {'启用' if dep else '关闭'}",
        f"CFG: {'启用' if cfg else '关闭'}",
        f"High Entropy VA: {'启用' if high_entropy_va else '关闭'}",
        f"Canary: {canary}",
        "可写可执行段: " + (", ".join(wx) if wx else "无"),
    ]


def op_checksec(ctx: BuiltinContext) -> str:
    data = _read(ctx.path, limit=8 * 1024 * 1024)
    lines = [f"[checksec] {ctx.path}"]
    if data.startswith(b"\x7fELF"):
        lines += _checksec_elf(data)
    elif data.startswith(b"MZ"):
        lines += _checksec_pe(ctx.path)
    else:
        return "不是 ELF / PE 文件，checksec 不适用。"
    return "\n".join(lines)


def op_pe_info(ctx: BuiltinContext) -> str:
    try:
        import pefile
    except ImportError:
        return "未安装 pefile，无法分析 PE。"
    try:
        pe = pefile.PE(ctx.path)
    except Exception as exc:
        return f"PE 解析失败: {exc}"
    from datetime import datetime, timezone

    timestamp = pe.FILE_HEADER.TimeDateStamp
    try:
        compiled = datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        compiled = str(timestamp)
    lines = [
        f"[PE 信息] {ctx.path}",
        f"Machine: {pe.FILE_HEADER.Machine:#x}",
        f"编译时间: {compiled}",
        f"入口点: 0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:08x}",
        f"ImageBase: 0x{pe.OPTIONAL_HEADER.ImageBase:x}",
        f"Subsystem: {pe.OPTIONAL_HEADER.Subsystem}",
        f"节数量: {pe.FILE_HEADER.NumberOfSections}",
        "",
        f"{'名称':<10} {'虚拟大小':>10} {'原始大小':>10} {'熵':>6} 权限",
    ]
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("latin-1", "replace")
        entropy = section.get_entropy()
        flags = section.Characteristics
        perms = ("R" if flags & 0x40000000 else "-") + ("W" if flags & 0x80000000 else "-") + ("X" if flags & 0x20000000 else "-")
        lines.append(f"{name:<10} {section.Misc_VirtualSize:>10} {section.SizeOfRawData:>10} {entropy:>6.2f} {perms}")
    imports = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    if imports:
        lines.append("")
        lines.append(f"导入 DLL: {len(imports)} 个")
        for entry in imports[:12]:
            dll = entry.dll.decode("latin-1", "replace") if entry.dll else "?"
            count = len(entry.imports)
            lines.append(f"  {dll}  ({count})")
    else:
        lines.append("")
        lines.append("导入表: 空或无法解析（可能被加壳）")
    hints = []
    if any(section.get_entropy() > 7.2 for section in pe.sections):
        hints.append("存在高熵节")
    if len(imports) <= 3:
        hints.append("导入很少")
    names = " ".join(section.Name.rstrip(b"\x00").decode("latin-1", "replace") for section in pe.sections).upper()
    if "UPX" in names:
        hints.append("疑似 UPX 壳")
    if hints:
        lines.append("")
        lines.append("提示: " + "、".join(hints))
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# JWT / 哈希 / 古典密码 / 音频
# --------------------------------------------------------------------------- #
def _b64url_decode(part: str) -> bytes:
    padded = part + "=" * (-len(part) % 4)
    return base64.urlsafe_b64decode(padded.encode())


def op_jwt(ctx: BuiltinContext) -> str:
    import hmac
    from datetime import datetime, timezone

    text = _text_of(ctx).strip()
    if text.lower().startswith("bearer "):
        text = text[7:].strip()
    parts = text.split(".")
    if len(parts) < 2:
        return "不像 JWT：应形如 header.payload.signature"
    lines = [f"[JWT 解码] {ctx.source_name}"]
    try:
        header = json.loads(_b64url_decode(parts[0]))
        payload = json.loads(_b64url_decode(parts[1]))
    except Exception as exc:
        return f"JWT 解码失败: {exc}"
    lines.append("Header:")
    lines.append(json.dumps(header, ensure_ascii=False, indent=2))
    lines.append("")
    lines.append("Payload:")
    lines.append(json.dumps(payload, ensure_ascii=False, indent=2))
    time_claims = []
    for key in ("iat", "nbf", "exp"):
        value = payload.get(key)
        if isinstance(value, (int, float)):
            try:
                time_claims.append(
                    f"{key} = {datetime.fromtimestamp(value, timezone.utc):%Y-%m-%d %H:%M:%S UTC}"
                )
            except Exception:
                pass
    if time_claims:
        lines.append("")
        lines.append("时间字段:")
        lines.extend("  " + item for item in time_claims)

    alg = str(header.get("alg", "")).upper()
    secret = str(ctx.p("secret", "") or "")
    if alg == "NONE":
        lines.append("")
        lines.append("⚠ alg=none，签名部分为空；很多题就是利用这一点。")
    elif len(parts) == 3 and secret:
        digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg)
        if digest is None:
            lines.append(f"\n签名算法 {alg} 暂不支持本地校验。")
        else:
            signing_input = (parts[0] + "." + parts[1]).encode()
            expected = hmac.new(secret.encode(), signing_input, digest).digest()
            try:
                actual = _b64url_decode(parts[2])
            except Exception:
                actual = b""
            lines.append("")
            lines.append("签名校验: " + ("通过" if hmac.compare_digest(expected, actual) else "失败"))
    elif len(parts) == 3:
        lines.append("")
        lines.append("未填写 secret，跳过签名校验。")
    return "\n".join(lines)


def op_hash_crack(ctx: BuiltinContext) -> str:
    import hashlib

    text = _text_of(ctx).strip()
    token = text.split()[0] if text.split() else ""
    if not token:
        return "请粘贴一个哈希值。"
    algorithms = {
        32: [("MD5", hashlib.md5), ("NTLM", None)],
        40: [("SHA1", hashlib.sha1)],
        64: [("SHA256", hashlib.sha256)],
        96: [("SHA384", hashlib.sha384)],
        128: [("SHA512", hashlib.sha512)],
    }
    choices = [(name, func) for name, func in algorithms.get(len(token), []) if func]
    if not choices:
        return f"无法根据长度 {len(token)} 判断哈希类型（支持 MD5/SHA1/SHA256/SHA512）。"
    target = token.lower()
    candidates = [
        "", "admin", "password", "123456", "12345678", "123456789", "111111", "000000",
        "qwerty", "abc123", "letmein", "welcome", "monkey", "dragon", "iloveyou",
        "root", "toor", "kali", "ubuntu", "flag", "ctf", "test", "guest", "secret",
        "changeme", "passw0rd", "P@ssw0rd", "administrator", "1", "12", "123", "1234",
        "12345", "666666", "888888", "5201314",
    ]
    wordlist = str(ctx.p("wordlist", "") or "").strip()
    if wordlist and os.path.isfile(wordlist):
        try:
            with open(wordlist, "r", encoding="utf-8", errors="replace") as fh:
                candidates.extend(line.strip() for line in fh if line.strip())
        except Exception:
            pass
    max_digits = max(0, min(7, ctx.pi("digits", 5)))
    if max_digits:
        candidates.extend(str(number) for number in range(10**max_digits))

    attempts = 0
    found = None
    for name, func in choices:
        for candidate in candidates:
            attempts += 1
            if func(candidate.encode(), usedforsecurity=False).hexdigest() == target:
                found = (name, candidate)
                break
            if name == "SHA512" and attempts > 2_000_000:
                break
        if found:
            break
    lines = [
        f"[哈希爆破] 类型 {choices[0][0]}，尝试 {attempts} 次",
        f"目标: {token}",
    ]
    if found:
        lines.append(f"命中: {found[1]!r}  ({found[0]})")
    else:
        lines.append("未命中；可提供 wordlist 路径，或用 hashcat / john 跑大字典。")
    return "\n".join(lines)


def op_playfair(ctx: BuiltinContext) -> str:
    key = "".join(ch for ch in str(ctx.p("key", "")).upper() if "A" <= ch <= "Z").replace("J", "I")
    if not key:
        return "Playfair 需要一个字母密钥，请在参数 key 中填写。"
    mode = str(ctx.p("mode", "decode")).strip().lower()
    seen = []
    for ch in key + "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if ch not in seen and ch != "J":
            seen.append(ch)
    matrix = [seen[i * 5 : i * 5 + 5] for i in range(5)]
    position = {matrix[r][c]: (r, c) for r in range(5) for c in range(5)}

    text = "".join(ch for ch in _text_of(ctx).upper() if "A" <= ch <= "Z").replace("J", "I")
    if mode in ("encode", "编码"):
        pairs = []
        index = 0
        while index < len(text):
            first = text[index]
            second = text[index + 1] if index + 1 < len(text) else "X"
            if first == second:
                second = "X"
                index += 1
            else:
                index += 2
            pairs.append((first, second))
        if len(pairs) and len(pairs[-1]) == 1:
            pass
    else:
        if len(text) % 2:
            text += "X"
        pairs = [(text[i], text[i + 1]) for i in range(0, len(text), 2)]

    output = []
    for a, b in pairs:
        ra, ca = position[a]
        rb, cb = position[b]
        if ra == rb:
            shift = 1 if mode in ("encode", "编码") else -1
            output.append(matrix[ra][(ca + shift) % 5])
            output.append(matrix[rb][(cb + shift) % 5])
        elif ca == cb:
            shift = 1 if mode in ("encode", "编码") else -1
            output.append(matrix[(ra + shift) % 5][ca])
            output.append(matrix[(rb + shift) % 5][cb])
        else:
            output.append(matrix[ra][cb])
            output.append(matrix[rb][ca])
    label = "Playfair 编码" if mode in ("encode", "编码") else "Playfair 解码"
    note = "\n（解码结果里的 X 可能是补位或分隔符）" if mode not in ("encode", "编码") else ""
    return f"[{label}] key={key}\n\n{''.join(output)[:MAX_PREVIEW]}{note}"


def op_columnar(ctx: BuiltinContext) -> str:
    key = "".join(ch for ch in str(ctx.p("key", "")).upper() if "A" <= ch <= "Z")
    if not key:
        return "列置换需要一个字母密钥，请在参数 key 中填写。"
    mode = str(ctx.p("mode", "decode")).strip().lower()
    text = "".join(ch for ch in _text_of(ctx).upper() if "A" <= ch <= "Z")
    width = len(key)
    order = sorted(range(width), key=lambda i: (key[i], i))
    if mode in ("encode", "编码"):
        if len(text) % width:
            text += "X" * (width - len(text) % width)
        rows = [text[i : i + width] for i in range(0, len(text), width)]
        result = "".join("".join(row[col] for row in rows) for col in order)
        label = "列置换编码"
    else:
        if len(text) % width:
            return f"密文长度 {len(text)} 不是密钥长度 {width} 的整数倍，检查是否去掉了分隔符。"
        rows_count = len(text) // width
        columns = {}
        index = 0
        for col in order:
            columns[col] = text[index : index + rows_count]
            index += rows_count
        result = "".join(
            "".join(columns[col][row] for col in range(width)) for row in range(rows_count)
        )
        label = "列置换解码"
    note = "\n（末尾的 X 是编码时补齐的）" if mode not in ("encode", "编码") else ""
    return f"[{label}] key={key} 顺序={order}\n\n{result[:MAX_PREVIEW]}{note}"


def op_audio_spectrum(ctx: BuiltinContext) -> str:
    import wave

    try:
        import numpy as np
        from PIL import Image
    except ImportError:
        return "需要 numpy 和 Pillow 才能生成频谱图。"
    try:
        with wave.open(ctx.path, "rb") as handle:
            channels = handle.getnchannels()
            width = handle.getsampwidth()
            rate = handle.getframerate()
            raw = handle.readframes(handle.getnframes())
    except Exception as exc:
        return f"只支持 PCM WAV（{exc}）。可以先用 ffmpeg 插件转成 WAV。"
    dtype = {1: np.uint8, 2: np.int16, 4: np.int32}.get(width)
    if dtype is None:
        return f"不支持的采样位宽: {width * 8} bit"
    data = np.frombuffer(raw, dtype=dtype).astype("float32")
    if width == 1:
        data = (data - 128) / 128.0
    else:
        data = data / float(2 ** (width * 8 - 1))
    if channels > 1:
        data = data.reshape(-1, channels).mean(axis=1)

    fft_size = max(256, min(8192, ctx.pi("fft", 2048)))
    hop = max(64, min(fft_size, ctx.pi("hop", fft_size // 2)))
    if len(data) < fft_size:
        data = np.pad(data, (0, fft_size - len(data)))
    window = np.hanning(fft_size).astype("float32")
    frames = []
    for start in range(0, len(data) - fft_size + 1, hop):
        segment = data[start : start + fft_size] * window
        spectrum = np.abs(np.fft.rfft(segment))
        frames.append(20 * np.log10(spectrum + 1e-9))
    if not frames:
        return "音频太短，无法生成频谱。"
    matrix = np.array(frames, dtype="float32").T  # bins x time
    matrix = matrix[::-1, :]
    low, high = np.percentile(matrix, 5), np.percentile(matrix, 99.5)
    normalized = np.clip((matrix - low) / max(1e-6, high - low), 0, 1)
    if normalized.shape[1] > 2000:
        step = int(np.ceil(normalized.shape[1] / 2000))
        normalized = normalized[:, ::step]
    palette = np.array(
        [[0, 0, 4], [40, 11, 84], [101, 21, 110], [159, 42, 99], [212, 72, 66], [245, 125, 21], [250, 193, 39], [252, 255, 164]],
        dtype="float32",
    )
    positions = normalized * (len(palette) - 1)
    lower = np.floor(positions).astype(int)
    upper = np.minimum(lower + 1, len(palette) - 1)
    weight = (positions - lower)[..., None]
    rgb = palette[lower] * (1 - weight) + palette[upper] * weight
    image = Image.fromarray(rgb.astype("uint8"), mode="RGB")
    out = Path(ctx.outdir) / f"{Path(ctx.path).stem}_spectrum.png"
    image.save(out)
    return "\n".join(
        [
            f"[音频频谱] {ctx.path}",
            f"采样率: {rate} Hz，声道: {channels}，时长: {len(data) / rate:.2f}s",
            f"FFT: {fft_size}，hop: {hop}，频率分辨率: {rate / fft_size:.1f} Hz/bin",
            f"输出: {out}",
        ]
    )


def op_file_header(ctx: BuiltinContext) -> str:
    data = _read(ctx.path)
    mode = str(ctx.p("mode", "prepend")).strip().lower()
    raw_hex = str(ctx.p("hex", "89504e470d0a1a0a")).strip().replace(" ", "")
    suffix = Path(ctx.path).suffix or ".bin"
    stem = Path(ctx.path).stem
    if mode in ("strip", "移除"):
        count = max(0, ctx.pi("count", 0))
        if count <= 0 or count >= len(data):
            return "strip 模式需要 count（要移除的字节数），且不能超过文件大小。"
        result = data[count:]
        out = Path(ctx.outdir) / f"{stem}_stripped{suffix}"
        out.write_bytes(result)
        return "\n".join(
            [
                f"[文件头移除] 去掉前 {count} 字节",
                f"输出: {out}",
                hexdump(result[:64]),
            ]
        )
    try:
        prefix = bytes.fromhex(raw_hex)
    except ValueError:
        return "hex 参数不是合法十六进制。"
    if not prefix:
        return "hex 参数为空。"
    result = prefix + data
    out = Path(ctx.outdir) / f"{stem}_fixed{suffix}"
    out.write_bytes(result)
    return "\n".join(
        [
            f"[文件头补全] 添加 {len(prefix)} 字节: {prefix.hex(' ')}",
            f"输出: {out}（{len(result)} 字节）",
            hexdump(result[:64]),
        ]
    )


def op_timestamp(ctx: BuiltinContext) -> str:
    from datetime import datetime, timezone

    text = _text_of(ctx).strip()
    numbers = re.findall(r"\d{9,19}", text)
    lines = [f"[时间戳转换] {ctx.source_name}"]
    if not numbers:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d"):
            try:
                parsed = datetime.strptime(text, fmt)
                stamp = int(parsed.replace(tzinfo=timezone.utc).timestamp())
                lines.append(f"输入时间: {text}")
                lines.append(f"Unix: {stamp}")
                return "\n".join(lines)
            except ValueError:
                continue
        return "没有找到 9-19 位数字，也没有识别出日期格式。"
    for item in numbers[:20]:
        value = int(item)
        kind = ""
        if len(item) == 13:
            value //= 1000
            kind = "毫秒"
        elif len(item) >= 16:
            seconds = value / 10_000_000 - 11644473600
            kind = "Windows FILETIME"
            try:
                dt = datetime.fromtimestamp(seconds, timezone.utc)
                lines.append(f"{item} ({kind}) -> {dt:%Y-%m-%d %H:%M:%S UTC} / 本地 {dt.astimezone():%Y-%m-%d %H:%M:%S}")
            except Exception:
                lines.append(f"{item} ({kind}) -> 超出范围")
            continue
        try:
            dt = datetime.fromtimestamp(value, timezone.utc)
        except Exception:
            lines.append(f"{item} -> 超出范围")
            continue
        lines.append(
            f"{item} ({kind or '秒'}) -> {dt:%Y-%m-%d %H:%M:%S UTC} / 本地 {dt.astimezone():%Y-%m-%d %H:%M:%S}"
        )
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# 冷门古典密码 / 编码
# --------------------------------------------------------------------------- #
def _letters_with_case(text: str):
    return [(ch, ch.upper()) for ch in text if "A" <= ch.upper() <= "Z"]


def _apply_shift(ch: str, delta: int) -> str:
    base = 65 if ch.isupper() else 97
    return chr(base + (ord(ch) - base + delta) % 26)


def op_variant_cipher(ctx: BuiltinContext) -> str:
    kind = str(ctx.p("mode", "autokey")).strip().lower()
    direction = str(ctx.p("direction", "decode")).strip().lower()
    key = "".join(ch for ch in str(ctx.p("key", "")).upper() if "A" <= ch <= "Z")
    if not key:
        return "需要字母密钥，请在参数 key 中填写。"
    text = _text_of(ctx)
    encode = direction in ("encode", "编码")
    key_index = 0
    plain_letters: list[str] = []
    result = []
    for ch in text:
        if not ("A" <= ch.upper() <= "Z"):
            result.append(ch)
            continue
        if kind in ("autokey", "自动密钥"):
            index = len(plain_letters)
            key_letter = key[index] if index < len(key) else plain_letters[index - len(key)]
            shift = ord(key_letter) - 65
            if encode:
                out = _apply_shift(ch, shift)
                plain_letters.append(ch.upper())
            else:
                out = _apply_shift(ch, -shift)
                plain_letters.append(out.upper())
        elif kind in ("beaufort", "博福特"):
            key_letter = key[key_index % len(key)]
            key_index += 1
            shift = ord(key_letter) - 65
            out = chr(ord("A") + (shift - (ord(ch.upper()) - 65)) % 26)
            if ch.islower():
                out = out.lower()
        elif kind in ("variant", "variant_beaufort", "变种"):
            key_letter = key[key_index % len(key)]
            key_index += 1
            shift = ord(key_letter) - 65
            if encode:
                out = _apply_shift(ch, -shift)
            else:
                out = _apply_shift(ch, shift)
        elif kind in ("porta", "波尔塔"):
            key_letter = key[key_index % len(key)]
            key_index += 1
            k = (ord(key_letter) - 65) // 2
            value = ord(ch.upper()) - 65
            if value < 13:
                mapped = 13 + ((value + k) % 13)
            else:
                mapped = (value - 13 - k) % 13
            out = chr(65 + mapped)
            if ch.islower():
                out = out.lower()
        else:
            return "mode 可选 autokey / beaufort / variant / porta"
        result.append(out)
    return f"[{kind} {direction}] key={key}\n\n{''.join(result)[:MAX_PREVIEW]}"


def _polybius_square(key: str) -> list[str]:
    letters = []
    for ch in "".join(c for c in key.upper() if "A" <= c <= "Z").replace("J", "I") + "ABCDEFGHIKLMNOPQRSTUVWXYZ":
        if ch not in letters:
            letters.append(ch)
    return letters


def op_polybius(ctx: BuiltinContext) -> str:
    key = "".join(ch for ch in str(ctx.p("key", "")).upper() if "A" <= ch <= "Z")
    square = _polybius_square(key)
    mode = str(ctx.p("mode", "decode")).strip().lower()
    text = _text_of(ctx)
    if mode in ("encode", "编码"):
        result = []
        for ch in text.upper():
            if ch == "J":
                ch = "I"
            if ch in square:
                index = square.index(ch)
                result.append(f"{index // 5 + 1}{index % 5 + 1}")
        return "[Polybius 编码]\n\n" + " ".join(result)
    digits = re.findall(r"[1-5]", text)
    if len(digits) % 2:
        digits = digits[:-1]
    result = "".join(square[(int(digits[i]) - 1) * 5 + int(digits[i + 1]) - 1] for i in range(0, len(digits), 2))
    return "[Polybius 解码]\n\n" + result


def op_bifid(ctx: BuiltinContext) -> str:
    key = "".join(ch for ch in str(ctx.p("key", "")).upper() if "A" <= ch <= "Z")
    square = _polybius_square(key)
    mode = str(ctx.p("mode", "decode")).strip().lower()
    text = "".join(ch for ch in _text_of(ctx).upper() if "A" <= ch <= "Z").replace("J", "I")
    if not text:
        return "请输入英文字母。"
    if mode in ("encode", "编码"):
        rows = []
        cols = []
        for ch in text:
            index = square.index(ch) if ch in square else 0
            rows.append(index // 5)
            cols.append(index % 5)
        numbers = rows + cols
        result = "".join(square[numbers[i] * 5 + numbers[i + 1]] for i in range(0, len(numbers), 2))
        label = "Bifid 编码"
    else:
        numbers = []
        for ch in text:
            index = square.index(ch) if ch in square else 0
            numbers.extend((index // 5, index % 5))
        half = len(numbers) // 2
        rows, cols = numbers[:half], numbers[half:]
        result = "".join(square[rows[i] * 5 + cols[i]] for i in range(half))
        label = "Bifid 解码"
    return f"[{label}] key={key or '(无)'}\n\n{result[:MAX_PREVIEW]}"


def _det(matrix) -> int:
    n = len(matrix)
    if n == 1:
        return matrix[0][0]
    if n == 2:
        return matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]
    total = 0
    for col in range(n):
        minor = [row[:col] + row[col + 1 :] for row in matrix[1:]]
        total += ((-1) ** col) * matrix[0][col] * _det(minor)
    return total


def _inverse_mod26(matrix):
    n = len(matrix)
    determinant = _det(matrix) % 26
    if math.gcd(determinant, 26) != 1:
        raise ValueError(f"矩阵行列式 {determinant} 与 26 不互素，不可逆")
    inverse_det = pow(determinant, -1, 26)
    cofactors = []
    for row in range(n):
        line = []
        for col in range(n):
            minor = [r[:col] + r[col + 1 :] for index, r in enumerate(matrix) if index != row]
            line.append(((-1) ** (row + col) * _det(minor)) % 26)
        cofactors.append(line)
    adjugate = [[cofactors[col][row] for col in range(n)] for row in range(n)]
    return [[(value * inverse_det) % 26 for value in line] for line in adjugate]


def op_hill(ctx: BuiltinContext) -> str:
    raw = re.findall(r"-?\d+", str(ctx.p("key", "")))
    numbers = [int(item) % 26 for item in raw]
    if len(numbers) not in (4, 9):
        return "Hill 密钥需要 4 个数（2x2）或 9 个数（3x3），用逗号/空格分隔。"
    size = int(math.sqrt(len(numbers)))
    matrix = [numbers[i * size : (i + 1) * size] for i in range(size)]
    mode = str(ctx.p("mode", "decode")).strip().lower()
    text = "".join(ch for ch in _text_of(ctx).upper() if "A" <= ch <= "Z")
    if not text:
        return "请输入英文字母。"
    if mode in ("encode", "编码"):
        work = matrix
    else:
        try:
            work = _inverse_mod26(matrix)
        except ValueError as exc:
            return str(exc)
    if len(text) % size:
        text += "X" * (size - len(text) % size)
    result = []
    for start in range(0, len(text), size):
        block = [ord(ch) - 65 for ch in text[start : start + size]]
        for row in range(size):
            value = sum(work[row][col] * block[col] for col in range(size)) % 26
            result.append(chr(65 + value))
    label = "Hill 编码" if mode in ("encode", "编码") else "Hill 解码"
    return f"[{label}] {size}x{size} matrix={matrix}\n\n{''.join(result)[:MAX_PREVIEW]}"


def op_rc4(ctx: BuiltinContext) -> str:
    key_raw = str(ctx.p("key", "")).strip()
    if not key_raw:
        return "RC4 需要密钥，请在参数 key 中填写。"
    key = bytes.fromhex(key_raw[2:]) if key_raw.lower().startswith("0x") else key_raw.encode("utf-8", "replace")
    data = ctx.read()
    state = list(range(256))
    j = 0
    for i in range(256):
        j = (j + state[i] + key[i % len(key)]) % 256
        state[i], state[j] = state[j], state[i]
    i = j = 0
    output = bytearray()
    for byte in data:
        i = (i + 1) % 256
        j = (j + state[i]) % 256
        state[i], state[j] = state[j], state[i]
        output.append(byte ^ state[(state[i] + state[j]) % 256])
    payload = bytes(output)
    text = payload.decode("utf-8", "replace")
    return "\n".join(
        [
            f"[RC4] {ctx.source_name}",
            f"密钥: {key.hex() if len(key) < 32 else key[:16].hex() + '...'}",
            f"输出 HEX: {payload.hex()[:2000]}",
            "",
            "输出文本: " + (text if printable_ratio(payload[:4096]) > 0.8 else "（二进制）"),
        ]
    )


BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _basex_encode(data: bytes, alphabet: str) -> str:
    number = int.from_bytes(data, "big")
    encoded = []
    while number:
        number, remainder = divmod(number, len(alphabet))
        encoded.append(alphabet[remainder])
    leading = len(data) - len(data.lstrip(b"\x00"))
    return alphabet[0] * leading + "".join(reversed(encoded))


def _basex_decode(text: str, alphabet: str) -> bytes:
    number = 0
    for ch in text:
        if ch not in alphabet:
            raise ValueError(f"字符 {ch!r} 不在字母表中")
        number = number * len(alphabet) + alphabet.index(ch)
    leading = len(text) - len(text.lstrip(alphabet[0]))
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\x00" * leading + body


def op_basex(ctx: BuiltinContext) -> str:
    kind = str(ctx.p("kind", "base58")).strip().lower()
    mode = str(ctx.p("mode", "decode")).strip().lower()
    alphabets = {
        "base58": BASE58_ALPHABET,
        "base62": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "base94": "".join(chr(code) for code in range(33, 127)),
    }
    alphabet = alphabets.get(kind)
    if alphabet is None:
        return "kind 可选 base58 / base62 / base94"
    data = ctx.read()
    if mode in ("encode", "编码"):
        return f"[{kind} 编码]\n\n{_basex_encode(data, alphabet)}"
    text = data.decode("ascii", "replace").strip()
    try:
        payload = _basex_decode(text, alphabet)
    except ValueError as exc:
        return f"{kind} 解码失败: {exc}"
    if printable_ratio(payload[:4096]) > 0.8:
        return f"[{kind} 解码] {len(payload)} 字节\n\n{payload.decode('utf-8', 'replace')[:MAX_PREVIEW]}"
    return f"[{kind} 解码] {len(payload)} 字节\nHEX: {payload.hex()[:MAX_PREVIEW]}"


def op_zerowidth(ctx: BuiltinContext) -> str:
    mode = str(ctx.p("mode", "decode")).strip().lower()
    text = _text_of(ctx)
    if mode in ("encode", "编码"):
        bits = "".join(f"{byte:08b}" for byte in text.encode("utf-8"))
        encoded = "".join("\u200b" if bit == "0" else "\u200c" for bit in bits)
        return f"[零宽字符编码] {len(bits)} bit\n\n{encoded}\n\n（复制上面这行即可）"
    bits = []
    for ch in text:
        if ch == "\u200b":
            bits.append("0")
        elif ch == "\u200c":
            bits.append("1")
    if not bits:
        return "没有找到零宽字符（\\u200b / \\u200c）。"
    bits = bits[: len(bits) // 8 * 8]
    payload = bytes(int("".join(bits[i : i + 8]), 2) for i in range(0, len(bits), 8))
    return f"[零宽字符解码] {len(payload)} 字节\n\n{payload.decode('utf-8', 'replace')[:MAX_PREVIEW]}"


def _ook_to_bf(code: str) -> str:
    tokens = re.findall(r"Ook[.!?]", code)
    mapping = {
        (".", "?"): "+", ("?", "."): "-", (".", "."): ">", ("?", "?"): "<",
        ("!", "!"): ".", ("!", "."): ",", (".", "!"): "[", ("!", "?"): "]",
    }
    result = []
    for i in range(0, len(tokens) - 1, 2):
        first = tokens[i][-1]
        second = tokens[i + 1][-1]
        result.append(mapping.get((first, second), ""))
    return "".join(result)


def op_brainfuck(ctx: BuiltinContext) -> str:
    mode = str(ctx.p("mode", "bf")).strip().lower()
    code = _text_of(ctx)
    if mode in ("ook",):
        code = _ook_to_bf(code)
    code = "".join(ch for ch in code if ch in "><+-.,[]")
    if not code:
        return "没有可执行的 Brainfuck 指令。"
    jumps = {}
    stack = []
    for index, ch in enumerate(code):
        if ch == "[":
            stack.append(index)
        elif ch == "]":
            if not stack:
                return "括号不匹配。"
            start = stack.pop()
            jumps[start] = index
            jumps[index] = start
    cells = [0] * 30000
    pointer = 0
    ip = 0
    steps = 0
    output = bytearray()
    limit = 2_000_000
    while ip < len(code) and steps < limit:
        ch = code[ip]
        steps += 1
        if ch == ">":
            pointer = (pointer + 1) % 30000
        elif ch == "<":
            pointer = (pointer - 1) % 30000
        elif ch == "+":
            cells[pointer] = (cells[pointer] + 1) % 256
        elif ch == "-":
            cells[pointer] = (cells[pointer] - 1) % 256
        elif ch == ".":
            output.append(cells[pointer])
        elif ch == ",":
            cells[pointer] = 0
        elif ch == "[" and cells[pointer] == 0:
            ip = jumps[ip]
        elif ch == "]" and cells[pointer] != 0:
            ip = jumps[ip]
        ip += 1
    result = bytes(output)
    text = "".join(chr(byte) if 32 <= byte < 127 or byte in (10, 13, 9) else f"\\x{byte:02x}" for byte in result)
    return "\n".join(
        [
            f"[Brainfuck] 模式 {mode}，步数 {steps}",
            f"输出 HEX: {result.hex()[:2000]}",
            "",
            text[:MAX_PREVIEW] or "（无输出）",
        ]
    )


def op_weirdcodec(ctx: BuiltinContext) -> str:
    import codecs
    import quopri

    mode = str(ctx.p("mode", "qp_decode")).strip().lower()
    text = _text_of(ctx)
    try:
        if mode in ("qp_decode", "quoted-printable"):
            payload = quopri.decodestring(text.encode("latin-1", "replace"))
        elif mode == "qp_encode":
            return "[Quoted-Printable 编码]\n\n" + quopri.encodestring(text.encode("utf-8", "replace")).decode("ascii")
        elif mode == "b64url_decode":
            payload = base64.urlsafe_b64decode(text.strip() + "=" * (-len(text.strip()) % 4))
        elif mode == "b64url_encode":
            return "[Base64URL 编码]\n\n" + base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")
        elif mode == "utf7_decode":
            payload = text.encode("latin-1", "replace").decode("utf-7").encode("utf-8")
        elif mode == "utf7_encode":
            return "[UTF-7 编码]\n\n" + text.encode("utf-7").decode("ascii")
        elif mode == "punycode_decode":
            payload = codecs.decode(text.strip().encode("ascii"), "punycode").encode("utf-8")
        elif mode == "punycode_encode":
            return "[Punycode 编码]\n\n" + codecs.encode(text, "punycode").decode("ascii")
        elif mode == "ebcdic_decode":
            payload = text.encode("cp500").decode("utf-8", "replace").encode("utf-8")
        elif mode == "ebcdic_encode":
            return "[EBCDIC 编码]\n\n" + text.encode("cp500").decode("latin-1")
        else:
            return "mode 可选 qp / b64url / utf7 / punycode / ebcdic 的 _encode/_decode"
    except Exception as exc:
        return f"处理失败: {exc}"
    try:
        decoded = payload.decode("utf-8")
        if "\ufffd" not in decoded:
            return f"[{mode}] {len(payload)} 字节\n\n{decoded[:MAX_PREVIEW]}"
    except UnicodeDecodeError:
        pass
    if printable_ratio(payload[:4096]) > 0.8:
        return f"[{mode}] {len(payload)} 字节\n\n{payload.decode('utf-8', 'replace')[:MAX_PREVIEW]}"
    return f"[{mode}] {len(payload)} 字节\nHEX: {payload.hex()[:MAX_PREVIEW]}"


# --------------------------------------------------------------------------- #
# 杂项 / 隐写：JPEG、GIF、BMP、TIFF、空白、雕刻
# --------------------------------------------------------------------------- #
JPEG_MARKERS = {
    0xD8: "SOI", 0xD9: "EOI", 0xDA: "SOS", 0xDB: "DQT", 0xC4: "DHT",
    0xDD: "DRI", 0xFE: "COM", 0xE0: "APP0", 0xE1: "APP1", 0xE2: "APP2",
    0xE3: "APP3", 0xE4: "APP4", 0xE5: "APP5", 0xE6: "APP6", 0xE7: "APP7",
    0xE8: "APP8", 0xE9: "APP9", 0xEA: "APP10", 0xEB: "APP11", 0xEC: "APP12",
    0xED: "APP13", 0xEE: "APP14", 0xEF: "APP15",
    0xC0: "SOF0", 0xC1: "SOF1", 0xC2: "SOF2", 0xC3: "SOF3",
    0xC5: "SOF5", 0xC6: "SOF6", 0xC7: "SOF7", 0xC9: "SOF9", 0xCA: "SOF10",
    0xCB: "SOF11", 0xCD: "SOF13", 0xCE: "SOF14", 0xCF: "SOF15",
}


def _jpeg_huff_table(counts, symbols):
    table = {}
    code = 0
    index = 0
    for length in range(1, 17):
        for _ in range(counts[length - 1] if length - 1 < len(counts) else 0):
            if index >= len(symbols):
                break
            table[(length, code)] = symbols[index]
            index += 1
            code += 1
        code <<= 1
    return table


def _jpeg_parse_info(data: bytes):
    pos = 2
    info = {"tables": {}, "components": [], "sos": {}, "restart": 0}
    while pos + 1 < len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:
            break
        if marker == 0xD8 or 0xD0 <= marker <= 0xD7:
            continue
        if pos + 2 > len(data):
            break
        length = int.from_bytes(data[pos : pos + 2], "big")
        payload = data[pos + 2 : pos + length]
        if marker in (0xC0, 0xC1, 0xC2):
            info["sof_offset"] = pos
            info["sof_marker"] = marker
            info["progressive"] = marker == 0xC2
            if len(payload) >= 6:
                info["height"] = int.from_bytes(payload[1:3], "big")
                info["width"] = int.from_bytes(payload[3:5], "big")
                count = payload[5]
                components = []
                p = 6
                for _ in range(count):
                    if p + 3 > len(payload):
                        break
                    component_id = payload[p]
                    sampling = payload[p + 1]
                    components.append({
                        "id": component_id,
                        "h": max(1, sampling >> 4),
                        "v": max(1, sampling & 0x0F),
                    })
                    p += 3
                info["components"] = components
        elif marker == 0xC4:
            p = 0
            while p + 17 <= len(payload):
                tc_th = payload[p]
                p += 1
                counts = list(payload[p : p + 16])
                p += 16
                total = sum(counts)
                symbols = list(payload[p : p + total])
                p += total
                info["tables"][(tc_th >> 4, tc_th & 0x0F)] = _jpeg_huff_table(counts, symbols)
        elif marker == 0xDD and len(payload) >= 2:
            info["restart"] = int.from_bytes(payload[:2], "big")
        elif marker == 0xDA:
            if payload:
                count = payload[0]
                p = 1
                for _ in range(count):
                    if p + 2 > len(payload):
                        break
                    component_id = payload[p]
                    tables = payload[p + 1]
                    info["sos"][component_id] = (tables >> 4, tables & 0x0F)
                    p += 2
                if p + 2 < len(payload):
                    info["ss"] = payload[p]
                    info["se"] = payload[p + 1]
            info["entropy_start"] = pos + length
            break
        pos += length
    return info


def _jpeg_count_mcus(data: bytes, info):
    if not info.get("entropy_start") or info.get("progressive"):
        return None
    components = info.get("components") or []
    if not components:
        return None
    tables = info.get("tables") or {}
    sos = info.get("sos") or {}
    max_h = max(c["h"] for c in components)
    max_v = max(c["v"] for c in components)
    mcu_w = max_h * 8
    width = info.get("width") or 0
    mcu_cols = max(1, (width + mcu_w - 1) // mcu_w)
    segments = []
    current = bytearray()
    pos = info["entropy_start"]
    while pos < len(data):
        value = data[pos]
        pos += 1
        if value != 0xFF:
            current.append(value)
            continue
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker == 0x00:
            current.append(0xFF)
        elif 0xD0 <= marker <= 0xD7:
            segments.append(bytes(current))
            current.clear()
        elif marker == 0xD9:
            segments.append(bytes(current))
            current.clear()
            break
        else:
            break
    if current:
        segments.append(bytes(current))

    def count_segment(segment: bytes):
        if not segment:
            return 0
        bitpos = 0
        total_bits = len(segment) * 8

        def bit():
            nonlocal bitpos
            if bitpos >= total_bits:
                raise EOFError
            value = (segment[bitpos // 8] >> (7 - bitpos % 8)) & 1
            bitpos += 1
            return value

        def read_bits(length: int):
            value = 0
            for _ in range(length):
                value = (value << 1) | bit()
            return value

        def read_huff(table):
            code = 0
            for length in range(1, 17):
                code = (code << 1) | bit()
                symbol = table.get((length, code))
                if symbol is not None:
                    return symbol
            raise EOFError

        count = 0
        while count < total_bits:
            try:
                for component in components:
                    dc_id, ac_id = sos.get(component["id"], (0, 0))
                    dc_table = tables.get((0, dc_id))
                    ac_table = tables.get((1, ac_id))
                    if dc_table is None or ac_table is None:
                        return count
                    for _ in range(component["h"] * component["v"]):
                        category = read_huff(dc_table)
                        read_bits(category)
                        k = 1
                        while k < 64:
                            rs = read_huff(ac_table)
                            run = rs >> 4
                            size = rs & 0x0F
                            if size == 0:
                                if run == 15:
                                    k += 16
                                    continue
                                break
                            k += run
                            if k >= 64:
                                break
                            read_bits(size)
                            k += 1
            except EOFError:
                break
            count += 1
        return count

    total = sum(count_segment(segment) for segment in segments)
    return total, mcu_cols, max_h * 8, max_v * 8


def op_jpeg_height(ctx: BuiltinContext) -> str:
    data = _read(ctx.path)
    info = _jpeg_parse_info(data)
    if not info.get("width") or not info.get("height"):
        return "JPEG 高度检测失败：没有找到 SOF 尺寸。"
    current = info["height"]
    width = info["width"]
    decoded = _jpeg_count_mcus(data, info)
    lines = [
        f"[JPEG 高度检测] {ctx.path}",
        f"尺寸: {width} x {current}",
        f"SOF: {JPEG_MARKERS.get(info.get('sof_marker'), '?')}，熵数据 MCU 统计: " + ("可用" if decoded else "不可用（渐进式或不支持的格式）"),
    ]
    if not decoded:
        return "\n".join(lines + ["", "暂不支持渐进式 JPEG 的自动高度反推。"])
    mcus, mcu_cols, mcu_w, mcu_h = decoded
    rows = (mcus + mcu_cols - 1) // mcu_cols if mcus else 0
    min_h = max(1, (rows - 1) * mcu_h + 1)
    max_h = rows * mcu_h
    lines.append(f"MCU: {mcus} 个，{mcu_cols} 列 × {rows} 行（MCU {mcu_w} x {mcu_h}）")
    lines.append(f"按熵数据反推高度范围: {min_h} .. {max_h}")
    valid = min_h <= current <= max_h
    lines.append("高度在当前范围内。" if valid else "⚠ 当前高度不在反推范围内，可能被修改。")

    requested = ctx.pi("height", 0)
    candidates = []
    if requested > 0:
        candidates = [requested]
    elif not valid:
        candidates = list(range(min_h, max_h + 1))
    if not candidates:
        return "\n".join(lines + ["", "没有生成修复副本；如要强制尝试，可填 height 参数。"])
    out_paths = []
    for candidate in candidates:
        if candidate <= 0 or candidate > 65535:
            continue
        fixed = bytearray(data)
        offset = info["sof_offset"]
        fixed[offset + 3 : offset + 5] = candidate.to_bytes(2, "big")
        try:
            from PIL import Image
            import io

            with Image.open(io.BytesIO(bytes(fixed))) as image:
                image.load()
        except Exception:
            pass
        out = Path(ctx.outdir) / f"{Path(ctx.path).stem}_h{candidate}.jpg"
        out.write_bytes(bytes(fixed))
        out_paths.append((candidate, out))
    lines.append("")
    lines.append(f"已生成 {len(out_paths)} 个高度候选：")
    for candidate, out in out_paths:
        lines.append(f"  h={candidate}: {out}")
    lines.append(f"优先候选: h={max_h}（若原图高度为整行时通常是它）；请在右侧预览确认后保存。")
    lines.append("在右侧结果预览中查看候选图，选中的候选点击保存到输入目录。")
    return "\n".join(lines)


def op_jpeg_check(ctx: BuiltinContext) -> str:
    data = _read(ctx.path)
    if not data.startswith(b"\xff\xd8"):
        return "不是 JPEG 文件（缺少 SOI）。"
    pos = 2
    records = []
    width = height = components = None
    comments = []
    trailing = 0
    while pos + 1 < len(data):
        if data[pos] != 0xFF:
            pos += 1
            continue
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:
            records.append((pos - 2, "EOI", 0))
            trailing = len(data) - pos
            break
        if marker in (0xD8,) or 0xD0 <= marker <= 0xD7:
            records.append((pos - 2, JPEG_MARKERS.get(marker, f"0x{marker:02x}"), 0))
            continue
        if pos + 2 > len(data):
            break
        length = int.from_bytes(data[pos : pos + 2], "big")
        payload = data[pos + 2 : pos + length]
        name = JPEG_MARKERS.get(marker, f"0x{marker:02x}")
        records.append((pos - 2, name, length))
        if marker in (0xC0, 0xC1, 0xC2, 0xC3):
            if len(payload) >= 6:
                height = int.from_bytes(payload[1:3], "big")
                width = int.from_bytes(payload[3:5], "big")
                components = payload[5]
        if marker == 0xFE:
            comments.append(payload.decode("latin-1", "replace"))
        if marker == 0xE1 and payload.startswith(b"Exif\x00\x00"):
            comments.append(f"[Exif APP1] {len(payload)} 字节")
        if marker == 0xE1 and payload.startswith(b"http://ns.adobe.com/xap/"):
            comments.append(f"[XMP APP1] {len(payload)} 字节")
        pos += length
        if marker == 0xDA:
            # 跳过熵编码数据，直到下一个有效 marker
            scan = pos
            while scan + 1 < len(data):
                if data[scan] == 0xFF and data[scan + 1] not in (0x00,) and not (0xD0 <= data[scan + 1] <= 0xD7):
                    break
                scan += 1
            pos = scan
    lines = [f"[JPEG 结构] {ctx.path}", f"大小: {len(data)} 字节"]
    if width and height:
        lines.append(f"尺寸: {width} x {height}，组件数: {components}")
    lines.append("")
    lines.append(f"{'偏移':>10}  {'标记':<8} 长度")
    for offset, name, length in records:
        lines.append(f"0x{offset:08x}  {name:<8} {length}")
    if comments:
        lines.append("")
        lines.append("注释/元数据:")
        for item in comments[:20]:
            lines.append("  " + item[:400])
    if trailing:
        lines.append("")
        lines.append(f"⚠ EOI 之后有 {trailing} 字节附加数据（常见隐写位置）:")
        lines.append(hexdump(data[len(data) - trailing :][:128]))
    return "\n".join(lines)


def op_gif_frames(ctx: BuiltinContext) -> str:
    try:
        from PIL import Image
    except ImportError:
        return "需要 Pillow 才能拆 GIF。"
    data = _read(ctx.path)
    if not data.startswith((b"GIF87a", b"GIF89a")):
        return "不是 GIF 文件。"
    try:
        img = Image.open(ctx.path)
    except Exception as exc:
        return f"打开 GIF 失败: {exc}"
    frames = getattr(img, "n_frames", 1)
    stem = Path(ctx.path).stem
    lines = [f"[GIF 帧提取] {ctx.path}", f"尺寸: {img.width} x {img.height}，帧数: {frames}"]
    durations = []
    for index in range(frames):
        img.seek(index)
        duration = img.info.get("duration")
        if duration is not None:
            durations.append(duration)
        frame = img.convert("RGBA")
        out = Path(ctx.outdir) / f"{stem}_frame{index:03d}.png"
        frame.save(out)
        lines.append(f"  帧 {index}: {out.name}" + (f"  {duration} ms" if duration else ""))
    # GIF 注释扩展
    comments = []
    pos = 0
    while True:
        pos = data.find(b"\x21\xfe", pos)
        if pos < 0:
            break
        size = data[pos + 2] if pos + 2 < len(data) else 0
        comments.append(data[pos + 3 : pos + 3 + size].decode("latin-1", "replace"))
        pos += 3
    if durations:
        lines.append(f"帧延时: {durations[:20]}")
    if comments:
        lines.append("注释: " + " | ".join(comments[:10]))
    lines.append("")
    lines.append("提示: 帧间差异/调色板/帧延时都可能是隐写点；已把每帧导出为 PNG。")
    return "\n".join(lines)


def op_bmp_info(ctx: BuiltinContext) -> str:
    data = _read(ctx.path)
    if not data.startswith(b"BM") or len(data) < 54:
        return "不是 BMP 文件。"
    file_size = int.from_bytes(data[2:6], "little")
    pixel_offset = int.from_bytes(data[10:14], "little")
    dib_size = int.from_bytes(data[14:18], "little")
    width = int.from_bytes(data[18:22], "little", signed=True)
    height = int.from_bytes(data[22:26], "little", signed=True)
    planes = int.from_bytes(data[26:28], "little")
    bpp = int.from_bytes(data[28:30], "little")
    compression = int.from_bytes(data[30:34], "little")
    image_size = int.from_bytes(data[34:38], "little")
    colors = int.from_bytes(data[46:50], "little") if dib_size >= 40 else 0
    lines = [
        f"[BMP 信息] {ctx.path}",
        f"文件大小: {file_size}（实际 {len(data)}）",
        f"像素数据偏移: 0x{pixel_offset:x}",
        f"DIB 头: {dib_size} 字节",
        f"尺寸: {abs(width)} x {abs(height)}" + ("（自底向上）" if height > 0 else "（自顶向下）"),
        f"位深: {bpp} bit，压缩: {compression}，调色板: {colors}",
        f"图像数据: {image_size} 字节",
    ]
    if bpp == 8 and colors:
        palette = []
        for index in range(min(colors, 16)):
            start = 14 + dib_size + index * 4
            if start + 4 <= len(data):
                blue, green, red = data[start : start + 3]
                palette.append(f"#{red:02x}{green:02x}{blue:02x}")
        lines.append("调色板前 16 色: " + " ".join(palette))
    if pixel_offset + image_size < len(data):
        lines.append(f"⚠ 像素数据后有 {len(data) - pixel_offset - image_size} 字节附加数据")
    lines.append("提示: BMP 常见 LSB/调色板隐写；可用「图片通道 / 位平面」继续看。")
    return "\n".join(lines)


def op_tiff_tags(ctx: BuiltinContext) -> str:
    try:
        from PIL import Image
        from PIL import TiffTags
    except ImportError:
        return "需要 Pillow 才能解析 TIFF。"
    try:
        img = Image.open(ctx.path)
    except Exception as exc:
        return f"打开 TIFF 失败: {exc}"
    lines = [
        f"[TIFF 标签] {ctx.path}",
        f"尺寸: {img.width} x {img.height}，模式: {img.mode}",
        "",
        f"{'Tag':>6}  {'名称':<28} 值",
    ]
    tags = getattr(img, "tag_v2", {})
    for tag, value in sorted(tags.items()):
        info = TiffTags.TAGS_V2.get(tag)
        name = info.name if info else str(tag)
        text = str(value)
        if len(text) > 200:
            text = text[:200] + "..."
        lines.append(f"{tag:>6}  {name:<28} {text}")
    if not tags:
        lines.append("没有读取到 TIFF 标签。")
    return "\n".join(lines)


def op_space_stego(ctx: BuiltinContext) -> str:
    mode = str(ctx.p("mode", "decode")).strip().lower()
    text = _text_of(ctx)
    if mode in ("encode", "编码"):
        bits = "".join(f"{byte:08b}" for byte in text.encode("utf-8"))
        lines = text.splitlines() or [""]
        index = 0
        while index < len(bits):
            if index < len(lines):
                lines[index] += " " if bits[index] == "0" else "\t"
            else:
                lines.append(" " if bits[index] == "0" else "\t")
            index += 1
        result = "\n".join(lines)
        return (
            "[空白字符隐写编码] 每行末尾追加空格(0)/Tab(1)\n\n"
            + result
            + "\n\n（复制时保留行尾空白）"
        )
    bits = []
    for line in text.splitlines():
        match = re.search(r"[ \t]+$", line)
        if not match:
            continue
        for ch in match.group(0):
            bits.append("0" if ch == " " else "1")
    if not bits:
        return "没有发现行尾空格/Tab 编码。"
    bits = bits[: len(bits) // 8 * 8]
    payload = bytes(int("".join(bits[i : i + 8]), 2) for i in range(0, len(bits), 8))
    return f"[空白字符隐写解码] {len(payload)} 字节\n\n{payload.decode('utf-8', 'replace')[:MAX_PREVIEW]}"


CARVE_EXT = {
    "PNG 图片": "png", "JPEG 图片": "jpg", "GIF 图片": "gif", "ZIP 局部头": "zip",
    "RAR 压缩包": "rar", "7z 压缩包": "7z", "GZIP 压缩": "gz", "BZIP2 压缩": "bz2",
    "XZ 压缩": "xz", "PDF 文档": "pdf", "ELF 文件": "elf", "OLE 复合文档": "doc",
    "SQLite 数据库": "sqlite", "PCAP 流量包": "pcap", "PCAPNG 流量包": "pcapng",
    "Matroska / WebM": "mkv",
}


def _carve_end(data: bytes, kind: str, start: int) -> int:
    if kind == "PNG 图片":
        index = data.find(b"IEND", start)
        return index + 8 if index >= 0 else len(data)
    if kind == "JPEG 图片":
        index = data.find(b"\xff\xd9", start)
        return index + 2 if index >= 0 else len(data)
    if kind in ("ZIP 局部头", "ZIP 中央目录结束"):
        index = data.find(b"PK\x05\x06", start)
        if index >= 0 and index + 22 <= len(data):
            comment = int.from_bytes(data[index + 20 : index + 22], "little")
            return min(len(data), index + 22 + comment)
        return len(data)
    if kind == "GIF 图片":
        index = data.find(b"\x3b", start)
        return index + 1 if index >= 0 else len(data)
    if kind == "PDF 文档":
        index = data.find(b"%%EOF", start)
        return index + 5 if index >= 0 else len(data)
    return len(data)


def op_carve_auto(ctx: BuiltinContext) -> str:
    data = _read(ctx.path)
    min_size = max(16, ctx.pi("min_size", 64))
    max_files = max(1, min(30, ctx.pi("max_files", 10)))
    stem = Path(ctx.path).stem
    lines = [f"[自动雕刻] {ctx.path}（{len(data)} 字节）"]
    hits = []
    for signature, kind, anywhere in MAGIC_TABLE:
        start = 0
        while True:
            index = data.find(signature, start)
            if index < 0:
                break
            start = index + 1
            if index == 0:
                continue
            end = _carve_end(data, kind, index)
            if end - index >= min_size:
                hits.append((index, end, kind))
    hits.sort()
    found = []
    last_end = -1
    for index, end, kind in hits:
        if index < last_end:
            continue
        found.append((index, end, kind))
        last_end = end
        if len(found) >= max_files:
            break
    for order, (index, end, kind) in enumerate(found):
        ext = CARVE_EXT.get(kind, "bin")
        out = Path(ctx.outdir) / f"{stem}_carve{order}_{index:x}.{ext}"
        out.write_bytes(data[index:end])
        lines.append(f"  0x{index:08x} - 0x{end:08x}  {kind}  -> {out.name}")
    if not found:
        lines.append("没有发现可雕刻的内嵌文件（阈值 min_size 可调低）。")
    else:
        lines.append("")
        lines.append("提示: 先用「特征扫描」看偏移，再用这里批量导出。")
    return "\n".join(lines)


def op_png_deep(ctx: BuiltinContext) -> str:
    data = _read(ctx.path)
    if not data.startswith(PNG_SIG):
        return "PNG 解析失败。\n" + _non_png_hint(data)
    try:
        chunks, _end, _trunc = _png_scan_chunks(data)
    except ValueError as exc:
        return f"PNG 解析失败: {exc}"
    stem = Path(ctx.path).stem
    lines = [f"[PNG 文本 / IDAT] {ctx.path}"]
    text_count = 0
    for index, chunk in enumerate(chunks):
        if chunk["type"] in (b"tEXt", b"zTXt", b"iTXt"):
            value = _png_text(chunk)
            if not value:
                continue
            text_count += 1
            out = Path(ctx.outdir) / f"{stem}_text{index}.txt"
            out.write_text(value, encoding="utf-8")
            lines.append(f"  {chunk['type'].decode('latin-1')}: {value[:200]}")
            lines.append(f"    -> {out}")
    if not text_count:
        lines.append("没有 tEXt/zTXt/iTXt 文本块。")
    idat = b"".join(chunk["payload"] for chunk in chunks if chunk["type"] == b"IDAT")
    if idat:
        try:
            raw = zlib.decompress(idat)
            out = Path(ctx.outdir) / f"{stem}_idat.bin"
            out.write_bytes(raw)
            lines.append("")
            lines.append(f"IDAT 解压: {len(raw)} 字节 -> {out}")
            lines.append(hexdump(raw[:64]))
        except zlib.error as exc:
            lines.append(f"IDAT 解压失败: {exc}")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# 二维码 / 音频摩尔斯 / SSTV
# --------------------------------------------------------------------------- #
def _qr_variants(img):
    from PIL import Image, ImageOps

    variants = [("原图", img)]
    try:
        variants += [
            ("水平镜像", ImageOps.mirror(img)),
            ("垂直翻转", ImageOps.flip(img)),
            ("旋转 90", img.rotate(90, expand=True)),
            ("旋转 180", img.rotate(180, expand=True)),
            ("旋转 270", img.rotate(270, expand=True)),
            ("反色", ImageOps.invert(img.convert("RGB"))),
            ("反色+镜像", ImageOps.invert(ImageOps.mirror(img).convert("RGB"))),
        ]
    except Exception:
        pass
    if max(img.size) < 400:
        variants += [(name + " x2", candidate.resize((candidate.width * 2, candidate.height * 2))) for name, candidate in list(variants)]
    return variants


def op_open_cyberchef(ctx: BuiltinContext) -> str:
    import subprocess
    import webbrowser

    candidates = []
    base = Path(ctx.outdir).resolve().parent
    candidates.extend(
        [
            base / "tools" / "CyberChef.html",
            base / "tools" / "CyberChef" / "CyberChef.html",
            Path("D:/Software/CyberChef/CyberChef_v11.5.0.html"),
            Path("D:/CoT/tools/CyberChef.html"),
        ]
    )
    local = next((path for path in candidates if path.is_file()), None)
    if local:
        uri = local.as_uri()
        label = f"本地 CyberChef: {local}"
    else:
        uri = "https://gchq.github.io/CyberChef/"
        label = "未找到本地文件，使用在线版 CyberChef"
    mode = str(ctx.p("mode", "app")).strip().lower()
    if mode == "app":
        edges = [
            Path("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"),
            Path("C:/Program Files/Microsoft/Edge/Application/msedge.exe"),
        ]
        edge = next((path for path in edges if path.is_file()), None)
        if edge is not None:
            subprocess.Popen(
                [str(edge), f"--app={uri}", "--window-size=1280,860"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=0x08000000,
            )
            return f"[CyberChef] {label}\n已用 Edge 应用窗口打开（无地址栏，看起来像内嵌）。"
    webbrowser.open(uri)
    return f"[CyberChef] {label}\n已在默认浏览器打开。"


def op_qr_decode(ctx: BuiltinContext) -> str:
    try:
        from PIL import Image
    except ImportError:
        return "需要 Pillow 才能解二维码。"
    try:
        img = Image.open(ctx.path).convert("RGB")
        img.load()
    except Exception as exc:
        return f"打开图片失败: {exc}"

    decoders = []
    try:
        import zxingcpp

        decoders.append(("zxing-cpp", zxingcpp))
    except Exception:
        pass
    try:
        from pyzbar import pyzbar

        decoders.append(("pyzbar", pyzbar))
    except Exception:
        pass
    if not decoders:
        return "缺少二维码解码库（vendor/pyzbar 或 vendor/zxingcpp）。"

    results = []
    for name, candidate in _qr_variants(img):
        for engine_name, engine in decoders:
            try:
                if engine_name == "zxing-cpp":
                    found = engine.read_barcodes(candidate)
                    for item in found:
                        results.append((item.text, str(item.format).split(".")[-1], name))
                else:
                    found = engine.decode(candidate)
                    for item in found:
                        results.append((item.data.decode("utf-8", "replace"), item.type, name))
            except Exception:
                continue
        if results:
            break
    if not results:
        return "\n".join(
            [
                f"[二维码解码] {ctx.path}",
                "没有识别到二维码/条码。",
                "提示: 可用「图片镜像/反色」「图片通道/位平面」先处理，或换更高清的原图。",
            ]
        )
    unique = []
    for text, fmt, variant in results:
        if text not in {item[0] for item in unique}:
            unique.append((text, fmt, variant))
    lines = [f"[二维码解码] {ctx.path}", f"命中 {len(unique)} 个："]
    for text, fmt, variant in unique:
        lines += ["", f"格式: {fmt}（{variant}）", "内容:", text]
    return "\n".join(lines)


def op_qr_encode(ctx: BuiltinContext) -> str:
    try:
        import qrcode
    except Exception:
        return "缺少 qrcode 库（vendor/qrcode）。"
    text = _text_of(ctx)
    if not text.strip():
        return "请输入要编码的文本。"
    box = max(1, min(30, ctx.pi("box", 10)))
    border = max(0, min(10, ctx.pi("border", 4)))
    qr = qrcode.QRCode(box_size=box, border=border)
    qr.add_data(text)
    qr.make(fit=True)
    image = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    out = Path(ctx.outdir) / f"qr_{timestamp_for_file()}.png"
    image.save(out)
    return "\n".join(
        [
            "[二维码生成]",
            f"内容: {text[:200]}",
            f"尺寸: {image.width} x {image.height}",
            f"输出: {out}",
        ]
    )


def timestamp_for_file() -> str:
    from datetime import datetime

    return datetime.now().strftime("%Y%m%d_%H%M%S")


def _read_wav_mono(path: str):
    import wave

    import numpy as np

    with wave.open(path, "rb") as handle:
        channels = handle.getnchannels()
        width = handle.getsampwidth()
        rate = handle.getframerate()
        raw = handle.readframes(handle.getnframes())
    dtype = {1: np.uint8, 2: np.int16, 4: np.int32}.get(width)
    if dtype is None:
        raise ValueError(f"不支持的采样位宽 {width * 8} bit")
    data = np.frombuffer(raw, dtype=dtype).astype("float32")
    if width == 1:
        data = (data - 128) / 128.0
    else:
        data = data / float(2 ** (width * 8 - 1))
    if channels > 1:
        data = data.reshape(-1, channels).mean(axis=1)
    return data, rate, channels


def op_audio_morse(ctx: BuiltinContext) -> str:
    try:
        import numpy as np
    except ImportError:
        return "需要 numpy 才能解音频摩尔斯。"
    try:
        data, rate, channels = _read_wav_mono(ctx.path)
    except Exception as exc:
        return f"只支持 PCM WAV（{exc}）。可先用 ffmpeg 插件转 WAV。"
    if len(data) == 0:
        return "音频为空。"
    window = max(1, int(rate * 0.01))
    kernel = np.ones(window, dtype="float32") / window
    envelope = np.convolve(np.abs(data), kernel, mode="same")
    threshold = float(ctx.p("threshold", 0) or 0)
    if threshold <= 0:
        threshold = max(0.01, float(np.percentile(envelope, 95)) * 0.2)
    active = envelope > threshold
    # 合并极短空隙，去掉极短脉冲
    min_gap = int(rate * 0.008)
    min_pulse = int(rate * 0.015)
    runs = []
    start = 0
    current = active[0]
    for index in range(1, len(active)):
        if active[index] != current:
            runs.append([current, start, index])
            start = index
            current = active[index]
    runs.append([current, start, len(active)])
    merged = []
    for state, begin, end in runs:
        if merged and state == merged[-1][0]:
            merged[-1][2] = end
        else:
            merged.append([state, begin, end])
    cleaned = []
    for state, begin, end in merged:
        length = end - begin
        if state and length < min_pulse:
            continue
        if not state and length < min_gap:
            continue
        cleaned.append((state, begin, end, length / rate))
    on_durations = [item[3] for item in cleaned if item[0]]
    if not on_durations:
        return "没有检测到按键音；可调低 threshold 或确认是摩尔斯音频。"
    unit = min(on_durations)
    unit = float(ctx.p("unit_ms", 0) or 0) / 1000.0 or unit
    words = []
    letters = []
    current_char = []
    for state, begin, end, duration in cleaned:
        if state:
            current_char.append("." if duration < unit * 2 else "-")
        else:
            if not current_char:
                continue
            if duration >= unit * 6:
                letters.append("".join(current_char))
                words.append(letters)
                letters = []
                current_char = []
            elif duration >= unit * 2:
                letters.append("".join(current_char))
                current_char = []
    if current_char:
        letters.append("".join(current_char))
    if letters:
        words.append(letters)
    reverse = {value: key for key, value in MORSE.items()}
    decoded_words = ["".join(reverse.get(token, "?") for token in word) for word in words]
    morse_text = " / ".join(" ".join(word) for word in words)
    return "\n".join(
        [
            f"[音频摩尔斯] {ctx.path}",
            f"采样率: {rate} Hz，声道: {channels}，时长: {len(data) / rate:.2f}s",
            f"阈值: {threshold:.4f}，估算点长: {unit * 1000:.0f} ms",
            "",
            "摩尔斯: " + morse_text[:500],
            "文本: " + " ".join(decoded_words)[:500],
        ]
    )


def op_sstv_vis(ctx: BuiltinContext) -> str:
    try:
        import numpy as np
    except ImportError:
        return "需要 numpy 才能分析 SSTV。"
    try:
        data, rate, channels = _read_wav_mono(ctx.path)
    except Exception as exc:
        return f"只支持 PCM WAV（{exc}）。可先用 ffmpeg 插件转 WAV。"
    if len(data) < rate // 4:
        return "音频太短，听不到 SSTV 头。"
    fft_size = max(128, min(2048, int(rate * 0.02)))
    hop = max(1, int(rate * 0.005))
    freqs = []
    for start in range(0, len(data) - fft_size, hop):
        segment = data[start : start + fft_size] * np.hanning(fft_size)
        spectrum = np.abs(np.fft.rfft(segment))
        peak = int(np.argmax(spectrum))
        freqs.append((start / rate, peak * rate / fft_size))
    def near(value, target, tolerance=80):
        return abs(value - target) <= tolerance
    leader = [time for time, freq in freqs if near(freq, 1900)]
    if not leader:
        return "没有检测到 1900 Hz 引导音，可能不是 SSTV 或音量太小。"
    # 从第一个 1900Hz 连续段开始找 VIS
    start_time = leader[0]
    window = [(time, freq) for time, freq in freqs if time >= start_time]
    bits = []
    state = "leader"
    bit_start = None
    for time, freq in window:
        if state == "leader" and near(freq, 1200, 60):
            state = "break"
            break
    if state != "break":
        return "检测到引导音，但没有找到 1200 Hz 间隔，无法读取 VIS。"
    # 从第二个 1900 之后第一个 1100/1300 段开始读 8 个 30ms 位
    bit_times = [
        time for time, freq in freqs
        if time >= start_time + 0.45 and (near(freq, 1100, 80) or near(freq, 1300, 80))
    ]
    if not bit_times:
        return "检测到引导音，但找不到 VIS 数据位（1100/1300 Hz）。"
    bit_start = bit_times[0]
    for bit in range(8):
        center = bit_start + bit * 0.03 + 0.01
        values = [freq for time, freq in freqs if center - 0.008 <= time <= center + 0.008]
        if not values:
            bits.append(None)
            continue
        average = sum(values) / len(values)
        if near(average, 1100, 80):
            bits.append(0)
        elif near(average, 1300, 80):
            bits.append(1)
        else:
            bits.append(None)
    if len(bits) < 8 or None in bits:
        return f"检测到引导音，但 VIS 位不完整: {bits}"
    code = sum(bit << index for index, bit in enumerate(bits[:7]))
    parity = sum(bits[:7]) % 2
    names = {
        0x08: "Robot 36", 0x0C: "Robot 72", 0x28: "Martin M2", 0x2C: "Martin M1",
        0x38: "Scottie S2", 0x3C: "Scottie S1", 0x4C: "Scottie DX",
        0x5F: "PD120", 0x63: "PD90", 0x60: "PD180",
    }
    return "\n".join(
        [
            f"[SSTV 头分析] {ctx.path}",
            f"采样率: {rate} Hz，声道: {channels}",
            f"VIS 码: 0x{code:02X}（{code}）",
            f"模式: {names.get(code, '未知，请查 VIS 表')}",
            f"奇偶校验: {'通过' if parity == bits[7] else '不匹配'}",
            "",
            "说明: 这里只识别模式；解码图片请把音频播放到 RX-SSTV（或虚拟声卡）。",
        ]
    )

# --------------------------------------------------------------------------- #
# 注册表
# --------------------------------------------------------------------------- #
OPS: dict[str, OpSpec] = {
    "filetype": OpSpec("文件识别与指纹", op_filetype, {}, "类型、尺寸、哈希、熵、容器概览"),
    "strings": OpSpec("可打印字符串", op_strings, {"min_len": 4, "max_count": 3000}, "无需 strings 命令", True),
    "magic": OpSpec("特征扫描（binwalk-lite）", op_magic, {}, "扫描内嵌文件特征并检查尾部附加数据", True),
    "flagscan": OpSpec("Flag / 线索扫描", op_flagscan, {}, "正则扫描 flag、Base64、长十六进制", True),
    "entropy": OpSpec("熵值分布", op_entropy, {"block": 4096}, "定位压缩/加密/附加数据区间", True),
    "hexdump": OpSpec("十六进制预览", op_hexdump, {"offset": 0, "length": 256}, "查看文件头/尾字节", True),
    "hash": OpSpec("哈希摘要", op_hash, {}, "MD5 / SHA1 / SHA256 / SHA512 / CRC32", True),
    "sqlite_browse": OpSpec("SQLite 数据库浏览", op_sqlite_browse, {"table": "", "limit": 20}, "查看表、列、行数与数据预览"),
    "office_dump": OpSpec("Office 文档提取", op_office_dump, {"extract": 0}, "DOCX/XLSX/PPTX 条目、正文与媒体"),
    "png_check": OpSpec("PNG 结构审计", op_png_check, {}, "数据块、CRC、文本块、尾部附加数据"),
    "image_convert": OpSpec("图片格式转换", op_image_convert, {"format": "png", "quality": 95, "frame": 0}, "PNG/JPEG/BMP/GIF/TIFF/WebP/ICO"),
    "image_bitplanes": OpSpec("位平面（全部 8 层）", op_image_bitplanes, {}, "一次生成 bit0-bit7"),
    "bitstream_search": OpSpec("位流搜索", op_bitstream_search, {"channels": "all", "planes": "01234567", "order": "both", "bitorder": "both", "max_hits": 20, "save": 1}, "通道/位平面/顺序/位序枚举，搜 flag/PNG/ZIP"),
    "png_lsb": OpSpec("PNG LSB 提取", op_png_lsb, {"mode": "auto", "plane": 0, "channel": "RGB", "max_bytes": 4096, "bitorder": "msb"}, "位平面/通道/位序扫描，图片结果直接预览"),
    "zip_check": OpSpec("ZIP 结构与伪加密检测", op_zip_check, {}, "定位伪加密 / 真加密条目"),
    "zip_fix": OpSpec("ZIP 伪加密修复", op_zip_fix, {}, "输出可直接解压的副本"),
    "xor_single": OpSpec("单字节 XOR 爆破", op_xor_single, {}, "Top 8 候选密钥", True),
    "xor_repeat": OpSpec("重复密钥 XOR", op_xor_repeat, {"max_key_len": 32}, "已知密钥或自动推断", True),
    "base_codec": OpSpec("Base / 编码转换", op_base_codec, {"mode": "decode", "chain": "auto"}, "base64/32/16/85, url, rot13", True),
    "caesar": OpSpec("凯撒 / ROT13", op_caesar, {}, "全移位评分 + ROT13 + Atbash", True),
    "text_transform": OpSpec("文本变换", op_text_transform, {"mode": "reverse"}, "倒序/行倒序/大小写/去空白/排序/去重", True),
    "rot47": OpSpec("ROT47", op_rot47, {}, "ASCII 33-126 的 ROT47", True),
    "morse": OpSpec("摩尔斯电码", op_morse, {"mode": "decode"}, "摩尔斯编码 / 解码", True),
    "a1z26": OpSpec("A1Z26", op_a1z26, {"mode": "decode"}, "数字与字母互换", True),
    "bacon": OpSpec("培根密码", op_bacon, {"mode": "decode"}, "A/B 五位一组（经典 24 字母）", True),
    "railfence": OpSpec("栅栏密码", op_railfence, {"mode": "decode", "rails": 3}, "按栏数编码 / 解码", True),
    "vigenere": OpSpec("维吉尼亚密码", op_vigenere, {"mode": "decode", "key": ""}, "需要字母密钥", True),
    "escape_decode": OpSpec("转义解码", op_escape_decode, {"mode": "mixed"}, "\\uXXXX / HTML / URL", True),
    "hash_id": OpSpec("哈希类型识别", op_hash_id, {}, "按长度/前缀猜 MD5/SHA/NTLM/bcrypt", True),
    "image_transform": OpSpec("图片镜像 / 翻转 / 反色", op_image_transform, {"mode": "mirror"}, "二维码倒置、镜像、旋转、反色", False),
    "image_channel": OpSpec("图片通道 / 位平面", op_image_channel, {"channel": "R", "plane": -1}, "导出 R/G/B/A 或某一位平面图", False),
    "file_carve": OpSpec("按偏移雕刻文件", op_file_carve, {"offset": 0, "length": 0}, "从指定偏移截取并保存", False),
    "image_jigsaw": OpSpec("图片拼图（gaps 风格）", op_image_jigsaw, {"grid": "3x3", "crop": 0, "beam": 120}, "自动尝试还原打乱的方形拼图", False),
    "png_crc_repair": OpSpec("PNG CRC / 宽高修复", op_png_crc_repair, {"mode": "both", "max_dim": 2048}, "重算 CRC，或按 CRC 反推被改坏的宽高"),
    "rsa_tool": OpSpec("RSA 工具", op_rsa, {}, "解析 n/e/c/p/q/d，小指数/Fermat/小因子", True),
    "affine": OpSpec("仿射密码", op_affine, {"mode": "decode", "a": 5, "b": 8}, "a,b 编解码或爆破", True),
    "checksec": OpSpec("checksec（ELF/PE）", op_checksec, {}, "PIE/NX/Canary/RELRO/ASLR 检查", False),
    "pe_info": OpSpec("PE 结构信息", op_pe_info, {}, "节表、熵、导入表、加壳提示", False),
    "jwt": OpSpec("JWT 解码 / 校验", op_jwt, {"secret": ""}, "解码 header/payload，可校验 HS256", True),
    "hash_crack": OpSpec("哈希短爆破", op_hash_crack, {"wordlist": "", "digits": 5}, "字典 + 数字，MD5/SHA1/SHA256/SHA512", True),
    "playfair": OpSpec("Playfair 密码", op_playfair, {"mode": "decode", "key": ""}, "5x5 方阵双字母替换", True),
    "columnar": OpSpec("列置换密码", op_columnar, {"mode": "decode", "key": ""}, "按字母密钥列置换", True),
    "audio_spectrum": OpSpec("音频频谱图", op_audio_spectrum, {"fft": 2048, "hop": 1024}, "PCM WAV -> PNG 频谱", False),
    "file_header": OpSpec("文件头补全 / 移除", op_file_header, {"mode": "prepend", "hex": "89504e470d0a1a0a", "count": 0}, "补 magic 或去掉文件头", False),
    "timestamp": OpSpec("时间戳转换", op_timestamp, {}, "Unix 秒/毫秒、FILETIME、日期字符串", True),
    "variant_cipher": OpSpec("维吉尼亚变种", op_variant_cipher, {"mode": "autokey", "direction": "decode", "key": ""}, "Autokey/Beaufort/Variant/Porta", True),
    "polybius": OpSpec("Polybius 方格", op_polybius, {"mode": "decode", "key": ""}, "5x5 坐标编码/解码", True),
    "bifid": OpSpec("Bifid 密码", op_bifid, {"mode": "decode", "key": ""}, "方格坐标分行/列重排", True),
    "hill": OpSpec("Hill 希尔密码", op_hill, {"mode": "decode", "key": "3,3,2,5"}, "2x2 / 3x3 矩阵模逆", True),
    "rc4": OpSpec("RC4", op_rc4, {"key": ""}, "对称流密码加解密", True),
    "basex": OpSpec("Base58/62/94", op_basex, {"kind": "base58", "mode": "decode"}, "非标准 Base 编码", True),
    "zerowidth": OpSpec("零宽字符隐写", op_zerowidth, {"mode": "decode"}, "\u200b/\u200c 编码与提取", True),
    "brainfuck": OpSpec("Brainfuck / Ook", op_brainfuck, {"mode": "bf"}, "BF 与 Ook 解释器", True),
    "weirdcodec": OpSpec("冷门编码（QP/UTF-7/EBCDIC…）", op_weirdcodec, {"mode": "qp_decode"}, "QP、Base64URL、UTF-7、Punycode、EBCDIC", True),
    "jpeg_check": OpSpec("JPEG 结构审计", op_jpeg_check, {}, "标记、Exif/COM、EOI 后附加数据", False),
    "jpeg_height": OpSpec("JPEG 高度检测/修复", op_jpeg_height, {"height": 0}, "按熵数据 MCU 反推高度并生成候选", False),
    "gif_frames": OpSpec("GIF 帧提取", op_gif_frames, {}, "拆帧、延时、注释", False),
    "bmp_info": OpSpec("BMP 信息", op_bmp_info, {}, "位深、调色板、像素偏移、尾部数据", False),
    "tiff_tags": OpSpec("TIFF 标签", op_tiff_tags, {}, "遍历 IFD 标签", False),
    "space_stego": OpSpec("空白字符隐写", op_space_stego, {"mode": "decode"}, "行尾空格/Tab 编码与提取", True),
    "carve_auto": OpSpec("自动雕刻内嵌文件", op_carve_auto, {"min_size": 64, "max_files": 10}, "按文件头批量导出", False),
    "png_deep": OpSpec("PNG 文本 / IDAT", op_png_deep, {}, "导出文本块与解压后的 IDAT", False),
    "qr_decode": OpSpec("二维码 / 条码解码", op_qr_decode, {}, "自动尝试镜像、翻转、旋转、反色", False),
    "open_cyberchef": OpSpec("打开 CyberChef", op_open_cyberchef, {"mode": "app"}, "本地/在线 CyberChef，Edge 应用窗口", False),
    "qr_encode": OpSpec("二维码生成", op_qr_encode, {"box": 10, "border": 4}, "文本生成 QR PNG", True),
    "audio_morse": OpSpec("音频摩尔斯解码", op_audio_morse, {"threshold": 0, "unit_ms": 0}, "WAV 键控音 -> 文本", False),
    "sstv_vis": OpSpec("SSTV 模式识别", op_sstv_vis, {}, "识别 VIS 头与模式，图片交给 RX-SSTV", False),
}


def invoke(
    op: str,
    path: str,
    outdir: str,
    params: dict | None = None,
    inputs: dict | None = None,
    data: bytes | None = None,
    label: str = "",
) -> str:
    if op not in OPS:
        raise ValueError(f"未知内置操作: {op}")
    spec = OPS[op]
    if data is not None and not spec.accepts_text:
        raise ValueError(f"内置操作 {op} 需要目标文件，不能只用文本输入")
    merged = dict(spec.defaults)
    merged.update(params or {})
    os.makedirs(outdir, exist_ok=True)
    ctx = BuiltinContext(
        path=path,
        outdir=outdir,
        params=merged,
        inputs=inputs or {},
        data=data,
        label=label,
    )
    return spec.func(ctx)

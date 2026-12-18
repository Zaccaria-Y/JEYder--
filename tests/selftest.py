"""无界面自检：生成测试样本，验证内置操作、插件配置与外部工具调度。

用法:
    python tests\\selftest.py          # 在临时目录生成样本并全量验证
    python tests\\selftest.py --keep   # 保留样本目录
"""

from __future__ import annotations

import argparse
import base64
import codecs
import hashlib
import hmac
import json
import json
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ctfbox.builtins import OPS, invoke, parse_inline_text  # noqa: E402
from ctfbox.model import PluginError, load_plugins  # noqa: E402
from ctfbox.report import Report  # noqa: E402
from ctfbox.resolve import resolve  # noqa: E402
from ctfbox.runner import build_argv, run_blocking, tokenize, to_wsl_path  # noqa: E402

PASSED = 0
FAILED = 0
SKIPPED = 0


def check(name: str, condition: bool, detail: str = "") -> None:
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print(f"  PASS  {name}")
    else:
        FAILED += 1
        print(f"  FAIL  {name}")
        if detail:
            for line in detail.splitlines()[:12]:
                print("        " + line)


def skip(name: str, reason: str) -> None:
    global SKIPPED
    SKIPPED += 1
    print(f"  SKIP  {name} ({reason})")


def make_jigsaw(path: Path):
    import random

    import numpy as np
    from PIL import Image

    random.seed(4)
    tile = 40
    axis = np.linspace(0, 1, tile)
    xx, yy = np.meshgrid(axis, axis)
    pieces = []
    for row in range(3):
        for col in range(3):
            data = np.stack(
                [
                    (np.sin(5 * (xx + col) + 1) * 0.5 + 0.5) * 255,
                    (np.cos(4 * (yy + row) + 2) * 0.5 + 0.5) * 255,
                    (np.sin(3 * (xx + yy + row + col)) * 0.5 + 0.5) * 255,
                ],
                axis=-1,
            ).astype(np.uint8)
            pieces.append(Image.fromarray(data))
    original = Image.new("RGB", (tile * 3, tile * 3))
    for index, piece in enumerate(pieces):
        row, col = divmod(index, 3)
        original.paste(piece, (col * tile, row * tile))
    order = list(range(9))
    random.shuffle(order)
    scrambled = Image.new("RGB", original.size)
    for position, index in enumerate(order):
        row, col = divmod(position, 3)
        scrambled.paste(pieces[index], (col * tile, row * tile))
    scrambled.save(path)
    return original


def make_pseudo_zip(path: Path) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("secret.txt", "flag{pseudo_zip}\n")
    data = bytearray(path.read_bytes())
    data[6] |= 1                     # 本地头 flag bit0
    central = data.rfind(b"PK\x01\x02")
    data[central + 8] |= 1           # 中央目录 flag bit0
    path.write_bytes(bytes(data))


def make_tail_png(path: Path) -> None:
    from PIL import Image

    Image.new("RGB", (16, 16), (30, 60, 90)).save(path, "PNG")
    with open(path, "ab") as fh:
        fh.write(b"\nSECRET{appended_after_iend}\n")


def make_lsb_png(path: Path) -> None:
    from PIL import Image

    payload = b"flag{lsb_ok}\n\x00"
    bits = "".join(f"{byte:08b}" for byte in payload)
    bits += "0" * (128 * 128 * 3 - len(bits))
    index = 0
    pixels = []
    for _ in range(128 * 128):
        channels = []
        for _ in range(3):
            bit = int(bits[index])
            index += 1
            channels.append(bit)
        pixels.append((channels[0], channels[1], channels[2]))
    img = Image.new("RGB", (128, 128))
    img.putdata(pixels)
    img.save(path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()

    work = Path(tempfile.mkdtemp(prefix="ctfbox_selftest_"))
    outdir = work / "output"
    outdir.mkdir()
    print(f"样本目录: {work}")

    # ---------------- 样本 ----------------
    plain = work / "plain.txt"
    plain.write_text("hello CTF\nflag{plain_text}\n", encoding="utf-8")

    xor_path = work / "xor.bin"
    xor_plain = b"flag{xor_single_ok} this is a readable sentence with enough letters"
    xor_path.write_bytes(bytes(b ^ 0x42 for b in xor_plain))

    b64_path = work / "b64.txt"
    b64_path.write_bytes(base64.b64encode(b"flag{base64_ok}"))

    rot_path = work / "rot.txt"
    rot_path.write_bytes(codecs.encode("flag{rot13}", "rot_13").encode())

    zip_path = work / "pseudo.zip"
    make_pseudo_zip(zip_path)

    normal_zip = work / "normal.zip"
    with zipfile.ZipFile(normal_zip, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("hello.txt", "hello zip\n")

    png_tail = work / "tail.png"
    make_tail_png(png_tail)

    png_lsb = work / "lsb.png"
    make_lsb_png(png_lsb)

    print("\n[1] 内置操作")
    text = invoke("filetype", str(png_tail), str(outdir))
    check("filetype 识别 PNG", "PNG 图片" in text, text)
    check("filetype 输出 SHA256", "SHA256" in text, text)

    text = invoke("filetype", str(zip_path), str(outdir))
    check("filetype 识别 ZIP", "ZIP" in text, text)

    text = invoke("strings", str(plain), str(outdir))
    check("strings 提取 flag", "flag{plain_text}" in text, text)

    text = invoke("magic", str(png_tail), str(outdir))
    check("magic 发现尾部附加数据", "附加数据" in text, text)
    check("magic 预览到 SECRET", "SECRET" in text, text)

    text = invoke("flagscan", str(plain), str(outdir))
    check("flagscan 命中 flag", "flag{plain_text}" in text, text)

    text = invoke("entropy", str(plain), str(outdir))
    check("entropy 输出块表", "熵值分布" in text and "0x00000000" in text, text)

    text = invoke("hexdump", str(plain), str(outdir), {"offset": 0, "length": 32})
    check("hexdump 正常输出", "68 65 6c 6c 6f" in text, text)

    text = invoke("hash", str(plain), str(outdir))
    check("hash 含 MD5/SHA256", "MD5" in text and "SHA256" in text, text)

    print("\n[2] 隐写 / 压缩包")
    text = invoke("png_check", str(png_tail), str(outdir))
    check("PNG 审计发现附加数据", "附加数据" in text and "SECRET" in text, text)

    text = invoke("png_check", str(plain), str(outdir))
    check("PNG 审计对非 PNG 优雅跳过", "不是 PNG" in text, text)

    from PIL import Image

    crc_src = work / "crc.png"
    Image.new("RGB", (64, 48), (10, 20, 30)).save(crc_src)
    crc_data = bytearray(crc_src.read_bytes())
    crc_data[20:24] = (24).to_bytes(4, "big")
    crc_broken = work / "crc_broken.png"
    crc_broken.write_bytes(bytes(crc_data))
    text = invoke("png_crc_repair", str(crc_broken), str(outdir), {},
                  {"mode": "both", "max_dim": "512"})
    crc_fixed = outdir / "crc_broken_crcfixed.png"
    ok_size = False
    if crc_fixed.exists():
        with Image.open(crc_fixed) as image:
            ok_size = image.size == (64, 48)
    check("PNG CRC 反推宽高", crc_fixed.exists() and ok_size, text)

    import numpy as np
    bit_arr = np.zeros((64, 64, 3), dtype=np.uint8)
    bit_message = b"flag{bitstream}"
    bit_values = []
    for byte in bit_message:
        bit_values.extend((byte >> bit) & 1 for bit in range(7, -1, -1))
    for index, bit in enumerate(bit_values):
        y, x = divmod(index, 64)
        bit_arr[y, x, 0] = (bit_arr[y, x, 0] & 0xFE) | bit
    bit_file = work / "bitstream.png"
    Image.fromarray(bit_arr, "RGB").save(bit_file)
    text = invoke("bitstream_search", str(bit_file), str(outdir), {},
                  {"channels": "R", "planes": "0", "order": "row", "bitorder": "msb", "save": "0"})
    check("位流搜索命中", "flag" in text and "R bit0 row msb" in text, text)

    prefixed = work / "prefixed.png"
    prefixed.write_bytes(b"\x02\x00" + crc_broken.read_bytes())
    text = invoke("png_crc_repair", str(prefixed), str(outdir), {}, {"embedded": "1"})
    embedded_fixed = outdir / "prefixed_crcfixed.png"
    ok_embedded = False
    if embedded_fixed.exists():
        with Image.open(embedded_fixed) as image:
            ok_embedded = image.size == (64, 48)
    check("内嵌 PNG 宽高修复", ok_embedded, text)

    trail = work / "trail.png"
    trail.write_bytes(crc_src.read_bytes() + b"TRAILING")
    text = invoke("png_crc_repair", str(trail), str(outdir), {}, {"trim_tail": "1"})
    trimmed = outdir / "trail_crcfixed.png"
    check("PNG 尾部截断", trimmed.exists() and trimmed.stat().st_size == crc_src.stat().st_size, text)

    bit_source = work / "bits.png"
    Image.new("L", (12, 10), 170).save(bit_source)
    text = invoke("image_bitplanes", str(bit_source), str(outdir), {}, {})
    bit_files = list(outdir.glob("bits_bit*.png"))
    check("位平面全部 8 层", len(bit_files) == 8, text)

    text = invoke("png_lsb", str(png_lsb), str(outdir), {"mode": "auto", "max_bytes": 4096})
    check("LSB 自动提取命中", "flag{lsb_ok}" in text, text)

    text = invoke("zip_check", str(zip_path), str(outdir))
    check("ZIP 检测识别伪加密", "伪加密" in text, text)

    text = invoke("zip_fix", str(zip_path), str(outdir))
    fixed = outdir / "pseudo_fixed.zip"
    check("ZIP 修复生成文件", fixed.exists(), text)
    if fixed.exists():
        with zipfile.ZipFile(fixed) as zf:
            content = zf.read("secret.txt").decode()
        check("ZIP 修复后可读", "flag{pseudo_zip}" in content, content)

    text = invoke("zip_check", str(normal_zip), str(outdir))
    check("正常 ZIP 无误报伪加密", "未发现伪加密" in text, text)

    print("\n[3] 编码 / 密码")
    text = invoke("xor_single", str(xor_path), str(outdir))
    check("单字节 XOR 命中", "flag{xor_single_ok}" in text, text)

    text = invoke("xor_repeat", str(xor_path), str(outdir), {}, {"key": "0x42"})
    check("重复密钥 XOR 直接解码", "flag{xor_single_ok}" in text, text)

    text = invoke("base_codec", str(b64_path), str(outdir))
    check("Base 自动解码", "flag{base64_ok}" in text, text)

    text = invoke("base_codec", str(plain), str(outdir), {}, {"mode": "encode", "chain": "base64"})
    check("Base 编码输出", "aGVsbG8gQ1RG" in text, text)

    text = invoke("caesar", str(rot_path), str(outdir))
    check("ROT13 命中", "flag{rot13}" in text, text)

    text = invoke("text_transform", "", str(outdir), {}, {"mode": "reverse"}, data=b"flag{abc}")
    check("文本倒序", "}cba{galf" in text, text)

    text = invoke("rot47", "", str(outdir), {}, {}, data=b"flag{rot47}")
    check("ROT47 可逆", "7=28LC@EcfN" in text, text)

    text = invoke("morse", "", str(outdir), {}, {"mode": "decode"},
                  data=b".... . .-.. .-.. --- / .-- --- .-. .-.. -..")
    check("摩尔斯解码", "HELLO WORLD" in text, text)

    text = invoke("a1z26", "", str(outdir), {}, {"mode": "decode"}, data=b"6 12 1 7")
    check("A1Z26 解码", "FLAG" in text, text)

    text = invoke("bacon", "", str(outdir), {}, {"mode": "encode"}, data=b"FLAG")
    check("培根编码", len(text.split()) > 0, text)

    text = invoke("railfence", "", str(outdir), {}, {"mode": "encode", "rails": "3"}, data=b"WEAREDISCOVERED")
    check("栅栏编码", "WECRERDSOEEAIVD" in text, text)

    text = invoke("railfence", "", str(outdir), {}, {"mode": "decode", "rails": "3"}, data=b"WECRERDSOEEAIVD")
    check("栅栏解码", "WEAREDISCOVERED" in text, text)

    text = invoke("vigenere", "", str(outdir), {}, {"mode": "encode", "key": "LEMON"}, data=b"ATTACKATDAWN")
    check("维吉尼亚编码", "LXFOPVEFRNHR" in text, text)

    text = invoke("escape_decode", "", str(outdir), {}, {"mode": "mixed"},
                  data=br"\u4f60\u597d &#65; %42")
    check("转义解码", "你好 A B" in text, text)

    text = invoke("hash_id", "", str(outdir), {}, {}, data=b"d41d8cd98f00b204e9800998ecf8427e")
    check("哈希识别", "MD5" in text, text)

    text = invoke("rsa_tool", "", str(outdir), {}, {},
                  data=b"n=3233\ne=17\nc=2790")
    check("RSA 小因子解密", "明文: A" in text, text)

    text = invoke("affine", "", str(outdir), {}, {"mode": "encode", "a": "5", "b": "8"}, data=b"AFFINE")
    check("仿射密码编码", "IHHWVC" in text, text)
    text = invoke("affine", "", str(outdir), {}, {"mode": "decode", "a": "5", "b": "8"}, data=b"IHHWVC")
    check("仿射密码解码", "AFFINE" in text, text)

    text = invoke("checksec", sys.executable, str(outdir))
    check("checksec 可用", ("ASLR" in text) or ("PIE" in text), text)

    if sys.platform == "win32":
        text = invoke("pe_info", sys.executable, str(outdir))
        check("PE 结构信息", "节数量" in text and "导入 DLL" in text, text)

    def b64url(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()

    header = b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = b64url(json.dumps({"sub": "1", "exp": 1700000000}).encode())
    signature = b64url(hmac.new(b"secret", f"{header}.{payload}".encode(), hashlib.sha256).digest())
    text = invoke("jwt", "", str(outdir), {}, {"secret": "secret"},
                  data=f"{header}.{payload}.{signature}".encode())
    check("JWT 解码与校验", "签名校验: 通过" in text and "2023-11-14" in text, text)

    text = invoke("hash_crack", "", str(outdir), {}, {"digits": "0"},
                  data=hashlib.md5(b"admin").hexdigest().encode())
    check("哈希短爆破", "admin" in text, text)

    text = invoke("playfair", "", str(outdir), {}, {"mode": "encode", "key": "MONARCHY"},
                  data=b"HIDETHEGOLD")
    cipher = text.strip().splitlines()[-1]
    text = invoke("playfair", "", str(outdir), {}, {"mode": "decode", "key": "MONARCHY"},
                  data=cipher.encode())
    check("Playfair 往返", "HIDETHEGOLD" in text, text)

    text = invoke("columnar", "", str(outdir), {}, {"mode": "encode", "key": "ZEBRAS"},
                  data=b"ATTACKATDAWN")
    cipher = text.strip().splitlines()[-1]
    text = invoke("columnar", "", str(outdir), {}, {"mode": "decode", "key": "ZEBRAS"},
                  data=cipher.encode())
    check("列置换往返", "ATTACKATDAWN" in text, text)

    import wave
    import numpy as np

    wav_path = work / "tone.wav"
    rate = 8000
    samples = (np.sin(2 * np.pi * 440 * np.arange(rate) / rate) * 12000).astype(np.int16)
    with wave.open(str(wav_path), "wb") as handle:
        handle.setnchannels(1)
        handle.setsampwidth(2)
        handle.setframerate(rate)
        handle.writeframes(samples.tobytes())
    text = invoke("audio_spectrum", str(wav_path), str(outdir), {}, {"fft": "512", "hop": "256"})
    check("音频频谱输出", (outdir / "tone_spectrum.png").exists(), text)

    text = invoke("file_header", str(plain), str(outdir), {}, {"mode": "prepend", "hex": "89504e470d0a1a0a"})
    fixed_header = outdir / "plain_fixed.txt"
    check("文件头补全", fixed_header.exists() and fixed_header.read_bytes().startswith(b"\x89PNG"), text)

    text = invoke("timestamp", "", str(outdir), {}, {}, data=b"1700000000")
    check("时间戳转换", "2023-11-14" in text, text)

    text = invoke("variant_cipher", "", str(outdir), {},
                  {"mode": "autokey", "direction": "encode", "key": "QUEENLY"},
                  data=b"ATTACKATDAWN")
    check("Autokey 已知向量", "QNXEPVYTWTWP" in text, text)
    text = invoke("variant_cipher", "", str(outdir), {},
                  {"mode": "porta", "direction": "decode", "key": "FORTIFICATION"},
                  data=b"SYNNJSCVRNRLAHUTU")
    check("Porta 解码", "DEFENDTHEEASTWALL" in text, text)

    text = invoke("polybius", "", str(outdir), {}, {"mode": "encode", "key": ""}, data=b"HELLO")
    check("Polybius 编码", "23 15 31 31 34" in text, text)

    text = invoke("bifid", "", str(outdir), {}, {"mode": "encode", "key": "FORTIFICATION"},
                  data=b"DEFENDTHEEASTWALL")
    cipher = text.strip().splitlines()[-1]
    text = invoke("bifid", "", str(outdir), {}, {"mode": "decode", "key": "FORTIFICATION"},
                  data=cipher.encode())
    check("Bifid 往返", "DEFENDTHEEASTWALL" in text, text)

    text = invoke("hill", "", str(outdir), {}, {"mode": "encode", "key": "3,3,2,5"}, data=b"HELP")
    check("Hill 编码", "HIAT" in text, text)
    text = invoke("hill", "", str(outdir), {}, {"mode": "decode", "key": "3,3,2,5"}, data=b"HIAT")
    check("Hill 解码", "HELP" in text, text)

    text = invoke("rc4", "", str(outdir), {}, {"key": "Key"}, data=b"Plaintext")
    check("RC4 已知向量", "bbf316e8d940af0ad3" in text.lower(), text)

    text = invoke("basex", "", str(outdir), {}, {"kind": "base58", "mode": "encode"}, data=b"hello world")
    check("Base58 编码", "StV1DL6CwTryKyV" in text, text)
    text = invoke("basex", "", str(outdir), {}, {"kind": "base58", "mode": "decode"}, data=b"StV1DL6CwTryKyV")
    check("Base58 解码", "hello world" in text, text)

    text = invoke("zerowidth", "", str(outdir), {}, {"mode": "encode"}, data=b"flag{zero}")
    hidden = next((line for line in text.splitlines() if "\u200b" in line or "\u200c" in line), "")
    text = invoke("zerowidth", "", str(outdir), {}, {"mode": "decode"}, data=hidden.encode("utf-8"))
    check("零宽字符往返", "flag{zero}" in text, text)

    text = invoke("brainfuck", "", str(outdir), {}, {"mode": "bf"}, data=b"++++++++[>++++++++<-]>+.")
    check("Brainfuck 执行", "A" in text, text)

    text = invoke("weirdcodec", "", str(outdir), {}, {"mode": "qp_decode"}, data=b"hello=20world")
    check("Quoted-Printable 解码", "hello world" in text, text)

    text = invoke("image_transform", str(png_tail), str(outdir), {}, {"mode": "mirror"})
    check("图片镜像输出", (outdir / "tail_mirror.png").exists(), text)

    text = invoke("image_channel", str(png_lsb), str(outdir), {}, {"channel": "R", "plane": "0"})
    check("图片位平面输出", (outdir / "lsb_r_p0.png").exists(), text)

    from PIL import Image, ImageChops, ImageOps, PngImagePlugin

    jigsaw_src = work / "jigsaw.png"
    original_jigsaw = make_jigsaw(jigsaw_src)
    text = invoke("image_jigsaw", str(jigsaw_src), str(outdir), {},
                  {"grid": "3x3", "crop": "0", "beam": "300"})
    solved_path = outdir / "jigsaw_solved_3x3.png"
    same = False
    if solved_path.exists():
        with Image.open(solved_path) as solved:
            same = ImageChops.difference(original_jigsaw, solved.convert("RGB")).getbbox() is None
    check("图片拼图还原", same, text)

    jpeg_file = work / "sample.jpg"
    Image.new("RGB", (32, 24), (80, 100, 120)).save(jpeg_file, "JPEG")
    with open(jpeg_file, "ab") as handle:
        handle.write(b"TAILDATA")
    text = invoke("jpeg_check", str(jpeg_file), str(outdir))
    check("JPEG 结构与尾部", "EOI 之后" in text and "TAILDATA" in text, text)

    height_src = work / "height.jpg"
    Image.new("RGB", (64, 48), (50, 120, 200)).save(height_src, "JPEG", quality=90)
    height_data = bytearray(height_src.read_bytes())
    sof_index = height_data.find(b"\xff\xc0")
    height_data[sof_index + 5 : sof_index + 7] = (24).to_bytes(2, "big")
    height_broken = work / "height_broken.jpg"
    height_broken.write_bytes(bytes(height_data))
    text = invoke("jpeg_height", str(height_broken), str(outdir), {}, {"height": "0"})
    check(
        "JPEG 高度反推",
        (outdir / "height_broken_h48.jpg").exists()
        and "33 .. 48" in text
        and "h=48" in text,
        text,
    )

    convert_src = work / "convert.jpg"
    Image.new("RGB", (21, 13), (12, 34, 56)).save(convert_src, "JPEG")
    text = invoke("image_convert", str(convert_src), str(outdir), {}, {"format": "png", "quality": "95"})
    converted = outdir / "convert_converted.png"
    ok_convert = converted.exists()
    if ok_convert:
        with Image.open(converted) as converted_image:
            ok_convert = converted_image.size == (21, 13)
    check("图片格式转换", ok_convert and "输出:" in text, text)

    import io
    poly_png = io.BytesIO()
    Image.new("RGB", (9, 7), (1, 2, 3)).save(poly_png, "PNG")
    polyglot = work / "polyglot.png"
    polyglot.write_bytes(b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01" + poly_png.getvalue() + b"PK\x05\x06")
    text = invoke("image_convert", str(polyglot), str(outdir), {}, {"format": "png"})
    poly_out = outdir / "polyglot_converted.png"
    ok_poly = poly_out.exists() and "偏移" in text
    if ok_poly:
        with Image.open(poly_out) as poly_image:
            ok_poly = poly_image.size == (9, 7)
    check("内嵌 PNG 转换", ok_poly, text)

    gif_frames = []
    for index in range(2):
        frame = Image.new("RGB", (12, 12), (index * 100, 50, 200))
        frame.putpixel((index, index), (255, 255, 255))
        gif_frames.append(frame)
    gif_file = work / "sample.gif"
    gif_frames[0].save(gif_file, save_all=True, append_images=gif_frames[1:], duration=[100, 200])
    text = invoke("gif_frames", str(gif_file), str(outdir))
    check("GIF 拆帧", "帧数: 2" in text and (outdir / "sample_frame001.png").exists(), text)

    bmp_file = work / "sample.bmp"
    Image.new("RGB", (16, 8), (1, 2, 3)).save(bmp_file, "BMP")
    text = invoke("bmp_info", str(bmp_file), str(outdir))
    check("BMP 信息", "位深: 24 bit" in text, text)

    tiff_file = work / "sample.tif"
    Image.new("RGB", (8, 8), (9, 8, 7)).save(tiff_file, "TIFF", dpi=(72, 72))
    text = invoke("tiff_tags", str(tiff_file), str(outdir))
    check("TIFF 标签", "ImageWidth" in text and "XResolution" in text, text)

    text = invoke("space_stego", "", str(outdir), {}, {"mode": "encode"}, data=b"flag{space}")
    hidden = text.split("\n\n")[1]
    text = invoke("space_stego", "", str(outdir), {}, {"mode": "decode"}, data=hidden.encode("utf-8"))
    check("空白字符隐写", "flag{space}" in text, text)

    inner_png = work / "inner.png"
    Image.new("RGB", (10, 10), (5, 6, 7)).save(inner_png)
    blob = work / "blob.bin"
    blob.write_bytes(b"junk" + inner_png.read_bytes() + b"TAIL")
    text = invoke("carve_auto", str(blob), str(outdir), {}, {"min_size": "32", "max_files": "5"})
    carved = list(outdir.glob("blob_carve*.png"))
    check("自动雕刻", bool(carved) and carved[0].read_bytes().startswith(b"\x89PNG"), text)

    deep_file = work / "deep.png"
    png_info = PngImagePlugin.PngInfo()
    png_info.add_text("Comment", "hidden-text")
    Image.new("RGB", (8, 8), (1, 1, 1)).save(deep_file, pnginfo=png_info)
    text = invoke("png_deep", str(deep_file), str(outdir))
    check("PNG 文本/IDAT", (outdir / "deep_text1.txt").exists() and (outdir / "deep_idat.bin").exists(), text)

    text = invoke("qr_encode", "", str(outdir), {}, {"box": "8", "border": "4"}, data=b"flag{qr_vendor}")
    qr_files = sorted(outdir.glob("qr_*.png"), key=lambda item: item.stat().st_mtime)
    ok_qr = False
    if qr_files:
        text = invoke("qr_decode", str(qr_files[-1]), str(outdir))
        ok_qr = "flag{qr_vendor}" in text
        mirrored = outdir / "qr_mirror.png"
        with Image.open(qr_files[-1]) as image:
            ImageOps.mirror(image).save(mirrored)
        text = invoke("qr_decode", str(mirrored), str(outdir))
        ok_qr = ok_qr and "flag{qr_vendor}" in text
    check("二维码生成/解码/镜像", ok_qr, text)

    morse_rate = 8000
    dot, dash_gap = 0.08, 0.24
    def morse_tone(freq, seconds):
        return (np.sin(2 * np.pi * freq * np.arange(int(morse_rate * seconds)) / morse_rate) * 0.5 * 32767).astype(np.int16)
    def morse_silence(seconds):
        return np.zeros(int(morse_rate * seconds), dtype=np.int16)
    parts = [morse_silence(0.2)]
    for letter_index, letter in enumerate(["...", "---", "..."]):
        for symbol_index, symbol in enumerate(letter):
            parts.append(morse_tone(700, dot if symbol == "." else dash_gap))
            parts.append(morse_silence(dot if symbol_index < len(letter) - 1 else dash_gap))
    parts.append(morse_silence(0.3))
    morse_wav = work / "morse.wav"
    with wave.open(str(morse_wav), "wb") as handle:
        handle.setnchannels(1); handle.setsampwidth(2); handle.setframerate(morse_rate)
        handle.writeframes(np.concatenate(parts).tobytes())
    text = invoke("audio_morse", str(morse_wav), str(outdir))
    check("音频摩尔斯解码", "文本: SOS" in text, text)

    vis_bits = [(0x2C >> bit) & 1 for bit in range(7)]
    vis_bits.append(sum(vis_bits) % 2)
    vis_parts = [morse_silence(0.1), morse_tone(1900, 0.3), morse_tone(1200, 0.01), morse_tone(1900, 0.3)]
    for bit in vis_bits:
        vis_parts.append(morse_tone(1300 if bit else 1100, 0.03))
    vis_parts += [morse_tone(1200, 0.03), morse_silence(0.1)]
    vis_wav = work / "vis.wav"
    with wave.open(str(vis_wav), "wb") as handle:
        handle.setnchannels(1); handle.setsampwidth(2); handle.setframerate(morse_rate)
        handle.writeframes(np.concatenate(vis_parts).tobytes())
    text = invoke("sstv_vis", str(vis_wav), str(outdir))
    check("SSTV VIS 识别", "Martin M1" in text and "校验: 通过" in text, text)

    carve_src = work / "normal.zip"
    text = invoke("file_carve", str(carve_src), str(outdir), {}, {"offset": "0", "length": "16"})
    carved = outdir / "normal_carved.bin"
    check("按偏移雕刻", carved.exists() and carved.stat().st_size == 16, text)

    text = invoke("base_codec", "", str(outdir), data=base64.b64encode(b"flag{inline_text}"))
    check("内联文本 Base 解码（无文件）", "flag{inline_text}" in text, text)

    text = invoke("hash", "", str(outdir), data=b"abc")
    check("内联文本哈希", "900150983cd24fb0d6963f7d28e17f72" in text, text)

    check("0x 前缀转字节", parse_inline_text("0x666c6167") == b"flag")
    check("hex: 前缀转字节", parse_inline_text("hex: 666c6167") == b"flag")
    check("\\x 转义转字节", parse_inline_text(r"\x66\x6c\x61\x67") == b"flag")
    check("普通文本按 UTF-8", parse_inline_text("flag{中文}") == "flag{中文}".encode("utf-8"))

    print("\n[4] 插件配置")
    ps = load_plugins(ROOT / "plugins.json")
    check("插件数量", len(ps.plugins) >= 30, str(len(ps.plugins)))
    check("预设数量", len(ps.presets) >= 3, str(len(ps.presets)))
    ids = [p.id for p in ps.plugins]
    check("id 无重复", len(ids) == len(set(ids)))
    check("内置 op 全部存在", all(p.op in OPS for p in ps.plugins if p.type == "internal"))
    provider_plugin = ps.by_id("ext_lovelypic_scan")
    check(
        "provider 继承",
        bool(ps.providers)
        and provider_plugin is not None
        and provider_plugin.provider == "lovelypic-cli"
        and bool(provider_plugin.candidates),
    )
    for warning in ps.warnings:
        print("  配置警告: " + warning)

    plugin = ps.by_id("ext_7zlist")
    assert plugin is not None
    argv = build_argv(plugin, file_path=str(work / "a b.zip"), outdir=str(outdir), project_dir=str(ROOT))
    check("含空格路径保持为单个参数", len(argv) == 4 and argv[1] == "l" and "a b.zip" in argv[-1], " | ".join(argv))
    check("占位符完整替换", argv[-1].endswith("a b.zip"), argv[-1])
    check("引号解析", tokenize('a "b c" d') == ["a", "b c", "d"])
    check("WSL 路径转换", to_wsl_path(r"D:\CoT\a b.png") == "/mnt/d/CoT/a b.png")
    check("输出目录跟随输入", ps.output_for(str(ROOT / "samples" / "demo_tail.png")) == str(ROOT / "samples"))

    print("\n[5] 外部工具调度")
    for plugin_id, filename, needle in (
        ("ext_7zlist", normal_zip, "hello.txt"),
        ("ext_strings", plain, "flag{plain_text}"),
        ("ext_capinfos", None, ""),
    ):
        if plugin_id == "ext_capinfos":
            continue
        plugin = ps.by_id(plugin_id)
        resolution = resolve(plugin, ps.tool_paths, ps.project_dir, ps.extra_paths)
        if resolution.status != "ready":
            skip(plugin_id, resolution.detail)
            continue
        argv = build_argv(
            plugin,
            file_path=str(filename),
            outdir=str(outdir),
            project_dir=ps.project_dir,
            inputs={},
        )
        argv[0] = resolution.path
        result = run_blocking(argv, cwd=str(outdir), timeout=60)
        check(f"{plugin_id} 退出码 0", result.returncode == 0, result.output[-800:])
        if needle:
            check(f"{plugin_id} 输出包含 {needle}", needle in result.output, result.output[-800:])

    print("\n[6] 报告")
    report_path = outdir / "report.txt"
    report = Report(str(report_path))
    report.append(
        title="自检",
        file_path=str(plain),
        argv=["fake", "arg"],
        returncode=0,
        duration=0.01,
        output="line1\nline2",
    )
    report_text = report_path.read_text(encoding="utf-8")
    check("报告写入标题", "自检" in report_text, report_text)
    check("报告写入输出", "line2" in report_text, report_text)

    print()
    print(f"结果: {PASSED} 通过, {FAILED} 失败, {SKIPPED} 跳过")
    if args.keep:
        print(f"样本保留在: {work}")
    else:
        shutil.rmtree(work, ignore_errors=True)
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

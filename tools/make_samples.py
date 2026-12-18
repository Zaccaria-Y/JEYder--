"""生成演示样本，方便第一次打开工具箱时直接试手。"""

from __future__ import annotations

import base64
import codecs
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"


def pseudo_zip(path: Path) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("flag.txt", "flag{pseudo_zip_demo}\n")
    data = bytearray(path.read_bytes())
    data[6] |= 1
    central = data.rfind(b"PK\x01\x02")
    data[central + 8] |= 1
    path.write_bytes(bytes(data))


def tail_png(path: Path) -> None:
    from PIL import Image

    Image.new("RGB", (64, 64), (40, 90, 140)).save(path, "PNG")
    with open(path, "ab") as fh:
        fh.write(b"\nflag{appended_after_iend}\n")


def lsb_png(path: Path) -> None:
    from PIL import Image

    payload = b"flag{lsb_demo}\n\x00"
    bits = "".join(f"{byte:08b}" for byte in payload)
    total = 128 * 128 * 3
    bits += "0" * (total - len(bits))
    pixels = []
    index = 0
    for _ in range(128 * 128):
        values = []
        for _ in range(3):
            values.append(int(bits[index]))
            index += 1
        pixels.append(tuple(values))
    img = Image.new("RGB", (128, 128))
    img.putdata(pixels)
    img.save(path)


def main() -> None:
    SAMPLES.mkdir(parents=True, exist_ok=True)
    pseudo_zip(SAMPLES / "demo_pseudo.zip")
    tail_png(SAMPLES / "demo_tail.png")
    lsb_png(SAMPLES / "demo_lsb.png")
    (SAMPLES / "demo_base64.txt").write_bytes(base64.b64encode(b"flag{base64_demo}"))
    (SAMPLES / "demo_rot13.txt").write_bytes(codecs.encode("flag{rot13_demo}", "rot_13").encode())
    (SAMPLES / "demo_xor.bin").write_bytes(bytes(b ^ 0x5A for b in b"flag{xor_demo} readable english text"))
    print(f"已生成演示样本: {SAMPLES}")


if __name__ == "__main__":
    main()

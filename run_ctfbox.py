"""PyInstaller 入口：冻结后异常写入 output/launch.log 并弹窗。"""

from __future__ import annotations

import os
import sys
import traceback
from pathlib import Path


def _app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def _dist_check() -> int:
    """分发包自检：插件加载 + QR 生成/解码 + 图像库。"""
    import tempfile

    lines = []
    ok = True
    try:
        from ctfbox.model import load_plugins
        from ctfbox.paths import app_dir

        root = app_dir()
        ps = load_plugins(root / "plugins.json")
        lines.append(f"plugins={len(ps.plugins)}")
    except Exception as exc:
        ok = False
        lines.append(f"plugins FAIL: {exc}")
        root = _app_dir()
    try:
        import numpy
        import PIL

        lines.append(f"PIL={PIL.__version__} numpy={numpy.__version__}")
    except Exception as exc:
        ok = False
        lines.append(f"PIL/numpy FAIL: {exc}")
    try:
        import qrcode
        import zxingcpp
        from PIL import Image
        from pyzbar import pyzbar

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "qr.png"
            qrcode.make("flag{dist_check}").save(path)
            image = Image.open(path)
            zxing_text = zxingcpp.read_barcodes(image)[0].text
            pyzbar_text = pyzbar.decode(image)[0].data.decode()
            lines.append(f"zxing={zxing_text} pyzbar={pyzbar_text}")
            ok = ok and zxing_text == "flag{dist_check}" and pyzbar_text == "flag{dist_check}"
    except Exception as exc:
        ok = False
        lines.append(f"QR FAIL: {exc}")
    output = Path(root) / "output"
    try:
        output.mkdir(parents=True, exist_ok=True)
        (output / "dist-check.txt").write_text("\n".join(lines) + f"\nOK={ok}\n", encoding="utf-8")
    except Exception:
        pass
    return 0 if ok else 1


def main() -> int:
    if "--dist-check" in sys.argv:
        return _dist_check()
    try:
        from ctfbox.__main__ import main as cli

        return cli()
    except SystemExit:
        raise
    except Exception:
        root = _app_dir()
        log_dir = root / "output"
        try:
            log_dir.mkdir(parents=True, exist_ok=True)
            (log_dir / "launch.log").write_text(traceback.format_exc(), encoding="utf-8")
        except Exception:
            pass
        try:
            import tkinter as tk
            from tkinter import messagebox

            window = tk.Tk()
            window.withdraw()
            messagebox.showerror(
                "Ylenia CTF ToolsBox启动失败",
                "启动失败，详细信息已写入：\n" + str(log_dir / "launch.log"),
            )
            window.destroy()
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

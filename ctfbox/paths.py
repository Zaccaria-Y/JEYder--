"""运行路径：源码运行与 PyInstaller 冻结后共用。"""

from __future__ import annotations

import sys
from pathlib import Path


def app_dir() -> Path:
    """可写的程序根目录：exe 所在目录，或源码项目根目录。"""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def bundle_dir() -> Path:
    """只读资源目录：PyInstaller 的 _MEIPASS，源码下等于项目根目录。"""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", app_dir()))
    return Path(__file__).resolve().parent.parent

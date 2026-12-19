"""Ylenia CTF ToolsBox：插件驱动的杂项 / 隐写 / 取证调度外壳。"""

from __future__ import annotations

import os
import sys

__version__ = "0.2.2"

# 可选依赖（pyzbar / qrcode / zxing-cpp）放在项目内的 vendor 目录
_VENDOR_CANDIDATES = [
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vendor"),
    os.path.join(str(getattr(sys, "_MEIPASS", "")), "vendor"),
    os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "vendor"),
]
for _VENDOR in _VENDOR_CANDIDATES:
    if _VENDOR and os.path.isdir(_VENDOR) and _VENDOR not in sys.path:
        sys.path.insert(0, _VENDOR)
        break

__all__ = ["__version__"]

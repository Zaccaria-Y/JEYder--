"""Ylenia CTF ToolsBox一键启动器。

职责只有三件事：
1. 把工作目录切到项目根目录，保证 plugins.json / output 定位正确；
2. 检查 Python 版本、tkinter、插件配置是否就绪；
3. 启动 GUI；失败时写日志并弹出可读的错误框（pythonw 下也有提示）。

命令行参数会原样传给 ctfbox（例如 --list / --check / --run），方便排查。
"""

from __future__ import annotations

import os
import sys
import traceback
from datetime import datetime

ROOT = os.path.dirname(os.path.abspath(__file__))
LOG_PATH = os.path.join(ROOT, "output", "launch.log")
MIN_PYTHON = (3, 9)


def write_log(text: str) -> None:
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(f"\n[{datetime.now():%Y-%m-%d %H:%M:%S}] python={sys.executable}\n")
            fh.write(text.rstrip() + "\n")
    except Exception:
        pass


def show_error(title: str, message: str) -> None:
    """优先用 tkinter 弹窗；tkinter 不可用时退回 Win32 MessageBox。"""
    try:
        import tkinter as tk
        from tkinter import messagebox

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        messagebox.showerror(title, message)
        root.destroy()
        return
    except Exception:
        pass
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(0, message, title, 0x10)
    except Exception:
        pass


def fail(title: str, message: str) -> int:
    write_log(f"{title}\n{message}")
    show_error(title, message)
    return 1


def main() -> int:
    try:
        os.chdir(ROOT)
    except Exception:
        pass
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)

    if sys.version_info < MIN_PYTHON:
        return fail(
            "Python 版本过低",
            f"当前 Python {sys.version.split()[0]}，需要 "
            f"{MIN_PYTHON[0]}.{MIN_PYTHON[1]} 或更高版本。\n\n"
            f"解释器: {sys.executable}",
        )

    try:
        import tkinter  # noqa: F401
    except Exception as exc:
        return fail(
            "缺少 tkinter",
            "当前 Python 没有可用的 tkinter，无法显示界面。\n\n"
            f"解释器: {sys.executable}\n错误: {exc}\n\n"
            "Windows 请重新运行 Python 安装程序并勾选 tcl/tk。",
        )

    config = os.path.join(ROOT, "plugins.json")
    if not os.path.isfile(config):
        return fail("缺少插件配置", f"找不到:\n{config}\n\n请确认启动器与 plugins.json 在同一目录。")

    try:
        from ctfbox.__main__ import main as cli_main

        return int(cli_main(sys.argv[1:]) or 0)
    except SystemExit as exc:
        return int(exc.code or 0)
    except Exception:
        detail = traceback.format_exc()
        write_log(detail)
        tail = detail[-1200:]
        return fail(
            "Ylenia CTF ToolsBox启动失败",
            "启动过程中出现异常：\n\n"
            f"{tail}\n\n"
            f"完整日志: {LOG_PATH}",
        )


if __name__ == "__main__":
    raise SystemExit(main())

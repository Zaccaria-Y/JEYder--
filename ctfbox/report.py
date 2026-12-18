"""输出目录与报告管理。"""

from __future__ import annotations

import os
import re
from datetime import datetime
from pathlib import Path


def ensure_dir(path: str | os.PathLike) -> str:
    """创建目录（含父目录）并返回绝对路径。"""
    p = Path(path).expanduser().resolve()
    p.mkdir(parents=True, exist_ok=True)
    return str(p)


def timestamp(fmt: str = "%Y-%m-%d %H:%M:%S") -> str:
    return datetime.now().strftime(fmt)


def safe_name(name: str) -> str:
    """把任意字符串变成可用作文件名的片段。"""
    cleaned = re.sub(r'[\\/:*?"<>|\s]+', "_", name).strip("._")
    return cleaned[:80] or "report"


class Report:
    """把每次执行追加进同一个文本报告。"""

    def __init__(self, path: str, max_output_bytes: int = 256 * 1024) -> None:
        self.path = path
        self.max_output_bytes = max(4096, int(max_output_bytes))
        ensure_dir(Path(path).parent)
        if not Path(path).exists():
            Path(path).write_text(
                "Ylenia CTF ToolsBox执行报告\n生成时间: %s\n" % timestamp(), encoding="utf-8"
            )

    def append(
        self,
        *,
        title: str,
        file_path: str,
        argv: list[str],
        returncode: int | None,
        duration: float,
        output: str,
        cancelled: bool = False,
    ) -> None:
        from .runner import describe_command

        body = output or ""
        raw = body.encode("utf-8", "replace")
        if len(raw) > self.max_output_bytes:
            body = raw[: self.max_output_bytes].decode("utf-8", "replace")
            body += "\n... [报告截断，完整输出见界面] ...\n"

        status = "已取消" if cancelled else (f"退出码 {returncode}" if returncode is not None else "未知")
        block = [
            "=" * 78,
            f"[{timestamp()}] {title}",
            f"文件: {file_path}",
            f"命令: {describe_command(argv)}",
            f"状态: {status} | 用时: {duration:.2f}s",
            "-" * 78,
            body.rstrip("\n"),
            "",
        ]
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write("\n".join(block) + "\n")


def export_text(text: str, outdir: str, prefix: str = "report", title: str = "") -> str:
    """把界面上的文本导出为带时间戳的文件，返回路径。"""
    ensure_dir(outdir)
    name = f"{safe_name(prefix)}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    path = Path(outdir) / name
    header = f"{title or 'Ylenia CTF ToolsBox输出'}\n导出时间: {timestamp()}\n" + "=" * 60 + "\n"
    path.write_text(header + text, encoding="utf-8")
    return str(path)


def open_in_explorer(path: str) -> None:
    """在系统文件管理器中打开目录。"""
    p = str(Path(path).resolve())
    if os.name == "nt":
        os.startfile(p)  # type: ignore[attr-defined]
    else:
        import subprocess
        import sys

        opener = "open" if sys.platform == "darwin" else "xdg-open"
        subprocess.Popen([opener, p])

"""工具定位：配置文件指定路径 -> 候选路径 -> PATH。"""

from __future__ import annotations

import glob
import os
import shutil
from dataclasses import dataclass
from pathlib import Path

EXE_EXTS = (".exe", ".bat", ".cmd", ".com")


@dataclass
class Resolution:
    status: str  # ready | missing | builtin
    path: str = ""
    detail: str = ""

    @property
    def available(self) -> bool:
        return self.status in ("ready", "builtin", "web")

    @property
    def label(self) -> str:
        return {"ready": "可用", "builtin": "内置", "missing": "未安装", "web": "网页"}[self.status]


def _expand(value: str, project_dir: str) -> str:
    value = os.path.expandvars(os.path.expanduser(str(value)))
    value = value.replace("{project}", project_dir)
    if not os.path.isabs(value):
        value = os.path.join(project_dir, value)
    return os.path.normpath(value)


def _has_wildcard(path: str) -> bool:
    return any(ch in path for ch in "*?[")


def _match_candidates(pattern: str, project_dir: str) -> list[str]:
    """展开候选路径；支持通配符与 ** 递归。"""
    expanded = _expand(pattern, project_dir)
    if _has_wildcard(expanded):
        hits = glob.glob(expanded, recursive=True)
    else:
        hits = [expanded] if os.path.exists(expanded) else []
    files = [h for h in hits if os.path.isfile(h)]
    files.sort(key=lambda p: (not p.lower().endswith(EXE_EXTS), len(p)))
    return files


def _which(name: str, extra_paths: list[str]) -> str | None:
    if not name:
        return None
    if os.path.sep in name or "/" in name:
        return name if os.path.isfile(name) else None
    search = os.pathsep.join(extra_paths) if extra_paths else None
    return shutil.which(name, path=search) if search else shutil.which(name)


def resolve(plugin, tool_paths: dict, project_dir: str, extra_paths: list[str] | None = None) -> Resolution:
    if plugin.type == "internal":
        return Resolution("builtin", "", "内置实现，无需外部程序")
    if plugin.type == "web":
        return Resolution("web", "", plugin.url or "网页链接")

    extra_paths = [p for p in (extra_paths or []) if p]
    for requirement in getattr(plugin, "requires", []) or []:
        hits = _match_candidates(requirement, project_dir)
        if not hits:
            return Resolution("missing", _expand(requirement, project_dir), f"缺少附带文件: {requirement}")
    exe = plugin.exe
    if not exe and plugin.command:
        from .runner import tokenize

        try:
            tokens = tokenize(plugin.command)
        except Exception:
            tokens = []
        if tokens:
            exe = tokens[0]

    # 1) 用户在 tool_paths 里显式指定（按插件 id 或程序名）
    override = ""
    for key in (plugin.id, getattr(plugin, "provider", ""), exe, os.path.basename(exe) if exe else ""):
        if key and tool_paths.get(key):
            override = tool_paths[key]
            break
    if override:
        hits = _match_candidates(override, project_dir)
        if hits:
            return Resolution("ready", hits[0], "tool_paths 指定")
        return Resolution("missing", _expand(override, project_dir), "tool_paths 指定的路径不存在")

    # 2) 插件自带的候选路径
    for cand in plugin.candidates:
        hits = _match_candidates(cand, project_dir)
        if hits:
            return Resolution("ready", hits[0], "候选路径")

    # 2.5) 便携目录 tools/ 下递归查找同名程序
    if exe:
        local = os.path.join(project_dir, "tools", "**", os.path.basename(exe))
        hits = _match_candidates(local, project_dir)
        if hits:
            return Resolution("ready", hits[0], "tools/ 目录")

    # 3) PATH（含 extra_paths）
    if exe:
        found = _which(exe, extra_paths)
        if found:
            return Resolution("ready", os.path.normpath(found), "PATH")

    return Resolution("missing", "", f"未找到程序: {exe or '(空)'}")

"""插件配置模型：解析、校验 plugins.json。"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .builtins import OPS

PLUGIN_TYPES = ("cmd", "cmd_input", "gui", "internal", "web")
SYSTEM_PLACEHOLDERS = {
    "file", "filename", "stem", "ext", "filedir", "outdir", "project",
    "wslfile", "wsldir", "wsloutdir",
}

DEFAULT_SETTINGS = {
    "output_dir": "output",
    "report_file": "report.txt",
    "default_cwd": "output",
    "max_report_bytes": 262144,
    "max_output_bytes": 8388608,
    "timeout": 0,
    "max_parallel": 4,
    "splash": True,
    "extra_paths": [],
    "ask_inputs": True,
}

_PLUGIN_KEYS = {
    "id", "name", "type", "category", "desc", "command", "op", "params",
    "inputs", "prompt", "exe", "candidates", "cwd", "timeout", "shell",
    "enabled", "save_report", "needs_file", "source", "url", "requires",
    "provider",
}


class PluginError(ValueError):
    """单条插件配置不合法。"""


@dataclass
class InputField:
    key: str
    label: str = ""
    default: str = ""
    secret: bool = False
    hint: str = ""

    @property
    def title(self) -> str:
        return self.label or self.key


@dataclass
class Plugin:
    id: str
    name: str
    type: str
    category: str = "其他"
    desc: str = ""
    command: str = ""
    op: str = ""
    params: dict = field(default_factory=dict)
    inputs: list[InputField] = field(default_factory=list)
    prompt: str = ""
    exe: str = ""
    candidates: list[str] = field(default_factory=list)
    cwd: str = ""
    timeout: float = 0
    shell: bool = False
    enabled: bool = True
    save_report: bool = True
    needs_file: bool = True
    source: str = "file"  # file | text | either
    url: str = ""
    requires: list[str] = field(default_factory=list)
    provider: str = ""
    warnings: list[str] = field(default_factory=list)

    @property
    def is_internal(self) -> bool:
        return self.type == "internal"

    @property
    def needs_input(self) -> bool:
        return bool(self.inputs)

    def default_inputs(self) -> dict[str, str]:
        return {f.key: f.default for f in self.inputs}


@dataclass
class Preset:
    id: str
    name: str
    steps: list[str] = field(default_factory=list)
    desc: str = ""


@dataclass
class PluginSet:
    path: str
    project_dir: str
    plugins: list[Plugin]
    presets: list[Preset]
    settings: dict
    tool_paths: dict[str, str]
    providers: dict = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def by_id(self, plugin_id: str) -> Plugin | None:
        for plugin in self.plugins:
            if plugin.id == plugin_id:
                return plugin
        return None

    def categories(self) -> list[str]:
        seen: list[str] = []
        for plugin in self.plugins:
            if plugin.category not in seen:
                seen.append(plugin.category)
        return seen

    @property
    def output_dir(self) -> str:
        return self.settings["_output_dir"]

    @property
    def report_path(self) -> str:
        return self.settings["_report_path"]

    def output_for(self, file_path: str | None) -> str:
        """按设置返回本次运行的输出目录；默认放到输入文件旁边。"""
        mode = str(self.settings.get("output_mode", "input")).lower()
        if mode == "input" and file_path:
            parent = Path(file_path).expanduser().resolve().parent
            if parent.is_dir() and os.access(parent, os.W_OK):
                return str(parent)
        return self.output_dir

    @property
    def extra_paths(self) -> list[str]:
        return list(self.settings.get("extra_paths") or [])


def _as_bool(value, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() not in ("0", "false", "no", "off", "")


def _parse_inputs(raw, plugin_id: str) -> list[InputField]:
    if not raw:
        return []
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        raise PluginError(f"{plugin_id}: inputs 必须是列表或对象")
    fields: list[InputField] = []
    seen: set[str] = set()
    for item in raw:
        if isinstance(item, str):
            item = {"key": item}
        if not isinstance(item, dict):
            raise PluginError(f"{plugin_id}: inputs 项必须是对象")
        key = str(item.get("key") or "").strip()
        if not key:
            raise PluginError(f"{plugin_id}: inputs 缺少 key")
        if key in seen:
            raise PluginError(f"{plugin_id}: inputs 中 {key} 重复")
        seen.add(key)
        fields.append(
            InputField(
                key=key,
                label=str(item.get("label") or ""),
                default=str(item.get("default") or ""),
                secret=_as_bool(item.get("secret"), False),
                hint=str(item.get("hint") or ""),
            )
        )
    return fields


def _parse_plugin(raw, index: int) -> Plugin:
    if not isinstance(raw, dict):
        raise PluginError(f"第 {index + 1} 条插件不是对象")
    unknown = set(raw) - _PLUGIN_KEYS
    warnings = [f"第 {index + 1} 条插件存在未知字段: {', '.join(sorted(unknown))}"] if unknown else []

    plugin_id = str(raw.get("id") or "").strip()
    name = str(raw.get("name") or "").strip()
    ptype = str(raw.get("type") or "cmd").strip()
    if not plugin_id:
        raise PluginError(f"第 {index + 1} 条插件缺少 id")
    if not name:
        raise PluginError(f"{plugin_id}: 缺少 name")
    if ptype not in PLUGIN_TYPES:
        raise PluginError(f"{plugin_id}: type 必须是 {'/'.join(PLUGIN_TYPES)}")

    inputs = _parse_inputs(raw.get("inputs"), plugin_id)
    prompt = str(raw.get("prompt") or "").strip()
    if ptype == "cmd_input" and not inputs:
        inputs = [InputField(key="passwd", label=prompt or "请输入内容", secret=True)]
        warnings.append(f"{plugin_id}: cmd_input 未配置 inputs，已默认使用 {{passwd}}")

    command = str(raw.get("command") or "")
    url = str(raw.get("url") or "").strip()
    requires_raw = raw.get("requires") or []
    if isinstance(requires_raw, str):
        requires_raw = [requires_raw]
    if not isinstance(requires_raw, list):
        raise PluginError(f"{plugin_id}: requires 必须是字符串或列表")
    requires = [str(item).strip() for item in requires_raw if str(item).strip()]
    op = str(raw.get("op") or "")
    if ptype == "web":
        if not url.startswith(("http://", "https://")):
            raise PluginError(f"{plugin_id}: web 类型需要 http(s) 的 url")
    elif ptype == "internal":
        if not op:
            raise PluginError(f"{plugin_id}: internal 类型必须配置 op")
        if op not in OPS:
            raise PluginError(
                f"{plugin_id}: 未知内置操作 {op}，可用: {', '.join(sorted(OPS))}"
            )
    else:
        if not command.strip():
            raise PluginError(f"{plugin_id}: {ptype} 类型必须配置 command")
        allowed = SYSTEM_PLACEHOLDERS | {f.key for f in inputs} | {"passwd", "key"}
        for ph in re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", command):
            if ph not in allowed:
                warnings.append(f"{plugin_id}: 占位符 {{{ph}}} 没有对应输入，可能渲染失败")

    params = raw.get("params") or {}
    if not isinstance(params, dict):
        raise PluginError(f"{plugin_id}: params 必须是对象")

    candidates = raw.get("candidates") or []
    if isinstance(candidates, str):
        candidates = [candidates]
    if not isinstance(candidates, list):
        raise PluginError(f"{plugin_id}: candidates 必须是列表")

    try:
        timeout = float(raw.get("timeout") or 0)
    except (TypeError, ValueError):
        raise PluginError(f"{plugin_id}: timeout 必须是数字")

    source = str(raw.get("source") or "file").strip().lower()
    if source not in ("file", "text", "either"):
        raise PluginError(f"{plugin_id}: source 必须是 file / text / either")
    if ptype == "internal" and source != "file" and not OPS[op].accepts_text:
        raise PluginError(f"{plugin_id}: 内置操作 {op} 不支持文本输入，source 只能是 file")
    needs_file = _as_bool(raw.get("needs_file"), source != "text")

    return Plugin(
        id=plugin_id,
        name=name,
        type=ptype,
        category=str(raw.get("category") or "其他").strip() or "其他",
        desc=str(raw.get("desc") or "").strip(),
        command=command,
        op=op,
        params=params,
        inputs=inputs,
        prompt=prompt,
        exe=str(raw.get("exe") or "").strip(),
        candidates=[str(c) for c in candidates if str(c).strip()],
        cwd=str(raw.get("cwd") or "").strip(),
        timeout=timeout,
        shell=_as_bool(raw.get("shell"), False),
        enabled=_as_bool(raw.get("enabled"), True),
        save_report=_as_bool(raw.get("save_report"), True),
        needs_file=_as_bool(raw.get("needs_file"), False if ptype == "web" else needs_file),
        source=source,
        url=url,
        requires=requires,
        provider=str(raw.get("provider") or "").strip(),
        warnings=warnings,
    )


def _parse_presets(raw, plugin_ids: set[str], warnings: list[str]) -> list[Preset]:
    presets: list[Preset] = []
    if not raw:
        return presets
    if not isinstance(raw, list):
        warnings.append("presets 必须是列表，已忽略")
        return presets
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            warnings.append(f"presets 第 {idx + 1} 项不是对象，已忽略")
            continue
        steps = [str(s) for s in (item.get("steps") or [])]
        missing = [s for s in steps if s not in plugin_ids]
        if missing:
            warnings.append(f"预设 {item.get('id') or idx + 1} 引用了不存在的插件: {', '.join(missing)}")
        steps = [s for s in steps if s in plugin_ids]
        if not steps:
            warnings.append(f"预设 {item.get('id') or idx + 1} 没有有效步骤，已忽略")
            continue
        presets.append(
            Preset(
                id=str(item.get("id") or f"preset{idx + 1}"),
                name=str(item.get("name") or f"预设 {idx + 1}"),
                steps=steps,
                desc=str(item.get("desc") or ""),
            )
        )
    return presets


def _merge_provider(raw, providers: dict, warnings: list[str]):
    name = str(raw.get("provider") or "").strip()
    if not name:
        return raw
    provider = providers.get(name)
    if not isinstance(provider, dict):
        warnings.append(f"插件 {raw.get('id') or '?'} 引用了不存在的 provider: {name}")
        return raw
    merged = dict(raw)
    for key in ("exe", "candidates", "requires"):
        if not merged.get(key) and provider.get(key):
            merged[key] = provider[key]
    return merged


def load_plugins(config_path: str | os.PathLike) -> PluginSet:
    path = Path(config_path).expanduser().resolve()
    if not path.exists():
        raise PluginError(f"找不到插件配置: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise PluginError(f"plugins.json 格式错误（第 {exc.lineno} 行）: {exc.msg}") from exc
    if not isinstance(raw, dict):
        raise PluginError("plugins.json 顶层必须是对象")

    project_dir = str(path.parent)
    settings = dict(DEFAULT_SETTINGS)
    user_settings = raw.get("settings") or {}
    if isinstance(user_settings, dict):
        settings.update(user_settings)
    else:
        raise PluginError("settings 必须是对象")

    output_dir = str(settings.get("output_dir") or "output")
    if not os.path.isabs(output_dir):
        output_dir = os.path.normpath(os.path.join(project_dir, output_dir))
    settings["_output_dir"] = output_dir

    report_name = str(settings.get("report_file") or "report.txt")
    settings["_report_path"] = report_name if os.path.isabs(report_name) else os.path.join(output_dir, report_name)
    settings["max_report_bytes"] = int(settings.get("max_report_bytes") or 262144)
    settings["max_output_bytes"] = int(settings.get("max_output_bytes") or 8388608)

    tool_paths = raw.get("tool_paths") or {}
    if not isinstance(tool_paths, dict):
        raise PluginError("tool_paths 必须是对象")

    providers = raw.get("providers") or {}
    if not isinstance(providers, dict):
        raise PluginError("providers 必须是对象")

    warnings: list[str] = []
    plugins: list[Plugin] = []
    seen: set[str] = set()
    for index, item in enumerate(raw.get("plugins") or []):
        try:
            plugin = _parse_plugin(_merge_provider(item, providers, warnings), index)
        except PluginError as exc:
            warnings.append(f"已跳过插件: {exc}")
            continue
        if plugin.id in seen:
            warnings.append(f"已跳过重复 id 的插件: {plugin.id}")
            continue
        seen.add(plugin.id)
        warnings.extend(plugin.warnings)
        if plugin.enabled:
            plugins.append(plugin)
        else:
            warnings.append(f"插件 {plugin.id} 已禁用")

    if not plugins:
        raise PluginError("plugins.json 中没有可用插件")

    presets = _parse_presets(raw.get("presets"), seen, warnings)
    return PluginSet(
        path=str(path),
        project_dir=project_dir,
        plugins=plugins,
        presets=presets,
        settings=settings,
        tool_paths={str(k): str(v) for k, v in tool_paths.items()},
        providers={str(k): v for k, v in providers.items() if isinstance(v, dict)},
        warnings=warnings,
    )

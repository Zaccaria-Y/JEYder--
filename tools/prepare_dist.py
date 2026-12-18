"""生成分发包用 plugins.json：清理本机路径，给 GUI 工具保留可配置接口。"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCAL_PREFIXES = ("D:/Software", "D:/CTF", "C:/Users", "D:/CoT")

# 这些 GUI 工具不随包分发，但把命令改成 tools/ 下的约定路径，
# 用户放入对应文件后即可用；requires 保证未放文件时显示为“缺失”。
PROJECT_GUI = {
    "ext_stegsolve": (
        'javaw -jar "{project}/tools/gui/StegSolve/StegSolve.jar" "{file}"',
        ["{project}/tools/gui/StegSolve/StegSolve.jar"],
    ),
    "ext_berylenigma": (
        '"{project}/tools/gui/BerylEnigma/BE-BerylEnigma.exe"',
        ["{project}/tools/gui/BerylEnigma/BE-BerylEnigma.exe"],
    ),
    "ext_decrypttools": (
        'javaw -jar "{project}/tools/gui/DecryptTools/DecryptToolsV3.0.jar"',
        ["{project}/tools/gui/DecryptTools/DecryptToolsV3.0.jar"],
    ),
    "ext_blueteamtools": (
        'javaw -jar "{project}/tools/gui/BlueTeamTools/BlueTeamTools.jar"',
        ["{project}/tools/gui/BlueTeamTools/BlueTeamTools.jar"],
    ),
    "ext_jdgui": (
        'javaw -jar "{project}/tools/gui/JDGUI/jd-gui-1.6.6.jar"',
        ["{project}/tools/gui/JDGUI/jd-gui-1.6.6.jar"],
    ),
    "ext_rxsstv": (
        '"{project}/tools/RX-SSTV/RXSSTV.exe"',
        ["{project}/tools/RX-SSTV/RXSSTV.exe"],
    ),
    "ext_ghidra": (
        'cmd /c start "" "{project}/tools/ghidra/ghidraRun.bat"',
        ["{project}/tools/ghidra/ghidraRun.bat"],
    ),
    "ext_ida": (
        '"{project}/tools/ida/ida64.exe" "{file}"',
        ["{project}/tools/ida/ida64.exe"],
    ),
    "ext_x64dbg": (
        '"{project}/tools/x64dbg/x64dbg.exe" "{file}"',
        ["{project}/tools/x64dbg/x64dbg.exe"],
    ),
    "ext_x32dbg": (
        '"{project}/tools/x64dbg/x32dbg.exe" "{file}"',
        ["{project}/tools/x64dbg/x32dbg.exe"],
    ),
}


def main() -> int:
    keep_lovely = "--keep-lovely" in sys.argv
    target = Path(sys.argv[1]) if len(sys.argv) > 1 and not sys.argv[1].startswith("--") else ROOT / "dist" / "YleniaCTFBox"
    target.mkdir(parents=True, exist_ok=True)
    config = json.loads((ROOT / "plugins.json").read_text(encoding="utf-8-sig"))
    for plugin in config.get("plugins", []):
        plugin_id = plugin.get("id", "")
        if plugin_id in PROJECT_GUI:
            command, requires = PROJECT_GUI[plugin_id]
            plugin["command"] = command
            plugin["requires"] = requires
        cleaned = []
        for candidate in plugin.get("candidates", []) or []:
            normalized = str(candidate).replace("\\", "/")
            if any(normalized.startswith(prefix) for prefix in LOCAL_PREFIXES):
                continue
            cleaned.append(candidate)
        if cleaned:
            plugin["candidates"] = cleaned
        else:
            plugin.pop("candidates", None)
    providers = config.get("providers") or {}
    for provider in providers.values():
        if not isinstance(provider, dict):
            continue
        cleaned = []
        for candidate in provider.get("candidates", []) or []:
            normalized = str(candidate).replace("\\", "/")
            if any(normalized.startswith(prefix) for prefix in LOCAL_PREFIXES):
                continue
            cleaned.append(candidate)
        if cleaned:
            provider["candidates"] = cleaned
        else:
            provider.pop("candidates", None)
    if not keep_lovely:
        removed_ids = {
            plugin.get("id") for plugin in config.get("plugins", [])
            if str(plugin.get("category") or "") == "Lovely 全家桶"
        }
        config["plugins"] = [
            plugin for plugin in config.get("plugins", [])
            if plugin.get("id") not in removed_ids
        ]
        used_providers = {
            plugin.get("provider") for plugin in config.get("plugins", [])
            if plugin.get("provider")
        }
        providers = config.get("providers") or {}
        config["providers"] = {
            key: value for key, value in providers.items()
            if key in used_providers
        }
        for preset in config.get("presets", []) or []:
            steps = [step for step in (preset.get("steps") or []) if step not in removed_ids]
            preset["steps"] = steps
        config["presets"] = [p for p in (config.get("presets") or []) if p.get("steps")]
    config["tool_paths"] = {}
    settings = config.setdefault("settings", {})
    settings["output_dir"] = "output"
    settings["output_mode"] = "input"
    settings["extra_paths"] = []
    settings["splash"] = True
    (target / "plugins.json").write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"plugins.json -> {target} ({len(config.get('plugins', []))} plugins)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

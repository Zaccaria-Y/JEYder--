"""命令行入口：GUI 与脚本化执行共用同一套插件/调度逻辑。"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .builtins import OPS, invoke, parse_inline_text
from .model import PluginError, load_plugins
from .report import Report, ensure_dir
from .resolve import resolve
from .runner import TemplateError, build_argv, describe_command, resolve_cwd, run_blocking


def default_config() -> Path:
    from .paths import app_dir

    return app_dir() / "plugins.json"


def _setup_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def cmd_list(ps) -> int:
    for plugin in ps.plugins:
        res = resolve(plugin, ps.tool_paths, ps.project_dir, ps.extra_paths)
        mark = {"builtin": "[内置]", "ready": "[可用]", "web": "[网页]", "missing": "[缺失]"}[res.status]
        target = plugin.url if plugin.type == "web" else (res.path or plugin.exe or plugin.op or "")
        print(f"{mark} {plugin.id:<20} {plugin.name:<28} {target}")
    print()
    builtin = sum(1 for p in ps.plugins if p.type == "internal")
    print(f"共 {len(ps.plugins)} 个插件，其中内置 {builtin} 个；输出目录: {ps.output_dir}")
    if ps.warnings:
        print("配置提示:")
        for warning in ps.warnings:
            print("  - " + warning)
    return 0


def cmd_check(ps) -> int:
    resolve_all = {p.id: resolve(p, ps.tool_paths, ps.project_dir, ps.extra_paths) for p in ps.plugins}
    print(f"Ylenia CTF ToolsBox v{__version__}")
    print(f"Python {sys.version.split()[0]} | {sys.platform}")
    print(f"插件配置: {ps.path}")
    print(f"输出目录: {ps.output_dir}")
    print(f"报告文件: {ps.report_path}")
    try:
        import PIL

        print(f"Pillow: {PIL.__version__}")
    except Exception:
        print("Pillow: 未安装（PNG LSB 不可用）")
    try:
        import numpy

        print(f"numpy: {numpy.__version__}")
    except Exception:
        print("numpy: 未安装")
    print()
    ready = 0
    for plugin in ps.plugins:
        res = resolve_all[plugin.id]
        if res.status == "ready":
            ready += 1
        mark = {"builtin": "[内置]", "ready": "[可用]", "web": "[网页]", "missing": "[缺失]"}[res.status]
        print(f"{mark} {plugin.name:<28} {res.path or res.detail}")
    external = sum(1 for p in ps.plugins if p.type not in ("internal", "web"))
    web = sum(1 for p in ps.plugins if p.type == "web")
    print()
    print(f"外部工具可用: {ready} / {external}")
    print(f"网页工具: {web} 个")
    return 0


def cmd_run(
    ps,
    plugin_id: str,
    file_path: str,
    overrides: dict,
    write_report: bool,
    text_input: str = "",
) -> int:
    plugin = ps.by_id(plugin_id)
    if not plugin:
        print(f"找不到插件: {plugin_id}（用 --list 查看）", file=sys.stderr)
        return 2
    if plugin.type == "web":
        import webbrowser

        webbrowser.open(plugin.url)
        print(f"已在浏览器打开: {plugin.name} {plugin.url}")
        return 0

    data = parse_inline_text(text_input) if text_input else None
    if plugin.source == "text" and data is None:
        print(f"{plugin.name} 需要 --text 输入内容", file=sys.stderr)
        return 2
    if plugin.source == "file" and data is not None:
        print(f"{plugin.name} 只接受文件输入，--text 不适用", file=sys.stderr)
        return 2
    if data is not None and plugin.type == "internal" and not OPS[plugin.op].accepts_text:
        print(f"{plugin.name} 的内置操作只接受文件", file=sys.stderr)
        return 2
    if plugin.needs_file and data is None and not os.path.isfile(file_path):
        print(f"文件不存在: {file_path}", file=sys.stderr)
        return 2

    inputs = plugin.default_inputs()
    inputs.update(overrides or {})
    outdir = ensure_dir(ps.output_for(file_path))
    source_label = f"内联文本（{len(text_input)} 字符）" if data is not None else file_path
    source_path = file_path

    print(f"== {plugin.name} ==")
    duration = 0.0
    if plugin.type == "internal":
        text = invoke(
            plugin.op,
            source_path,
            outdir,
            plugin.params,
            inputs,
            data=data,
            label="内联文本" if data is not None else "",
        )
        print(text)
        code = 0
    else:
        if data is not None:
            temp = Path(outdir) / "_text_input.txt"
            temp.write_bytes(data)
            source_path = str(temp)
            print(f"文本已写入: {source_path}")
        res = resolve(plugin, ps.tool_paths, ps.project_dir, ps.extra_paths)
        if res.status == "missing":
            print(f"警告: {res.detail}（仍会尝试执行）", file=sys.stderr)
        try:
            argv = build_argv(plugin, file_path=source_path, outdir=outdir, project_dir=ps.project_dir, inputs=inputs)
        except TemplateError as exc:
            print(f"命令模板错误: {exc}", file=sys.stderr)
            return 2
        if res.status == "ready" and res.path:
            argv[0] = res.path
        cwd = resolve_cwd(plugin, ps.project_dir, outdir, ps.settings.get("default_cwd", "output"))
        print(f"命令: {describe_command(argv)}")
        print("-" * 70)
        result = run_blocking(
            argv,
            cwd=cwd,
            timeout=plugin.timeout or ps.settings.get("timeout", 0),
            shell=plugin.shell,
            on_output=lambda chunk: print(chunk, end="", flush=True),
            max_output_bytes=ps.settings.get("max_output_bytes", 8 * 1024 * 1024),
        )
        if result.error:
            print(f"\n[错误] {result.error}", file=sys.stderr)
        text = result.output
        code = result.returncode if result.returncode is not None else 1
        duration = result.duration
        print("-" * 70)
        print(f"退出码: {result.returncode} | 用时: {result.duration:.2f}s")

    if write_report:
        report = Report(ps.report_path, ps.settings.get("max_report_bytes", 262144))
        report.append(
            title=plugin.name,
            file_path=source_label,
            argv=[describe_command([plugin.op]) if plugin.type == "internal" else describe_command(argv)],
            returncode=code,
            duration=duration if plugin.type != "internal" else 0.0,
            output=text,
        )
        print(f"报告已追加: {report.path}")
    return 0 if code == 0 or plugin.type == "internal" else int(code)


def cmd_triage(ps, file_path: str, preset_id: str | None) -> int:
    preset = next((p for p in ps.presets if p.id == preset_id), None) if preset_id else (ps.presets[0] if ps.presets else None)
    if not preset:
        print("没有可用预设，请检查 plugins.json 的 presets。", file=sys.stderr)
        return 2
    print(f"== 预设: {preset.name} ==")
    for plugin_id in preset.steps:
        plugin = ps.by_id(plugin_id)
        if not plugin:
            continue
        res = resolve(plugin, ps.tool_paths, ps.project_dir, ps.extra_paths)
        if plugin.type != "internal" and res.status != "ready":
            print(f"-- 跳过 {plugin.name}: {res.detail}")
            continue
        print()
        print(f"### {plugin.name}")
        code = cmd_run(ps, plugin.id, file_path, {}, False)
        if code != 0:
            print(f"-- {plugin.name} 返回 {code}，继续下一步")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ylenia-ctfbox",
        description="CTF 一体化插件式工具箱：杂项 / 隐写 / 文件分析 / 流量取证调度台",
    )
    parser.add_argument("--config", default=str(default_config()), help="plugins.json 路径")
    parser.add_argument("--version", action="version", version=f"Ylenia CTF ToolsBox {__version__}")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--list", action="store_true", help="列出插件与可用状态")
    group.add_argument("--check", action="store_true", help="环境自检")
    group.add_argument("--run", metavar="PLUGIN_ID", help="以命令行方式运行单个插件")
    group.add_argument("--triage", metavar="FILE", help="按预设顺序做一键筛查")
    group.add_argument("--open", metavar="PLUGIN_ID", help="启动 GUI 并打开指定工具")
    parser.add_argument("--preset", help="--triage 使用的预设 id（默认第一个）")
    parser.add_argument("--file", dest="file_path", help="--run 使用的目标文件")
    parser.add_argument("--text", help="--run 使用的内联文本（XOR / Base / 哈希等，无需文件）")
    parser.add_argument("--set", action="append", default=[], metavar="KEY=VALUE", help="覆盖插件输入参数，可重复")
    parser.add_argument("--report", action="store_true", help="把本次执行追加到 report.txt")
    parser.add_argument("open_file", nargs="?", help="启动 GUI 并载入这个文件（可以把文件拖到 exe 上）")
    return parser


def main(argv: list[str] | None = None) -> int:
    _setup_console()
    args = build_parser().parse_args(argv)
    try:
        ps = load_plugins(args.config)
    except PluginError as exc:
        print(f"插件配置错误: {exc}", file=sys.stderr)
        return 2

    if args.open:
        plugin = ps.by_id(args.open)
        if not plugin:
            print(f"找不到插件: {args.open}", file=sys.stderr)
            return 2
        try:
            from .ui import launch
        except Exception as exc:
            print(f"无法启动图形界面: {exc}", file=sys.stderr)
            return 2
        launch(ps, open_plugin=plugin.id, initial_file=args.open_file)
        return 0
    if args.list:
        return cmd_list(ps)
    if args.check:
        return cmd_check(ps)
    if args.run:
        if not args.file_path and not args.text:
            print("--run 需要 --file 或 --text", file=sys.stderr)
            return 2
        overrides = {}
        for item in args.set:
            key, _, value = item.partition("=")
            overrides[key.strip()] = value
        return cmd_run(ps, args.run, args.file_path or "", overrides, args.report, args.text or "")
    if args.triage:
        return cmd_triage(ps, args.triage, args.preset)

    try:
        from .ui import launch
    except Exception as exc:
        print(f"无法启动图形界面: {exc}", file=sys.stderr)
        print("可以改用命令行: python -m ctfbox --list", file=sys.stderr)
        return 2
    launch(ps, initial_file=args.open_file)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

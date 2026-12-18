"""界面冒烟测试：多面板、并发、内联文本、拖放回调（无界面）。"""

from __future__ import annotations

import json
import sys
import time
import tkinter as tk
from tkinter import ttk
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ctfbox.model import load_plugins  # noqa: E402
from ctfbox.ui import App  # noqa: E402


def pump(root, app, seconds: float = 20.0) -> None:
    deadline = time.time() + seconds
    while time.time() < deadline:
        root.update()
        if app.active_count == 0 and not any(s.running for s in app.sessions.values()):
            root.update()
            return
        time.sleep(0.02)


def session_text(session) -> str:
    return session.output.get("1.0", "end-1c")


def main() -> int:
    state_file = ROOT / ".ctfbox_state.json"
    state_file.unlink(missing_ok=True)
    ps = load_plugins(ROOT / "plugins.json")
    sample = ROOT / "samples" / "demo_tail.png"
    root = tk.Tk()
    root.withdraw()
    app = App(root, ps)
    root.update()
    state_file.unlink(missing_ok=True)

    # 单击只选中，双击才开面板
    target_btn = app.plugin_buttons["in_filetype"][0]
    target_btn.event_generate("<Button-1>", x=5, y=5)
    root.update()
    ok_single = len(app.sessions) == 0 and app.selected_plugin_id == "in_filetype"
    app._select_plugin(ps.by_id("in_filetype"))
    before_nav = app.selected_plugin_id
    app._move_plugin_selection(1)
    ok_nav = app.selected_plugin_id not in (None, before_nav)
    ok_double_binding = bool(target_btn.bind("<Double-Button-1>"))
    s_open = app._open_plugin_session(ps.by_id("in_filetype"))
    root.update()
    ok_double = ok_double_binding and len(app.sessions) == 1 and s_open is not None

    # 面板 1：文件任务（复用双击打开的面板）
    s1 = app._current_session()
    s1.file_var.set(str(sample))
    app._update_session_file_info(s1)
    app._refresh_preview(s1)
    app._execute_session(s1)
    pump(root, app)
    ok_file = "PNG 图片" in session_text(s1)

    # 面板 2：内联文本任务（无文件）
    s2 = app._open_plugin_session(ps.by_id("in_base"))
    s2.text_box.insert("1.0", "ZmxhZ3t1aV90ZXh0fQ==")
    app._execute_session(s2)
    pump(root, app)
    ok_text = "flag{ui_text}" in session_text(s2)

    # 面板 3/4：并发执行
    s3 = app._open_plugin_session(ps.by_id("in_entropy"))
    s3.file_var.set(str(sample))
    s4 = app._open_plugin_session(ps.by_id("in_hash"))
    s4.file_var.set(str(sample))
    app._execute_session(s3)
    app._execute_session(s4)
    concurrent = app.active_count >= 1
    pump(root, app)
    ok_concurrent = (
        concurrent
        and "熵值分布" in session_text(s3)
        and "SHA256" in session_text(s4)
        and app.active_count == 0
    )

    # 拖放回调
    app._on_drop([str(sample)])
    ok_drop = app.file_var.get() == str(sample)

    # 推荐工具（按当前文件类型）
    app.file_var.set(str(sample))
    app._update_file_info()
    recommended = [p.id for p in app._recommended_plugins()]
    ok_recommend = app.file_kind.startswith("PNG") and "in_pngcheck" in recommended

    ok_autoscroll = bool(s1.autoscroll.get())

    # 预设面板
    s5 = app._open_preset_session(ps.presets[0])
    s5.file_var.set(str(sample))
    app._execute_session(s5)
    pump(root, app)
    preset_text = session_text(s5)
    ok_preset = (
        "预设" in preset_text
        and "文件识别与指纹" in preset_text
        and "步骤 1/" in preset_text
        and "预设汇总" in preset_text
    )

    tab_count = len(app.notebook.tabs())
    before_close = len(app.sessions)
    app._close_session(s2)
    ok_close = len(app.sessions) == before_close - 1 and len(app.notebook.tabs()) == before_close - 1

    # 收藏
    fav = ps.by_id("in_pngcheck")
    app._toggle_favorite(fav)
    ok_favorite = "in_pngcheck" in app.favorite_ids
    app._toggle_favorite(fav)

    # 输出内查找
    s1.find_var.set("IEND")
    app._run_find(s1)
    ok_find = len(s1.find_hits) > 0

    # 批量文件
    app.batch_files = [str(sample), str(ROOT / "samples" / "demo_lsb.png")]
    before_batch = len(app.sessions)
    app._open_plugin_session(ps.by_id("in_hash"))
    opened = len(app.sessions) - before_batch
    ok_batch = opened == 2
    for session in list(app.sessions.values())[before_batch:]:
        app._close_session(session)

    # 并发上限
    app.ps.settings["max_parallel"] = 2
    app.active_count = 2
    limit_session = app._open_plugin_session(ps.by_id("in_entropy"))
    app._execute_session(limit_session)
    ok_limit = not limit_session.running
    app.active_count = 0
    app._close_session(limit_session)

    # 工具路径配置窗口可构建
    try:
        app._open_tool_paths()
        root.update()
        for child in root.winfo_children():
            if isinstance(child, tk.Toplevel):
                child.destroy()
        ok_path_dialog = True
    except Exception:
        ok_path_dialog = False

    # 快速查找窗口可构建，侧栏搜索走别名
    try:
        app._open_quick_search()
        root.update()
        quick = getattr(app, "quick_window", None)
        ok_quick = quick is not None and quick.winfo_exists()

        def walk(widget):
            for child in widget.winfo_children():
                yield child
                yield from walk(child)

        if quick is not None:
            entry = next((w for w in walk(quick) if isinstance(w, ttk.Entry)), None)
            listing = next((w for w in walk(quick) if isinstance(w, tk.Listbox)), None)
            if entry is not None and listing is not None:
                entry.insert(0, "cmd5")
                root.update()
                ok_quick = listing.size() > 0 and "CMD5" in listing.get(0)
            quick.grab_release()
            quick.destroy()
        app.quick_window = None
    except Exception:
        ok_quick = False

    try:
        app.search_var.set("lsb")
        app._refresh_plugin_list()
        ok_alias = bool(app.visible_ids)
        app.search_var.set("")
        app._refresh_plugin_list()
    except Exception:
        ok_alias = False

    # 选中不同工具时，详情卡固定高度，侧栏滚动位置不应跳动
    try:
        app._select_plugin(ps.by_id("in_filetype"))
        root.update()
        before = app.scroll.canvas.canvasy(0)
        app._select_plugin(ps.by_id("ext_ida"))
        root.update()
        after = app.scroll.canvas.canvasy(0)
        ok_scroll_stable = abs(after - before) <= 2
    except Exception:
        ok_scroll_stable = False

    # 图片工具执行后先进入结果预览，点击保存才落到输入目录
    try:
        conv_session = app._open_plugin_session(ps.by_id("in_imgconvert"))
        conv_session.file_var.set(str(sample))
        app._update_session_file_info(conv_session)
        app._execute_session(conv_session)
        pump(root, app, 10)
        preview_files = list(Path(conv_session.preview_dir).glob("*")) if conv_session.preview_dir else []
        ok_gallery = bool(preview_files) and bool(conv_session.gallery_photos)
    except Exception:
        ok_gallery = False

    # 图片工具打开后，工作区直接显示缩略图
    try:
        preview_session = app._open_plugin_session(ps.by_id("in_imgconvert"))
        preview_session.file_var.set(str(sample))
        app._update_session_file_info(preview_session)
        root.update()
        ok_preview = (
            preview_session.preview_photo is not None
            and preview_session.preview_frame.winfo_height() > 0
        )
    except Exception:
        ok_preview = False

    # GUI 面板没有取消按钮，执行时不能因 cancel_btn=None 崩掉
    try:
        import ctfbox.ui as ui_module

        original_launch = ui_module.launch_detached
        ui_module.launch_detached = lambda *args, **kwargs: 12345
        gui_session = app._open_plugin_session(ps.by_id("ext_tweakpng"))
        gui_session.file_var.set(str(sample))
        app._execute_session(gui_session)
        pump(root, app, 5)
        ok_gui_exec = not gui_session.running and "完成" in gui_session.status_var.get()
        ui_module.launch_detached = original_launch
    except Exception:
        ok_gui_exec = False

    # 拖放走轮询队列，不直接在 WndProc 里操作 Tk
    try:
        app.dnd.pending.append(str(ROOT / "samples" / "demo_tail.png"))
        app._poll()
        root.update()
        ok_drop_poll = app.file_var.get().endswith("demo_tail.png")
    except Exception:
        ok_drop_poll = False

    # 右侧面板有详细工具说明
    try:
        help_session = app._open_plugin_session(ps.by_id("in_filetype"))
        root.update()
        ok_help = hasattr(help_session, "help_text") and "分类" in help_session.help_text
    except Exception:
        ok_help = False

    # 类型筛选：压缩包 chip 只留下压缩包分类
    try:
        app._set_type_filter("压缩包")
        root.update()
        ok_type_filter = bool(app.visible_ids) and all(
            ps.by_id(pid).category == "压缩包" for pid in app.visible_ids
        )
        app._set_type_filter("全部")
        root.update()
    except Exception:
        ok_type_filter = False

    # 说明卡高度自适应，超过上限后出现内部滚动条，侧栏位置不变
    try:
        app._set_detail_text("短说明", "状态")
        root.update()
        short_height = app.detail_text.winfo_height()
        app._set_detail_text("很长的说明 " * 400, "\n".join(f"第 {i} 行路径/状态" for i in range(1, 45)))
        root.update()
        long_height = app.detail_text.winfo_height()
        ok_detail = (
            long_height > short_height
            and bool(app.detail_scroll.grid_info())
        )
        app._select_plugin(ps.by_id("in_filetype"))
        root.update()
    except Exception:
        ok_detail = False

    # 网页工具：侧栏不再列网页，独立窗口可构建
    ok_web_hidden = "web_cmd5" not in app.visible_ids
    try:
        app._open_web_toolbox()
        root.update()
        web_dialog = getattr(app, "web_window", None)
        ok_web_dialog = web_dialog is not None and web_dialog.winfo_exists()
        if web_dialog is not None:
            web_dialog.destroy()
        app.web_window = None
    except Exception:
        ok_web_dialog = False

    # 网页工具：只验证链接与跳转调用，不真的开浏览器
    import webbrowser

    opened = []
    original_open = webbrowser.open
    webbrowser.open = lambda url: opened.append(url) or True
    try:
        web_plugin = ps.by_id("web_cmd5")
        app._open_web(web_plugin)
        ok_web = bool(opened) and "cmd5.com" in opened[0]
    finally:
        webbrowser.open = original_open

    # 自定义工具窗口可构建
    try:
        app._add_custom_tool()
        root.update()
        for child in root.winfo_children():
            if isinstance(child, tk.Toplevel):
                child.destroy()
        ok_custom_dialog = True
    except Exception:
        ok_custom_dialog = False

    # 标签上的 ✕ 关闭
    tmp = app._open_plugin_session(ps.by_id("in_filetype"))
    item = next(i for i in app.notebook._items if i["child"] is tmp.frame)
    before_tab = len(app.sessions)
    item["close"].event_generate("<Button-1>", x=2, y=2)
    root.update()
    ok_tab_close = len(app.sessions) == before_tab - 1

    # 保存 / 恢复面板
    app._save_state()
    state = json.loads(Path(app.state_path).read_text(encoding="utf-8"))
    ok_save = len(state.get("sessions", [])) >= 1
    app._close_all()
    app.state["sessions"] = state.get("sessions", [])
    app.state["restore_sessions"] = True
    app._restore_sessions()
    ok_restore = len(app.sessions) >= 1

    report_text = Path(app.report.path).read_text(encoding="utf-8")
    ok_report = "文件识别与指纹" in report_text

    print("面板数:", len(app.sessions), "标签页:", tab_count)
    print("单击选中:", ok_single, "双击打开:", ok_double, "方向键:", ok_nav)
    print("拖放启用:", bool(app.dnd), "拖放回调:", ok_drop)
    print("文件任务:", ok_file)
    print("内联文本:", ok_text)
    print("并发执行:", ok_concurrent)
    print("预设执行:", ok_preset)
    print("推荐工具:", ok_recommend, recommended[:5])
    print("自动滚动:", ok_autoscroll)
    print("关闭面板:", ok_close)
    print("收藏:", ok_favorite, "输出查找:", ok_find, "批量:", ok_batch, "并发上限:", ok_limit, "路径配置:", ok_path_dialog)
    print("标签✕:", ok_tab_close, "保存面板:", ok_save, "恢复面板:", ok_restore,
          "自定义工具窗口:", ok_custom_dialog, "网页跳转:", ok_web,
          "快速查找:", ok_quick, "别名搜索:", ok_alias,
          "网页独立:", ok_web_hidden and ok_web_dialog,
          "滚动保持:", ok_scroll_stable)
    print("说明卡自适应:", ok_detail, "高度:", short_height, "->", long_height,
          "内部滚动:", bool(app.detail_scroll.grid_info()))
    print("结果预览:", ok_gallery)
    print("图片预览:", ok_preview)
    print("GUI 执行:", ok_gui_exec)
    print("拖放轮询:", ok_drop_poll)
    print("工具说明:", ok_help)
    print("类型筛选:", ok_type_filter)
    print("报告追加:", ok_report)

    root.destroy()
    if not (
        ok_single
        and ok_double
        and ok_nav
        and ok_file
        and ok_text
        and ok_concurrent
        and ok_drop
        and ok_preset
        and ok_recommend
        and ok_autoscroll
        and ok_close
        and ok_favorite
        and ok_find
        and ok_batch
        and ok_limit
        and ok_path_dialog
        and ok_tab_close
        and ok_custom_dialog
        and ok_web
        and ok_quick
        and ok_alias
        and ok_web_hidden
        and ok_web_dialog
        and ok_scroll_stable
        and ok_detail
        and ok_type_filter
        and ok_help
        and ok_drop_poll
        and ok_gui_exec
        and ok_preview
        and ok_gallery
        and ok_save
        and ok_restore
        and ok_report
        and tab_count == 5
    ):
        print("UI SMOKE FAILED")
        return 1
    state_file.unlink(missing_ok=True)
    print("UI SMOKE OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

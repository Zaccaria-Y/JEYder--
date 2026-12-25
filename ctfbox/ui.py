"""Tkinter 界面：左侧插件列表，右侧多会话面板，支持并发与拖放。"""

from __future__ import annotations

import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
import webbrowser
from dataclasses import dataclass, field
from pathlib import Path
from tkinter import filedialog, font as tkfont, messagebox, ttk

from . import __version__
from .paths import bundle_dir
from .builtins import OPS, detect_type, fmt_size, invoke, parse_inline_text, _read
from .dnd import WindowsDropTarget
from .model import Plugin, PluginSet, PluginError, Preset, load_plugins
from .report import Report, ensure_dir, export_text, open_in_explorer, timestamp
from .resolve import Resolution, resolve
from .runner import (
    RunHandle,
    TemplateError,
    build_argv,
    describe_command,
    launch_detached,
    resolve_cwd,
)

FLAG_TEXT_RE = re.compile(r"(?i)(?:flag|ctf|key|secret)\{[^}\r\n]{1,120}\}")
IMAGE_PREVIEW_OPS = {
    "image_convert", "image_transform", "image_channel", "image_bitplanes",
    "image_jigsaw", "png_lsb", "png_crc_repair", "gif_frames", "qr_encode",
    "audio_spectrum", "jpeg_height",
}
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".bmp", ".gif", ".webp", ".tif", ".tiff", ".ico"}
MAX_UI_BYTES = 1_500_000

COLORS = {
    "bg": "#f5f7fb",
    "panel": "#ffffff",
    "border": "#e2e8f0",
    "text": "#0f172a",
    "muted": "#64748b",
    "accent": "#4f46e5",
    "accent_bg": "#eef2ff",
    "accent_active": "#e0e7ff",
    "ok": "#059669",
    "err": "#dc2626",
    "warn": "#b45309",
    "flag_bg": "#fef08a",
}


RECOMMEND_RULES = [
    ("PNG", ["in_pngcheck", "in_pnglsb", "in_imgtransform", "in_imgchannel", "in_imgjigsaw", "ext_stegsolve", "ext_tweakpng", "ext_zsteg", "ext_pngcheck", "ext_exiftool"]),
    ("JPEG", ["ext_exiftool", "ext_steghide", "ext_stegdetect", "ext_outguess", "in_imgtransform", "in_strings", "in_flagscan"]),
    ("GIF", ["ext_exiftool", "in_strings", "in_flagscan", "in_magic"]),
    ("ZIP", ["in_zipcheck", "in_zipfix", "ext_7zlist", "ext_unzip_list", "ext_zip2john", "ext_7zextract"]),
    ("RAR", ["ext_7zlist", "ext_7zextract", "in_magic", "in_filetype"]),
    ("7z", ["ext_7zlist", "ext_7zextract", "in_filetype"]),
    ("GZIP", ["ext_7zlist", "in_magic", "in_filetype"]),
    ("BZIP2", ["ext_7zlist", "in_magic", "in_filetype"]),
    ("XZ", ["ext_7zlist", "in_magic", "in_filetype"]),
    ("TAR", ["ext_7zlist", "ext_7zextract", "in_magic"]),
    ("PDF", ["ext_pdftotext", "in_strings", "in_flagscan", "ext_exiftool"]),
    ("PCAP", ["ext_capinfos", "ext_tshark_phs", "ext_tshark_http", "ext_tshark_export"]),
    ("ELF", ["in_filetype", "ext_readelf", "ext_objdump", "ext_strings", "ext_upx_list", "in_strings"]),
    ("PE", ["in_filetype", "ext_objdump", "ext_strings", "ext_upx_list", "in_strings"]),
    ("WAV", ["ext_ffprobe", "in_strings", "in_entropy", "in_flagscan"]),
    ("MP3", ["ext_ffprobe", "in_strings", "in_entropy", "in_flagscan"]),
    ("FLAC", ["ext_ffprobe", "in_strings", "in_entropy"]),
    ("OGG", ["ext_ffprobe", "in_strings", "in_entropy"]),
    ("MP4", ["ext_ffprobe", "in_strings", "in_entropy", "in_flagscan"]),
    ("AVI", ["ext_ffprobe", "in_strings", "in_entropy"]),
    ("WebM", ["ext_ffprobe", "in_strings", "in_entropy"]),
    ("SQLite", ["ext_sqlite", "in_strings", "in_flagscan"]),
    ("OLE", ["ext_exiftool", "in_strings", "in_flagscan"]),
    ("纯文本", ["in_flagscan", "in_text_transform", "in_rot47", "in_morse", "in_base", "in_caesar", "in_a1z26", "in_bacon", "in_strings"]),
    ("未知", ["in_filetype", "in_strings", "in_magic", "in_flagscan", "in_entropy", "in_xorsingle"]),
]


@dataclass
class Job:
    plugin: Plugin
    file_path: str = ""
    inputs: dict = field(default_factory=dict)
    text: str = ""


def job_source(job: Job) -> str:
    if job.text:
        return f"内联文本（{len(job.text)} 字符）"
    return job.file_path or "（无输入）"


@dataclass
class Session:
    sid: str
    plugin: Plugin | None = None
    preset: Preset | None = None
    title: str = ""
    frame: ttk.Frame | None = None
    head: ttk.Frame | None = None
    config: ttk.Frame | None = None
    config_inner: ttk.Frame | None = None
    output_frame: ttk.Frame | None = None
    output: tk.Text | None = None
    status_var: tk.StringVar | None = None
    file_var: tk.StringVar | None = None
    text_box: tk.Text | None = None
    input_vars: dict = field(default_factory=dict)
    preview: tk.Text | None = None
    exec_btn: ttk.Button | None = None
    cancel_btn: ttk.Button | None = None
    collapse_btn: ttk.Button | None = None
    steps_box: tk.Text | None = None
    autoscroll: tk.BooleanVar | None = None
    autoscroll_btn: ttk.Button | None = None
    output_header: ttk.Frame | None = None
    find_frame: ttk.Frame | None = None
    find_var: tk.StringVar | None = None
    find_entry: ttk.Entry | None = None
    find_count: tk.StringVar | None = None
    find_hits: list = field(default_factory=list)
    find_index: int = -1
    handle: RunHandle | None = None
    running: bool = False
    cancelled: threading.Event = field(default_factory=threading.Event)
    pending: str = ""
    pending_tag: str = "out"
    nbytes: int = 0
    capped: bool = False
    started: float = 0.0
    gallery_frame: tk.Frame | None = None
    gallery_photos: list = field(default_factory=list)
    preview_dir: str = ""
    preview_target: str = ""
    paned: ttk.Panedwindow | None = None
    output_pane: ttk.Frame | None = None
    output_split: ttk.Panedwindow | None = None
    config_width: int = 430
    sash_initialized: bool = False


class ToolTip:
    """轻量悬浮提示。"""

    def __init__(self, widget: tk.Widget, text_func) -> None:
        self.widget = widget
        self.text_func = text_func
        self.tip: tk.Toplevel | None = None
        self.after_id = None
        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _schedule(self, _event=None) -> None:
        self._cancel()
        self.after_id = self.widget.after(450, self._show)

    def _cancel(self) -> None:
        if self.after_id:
            try:
                self.widget.after_cancel(self.after_id)
            except Exception:
                pass
            self.after_id = None

    def _show(self) -> None:
        text = self.text_func()
        if not text or self.tip:
            return
        x = self.widget.winfo_rootx() + 14
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry(f"+{x}+{y}")
        tk.Label(
            self.tip,
            text=text,
            justify="left",
            background="#111827",
            foreground="#f9fafb",
            relief="solid",
            borderwidth=1,
            font=("Microsoft YaHei UI", 9),
            padx=9,
            pady=7,
            wraplength=460,
        ).pack()

    def _hide(self, _event=None) -> None:
        self._cancel()
        if self.tip:
            self.tip.destroy()
            self.tip = None


TYPE_FILTERS = {
    "全部": None,
    "压缩包": ["压缩包"],
    "图片隐写": ["隐写与图片", "内置 · 隐写"],
    "流量": ["流量分析"],
    "二进制": ["文件与二进制", "内存与磁盘"],
    "逆向": ["逆向与安卓"],
    "密码": ["密码与爆破", "内置 · 编码密码"],
    "基础": ["内置 · 基础", "其他工具"],
}


SEARCH_ALIASES = {
    "lsb": ["lsb", "位平面", "最低有效位", "隐写", "steg"],
    "qr": ["二维码", "qr", "qrcode", "条码"],
    "md5": ["md5", "哈希", "hash", "cmd5"],
    "jpg": ["jpeg", "jpg", "图片", "exif"],
    "png": ["png", "图片", "crc", "块"],
    "zip": ["zip", "压缩包", "伪加密", "7z"],
    "pcap": ["pcap", "流量", "抓包", "usb"],
    "rsa": ["rsa", "大数", "n e c"],
    "jwt": ["jwt", "token"],
    "elf": ["elf", "linux", "符号"],
    "pe": ["pe", "exe", "导入表"],
    "exif": ["exif", "元数据", "metadata"],
    "morse": ["morse", "摩尔斯", "音频"],
    "sstv": ["sstv", "慢扫描"],
    "base": ["base", "编码"],
    "xor": ["xor", "异或"],
    "flag": ["flag", "扫描", "关键词"],
    "audio": ["音频", "wav", "频谱", "morse", "sstv"],
    "img": ["图片", "图像", "png", "jpg"],
    "steg": ["隐写", "steg", "lsb", "zsteg", "steghide"],
    "web": ["网页", "在线", "url"],
}


class ScrollFrame(ttk.Frame):
    """可滚动的容器。"""

    def __init__(self, master, **kwargs) -> None:
        super().__init__(master, **kwargs)
        self.canvas = tk.Canvas(self, borderwidth=0, highlightthickness=0, background=COLORS["panel"])
        self.vsb = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
        self.inner = tk.Frame(self.canvas, background=COLORS["panel"])
        self.window = self.canvas.create_window((0, 0), window=self.inner, anchor="nw")
        self.canvas.configure(yscrollcommand=self.vsb.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.vsb.pack(side="right", fill="y")
        self.inner.bind(
            "<Configure>",
            lambda _e: self.canvas.configure(scrollregion=self.canvas.bbox("all")),
        )
        self.canvas.bind(
            "<Configure>",
            lambda e: self.canvas.itemconfigure(self.window, width=e.width),
        )
        self.canvas.bind("<Enter>", lambda _e: self.canvas.bind_all("<MouseWheel>", self._wheel))
        self.canvas.bind("<Leave>", lambda _e: self.canvas.unbind_all("<MouseWheel>"))

    def _wheel(self, event) -> None:
        self.canvas.yview_scroll(int(-event.delta / 120), "units")



class TabView(ttk.Frame):
    """浏览器风格的标签栏：每个标签自带 ✕，支持溢出横向滚动。"""

    TAB_BG = "#e5e7eb"
    TAB_ACTIVE = "#ffffff"

    def __init__(self, master, *, on_close, on_context, on_select, font, bold_font) -> None:
        super().__init__(master)
        self.on_close = on_close
        self.on_context = on_context
        self.on_select = on_select
        self.font = font
        self.bold_font = bold_font
        self._items: list[dict] = []
        self._active = None

        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)

        bar_wrap = tk.Frame(self, background=COLORS["bg"], height=38)
        bar_wrap.grid(row=0, column=0, sticky="ew")
        bar_wrap.grid_propagate(False)
        self.canvas = tk.Canvas(bar_wrap, background=COLORS["bg"], highlightthickness=0, height=36)
        self.canvas.pack(fill="both", expand=True)
        self.bar = tk.Frame(self.canvas, background=COLORS["bg"])
        self._window = self.canvas.create_window((0, 0), window=self.bar, anchor="nw")
        self.bar.bind("<Configure>", lambda _e: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
        self.canvas.bind("<Configure>", lambda e: self.canvas.itemconfigure(self._window, height=e.height))
        for widget in (self.canvas, self.bar):
            widget.bind("<MouseWheel>", self._wheel)
            widget.bind("<Shift-MouseWheel>", self._wheel)

        self.content = ttk.Frame(self)
        self.content.grid(row=1, column=0, sticky="nsew")
        self.content.rowconfigure(0, weight=1)
        self.content.columnconfigure(0, weight=1)

    def _wheel(self, event) -> str:
        self.canvas.xview_scroll(int(-event.delta / 120), "units")
        return "break"

    def _find(self, child):
        if isinstance(child, str):
            for item in self._items:
                if str(item["child"]) == child:
                    return item
            return None
        for item in self._items:
            if item["child"] is child:
                return item
        return None

    def add(self, child, text: str) -> None:
        item = {"child": child, "text": text}
        frame = tk.Frame(
            self.bar,
            background=self.TAB_BG,
            cursor="hand2",
            highlightthickness=1,
            highlightbackground=COLORS["border"],
            bd=0,
        )
        frame.pack(side="left", padx=(0, 2), pady=(3, 0))
        label = tk.Label(
            frame,
            text=text,
            background=self.TAB_BG,
            foreground=COLORS["muted"],
            font=self.font,
            padx=10,
            pady=5,
            cursor="hand2",
        )
        label.pack(side="left")
        close = tk.Label(
            frame,
            text="✕",
            background=self.TAB_BG,
            foreground=COLORS["muted"],
            font=self.font,
            padx=7,
            pady=5,
            cursor="hand2",
        )
        close.pack(side="left")
        item.update({"frame": frame, "label": label, "close": close})
        self._items.append(item)

        for widget in (frame, label):
            widget.bind("<ButtonPress-1>", lambda e, c=child, it=item: self._drag_start(e, c, it))
            widget.bind("<B1-Motion>", lambda e, c=child: self._drag_motion(e, c))
            widget.bind("<ButtonRelease-1>", lambda e: self._drag_end(e))
            widget.bind("<Button-2>", lambda _e, c=child: self._middle(c))
            widget.bind("<Button-3>", lambda e, c=child: self._context(c, e))
        close.bind("<Button-1>", lambda _e, c=child: self._close(c))
        close.bind("<Button-2>", lambda _e, c=child: self._middle(c))
        close.bind("<Button-3>", lambda e, c=child: self._context(c, e))
        close.bind("<Enter>", lambda _e, it=item: it["close"].configure(foreground=COLORS["err"]))
        close.bind("<Leave>", lambda _e, it=item: it["close"].configure(foreground=COLORS["muted"]))
        self.select(child)

    def _drag_start(self, event, child, item) -> None:
        self.select(child)
        self._drag_child = child
        self._drag_start_x = event.x_root

    def _drag_motion(self, event, child) -> None:
        if not hasattr(self, "_drag_child") or self._drag_child != child:
            return
        if abs(event.x_root - getattr(self, "_drag_start_x", event.x_root)) < 8:
            return
        target = None
        for item in self._items:
            frame = item["frame"]
            try:
                left = frame.winfo_rootx()
                right = left + frame.winfo_width()
                if left <= event.x_root < right:
                    target = item
                    break
            except tk.TclError:
                continue
        if target is None or target["child"] is child:
            return
        item = self._find(child)
        if item is None:
            return
        self._items.remove(item)
        self._items.insert(self._items.index(target) + (1 if event.x_root > target["frame"].winfo_rootx() + target["frame"].winfo_width() / 2 else 0), item)
        for entry in self._items:
            entry["frame"].pack_forget()
        for entry in self._items:
            entry["frame"].pack(side="left", padx=(0, 2), pady=(3, 0))
        self._style(item, True)

    def _drag_end(self, _event=None) -> None:
        if hasattr(self, "_drag_child"):
            del self._drag_child

    def _close(self, child) -> str:
        if self.on_close:
            self.on_close(child)
        return "break"

    def _middle(self, child) -> str:
        if self.on_close:
            self.on_close(child)
        return "break"

    def _context(self, child, event) -> None:
        self.select(child)
        if self.on_context:
            self.on_context(child, event.x_root, event.y_root)

    def _style(self, item, active: bool) -> None:
        background = self.TAB_ACTIVE if active else self.TAB_BG
        foreground = COLORS["accent"] if active else COLORS["muted"]
        for key in ("frame", "label", "close"):
            item[key].configure(background=background)
        item["label"].configure(foreground=foreground, font=self.bold_font if active else self.font)
        item["close"].configure(foreground=foreground)
        item["frame"].configure(highlightbackground=COLORS["accent"] if active else COLORS["border"])

    def select(self, child=None) -> str:
        if child is None:
            return str(self._active) if self._active is not None else ""
        item = self._find(child)
        if item is None:
            return ""
        if self._active is not None and self._active is not item["child"]:
            try:
                self._active.pack_forget()
            except tk.TclError:
                pass
        for other in self._items:
            self._style(other, other is item)
        self._active = item["child"]
        try:
            item["child"].pack(in_=self.content, fill="both", expand=True)
        except tk.TclError:
            pass
        self._scroll_into_view(item)
        if self.on_select:
            self.on_select()
        return str(item["child"])

    def _scroll_into_view(self, item) -> None:
        try:
            self.bar.update_idletasks()
            x = item["frame"].winfo_x()
            width = item["frame"].winfo_width()
            total = max(1, self.bar.winfo_width())
            view_width = self.canvas.winfo_width()
            if x < self.canvas.canvasx(0):
                self.canvas.xview_moveto(max(0.0, x / total))
            elif x + width > self.canvas.canvasx(0) + view_width:
                self.canvas.xview_moveto(max(0.0, (x + width - view_width) / total))
        except Exception:
            pass

    def forget(self, child) -> None:
        item = self._find(child)
        if item is None:
            return
        index = self._items.index(item)
        was_active = item["child"] is self._active
        item["frame"].destroy()
        self._items.remove(item)
        if was_active:
            self._active = None
            if self._items:
                self.select(self._items[max(0, index - 1)]["child"])
            elif self.on_select:
                self.on_select()

    def tabs(self) -> list[str]:
        return [str(item["child"]) for item in self._items]

    def tab(self, child, text: str | None = None):
        item = self._find(child)
        if item is None:
            return None
        if text is not None:
            item["text"] = text
            item["label"].configure(text=text)
        return text


class App:
    POLL_MS = 50

    def __init__(self, root: tk.Tk, pluginset: PluginSet) -> None:
        self.root = root
        self.ps = pluginset
        self.outdir = ensure_dir(pluginset.output_dir)
        self.report = Report(pluginset.report_path, pluginset.settings.get("max_report_bytes", 262144))
        self.report_lock = threading.Lock()
        self.resolutions: dict[str, Resolution] = {}
        self.sessions: dict[str, Session] = {}
        self.events: queue.Queue = queue.Queue()
        self.sid_counter = 0
        self.title_counts: dict[str, int] = {}
        self.active_count = 0
        self.state_path = Path(pluginset.project_dir) / ".ctfbox_state.json"
        self.state = self._load_state()
        self.dnd: WindowsDropTarget | None = None
        self.file_kind = ""
        self.selected_plugin_id: str | None = None
        self.visible_ids: list[str] = []
        self._search_job = None
        self.plugin_buttons: dict[str, list[tk.Button]] = {}
        self.plugin_styles: dict[str, tuple[str, str, str]] = {}
        self.recent_ids: list[str] = [
            str(item) for item in self.state.get("recent", []) if pluginset.by_id(str(item))
        ]
        self.favorite_ids: list[str] = [
            str(item) for item in self.state.get("favorites", []) if pluginset.by_id(str(item))
        ]
        self.batch_files: list[str] = []

        self._init_fonts()
        self._init_style()
        self._build()
        self._bind_keys()
        self._refresh_resolutions()
        self._refresh_plugin_list()
        self._apply_state()
        self._setup_dnd()
        self._restore_sessions()

        self.root.after(self.POLL_MS, self._poll)
        self.root.after(300, self._tick)
        self.root.report_callback_exception = self._on_tk_error
        if pluginset.warnings:
            self.status_var.set("插件配置有提示，详见帮助 → 环境自检")

    # ------------------------------------------------------------------ #
    # 初始化
    # ------------------------------------------------------------------ #
    def _init_fonts(self) -> None:
        families = set(tkfont.families(self.root))
        ui = "Microsoft YaHei UI" if "Microsoft YaHei UI" in families else "Segoe UI"
        mono = next((f for f in ("Cascadia Mono", "Consolas", "Courier New") if f in families), "Courier New")
        self.ui_font = (ui, 9)
        self.ui_bold = (ui, 9, "bold")
        self.mono_font = (mono, 9)
        self.mono_bold = (mono, 9, "bold")

    def _init_style(self) -> None:
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", font=self.ui_font, background=COLORS["bg"], foreground=COLORS["text"])
        style.configure("TFrame", background=COLORS["bg"])
        style.configure("Panel.TFrame", background=COLORS["panel"])
        style.configure("TLabel", background=COLORS["bg"], foreground=COLORS["text"])
        style.configure("Muted.TLabel", foreground=COLORS["muted"])
        style.configure(
            "TButton",
            padding=(13, 7),
            background=COLORS["bg"],
            foreground=COLORS["text"],
            relief="flat",
            borderwidth=0,
            focuscolor=COLORS["accent_bg"],
        )
        style.map(
            "TButton",
            foreground=[("disabled", COLORS["muted"])],
        )
        style.configure(
            "Accent.TButton",
            foreground="#ffffff",
            background=COLORS["bg"],
            padding=(13, 7),
            relief="flat",
            borderwidth=0,
        )
        style.map("Accent.TButton", foreground=[("disabled", "#e0e7ff")])
        style.configure(
            "TEntry",
            fieldbackground="#ffffff",
            bordercolor=COLORS["border"],
            lightcolor="#ffffff",
            darkcolor="#ffffff",
            padding=(8, 6),
            relief="flat",
        )
        style.configure(
            "TCombobox",
            fieldbackground="#ffffff",
            background="#ffffff",
            bordercolor=COLORS["border"],
            lightcolor="#ffffff",
            darkcolor="#ffffff",
            padding=(6, 4),
            relief="flat",
        )
        style.configure(
            "Filter.TCheckbutton",
            background=COLORS["bg"],
            focuscolor=COLORS["bg"],
        )
        style.configure("TPanedwindow", background=COLORS["bg"])
        style.configure("Sash", sashthickness=8, background=COLORS["border"], relief="flat")
        style.configure("TNotebook", background=COLORS["bg"], borderwidth=0)
        style.configure("TNotebook.Tab", padding=(14, 6))
        style.configure(
            "TLabelframe",
            background=COLORS["bg"],
            relief="flat",
            borderwidth=1,
            bordercolor=COLORS["border"],
            labelmargins=(10, 4, 10, 4),
        )
        style.configure(
            "TLabelframe.Label",
            background=COLORS["bg"],
            foreground=COLORS["muted"],
            font=self.ui_bold,
        )
        style.configure(
            "TScrollbar",
            background="#cbd5e1",
            troughcolor=COLORS["bg"],
            bordercolor=COLORS["bg"],
            arrowcolor=COLORS["muted"],
            relief="flat",
        )
        self._rounded_button_images(style)

    def _rounded_button_images(self, style) -> None:
        try:
            from PIL import Image, ImageDraw, ImageTk
        except Exception:
            return

        def make(fill: str, outline: str):
            image = Image.new("RGBA", (48, 48), (0, 0, 0, 0))
            draw = ImageDraw.Draw(image)
            draw.rounded_rectangle((1, 1, 46, 46), radius=12, fill=fill, outline=outline, width=1)
            return ImageTk.PhotoImage(image)

        try:
            self._style_images = []
            normal = make("#ffffff", "#d5dbe8")
            active = make("#f1f5ff", "#c7d2fe")
            pressed = make("#e0e7ff", "#a5b4fc")
            disabled = make("#f8fafc", "#e5e7eb")
            accent = make(COLORS["accent"], "#4338ca")
            accent_active = make("#4338ca", "#3730a3")
            accent_pressed = make("#3730a3", "#312e81")
            accent_disabled = make("#c7d2fe", "#c7d2fe")
            self._style_images.extend(
                [normal, active, pressed, disabled, accent, accent_active, accent_pressed, accent_disabled]
            )
            style.element_create(
                "CTF.Button", "image", normal,
                ("active", active), ("pressed", pressed), ("disabled", disabled),
                border=12, sticky="nsew",
            )
            style.element_create(
                "CTF.AccentButton", "image", accent,
                ("active", accent_active), ("pressed", accent_pressed), ("disabled", accent_disabled),
                border=12, sticky="nsew",
            )
            button_layout = [
                ("CTF.Button", {
                    "sticky": "nswe",
                    "children": [
                        ("Button.padding", {
                            "sticky": "nswe",
                            "children": [("Button.label", {"sticky": "nswe"})],
                        })
                    ],
                })
            ]
            accent_layout = [
                ("CTF.AccentButton", {
                    "sticky": "nswe",
                    "children": [
                        ("Button.padding", {
                            "sticky": "nswe",
                            "children": [("Button.label", {"sticky": "nswe"})],
                        })
                    ],
                })
            ]
            style.layout("TButton", button_layout)
            style.layout("Accent.TButton", accent_layout)
        except Exception:
            pass

    def _set_window_icon(self) -> None:
        try:
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("YleniaCTFBox")
        except Exception:
            pass
        icon = Path(bundle_dir()) / "assets" / "ylenia.ico"
        if not icon.is_file():
            return
        try:
            self.root.iconbitmap(default=str(icon))
        except Exception:
            try:
                self.root.iconbitmap(str(icon))
            except Exception:
                pass

    def _build(self) -> None:
        self.root.title(f"Ylenia CTF ToolsBox v{__version__} · 多面板 · 拖放文件")
        self._set_window_icon()
        wx, wy, work_w, work_h = self._work_area()
        width = min(max(1200, int(work_w * 0.94)), work_w)
        height = min(max(760, int(work_h * 0.94)), work_h)
        self.root.geometry(
            f"{width}x{height}+{wx + max(0, (work_w - width) // 2)}+{wy + max(0, (work_h - height) // 2)}"
        )
        self.root.minsize(1100, 700)
        self.root.configure(background=COLORS["bg"])
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(1, weight=1)

        self.plugin_menu = tk.Menu(self.root, tearoff=0)
        self._build_menu()
        self._build_top()
        self._build_body()
        self._build_toolbar()
        self._build_status()

    def _work_area(self) -> tuple[int, int, int, int]:
        try:
            import ctypes
            from ctypes import wintypes

            rect = wintypes.RECT()
            if ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(rect), 0):
                return rect.left, rect.top, rect.right - rect.left, rect.bottom - rect.top
        except Exception:
            pass
        return 0, 0, self.root.winfo_screenwidth(), self.root.winfo_screenheight()

    def _build_menu(self) -> None:
        menubar = tk.Menu(self.root)
        file_menu = tk.Menu(menubar, tearoff=0)
        file_menu.add_command(label="选择文件…", accelerator="Ctrl+O", command=self._choose_file)
        file_menu.add_command(label="打开输出目录", command=lambda: open_in_explorer(self.ps.output_for(self.file_var.get().strip())))
        file_menu.add_command(label="编辑 plugins.json", command=self._open_config)
        file_menu.add_command(label="工具路径配置…", command=self._open_tool_paths)
        import_menu = tk.Menu(file_menu, tearoff=0)
        import_menu.add_command(label="补全已有但缺失的工具…", command=self._open_import_missing)
        import_menu.add_command(label="添加工具箱没有的新工具…", command=self._add_custom_tool)
        file_menu.add_cascade(label="导入工具…", menu=import_menu)
        file_menu.add_separator()
        file_menu.add_command(label="导出配置…", command=self._export_config)
        file_menu.add_command(label="导入配置…", command=self._import_config)
        file_menu.add_command(label="重新加载插件", accelerator="Ctrl+R", command=self._reload)
        self.restore_var = tk.BooleanVar(value=bool(self.state.get("restore_sessions", True)))
        file_menu.add_checkbutton(label="启动时恢复上次面板", variable=self.restore_var, command=self._save_state)
        self.output_mode_var = tk.BooleanVar(
            value=str(self.ps.settings.get("output_mode", "input")).lower() == "input"
        )
        file_menu.add_checkbutton(
            label="输出到输入文件同级目录",
            variable=self.output_mode_var,
            command=self._toggle_output_mode,
        )
        file_menu.add_separator()
        file_menu.add_command(label="退出", command=self._on_close)
        menubar.add_cascade(label="文件", menu=file_menu)

        panel_menu = tk.Menu(menubar, tearoff=0)
        panel_menu.add_command(label="取消当前面板", accelerator="Esc", command=self._cancel_current)
        panel_menu.add_command(label="关闭当前面板", accelerator="Ctrl+W", command=self._close_current)
        panel_menu.add_command(label="关闭其他面板", command=self._close_others)
        panel_menu.add_command(label="关闭全部面板", command=self._close_all)
        panel_menu.add_command(label="清空当前输出", accelerator="Ctrl+L", command=self._clear_current)
        panel_menu.add_command(label="导出当前日志…", accelerator="Ctrl+S", command=self._save_current)
        panel_menu.add_separator()
        panel_menu.add_command(label="一键筛查", accelerator="F5", command=self._open_default_preset)
        preset_menu = tk.Menu(panel_menu, tearoff=0)
        for preset in self.ps.presets:
            preset_menu.add_command(
                label=preset.name, command=lambda p=preset: self._open_preset_session(p)
            )
        panel_menu.add_cascade(label="预设", menu=preset_menu)
        menubar.add_cascade(label="面板", menu=panel_menu)

        help_menu = tk.Menu(menubar, tearoff=0)
        help_menu.add_command(label="使用说明", command=self._show_help)
        help_menu.add_command(label="检查更新…", command=self._check_update)
        help_menu.add_command(label="环境自检", command=self._env_check)
        help_menu.add_command(label="关于", command=self._show_about)
        menubar.add_cascade(label="帮助", menu=help_menu)
        self.root.config(menu=menubar)

    def _build_top(self) -> None:
        top = ttk.Frame(self.root, padding=(14, 12, 14, 8))
        top.grid(row=0, column=0, sticky="ew")
        top.columnconfigure(1, weight=1)

        title = ttk.Frame(top)
        title.grid(row=0, column=0, columnspan=6, sticky="ew", pady=(0, 10))
        tk.Label(
            title,
            text="Ylenia CTF ToolsBox",
            background=COLORS["bg"],
            foreground=COLORS["accent"],
            font=(self.ui_font[0], 14, "bold"),
        ).pack(side="left")
        tk.Label(
            title,
            text=f"v{__version__} · 多面板调度台",
            background=COLORS["bg"],
            foreground=COLORS["muted"],
            font=self.ui_font,
        ).pack(side="left", padx=(10, 0))
        self.running_label = ttk.Label(title, text="", style="Muted.TLabel")
        self.running_label.pack(side="right")
        self.sidebar_btn = ttk.Button(title, text="收起侧栏", command=self._toggle_sidebar)
        self.sidebar_btn.pack(side="right", padx=(0, 8))
        ttk.Button(title, text="网页工具", command=self._open_web_toolbox).pack(
            side="right", padx=(0, 8)
        )
        ttk.Button(title, text="快速查找  Ctrl+K", command=self._open_quick_search).pack(
            side="right", padx=(0, 12)
        )

        ttk.Label(top, text="目标文件").grid(row=1, column=0, padx=(0, 8))
        self.file_var = tk.StringVar()
        self.file_entry = ttk.Entry(top, textvariable=self.file_var)
        self.file_entry.grid(row=1, column=1, sticky="ew")
        self.file_entry.bind("<Return>", lambda _e: self._update_file_info())
        ttk.Button(top, text="选择文件", command=self._choose_file).grid(row=1, column=2, padx=6)
        ttk.Button(top, text="批量", command=self._choose_batch).grid(row=1, column=3)
        ttk.Button(top, text="定位", command=self._reveal_file).grid(row=1, column=4, padx=(6, 0))
        ttk.Button(top, text="清空", command=self._clear_file).grid(row=1, column=5, padx=(6, 0))

        self.file_info = ttk.Label(top, text="尚未选择文件", style="Muted.TLabel")
        self.file_info.grid(row=2, column=1, sticky="w", pady=(5, 0))
        ttk.Label(
            top,
            text="可直接把文件拖进窗口 · 单击选中，双击打开面板",
            style="Muted.TLabel",
        ).grid(row=2, column=2, columnspan=4, sticky="e", pady=(5, 0))

    def _toggle_sidebar(self) -> None:
        if self.sidebar_visible:
            self.left_frame.grid_remove()
            self.body_frame.columnconfigure(0, minsize=0)
            self.sidebar_btn.configure(text="展开侧栏")
            self.sidebar_visible = False
        else:
            self.left_frame.grid()
            self.body_frame.columnconfigure(0, minsize=420)
            self.sidebar_btn.configure(text="收起侧栏")
            self.sidebar_visible = True

    def _build_body(self) -> None:
        body = ttk.Frame(self.root)
        body.grid(row=1, column=0, sticky="nsew", padx=12, pady=6)
        body.columnconfigure(0, minsize=420, weight=0)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)
        self.body_frame = body
        self.sidebar_visible = True

        left = ttk.Frame(body, width=420, padding=(0, 0, 8, 0))
        self.left_frame = left
        left.grid(row=0, column=0, sticky="nsew")
        left.grid_propagate(False)
        left.columnconfigure(0, weight=1)
        left.rowconfigure(2, weight=1)

        filters = ttk.Frame(left)
        filters.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        filters.columnconfigure(0, weight=1)
        self.search_var = tk.StringVar()
        search = ttk.Entry(filters, textvariable=self.search_var)
        search.grid(row=0, column=0, sticky="ew")
        self.search_entry = search
        search.bind("<Escape>", self._on_search_escape)
        search.bind("<Down>", lambda _e: self._move_plugin_selection(0))
        self.search_var.trace_add("write", lambda *_: self._schedule_search())
        self.category_var = tk.StringVar(value="全部")
        self.category_box = ttk.Combobox(filters, textvariable=self.category_var, state="readonly", width=12)
        self.category_box.grid(row=0, column=1, padx=(6, 0))
        self.category_box.bind("<<ComboboxSelected>>", self._on_category_changed)
        ttk.Button(filters, text="快速", width=6, command=self._open_quick_search).grid(
            row=0, column=2, padx=(6, 0)
        )

        self.type_filter = "全部"
        self.type_chip_buttons: dict[str, ttk.Button] = {}
        chips = ttk.Frame(filters)
        chips.grid(row=1, column=0, columnspan=3, sticky="ew", pady=(7, 0))
        for index in range(4):
            chips.columnconfigure(index, weight=1)
        for index, label in enumerate(TYPE_FILTERS):
            chip = ttk.Button(
                chips,
                text=label,
                style="TButton",
                command=lambda value=label: self._set_type_filter(value),
            )
            chip.grid(
                row=index // 4,
                column=index % 4,
                sticky="ew",
                padx=(0 if index % 4 == 0 else 3, 0),
                pady=2,
            )
            self.type_chip_buttons[label] = chip

        self.hide_missing_var = tk.BooleanVar(value=bool(self.state.get("hide_missing", False)))
        ttk.Checkbutton(
            chips,
            text="隐藏缺失",
            variable=self.hide_missing_var,
            command=self._refresh_plugin_list,
            takefocus=False,
            style="Filter.TCheckbutton",
        ).grid(row=2, column=0, columnspan=4, sticky="e", pady=(3, 0))

        legend = ttk.Frame(left)
        legend.grid(row=1, column=0, sticky="ew", pady=(0, 4))
        for text, color in (("内置", "#047857"), ("可用", COLORS["accent"]), ("独立", "#6d28d9"), ("缺失", COLORS["muted"])):
            tk.Label(
                legend,
                text=("◆ " if text == "内置" else "▶ " if text == "可用" else "↗ " if text == "独立" else "○ ") + text,
                foreground=color,
                background=COLORS["bg"],
                font=self.ui_font,
            ).pack(side="left", padx=(0, 9))
        self._update_type_chips()

        detail = tk.Frame(
            left,
            background=COLORS["panel"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        detail.grid(row=3, column=0, sticky="ew", pady=(6, 0))
        self.detail_title = tk.Label(
            detail, text="工具说明", anchor="w", background=COLORS["panel"],
            foreground=COLORS["text"], font=self.ui_bold,
        )
        self.detail_title.pack(fill="x", padx=10, pady=(8, 0))
        detail_body = tk.Frame(detail, background=COLORS["panel"])
        detail_body.pack(fill="both", expand=True)
        detail_body.columnconfigure(0, weight=1)
        detail_body.rowconfigure(0, weight=1)
        self.detail_text = tk.Text(
            detail_body,
            height=2,
            wrap="word",
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            background=COLORS["panel"],
            foreground=COLORS["text"],
            selectbackground=COLORS["accent_active"],
            selectforeground=COLORS["text"],
            font=self.ui_font,
            padx=10,
            pady=2,
            spacing1=2,
            spacing3=2,
            cursor="arrow",
            takefocus=0,
        )
        self.detail_text.grid(row=0, column=0, sticky="nsew")
        self.detail_scroll = ttk.Scrollbar(
            detail_body, orient="vertical", command=self.detail_text.yview
        )
        self.detail_scroll.grid(row=0, column=1, sticky="ns")
        self.detail_scroll.grid_remove()
        self.detail_text.configure(yscrollcommand=self.detail_scroll.set)
        self.detail_text.tag_configure("desc", font=self.ui_font, foreground=COLORS["text"])
        self.detail_text.tag_configure("meta", font=self.mono_font, foreground=COLORS["muted"])
        self.detail_text.configure(state="disabled")
        self.detail_text.bind("<MouseWheel>", self._detail_wheel)
        self._set_detail_text("单击工具查看说明；双击打开面板。", "")

        self.scroll = ScrollFrame(left)
        self.scroll.canvas.configure(width=390)
        self.scroll.grid(row=2, column=0, sticky="nsew")

        right = ttk.Frame(body, padding=(8, 0, 0, 0))
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(0, weight=1)

        self.right = right
        self.notebook = TabView(
            right,
            on_close=self._close_session_by_frame,
            on_context=self._show_tab_menu,
            on_select=self._update_title,
            font=self.ui_font,
            bold_font=self.ui_bold,
        )
        self.notebook.grid(row=0, column=0, sticky="nsew")
        self.empty_hint = tk.Label(
            right,
            text="单击左侧插件选中，双击在右侧打开面板\n\n多个面板可以同时运行\n也可以把文件直接拖进窗口",
            justify="center",
            foreground=COLORS["muted"],
            background=COLORS["bg"],
            font=(self.ui_font[0], 11),
        )
        self.tab_menu = tk.Menu(self.root, tearoff=0)
        self.tab_menu.add_command(label="关闭当前面板", command=self._close_current)
        self.tab_menu.add_command(label="关闭其他面板", command=self._close_others)
        self.tab_menu.add_command(label="关闭全部面板", command=self._close_all)
        self.tab_menu.add_separator()
        self.tab_menu.add_command(label="下一个面板  Ctrl+Tab", command=lambda: self._cycle_tab(1))
        self.tab_menu.add_command(label="上一个面板  Ctrl+Shift+Tab", command=lambda: self._cycle_tab(-1))
        self._update_empty_hint()

    def _build_toolbar(self) -> None:
        bar = ttk.Frame(self.root, padding=(12, 4, 12, 2))
        bar.grid(row=2, column=0, sticky="ew")
        ttk.Button(bar, text="一键筛查 ▶", style="Accent.TButton", command=self._open_default_preset).pack(side="left")
        ttk.Button(bar, text="取消当前", command=self._cancel_current).pack(side="left", padx=6)
        ttk.Button(bar, text="关闭面板", command=self._close_current).pack(side="left")
        ttk.Button(bar, text="打开输出目录", command=lambda: open_in_explorer(self.ps.output_for(self.file_var.get().strip()))).pack(side="left", padx=(12, 0))
        ttk.Button(bar, text="环境自检", command=self._env_check).pack(side="left", padx=6)

    def _build_status(self) -> None:
        bar = ttk.Frame(self.root, padding=(12, 2, 12, 8))
        bar.grid(row=3, column=0, sticky="ew")
        bar.columnconfigure(1, weight=1)
        self.status_var = tk.StringVar(value="就绪")
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=110)
        self.progress.grid(row=0, column=0, padx=(0, 10))
        ttk.Label(bar, textvariable=self.status_var, anchor="w").grid(row=0, column=1, sticky="ew")
        self.count_var = tk.StringVar(value="")
        ttk.Label(bar, textvariable=self.count_var, style="Muted.TLabel").grid(row=0, column=2, sticky="e")

    def _bind_keys(self) -> None:
        self.root.bind("<Control-o>", lambda _e: self._choose_file())
        self.root.bind("<Control-r>", lambda _e: self._reload())
        self.root.bind("<Control-s>", lambda _e: self._save_current())
        self.root.bind("<Control-l>", lambda _e: self._clear_current())
        self.root.bind("<Control-w>", lambda _e: self._close_current())
        self.root.bind("<F5>", lambda _e: self._open_default_preset())
        self.root.bind("<Escape>", lambda _e: self._cancel_current())
        self.root.bind("<Control-Return>", lambda _e: self._execute_current())
        self.root.bind("<Control-f>", lambda _e: self._focus_search())
        self.root.bind("<Control-k>", lambda _e: self._open_quick_search())
        self.root.bind("<Control-Tab>", lambda _e: self._cycle_tab(1))
        self.root.bind("<Control-Shift-Tab>", lambda _e: self._cycle_tab(-1))
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._install_text_shortcuts()

    def _install_text_shortcuts(self) -> None:
        for cls in ("TEntry", "Entry", "TCombobox"):
            self.root.bind_class(cls, "<FocusIn>", self._entry_focus, add="+")
            self.root.bind_class(cls, "<KeyRelease>", self._entry_key_release, add="+")
            self.root.bind_class(cls, "<Control-z>", self._entry_undo, add="+")
            self.root.bind_class(cls, "<Control-y>", self._entry_redo, add="+")
            self.root.bind_class(cls, "<Control-Shift-Z>", self._entry_redo, add="+")
            self.root.bind_class(cls, "<Control-a>", self._select_all_text, add="+")
        self.root.bind_class("Text", "<Control-z>", self._text_undo, add="+")
        self.root.bind_class("Text", "<Control-y>", self._text_redo, add="+")
        self.root.bind_class("Text", "<Control-Shift-Z>", self._text_redo, add="+")
        self.root.bind_class("Text", "<Control-a>", self._select_all_text, add="+")

    @staticmethod
    def _entry_focus(event) -> None:
        widget = event.widget
        setattr(widget, "_undo_stack", [widget.get()])
        setattr(widget, "_undo_index", 0)

    @staticmethod
    def _entry_record(widget) -> None:
        value = widget.get()
        stack = getattr(widget, "_undo_stack", None)
        index = getattr(widget, "_undo_index", 0)
        if stack is None:
            setattr(widget, "_undo_stack", [value])
            setattr(widget, "_undo_index", 0)
            return
        if index < len(stack) - 1:
            del stack[index + 1:]
        if not stack or stack[-1] != value:
            stack.append(value)
            if len(stack) > 100:
                del stack[: len(stack) - 100]
            index = len(stack) - 1
        setattr(widget, "_undo_index", index)

    def _entry_key_release(self, event):
        if event.state & 0x4 and event.keysym.lower() in ("z", "y", "a", "c"):
            return None
        self._entry_record(event.widget)
        return None

    def _entry_undo(self, event):
        widget = event.widget
        stack = getattr(widget, "_undo_stack", None)
        index = getattr(widget, "_undo_index", 0)
        if not stack or index <= 0:
            return "break"
        index -= 1
        widget.delete(0, "end")
        widget.insert(0, stack[index])
        widget.icursor("end")
        setattr(widget, "_undo_index", index)
        return "break"

    def _entry_redo(self, event):
        widget = event.widget
        stack = getattr(widget, "_undo_stack", None)
        index = getattr(widget, "_undo_index", 0)
        if not stack or index >= len(stack) - 1:
            return "break"
        index += 1
        widget.delete(0, "end")
        widget.insert(0, stack[index])
        widget.icursor("end")
        setattr(widget, "_undo_index", index)
        return "break"

    def _text_undo(self, event):
        widget = event.widget
        try:
            if str(widget.cget("undo")) not in ("0", "false", ""):
                widget.edit_undo()
        except tk.TclError:
            pass
        return "break"

    def _text_redo(self, event):
        widget = event.widget
        try:
            if str(widget.cget("undo")) not in ("0", "false", ""):
                widget.edit_redo()
        except tk.TclError:
            pass
        return "break"

    def _select_all_text(self, event):
        widget = event.widget
        try:
            if isinstance(widget, tk.Text):
                widget.tag_add("sel", "1.0", "end-1c")
            else:
                widget.selection_range(0, "end")
        except (tk.TclError, AttributeError):
            pass
        return "break"

    def _restore_sessions(self) -> None:
        if not self.restore_var.get():
            return
        saved = self.state.get("sessions") or []
        if not isinstance(saved, list) or not saved:
            return
        restored = 0
        for item in saved[:10]:
            if not isinstance(item, dict) or restored >= 8:
                break
            file_path = str(item.get("file") or "")
            if file_path and not os.path.isfile(file_path):
                continue
            plugin_id = item.get("plugin")
            preset_id = item.get("preset")
            if plugin_id:
                plugin = self.ps.by_id(str(plugin_id))
                if plugin is None:
                    continue
                if plugin.needs_file and not file_path:
                    continue
                session = self._create_plugin_session(plugin, file_path or None)
                for key, value in (item.get("inputs") or {}).items():
                    if key in session.input_vars:
                        session.input_vars[key].set(str(value))
                text = item.get("text") or ""
                if text and session.text_box is not None:
                    session.text_box.delete("1.0", "end")
                    session.text_box.insert("1.0", text)
                self._refresh_preview(session)
                restored += 1
            elif preset_id:
                preset = next((p for p in self.ps.presets if p.id == str(preset_id)), None)
                if preset is None:
                    continue
                session = self._open_preset_session(preset)
                if file_path:
                    session.file_var.set(file_path)
                    self._update_session_file_info(session)
                restored += 1
        if restored:
            self.status_var.set(f"已恢复上次的 {restored} 个面板（可在 文件 菜单关闭）")

    def _setup_dnd(self) -> None:
        if os.name != "nt":
            return
        try:
            from tkinterdnd2 import DND_FILES

            if hasattr(self.root, "drop_target_register") and hasattr(self.root, "dnd_bind"):
                self.root.drop_target_register(DND_FILES)
                self.root.dnd_bind("<<DropEnter>>", self._on_drag_enter)
                self.root.dnd_bind("<<DropLeave>>", self._on_drag_leave)
                self.root.dnd_bind("<<Drop>>", self._on_tkdnd_drop)
                self.drop_hint = tk.Label(
                    self.root,
                    text="松开即可添加文件",
                    background=COLORS["accent"],
                    foreground="#ffffff",
                    font=self.ui_bold,
                    padx=18,
                    pady=8,
                    relief="flat",
                )
                self.dnd = None
                return
        except Exception:
            pass
        try:
            self.root.update_idletasks()
            self.dnd = WindowsDropTarget(self.root, self._on_drop)
        except Exception as exc:
            self.dnd = None
            self.status_var.set(f"拖放不可用（{exc}），请使用「选择文件」")

    def _on_drag_enter(self, _event=None) -> None:
        hint = getattr(self, "drop_hint", None)
        if hint is not None:
            hint.place(relx=0.5, rely=0.055, anchor="n")
            hint.lift()

    def _on_drag_leave(self, _event=None) -> None:
        hint = getattr(self, "drop_hint", None)
        if hint is not None:
            hint.place_forget()

    def _on_tkdnd_drop(self, event) -> None:
        self._on_drag_leave()
        try:
            paths = [str(path) for path in self.root.tk.splitlist(event.data)]
        except Exception:
            paths = [str(event.data)]
        self._on_drop(paths)

    def _update_title(self) -> None:
        session = self._current_session()
        if session and session.title:
            self.root.title(f"{session.title} · Ylenia CTF ToolsBox v{__version__}")
        else:
            self.root.title(f"Ylenia CTF ToolsBox v{__version__} · 多面板 · 拖放文件")

    # ------------------------------------------------------------------ #
    # 状态持久化
    # ------------------------------------------------------------------ #
    def _load_state(self) -> dict:
        import json

        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _apply_state(self) -> None:
        geometry = self.state.get("geometry")
        if isinstance(geometry, str):
            match = re.match(r"(\d+)x(\d+)([+-]\d+)?([+-]\d+)?", geometry)
            if match:
                _wx, _wy, work_w, work_h = self._work_area()
                width = min(int(match.group(1)), max(800, work_w))
                height = min(int(match.group(2)), max(500, work_h))
                if width >= 800 and height >= 500:
                    try:
                        self.root.geometry(f"{width}x{height}")
                    except tk.TclError:
                        pass
        last_file = self.state.get("last_file")
        if last_file and os.path.isfile(last_file):
            self.file_var.set(last_file)
            self._update_file_info()

    def _save_state(self) -> None:
        import json

        sessions = []
        ordered_sessions = []
        try:
            for tab in self.notebook.tabs():
                for session in self.sessions.values():
                    if str(session.frame) == tab:
                        ordered_sessions.append(session)
                        break
        except Exception:
            ordered_sessions = []
        if not ordered_sessions:
            ordered_sessions = list(self.sessions.values())
        for session in ordered_sessions:
            item = {}
            if session.plugin is not None:
                item["plugin"] = session.plugin.id
            elif session.preset is not None:
                item["preset"] = session.preset.id
            else:
                continue
            item["file"] = session.file_var.get().strip() if session.file_var else ""
            item["inputs"] = {key: var.get() for key, var in session.input_vars.items()}
            if session.text_box is not None:
                content = session.text_box.get("1.0", "end-1c")
                if content.strip():
                    item["text"] = content[:2000]
            sessions.append(item)
        data = {
            "geometry": self.root.geometry(),
            "last_file": self.file_var.get().strip(),
            "recent": list(self.recent_ids),
            "favorites": list(self.favorite_ids),
            "hide_missing": bool(self.hide_missing_var.get()),
            "restore_sessions": bool(self.restore_var.get()),
            "sessions": sessions[:10],
        }
        try:
            self.state_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception:
            pass

    # ------------------------------------------------------------------ #
    # 插件列表
    # ------------------------------------------------------------------ #
    def _refresh_resolutions(self) -> None:
        self.resolutions = {
            plugin.id: resolve(plugin, self.ps.tool_paths, self.ps.project_dir, self.ps.extra_paths)
            for plugin in self.ps.plugins
        }
        builtin = sum(1 for r in self.resolutions.values() if r.status == "builtin")
        web_count = sum(1 for r in self.resolutions.values() if r.status == "web")
        external = [r for r in self.resolutions.values() if r.status not in ("builtin", "web")]
        ready = sum(1 for r in external if r.status == "ready")
        self.count_var.set(
            f"内置 {builtin} · 外部 {ready}/{len(external)} · 网页 {web_count} · 共 {len(self.ps.plugins)} 个插件"
        )

    def _schedule_search(self) -> None:
        if self._search_job is not None:
            try:
                self.root.after_cancel(self._search_job)
            except Exception:
                pass
        self._search_job = self.root.after(120, self._refresh_plugin_list)

    def _search_terms(self, query: str) -> list[str]:
        query = query.strip().lower()
        if not query:
            return []
        terms = {query}
        if len(query) >= 2:
            for key, values in SEARCH_ALIASES.items():
                if key in query or query in key:
                    terms.update(values)
        return [item for item in terms if item]

    def _plugin_score(self, plugin: Plugin, terms: list[str]) -> int:
        name = plugin.name.lower()
        identifier = plugin.id.lower()
        desc = (plugin.desc or "").lower()
        category = plugin.category.lower()
        extra = f"{plugin.command or ''} {plugin.op or ''} {plugin.url or ''}".lower()
        best = 0
        for term in terms:
            if not term:
                continue
            if name == term or identifier == term:
                score = 120
            elif name.startswith(term):
                score = 100
            elif term in name:
                score = 90
            elif identifier.startswith(term):
                score = 80
            elif term in identifier:
                score = 70
            elif term in desc:
                score = 55
            elif term in category:
                score = 40
            elif term in extra:
                score = 30
            else:
                score = 0
            best = max(best, score)
        return best

    def _open_web_toolbox(self) -> None:
        existing = getattr(self, "web_window", None)
        if existing is not None and existing.winfo_exists():
            existing.lift()
            existing.focus_force()
            return

        from urllib.parse import urlsplit

        dialog = tk.Toplevel(self.root)
        dialog.title("网页工具箱")
        dialog.transient(self.root)
        dialog.geometry("880x620")
        dialog.minsize(620, 420)
        dialog.configure(background=COLORS["bg"])
        self.web_window = dialog

        frame = ttk.Frame(dialog, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(
            frame,
            text="网页工具箱",
            font=(self.ui_font[0], 14, "bold"),
        ).pack(anchor="w")
        ttk.Label(
            frame,
            text="单击卡片在默认浏览器打开；链接在 plugins.json 里维护。",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(2, 10))

        grid = ttk.Frame(frame)
        grid.pack(fill="both", expand=True)
        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)

        web_plugins = [p for p in self.ps.plugins if p.type == "web"]
        for index, plugin in enumerate(web_plugins):
            host = urlsplit(plugin.url).netloc.replace("www.", "")
            card = tk.Button(
                grid,
                text=f"{plugin.name}\n{host}",
                anchor="w",
                justify="left",
                relief="flat",
                borderwidth=1,
                highlightthickness=0,
                background=COLORS["panel"],
                activebackground="#e0f2fe",
                foreground=COLORS["text"],
                activeforeground=COLORS["accent"],
                font=self.ui_font,
                padx=12,
                pady=9,
                command=lambda p=plugin: self._open_web(p),
            )
            card.grid(
                row=index // 2,
                column=index % 2,
                sticky="ew",
                padx=(0, 8) if index % 2 == 0 else (0, 0),
                pady=(0, 8),
            )
            ToolTip(
                card,
                lambda p=plugin: f"{p.desc}\n{p.url}\n单击打开",
            )

        footer = ttk.Frame(frame)
        footer.pack(fill="x", pady=(10, 0))
        ttk.Label(
            footer,
            text=f"共 {len(web_plugins)} 个网页工具",
            style="Muted.TLabel",
        ).pack(side="left")
        ttk.Button(footer, text="关闭", command=dialog.destroy).pack(side="right")

        def close(*_args) -> None:
            dialog.destroy()
            self.web_window = None

        dialog.protocol("WM_DELETE_WINDOW", close)
        dialog.bind("<Escape>", close)
        dialog.update_idletasks()
        x = max(0, (self.root.winfo_screenwidth() - dialog.winfo_width()) // 2)
        y = max(0, (self.root.winfo_screenheight() - dialog.winfo_height()) // 2 - 30)
        dialog.geometry(f"+{x}+{y}")

    def _open_quick_search(self) -> None:
        existing = getattr(self, "quick_window", None)
        if existing is not None and existing.winfo_exists():
            existing.lift()
            existing.focus_force()
            return

        dialog = tk.Toplevel(self.root)
        dialog.title("快速查找工具")
        dialog.transient(self.root)
        dialog.geometry("720x500")
        dialog.minsize(520, 360)
        dialog.configure(background=COLORS["bg"])
        self.quick_window = dialog

        frame = ttk.Frame(dialog, padding=14)
        frame.pack(fill="both", expand=True)
        frame.rowconfigure(2, weight=1)
        frame.columnconfigure(0, weight=1)

        ttk.Label(frame, text="输入工具名、功能、别名（如 lsb / qr / zip / rsa）").grid(
            row=0, column=0, sticky="w", pady=(0, 6)
        )
        query_var = tk.StringVar()
        entry = ttk.Entry(frame, textvariable=query_var, font=(self.ui_font[0], 12))
        entry.grid(row=1, column=0, sticky="ew", pady=(0, 8))

        listbox = tk.Listbox(
            frame,
            activestyle="none",
            borderwidth=0,
            highlightthickness=1,
            highlightbackground=COLORS["border"],
            background=COLORS["panel"],
            foreground=COLORS["text"],
            selectbackground=COLORS["accent"],
            selectforeground="#ffffff",
            font=self.ui_font,
        )
        scrollbar = ttk.Scrollbar(frame, orient="vertical", command=listbox.yview)
        listbox.configure(yscrollcommand=scrollbar.set)
        listbox.grid(row=2, column=0, sticky="nsew")
        scrollbar.grid(row=2, column=1, sticky="ns")

        hint = ttk.Label(
            frame,
            text="↑/↓ 选择 · Enter 打开 · Esc 关闭",
            style="Muted.TLabel",
        )
        hint.grid(row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))

        results: list[Plugin] = []

        def mark(plugin: Plugin) -> str:
            resolution = self.resolutions.get(plugin.id)
            if plugin.type == "web":
                return "◈"
            if plugin.type == "internal":
                return "◆"
            if plugin.type == "gui":
                return "↗"
            return "▶" if resolution and resolution.available else "○"

        def refresh(*_args) -> None:
            query = query_var.get().strip().lower()
            terms = self._search_terms(query)
            candidates = [p for p in self.ps.plugins if self._plugin_visible(p)]
            if query:
                scored = [(self._plugin_score(p, terms), p) for p in candidates]
                scored = [(score, p) for score, p in scored if score > 0]
                scored.sort(key=lambda item: (-item[0], item[1].name))
                results[:] = [p for _score, p in scored]
            else:
                priority: list[Plugin] = []
                for pid in list(self.recent_ids) + list(self.favorite_ids):
                    plugin = self.ps.by_id(pid)
                    if plugin and plugin in candidates and plugin not in priority:
                        priority.append(plugin)
                rest = [p for p in candidates if p not in priority]
                rest.sort(key=lambda p: (p.type == "web", p.category, p.name))
                results[:] = priority + rest
            listbox.delete(0, "end")
            for plugin in results:
                listbox.insert("end", f" {mark(plugin)}  {plugin.name}    · {plugin.category}")
            if results:
                listbox.selection_set(0)
                listbox.activate(0)

        def close(*_args) -> None:
            try:
                dialog.grab_release()
            except tk.TclError:
                pass
            dialog.destroy()
            self.quick_window = None

        def choose(*_args) -> None:
            selection = listbox.curselection()
            if not selection:
                return
            plugin = results[selection[0]]
            close()
            if plugin.type == "web":
                self._open_web(plugin)
            else:
                self._open_plugin_session(plugin)

        query_var.trace_add("write", refresh)
        entry.bind("<Down>", lambda _e: (listbox.focus_set(), listbox.selection_set(0), "break")[2])
        entry.bind("<Return>", lambda _e: choose())
        entry.bind("<Escape>", close)
        listbox.bind("<Return>", lambda _e: choose())
        listbox.bind("<Double-Button-1>", lambda _e: choose())
        listbox.bind("<Escape>", close)
        dialog.bind("<Escape>", close)
        dialog.protocol("WM_DELETE_WINDOW", close)

        refresh()
        entry.focus_set()
        dialog.grab_set()

    def _refresh_plugin_list(self) -> None:
        self._search_job = None
        self.visible_ids = []
        self.plugin_buttons = {}
        self.plugin_styles = {}
        try:
            scroll_top = self.scroll.canvas.yview()[0]
        except Exception:
            scroll_top = 0.0
        categories = ["全部"] + [
            category
            for category in self.ps.categories()
            if any(p.category == category and p.type != "web" for p in self.ps.plugins)
        ]
        self.category_box.configure(values=categories)
        if self.category_var.get() not in categories:
            self.category_var.set("全部")

        for child in self.scroll.inner.winfo_children():
            child.destroy()

        keyword = self.search_var.get().strip().lower()
        terms = self._search_terms(keyword)
        category = self.category_var.get()
        grouped: dict[str, list[Plugin]] = {}
        matches: list[tuple[int, Plugin]] = []
        for plugin in self.ps.plugins:
            if plugin.type == "web":
                continue
            if not self._matches_type_filter(plugin):
                continue
            if not self._plugin_visible(plugin):
                continue
            if category != "全部" and plugin.category != category:
                continue
            if keyword:
                score = self._plugin_score(plugin, terms)
                if score <= 0:
                    continue
                matches.append((score, plugin))
            else:
                grouped.setdefault(plugin.category, []).append(plugin)

        recent = [self.ps.by_id(pid) for pid in self.recent_ids]
        recent = [
            p for p in recent
            if p is not None and self._plugin_visible(p) and self._matches_type_filter(p)
        ]
        favorites = [self.ps.by_id(pid) for pid in self.favorite_ids]
        favorites = [
            p for p in favorites
            if p is not None and self._plugin_visible(p) and self._matches_type_filter(p)
        ]
        recommended = [
            p for p in self._recommended_plugins()
            if self._plugin_visible(p) and self._matches_type_filter(p)
        ]

        if favorites and not keyword and category == "全部":
            tk.Label(
                self.scroll.inner,
                text="★ 收藏",
                anchor="w",
                font=self.ui_bold,
                foreground="#b45309",
                background=COLORS["panel"],
                padx=6,
                pady=6,
            ).pack(fill="x", pady=(2, 2))
            for plugin in favorites[:8]:
                self._make_plugin_button(plugin)
            tk.Frame(self.scroll.inner, height=1, background=COLORS["border"]).pack(
                fill="x", padx=8, pady=(6, 4)
            )

        if recommended and not keyword and category == "全部":
            tk.Label(
                self.scroll.inner,
                text="★ 推荐（根据当前文件）",
                anchor="w",
                font=self.ui_bold,
                foreground="#92400e",
                background=COLORS["panel"],
                padx=6,
                pady=6,
            ).pack(fill="x", pady=(2, 2))
            for plugin in recommended:
                self._make_plugin_button(plugin)
            tk.Frame(self.scroll.inner, height=1, background=COLORS["border"]).pack(
                fill="x", padx=8, pady=(6, 4)
            )

        recent = [p for p in recent if p not in recommended and p not in favorites][:4]
        if recent and not keyword and category == "全部":
            tk.Label(
                self.scroll.inner,
                text="↺ 最近使用",
                anchor="w",
                font=self.ui_bold,
                foreground=COLORS["muted"],
                background=COLORS["panel"],
                padx=6,
                pady=6,
            ).pack(fill="x", pady=(2, 2))
            for plugin in recent:
                self._make_plugin_button(plugin)
            tk.Frame(self.scroll.inner, height=1, background=COLORS["border"]).pack(
                fill="x", padx=8, pady=(6, 4)
            )

        if keyword:
            matches.sort(key=lambda item: (-item[0], item[1].name))
            tk.Label(
                self.scroll.inner,
                text=f"搜索结果 “{self.search_var.get().strip()}”  ({len(matches)})",
                anchor="w",
                font=self.ui_bold,
                foreground=COLORS["accent"],
                background=COLORS["panel"],
                padx=6,
                pady=8,
            ).pack(fill="x", pady=(4, 2))
            for _score, plugin in matches:
                self._make_plugin_button(plugin)
            self._apply_selection_style()
            try:
                self.scroll.canvas.update_idletasks()
                self.scroll.canvas.yview_moveto(0.0)
            except Exception:
                pass
            return

        if not grouped:
            tk.Label(
                self.scroll.inner,
                text="没有匹配的插件",
                foreground=COLORS["muted"],
                background=COLORS["panel"],
                pady=20,
            ).pack(fill="x")
            self._apply_selection_style()
            return

        for cat, plugins in grouped.items():
            header = tk.Label(
                self.scroll.inner,
                text=f"{cat}  ({len(plugins)})",
                anchor="w",
                font=self.ui_bold,
                foreground=COLORS["muted"],
                background=COLORS["panel"],
                padx=6,
                pady=6,
            )
            header.pack(fill="x", pady=(8, 2))
            for plugin in plugins:
                self._make_plugin_button(plugin)

        self._apply_selection_style()
        try:
            self.scroll.canvas.update_idletasks()
            self.scroll.canvas.yview_moveto(scroll_top)
        except Exception:
            pass

    def _matches_type_filter(self, plugin: Plugin) -> bool:
        categories = TYPE_FILTERS.get(getattr(self, "type_filter", "全部"))
        return not categories or plugin.category in categories

    def _update_type_chips(self) -> None:
        buttons = getattr(self, "type_chip_buttons", {})
        active = getattr(self, "type_filter", "全部")
        for label, button in buttons.items():
            selected = label == active
            try:
                button.configure(style="Accent.TButton" if selected else "TButton")
            except Exception:
                pass

    def _set_type_filter(self, label: str) -> None:
        self.type_filter = label
        self.category_var.set("全部")
        self._update_type_chips()
        self._refresh_plugin_list()
        try:
            self.scroll.canvas.yview_moveto(0.0)
        except Exception:
            pass
        self.status_var.set(f"类型筛选: {label}")

    def _on_category_changed(self, _event=None) -> None:
        self.type_filter = "全部"
        self._update_type_chips()
        self._refresh_plugin_list()

    def _plugin_visible(self, plugin: Plugin) -> bool:
        if not self.hide_missing_var.get():
            return True
        if plugin.type in ("internal", "web"):
            return True
        resolution = self.resolutions.get(plugin.id)
        return resolution is None or resolution.status != "missing"

    def _set_detail_text(self, desc: str, meta: str) -> None:
        widget = self.detail_text
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", desc, "desc")
        if meta:
            widget.insert("end", "\n" + meta, "meta")
        widget.configure(state="disabled")
        self._resize_detail()
        try:
            self.detail_text.after_idle(self._resize_detail)
        except Exception:
            pass

    def _detail_wheel(self, event) -> str:
        if self.detail_text.yview()[1] < 0.999:
            self.detail_text.yview_scroll(int(-event.delta / 120), "units")
        return "break"

    def _resize_detail(self) -> None:
        try:
            self.detail_text.update_idletasks()
            count = self.detail_text.count("1.0", "end-1c", "displaylines")
            lines = int(count[0]) if count else 2
        except Exception:
            lines = 2
        lines = max(2, lines)
        maximum = 8
        self.detail_text.configure(height=min(lines, maximum))
        self.detail_text.update_idletasks()
        try:
            overflow = self.detail_text.yview()[1] < 0.999
        except Exception:
            overflow = lines > maximum
        if overflow:
            self.detail_scroll.grid()
        else:
            self.detail_scroll.grid_remove()

    def _show_detail(self, plugin: Plugin) -> None:
        try:
            top = self.scroll.canvas.canvasy(0)
            total = max(1, self.scroll.inner.winfo_height())
        except Exception:
            top, total = 0, 1
        resolution = self.resolutions.get(plugin.id)
        status = resolution.label if resolution else ""
        self.detail_title.configure(text=f"{plugin.name}   [{plugin.type}]")
        desc = plugin.desc or "（没有说明）"
        if plugin.type == "web":
            meta = f"网页: {plugin.url}\n单击直接打开浏览器"
        elif plugin.type == "internal":
            meta = f"内置操作: {plugin.op}   ·   {plugin.category}   ·   {status}"
        else:
            meta = f"{status}   ·   {plugin.category}"
            if resolution and resolution.path:
                meta += f"\n{resolution.path}"
            elif resolution:
                meta += f"\n{resolution.detail}"
                if resolution.status == "missing":
                    meta += "\n未安装：文件 → 导入工具… → 补全已有但缺失的工具，或把程序放到 tools/ 目录"
        self._set_detail_text(desc, meta)
        try:
            self.scroll.canvas.update_idletasks()
            self.scroll.canvas.yview_moveto(max(0.0, min(1.0, top / total)))
        except Exception:
            pass

    def _select_plugin(self, plugin: Plugin) -> None:
        self.selected_plugin_id = plugin.id
        self._apply_selection_style()
        self._show_detail(plugin)
        resolution = self.resolutions.get(plugin.id)
        status = resolution.label if resolution else ""
        if plugin.type == "web":
            self.status_var.set(f"{plugin.name} · 单击打开网页")
        else:
            self.status_var.set(f"{plugin.name} · {status} · 双击打开面板")
        buttons = self.plugin_buttons.get(plugin.id) or []
        if buttons:
            buttons[0].focus_set()

    def _hover_plugin(self, plugin: Plugin, entering: bool) -> None:
        if plugin.id == self.selected_plugin_id:
            return
        style = self.plugin_styles.get(plugin.id)
        if not style:
            return
        base_bg, _fg, _selected, hover = style
        target = hover if entering else base_bg
        for button in self.plugin_buttons.get(plugin.id, []):
            try:
                button.configure(background=target)
            except tk.TclError:
                pass

    def _apply_selection_style(self) -> None:
        for plugin_id, buttons in self.plugin_buttons.items():
            style = self.plugin_styles.get(plugin_id)
            if not style:
                continue
            base_bg, _fg, selected_bg, _hover = style
            target = selected_bg if plugin_id == self.selected_plugin_id else base_bg
            for button in buttons:
                try:
                    button.configure(background=target)
                except tk.TclError:
                    pass

    def _move_plugin_selection(self, delta: int) -> str:
        if not self.visible_ids:
            return "break"
        try:
            index = self.visible_ids.index(self.selected_plugin_id)
        except ValueError:
            index = 0
        index = max(0, min(len(self.visible_ids) - 1, index + delta))
        plugin = self.ps.by_id(self.visible_ids[index])
        if plugin is not None:
            self._select_plugin(plugin)
            self._scroll_to_plugin(plugin)
        return "break"

    def _scroll_to_plugin(self, plugin: Plugin) -> None:
        buttons = self.plugin_buttons.get(plugin.id) or []
        if not buttons:
            return
        button = buttons[0]
        try:
            self.scroll.canvas.update_idletasks()
            total = max(1, self.scroll.inner.winfo_height())
            top = self.scroll.canvas.canvasy(0)
            view = self.scroll.canvas.winfo_height()
            y = button.winfo_y()
            height = button.winfo_height()
            if y < top:
                self.scroll.canvas.yview_moveto(max(0.0, y / total))
            elif y + height > top + view:
                self.scroll.canvas.yview_moveto(max(0.0, (y + height - view) / total))
        except Exception:
            pass

    def _open_web(self, plugin: Plugin) -> None:
        self._show_detail(plugin)
        url = plugin.url or ""
        if not url:
            self.status_var.set("这个网页插件没有配置 URL")
            return
        try:
            webbrowser.open(url)
            self.status_var.set(f"已在浏览器打开: {plugin.name}  {url}")
        except Exception as exc:
            self.status_var.set(f"无法打开浏览器: {exc}")

    def _on_plugin_right_click(self, event, plugin: Plugin) -> None:
        self._select_plugin(plugin)
        menu = self.plugin_menu
        menu.delete(0, "end")
        menu.add_command(label="打开面板", command=lambda p=plugin: self._open_plugin_session(p))
        label = "取消收藏" if plugin.id in self.favorite_ids else "收藏到顶部"
        menu.add_command(label=label, command=lambda p=plugin: self._toggle_favorite(p))
        menu.add_separator()
        menu.add_command(label="复制工具路径", command=lambda p=plugin: self._copy_tool_path(p))
        menu.add_command(label="编辑 plugins.json", command=self._open_config)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _toggle_favorite(self, plugin: Plugin) -> None:
        if plugin.id in self.favorite_ids:
            self.favorite_ids.remove(plugin.id)
            self.status_var.set(f"已取消收藏: {plugin.name}")
        else:
            self.favorite_ids.insert(0, plugin.id)
            self.status_var.set(f"已收藏: {plugin.name}")
        del self.favorite_ids[12:]
        self._save_state()
        self._refresh_plugin_list()

    def _copy_tool_path(self, plugin: Plugin) -> None:
        resolution = self.resolutions.get(plugin.id)
        text = resolution.path if resolution and resolution.path else (plugin.exe or plugin.command)
        if not text:
            self.status_var.set("这个插件没有可复制的路径")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.status_var.set("已复制工具路径")

    def _remember_plugin(self, plugin: Plugin) -> None:
        if plugin.id in self.recent_ids:
            self.recent_ids.remove(plugin.id)
        self.recent_ids.insert(0, plugin.id)
        del self.recent_ids[8:]

    def _recommended_plugins(self) -> list[Plugin]:
        kind = self.file_kind or ""
        if not kind:
            return []
        ids: list[str] = []
        for key, group in RECOMMEND_RULES:
            if key in kind:
                ids = list(group)
                break
        if not ids:
            ids = ["in_filetype", "in_strings", "in_magic", "in_flagscan", "in_entropy"]
        plugins: list[Plugin] = []
        for plugin_id in ids:
            plugin = self.ps.by_id(plugin_id)
            if plugin is not None and plugin not in plugins:
                plugins.append(plugin)
        available = [
            p for p in plugins if p.type == "internal" or (self.resolutions.get(p.id) and self.resolutions[p.id].available)
        ]
        unavailable = [p for p in plugins if p not in available]
        return (available + unavailable)[:9]

    def _make_plugin_button(self, plugin: Plugin) -> None:
        res = self.resolutions.get(plugin.id)
        if plugin.type == "internal":
            prefix, bg, fg, selected, hover = "◆", "#ecfdf5", "#047857", "#a7f3d0", "#d1fae5"
        elif plugin.type == "web":
            prefix, bg, fg, selected, hover = "◈", "#f0f9ff", "#0369a1", "#bae6fd", "#e0f2fe"
        elif plugin.type == "gui" and res and res.available:
            prefix, bg, fg, selected, hover = "↗", "#f5f3ff", "#6d28d9", "#ddd6fe", "#ede9fe"
        elif res and res.available:
            prefix, bg, fg, selected, hover = "▶", "#eef2ff", "#3730a3", "#c7d2fe", "#e0e7ff"
        else:
            prefix, bg, fg, selected, hover = "○", "#f8fafc", "#94a3b8", "#e2e8f0", "#f1f5f9"

        label = f"{prefix} {plugin.name}"
        if plugin.type == "gui" and "GUI" not in plugin.name.upper():
            label += "  (GUI)"
        elif plugin.type == "cmd_input" and "需输入" not in plugin.name:
            label += "  (需输入)"

        btn = tk.Button(
            self.scroll.inner,
            text=label,
            anchor="w",
            justify="left",
            relief="flat",
            bd=0,
            padx=10,
            pady=6,
            wraplength=310,
            font=self.ui_font,
            background=bg,
            foreground=fg,
            activebackground=COLORS["accent_active"],
            activeforeground="#1e3a8a",
            cursor="hand2",
        )
        btn.pack(fill="x", padx=5, pady=(2, 0))
        self.plugin_buttons.setdefault(plugin.id, []).append(btn)
        self.plugin_styles[plugin.id] = (bg, fg, selected, hover)
        if plugin.id not in self.visible_ids:
            self.visible_ids.append(plugin.id)
        widgets = [btn]
        description = " ".join((plugin.desc or "").split())
        if description:
            if len(description) > 46:
                description = description[:45].rstrip() + "…"
            desc_label = tk.Label(
                self.scroll.inner,
                text=description,
                anchor="w",
                justify="left",
                padx=10,
                pady=0,
                wraplength=320,
                font=(self.ui_font[0], 8),
                background=bg,
                foreground=COLORS["muted"],
                cursor="hand2",
            )
            desc_label.pack(fill="x", padx=5, pady=(0, 4))
            widgets.append(desc_label)
        if plugin.type == "web":
            for widget in widgets:
                widget.bind("<Button-1>", lambda _e, p=plugin: self._open_web(p))
                widget.bind("<Return>", lambda _e, p=plugin: self._open_web(p))
        else:
            for widget in widgets:
                widget.bind("<Button-1>", lambda _e, p=plugin: self._select_plugin(p))
                widget.bind("<Double-Button-1>", lambda _e, p=plugin: self._open_plugin_session(p))
                widget.bind("<Return>", lambda _e, p=plugin: self._open_plugin_session(p))
                widget.bind("<Up>", lambda _e: self._move_plugin_selection(-1))
                widget.bind("<Down>", lambda _e: self._move_plugin_selection(1))
                widget.bind("<Button-3>", lambda e, p=plugin: self._on_plugin_right_click(e, p))
        for widget in widgets:
            widget.bind("<Enter>", lambda _e, p=plugin: self._hover_plugin(p, True))
            widget.bind("<Leave>", lambda _e, p=plugin: self._hover_plugin(p, False))
            ToolTip(widget, lambda p=plugin: self._tooltip_text(p))
        for extra in widgets[1:]:
            self.plugin_buttons[plugin.id].append(extra)

    def _tooltip_text(self, plugin: Plugin) -> str:
        res = self.resolutions.get(plugin.id)
        lines = [f"{plugin.name}   [{plugin.type}]"]
        if plugin.desc:
            lines.append(plugin.desc)
        lines.append(f"分类: {plugin.category}")
        if res:
            lines.append(f"状态: {res.label}" + (f" · {res.detail}" if res.detail else ""))
            if res.path:
                lines.append(f"程序: {res.path}")
        if plugin.type == "web":
            lines.append("网址: " + plugin.url)
            lines.append("单击直接在浏览器打开")
            return "\n".join(lines)
        if plugin.command:
            lines.append("命令: " + plugin.command)
        if plugin.type == "internal":
            lines.append(f"内置操作: {plugin.op}")
        if not plugin.needs_file:
            lines.append("输入: 无需文件（启动后在工具里手动载入）")
        elif plugin.source == "text":
            lines.append("输入: 直接输入文本（无需目标文件）")
        elif plugin.source == "either":
            lines.append("输入: 目标文件，或直接粘贴文本")
        if plugin.inputs:
            lines.append("参数: " + ", ".join(f.key for f in plugin.inputs))
        return "\n".join(lines)

    # ------------------------------------------------------------------ #
    # 会话 / 面板
    # ------------------------------------------------------------------ #
    def _current_session(self) -> Session | None:
        try:
            selected = self.notebook.select()
        except tk.TclError:
            return None
        if not selected:
            return None
        for session in self.sessions.values():
            if str(session.frame) == selected:
                return session
        return None

    def _unique_title(self, base: str) -> str:
        count = self.title_counts.get(base, 0) + 1
        self.title_counts[base] = count
        return base if count == 1 else f"{base} #{count}"

    def _add_session(self, session: Session) -> None:
        self.sessions[session.sid] = session
        self.notebook.add(session.frame, text=session.title)
        self.notebook.select(session.frame)
        self._update_empty_hint()
        self._update_title()

    def _update_empty_hint(self) -> None:
        if self.sessions:
            self.empty_hint.place_forget()
        else:
            self.empty_hint.place(relx=0.5, rely=0.42, anchor="center")

    def _open_plugin_session(self, plugin: Plugin) -> Session:
        self._remember_plugin(plugin)
        if len(self.batch_files) > 1 and plugin.needs_file and plugin.source != "text":
            files = self.batch_files[:10]
            self.batch_files = []
            session = None
            for path in files:
                session = self._create_plugin_session(plugin, path)
            self.status_var.set(f"已为 {len(files)} 个文件打开「{plugin.name}」面板")
            return session
        return self._create_plugin_session(plugin)

    def _create_plugin_session(self, plugin: Plugin, file_path: str | None = None) -> Session:
        self.sid_counter += 1
        title = plugin.name if not file_path else f"{plugin.name} · {Path(file_path).name}"
        session = Session(sid=f"s{self.sid_counter}", plugin=plugin, title=self._unique_title(title))
        self._build_plugin_session(session)
        self._add_session(session)
        if file_path:
            session.file_var.set(file_path)
            self._update_session_file_info(session)
            self._refresh_preview(session)
        return session

    def _open_preset_session(self, preset: Preset) -> Session:
        self.sid_counter += 1
        session = Session(sid=f"s{self.sid_counter}", preset=preset, title=self._unique_title(f"预设: {preset.name}"))
        self._build_preset_session(session)
        self._add_session(session)
        return session

    def _build_session_shell(self, session: Session) -> tuple[ttk.Frame, ttk.Frame]:
        frame = ttk.Frame(self.notebook.content, padding=8)
        head = ttk.Frame(frame)
        head.pack(fill="x")
        session.head = head
        session.frame = frame
        session.status_var = tk.StringVar(value="等待执行")
        session.file_var = tk.StringVar(value=self.file_var.get().strip())

        tk.Label(
            head,
            text=session.title,
            font=self.ui_bold,
            background=COLORS["bg"],
            foreground=COLORS["text"],
        ).pack(side="left")
        tk.Label(
            head,
            textvariable=session.status_var,
            background=COLORS["bg"],
            foreground=COLORS["muted"],
            font=self.ui_font,
        ).pack(side="left", padx=10)
        close_btn = ttk.Button(head, text="✕", width=3, command=lambda s=session: self._close_session(s))
        close_btn.pack(side="right", padx=(6, 0))
        ToolTip(close_btn, lambda: "关闭这个面板（Ctrl+W）")
        session.collapse_btn = ttk.Button(head, text="收起配置", command=lambda s=session: self._toggle_config(s))
        session.collapse_btn.pack(side="right")

        paned = ttk.Panedwindow(frame, orient=tk.HORIZONTAL)
        paned.pack(fill="both", expand=True, pady=(6, 0))
        config = ScrollFrame(paned)
        output_pane = ttk.Frame(paned)
        paned.add(config, weight=0)
        paned.add(output_pane, weight=1)
        session.paned = paned
        session.config = config
        session.config_inner = config.inner
        config = config.inner
        session.output_pane = output_pane
        split = ttk.Panedwindow(output_pane, orient=tk.VERTICAL)
        split.pack(fill="both", expand=True)
        gallery = tk.Frame(split, background=COLORS["panel"], height=0)
        gallery.pack_propagate(False)
        split.add(gallery, weight=0)
        session.output_split = split
        session.gallery_frame = gallery
        def set_sash(_event=None):
            if session.sash_initialized or paned.winfo_width() < 300:
                return
            session.sash_initialized = True
            try:
                paned.sashpos(0, min(session.config_width, max(200, paned.winfo_width() // 2)))
            except Exception:
                pass

        paned.bind("<Configure>", set_sash, add="+")
        try:
            frame.after(200, set_sash)
        except Exception:
            pass
        return frame, config

    def _plugin_meta(self, plugin: Plugin, resolution) -> str:
        type_labels = {
            "internal": "内置",
            "cmd": "外部命令",
            "cmd_input": "外部命令（需参数）",
            "gui": "独立 GUI",
            "web": "网页",
        }
        status = resolution.label if resolution else ""
        lines = [f"分类: {plugin.category}   ·   类型: {type_labels.get(plugin.type, plugin.type)}   ·   状态: {status}"]
        if plugin.source == "text":
            lines.append("输入: 直接文本，不需要目标文件")
        elif plugin.source == "either":
            lines.append("输入: 目标文件，或直接粘贴文本")
        elif plugin.needs_file:
            lines.append("输入: 目标文件")
        else:
            lines.append("输入: 无需目标文件")
        if plugin.inputs:
            lines.append("参数: " + " / ".join(field.title for field in plugin.inputs))
        if plugin.requires:
            lines.append("依赖: " + " ; ".join(plugin.requires))
        if plugin.type != "internal" and resolution and resolution.status == "missing":
            lines.append("未安装：文件 → 导入工具… → 补全已有但缺失的工具，或把程序放到 tools/ 目录")
        return "\n".join(lines)

    def _bind_responsive_wrap(self, label, container, padding: int = 24) -> None:
        def update(event):
            try:
                label.configure(wraplength=max(160, event.width - padding))
            except tk.TclError:
                pass

        container.bind("<Configure>", update, add="+")
        try:
            update(type("E", (), {"width": container.winfo_width()})())
        except Exception:
            pass

    def _build_plugin_help(self, parent, session: Session) -> None:
        plugin = session.plugin
        resolution = self.resolutions.get(plugin.id) if plugin else None
        text = (plugin.desc or "（没有说明）") + "\n" + self._plugin_meta(plugin, resolution)
        box = ttk.LabelFrame(parent, text="工具说明", padding=6)
        box.pack(fill="x", pady=2)
        label = ttk.Label(box, text=text, justify="left", wraplength=1000)
        label.pack(anchor="w")
        self._bind_responsive_wrap(label, box, padding=20)
        session.help_text = text

    def _build_image_preview(self, parent, session: Session) -> None:
        frame = tk.Frame(parent, background=COLORS["panel"], height=0)
        frame.pack(fill="x", pady=(0, 2))
        frame.pack_propagate(False)
        header = tk.Label(
            frame, text="图片预览", anchor="w", background=COLORS["panel"],
            foreground=COLORS["muted"], font=self.ui_bold,
        )
        header.pack(fill="x", padx=6, pady=(4, 0))
        label = tk.Label(frame, background=COLORS["panel"], anchor="center")
        label.pack(fill="both", expand=True, padx=6, pady=(2, 4))
        label.bind("<Button-1>", lambda _e, s=session: self._open_preview_file(s))
        session.preview_frame = frame
        session.preview_header = header
        session.preview_label = label
        session.preview_photo = None
        session.preview_source = None

    def _open_preview_file(self, session: Session) -> None:
        path = session.file_var.get().strip() if session.file_var is not None else ""
        if path and os.path.isfile(path):
            try:
                os.startfile(path)
            except Exception:
                open_in_explorer(str(Path(path).parent))

    def _update_image_preview(self, session: Session) -> None:
        frame = getattr(session, "preview_frame", None)
        label = getattr(session, "preview_label", None)
        if frame is None or label is None:
            return
        path = session.file_var.get().strip() if session.file_var is not None else ""
        if not path or not os.path.isfile(path):
            session.preview_source = None
            session.preview_photo = None
            label.configure(image="", text="")
            frame.configure(height=0)
            return
        try:
            stat = os.stat(path)
            source = (path, stat.st_mtime_ns, stat.st_size)
            if source == getattr(session, "preview_source", None):
                return
            from PIL import Image, ImageOps, ImageTk
            import io

            data = Path(path).read_bytes()
            try:
                image = Image.open(io.BytesIO(data))
                image.seek(0)
                image.load()
            except Exception:
                image = None
                for signature in (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF8", b"BM"):
                    offset = data.find(signature)
                    if offset > 0:
                        try:
                            image = Image.open(io.BytesIO(data[offset:]))
                            image.seek(0)
                            image.load()
                            break
                        except Exception:
                            image = None
                if image is None:
                    raise ValueError("not an image")
            image = ImageOps.exif_transpose(image)
            image.thumbnail((460, 280), Image.LANCZOS)
            if image.mode == "P":
                image = image.convert("RGBA")
            photo = ImageTk.PhotoImage(image)
            session.preview_photo = photo
            session.preview_source = source
            session.preview_header.configure(
                text=f"图片预览 · {image.width} x {image.height}（单击打开原图）"
            )
            label.configure(image=photo, text="")
            frame.configure(height=min(320, photo.height() + 34))
        except Exception:
            session.preview_source = None
            session.preview_photo = None
            label.configure(image="", text="")
            frame.configure(height=0)

    def _build_action_bar(self, session: Session, plugin: Plugin | None, mode: str) -> None:
        actions = ttk.Frame(getattr(session, "config_inner", None) or session.config)
        actions.pack(fill="x", pady=(0, 6))
        if mode == "gui":
            session.exec_btn = ttk.Button(
                actions, text="启动工具", style="Accent.TButton", command=lambda s=session: self._execute_session(s)
            )
            session.exec_btn.pack(side="left")
            ttk.Button(actions, text="程序目录", command=lambda: self._reveal_program(plugin)).pack(side="left", padx=(6, 0))
            ttk.Button(actions, text="输出目录", command=lambda s=session: self._open_session_output(s)).pack(side="left", padx=(6, 0))
            ttk.Button(actions, text="关闭面板", command=lambda s=session: self._close_session(s)).pack(side="right")
            return
        label = "执行预设" if mode == "preset" else "执行"
        session.exec_btn = ttk.Button(
            actions, text=label, style="Accent.TButton", command=lambda s=session: self._execute_session(s)
        )
        session.exec_btn.pack(side="left")
        session.cancel_btn = ttk.Button(
            actions, text="取消", command=lambda s=session: self._cancel_session(s), state="disabled"
        )
        session.cancel_btn.pack(side="left", padx=(6, 0))
        ttk.Button(actions, text="清空输出", command=lambda s=session: self._clear_output(s)).pack(side="left", padx=(6, 0))
        if mode == "plugin":
            ttk.Button(actions, text="复制命令", command=lambda s=session: self._copy_command(s)).pack(side="left", padx=(6, 0))
        ttk.Button(actions, text="输出目录", command=lambda s=session: self._open_session_output(s)).pack(side="left", padx=(6, 0))

    def _build_plugin_session(self, session: Session) -> None:
        plugin = session.plugin
        if plugin.type == "gui":
            self._build_gui_session(session)
            return
        frame, config = self._build_session_shell(session)
        self._build_action_bar(session, plugin, "plugin")
        self._build_plugin_help(config, session)

        preview_box = ttk.LabelFrame(config, text="将执行", padding=6)
        preview_box.pack(fill="x", pady=2)
        preview_box.columnconfigure(0, weight=1)
        preview = tk.Text(
            preview_box,
            height=2,
            width=30,
            wrap="word",
            font=self.mono_font,
            background="#f8fafc",
            foreground="#0f172a",
            relief="flat",
            padx=5,
            pady=3,
            state="disabled",
        )
        preview.grid(row=0, column=0, sticky="ew")
        session.preview = preview


        resolution = self.resolutions.get(plugin.id)
        if plugin.type != "internal" and resolution and resolution.status == "missing":
            missing_label = tk.Label(
                config,
                text="⚠ 未找到程序：" + resolution.detail + "（可把工具加入 PATH 或在 tool_paths 指定；仍可点执行尝试）",
                foreground=COLORS["warn"],
                background=COLORS["bg"],
                anchor="w",
                justify="left",
                wraplength=900,
                font=self.ui_font,
            )
            missing_label.pack(fill="x", pady=(0, 3))
            self._bind_responsive_wrap(missing_label, config)
            ttk.Button(
                config, text="导入程序…", command=self._open_import_missing
            ).pack(anchor="w", pady=(0, 6))

        if plugin.source != "text" and plugin.needs_file:
            box = ttk.LabelFrame(config, text="目标文件", padding=6)
            box.pack(fill="x", pady=2)
            box.columnconfigure(0, weight=1)
            ttk.Entry(box, textvariable=session.file_var).grid(row=0, column=0, sticky="ew")
            ttk.Button(box, text="选择…", command=lambda s=session: self._browse_for(s)).grid(
                row=0, column=1, padx=(6, 0)
            )
            ttk.Button(box, text="清除", command=lambda s=session: self._set_session_file(s, "")).grid(
                row=0, column=2, padx=(4, 0)
            )
            info = ttk.Label(box, text="", style="Muted.TLabel")
            info.grid(row=1, column=0, columnspan=3, sticky="w", pady=(3, 0))
            session.file_info = info

        if plugin.source != "file":
            box = ttk.LabelFrame(config, text="直接输入文本（与文件二选一）", padding=6)
            box.pack(fill="x", pady=2)
            box.columnconfigure(0, weight=1)
            text_box = tk.Text(box, height=4, width=30, wrap="word", font=self.mono_font, undo=True)
            text_box.grid(row=0, column=0, sticky="ew")
            ttk.Label(
                box,
                text="留空则使用上面的文件；支持 0x… / hex:… / \\x41 写法",
                style="Muted.TLabel",
            ).grid(row=1, column=0, sticky="w", pady=(3, 0))
            text_box.bind("<<Modified>>", lambda _e, s=session: self._on_text_modified(s))
            session.text_box = text_box

        if plugin.inputs:
            box = ttk.LabelFrame(config, text="参数", padding=6)
            box.pack(fill="x", pady=2)
            box.columnconfigure(1, weight=1)
            for index, field in enumerate(plugin.inputs):
                ttk.Label(box, text=field.title, anchor="w").grid(
                    row=index * 2, column=0, sticky="w", padx=(0, 8), pady=(2, 0)
                )
                var = tk.StringVar(value=field.default)
                session.input_vars[field.key] = var
                var.trace_add("write", lambda *_: self._refresh_preview(session))
                entry = ttk.Entry(box, textvariable=var)
                if field.secret:
                    entry.configure(show="*")
                entry.grid(row=index * 2, column=1, sticky="ew", pady=(2, 0))
                if field.hint:
                    ttk.Label(box, text=field.hint, style="Muted.TLabel").grid(
                        row=index * 2 + 1, column=1, sticky="w", pady=(0, 3)
                    )




        self._build_image_preview(config, session)
        self._build_output_area(session, session.output_split or session.output_pane or frame)

        session.file_var.trace_add("write", lambda *_: self._update_session_file_info(session))
        self._update_session_file_info(session)
        self._refresh_preview(session)

    def _build_gui_session(self, session: Session) -> None:
        plugin = session.plugin
        frame, config = self._build_session_shell(session)
        resolution = self.resolutions.get(plugin.id)
        self._build_action_bar(session, plugin, "gui")

        card = tk.Frame(
            config,
            background=COLORS["panel"],
            highlightbackground=COLORS["border"],
            highlightthickness=1,
        )
        card.pack(fill="x", pady=(0, 6))
        inner = tk.Frame(card, background=COLORS["panel"])
        inner.pack(fill="x", padx=16, pady=14)
        tk.Label(
            inner,
            text="↗ 独立窗口程序",
            background=COLORS["panel"],
            foreground="#6d28d9",
            font=self.ui_bold,
        ).pack(anchor="w")
        desc_label = tk.Label(
            inner,
            text=plugin.desc or plugin.name,
            background=COLORS["panel"],
            foreground=COLORS["text"],
            wraplength=900,
            justify="left",
        )
        desc_label.pack(anchor="w", pady=(5, 4))
        meta_label = tk.Label(
            inner,
            text=self._plugin_meta(plugin, resolution),
            background=COLORS["panel"],
            foreground=COLORS["muted"],
            wraplength=900,
            justify="left",
        )
        meta_label.pack(anchor="w", pady=(0, 8))
        self._bind_responsive_wrap(desc_label, inner)
        self._bind_responsive_wrap(meta_label, inner)
        try:
            argv = build_argv(
                plugin,
                file_path=session.file_var.get().strip() if session.file_var else "",
                outdir=self.ps.output_for(session.file_var.get().strip() if session.file_var else ""),
                project_dir=self.ps.project_dir,
                inputs={},
            )
            if resolution and resolution.status == "ready" and resolution.path:
                argv[0] = resolution.path
            program = describe_command(argv)
        except Exception:
            program = resolution.path if resolution and resolution.path else (plugin.command or "未找到程序")
        command_label = tk.Label(
            inner,
            text="启动命令: " + program,
            background=COLORS["panel"],
            foreground=COLORS["muted"],
            wraplength=900,
            justify="left",
        )
        command_label.pack(anchor="w")
        note_label = tk.Label(
            inner,
            text="启动后会打开工具自己的窗口；关闭本面板不会结束它。",
            background=COLORS["panel"],
            foreground=COLORS["warn"],
            wraplength=900,
            justify="left",
        )
        note_label.pack(anchor="w", pady=(4, 0))
        self._bind_responsive_wrap(command_label, inner)
        self._bind_responsive_wrap(note_label, inner)

        if plugin.needs_file:
            box = ttk.LabelFrame(config, text="目标文件（会传给工具）", padding=6)
            box.pack(fill="x", pady=2)
            box.columnconfigure(0, weight=1)
            ttk.Entry(box, textvariable=session.file_var).grid(row=0, column=0, sticky="ew")
            ttk.Button(box, text="选择…", command=lambda s=session: self._browse_for(s)).grid(
                row=0, column=1, padx=(6, 0)
            )
            ttk.Button(box, text="清除", command=lambda s=session: self._set_session_file(s, "")).grid(
                row=0, column=2, padx=(4, 0)
            )
            info = ttk.Label(box, text="", style="Muted.TLabel")
            info.grid(row=1, column=0, columnspan=3, sticky="w", pady=(3, 0))
            session.file_info = info
            self._build_image_preview(config, session)


        self._build_output_area(session, session.output_pane or frame, title="启动日志")
        session.file_var.trace_add("write", lambda *_: self._update_session_file_info(session))
        self._update_session_file_info(session)
        self._append_line(session, "等待启动。该工具在独立窗口运行，输出不会回填到这里。", "note")

    def _open_session_output(self, session: Session) -> None:
        path = session.file_var.get().strip() if session.file_var is not None else ""
        open_in_explorer(self.ps.output_for(path))

    def _toggle_output_mode(self) -> None:
        import json

        mode = "input" if self.output_mode_var.get() else "project"
        self.ps.settings["output_mode"] = mode
        try:
            config_path = Path(self.ps.path)
            config = json.loads(config_path.read_text(encoding="utf-8-sig"))
            config.setdefault("settings", {})["output_mode"] = mode
            config_path.write_text(
                json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
        except Exception as exc:
            self.status_var.set(f"输出模式已切换，但保存失败: {exc}")
            return
        self.status_var.set("输出目录: " + ("输入文件同级" if mode == "input" else "项目 output/"))

    def _reveal_program(self, plugin: Plugin) -> None:
        resolution = self.resolutions.get(plugin.id)
        path = resolution.path if resolution and resolution.path else ""
        if not path:
            self.status_var.set("没有找到可定位的程序")
            return
        try:
            subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])
        except Exception as exc:
            self.status_var.set(f"无法打开目录: {exc}")

    def _build_preset_session(self, session: Session) -> None:
        preset = session.preset
        frame, config = self._build_session_shell(session)
        self._build_action_bar(session, None, "preset")

        box = ttk.LabelFrame(config, text="目标文件", padding=6)
        box.pack(fill="x", pady=2)
        box.columnconfigure(0, weight=1)
        ttk.Entry(box, textvariable=session.file_var).grid(row=0, column=0, sticky="ew")
        ttk.Button(box, text="选择…", command=lambda s=session: self._browse_for(s)).grid(
            row=0, column=1, padx=(6, 0)
        )
        ttk.Button(box, text="清除", command=lambda s=session: self._set_session_file(s, "")).grid(
            row=0, column=2, padx=(4, 0)
        )
        info = ttk.Label(box, text="", style="Muted.TLabel")
        info.grid(row=1, column=0, columnspan=3, sticky="w", pady=(3, 0))
        session.file_info = info
        self._build_image_preview(config, session)

        steps_box = ttk.LabelFrame(config, text="步骤（执行时自动跳过未安装项）", padding=6)
        steps_box.pack(fill="x", pady=2)
        steps_box.columnconfigure(0, weight=1)
        text = tk.Text(
            steps_box,
            height=6,
            width=30,
            wrap="none",
            font=self.mono_font,
            background="#f8fafc",
            foreground="#0f172a",
            relief="flat",
            padx=5,
            pady=3,
            state="disabled",
        )
        text.grid(row=0, column=0, sticky="ew")
        session.steps_box = text
        self._fill_preset_steps(session)


        self._build_output_area(session, session.output_pane or frame)
        session.file_var.trace_add("write", lambda *_: self._update_session_file_info(session))
        self._update_session_file_info(session)

    def _fill_preset_steps(self, session: Session) -> None:
        preset = session.preset
        box = session.steps_box
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.tag_configure("ok", foreground=COLORS["ok"])
        box.tag_configure("err", foreground=COLORS["muted"])
        box.tag_configure("note", foreground=COLORS["warn"])
        for index, plugin_id in enumerate(preset.steps, 1):
            plugin = self.ps.by_id(plugin_id)
            if not plugin:
                box.insert("end", f"{index:>2}. ? {plugin_id}（不存在）\n", "err")
                continue
            res = self.resolutions.get(plugin.id)
            available = plugin.type == "internal" or (res and res.available)
            if plugin.source == "text":
                box.insert("end", f"{index:>2}. - {plugin.name}（需要文本，预设跳过）\n", "err")
            elif available:
                box.insert("end", f"{index:>2}. ✓ {plugin.name}\n", "ok")
            else:
                box.insert("end", f"{index:>2}. ✗ {plugin.name}（未安装，跳过）\n", "err")
        box.configure(state="disabled")

    def _build_output_area(self, session: Session, parent, title: str = "输出日志") -> None:
        out_frame = ttk.Frame(parent)
        if isinstance(parent, ttk.Panedwindow):
            parent.add(out_frame, weight=1)
        else:
            out_frame.pack(fill="both", expand=True, pady=(6, 0))
        session.output_frame = out_frame
        header = ttk.Frame(out_frame)
        header.pack(fill="x")
        session.output_header = header
        tk.Label(
            header,
            text=title,
            font=self.ui_bold,
            background=COLORS["bg"],
            foreground=COLORS["text"],
        ).pack(side="left")
        ttk.Button(header, text="复制", command=lambda s=session: self._copy_output(s)).pack(side="right")
        ttk.Button(header, text="导出日志…", command=lambda s=session: self._save_output(s)).pack(side="right", padx=4)
        ttk.Button(header, text="查找", command=lambda s=session: self._toggle_find(s)).pack(side="right")
        session.autoscroll = tk.BooleanVar(value=True)
        session.autoscroll_btn = ttk.Button(
            header, text="自动滚动: 开", width=13, command=lambda s=session: self._toggle_autoscroll(s)
        )
        session.autoscroll_btn.pack(side="right", padx=(0, 8))
        session.wrap_var = tk.BooleanVar(value=False)
        session.wrap_btn = ttk.Button(
            header, text="自动换行: 关", width=13, command=lambda s=session: self._toggle_wrap(s)
        )
        session.wrap_btn.pack(side="right", padx=(0, 8))
        ttk.Button(header, text="复制 Flag", command=lambda s=session: self._copy_flag(s)).pack(
            side="right", padx=(0, 8)
        )

        find_frame = ttk.Frame(out_frame)
        session.find_frame = find_frame
        session.find_var = tk.StringVar()
        session.find_count = tk.StringVar(value="0/0")
        find_entry = ttk.Entry(find_frame, textvariable=session.find_var, width=32)
        find_entry.pack(side="left", padx=(6, 4), pady=3)
        session.find_entry = find_entry
        ttk.Button(find_frame, text="上一个", command=lambda s=session: self._find_next(s, -1)).pack(side="left")
        ttk.Button(find_frame, text="下一个", command=lambda s=session: self._find_next(s, 1)).pack(side="left", padx=4)
        ttk.Label(find_frame, textvariable=session.find_count, style="Muted.TLabel").pack(side="left", padx=6)
        ttk.Button(find_frame, text="关闭", command=lambda s=session: self._close_find(s)).pack(side="right", padx=6)
        find_entry.bind("<Return>", lambda _e, s=session: self._find_next(s, 1))
        find_entry.bind("<Shift-Return>", lambda _e, s=session: self._find_next(s, -1))
        find_entry.bind("<Escape>", lambda _e, s=session: self._close_find(s))
        session.find_var.trace_add("write", lambda *_: self._run_find(session))

        text_frame = ttk.Frame(out_frame, style="Panel.TFrame")
        text_frame.pack(fill="both", expand=True, pady=(3, 0))
        text_frame.columnconfigure(0, weight=1)
        text_frame.rowconfigure(0, weight=1)
        output = tk.Text(
            text_frame,
            width=40,
            wrap="none",
            font=self.mono_font,
            background="#ffffff",
            foreground=COLORS["text"],
            relief="flat",
            padx=10,
            pady=8,
            insertbackground=COLORS["text"],
            state="disabled",
            undo=False,
        )
        output.grid(row=0, column=0, sticky="nsew")
        ysb = ttk.Scrollbar(text_frame, orient="vertical", command=output.yview)
        ysb.grid(row=0, column=1, sticky="ns")
        xsb = ttk.Scrollbar(text_frame, orient="horizontal", command=output.xview)
        xsb.grid(row=1, column=0, sticky="ew")
        output.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        output.bind("<Control-f>", lambda _e, s=session: self._toggle_find(s))
        output.tag_configure("out", foreground=COLORS["text"], font=self.mono_font)
        output.tag_configure("hdr", foreground=COLORS["accent"], font=self.mono_bold)
        output.tag_configure("cmd", foreground=COLORS["muted"], font=self.mono_font)
        output.tag_configure("ok", foreground=COLORS["ok"], font=self.mono_bold)
        output.tag_configure("err", foreground=COLORS["err"], font=self.mono_bold)
        output.tag_configure("note", foreground=COLORS["warn"], font=self.mono_font)
        output.tag_configure("sep", foreground="#cbd5e1")
        output.tag_configure("flag", background=COLORS["flag_bg"], foreground="#7c2d12", font=self.mono_bold)
        output.tag_configure("find", background="#fef08a")
        output.tag_configure("find_current", background="#fb923c", foreground="#111827")
        session.output = output

    def _collapse_config(self, session: Session) -> None:
        if session.config is not None and session.paned is not None and session.config.winfo_ismapped():
            try:
                session.config_width = session.paned.sashpos(0)
            except Exception:
                pass
            session.paned.forget(session.config)
            if session.collapse_btn is not None:
                session.collapse_btn.configure(text="展开配置")

    def _toggle_config(self, session: Session) -> None:
        if session.config is None or session.paned is None:
            return
        if session.config.winfo_ismapped():
            self._collapse_config(session)
            return
        session.paned.insert(0, session.config, weight=0)
        if session.collapse_btn is not None:
            session.collapse_btn.configure(text="收起配置")
        try:
            session.frame.after(50, lambda: session.paned.sashpos(0, session.config_width))
        except Exception:
            pass

    def _set_session_file(self, session: Session, path: str) -> None:
        if session.file_var is None:
            return
        session.file_var.set(path)
        self._update_session_file_info(session)

    def _browse_for(self, session: Session) -> None:
        current = session.file_var.get().strip() if session.file_var else ""
        initial = str(Path(current).parent) if current and Path(current).exists() else None
        path = filedialog.askopenfilename(title="选择目标文件", initialdir=initial, parent=self.root)
        if path:
            self._set_session_file(session, path)
            self.file_var.set(path)
            self._update_file_info()

    def _update_session_file_info(self, session: Session) -> None:
        info = getattr(session, "file_info", None)
        if info is None or session.file_var is None:
            return
        self._update_image_preview(session)
        path = session.file_var.get().strip()
        if not path:
            info.configure(text="未选择文件", foreground=COLORS["muted"])
            return
        if not os.path.isfile(path):
            info.configure(text="路径不存在", foreground=COLORS["err"])
            return
        try:
            kind, _, _ = detect_type(_read(path, limit=4096))
            modified = datetime.fromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d %H:%M")
            info.configure(text=f"{fmt_size(os.path.getsize(path))} · {kind} · {modified}", foreground=COLORS["ok"])
        except Exception as exc:
            info.configure(text=f"读取失败: {exc}", foreground=COLORS["err"])

    def _on_text_modified(self, session: Session) -> None:
        if session.text_box is not None and session.text_box.edit_modified():
            session.text_box.edit_modified(False)
            self._refresh_preview(session)

    def _collect_inputs(self, session: Session) -> dict:
        return {key: var.get() for key, var in session.input_vars.items()}

    def _refresh_preview(self, session: Session) -> None:
        if session.preview is None or session.plugin is None:
            return
        plugin = session.plugin
        path = session.file_var.get().strip() if session.file_var else ""
        text = session.text_box.get("1.0", "end-1c") if session.text_box else ""
        inputs = self._collect_inputs(session)

        try:
            if plugin.type == "internal":
                parts = [f"内置操作: {plugin.op}"]
                if inputs:
                    parts.append("参数: " + ", ".join(f"{k}={v}" for k, v in inputs.items()))
                if text.strip():
                    parts.append(f"文本输入: {len(text)} 字符")
                elif path and plugin.needs_file:
                    parts.append(f"文件输入: {path}")
                preview = "\n".join(parts)
            else:
                effective = path
                note = ""
                if text.strip() and not path:
                    effective = "<运行时把文本写入 output/_text_input.txt>"
                    note = "\n（文本将写入临时文件后传给命令）"
                elif text.strip():
                    note = "\n（同时填写了文本，执行时以文本为准）"
                argv = build_argv(
                    plugin,
                    file_path=effective or "<未选择文件>",
                    outdir=self.ps.output_for(path),
                    project_dir=self.ps.project_dir,
                    inputs=inputs,
                )
                resolution = self.resolutions.get(plugin.id)
                if resolution and resolution.status == "ready" and resolution.path:
                    argv[0] = resolution.path
                preview = describe_command(argv) + note
        except Exception as exc:
            preview = f"[命令模板错误] {exc}"

        session.preview.configure(state="normal")
        session.preview.delete("1.0", "end")
        session.preview.insert("1.0", preview)
        session.preview.configure(state="disabled")

    # ------------------------------------------------------------------ #
    # 执行
    # ------------------------------------------------------------------ #
    def _execute_current(self) -> None:
        session = self._current_session()
        if session:
            self._execute_session(session)

    def _execute_session(self, session: Session) -> None:
        if session.running or session.exec_btn is None:
            return
        try:
            limit = int(self.ps.settings.get("max_parallel", 4) or 0)
        except (TypeError, ValueError):
            limit = 4
        if limit and self.active_count >= limit:
            self._warn(session, f"同时运行的面板已达上限（{limit}），请等待或关闭其他面板。")
            return
        if session.plugin is not None:
            plugin = session.plugin
            path = session.file_var.get().strip() if session.file_var else ""
            text = session.text_box.get("1.0", "end-1c") if session.text_box else ""
            has_text = bool(text.strip())

            if plugin.needs_file:
                if plugin.source == "text" and not has_text:
                    self._warn(session, "这个插件需要输入文本。")
                    return
                if plugin.source == "file" and not (path and os.path.isfile(path)):
                    self._warn(session, "请选择存在的目标文件。")
                    return
                if plugin.source == "either" and not has_text and not (path and os.path.isfile(path)):
                    self._warn(session, "请选择文件，或在文本框里粘贴内容。")
                    return
            if path and not os.path.isfile(path):
                self._warn(session, "文件不存在: " + path)
                return
            if plugin.id == "ext_tweakpng" and path:
                with open(path, "rb") as handle:
                    if handle.read(8) != b"\x89PNG\r\n\x1a\n":
                        self._warn(
                            session,
                            "TweakPNG 只接受 PNG。当前文件头不是 PNG，"
                            "请先用「图片格式转换」转成 PNG，或确认是否选错文件。",
                        )
                        return
            if has_text and plugin.type == "internal" and not OPS[plugin.op].accepts_text:
                self._warn(session, "该内置操作只能处理文件，请清空文本并选择文件。")
                return

            job = Job(
                plugin=plugin,
                file_path=path if plugin.needs_file and path and os.path.isfile(path) else "",
                inputs=self._collect_inputs(session),
                text=text if has_text else "",
            )
            self._start_session(
                session,
                [job],
                [f"[{timestamp('%H:%M:%S')}] ▶ {plugin.name}", f"输入: {job_source(job)}"],
            )
            return

        preset = session.preset
        path = session.file_var.get().strip() if session.file_var else ""
        if not (path and os.path.isfile(path)):
            self._warn(session, "请选择存在的目标文件。")
            return
        jobs: list[Job] = []
        skipped: list[str] = []
        for plugin_id in preset.steps:
            plugin = self.ps.by_id(plugin_id)
            if not plugin:
                continue
            res = self.resolutions.get(plugin.id)
            if plugin.source == "text":
                skipped.append(f"{plugin.name}(需文本)")
                continue
            if plugin.type != "internal" and (not res or not res.available):
                skipped.append(f"{plugin.name}(未安装)")
                continue
            jobs.append(Job(plugin=plugin, file_path=path, inputs=plugin.default_inputs()))
        if not jobs:
            self._warn(session, "没有可执行的步骤。")
            return
        intro = [
            f"[{timestamp('%H:%M:%S')}] ▶ 预设「{preset.name}」: {len(jobs)} 个步骤",
            f"文件: {path}",
        ]
        if skipped:
            intro.append("跳过: " + "、".join(skipped))
        self._start_session(session, jobs, intro)

    def _warn(self, session: Session, message: str) -> None:
        if session.status_var is not None:
            session.status_var.set(message)
        self._append_line(session, "⚠ " + message, "note")
        self.status_var.set(message)

    def _start_session(self, session: Session, jobs: list[Job], intro: list[str]) -> None:
        session.running = True
        session.cancelled.clear()
        session.pending = ""
        session.nbytes = 0
        session.capped = False
        session.started = time.monotonic()
        session.handle = None

        self._clear_output(session)
        self._clear_result_gallery(session)
        for line in intro:
            self._append_line(session, line, "hdr")
        self._append_sep(session)

        session.exec_btn.state(["disabled"])
        if session.cancel_btn is not None:
            session.cancel_btn.state(["!disabled"])
        if session.status_var is not None:
            session.status_var.set("运行中…")
        self._set_tab_state(session, "●")
        self.active_count += 1
        if self.active_count == 1:
            self.progress.start(10)
        self._update_running()

        threading.Thread(target=self._session_worker, args=(session, jobs), daemon=True).start()

    def _set_tab_state(self, session: Session, mark: str) -> None:
        try:
            self.notebook.tab(session.frame, text=f"{mark} {session.title}")
        except tk.TclError:
            pass

    def _update_running(self) -> None:
        if self.active_count:
            self.running_label.configure(text=f"运行中 {self.active_count} 个面板")
        else:
            self.running_label.configure(text="")

    def _tick(self) -> None:
        for session in list(self.sessions.values()):
            if session.running and session.status_var is not None:
                session.status_var.set(f"运行中 {time.monotonic() - session.started:.1f}s")
        self.root.after(300, self._tick)

    def _session_worker(self, session: Session, jobs: list[Job]) -> None:
        ok = fail = 0
        summary: list[tuple[str, int, float]] = []
        try:
            for index, job in enumerate(jobs):
                if session.cancelled.is_set():
                    break
                if len(jobs) > 1:
                    banner = (
                        "\n" + "═" * 72 + "\n"
                        f" ▶ 步骤 {index + 1}/{len(jobs)} · {job.plugin.name}\n"
                        f" 输入: {job_source(job)}\n"
                    )
                    if job.plugin.desc:
                        banner += f" 说明: {job.plugin.desc[:180]}\n"
                    banner += "═" * 72 + "\n"
                    self.events.put(("text", session.sid, banner, "hdr"))
                step_started = time.monotonic()
                code = self._run_one(session, job)
                summary.append((job.plugin.name, code, time.monotonic() - step_started))
                if code == 0:
                    ok += 1
                else:
                    fail += 1
                if len(jobs) > 1:
                    self.events.put(("text", session.sid, "\n", "out"))
                if session.cancelled.is_set():
                    break
        except Exception as exc:
            self.events.put(("text", session.sid, f"\n[执行异常] {type(exc).__name__}: {exc}\n", "err"))
            fail += 1
        if len(jobs) > 1 and not session.cancelled.is_set():
            lines = ["", "─" * 72, f"预设汇总 · 成功 {ok} / 失败 {fail}"]
            for index, (name, code, elapsed) in enumerate(summary, 1):
                mark = "✔" if code == 0 else "✖"
                lines.append(f"  {mark} {index:>2}. {name:<30} {elapsed:>6.2f}s")
            lines.append("─" * 72)
            self.events.put(("text", session.sid, "\n".join(lines) + "\n", "hdr"))
        self.events.put(("done", session.sid, ok, fail, session.cancelled.is_set()))

    def _run_one(self, session: Session, job: Job) -> int:
        plugin = job.plugin
        res = self.resolutions.get(plugin.id)
        data = parse_inline_text(job.text) if job.text else None
        source_path = job.file_path
        outdir = self.ps.output_for(job.file_path)
        if not os.path.isdir(outdir):
            outdir = self.outdir
        if plugin.type == "internal" and plugin.op in IMAGE_PREVIEW_OPS:
            import shutil

            preview_dir = Path(self.outdir) / "_preview" / session.sid
            shutil.rmtree(preview_dir, ignore_errors=True)
            preview_dir.mkdir(parents=True, exist_ok=True)
            outdir = str(preview_dir)
            session.preview_dir = str(preview_dir)
            session.preview_target = job.file_path
        else:
            session.preview_dir = ""
            session.preview_target = job.file_path
        if data is not None and plugin.type != "internal":
            temp = Path(outdir) / "_text_input.txt"
            temp.write_bytes(data)
            source_path = str(temp)

        started = time.monotonic()
        if plugin.type == "internal":
            try:
                text = invoke(
                    plugin.op,
                    source_path,
                    outdir,
                    plugin.params,
                    job.inputs,
                    data=data,
                    label="内联文本" if data is not None else "",
                )
                code = 0
                error = ""
            except Exception as exc:
                text = f"内置操作失败: {type(exc).__name__}: {exc}"
                code = -1
                error = text
            self._emit_chunks(session, text)
            duration = time.monotonic() - started
            self._report(job, [plugin.op], code, duration, text, session.cancelled.is_set())
            self.events.put(("text", session.sid, self._footer(code, duration, text, error, False, False)))
            return code

        try:
            argv = build_argv(
                plugin,
                file_path=source_path,
                outdir=outdir,
                project_dir=self.ps.project_dir,
                inputs=job.inputs,
            )
        except TemplateError as exc:
            text = f"命令模板错误: {exc}"
            self.events.put(("text", session.sid, text + "\n"))
            self._report(job, [], -1, 0.0, text, False)
            return -1

        if res and res.status == "ready" and res.path:
            argv[0] = res.path
        cwd = resolve_cwd(plugin, self.ps.project_dir, outdir, self.ps.settings.get("default_cwd", "output"))
        if not os.path.isdir(cwd):
            cwd = self.outdir
        display = describe_command(argv)
        self.events.put(("text", session.sid, f"命令: {display}\n", "cmd"))

        path_prepend = []
        for resolved in self.resolutions.values():
            if resolved.path:
                parent = str(Path(resolved.path).parent)
                if os.path.isdir(parent) and parent not in path_prepend:
                    path_prepend.append(parent)
        path_prepend.extend(self.ps.extra_paths)

        if plugin.type == "gui":
            try:
                pid = launch_detached(argv, cwd=cwd, path_prepend=path_prepend)
                text = f"已启动 GUI 工具（PID {pid}），不捕获输出。\n"
                self.events.put(("text", session.sid, text))
                self._report(job, argv, 0, 0.0, text, False)
                return 0
            except Exception as exc:
                detail = self._humanize_error(str(exc)) or "程序启动失败。"
                text = f"启动 GUI 失败: {detail}\n技术细节: {exc}\n"
                self.events.put(("text", session.sid, text))
                self._report(job, argv, -1, 0.0, text, False)
                return -1

        handle = RunHandle(
            argv,
            cwd=cwd,
            timeout=plugin.timeout or self.ps.settings.get("timeout", 0),
            shell=plugin.shell,
            path_prepend=path_prepend,
            fallback_cwd=self.outdir,
            max_output_bytes=self.ps.settings.get("max_output_bytes", 8 * 1024 * 1024),
            on_output=lambda chunk: self.events.put(("text", session.sid, chunk)),
        )
        session.handle = handle
        handle.start()
        result = handle.wait()
        session.handle = None

        duration = result.duration
        self._report(
            job,
            argv,
            result.returncode if result.returncode is not None else -1,
            duration,
            result.output,
            result.cancelled,
        )
        self.events.put(
            (
                "text",
                session.sid,
                self._footer(
                    result.returncode,
                    duration,
                    result.output,
                    result.error,
                    result.cancelled,
                    result.timed_out,
                ),
            )
        )
        if result.cancelled:
            return -1
        return 0 if result.returncode == 0 and not result.error else 1

    def _emit_chunks(self, session: Session, text: str) -> None:
        if not text:
            return
        self.events.put(("text", session.sid, text if text.endswith("\n") else text + "\n"))

    @staticmethod
    def _humanize_error(error: str) -> str:
        text = str(error or "").lower()
        if "找不到文件" in text or "no such file" in text or "winerror 2" in text:
            return "找不到程序文件。请确认工具已安装，或在「文件 → 导入工具…」中指定程序路径。"
        if "winerror 5" in text or "access is denied" in text or "拒绝访问" in text:
            return "没有权限访问该程序或文件。请检查权限，或将程序放到可写目录。"
        if "winerror 267" in text or "目录名称无效" in text:
            return "工作目录无效。请检查工具路径和输出目录设置。"
        if "timed out" in text or "超时" in text:
            return "执行超时。请检查工具是否需要更长时间，或在设置中调整超时时间。"
        if "启动失败" in text or "failed to start" in text:
            return "程序启动失败。请确认程序路径有效，并检查是否需要管理员权限或运行库。"
        return ""

    def _footer(self, code, duration, output, error, cancelled, timed_out) -> str:
        if cancelled:
            state, tag = "⏹ 已取消", "note"
        elif timed_out:
            state, tag = "⏱ 超时", "err"
        elif code == 0 and not error:
            state, tag = "✔ 完成", "ok"
        else:
            state, tag = f"✖ 结束 (exit={code})", "err"
        size = len((output or "").encode("utf-8", "replace"))
        line = f"\n{state} · {duration:.2f}s · 输出 {size:,} 字节\n"
        if error and not cancelled:
            friendly = self._humanize_error(error)
            if friendly:
                line += f"  建议: {friendly}\n"
                line += f"  技术细节: {error}\n"
            else:
                line += f"  {error}\n"
        return line

    def _report(self, job: Job, argv, code, duration, output, cancelled: bool) -> None:
        if not job.plugin.save_report:
            return
        try:
            with self.report_lock:
                self.report.append(
                    title=job.plugin.name,
                    file_path=job_source(job),
                    argv=argv,
                    returncode=code,
                    duration=duration,
                    output=output or "",
                    cancelled=cancelled,
                )
        except Exception:
            pass

    # ------------------------------------------------------------------ #
    # 事件处理
    # ------------------------------------------------------------------ #
    def _poll(self) -> None:
        if self.dnd is not None:
            try:
                paths = self.dnd.take_pending()
                if paths:
                    self._on_drop(paths)
            except Exception as exc:
                self.status_var.set(f"拖放处理异常: {exc}")
        processed = 0
        while processed < 800:
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                break
            processed += 1
            try:
                self._handle_event(event)
            except Exception as exc:
                self.status_var.set(f"界面事件异常: {exc}")
        self.root.after(self.POLL_MS, self._poll)

    def _handle_event(self, event) -> None:
        kind = event[0]
        if kind == "text":
            session = self.sessions.get(event[1])
            if session is not None:
                self._feed(session, event[2], event[3] if len(event) > 3 else "out")
        elif kind == "done":
            session = self.sessions.get(event[1])
            if session is None:
                return
            self._flush(session)
            if session.find_frame is not None and session.find_frame.winfo_ismapped():
                self._run_find(session)
            ok, fail, cancelled = event[2], event[3], event[4]
            session.running = False
            session.handle = None
            self.active_count = max(0, self.active_count - 1)
            self._update_running()
            if self.active_count == 0:
                self.progress.stop()
            if session.exec_btn is not None:
                session.exec_btn.state(["!disabled"])
            if session.cancel_btn is not None:
                session.cancel_btn.state(["disabled"])
            if cancelled:
                mark = "⏹"
                text = f"已取消（成功 {ok} / 失败 {fail}）"
            elif fail:
                mark = "✖"
                text = f"完成，成功 {ok} / 失败 {fail}"
            else:
                mark = "✔"
                text = f"完成，共 {ok} 个步骤"
            if session.status_var is not None:
                session.status_var.set(text)
            self._set_tab_state(session, mark)
            self.status_var.set(f"{session.title}: {text}")
            self._show_result_gallery(session)
            if self.active_count == 0:
                self._update_title()

    def _clear_result_gallery(self, session: Session) -> None:
        frame = getattr(session, "gallery_frame", None)
        if frame is None:
            return
        for child in frame.winfo_children():
            child.destroy()
        frame.configure(height=0)
        session.gallery_photos = []
        split = getattr(session, "output_split", None)
        if split is not None:
            try:
                split.after_idle(lambda sp=split: sp.sashpos(0, 0))
            except Exception:
                pass

    def _show_result_gallery(self, session: Session) -> None:
        frame = getattr(session, "gallery_frame", None)
        preview_dir = getattr(session, "preview_dir", "")
        if frame is None or not preview_dir:
            return
        directory = Path(preview_dir)
        files = [
            path for path in sorted(directory.rglob("*"))
            if path.is_file() and path.suffix.lower() in IMAGE_EXTS
        ][:24]
        if not files:
            self._clear_result_gallery(session)
            return
        try:
            from PIL import Image, ImageTk
        except Exception:
            return
        for child in frame.winfo_children():
            child.destroy()
        session.gallery_photos = []

        header = tk.Frame(frame, background=COLORS["panel"])
        header.pack(fill="x", padx=6, pady=(4, 2))
        tk.Label(
            header,
            text=f"结果预览 · {len(files)} 张（点击保存到输入目录）",
            background=COLORS["panel"],
            foreground=COLORS["text"],
            font=self.ui_bold,
        ).pack(side="left")

        def save_one(path: Path) -> None:
            target_dir = Path(self.ps.output_for(getattr(session, "preview_target", "")))
            target = target_dir / path.name
            index = 2
            while target.exists():
                target = target_dir / f"{path.stem}_{index}{path.suffix}"
                index += 1
            try:
                import shutil

                shutil.copy2(path, target)
                self.status_var.set(f"已保存: {target}")
            except Exception as exc:
                self.status_var.set(f"保存失败: {exc}")

        def save_all() -> None:
            for path in files:
                save_one(path)

        ttk.Button(header, text="全部保存", command=save_all).pack(side="right")

        grid = tk.Frame(frame, background=COLORS["panel"])
        grid.pack(fill="both", expand=True, padx=4, pady=(0, 4))
        columns = 4 if len(files) <= 8 else 6
        for column in range(columns):
            grid.columnconfigure(column, weight=1, uniform="gallery")
        for index, path in enumerate(files):
            try:
                image = Image.open(path)
                image.thumbnail((130, 95) if columns > 4 else (150, 110), Image.LANCZOS)
                if image.mode == "P":
                    image = image.convert("RGBA")
                photo = ImageTk.PhotoImage(image)
            except Exception:
                continue
            session.gallery_photos.append(photo)
            card = tk.Frame(grid, background=COLORS["panel"])
            card.grid(row=index // columns, column=index % columns, sticky="nsew", padx=2, pady=2)
            thumb = tk.Label(card, image=photo, background=COLORS["panel"], cursor="hand2")
            thumb.pack()
            thumb.bind("<Button-1>", lambda _e, p=path: save_one(p))
            tk.Label(
                card, text=path.name, background=COLORS["panel"],
                foreground=COLORS["muted"], font=self.ui_font, wraplength=150,
            ).pack()
            ttk.Button(card, text="保存", command=lambda p=path: save_one(p)).pack(pady=(1, 0))
        rows = (len(files) + columns - 1) // columns
        desired = 34 + rows * (140 if columns > 4 else 154)
        frame.configure(height=desired)
        split = getattr(session, "output_split", None)
        if split is not None:
            def apply_sash(sp=split, wanted=desired):
                try:
                    total = sp.winfo_height()
                    if total > 320:
                        target = max(200, min(wanted, total - 160))
                        if wanted < int(total * 0.5):
                            target = int(total * 0.5)
                        sp.sashpos(0, int(target))
                    else:
                        sp.sashpos(0, int(wanted))
                except Exception:
                    pass
            split.after(80, apply_sash)

    def _feed(self, session: Session, text: str, tag: str = "out") -> None:
        if session.capped:
            return
        if session.pending and tag != session.pending_tag:
            self._flush(session)
        session.pending_tag = tag
        session.pending += text
        while "\n" in session.pending:
            line, session.pending = session.pending.split("\n", 1)
            self._append_line(session, line, tag)

    def _flush(self, session: Session) -> None:
        if session.pending:
            self._append_line(session, session.pending, getattr(session, "pending_tag", "out"))
            session.pending = ""
            session.pending_tag = "out"

    def _append_sep(self, session: Session) -> None:
        self._insert(session, "─" * 88 + "\n", "sep")

    def _toggle_autoscroll(self, session: Session) -> None:
        if session.autoscroll is None:
            return
        session.autoscroll.set(not session.autoscroll.get())
        if session.autoscroll_btn is not None:
            session.autoscroll_btn.configure(
                text="自动滚动: 开" if session.autoscroll.get() else "自动滚动: 关"
            )

    def _should_scroll(self, session: Session) -> bool:
        return session.autoscroll is None or bool(session.autoscroll.get())

    def _insert(self, session: Session, text: str, tag: str | None) -> None:
        if session.output is None:
            return
        session.output.configure(state="normal")
        session.output.insert("end", text, (tag,) if tag else ())
        if self._should_scroll(session):
            session.output.see("end")
        session.output.configure(state="disabled")

    def _append_line(self, session: Session, line: str, tag: str = "out") -> None:
        if session.nbytes > MAX_UI_BYTES:
            if not session.capped:
                session.capped = True
                self._insert(session, "\n… [界面显示已达上限，完整内容见导出报告] …\n", "note")
            return
        session.nbytes += len(line.encode("utf-8", "replace")) + 1
        if session.output is None:
            return
        output = session.output
        output.configure(state="normal")
        start = output.index("end-1c")
        output.insert("end", line + "\n", (tag,))
        if len(line) <= 2000:
            for match in FLAG_TEXT_RE.finditer(line):
                try:
                    output.tag_add("flag", f"{start}+{match.start()}c", f"{start}+{match.end()}c")
                except tk.TclError:
                    break
        if self._should_scroll(session):
            output.see("end")
        output.configure(state="disabled")

    def _toggle_find(self, session: Session) -> str:
        frame = session.find_frame
        if frame is None:
            return "break"
        if frame.winfo_ismapped():
            self._close_find(session)
            return "break"
        frame.pack(fill="x", pady=(3, 0), after=session.output_header)
        if session.find_entry is not None:
            session.find_entry.focus_set()
            session.find_entry.select_range(0, "end")
        self._run_find(session)
        return "break"

    def _close_find(self, session: Session) -> str:
        if session.find_frame is not None:
            session.find_frame.pack_forget()
        if session.output is not None:
            session.output.tag_remove("find", "1.0", "end")
            session.output.tag_remove("find_current", "1.0", "end")
        session.find_hits = []
        session.find_index = -1
        if session.find_count is not None:
            session.find_count.set("0/0")
        return "break"

    def _run_find(self, session: Session) -> None:
        output = session.output
        if output is None or session.find_var is None:
            return
        output.tag_remove("find", "1.0", "end")
        output.tag_remove("find_current", "1.0", "end")
        session.find_hits = []
        session.find_index = -1
        query = session.find_var.get()
        if query:
            start = "1.0"
            while True:
                pos = output.search(query, start, stopindex="end", nocase=True)
                if not pos:
                    break
                end = f"{pos}+{len(query)}c"
                output.tag_add("find", pos, end)
                session.find_hits.append((pos, end))
                start = end
        if session.find_count is not None:
            session.find_count.set(f"0/{len(session.find_hits)}")
        if session.find_hits:
            self._find_next(session, 1)

    def _find_next(self, session: Session, delta: int) -> str:
        if not session.find_hits:
            self._run_find(session)
        hits = session.find_hits
        if not hits or session.output is None:
            return "break"
        session.find_index = (session.find_index + delta) % len(hits)
        session.output.tag_remove("find_current", "1.0", "end")
        start, end = hits[session.find_index]
        session.output.tag_add("find_current", start, end)
        session.output.see(start)
        if session.find_count is not None:
            session.find_count.set(f"{session.find_index + 1}/{len(hits)}")
        return "break"

    def _copy_command(self, session: Session) -> None:
        if session.preview is None:
            return
        command = session.preview.get("1.0", "end-1c").strip()
        if not command:
            self.status_var.set("当前面板没有命令")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(command)
        self.status_var.set("已复制命令，可直接粘贴到终端")

    def _clear_output(self, session: Session) -> None:
        if session.output is None:
            return
        if session.find_frame is not None and session.find_frame.winfo_ismapped():
            self._close_find(session)
        session.output.configure(state="normal")
        session.output.delete("1.0", "end")
        session.output.configure(state="disabled")
        session.nbytes = 0
        session.capped = False
        session.pending = ""

    def _toggle_wrap(self, session: Session) -> None:
        if session.output is None or session.wrap_btn is None:
            return
        enabled = not bool(session.wrap_var.get())
        session.wrap_var.set(enabled)
        session.output.configure(wrap="word" if enabled else "none")
        session.wrap_btn.configure(text="自动换行: 开" if enabled else "自动换行: 关")

    def _copy_flag(self, session: Session) -> None:
        if session.output is None:
            return
        content = session.output.get("1.0", "end-1c")
        matches = FLAG_TEXT_RE.findall(content)
        if not matches:
            self.status_var.set("当前输出里没有识别到 flag{...}")
            return
        flag = matches[-1]
        self.root.clipboard_clear()
        self.root.clipboard_append(flag)
        self.status_var.set(f"已复制 Flag: {flag[:80]}")

    def _reset_inputs(self, session: Session) -> None:
        if session.plugin is None:
            return
        for field in session.plugin.inputs:
            var = session.input_vars.get(field.key)
            if var is not None:
                var.set(field.default)
        self.status_var.set("已恢复默认参数")

    def _copy_output(self, session: Session) -> None:
        if session.output is None:
            return
        content = session.output.get("1.0", "end-1c")
        self.root.clipboard_clear()
        self.root.clipboard_append(content)
        self.status_var.set(f"已复制 {len(content):,} 字符")

    def _save_output(self, session: Session) -> str | None:
        if session.output is None:
            return None
        content = session.output.get("1.0", "end-1c")
        if not content.strip():
            self.status_var.set("当前面板没有输出")
            return None
        path = export_text(content, self.outdir, prefix=session.title or "session", title=session.title)
        self.status_var.set(f"已导出日志: {path}")
        try:
            messagebox.showinfo("日志已导出", f"已导出当前面板日志。\n\n文件：{path}\n目录：{Path(path).parent}", parent=self.root)
        except Exception:
            pass
        return path

    def _clear_current(self) -> None:
        session = self._current_session()
        if session:
            self._clear_output(session)

    def _save_current(self) -> None:
        session = self._current_session()
        if session:
            self._save_output(session)

    # ------------------------------------------------------------------ #
    # 取消 / 关闭
    # ------------------------------------------------------------------ #
    def _cancel_session(self, session: Session) -> None:
        if not session.running:
            self.status_var.set("当前面板没有运行中的任务")
            return
        session.cancelled.set()
        if session.handle is not None:
            session.handle.cancel()
        if session.status_var is not None:
            session.status_var.set("正在取消…")
        self.status_var.set(f"{session.title}: 正在取消…")

    def _cancel_current(self) -> None:
        session = self._current_session()
        if session:
            self._cancel_session(session)

    def _close_session(self, session: Session) -> None:
        if session.running:
            session.cancelled.set()
            if session.handle is not None:
                session.handle.cancel()
        self.sessions.pop(session.sid, None)
        try:
            self.notebook.forget(session.frame)
            session.frame.destroy()
        except tk.TclError:
            pass
        self._update_empty_hint()
        self._update_title()
        if session.running:
            self.active_count = max(0, self.active_count - 1)
            self._update_running()
            if self.active_count == 0:
                self.progress.stop()

    def _close_current(self) -> None:
        session = self._current_session()
        if session:
            self._close_session(session)

    def _session_by_frame(self, frame) -> Session | None:
        for session in self.sessions.values():
            if session.frame is frame:
                return session
        return None

    def _close_session_by_frame(self, frame) -> None:
        session = self._session_by_frame(frame)
        if session is not None:
            self._close_session(session)

    def _show_tab_menu(self, frame, x_root: int, y_root: int) -> None:
        session = self._session_by_frame(frame)
        if session is None:
            return
        self.notebook.select(session.frame)
        try:
            self.tab_menu.tk_popup(x_root, y_root)
        finally:
            self.tab_menu.grab_release()

    def _close_others(self) -> None:
        current = self._current_session()
        for session in list(self.sessions.values()):
            if session is not current:
                self._close_session(session)

    def _close_all(self) -> None:
        for session in list(self.sessions.values()):
            self._close_session(session)

    def _cycle_tab(self, delta: int) -> None:
        tabs = self.notebook.tabs()
        if not tabs:
            return
        try:
            index = tabs.index(self.notebook.select())
        except ValueError:
            index = 0
        self.notebook.select(tabs[(index + delta) % len(tabs)])
        self._update_title()

    # ------------------------------------------------------------------ #
    # 文件 / 拖放
    # ------------------------------------------------------------------ #
    def _choose_batch(self) -> None:
        paths = filedialog.askopenfilenames(title="选择多个文件（双击工具后批量开面板）")
        files = [p for p in paths if os.path.isfile(p)]
        if not files:
            return
        self.batch_files = files[:12]
        self._set_global_file(files[0])
        self.status_var.set(f"已选 {len(self.batch_files)} 个文件；双击需要文件的工具会批量开面板")

    def _choose_file(self) -> None:
        self.batch_files = []
        initial = self.file_var.get().strip()
        directory = str(Path(initial).parent) if initial and Path(initial).exists() else self.state.get("last_dir", "")
        path = filedialog.askopenfilename(title="选择目标文件", initialdir=directory or None)
        if not path:
            return
        self.state["last_dir"] = str(Path(path).parent)
        self._set_global_file(path)

    def _set_global_file(self, path: str) -> None:
        self.file_var.set(path)
        self._update_file_info()
        session = self._current_session()
        if session is not None and session.plugin is not None and not session.running and session.file_var is not None:
            session.file_var.set(path)
            self._update_session_file_info(session)
            self._refresh_preview(session)
        self.file_entry.xview_moveto(1.0)

    def _clear_file(self) -> None:
        self.batch_files = []
        self.file_var.set("")
        self._update_file_info()

    def _update_file_info(self) -> None:
        path = self.file_var.get().strip().strip('"')
        if not path:
            self.file_info.configure(text="尚未选择文件", foreground=COLORS["muted"])
            self._set_file_kind("")
            return
        if not os.path.isfile(path):
            self.file_info.configure(text="路径不存在或不是文件", foreground=COLORS["err"])
            self._set_file_kind("")
            return
        try:
            kind, _, _ = detect_type(_read(path, limit=4096))
            modified = datetime.fromtimestamp(os.path.getmtime(path)).strftime("%Y-%m-%d %H:%M")
            self.file_info.configure(
                text=f"{fmt_size(os.path.getsize(path))} · {kind} · {modified}",
                foreground=COLORS["ok"],
            )
            self._set_file_kind(kind)
        except Exception as exc:
            self.file_info.configure(text=f"读取失败: {exc}", foreground=COLORS["err"])
            self._set_file_kind("")

    def _set_file_kind(self, kind: str) -> None:
        if kind == self.file_kind:
            return
        self.file_kind = kind
        if hasattr(self, "scroll"):
            self._refresh_plugin_list()

    def _focus_search(self) -> None:
        self.search_entry.focus_set()
        self.search_entry.select_range(0, "end")

    def _on_search_escape(self, _event=None) -> str:
        if self.search_var.get():
            self.search_var.set("")
        else:
            self.search_entry.selection_range(0, "end")
        return "break"

    def _reveal_file(self) -> None:
        path = self.file_var.get().strip().strip('"')
        if not path or not os.path.exists(path):
            self.status_var.set("没有可定位的文件")
            return
        try:
            if os.name == "nt":
                subprocess.Popen(["explorer", "/select,", os.path.normpath(path)])
            else:
                open_in_explorer(str(Path(path).parent))
        except Exception as exc:
            self.status_var.set(f"无法打开文件位置: {exc}")

    def _on_drop(self, paths: list[str]) -> None:
        files = [p for p in paths if os.path.isfile(p)]
        if not files:
            return
        if len(files) > 1:
            self.batch_files = files[:12]
            self._set_global_file(files[0])
            self.status_var.set(f"已拖入 {len(self.batch_files)} 个文件；双击需要文件的工具会批量开面板")
            return
        self.batch_files = []
        path = files[0]
        self._set_global_file(path)
        self.status_var.set(f"已拖入: {Path(path).name}")

    # ------------------------------------------------------------------ #
    # 预设 / 配置 / 自检
    # ------------------------------------------------------------------ #
    def _open_default_preset(self) -> None:
        if not self.ps.presets:
            self.status_var.set("plugins.json 中没有配置 presets")
            return
        self._open_preset_session(self.ps.presets[0])

    def _open_import_missing(self) -> None:
        missing = []
        missing_requires = []
        for plugin in self.ps.plugins:
            if plugin.type in ("internal", "web"):
                continue
            resolution = self.resolutions.get(plugin.id)
            if resolution is not None and resolution.status == "missing":
                if resolution.detail.startswith("缺少附带文件"):
                    missing_requires.append((plugin, resolution))
                else:
                    missing.append((plugin, resolution))
        if not missing and not missing_requires:
            messagebox.showinfo("导入已有工具", "当前没有缺失的工具，外部工具都可用。", parent=self.root)
            return

        dialog = tk.Toplevel(self.root)
        dialog.title("补全工具箱已有的工具")
        dialog.geometry("920x620")
        dialog.transient(self.root)
        outer = ttk.Frame(dialog, padding=12)
        outer.pack(fill="both", expand=True)
        ttk.Label(
            outer,
            text=(
                "这些工具已经在工具箱里，但本机缺少程序文件。\n"
                "选择对应的 exe/bat/cmd 后保存，所有使用该程序的子命令会一起生效。\n"
                "也可以把程序放进项目的 tools/ 目录（递归查找），然后重新打开。"
            ),
            style="Muted.TLabel",
            justify="left",
        ).pack(anchor="w", pady=(0, 8))

        body = ttk.Frame(outer)
        body.pack(fill="both", expand=True)
        canvas = tk.Canvas(body, highlightthickness=0, background=COLORS["panel"])
        vsb = ttk.Scrollbar(body, orient="vertical", command=canvas.yview)
        inner = ttk.Frame(canvas)
        window = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=vsb.set)
        canvas.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(window, width=e.width))

        entries: dict[str, tk.StringVar] = {}
        grouped: dict[str, dict] = {}
        for plugin, resolution in missing:
            key = plugin.provider or plugin.id
            group = grouped.setdefault(key, {"label": plugin.name, "exe": plugin.exe, "plugins": [], "detail": resolution.detail})
            group["plugins"].append(plugin)
            group["detail"] = resolution.detail
        for key, group in grouped.items():
            provider = self.ps.providers.get(key) if key else None
            label = str((provider or {}).get("label") or group["label"])
            count = len(group["plugins"])
            row = ttk.Frame(inner)
            row.pack(fill="x", pady=4, padx=4)
            row.columnconfigure(1, weight=1)
            ttk.Label(row, text=label + (f"（{count} 个工具）" if count > 1 else ""), width=32, anchor="w").grid(
                row=0, column=0, sticky="w"
            )
            var = tk.StringVar(value=self.ps.tool_paths.get(key, ""))
            entries[key] = var
            ttk.Entry(row, textvariable=var).grid(row=0, column=1, sticky="ew")
            ttk.Button(row, text="选择程序…", command=lambda v=var: self._browse_tool_path(v)).grid(
                row=0, column=2, padx=(4, 0)
            )
            expected = (provider or {}).get("exe") or group["exe"] or "未指定程序名"
            ttk.Label(
                row,
                text=f"需要程序: {expected} · 原因: {group['detail']}",
                style="Muted.TLabel",
            ).grid(row=1, column=1, sticky="w", pady=(0, 2))

        if missing_requires:
            ttk.Separator(inner, orient="horizontal").pack(fill="x", pady=8)
            ttk.Label(
                inner,
                text="以下工具缺少附带文件（例如 .jar），请选择文件把它复制到项目 tools 下的约定位置：",
                style="Muted.TLabel",
            ).pack(anchor="w", pady=(0, 4))
            for plugin, resolution in missing_requires:
                expected = self._missing_require_path(plugin)
                row = ttk.Frame(inner)
                row.pack(fill="x", pady=3, padx=4)
                ttk.Label(row, text=plugin.name, width=32, anchor="w").pack(side="left")
                ttk.Label(row, text=expected, style="Muted.TLabel").pack(side="left", fill="x", expand=True)
                ttk.Button(
                    row,
                    text="选择并导入…",
                    command=lambda p=plugin, e=expected: self._copy_required_file(p, e, dialog),
                ).pack(side="right")

        buttons = ttk.Frame(outer)
        buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(
            buttons, text="保存并重载", style="Accent.TButton",
            command=lambda: self._save_tool_paths(dialog, entries),
        ).pack(side="right")
        ttk.Button(buttons, text="取消", command=dialog.destroy).pack(side="right", padx=6)
        ttk.Button(
            buttons,
            text="打开 tools 目录",
            command=lambda: (ensure_dir(str(Path(self.ps.project_dir) / "tools")), open_in_explorer(str(Path(self.ps.project_dir) / "tools"))),
        ).pack(side="left")

    def _missing_require_path(self, plugin) -> str:
        for requirement in plugin.requires or []:
            path = str(requirement).replace("{project}", self.ps.project_dir)
            if not os.path.isabs(path):
                path = os.path.join(self.ps.project_dir, path)
            if not os.path.isfile(path):
                return os.path.normpath(path)
        return os.path.normpath(str(plugin.requires[0])) if plugin.requires else ""

    def _copy_required_file(self, plugin, expected: str, dialog=None) -> None:
        source = filedialog.askopenfilename(
            title=f"选择 {plugin.name} 缺少的附带文件",
            parent=self.root,
            filetypes=[("所有文件", "*.*")],
        )
        if not source:
            return
        try:
            target = Path(expected)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)
        except Exception as exc:
            messagebox.showerror("导入失败", f"复制附带文件失败：{exc}", parent=self.root)
            return
        if dialog is not None:
            dialog.destroy()
        self._reload()
        self.status_var.set(f"已导入附带文件: {target.name}")

    def _open_tool_paths(self) -> None:
        dialog = tk.Toplevel(self.root)
        dialog.title("工具路径配置")
        dialog.geometry("1020x720")
        dialog.transient(self.root)
        outer = ttk.Frame(dialog, padding=10)
        outer.pack(fill="both", expand=True)
        ttk.Label(
            outer,
            text="留空 = 自动查找（PATH / candidates）。保存后写回 plugins.json 并立即重载。",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(0, 6))

        body = ttk.Frame(outer)
        body.pack(fill="both", expand=True)
        canvas = tk.Canvas(body, highlightthickness=0, background=COLORS["panel"])
        vsb = ttk.Scrollbar(body, orient="vertical", command=canvas.yview)
        inner = ttk.Frame(canvas)
        window = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=vsb.set)
        canvas.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(window, width=e.width))
        canvas.bind("<MouseWheel>", lambda e: canvas.yview_scroll(int(-e.delta / 120), "units"))

        entries: dict[str, tk.StringVar] = {}
        external = [p for p in self.ps.plugins if p.type not in ("internal", "web")]
        groups: dict[str, dict] = {}
        for plugin in external:
            key = plugin.provider or plugin.id
            group = groups.setdefault(
                key,
                {"label": plugin.name, "plugins": [], "resolution": self.resolutions.get(plugin.id)},
            )
            group["plugins"].append(plugin)
            if not group.get("resolution") or group["resolution"].status != "ready":
                group["resolution"] = self.resolutions.get(plugin.id) or group.get("resolution")
        for key, group in groups.items():
            provider = self.ps.providers.get(key) if key else None
            extra = len(group["plugins"])
            label = group["label"] if extra == 1 else str((provider or {}).get("label") or group["label"])
            if extra > 1:
                label = f"{label}（{extra} 个工具）"
            row = ttk.Frame(inner)
            row.pack(fill="x", pady=2, padx=4)
            row.columnconfigure(1, weight=1)
            resolution = group.get("resolution")
            ttk.Label(row, text=label, width=30, anchor="w").grid(row=0, column=0, sticky="w")
            var = tk.StringVar(value=self.ps.tool_paths.get(key, ""))
            entries[key] = var
            ttk.Entry(row, textvariable=var).grid(row=0, column=1, sticky="ew")
            ttk.Button(
                row, text="浏览…", command=lambda v=var: self._browse_tool_path(v)
            ).grid(row=0, column=2, padx=(4, 0))
            auto = (resolution.path if resolution and resolution.path else (resolution.detail if resolution else "由 provider 自动查找"))
            ttk.Label(row, text="自动: " + auto, style="Muted.TLabel").grid(
                row=1, column=1, sticky="w", pady=(0, 3)
            )

        buttons = ttk.Frame(outer)
        buttons.pack(fill="x", pady=(8, 0))
        ttk.Button(buttons, text="保存并重载", style="Accent.TButton",
                   command=lambda: self._save_tool_paths(dialog, entries)).pack(side="right")
        ttk.Button(buttons, text="取消", command=dialog.destroy).pack(side="right", padx=6)
        ttk.Button(buttons, text="打开 plugins.json", command=self._open_config).pack(side="left")

    def _add_custom_tool(self) -> None:
        dialog = tk.Toplevel(self.root)
        dialog.title("添加工具箱没有的新工具")
        dialog.geometry("760x650")
        dialog.transient(self.root)
        body = ttk.Frame(dialog, padding=16)
        body.pack(fill="both", expand=True)
        body.columnconfigure(1, weight=1)

        name_var = tk.StringVar()
        type_var = tk.StringVar(value="cmd")
        category_var = tk.StringVar(value="自定义")
        program_var = tk.StringVar()
        args_var = tk.StringVar()
        command_var = tk.StringVar()
        desc_var = tk.StringVar()
        needs_file_var = tk.BooleanVar(value=True)

        ttk.Label(body, text="名称").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(body, textvariable=name_var).grid(row=0, column=1, sticky="ew", pady=4)
        ttk.Label(body, text="类型").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Combobox(body, textvariable=type_var, values=("cmd", "gui"), state="readonly").grid(
            row=1, column=1, sticky="w", pady=4
        )
        ttk.Label(body, text="分类").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Combobox(body, textvariable=category_var, values=tuple(self.ps.categories()) + ("自定义",)).grid(
            row=2, column=1, sticky="w", pady=4
        )

        ttk.Label(body, text="程序文件（推荐）").grid(row=3, column=0, sticky="w", pady=4)
        program_row = ttk.Frame(body)
        program_row.grid(row=3, column=1, sticky="ew", pady=4)
        program_row.columnconfigure(0, weight=1)
        ttk.Entry(program_row, textvariable=program_var).grid(row=0, column=0, sticky="ew")
        ttk.Button(
            program_row, text="选择…", command=lambda: self._browse_tool_path(program_var)
        ).grid(row=0, column=1, padx=(4, 0))

        ttk.Label(body, text="参数").grid(row=4, column=0, sticky="w", pady=4)
        ttk.Entry(body, textvariable=args_var).grid(row=4, column=1, sticky="ew", pady=4)
        ttk.Label(
            body,
            text=(
                "选择程序文件后，参数会自动接在程序后面；可用占位符：\n"
                '"{file}"  "{outdir}"  "{stem}"  "{wslfile}"  "{wsloutdir}"\n'
                '例："{file}" -o "{outdir}"；GUI 工具可留空。'
            ),
            style="Muted.TLabel",
            justify="left",
        ).grid(row=5, column=1, sticky="w", pady=(0, 8))

        ttk.Label(body, text="高级：完整命令模板").grid(row=6, column=0, sticky="nw", pady=4)
        command_entry = ttk.Entry(body, textvariable=command_var)
        command_entry.grid(row=6, column=1, sticky="ew", pady=4)
        ttk.Label(
            body,
            text=(
                "只有不选程序文件时才必填。适用于 WSL 命令、脚本或已经写好的完整命令行。\n"
                '例：wsl -e exiftool -a -u -g1 "{wslfile}"'
            ),
            style="Muted.TLabel",
            justify="left",
        ).grid(row=7, column=1, sticky="w", pady=(0, 8))

        ttk.Label(body, text="说明").grid(row=8, column=0, sticky="w", pady=4)
        ttk.Entry(body, textvariable=desc_var).grid(row=8, column=1, sticky="ew", pady=4)
        ttk.Checkbutton(body, text="需要目标文件", variable=needs_file_var).grid(
            row=9, column=1, sticky="w", pady=4
        )
        ttk.Label(
            body,
            text=(
                "保存后会写入 plugins.json 的 providers（程序文件只登记一次）和 plugins 列表，"
                "然后立即重载。\\n后续可在「工具路径配置」里统一更换程序路径。"
            ),
            style="Muted.TLabel",
            justify="left",
        ).grid(row=10, column=1, sticky="w", pady=(8, 0))

        buttons = ttk.Frame(body)
        buttons.grid(row=11, column=0, columnspan=2, sticky="ew", pady=(16, 0))
        ttk.Button(buttons, text="取消", command=dialog.destroy).pack(side="right")
        ttk.Button(
            buttons,
            text="保存并重载",
            style="Accent.TButton",
            command=lambda: self._save_custom_tool(
                dialog, name_var, type_var, category_var, program_var, args_var,
                command_var, desc_var, needs_file_var,
            ),
        ).pack(side="right", padx=6)
        command_entry.focus_set()

    def _save_custom_tool(
        self, dialog, name_var, type_var, category_var, program_var, args_var,
        command_var, desc_var, needs_file_var,
    ) -> None:
        import json

        name = name_var.get().strip()
        program = program_var.get().strip().replace("\\", "/")
        args = args_var.get().strip()
        command = command_var.get().strip()
        if not name:
            self.status_var.set("自定义工具需要名称")
            return
        if program:
            if not os.path.isfile(program):
                self.status_var.set("程序文件不存在，请重新选择")
                return
            if not command:
                basename = Path(program).name
                command = f'"{basename}"' + (f" {args}" if args else "")
        elif not command:
            self.status_var.set("请选择程序文件，或填写完整命令模板")
            return
        if any(session.running for session in self.sessions.values()):
            self.status_var.set("还有面板在运行，先等待或取消后再添加工具")
            return

        base = re.sub(r"[^0-9a-zA-Z_]+", "_", name).strip("_").lower() or "custom"
        plugin_id = f"custom_{base}"[:40]
        try:
            config_path = Path(self.ps.path)
            config = json.loads(config_path.read_text(encoding="utf-8-sig"))
            plugins = config.setdefault("plugins", [])
            providers = config.setdefault("providers", {})
            existing = {item.get("id") for item in plugins}
            candidate = plugin_id
            index = 2
            while candidate in existing:
                candidate = f"{plugin_id}_{index}"
                index += 1
            entry = {
                "id": candidate,
                "name": name,
                "type": type_var.get().strip() or "cmd",
                "category": category_var.get().strip() or "自定义",
                "command": command,
                "desc": desc_var.get().strip(),
                "needs_file": bool(needs_file_var.get()),
                "save_report": True,
                "cwd": "output",
            }
            if program:
                provider_id = f"custom_{base}"[:40]
                suffix = 2
                while provider_id in providers:
                    provider_id = f"custom_{base}_{index}"[:40]
                    index += 1
                providers[provider_id] = {
                    "label": name,
                    "exe": Path(program).name,
                    "candidates": [program],
                }
                entry["provider"] = provider_id
                if Path(program).suffix.lower() in (".bat", ".cmd"):
                    entry["shell"] = True
            self._backup_config()
            plugins.append(entry)
            config_path.write_text(
                json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
        except Exception as exc:
            self.status_var.set(f"保存失败: {exc}")
            return
        dialog.destroy()
        self._reload()
        self._refresh_plugin_list()
        if self.ps.by_id(candidate):
            self._select_plugin(self.ps.by_id(candidate))
        self.status_var.set(f"已添加自定义工具: {name}")

    def _browse_tool_path(self, var: tk.StringVar) -> None:
        path = filedialog.askopenfilename(
            title="选择工具程序",
            filetypes=[("可执行文件", "*.exe;*.bat;*.cmd"), ("所有文件", "*.*")],
            parent=self.root,
        )
        if path:
            var.set(path.replace("\\", "/"))

    def _save_tool_paths(self, dialog, entries: dict) -> None:
        if any(session.running for session in self.sessions.values()):
            self.status_var.set("还有面板在运行，先等待或取消后再改工具路径")
            return
        import json

        try:
            config_path = Path(self.ps.path)
            config = json.loads(config_path.read_text(encoding="utf-8-sig"))
            tool_paths = config.get("tool_paths") or {}
            for plugin_id, var in entries.items():
                value = var.get().strip()
                if value:
                    tool_paths[plugin_id] = value.replace("\\", "/")
                else:
                    tool_paths.pop(plugin_id, None)
            self._backup_config()
            config["tool_paths"] = tool_paths
            config_path.write_text(
                json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
        except Exception as exc:
            self.status_var.set(f"保存失败: {exc}")
            return
        dialog.destroy()
        self._reload()
        self.status_var.set("工具路径已保存，插件已重载")

    def _backup_config(self) -> None:
        import shutil

        path = Path(self.ps.path)
        if path.is_file():
            backup = path.with_name(path.name + "." + time.strftime("%Y%m%d_%H%M%S") + ".bak")
            shutil.copy2(path, backup)

    def _export_config(self) -> None:
        source = Path(self.ps.path)
        if not source.is_file():
            self.status_var.set("找不到 plugins.json")
            return
        target = filedialog.asksaveasfilename(
            title="导出配置文件",
            defaultextension=".json",
            initialfile=f"ylenia-config-{__version__}.json",
            filetypes=[("JSON 配置", "*.json"), ("所有文件", "*.*")],
            parent=self.root,
        )
        if not target:
            return
        try:
            import shutil

            shutil.copy2(source, target)
            self.status_var.set(f"配置已导出: {target}")
        except Exception as exc:
            messagebox.showerror("导出失败", str(exc), parent=self.root)

    def _import_config(self) -> None:
        if any(session.running for session in self.sessions.values()):
            self.status_var.set("还有面板在运行，先等待或取消后再导入配置")
            return
        source = filedialog.askopenfilename(
            title="导入配置文件",
            filetypes=[("JSON 配置", "*.json"), ("所有文件", "*.*")],
            parent=self.root,
        )
        if not source:
            return
        try:
            import json
            from .model import PluginError, load_plugins

            raw = json.loads(Path(source).read_text(encoding="utf-8-sig"))
            if not isinstance(raw, dict) or not isinstance(raw.get("plugins"), list):
                raise ValueError("不是有效的 Ylenia 插件配置")
            tmp = Path(self.ps.path).with_name(".ylenia_import_check.json")
            tmp.write_text(json.dumps(raw, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            try:
                load_plugins(tmp)
            finally:
                tmp.unlink(missing_ok=True)
            self._backup_config()
            Path(self.ps.path).write_text(
                json.dumps(raw, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
            self._reload()
            self.status_var.set("配置已导入并重载；原配置已自动备份")
        except (PluginError, ValueError, OSError, json.JSONDecodeError) as exc:
            messagebox.showerror("导入失败", str(exc), parent=self.root)

    @staticmethod
    def _version_key(value: str) -> tuple:
        import re

        return tuple(int(part) for part in re.findall(r"\d+", value)[:4]) or (0,)

    def _check_update(self) -> None:
        import json
        import threading
        import urllib.request

        if getattr(self, "_update_checking", False):
            return
        self._update_checking = True
        self.status_var.set("正在检查 GitHub 最新版本…")

        def worker():
            tag = ""
            url = "https://github.com/Zaccaria-Y/Ylenia-CTF-ToolsBox/releases/latest"
            notice = ""
            try:
                request = urllib.request.Request(
                    "https://api.github.com/repos/Zaccaria-Y/Ylenia-CTF-ToolsBox/releases/latest",
                    headers={"User-Agent": "Ylenia-CTF-ToolsBox"},
                )
                with urllib.request.urlopen(request, timeout=10) as response:
                    data = json.loads(response.read().decode("utf-8"))
                tag = str(data.get("tag_name") or "").lstrip("vV")
                url = str(data.get("html_url") or url)
                if self._version_key(tag) > self._version_key(__version__):
                    notice = "new"
                elif tag:
                    notice = "current"
                else:
                    notice = "error"
            except Exception as exc:
                notice = "error"
                tag = str(exc)
            self.root.after(0, self._update_check_finished, notice, tag, url)

        threading.Thread(target=worker, daemon=True).start()

    def _update_check_finished(self, notice: str, tag: str, url: str) -> None:
        self._update_checking = False
        if notice == "new":
            if messagebox.askyesno(
                "发现新版本",
                f"GitHub 最新版本是 v{tag}，当前版本是 v{__version__}。\n是否打开发布页面下载？",
                parent=self.root,
            ):
                webbrowser.open(url)
            self.status_var.set(f"发现新版本 v{tag}")
        elif notice == "current":
            messagebox.showinfo("检查更新", f"当前已是最新版本 v{__version__}。", parent=self.root)
            self.status_var.set(f"已是最新版本 v{__version__}")
        else:
            messagebox.showwarning(
                "检查更新失败",
                f"无法访问 GitHub 更新服务：\n{tag}\n\n可以手动打开：\n{url}",
                parent=self.root,
            )
            self.status_var.set("检查更新失败")

    def _open_config(self) -> None:
        try:
            os.startfile(self.ps.path)
        except Exception:
            self.status_var.set(self.ps.path)

    def _reload(self) -> None:
        if any(s.running for s in self.sessions.values()):
            self.status_var.set("还有面板在运行，稍后再重载插件")
            return
        try:
            new_set = load_plugins(self.ps.path)
        except PluginError as exc:
            self.status_var.set(f"加载失败: {exc}")
            return
        self.ps = new_set
        self.outdir = ensure_dir(new_set.output_dir)
        self.report = Report(new_set.report_path, new_set.settings.get("max_report_bytes", 262144))
        self._refresh_resolutions()
        self._refresh_plugin_list()
        for session in self.sessions.values():
            if session.preset is not None and session.steps_box is not None:
                self._fill_preset_steps(session)
        self.status_var.set(f"插件已重新加载: {len(new_set.plugins)} 个")

    def _env_check(self) -> None:
        import platform

        lines = [
            f"Ylenia CTF ToolsBox v{__version__} 环境自检",
            f"时间: {timestamp()}",
            f"Python: {platform.python_version()} ({platform.system()} {platform.release()})",
            f"插件配置: {self.ps.path}",
            f"输出目录: {self.outdir}",
            f"报告文件: {self.report.path}",
        ]
        try:
            import PIL

            lines.append(f"Pillow: {PIL.__version__}")
        except Exception:
            lines.append("Pillow: 未安装（PNG LSB 不可用）")
        try:
            import numpy

            lines.append(f"numpy: {numpy.__version__}")
        except Exception:
            lines.append("numpy: 未安装")

        builtin = [p for p in self.ps.plugins if p.type == "internal"]
        external = [p for p in self.ps.plugins if p.type != "internal" and p.type != "web"]
        web_plugins = [p for p in self.ps.plugins if p.type == "web"]
        ready = [p for p in external if self.resolutions[p.id].status == "ready"]
        lines.append("")
        lines.append(f"内置能力: {len(builtin)} 项（始终可用）")
        lines.append(f"外部工具: 可用 {len(ready)} / {len(external)}")
        lines.append(f"网页工具: {len(web_plugins)} 个")
        lines.append(f"拖放: {'已启用' if self.dnd else '未启用'}")
        lines.append("")
        for plugin in self.ps.plugins:
            res = self.resolutions.get(plugin.id)
            mark = {"builtin": "[内置]", "ready": "[可用]", "web": "[网页]", "missing": "[缺失]"}[res.status]
            lines.append(f"{mark} {plugin.name}")
            if res.path:
                lines.append(f"        {res.path}")
            elif res.status == "missing":
                lines.append(f"        {res.detail}")

        text = "\n".join(lines)
        try:
            saved = Path(self.outdir) / "env_check.txt"
            saved.write_text(text, encoding="utf-8")
        except Exception:
            saved = None

        dialog = tk.Toplevel(self.root)
        dialog.title("环境自检")
        dialog.geometry("880x640")
        dialog.transient(self.root)
        frame = ttk.Frame(dialog, padding=10)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        box = tk.Text(frame, wrap="none", font=self.mono_font, padx=8, pady=8)
        box.grid(row=0, column=0, sticky="nsew")
        ysb = ttk.Scrollbar(frame, orient="vertical", command=box.yview)
        ysb.grid(row=0, column=1, sticky="ns")
        box.configure(yscrollcommand=ysb.set)
        box.insert("1.0", text)
        box.configure(state="disabled")
        buttons = ttk.Frame(frame)
        buttons.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        if saved:
            ttk.Label(buttons, text=f"已保存: {saved}", style="Muted.TLabel").pack(side="left")
        ttk.Button(buttons, text="关闭", command=dialog.destroy).pack(side="right")
        ttk.Button(
            buttons,
            text="复制",
            command=lambda: (self.root.clipboard_clear(), self.root.clipboard_append(text)),
        ).pack(side="right", padx=6)

    # ------------------------------------------------------------------ #
    # 帮助 / 关闭
    # ------------------------------------------------------------------ #
    def _show_help(self) -> None:
        text = (
            "使用流程:\n"
            "1. 选择或拖入文件（Ctrl+O，也可以直接把文件拖进窗口）。\n"
            "2. 单击左侧插件选中（状态栏显示状态），双击或按 Enter 打开独立面板，\n"
            "   面板里显示输入、参数与最终命令。\n"
            "3. 在面板里点「执行」才开始运行；再点别的插件会再开一个面板，\n"
            "   多个面板可以同时运行、互不遮挡。\n"
            "4. 标签栏像浏览器：每个标签自带 ✕，中键点标签、右键菜单也能关闭，\n"
            "   标签多了可横向滚动。\n"
            "5. GUI 工具会打开自己的窗口（↗ 标记），面板里有启动命令与说明；\n"
            "   控制台工具的输出仍显示在面板内。\n"
            "6. 右键工具可以收藏；顶部「批量」或拖入多个文件后双击工具，会批量开面板。\n"
            "6. 输出区点「查找」或 Ctrl+F 搜当前结果；选择文件后左侧有「★ 推荐」。\n"
            "7. 文件菜单可配置工具路径、恢复上次面板；输出可复制/导出/暂停自动滚动。\n\n"
            "输入来源:\n"
            "  ◆ 内置能力无需安装；文件类插件直接读取目标文件。\n"
            "  XOR / Base / 凯撒 / 哈希支持直接粘贴文本，不必选择文件；\n"
            "  文本可写 0x…、hex:…、\\x41 形式。\n\n"
            "快捷键:\n"
            "  Ctrl+K 快速查找     Ctrl+O 选择文件    Ctrl+W 关闭面板\n"
            "  Ctrl+S 导出输出     Ctrl+Enter 执行当前面板\n"
            "  Ctrl+F 聚焦侧栏搜索  Ctrl+Tab 切换面板    ↑/↓ 选择插件\n"
            "  F5 一键筛查         Esc 取消当前面板\n"
            "  搜索支持别名: lsb/qr/zip/rsa/pcap/exif/morse/sstv…\n\n"
            "自定义插件:\n"
            "  编辑 plugins.json，新增后按 Ctrl+R 重新加载。\n"
            "  占位符: {file} {outdir} {stem} {filename} {ext} {filedir} {project}\n"
            "  以及 inputs 中定义的任意 key。"
        )
        messagebox.showinfo("使用说明", text, parent=self.root)

    def _show_about(self) -> None:
        messagebox.showinfo(
            "关于",
            f"Ylenia CTF ToolsBox v{__version__}\n\n"
            "插件驱动的 CTF 杂项 / 隐写 / 文件分析 / 流量取证调度外壳。\n"
            "主程序只负责调度，分析能力来自插件配置与内置函数。\n\n"
            "本工具仅用于学习与 CTF 竞赛，请勿用于非法用途。",
            parent=self.root,
        )

    def _on_tk_error(self, exc_type, exc_value, exc_tb) -> None:
        self.status_var.set(f"界面异常: {exc_type.__name__}: {exc_value}")

    def _on_close(self) -> None:
        if self._search_job is not None:
            try:
                self.root.after_cancel(self._search_job)
            except Exception:
                pass
            self._search_job = None
        for session in list(self.sessions.values()):
            if session.running:
                session.cancelled.set()
                if session.handle is not None:
                    session.handle.cancel()
        if self.dnd is not None:
            try:
                self.dnd.close()
            except Exception:
                pass
        self._save_state()
        self.root.destroy()


def launch(pluginset: PluginSet, open_plugin: str | None = None, initial_file: str | None = None) -> None:
    if os.name == "nt":
        try:
            import ctypes

            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    try:
        from tkinterdnd2 import TkinterDnD

        root = TkinterDnD.Tk()
    except Exception:
        root = tk.Tk()
    root.withdraw()
    app = App(root, pluginset)
    if initial_file:
        try:
            app._set_global_file(str(Path(initial_file).resolve()))
        except Exception:
            pass
    if open_plugin:
        plugin = pluginset.by_id(open_plugin)
        if plugin is not None:
            if plugin.type == "web":
                app._open_web(plugin)
            else:
                app._open_plugin_session(plugin)
    root.deiconify()
    root.mainloop()

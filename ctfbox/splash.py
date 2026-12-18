"""启动动画：紫色渐变 + 2x 超采样自绘显示器 + 光晕 + 文字淡入。"""

from __future__ import annotations

import math
import tkinter as tk

from PIL import Image, ImageDraw, ImageFilter, ImageFont, ImageTk

WIDTH = 860
HEIGHT = 500
SUPERSAMPLE = 2
FRAMES = 18
FRAME_MS = 12

ACCENT = (203, 156, 255)
ACCENT_DIM = (168, 85, 247)
TEXT = (245, 243, 255)
MUTED = (167, 139, 250)


def _font(size: int, bold: bool = False, mono: bool = False):
    names = []
    if mono:
        names = ["C:/Windows/Fonts/consola.ttf", "C:/Windows/Fonts/CascadiaMono.ttf"]
    elif bold:
        names = ["C:/Windows/Fonts/msyhbd.ttc", "C:/Windows/Fonts/segoeuib.ttf"]
    else:
        names = ["C:/Windows/Fonts/msyh.ttc", "C:/Windows/Fonts/segoeui.ttf"]
    for name in names:
        try:
            return ImageFont.truetype(name, size)
        except Exception:
            continue
    return ImageFont.load_default()


def _rounded_path(x0: float, y0: float, x1: float, y1: float, radius: float):
    points = []

    def add_line(ax, ay, bx, by, steps=24):
        for step in range(steps + 1):
            points.append((ax + (bx - ax) * step / steps, ay + (by - ay) * step / steps))

    def add_arc(cx, cy, start, end, steps=16):
        for step in range(steps + 1):
            angle = math.radians(start + (end - start) * step / steps)
            points.append((cx + radius * math.cos(angle), cy + radius * math.sin(angle)))

    add_line(x0 + radius, y0, x1 - radius, y0)
    add_arc(x1 - radius, y0 + radius, -90, 0)
    add_line(x1, y0 + radius, x1, y1 - radius)
    add_arc(x1 - radius, y1 - radius, 0, 90)
    add_line(x1 - radius, y1, x0 + radius, y1)
    add_arc(x0 + radius, y1 - radius, 90, 180)
    add_line(x0, y1 - radius, x0, y0 + radius)
    add_arc(x0 + radius, y0 + radius, 180, 270)
    return points


def _draw_partial(draw, points, fraction, color, width):
    if fraction <= 0 or len(points) < 2:
        return
    lengths = []
    total = 0.0
    for index in range(1, len(points)):
        length = math.dist(points[index - 1], points[index])
        lengths.append(length)
        total += length
    target = total * min(1.0, fraction)
    path = [points[0]]
    walked = 0.0
    for index, length in enumerate(lengths, start=1):
        if walked + length <= target:
            path.append(points[index])
            walked += length
        else:
            remain = max(0.0, target - walked)
            if length > 0:
                ratio = remain / length
                ax, ay = points[index - 1]
                bx, by = points[index]
                path.append((ax + (bx - ax) * ratio, ay + (by - ay) * ratio))
            break
    if len(path) >= 2:
        draw.line(path, fill=color, width=width, joint="curve")


def _background(width: int, height: int, scale: int) -> Image.Image:
    image = Image.new("RGB", (width, height), (9, 6, 18))
    draw = ImageDraw.Draw(image)
    for y in range(height):
        t = y / height
        red = int(9 + 30 * t)
        green = int(6 + 12 * t)
        blue = int(18 + 52 * t)
        draw.line([(0, y), (width, y)], fill=(red, green, blue), width=1)

    glow = Image.new("L", (width, height), 0)
    glow_draw = ImageDraw.Draw(glow)
    glow_draw.ellipse(
        (120 * scale, -100 * scale, width - 120 * scale, height + 80 * scale), fill=100
    )
    glow = glow.filter(ImageFilter.GaussianBlur(110 * scale))
    tint = Image.new("RGB", (width, height), (76, 29, 149))
    image = Image.composite(tint, image, glow.point(lambda value: int(value * 0.62)))

    overlay = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    dot = ImageDraw.Draw(overlay)
    step = 38 * scale
    size = max(1, scale)
    for x in range(0, width, step):
        for y in range(0, height, step):
            dot.ellipse((x, y, x + size - 1, y + size - 1), fill=(196, 181, 253, 20))
    return Image.alpha_composite(image.convert("RGBA"), overlay).convert("RGB")


class SplashScreen:
    def __init__(self, root: tk.Tk, on_done) -> None:
        self.root = root
        self.on_done = on_done
        self.index = 0
        self.finished = False
        self.background = _background(WIDTH, HEIGHT, 1).convert("RGBA")
        self.title_font = _font(46 * SUPERSAMPLE, bold=True)
        self.subtitle_font = _font(15 * SUPERSAMPLE, mono=True)
        self.top = tk.Toplevel(root)
        self.top.overrideredirect(True)
        self.top.configure(background="#090612")
        self.top.attributes("-topmost", True)
        screen_w = root.winfo_screenwidth()
        screen_h = root.winfo_screenheight()
        x = max(0, (screen_w - WIDTH) // 2)
        y = max(0, (screen_h - HEIGHT) // 2 - 40)
        self.top.geometry(f"{WIDTH}x{HEIGHT}+{x}+{y}")
        self.label = tk.Label(self.top, borderwidth=0, background="#090612")
        self.label.pack(fill="both", expand=True)
        self.photo = None
        self.top.bind("<Button-1>", lambda _e: self._finish())
        self.top.bind("<Key>", lambda _e: self._finish())
        self.top.focus_force()
        self.top.after(8, self._play)

    def _ease(self, value: float) -> float:
        value = max(0.0, min(1.0, value))
        return 1 - (1 - value) ** 3

    def _frame(self, index: int) -> Image.Image:
        scale = SUPERSAMPLE
        width = WIDTH * scale
        height = HEIGHT * scale
        progress = index / max(1, FRAMES - 1)

        layer = Image.new("RGBA", (width, height), (0, 0, 0, 0))
        draw = ImageDraw.Draw(layer)

        logo_progress = self._ease(min(1.0, progress / 0.55))
        stand_progress = self._ease(max(0.0, (progress - 0.32) / 0.26))
        text_progress = self._ease(max(0.0, (progress - 0.42) / 0.38))
        bar_progress = min(1.0, max(0.0, (progress - 0.55) / 0.45))
        pulse = 0.5 + 0.5 * math.sin(progress * math.pi * 3)

        monitor = _rounded_path(
            280 * scale, 130 * scale, 580 * scale, 330 * scale, 24 * scale
        )

        # 光晕在 1x 上模糊，再放大贴回，比整帧 2x 模糊快很多
        bx0, by0, bx1, by1 = 250, 90, 610, 410
        glow = Image.new("RGBA", (bx1 - bx0, by1 - by0), (0, 0, 0, 0))
        glow_draw = ImageDraw.Draw(glow)
        shifted = [(x / scale - bx0, y / scale - by0) for x, y in monitor]
        _draw_partial(glow_draw, shifted, logo_progress, (*ACCENT, 190), 10)
        if stand_progress > 0:
            stand_end = 390 + 80 * stand_progress
            glow_draw.line(
                [(390 - bx0, 372 - by0), (stand_end - bx0, 372 - by0)],
                fill=(*ACCENT, 180),
                width=12,
            )
        glow = glow.filter(ImageFilter.GaussianBlur(10))
        glow = glow.resize(((bx1 - bx0) * scale, (by1 - by0) * scale), Image.BILINEAR)
        layer.paste(glow, (bx0 * scale, by0 * scale), glow)
        draw = ImageDraw.Draw(layer)

        _draw_partial(draw, monitor, logo_progress, (*ACCENT, 255), 4 * scale)
        if stand_progress > 0:
            stand_end = (390 + 80 * stand_progress) * scale
            draw.line(
                [(390 * scale, 372 * scale), (stand_end, 372 * scale)],
                fill=(*ACCENT, 255),
                width=5 * scale,
            )

        if logo_progress >= 0.35:
            line_y = (130 + 200 * self._ease((progress - 0.3) / 0.45)) * scale
            if 130 * scale <= line_y <= 330 * scale:
                draw.line(
                    [(286 * scale, line_y), (574 * scale, line_y)],
                    fill=(216, 180, 254, 55),
                    width=max(1, scale),
                )

        if text_progress > 0:
            alpha = int(255 * text_progress)
            title_font = self.title_font
            subtitle_font = self.subtitle_font
            title = "Ylenia CTF ToolsBox"
            bbox = draw.textbbox((0, 0), title, font=title_font)
            title_width = bbox[2] - bbox[0]
            draw.text(
                ((width - title_width) / 2, 392 * scale),
                title,
                font=title_font,
                fill=(*TEXT, alpha),
            )
            spaced = "  ".join("PLUGIN  WORKBENCH")
            bbox = draw.textbbox((0, 0), spaced, font=subtitle_font)
            sub_width = bbox[2] - bbox[0]
            draw.text(
                ((width - sub_width) / 2, 452 * scale),
                spaced,
                font=subtitle_font,
                fill=(*MUTED, int(alpha * 0.9)),
            )

        bar_width = 260 * scale
        x0 = (width - bar_width) / 2
        y0 = 486 * scale
        draw.line(
            [(x0, y0), (x0 + bar_width, y0)], fill=(72, 45, 100, 255), width=2 * scale
        )
        draw.line(
            [(x0, y0), (x0 + bar_width * bar_progress, y0)],
            fill=(*ACCENT_DIM, 255),
            width=2 * scale,
        )
        dot_x = x0 + bar_width * bar_progress
        radius = (2 + pulse * 1.2) * scale
        draw.ellipse(
            (dot_x - radius, y0 - radius, dot_x + radius, y0 + radius),
            fill=(*ACCENT, 255),
        )

        crop = (200 * scale, 80 * scale, 660 * scale, HEIGHT * scale)
        small = layer.crop(crop).resize((460, HEIGHT - 80), Image.LANCZOS)
        base = self.background.copy()
        base.paste(small, (200, 80), small)
        return base.convert("RGB")

    def _play(self) -> None:
        if self.finished:
            return
        if self.index >= FRAMES:
            self._finish()
            return
        frame = self._frame(self.index)
        self.photo = ImageTk.PhotoImage(frame)
        self.label.configure(image=self.photo)
        self.index += 1
        self.top.after(FRAME_MS, self._play)

    def _finish(self) -> None:
        if self.finished:
            return
        self.finished = True
        try:
            self.top.destroy()
        except tk.TclError:
            pass
        self.on_done()

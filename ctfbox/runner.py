"""命令模板、进程调度与输出解码。"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


class TemplateError(ValueError):
    """命令模板无法解析。"""


def tokenize(template: str) -> list[str]:
    """按 shell 习惯切分命令，支持 '...' 与 "..."，但**不**处理反斜杠转义。

    Windows 路径里的反斜杠必须原样保留，因此这里只把引号当作分组符号。
    未闭合的引号会抛出 TemplateError。
    """
    tokens: list[str] = []
    buf: list[str] = []
    quote = ""
    has_token = False
    for ch in template:
        if quote:
            if ch == quote:
                quote = ""
            else:
                buf.append(ch)
            has_token = True
        elif ch in ("'", '"'):
            quote = ch
            has_token = True
        elif ch.isspace():
            if has_token:
                tokens.append("".join(buf))
                buf = []
                has_token = False
        else:
            buf.append(ch)
            has_token = True
    if quote:
        raise TemplateError(f"命令模板中的引号未闭合: {template}")
    if has_token:
        tokens.append("".join(buf))
    return tokens


def to_wsl_path(path: str) -> str:
    """把 Windows 路径转成 WSL 的 /mnt/x/... 形式。"""
    if not path:
        return path
    absolute = os.path.abspath(path)
    drive, rest = os.path.splitdrive(absolute)
    if len(drive) == 2 and drive[1] == ":":
        return "/mnt/" + drive[0].lower() + rest.replace("\\", "/")
    return absolute.replace("\\", "/")


def build_argv(
    plugin,
    *,
    file_path: str,
    outdir: str,
    project_dir: str,
    inputs: dict[str, str] | None = None,
) -> list[str]:
    """把插件模板渲染成 argv 列表（占位符按整个参数替换，天然避免注入）。"""
    if not plugin.command:
        raise TemplateError(f"插件 {plugin.id} 没有配置 command")

    p = Path(file_path).resolve() if file_path else Path("")
    mapping = {
        "file": str(p),
        "filename": p.name,
        "stem": p.stem,
        "ext": p.suffix.lstrip("."),
        "filedir": str(p.parent),
        "outdir": outdir,
        "project": project_dir,
        "wslfile": to_wsl_path(str(p)) if file_path else "",
        "wsldir": to_wsl_path(str(p.parent)) if file_path else "",
        "wsloutdir": to_wsl_path(outdir),
    }
    for key, value in (inputs or {}).items():
        mapping[str(key)] = "" if value is None else str(value)

    argv: list[str] = []
    for token in tokenize(plugin.command):
        rendered = token
        for key, value in mapping.items():
            rendered = rendered.replace("{" + key + "}", value)
        if "{" in rendered:
            import re

            missing = [
                name
                for name in re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", rendered)
                if name not in mapping
            ]
            if missing:
                raise TemplateError(
                    f"插件 {plugin.id} 的占位符没有对应取值: {', '.join(sorted(set(missing)))}"
                )
        argv.append(rendered)
    if not argv:
        raise TemplateError(f"插件 {plugin.id} 的命令为空")
    return argv


def resolve_cwd(plugin, project_dir: str, outdir: str, default_cwd: str = "output") -> str:
    """决定子进程工作目录：插件 cwd > settings.default_cwd。"""
    raw = plugin.cwd or default_cwd or project_dir
    if raw in ("output", "{outdir}"):
        return outdir
    if raw in ("project", "{project}", "."):
        return project_dir
    raw = str(raw).replace("{project}", project_dir).replace("{outdir}", outdir)
    if not os.path.isabs(raw):
        raw = os.path.join(project_dir, raw)
    if not os.path.isdir(raw):
        try:
            os.makedirs(raw, exist_ok=True)
        except OSError:
            raw = outdir if os.path.isdir(outdir) else project_dir
    return raw


def describe_command(argv: list[str]) -> str:
    """生成用于展示/复制的命令行文本。"""
    if os.name != "nt":
        import shlex

        return " ".join(shlex.quote(a) for a in argv)
    out = []
    for a in argv:
        if a and not any(ch in a for ch in ' \t"'):
            out.append(a)
        else:
            out.append('"' + a.replace('"', '\\"') + '"')
    return " ".join(out)


def _looks_utf8(buf: bytes) -> bool:
    try:
        buf.decode("utf-8")
        return True
    except UnicodeDecodeError as exc:
        return exc.reason == "unexpected end of data" and exc.end == len(buf)


def _utf8_tail(buf: bytes) -> int:
    """返回末尾可能被截断的 UTF-8 序列长度。"""
    if not buf:
        return 0
    for i in range(1, min(4, len(buf)) + 1):
        b = buf[-i]
        if b & 0xC0 == 0x80:
            continue
        if b < 0x80:
            need = 1
        elif b >> 5 == 0b110:
            need = 2
        elif b >> 4 == 0b1110:
            need = 3
        elif b >> 3 == 0b11110:
            need = 4
        else:
            return 0
        return i if i < need else 0
    return 0


class StreamDecoder:
    """逐块解码子进程输出：先按 UTF-8，失败则按 GBK（中文 Windows 工具）。"""

    def __init__(self) -> None:
        self.encoding: str | None = None
        self.pending = b""

    def feed(self, data: bytes, final: bool = False) -> str:
        buf = self.pending + data
        self.pending = b""
        if not buf:
            return ""
        if self.encoding is None:
            self.encoding = "utf-8" if _looks_utf8(buf) else "gbk"
        if self.encoding == "utf-8" and not final:
            keep = _utf8_tail(buf)
            if keep:
                self.pending = buf[-keep:]
                buf = buf[:-keep]
        if not buf:
            return ""
        if self.encoding == "utf-8":
            try:
                return buf.decode("utf-8")
            except UnicodeDecodeError:
                # 同一路输出里混入 GBK（中文 Windows 工具）时回退
                try:
                    return buf.decode("gbk")
                except UnicodeDecodeError:
                    return buf.decode("utf-8", "replace")
        try:
            return buf.decode("gbk")
        except UnicodeDecodeError:
            return buf.decode("utf-8", "replace")

    def flush(self) -> str:
        return self.feed(b"", final=True)


@dataclass
class RunResult:
    argv: list[str]
    returncode: int | None = None
    output: str = ""
    duration: float = 0.0
    cancelled: bool = False
    timed_out: bool = False
    error: str = ""
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.error == "" and not self.cancelled and not self.timed_out and self.returncode == 0


class RunHandle:
    """一个正在运行的外部进程；可在主线程 cancel()，在工作线程 wait()。"""

    def __init__(
        self,
        argv: list[str],
        *,
        cwd: str | None = None,
        timeout: float = 0,
        shell: bool = False,
        env_extra: dict[str, str] | None = None,
        path_prepend: list[str] | None = None,
        on_output=None,
        max_output_bytes: int = 8 * 1024 * 1024,
        fallback_cwd: str | None = None,
    ) -> None:
        self.argv = argv
        self.cwd = cwd
        self.fallback_cwd = fallback_cwd
        self.timeout = max(0.0, float(timeout or 0))
        self.shell = shell
        self.env_extra = env_extra or {}
        self.path_prepend = [p for p in (path_prepend or []) if p]
        self.on_output = on_output
        self.max_output_bytes = max_output_bytes
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()
        self._cancelled = False
        self._timed_out = False
        self._timer: threading.Timer | None = None
        self._chunks: list[str] = []
        self._size = 0
        self.truncated = False
        self.error = ""

    @property
    def pid(self) -> int | None:
        proc = self._proc
        return proc.pid if proc else None

    def start(self) -> None:
        env = os.environ.copy()
        env.pop("PYTHONHOME", None)
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        env.update(self.env_extra)
        if self.path_prepend:
            env["PATH"] = os.pathsep.join(self.path_prepend + [env.get("PATH", "")])
        cmd = describe_command(self.argv) if self.shell else self.argv
        if (
            os.name == "nt"
            and not self.shell
            and isinstance(cmd, list)
            and cmd
            and str(cmd[0]).lower().endswith((".bat", ".cmd"))
        ):
            cmd = ["cmd.exe", "/c", *cmd]
        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = CREATE_NO_WINDOW
        def spawn(workdir):
            return subprocess.Popen(
                cmd,
                cwd=workdir or None,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                bufsize=0,
                shell=self.shell,
                env=env,
                **kwargs,
            )

        try:
            self._proc = spawn(self.cwd)
        except FileNotFoundError:
            self.error = f"找不到程序: {self.argv[0]}"
        except OSError as exc:
            if getattr(exc, "winerror", None) == 267 and self.fallback_cwd:
                try:
                    self.cwd = self.fallback_cwd
                    self._proc = spawn(self.cwd)
                    return
                except OSError as retry_exc:
                    exc = retry_exc
            self.error = f"启动失败: {exc}（cwd={self.cwd!r}）"

    def _emit(self, text: str) -> None:
        if not text:
            return
        raw = text.encode("utf-8", "replace")
        if self._size + len(raw) > self.max_output_bytes:
            if not self.truncated:
                self.truncated = True
                note = "\n... [输出超过上限，后续内容不再显示] ...\n"
                self._chunks.append(note)
                if self.on_output:
                    self.on_output(note)
            return
        self._size += len(raw)
        self._chunks.append(text)
        if self.on_output:
            try:
                self.on_output(text)
            except Exception:
                pass

    def _kill(self) -> None:
        with self._lock:
            proc = self._proc
        if not proc or proc.poll() is not None:
            return
        try:
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=CREATE_NO_WINDOW,
                    timeout=10,
                )
            else:
                proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True
        self._kill()

    def _on_timeout(self) -> None:
        with self._lock:
            if self._proc and self._proc.poll() is None:
                self._timed_out = True
        self._kill()

    def wait(self) -> RunResult:
        started = time.monotonic()
        result = RunResult(argv=self.argv)
        if self.error or self._proc is None:
            result.error = self.error or "进程未启动"
            result.duration = time.monotonic() - started
            return result

        if self.timeout:
            self._timer = threading.Timer(self.timeout, self._on_timeout)
            self._timer.daemon = True
            self._timer.start()

        decoder = StreamDecoder()
        proc = self._proc
        try:
            while True:
                chunk = proc.stdout.read(8192) if proc.stdout else b""
                if not chunk:
                    break
                self._emit(decoder.feed(chunk, final=False).replace("\r\n", "\n").replace("\r", "\n"))
            tail = decoder.flush()
            if tail:
                self._emit(tail.replace("\r\n", "\n").replace("\r", "\n"))
        except Exception as exc:  # pragma: no cover - 极端 IO 异常
            result.error = f"读取输出失败: {exc}"
        finally:
            if self._timer:
                self._timer.cancel()
            try:
                returncode = proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self._kill()
                returncode = proc.poll()
            with self._lock:
                cancelled = self._cancelled
                timed_out = self._timed_out

        result.returncode = returncode
        result.output = "".join(self._chunks)
        result.duration = time.monotonic() - started
        result.cancelled = cancelled
        result.timed_out = timed_out
        result.truncated = self.truncated
        if timed_out and not result.error:
            result.error = f"执行超时（{self.timeout:.0f}s），已终止"
        if cancelled and not result.error:
            result.error = "已被用户取消"
        return result


def run_blocking(
    argv: list[str],
    *,
    cwd: str | None = None,
    timeout: float = 0,
    shell: bool = False,
    on_output=None,
    max_output_bytes: int = 8 * 1024 * 1024,
) -> RunResult:
    handle = RunHandle(
        argv,
        cwd=cwd,
        timeout=timeout,
        shell=shell,
        on_output=on_output,
        max_output_bytes=max_output_bytes,
    )
    handle.start()
    return handle.wait()


def _activate_window(pid: int) -> None:
    """把刚启动的 GUI 窗口带到前台；失败就静默放弃。"""
    import ctypes
    import time
    from ctypes import wintypes

    time.sleep(0.6)
    user32 = ctypes.windll.user32
    EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    try:
        user32.AllowSetForegroundWindow(pid)
    except Exception:
        pass

    def enum(hwnd, _):
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
        if owner.value == pid and user32.IsWindowVisible(hwnd):
            try:
                user32.ShowWindow(hwnd, 5)
                user32.SetForegroundWindow(hwnd)
            except Exception:
                pass
            return False
        return True

    try:
        user32.EnumWindows(EnumProc(enum), 0)
    except Exception:
        pass


def launch_detached(argv: list[str], *, cwd: str | None = None, path_prepend: list[str] | None = None) -> int:
    """启动 GUI 程序后立即返回，不捕获输出。"""
    env = os.environ.copy()
    env.pop("PYTHONHOME", None)
    if path_prepend:
        env["PATH"] = os.pathsep.join([p for p in path_prepend if p] + [env.get("PATH", "")])
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = CREATE_NO_WINDOW
    proc = subprocess.Popen(
        argv,
        cwd=cwd or None,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
        close_fds=True,
        **kwargs,
    )
    if os.name == "nt":
        try:
            import threading

            threading.Thread(target=_activate_window, args=(proc.pid,), daemon=True).start()
        except Exception:
            pass
    return proc.pid

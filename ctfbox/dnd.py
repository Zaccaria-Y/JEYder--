"""Windows 文件拖放（WM_DROPFILES）。

只依赖 ctypes，不修改 Tk 的 Python 层；失败时抛异常，由调用方降级为
「选择文件」按钮。实现参考 windnd 的窗口子类化方式。
"""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes

WM_DROPFILES = 0x0233
GWLP_WNDPROC = -4

LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(
    LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
)


class WindowsDropTarget:
    """把 Tk 顶层窗口变成文件拖放目标。"""

    def __init__(self, root, callback) -> None:
        if os.name != "nt":
            raise RuntimeError("仅 Windows 支持")
        self.root = root
        self.callback = callback
        self._user32 = ctypes.WinDLL("user32", use_last_error=True)
        self._shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        self._hwnd = wintypes.HWND(int(root.wm_frame(), 16))
        self._old_proc = None
        self._accept = False
        self.pending: list[str] = []

        self._proc = WNDPROC(self._wndproc)

        self._user32.SetWindowLongPtrW.restype = ctypes.c_void_p
        self._user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
        self._user32.CallWindowProcW.restype = LRESULT
        self._user32.CallWindowProcW.argtypes = [
            ctypes.c_void_p,
            wintypes.HWND,
            wintypes.UINT,
            wintypes.WPARAM,
            wintypes.LPARAM,
        ]
        self._shell32.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]
        self._shell32.DragQueryFileW.argtypes = [
            wintypes.HANDLE,
            wintypes.UINT,
            wintypes.LPWSTR,
            wintypes.UINT,
        ]
        self._shell32.DragQueryFileW.restype = wintypes.UINT
        self._shell32.DragFinish.argtypes = [wintypes.HANDLE]

        self._old_proc = self._user32.SetWindowLongPtrW(
            self._hwnd, GWLP_WNDPROC, ctypes.cast(self._proc, ctypes.c_void_p)
        )
        if not self._old_proc:
            raise OSError("SetWindowLongPtrW 失败，无法启用拖放")
        self._shell32.DragAcceptFiles(self._hwnd, True)
        self._accept = True
        self.ok = True

    def _wndproc(self, hwnd, msg, wparam, lparam):
        if msg == WM_DROPFILES:
            try:
                hdrop = wintypes.HANDLE(wparam)
                count = self._shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
                paths = []
                for index in range(count):
                    length = self._shell32.DragQueryFileW(hdrop, index, None, 0)
                    buffer = ctypes.create_unicode_buffer(length + 1)
                    self._shell32.DragQueryFileW(hdrop, index, buffer, length + 1)
                    paths.append(buffer.value)
                self._shell32.DragFinish(hdrop)
                if paths:
                    self.pending.extend(paths)
            except Exception:
                pass
            return 0
        return self._user32.CallWindowProcW(
            ctypes.c_void_p(self._old_proc), hwnd, msg, wparam, lparam
        )

    def take_pending(self) -> list[str]:
        if not self.pending:
            return []
        paths = self.pending
        self.pending = []
        return paths

    def close(self) -> None:
        if not self._accept:
            return
        try:
            self._shell32.DragAcceptFiles(self._hwnd, False)
            self._user32.SetWindowLongPtrW(
                self._hwnd, GWLP_WNDPROC, ctypes.c_void_p(self._old_proc)
            )
        except Exception:
            pass
        self._accept = False

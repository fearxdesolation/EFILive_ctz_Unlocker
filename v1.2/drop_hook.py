"""
drop_hook.py — native Windows drag-and-drop for Tkinter (WM_DROPFILES).

64-bit safe and GIL-safe:
  * Explicitly declares pointer-sized WPARAM/LPARAM/LRESULT and uses c_void_p for
    the window procedure pointer (no 32-bit truncation, unlike windnd).
  * Hooks the toplevel frame window (GetParent(root.winfo_id())), which is the
    window that actually receives WM_DROPFILES on Windows/Tk.
  * The WndProc only collects paths into a plain list and returns immediately —
    it never calls Tk or root.after() while invoked from Tk's message loop with
    the GIL released. A normal Tk after() poll delivers drops to the callback.
"""
import ctypes
from ctypes import wintypes


def hook_dropfiles(root, callback, poll_ms=60):
    """Call callback(list_of_unicode_paths) when files are dropped onto root."""
    # Do NOT pass use_last_error=True: that conflicts with Python callbacks
    # invoked from Tk's message loop while the GIL is released.
    user32 = ctypes.WinDLL("user32")
    shell32 = ctypes.WinDLL("shell32")

    LRESULT = ctypes.c_ssize_t
    WPARAM = ctypes.c_size_t
    LPARAM = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

    user32.GetParent.argtypes = [wintypes.HWND]
    user32.GetParent.restype = wintypes.HWND
    user32.GetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.GetWindowLongPtrW.restype = ctypes.c_void_p
    user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_void_p]
    user32.SetWindowLongPtrW.restype = ctypes.c_void_p
    user32.CallWindowProcW.argtypes = [ctypes.c_void_p, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
    user32.CallWindowProcW.restype = LRESULT
    shell32.DragAcceptFiles.argtypes = [wintypes.HWND, wintypes.BOOL]
    shell32.DragQueryFileW.argtypes = [wintypes.HANDLE, wintypes.UINT,
                                       wintypes.LPWSTR, wintypes.UINT]
    shell32.DragQueryFileW.restype = wintypes.UINT
    shell32.DragFinish.argtypes = [wintypes.HANDLE]

    root.update_idletasks()
    # Tk's winfo_id() is the child client HWND; the toplevel gets WM_DROPFILES.
    hwnd = user32.GetParent(root.winfo_id()) or root.winfo_id()

    GWLP_WNDPROC = -4
    WM_DROPFILES = 0x0233
    old_proc = user32.GetWindowLongPtrW(hwnd, GWLP_WNDPROC)
    pending = []

    def wndproc(h, msg, wp, lp):
        if msg == WM_DROPFILES:
            hdrop = wintypes.HANDLE(wp)
            try:
                count = shell32.DragQueryFileW(hdrop, 0xFFFFFFFF, None, 0)
                paths = []
                for i in range(count):
                    n = shell32.DragQueryFileW(hdrop, i, None, 0)
                    buf = ctypes.create_unicode_buffer(n + 1)
                    shell32.DragQueryFileW(hdrop, i, buf, n + 1)
                    paths.append(buf.value)
                if paths:
                    pending.append(paths)     # no Tk calls here!
            except Exception:
                pass
            finally:
                if hdrop:
                    shell32.DragFinish(hdrop)
            return 0                          # handled; do not forward WM_DROPFILES
        return user32.CallWindowProcW(old_proc, h, msg, wp, lp)

    new_proc = WNDPROC(wndproc)
    root._ctz_drop_wndproc = new_proc         # keep callback alive for window lifetime
    root._ctz_drop_old_proc = old_proc
    shell32.DragAcceptFiles(hwnd, True)
    user32.SetWindowLongPtrW(hwnd, GWLP_WNDPROC, ctypes.cast(new_proc, ctypes.c_void_p))

    def poll():
        try:
            while pending:
                paths = pending.pop(0)
                try:
                    callback(paths)
                except Exception:
                    pass
        finally:
            try:
                root.after(poll_ms, poll)
            except Exception:
                pass

    root.after(poll_ms, poll)
    return hwnd

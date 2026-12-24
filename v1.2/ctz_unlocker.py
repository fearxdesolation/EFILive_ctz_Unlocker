"""
CTZ Unlocker — dark-mode GUI to unlock EFILive V8 .ctz tune files offline.

Combines ctz_unlock.py (metadata flip + CRC-M) and ctz_rescramble.py (re-scramble
the sector table + payload under the unlocked key) into one correct pipeline, so the
result opens fully viewable/editable in V8 with NO master FlashScan connected.

Safety: the input file is only ever opened read-only. The result is written to a
separate output path (a modified copy) via an atomic temp-file + verify + replace,
so a failure can never damage the original.

V1.2: includes options to remove the VIN lock (VIN=0) and/or
the Master/Remote license lock (Master=0, Remote=0), in addition to the standard
read/edit unlock. Any INI length change automatically updates the header, CRC-H,
and all absolute sector addresses, then re-scrambles the table + payload under the
new SHA-256(INI) key.

Features: native drag & drop (drop_hook) or browse for input; choose output path/name;
dark theme only; threaded processing with a live activity log; CLI mode.

Run:  python ctz_unlocker.py                               (GUI)
      python ctz_unlocker.py IN [OUT] [--no-vin] [--no-master]  (CLI)
"""
import os
import sys
import queue
import hashlib
import tempfile
import threading
import traceback

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

import drop_hook
import ctz_unlock as U
import ctz_rescramble as R

APP_TITLE = "CTZ Unlocker"
APP_SUB = "EFILive V8 Tune Unlock tool | remove security restrictions"

# ---- dark palette (the only theme) ------------------------------------------
BG      = "#1a1b26"
PANEL   = "#24283b"
FG      = "#c0caf5"
MUTED   = "#565f89"
ACCENT  = "#7aa2f7"
ACCENT2 = "#89b4fa"
OK      = "#9ece6a"
ERR     = "#f7768e"
WARN    = "#e0af68"
ENTRY   = "#1f2335"
BORDER  = "#414868"


def default_output(inp: str) -> str:
    d = os.path.dirname(inp)
    base = os.path.basename(inp)
    stem, ext = os.path.splitext(base)
    if stem.lower().endswith("_unlocked"):
        stem = stem[:-len("_unlocked")]
    ext = ext or ".ctz"
    cand = os.path.join(d, stem + "_unlocked" + ext)
    if os.path.normcase(os.path.abspath(cand)) == os.path.normcase(os.path.abspath(inp)):
        cand = os.path.join(d, stem + "_unlocked_new" + ext)
    return cand


def safe_write(output_path: str, data: bytes, input_path: str,
               confirm_overwrite=None, log=print) -> str:
    """Atomically write a verified copy. Never writes to the input path."""
    ip = os.path.normcase(os.path.abspath(input_path))
    op = os.path.normcase(os.path.abspath(output_path))
    if ip == op:
        raise U.CtzError("Output path is the same as the input file. Choose a different name/location.")
    if not output_path.lower().endswith(".ctz"):
        log("  note: output name does not end in .ctz (continuing anyway)")
    if os.path.exists(output_path):
        if confirm_overwrite is not None and not confirm_overwrite():
            raise U.CtzError("Overwrite cancelled by user. Nothing written.")
        log("  output exists; will overwrite the copy (input untouched)")
    outdir = os.path.dirname(os.path.abspath(output_path)) or "."
    os.makedirs(outdir, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=outdir, prefix=".ctz_", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        written = open(tmp, "rb").read()
        if written != data:
            raise U.CtzError("Write verification failed (bytes differ). Original untouched.")
        log("  re-verifying written file ...")
        if not R.verify_unlocked(written, log):
            raise U.CtzError("Written file failed verification. Original untouched; no output produced.")
        os.replace(tmp, output_path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    return output_path


def run_pipeline(input_path: str, output_path: str, log=print, confirm_overwrite=None,
                 remove_vin: bool = False, remove_master_remote: bool = False) -> str:
    if not os.path.isfile(input_path):
        raise U.CtzError(f"Input file not found: {input_path}")
    log(f"Input : {input_path}")
    log(f"Output: {output_path}")
    if remove_vin or remove_master_remote:
        opts = []
        if remove_vin: opts.append("VIN=0")
        if remove_master_remote: opts.append("Master=0, Remote=0")
        log("Options: " + " | ".join(opts))
    with open(input_path, "rb") as f:           # READ-ONLY on the original
        data = f.read()
    log(f"Read {len(data):,} bytes (input opened read-only)")
    new_data = R.unlock_bytes(data, log, remove_vin=remove_vin,
                              remove_master_remote=remove_master_remote)
    sha = hashlib.sha256(new_data).hexdigest()
    log(f"Output SHA-256: {sha}")
    log("Writing output (atomic copy) ...")
    safe_write(output_path, new_data, input_path, confirm_overwrite, log)
    log("SUCCESS - unlocked copy written. Original file is unchanged.")
    return output_path


# ============================================================================
#  GUI
# ============================================================================
class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.q = queue.Queue()
        self.running = False
        self.last_output = None
        self._auto_output = True       # True until the user customises the output path
        self._setting_output = False   # guard for the output_var trace

        root.title(APP_TITLE)
        root.geometry("860x795")
        root.minsize(740, 670)
        root.configure(bg=BG)
        try:
            root.tk.call("tk", "scaling", 1.4)
        except Exception:
            pass

        self._build_style()
        self._build_ui()
        self._dark_titlebar()

        try:
            drop_hook.hook_dropfiles(root, self._on_drop)
        except Exception:
            self.log("Drag & drop hook unavailable — use Browse.", "warn")
        self._set_running(False)
        self.log("Ready. Drop a .ctz file or click Browse.", "info")

    # ---- styling -----------------------------------------------------------
    def _build_style(self):
        st = ttk.Style()
        try:
            st.theme_use("clam")
        except Exception:
            pass
        st.configure(".", background=BG, foreground=FG, fieldbackground=ENTRY,
                     bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER,
                     troughcolor=BG, focuscolor=BG)
        st.configure("TFrame", background=BG)
        st.configure("Panel.TFrame", background=PANEL)
        st.configure("TLabel", background=BG, foreground=FG, font=("Segoe UI", 10))
        st.configure("Title.TLabel", background=BG, foreground=ACCENT,
                     font=("Segoe UI", 20, "bold"))
        st.configure("Sub.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 9))
        st.configure("Note.TLabel", background=BG, foreground=WARN, font=("Segoe UI", 9))
        st.configure("Section.TLabel", background=BG, foreground=FG,
                     font=("Segoe UI", 10, "bold"))
        st.configure("Status.TLabel", background=PANEL, foreground=MUTED,
                     font=("Segoe UI", 9))
        st.configure("TButton", background=PANEL, foreground=FG, borderwidth=1,
                     focusthickness=0, padding=(12, 7), font=("Segoe UI", 10))
        st.map("TButton", background=[("active", BORDER), ("disabled", PANEL)],
               foreground=[("disabled", MUTED)])
        st.configure("Accent.TButton", background=ACCENT, foreground="#16161e",
                     font=("Segoe UI", 11, "bold"), padding=(14, 10))
        st.map("Accent.TButton", background=[("active", ACCENT2), ("disabled", BORDER)],
               foreground=[("disabled", MUTED)])
        st.configure("TEntry", fieldbackground=ENTRY, foreground=FG, insertcolor=FG,
                     bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER, padding=7)
        st.map("TEntry", fieldbackground=[("readonly", ENTRY)],
               foreground=[("readonly", FG)], bordercolor=[("focus", ACCENT)])
        st.configure("TCheckbutton", background=BG, foreground=FG, font=("Segoe UI", 9))
        st.map("TCheckbutton", background=[("active", BG)], foreground=[("active", FG)])
        st.configure("Vertical.TScrollbar", background=PANEL, troughcolor=BG,
                     bordercolor=BG, arrowcolor=FG, lightcolor=PANEL, darkcolor=PANEL)
        st.map("Vertical.TScrollbar", background=[("active", BORDER)])

    # ---- layout ------------------------------------------------------------
    def _dark_titlebar(self):
        """Make the Windows title bar dark too (dark mode only)."""
        try:
            import ctypes
            from ctypes import wintypes
            self.root.update_idletasks()
            hwnd = ctypes.windll.user32.GetParent(self.root.winfo_id())
            if not hwnd:
                hwnd = self.root.winfo_id()
            value = ctypes.c_int(1)
            for attr in (20, 19):  # DWMWA_USE_IMMERSIVE_DARK_MODE (new / older Win10)
                hr = ctypes.windll.dwmapi.DwmSetWindowAttribute(
                    wintypes.HWND(hwnd), ctypes.c_uint(attr),
                    ctypes.byref(value), ctypes.sizeof(value))
                if hr == 0:
                    break
        except Exception:
            pass

    def _build_ui(self):
        pad = {"padx": 18, "pady": 6}
        header = ttk.Frame(self.root)
        header.pack(fill="x", padx=18, pady=(16, 4))
        ttk.Label(header, text=APP_TITLE, style="Title.TLabel").pack(anchor="w")
        ttk.Label(header, text=APP_SUB, style="Sub.TLabel").pack(anchor="w", pady=(2, 0))

        # input
        inf = ttk.Frame(self.root)
        inf.pack(fill="x", **pad)
        ttk.Label(inf, text="Input tune file (.ctz)", style="Section.TLabel").pack(anchor="w")
        row = ttk.Frame(inf)
        row.pack(fill="x", pady=(4, 0))
        self.input_var = tk.StringVar()
        self.input_entry = ttk.Entry(row, textvariable=self.input_var, state="readonly")
        self.input_entry.pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse…", command=self.browse_input).pack(side="left", padx=(8, 0))

        self.drop = tk.Label(inf, bg=PANEL, fg=MUTED, font=("Segoe UI", 11),
                             highlightthickness=1, highlightbackground=BORDER,
                             bd=0, padx=16, pady=18, cursor="hand2",
                             text="⬇  Drag & drop a .ctz file here  (or click to browse)")
        self.drop.pack(fill="x", pady=(8, 0))
        self.drop.bind("<Button-1>", lambda e: self.browse_input())

        # output
        outf = ttk.Frame(self.root)
        outf.pack(fill="x", **pad)
        ttk.Label(outf, text="Output file  —  a modified copy; your original is never changed",
                  style="Section.TLabel").pack(anchor="w")
        row2 = ttk.Frame(outf)
        row2.pack(fill="x", pady=(4, 0))
        self.output_var = tk.StringVar()
        self.output_var.trace_add("write", self._on_output_changed)
        self.output_entry = ttk.Entry(row2, textvariable=self.output_var)
        self.output_entry.pack(side="left", fill="x", expand=True)
        ttk.Button(row2, text="Browse…", command=self.browse_output).pack(side="left", padx=(8, 0))

        # experimental test options
        opt = ttk.Frame(self.root)
        opt.pack(fill="x", **pad)
        ttk.Label(opt, text="Security options  (optional removals)",
                  style="Section.TLabel").pack(anchor="w")
        optrow = ttk.Frame(opt)
        optrow.pack(fill="x", pady=(4, 0))
        self.remove_vin_var = tk.BooleanVar(value=False)
        self.remove_master_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(optrow, text="Remove VIN lock  (VIN=0)",
                        variable=self.remove_vin_var).pack(side="left", padx=(0, 22))
        ttk.Checkbutton(optrow, text="Remove Master/Remote lock  (Master=0, Remote=0)",
                        variable=self.remove_master_var).pack(side="left")
        ttk.Label(opt,
                  text="Note: after opening the copy in EFILive V8, save it and reopen it once "
                       "to get full security permissions / access to all security functions.",
                  style="Note.TLabel", wraplength=810, justify="left").pack(anchor="w", pady=(6, 0))

        # options + action
        act = ttk.Frame(self.root)
        act.pack(fill="x", **pad)
        self.open_folder_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(act, text="Open output folder when done",
                        variable=self.open_folder_var).pack(side="left")
        self.unlock_btn = ttk.Button(act, text="Unlock", style="Accent.TButton",
                                     command=self.on_unlock)
        self.unlock_btn.pack(side="right")
        self.folder_btn = ttk.Button(act, text="Open output folder", command=self.open_output_folder)
        self.folder_btn.pack(side="right", padx=(0, 8))
        self.folder_btn.state(["disabled"])

        # log
        logf = ttk.Frame(self.root)
        logf.pack(fill="both", expand=True, padx=18, pady=(6, 4))
        ttk.Label(logf, text="Activity", style="Section.TLabel").pack(anchor="w")
        txtf = tk.Frame(logf, bg=BORDER, bd=0)
        txtf.pack(fill="both", expand=True, pady=(4, 0))
        self.log_txt = tk.Text(txtf, bg=ENTRY, fg=FG, insertbackground=FG,
                               selectbackground=ACCENT, selectforeground="#16161e",
                               font=("Consolas", 10), relief="flat", bd=0,
                               highlightthickness=0, wrap="word", state="disabled",
                               padx=10, pady=8)
        sb = ttk.Scrollbar(txtf, orient="vertical", command=self.log_txt.yview)
        self.log_txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.log_txt.pack(side="left", fill="both", expand=True)
        self.log_txt.tag_configure("info", foreground=FG)
        self.log_txt.tag_configure("ok", foreground=OK)
        self.log_txt.tag_configure("warn", foreground=WARN)
        self.log_txt.tag_configure("err", foreground=ERR)
        self.log_txt.tag_configure("head", foreground=ACCENT)

        # status bar
        self.status_var = tk.StringVar(value="Ready")
        status = ttk.Label(self.root, textvariable=self.status_var, style="Status.TLabel",
                           anchor="w", padding=(18, 8))
        status.pack(fill="x", side="bottom")

    # ---- helpers -----------------------------------------------------------
    def log(self, msg, level=None):
        if level is None:
            low = msg.lower()
            if "fail" in low or "error" in low or "could not" in low:
                level = "err"
            elif ("ok" in low or "valid" in low or "success" in low
                  or "identical" in low or "passed" in low):
                level = "ok"
            elif "note:" in low or "warn" in low or "unavailable" in low:
                level = "warn"
            else:
                level = "info"
        self.log_txt.configure(state="normal")
        self.log_txt.insert("end", msg + "\n", level)
        self.log_txt.see("end")
        self.log_txt.configure(state="disabled")

    def _set_output(self, path, auto=False):
        """Set output_var without flagging it as a user edit."""
        self._setting_output = True
        try:
            self.output_var.set(path)
        finally:
            self._setting_output = False
        self._auto_output = auto

    def _on_output_changed(self, *_args):
        if not self._setting_output:
            self._auto_output = False      # user typed/chose a custom output path

    def set_input(self, path):
        self.input_var.set(path)
        # Never overwrite a user-chosen output path when the input changes.
        if self._auto_output or not self.output_var.get().strip():
            self._set_output(default_output(path), auto=True)
        self.folder_btn.state(["disabled"])
        self.last_output = None
        self.log(f"Selected input: {path}", "head")
        self.log(f"Output: {self.output_var.get()}", "info")
        self._refresh_btn()

    def browse_input(self):
        p = filedialog.askopenfilename(
            title="Choose a .ctz tune file",
            filetypes=[("EFILive tune files", "*.ctz"), ("All files", "*.*")])
        if p:
            self.set_input(p)

    def browse_output(self):
        init = self.output_var.get() or ""
        p = filedialog.asksaveasfilename(
            title="Choose output file (a copy)",
            defaultextension=".ctz",
            initialfile=os.path.basename(init) if init else "unlocked.ctz",
            initialdir=os.path.dirname(init) if init else None,
            filetypes=[("EFILive tune files", "*.ctz"), ("All files", "*.*")])
        if p:
            self._set_output(p, auto=False)
            self.log(f"Output set to: {p}", "head")
            self._refresh_btn()

    def _on_drop(self, paths):
        ctzs = [p for p in paths if p.lower().endswith(".ctz")]
        if not ctzs:
            self.log("Dropped item is not a .ctz file.", "warn")
            return
        self.set_input(ctzs[0])

    def _refresh_btn(self):
        ok = bool(self.input_var.get()) and bool(self.output_var.get()) and not self.running
        self.unlock_btn.state(["!disabled"] if ok else ["disabled"])

    def _set_running(self, running):
        self.running = running
        self._refresh_btn()
        self.input_entry.configure(state="readonly")
        self.status_var.set("Working…" if running else "Ready")

    def open_output_folder(self):
        if self.last_output and os.path.exists(self.last_output):
            try:
                os.system(f'explorer /select,"{os.path.normpath(self.last_output)}"')
            except Exception:
                pass

    # ---- unlock action -----------------------------------------------------
    def on_unlock(self):
        if self.running:
            return
        inp = self.input_var.get().strip()
        out = self.output_var.get().strip()
        if not inp or not out:
            return
        if os.path.normcase(os.path.abspath(inp)) == os.path.normcase(os.path.abspath(out)):
            messagebox.showerror(APP_TITLE, "Output path is the same as the input file.\n"
                                            "Choose a different name or location.")
            return
        confirm = None
        if os.path.exists(out):
            if not messagebox.askyesno(APP_TITLE,
                                       f"Output file already exists:\n{out}\n\n"
                                       "Overwrite this copy? (Your original input is never touched.)"):
                return
            confirm = lambda: True
        self.log_txt.configure(state="normal")
        self.log_txt.delete("1.0", "end")
        self.log_txt.configure(state="disabled")
        self.last_output = None
        self.folder_btn.state(["disabled"])
        self._set_running(True)
        self.log("─" * 60, "info")

        rv = self.remove_vin_var.get()
        rm = self.remove_master_var.get()

        def worker():
            try:
                result = run_pipeline(inp, out,
                                      log=lambda m: self.q.put(("log", m)),
                                      confirm_overwrite=confirm,
                                      remove_vin=rv, remove_master_remote=rm)
                self.q.put(("done", result))
            except U.CtzError as e:
                self.q.put(("error", str(e)))
            except Exception as e:
                self.q.put(("error", f"{type(e).__name__}: {e}"))
                self.q.put(("log", traceback.format_exc()))

        threading.Thread(target=worker, daemon=True).start()
        self.root.after(80, self._pump)

    def _pump(self):
        try:
            while True:
                item = self.q.get_nowait()
                if item[0] == "log":
                    self.log(item[1])
                elif item[0] == "done":
                    self._on_success(item[1])
                    return
                elif item[0] == "error":
                    self._on_error(item[1])
                    return
        except queue.Empty:
            pass
        if self.running:
            self.root.after(80, self._pump)

    def _on_success(self, out):
        self._set_running(False)
        self.last_output = out
        self.folder_btn.state(["!disabled"])
        self.status_var.set("Done — unlocked copy created")
        self.log(f"Saved: {out}", "ok")
        if self.open_folder_var.get():
            self.open_output_folder()
        messagebox.showinfo(APP_TITLE,
                            "Unlock complete.\n\nThe unlocked copy was saved to:\n"
                            f"{out}\n\nYour original input file was not modified.")

    def _on_error(self, msg):
        self._set_running(False)
        self.status_var.set("Failed — original file untouched")
        self.log("FAILED: " + msg, "err")
        self.log("Your original input file was not modified.", "warn")
        messagebox.showerror(APP_TITLE, "Unlock failed:\n\n" + msg +
                             "\n\nYour original input file was not modified.")


def main_gui(preload=None):
    try:
        from ctypes import windll
        windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    root = tk.Tk()
    app = App(root)
    if preload and os.path.isfile(preload):
        app.set_input(preload)
    root.mainloop()


def main_cli(argv):
    flags = set()
    pos = []
    for a in argv:
        if a in ("--no-vin", "--remove-vin"):
            flags.add("vin")
        elif a in ("--no-master", "--no-master-remote", "--remove-master"):
            flags.add("master")
        elif a in ("--cli", "-c"):
            pass
        else:
            pos.append(a)
    if not pos:
        print("usage: ctz_unlocker.py INPUT.ctz [OUTPUT.ctz] [--no-vin] [--no-master]")
        return 2
    inp = pos[0]
    out = pos[1] if len(pos) > 1 else default_output(inp)
    try:
        run_pipeline(inp, out, log=print, confirm_overwrite=lambda: True,
                     remove_vin=("vin" in flags),
                     remove_master_remote=("master" in flags))
        return 0
    except U.CtzError as e:
        print("ERROR:", e)
        return 1
    except Exception as e:
        print("ERROR:", f"{type(e).__name__}: {e}")
        return 1


if __name__ == "__main__":
    args = sys.argv[1:]
    frozen = getattr(sys, "frozen", False)   # True when running as the PyInstaller exe
    if frozen:
        # The standalone exe is a GUI app; preload a file argument if one was given.
        preload = next((a for a in args if os.path.isfile(a)), None)
        main_gui(preload)
    elif args and args[0] in ("--cli", "-c"):
        sys.exit(main_cli(args[1:]))
    elif args and not args[0].startswith("-"):
        sys.exit(main_cli(args))
    else:
        main_gui()
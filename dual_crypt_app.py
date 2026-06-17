"""DUAL-CRYPT — 2-of-2 Shamir USB key GUI."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import crypto_core
import keystore
import secure_session
from secure_session import LiveSession
from usb_drives import find_drive_by_letter, list_removable_drives

POLL_MS = 2000

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD

    _BaseTk = TkinterDnD.Tk
    _DND_AVAILABLE = True
except ImportError:
    _BaseTk = tk.Tk
    _DND_AVAILABLE = False


def _format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    if num_bytes < 1024 * 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.1f} MB"
    return f"{num_bytes / (1024 * 1024 * 1024):.2f} GB"


def _parse_drop_paths(root: tk.Misc, data: str) -> list[str]:
    try:
        return [p for p in root.tk.splitlist(data) if p]
    except tk.TclError:
        cleaned = data.strip("{} ")
        return [cleaned] if cleaned else []


def _normalize_drive_letter(value: str) -> str:
    letter = value.strip().upper()
    if len(letter) == 1 and letter.isalpha():
        return f"{letter}:"
    if len(letter) == 2 and letter[1] == ":":
        return letter
    return letter


class ScrollableFrame(ttk.Frame):
    """Vertical scroll area for tab content on smaller screens."""

    def __init__(self, parent: tk.Misc, **kwargs: object) -> None:
        super().__init__(parent, **kwargs)
        self.canvas = tk.Canvas(self, highlightthickness=0, bg="#0b0f19")
        self.scrollbar = ttk.Scrollbar(self, orient=tk.VERTICAL, command=self.canvas.yview)
        self.inner = ttk.Frame(self.canvas)
        self.inner.bind(
            "<Configure>",
            lambda _e: self.canvas.configure(scrollregion=self.canvas.bbox("all")),
        )
        self._window_id = self.canvas.create_window((0, 0), window=self.inner, anchor=tk.NW)
        self.canvas.configure(yscrollcommand=self.scrollbar.set)
        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        self.canvas.bind("<Configure>", self._on_canvas_resize)
        self.canvas.bind("<Enter>", lambda _e: self.canvas.bind_all("<MouseWheel>", self._on_mousewheel))
        self.canvas.bind("<Leave>", lambda _e: self.canvas.unbind_all("<MouseWheel>"))

    def _on_canvas_resize(self, event: tk.Event) -> None:
        self.canvas.itemconfigure(self._window_id, width=event.width)

    def _on_mousewheel(self, event: tk.Event) -> None:
        if not self.winfo_ismapped():
            return
        x, y = self.winfo_rootx(), self.winfo_rooty()
        w, h = self.winfo_width(), self.winfo_height()
        if x <= event.x_root <= x + w and y <= event.y_root <= y + h:
            self.canvas.yview_scroll(int(-event.delta / 120), "units")


class FilePickerZone(tk.Frame):
    """Drag-and-drop or browse file picker with clear visual feedback."""

    def __init__(
        self,
        parent: tk.Misc,
        *,
        title: str,
        hint: str,
        browse_title: str,
        filetypes: list[tuple[str, str]] | None = None,
        save_mode: bool = False,
        defaultextension: str = "",
        on_change: Callable[[str], None] | None = None,
        accent: str = "#00f0ff",
        accent_hover: str = "#38bdf8",
        must_exist: bool = True,
    ) -> None:
        super().__init__(parent, bg="#0b0f19")
        self._browse_title = browse_title
        self._filetypes = filetypes or [("All files", "*.*")]
        self._save_mode = save_mode
        self._defaultextension = defaultextension
        self._on_change = on_change
        self._accent = accent
        self._accent_hover = accent_hover
        self._must_exist = must_exist
        self._selected_path: str | None = None
        self._hover_depth = 0

        self._border = tk.Frame(self, bg="#1e293b", padx=2, pady=2)
        self._border.pack(fill=tk.BOTH, expand=True)

        self._inner = tk.Frame(self._border, bg="#131927")
        self._inner.pack(fill=tk.BOTH, expand=True)

        self._title_lbl = tk.Label(
            self._inner,
            text=title,
            font=("Segoe UI", 11, "bold"),
            bg="#131927",
            fg="#f8fafc",
        )
        self._title_lbl.pack(pady=(16, 4))

        self._icon_lbl = tk.Label(
            self._inner,
            text="[ ]",
            font=("Consolas", 22, "bold"),
            bg="#131927",
            fg=accent,
        )
        self._icon_lbl.pack(pady=4)

        drop_hint = "Drag and drop a file here" if _DND_AVAILABLE else "Click Browse to choose a file"
        self._hint_lbl = tk.Label(
            self._inner,
            text=f"{drop_hint}\n{hint}",
            font=("Segoe UI", 10),
            bg="#131927",
            fg="#64748b",
            justify=tk.CENTER,
        )
        self._hint_lbl.pack(pady=(0, 8))

        btn_row = tk.Frame(self._inner, bg="#131927")
        btn_row.pack(pady=(0, 12))
        self._browse_btn = tk.Button(
            btn_row,
            text="Browse...",
            font=("Segoe UI", 10, "bold"),
            bg=accent,
            fg="#0b0f19",
            activebackground=accent_hover,
            activeforeground="#0b0f19",
            relief=tk.FLAT,
            bd=0,
            padx=18,
            pady=8,
            cursor="hand2",
            command=self._browse,
        )
        self._browse_btn.pack(side=tk.LEFT, padx=(0, 8))
        self._clear_btn = tk.Button(
            btn_row,
            text="Clear",
            font=("Segoe UI", 10),
            bg="#1e293b",
            fg="#94a3b8",
            activebackground="#334155",
            activeforeground="#ffffff",
            relief=tk.FLAT,
            bd=0,
            padx=12,
            pady=8,
            cursor="hand2",
            command=self.clear,
            state=tk.DISABLED,
        )
        self._clear_btn.pack(side=tk.LEFT)

        self._path_var = tk.StringVar(value="No file selected")
        self._path_lbl = tk.Label(
            self._inner,
            textvariable=self._path_var,
            font=("Consolas", 9),
            bg="#0b0f19",
            fg="#00f0ff",
            wraplength=520,
            padx=12,
            pady=8,
            anchor=tk.W,
            justify=tk.LEFT,
        )
        self._path_lbl.pack(fill=tk.X, padx=16, pady=(0, 16))

        self._border.bind("<Enter>", self._on_enter)
        self._border.bind("<Leave>", self._on_leave)

        if _DND_AVAILABLE:
            self._inner.drop_target_register(DND_FILES)
            self._inner.dnd_bind("<<Drop>>", self._on_drop)
            self._inner.dnd_bind("<<DragEnter>>", lambda _e: self._set_hover(True))
            self._inner.dnd_bind("<<DragLeave>>", lambda _e: self._set_hover(False))

        self.bind("<Configure>", self._on_resize)

    def _on_resize(self, event: tk.Event) -> None:
        width = max(event.width - 48, 200)
        self._path_lbl.configure(wraplength=width)

    def _on_enter(self, _event: tk.Event) -> None:
        self._hover_depth += 1
        self._set_hover(True)

    def _on_leave(self, _event: tk.Event) -> None:
        self._hover_depth = max(0, self._hover_depth - 1)
        if self._hover_depth == 0:
            self._set_hover(False)

    def _set_hover(self, active: bool) -> None:
        bg = "#1e293b" if active else "#131927"
        self._inner.configure(bg=bg)
        self._title_lbl.configure(bg=bg)
        self._icon_lbl.configure(bg=bg)
        self._hint_lbl.configure(bg=bg)
        self._border.configure(bg=self._accent if active else "#1e293b")

    def _on_drop(self, event: tk.Event) -> None:
        self._set_hover(False)
        self._hover_depth = 0
        paths = _parse_drop_paths(self.winfo_toplevel(), event.data)
        if not paths:
            return
        path = paths[0]
        p = Path(path)
        if p.is_dir() and self._save_mode:
            messagebox.showinfo(
                "Choose file name",
                "Folder dropped. Use Browse to pick the exact save location and file name.",
            )
            return
        if self._must_exist and not p.is_file():
            messagebox.showwarning("Invalid file", f"Not a file:\n{path}")
            return
        self.set_path(path)

    def _browse(self) -> None:
        initial = str(Path(self._selected_path).parent) if self._selected_path else ""
        path: str | None
        if self._save_mode:
            path = filedialog.asksaveasfilename(
                title=self._browse_title,
                filetypes=self._filetypes,
                defaultextension=self._defaultextension,
                initialdir=initial or None,
            )
        else:
            path = filedialog.askopenfilename(
                title=self._browse_title,
                filetypes=self._filetypes,
                initialdir=initial or None,
            )
        if path:
            self.set_path(path)

    def set_path(self, path: str, *, notify: bool = True) -> None:
        self._selected_path = path
        p = Path(path)
        if p.exists() and p.is_file():
            detail = f"{p.name}  |  {_format_size(p.stat().st_size)}  |  {p.parent}"
        else:
            detail = str(p)
        self._path_var.set(detail)
        self._icon_lbl.configure(text="[OK]", fg="#10b981")
        self._clear_btn.configure(state=tk.NORMAL)
        if notify and self._on_change:
            self._on_change(path)

    def clear(self) -> None:
        self._selected_path = None
        self._path_var.set("No file selected")
        self._icon_lbl.configure(text="[ ]", fg=self._accent)
        self._clear_btn.configure(state=tk.DISABLED)

    def get_path(self) -> str | None:
        return self._selected_path


class DualCryptApp(_BaseTk):
    def __init__(self) -> None:
        super().__init__()
        self.title("DUAL-CRYPT - 2-of-2 USB Key Encryption")
        self.geometry("800x780")
        self.minsize(700, 620)
        self.configure(bg="#f1f5f9")

        self._live_active = False
        self._live_poll_job: str | None = None
        self._live_session: LiveSession | None = None
        self._live_unlocking = False
        self._busy = False
        self._drives: list[dict] = []

        secure_session.cleanup_stale_sessions()

        self._apply_theme()
        self._build_header()
        self._build_notebook()
        self._build_status_bar()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.refresh_drives()

    def _apply_theme(self) -> None:
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        self.configure(bg="#0b0f19")
        style.configure("TNotebook", background="#0b0f19", borderwidth=0)
        style.configure("TNotebook.Tab", 
                        background="#131927", 
                        foreground="#94a3b8", 
                        padding=(20, 10), 
                        font=("Segoe UI Semibold", 10),
                        borderwidth=0)
        style.map("TNotebook.Tab",
                  background=[("selected", "#00f0ff"), ("active", "#1e293b")],
                  foreground=[("selected", "#0b0f19"), ("active", "#ffffff")])
        style.configure("TFrame", background="#0b0f19")
        style.configure("TLabelframe", background="#131927", bordercolor="#1e293b", borderwidth=1, relief=tk.FLAT)
        style.configure("TLabelframe.Label", background="#131927", foreground="#00f0ff", font=("Segoe UI", 10, "bold"))
        style.configure("TLabel", background="#131927", foreground="#94a3b8", font=("Segoe UI", 10))
        style.configure("TEntry", fieldbackground="#0b0f19", foreground="#ffffff", bordercolor="#1e293b")
        style.configure("TButton", font=("Segoe UI Semibold", 10), padding=(12, 6), background="#1e293b", foreground="#ffffff")
        style.map("TButton", background=[("active", "#334155")])
        style.configure("Primary.TButton", font=("Segoe UI", 11, "bold"), padding=(20, 10), background="#00f0ff", foreground="#0b0f19")
        style.map("Primary.TButton", background=[("active", "#38bdf8")])
        style.configure("Success.TButton", font=("Segoe UI", 10, "bold"), padding=(16, 8), background="#10b981", foreground="#0b0f19")
        style.map("Success.TButton", background=[("active", "#34d399")])

    def _build_header(self) -> None:
        header = tk.Frame(self, bg="#0b0f19", padx=20, pady=16)
        header.pack(fill=tk.X)
        tk.Label(
            header,
            text="DUAL-CRYPT",
            font=("Consolas", 24, "bold"),
            bg="#0b0f19",
            fg="#00f0ff",
        ).pack(anchor=tk.W)
        tk.Label(
            header,
            text="Encrypt files with a key split across two USB drives. "
            "Files unlock only while both drives are connected.",
            font=("Segoe UI", 10),
            bg="#0b0f19",
            fg="#94a3b8",
            wraplength=720,
            justify=tk.LEFT,
        ).pack(anchor=tk.W, pady=(4, 0))
        tk.Label(
            header,
            text="AES-256-GCM  |  Shamir 2-of-2  |  Auto re-lock when USB removed",
            font=("Consolas", 9),
            bg="#0b0f19",
            fg="#475569",
        ).pack(anchor=tk.W, pady=(6, 0))
        
        divider = tk.Frame(self, height=2, bg="#00f0ff")
        divider.pack(fill=tk.X)

    def _build_notebook(self) -> None:
        notebook = ttk.Notebook(self)
        notebook.pack(fill=tk.BOTH, expand=True, padx=16, pady=(12, 8))

        self.setup_scroll = ScrollableFrame(notebook)
        self.unlock_scroll = ScrollableFrame(notebook)
        notebook.add(self.setup_scroll, text="  Setup - Encrypt  ")
        notebook.add(self.unlock_scroll, text="  Live Access  ")

        self._build_setup_tab(self.setup_scroll.inner)
        self._build_unlock_tab(self.unlock_scroll.inner)

    def _build_status_bar(self) -> None:
        bar = tk.Frame(self, bg="#131927", padx=12, pady=6)
        bar.pack(fill=tk.X, side=tk.BOTTOM)
        self.global_status = tk.StringVar(value="Ready.")
        tk.Label(
            bar,
            textvariable=self.global_status,
            font=("Segoe UI", 9),
            bg="#131927",
            fg="#94a3b8",
            anchor=tk.W,
        ).pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.progress = ttk.Progressbar(bar, mode="indeterminate", length=120)
        self.progress.pack(side=tk.RIGHT, padx=(8, 0))

    def _build_setup_tab(self, parent: ttk.Frame) -> None:
        drive_frame = ttk.LabelFrame(parent, text="  Step 1 - Choose two USB drives  ", padding=12)
        drive_frame.pack(fill=tk.X, pady=(0, 12))

        drive_top = ttk.Frame(drive_frame)
        drive_top.pack(fill=tk.X)
        ttk.Label(
            drive_top,
            text="Select two drives (Ctrl+click), then double-click or press Use Selected.",
        ).pack(side=tk.LEFT)
        ttk.Button(drive_top, text="Refresh", command=self.refresh_drives).pack(side=tk.RIGHT)

        list_wrap = tk.Frame(drive_frame, bg="#1e293b", highlightbackground="#1e293b", highlightthickness=1)
        list_wrap.pack(fill=tk.X, pady=8)
        self.drive_list = tk.Listbox(
            list_wrap,
            height=5,
            font=("Consolas", 10),
            selectmode=tk.EXTENDED,
            bg="#0b0f19",
            fg="#38bdf8",
            selectbackground="#00f0ff",
            selectforeground="#0b0f19",
            relief=tk.FLAT,
            highlightthickness=0,
            exportselection=False,
        )
        self.drive_list.pack(fill=tk.X, padx=1, pady=1)
        self.drive_list.bind("<Double-Button-1>", lambda _e: self._use_selected_drives())

        pick_row = ttk.Frame(drive_frame)
        pick_row.pack(fill=tk.X, pady=4)
        self.use_drives_btn = ttk.Button(
            pick_row, text="Use selected drives", command=self._use_selected_drives
        )
        self.use_drives_btn.pack(side=tk.LEFT)

        sel_row = ttk.Frame(drive_frame)
        sel_row.pack(fill=tk.X, pady=(8, 0))
        ttk.Label(sel_row, text="Drive A:").grid(row=0, column=0, sticky=tk.W, padx=(0, 8))
        self.drive_a_var = tk.StringVar()
        ttk.Entry(sel_row, textvariable=self.drive_a_var, width=10, font=("Consolas", 10)).grid(
            row=0, column=1, padx=(0, 24)
        )
        ttk.Label(sel_row, text="Drive B:").grid(row=0, column=2, sticky=tk.W, padx=(0, 8))
        self.drive_b_var = tk.StringVar()
        ttk.Entry(sel_row, textvariable=self.drive_b_var, width=10, font=("Consolas", 10)).grid(
            row=0, column=3
        )

        file_frame = ttk.LabelFrame(parent, text="  Step 2 - Choose file to encrypt  ", padding=12)
        file_frame.pack(fill=tk.X, pady=(0, 12))

        self.encrypt_picker = FilePickerZone(
            file_frame,
            title="Select the file you want to protect",
            hint="or click Browse to search your computer",
            browse_title="Choose file to encrypt",
            filetypes=[("All files", "*.*")],
            on_change=self._on_encrypt_file_selected,
        )
        self.encrypt_picker.pack(fill=tk.X)

        out_frame = ttk.LabelFrame(parent, text="  Step 3 - Encrypted vault output  ", padding=12)
        out_frame.pack(fill=tk.X, pady=(0, 12))

        ttk.Label(
            out_frame,
            text="Auto-filled when you pick a file. Use Browse to change the save location.",
        ).pack(anchor=tk.W, pady=(0, 8))

        self.vault_out_picker = FilePickerZone(
            out_frame,
            title="Where to save the encrypted .vault file",
            hint="use Browse to choose the exact file name and folder",
            browse_title="Save encrypted vault as",
            filetypes=[("Vault files", "*.vault"), ("All files", "*.*")],
            save_mode=True,
            defaultextension=".vault",
            must_exist=False,
            accent="#7c3aed",
            accent_hover="#6d28d9",
        )
        self.vault_out_picker.pack(fill=tk.X)

        action_row = ttk.Frame(parent)
        action_row.pack(fill=tk.X, pady=8)
        self.setup_btn = ttk.Button(
            action_row,
            text="Generate Key -> Split to Drives -> Encrypt",
            style="Primary.TButton",
            command=self._run_setup,
        )
        self.setup_btn.pack()

        self.setup_status = tk.StringVar(value="Complete steps 1-3, then click the button above.")
        ttk.Label(parent, textvariable=self.setup_status, wraplength=640).pack(anchor=tk.W, pady=(8, 0))

    def _build_unlock_tab(self, parent: ttk.Frame) -> None:
        vault_frame = ttk.LabelFrame(parent, text="  Step 1 - Open vault file  ", padding=12)
        vault_frame.pack(fill=tk.X, pady=(0, 12))

        self.vault_in_picker = FilePickerZone(
            vault_frame,
            title="Select your .vault encrypted file",
            hint="drag from File Explorer or click Browse",
            browse_title="Open vault file",
            filetypes=[("Vault files", "*.vault"), ("All files", "*.*")],
            on_change=self._on_vault_selected,
        )
        self.vault_in_picker.pack(fill=tk.X)

        status_frame = ttk.LabelFrame(
            parent, text="  Step 2 - Live access (auto lock)  ", padding=12
        )
        status_frame.pack(fill=tk.X, pady=(0, 12))

        ttk.Label(
            status_frame,
            text="The file decrypts only while both USB drives are plugged in. "
            "When you remove the drives, the decrypted copy is wiped automatically.",
            wraplength=640,
        ).pack(anchor=tk.W, pady=(0, 10))

        indicator = tk.Frame(status_frame, bg="#f8fafc")
        indicator.pack(fill=tk.X, pady=(0, 8))
        self.live_state_var = tk.StringVar(value="LOCKED")
        self.live_state_lbl = tk.Label(
            indicator,
            textvariable=self.live_state_var,
            font=("Segoe UI", 20, "bold"),
            bg="#fee2e2",
            fg="#991b1b",
            padx=20,
            pady=12,
        )
        self.live_state_lbl.pack(fill=tk.X)

        self.live_detail_var = tk.StringVar(
            value="Start live session, then insert both USB drives to view the file."
        )
        ttk.Label(status_frame, textvariable=self.live_detail_var, wraplength=640).pack(
            anchor=tk.W, pady=(0, 8)
        )

        self.auto_open_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            status_frame,
            text="Open file automatically when unlocked",
            variable=self.auto_open_var,
        ).pack(anchor=tk.W)

        drive_frame = ttk.LabelFrame(parent, text="  Step 3 - USB drives  ", padding=12)
        drive_frame.pack(fill=tk.X, pady=(0, 12))

        drive_top = ttk.Frame(drive_frame)
        drive_top.pack(fill=tk.X)
        ttk.Label(
            drive_top,
            text="Both drives must show [READY]. Use Auto-detect or select manually.",
        ).pack(side=tk.LEFT)
        ttk.Button(drive_top, text="Refresh", command=self.refresh_drives).pack(side=tk.RIGHT, padx=(4, 0))
        ttk.Button(drive_top, text="Auto-detect pair", command=self._auto_detect_unlock_drives).pack(
            side=tk.RIGHT
        )

        list_wrap = tk.Frame(drive_frame, bg="#1e293b", highlightbackground="#1e293b", highlightthickness=1)
        list_wrap.pack(fill=tk.X, pady=8)
        self.unlock_drive_list = tk.Listbox(
            list_wrap,
            height=5,
            font=("Consolas", 10),
            bg="#0b0f19",
            fg="#38bdf8",
            selectbackground="#00f0ff",
            selectforeground="#0b0f19",
            selectmode=tk.EXTENDED,
            relief=tk.FLAT,
            highlightthickness=0,
            exportselection=False,
        )
        self.unlock_drive_list.pack(fill=tk.X, padx=1, pady=1)
        self.unlock_drive_list.bind("<Double-Button-1>", lambda _e: self._use_selected_unlock_drives())

        pick_row = ttk.Frame(drive_frame)
        pick_row.pack(fill=tk.X, pady=4)
        ttk.Button(
            pick_row, text="Use selected drives", command=self._use_selected_unlock_drives
        ).pack(side=tk.LEFT)

        sel_row = ttk.Frame(drive_frame)
        sel_row.pack(fill=tk.X, pady=(8, 0))
        ttk.Label(sel_row, text="Drive A:").grid(row=0, column=0, sticky=tk.W, padx=(0, 8))
        self.unlock_drive_a_var = tk.StringVar()
        ttk.Entry(sel_row, textvariable=self.unlock_drive_a_var, width=10, font=("Consolas", 10)).grid(
            row=0, column=1, padx=(0, 24)
        )
        ttk.Label(sel_row, text="Drive B:").grid(row=0, column=2, sticky=tk.W, padx=(0, 8))
        self.unlock_drive_b_var = tk.StringVar()
        ttk.Entry(sel_row, textvariable=self.unlock_drive_b_var, width=10, font=("Consolas", 10)).grid(
            row=0, column=3
        )

        btn_row = ttk.Frame(parent)
        btn_row.pack(pady=8)
        self.live_start_btn = ttk.Button(
            btn_row,
            text="Start live session",
            style="Primary.TButton",
            command=self._toggle_live_session,
        )
        self.live_start_btn.pack(side=tk.LEFT, padx=(0, 8))
        self.open_file_btn = ttk.Button(
            btn_row, text="Open file", command=self._open_live_file, state=tk.DISABLED
        )
        self.open_file_btn.pack(side=tk.LEFT, padx=(0, 8))
        self.lock_now_btn = ttk.Button(
            btn_row, text="Lock now", command=self._lock_live_session, state=tk.DISABLED
        )
        self.lock_now_btn.pack(side=tk.LEFT)

        self.unlock_status = tk.StringVar(
            value="Choose a vault, click Start live session, then insert both USB drives."
        )
        ttk.Label(parent, textvariable=self.unlock_status, wraplength=640).pack(anchor=tk.W, pady=(8, 0))

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        for widget in (
            self.setup_btn,
            self.live_start_btn,
            self.open_file_btn,
            self.lock_now_btn,
            self.use_drives_btn,
        ):
            widget.configure(state=state)
        if busy:
            self.progress.start(12)
            self.configure(cursor="watch")
        else:
            self.progress.stop()
            self.configure(cursor="")

    def _on_close(self) -> None:
        self._stop_live_session(lock=False)
        self._lock_live_session(silent=True)
        self.destroy()

    def _set_live_ui(self, *, locked: bool, detail: str = "") -> None:
        if locked:
            self.live_state_var.set("LOCKED")
            self.live_state_lbl.configure(bg="#251616", fg="#f87171")
            self.open_file_btn.configure(state=tk.DISABLED)
            self.lock_now_btn.configure(state=tk.DISABLED)
            if detail:
                self.live_detail_var.set(detail)
            else:
                self.live_detail_var.set(
                    "File is encrypted. Insert both USB drives to unlock temporarily."
                )
        else:
            self.live_state_var.set("UNLOCKED")
            self.live_state_lbl.configure(bg="#06251c", fg="#34d399")
            self.open_file_btn.configure(state=tk.NORMAL)
            self.lock_now_btn.configure(state=tk.NORMAL)
            if detail:
                self.live_detail_var.set(detail)

    def _drive_share_line(self, drive: dict) -> str:
        status = keystore.drive_share_status(drive["root"], drive["serial"])
        label = keystore.SHARE_STATUS_LABELS.get(status, status)
        return f"[{label}]  {drive['letter']}   {drive['label']:<14}   serial={drive['serial']}"

    def _format_unlock_drive_line(self, drive: dict) -> str:
        return f"[{keystore.SHARE_STATUS_LABELS.get(keystore.drive_share_status(drive['root'], drive['serial']), '?')}]  {drive['letter']}   serial={drive['serial']}"

    def _on_encrypt_file_selected(self, path: str) -> None:
        vault_path = str(Path(path).with_suffix(".vault"))
        self.vault_out_picker.set_path(vault_path, notify=False)
        self.setup_status.set(f"Ready to encrypt: {Path(path).name}")

    def _on_vault_selected(self, path: str) -> None:
        p = Path(path)
        if not crypto_core.is_vault_file(path):
            messagebox.showwarning(
                "Invalid vault",
                "This file does not look like a DUAL-CRYPT file.\n"
                "Choose a file ending in .vault created by Setup.",
            )
            self.vault_in_picker.clear()
            return
        if p.suffix.lower() == ".vault":
            display = secure_session.read_display_name(path)
        else:
            display = p.name
        self.unlock_status.set(
            f"Vault loaded: {p.name}. Start live session and insert both USB drives."
        )
        self.live_detail_var.set(f"Protected file: {display}")

    def refresh_drives(self) -> None:
        self._drives = list_removable_drives()
        self.drive_list.delete(0, tk.END)
        self.unlock_drive_list.delete(0, tk.END)

        if not self._drives:
            placeholder = "(no removable drives - plug in USB and click Refresh)"
            self.drive_list.insert(tk.END, placeholder)
            self.unlock_drive_list.insert(tk.END, placeholder)
        else:
            for drive in self._drives:
                line = self._drive_share_line(drive)
                self.drive_list.insert(tk.END, line)
                self.unlock_drive_list.insert(tk.END, self._format_unlock_drive_line(drive))

        suffix = " Drag-and-drop enabled." if _DND_AVAILABLE else ""
        self.global_status.set(f"Found {len(self._drives)} removable drive(s).{suffix}")

    def _use_selected_drives(self) -> None:
        if not self._drives:
            messagebox.showwarning("No drives", "No USB drives detected. Plug them in and click Refresh.")
            return
        selection = self.drive_list.curselection()
        if len(selection) < 2:
            messagebox.showwarning(
                "Select drives",
                "Select exactly two drives in the list.\n\nTip: hold Ctrl and click each drive.",
            )
            return
        if len(selection) > 2:
            messagebox.showwarning("Select drives", "Select only two drives.")
            return

        drive_a = self._drives[selection[0]]
        drive_b = self._drives[selection[1]]
        if drive_a["letter"].upper() == drive_b["letter"].upper():
            messagebox.showerror("Select drives", "Pick two different drives.")
            return

        self.drive_a_var.set(drive_a["letter"])
        self.drive_b_var.set(drive_b["letter"])
        self.setup_status.set(f"Drives set: {drive_a['letter']} and {drive_b['letter']}")

    def _resolve_drives(self, drive_a: str, drive_b: str) -> tuple[dict, dict] | None:
        da = find_drive_by_letter(_normalize_drive_letter(drive_a))
        db = find_drive_by_letter(_normalize_drive_letter(drive_b))
        if not da or not db:
            messagebox.showerror("Setup", "Could not find both drives. Click Refresh and try again.")
            return None
        if da["letter"].upper() == db["letter"].upper():
            messagebox.showerror("Setup", "Pick two different USB drives.")
            return None
        return da, db

    def _auto_detect_unlock_drives(self) -> None:
        pairs = keystore.find_compatible_pairs(list_removable_drives())
        if not pairs:
            messagebox.showinfo(
                "Auto-detect",
                "No matching USB key pair found.\n\n"
                "Insert both drives from setup and click Refresh. "
                "Each drive must show [READY] in the list.",
            )
            return
        if len(pairs) > 1:
            messagebox.showinfo(
                "Auto-detect",
                f"Found {len(pairs)} possible pairs. Using the first matching pair.\n"
                "Select drives manually if this is wrong.",
            )
        drive_a, drive_b = pairs[0]
        self.unlock_drive_a_var.set(drive_a["letter"])
        self.unlock_drive_b_var.set(drive_b["letter"])
        self.unlock_status.set(f"Detected pair: {drive_a['letter']} + {drive_b['letter']}")

    def _use_selected_unlock_drives(self) -> None:
        if not self._drives:
            messagebox.showwarning("No drives", "No USB drives detected. Plug them in and click Refresh.")
            return
        selection = self.unlock_drive_list.curselection()
        if len(selection) < 2:
            messagebox.showwarning(
                "Select drives",
                "Select exactly two drives in the list.\n\nTip: hold Ctrl and click each drive.",
            )
            return
        if len(selection) > 2:
            messagebox.showwarning("Select drives", "Select only two drives.")
            return

        drive_a = self._drives[selection[0]]
        drive_b = self._drives[selection[1]]
        if drive_a["letter"].upper() == drive_b["letter"].upper():
            messagebox.showerror("Select drives", "Pick two different drives.")
            return

        status_a = keystore.drive_share_status(drive_a["root"], drive_a["serial"])
        status_b = keystore.drive_share_status(drive_b["root"], drive_b["serial"])
        if status_a != "ready" or status_b != "ready":
            messagebox.showwarning(
                "Invalid shares",
                f"Both drives must show [READY].\n\n"
                f"{drive_a['letter']}: {keystore.SHARE_STATUS_LABELS.get(status_a, status_a)}\n"
                f"{drive_b['letter']}: {keystore.SHARE_STATUS_LABELS.get(status_b, status_b)}",
            )
            return

        share_a = keystore.try_read_share(drive_a["root"], drive_a["serial"])
        share_b = keystore.try_read_share(drive_b["root"], drive_b["serial"])
        if not share_a or not share_b or not keystore.shares_compatible(share_a, share_b):
            messagebox.showerror(
                "Mismatch",
                "These two drives do not form a matching key pair.\n"
                "Use the exact two USB drives from the same setup.",
            )
            return

        self.unlock_drive_a_var.set(drive_a["letter"])
        self.unlock_drive_b_var.set(drive_b["letter"])
        self.unlock_status.set(f"Drives set: {drive_a['letter']} and {drive_b['letter']}")

    def _share_drives(self) -> list[dict]:
        return [
            d
            for d in list_removable_drives()
            if keystore.drive_share_status(d["root"], d["serial"]) == "ready"
        ]

    def _run_setup(self) -> None:
        if self._busy:
            return

        drive_a = self.drive_a_var.get().strip()
        drive_b = self.drive_b_var.get().strip()
        src = self.encrypt_picker.get_path() or ""
        vault = self.vault_out_picker.get_path() or ""

        if not drive_a or not drive_b:
            messagebox.showerror("Setup", "Pick two USB drives in Step 1.")
            return
        if not src or not Path(src).is_file():
            messagebox.showerror("Setup", "Choose a file to encrypt in Step 2.")
            return
        if not vault:
            messagebox.showerror("Setup", "Choose where to save the vault in Step 3.")
            return

        resolved = self._resolve_drives(drive_a, drive_b)
        if not resolved:
            return
        da, db = resolved

        self.setup_status.set("Working... writing shares and encrypting...")
        self.global_status.set("Setup in progress...")
        self._set_busy(True)

        def work() -> None:
            try:
                key = crypto_core.generate_key()
                keystore.split_and_write_shares(
                    key, da["letter"], da["serial"], db["letter"], db["serial"]
                )
                crypto_core.encrypt_file(key, src, vault)
                crypto_core.write_vault_metadata(vault, Path(src).name)
                secure_session.secure_wipe(src)
                msg = f"Done. Shares on {da['letter']} and {db['letter']}. Vault: {vault}"
                def on_success() -> None:
                    self.encrypt_picker.clear()
                    self.setup_status.set(msg)
                    self.global_status.set("Setup complete.")
                    messagebox.showinfo(
                        "Setup complete",
                        "Key split across both drives, file encrypted, and original file deleted.\n\n"
                        "Keep both USB drives - neither share alone is enough to unlock.",
                    )
                self.after(0, on_success)
            except Exception as exc:
                err = str(exc)
                self.after(
                    0,
                    lambda e=err: (
                        self.setup_status.set(f"Failed: {e}"),
                        self.global_status.set("Setup failed."),
                        messagebox.showerror("Setup failed", e),
                    ),
                )
            finally:
                self.after(0, lambda: self._set_busy(False))

        threading.Thread(target=work, daemon=True).start()

    def _toggle_live_session(self) -> None:
        if self._live_active:
            self._stop_live_session()
        else:
            self._start_live_session()

    def _start_live_session(self) -> None:
        if self._busy or self._live_unlocking:
            return
        vault = self.vault_in_picker.get_path()
        if not vault:
            messagebox.showwarning("Live session", "Choose a vault file first (Step 1).")
            return
        if not crypto_core.is_vault_file(vault):
            messagebox.showwarning("Live session", "The selected file is not a valid vault file.")
            return

        self._live_active = True
        self.live_start_btn.configure(text="Stop live session")
        self.unlock_status.set("Live session active — waiting for both USB drives...")
        self.global_status.set("Monitoring USB drives for live unlock...")
        self._poll_live_session()

    def _stop_live_session(self, *, lock: bool = True) -> None:
        self._live_active = False
        if self._live_poll_job is not None:
            self.after_cancel(self._live_poll_job)
            self._live_poll_job = None
        self.live_start_btn.configure(text="Start live session")
        if lock:
            self._lock_live_session()
        if not self._busy and not self._live_session:
            self.unlock_status.set("Live session stopped.")
            self.global_status.set("Ready.")

    def _poll_live_session(self) -> None:
        if not self._live_active:
            return

        drives = list_removable_drives()
        self.unlock_drive_list.delete(0, tk.END)
        if not drives:
            self.unlock_drive_list.insert(tk.END, "(no removable drives detected)")
        else:
            for drive in drives:
                self.unlock_drive_list.insert(tk.END, self._format_unlock_drive_line(drive))

        if self._live_session is not None:
            if not secure_session.pair_still_present(self._live_session, drives):
                self._lock_live_session(
                    detail="USB drives removed — file locked and re-encrypted.",
                    status="Drives removed. File automatically locked.",
                )
            else:
                self.global_status.set(
                    f"Live access: {self._live_session.display_name} "
                    f"({self._live_session.drive_a_letter} + {self._live_session.drive_b_letter})"
                )
        elif not self._live_unlocking:
            pair = self._resolve_unlock_drives(silent=True)
            if pair:
                drive_a, drive_b = pair
                self.unlock_drive_a_var.set(drive_a["letter"])
                self.unlock_drive_b_var.set(drive_b["letter"])
                self.unlock_status.set(
                    f"Drives detected ({drive_a['letter']} + {drive_b['letter']}) — unlocking..."
                )
                self._begin_live_unlock(drive_a, drive_b)
            else:
                ready = self._share_drives()
                if len(ready) == 1:
                    self.unlock_status.set(
                        f"Share on {ready[0]['letter']}. Waiting for second drive..."
                    )
                else:
                    self.unlock_status.set(
                        "Waiting for both USB drives with matching [READY] shares..."
                    )

        self._live_poll_job = self.after(POLL_MS, self._poll_live_session)

    def _begin_live_unlock(self, drive_a: dict, drive_b: dict) -> None:
        if self._live_unlocking or self._live_session is not None:
            return
        self._live_unlocking = True
        self._set_busy(True)
        self.global_status.set("Decrypting for live access...")
        threading.Thread(
            target=self._live_unlock_worker,
            args=(drive_a, drive_b),
            daemon=True,
        ).start()

    def _live_unlock_worker(self, drive_a: dict, drive_b: dict) -> None:
        vault = self.vault_in_picker.get_path() or ""
        try:
            key = keystore.load_key_from_drives(
                drive_a["root"],
                drive_a["serial"],
                drive_b["root"],
                drive_b["serial"],
            )
            session = secure_session.create_live_session(
                vault,
                key,
                drive_a["letter"],
                drive_b["letter"],
            )
            secure_session.write_session_state(session)

            def on_success() -> None:
                self._live_session = session
                detail = (
                    f"Viewing: {session.display_name}\n"
                    f"Drives: {session.drive_a_letter} + {session.drive_b_letter}\n"
                    "Remove both USB drives to lock automatically."
                )
                self._set_live_ui(locked=False, detail=detail)
                self.unlock_status.set("File unlocked — live access active.")
                self.global_status.set("Live access active. Remove USB drives to lock.")
                if self.auto_open_var.get():
                    self._open_live_file()

            self.after(0, on_success)
        except Exception as exc:
            err = str(exc)
            self.after(
                0,
                lambda e=err: (
                    self.unlock_status.set(f"Unlock failed: {e}"),
                    self.global_status.set("Live unlock failed."),
                    messagebox.showerror("Live unlock failed", e),
                ),
            )
        finally:
            self.after(0, lambda: setattr(self, "_live_unlocking", False))
            self.after(0, lambda: self._set_busy(False))

    def _open_live_file(self) -> None:
        if not self._live_session or not self._live_session.temp_path.exists():
            messagebox.showwarning("Open file", "No unlocked file available. Insert both USB drives.")
            return
        path = str(self._live_session.temp_path)
        try:
            if sys.platform == "win32":
                os.startfile(path)  # noqa: S606
            elif sys.platform == "darwin":
                subprocess.run(["open", path], check=False)
            else:
                subprocess.run(["xdg-open", path], check=False)
            self.unlock_status.set(f"Opened {self._live_session.display_name}")
        except OSError as exc:
            messagebox.showerror("Open file", f"Could not open file:\n{exc}")

    def _lock_live_session(
        self,
        *,
        silent: bool = False,
        detail: str = "",
        status: str = "",
    ) -> None:
        if self._live_session is None:
            self._set_live_ui(locked=True, detail=detail)
            return

        name = self._live_session.display_name
        secure_session.lock_session(self._live_session)
        self._live_session = None
        self._set_live_ui(
            locked=True,
            detail=detail or "Decrypted copy wiped. Vault file remains safely encrypted.",
        )
        msg = status or f"{name} locked — file re-encrypted."
        self.unlock_status.set(msg)
        if not silent:
            self.global_status.set("File locked. Encrypted vault unchanged on disk.")

    def _resolve_unlock_drives(self, *, silent: bool = False) -> tuple[dict, dict] | None:
        drive_a = self.unlock_drive_a_var.get().strip()
        drive_b = self.unlock_drive_b_var.get().strip()
        if drive_a and drive_b:
            resolved = self._resolve_drives(drive_a, drive_b)
            if not resolved:
                return None
            da, db = resolved
            status_a = keystore.drive_share_status(da["root"], da["serial"])
            status_b = keystore.drive_share_status(db["root"], db["serial"])
            if status_a != "ready" or status_b != "ready":
                if not silent:
                    messagebox.showerror(
                        "Unlock",
                        "Selected drives do not have valid key shares.\n"
                        "Click Refresh, then Auto-detect or pick two [READY] drives.",
                    )
                return None
            share_a = keystore.try_read_share(da["root"], da["serial"])
            share_b = keystore.try_read_share(db["root"], db["serial"])
            if not share_a or not share_b or not keystore.shares_compatible(share_a, share_b):
                if not silent:
                    messagebox.showerror(
                        "Unlock",
                        "The selected drives are not a matching pair from the same setup.",
                    )
                return None
            return da, db

        pairs = keystore.find_compatible_pairs(list_removable_drives())
        if len(pairs) == 1:
            return pairs[0]
        if len(pairs) > 1 and not silent:
            messagebox.showwarning(
                "Unlock",
                "Multiple USB key pairs detected. Select Drive A and Drive B manually.",
            )
        return None


def main() -> None:
    app = DualCryptApp()
    app.mainloop()


if __name__ == "__main__":
    main()

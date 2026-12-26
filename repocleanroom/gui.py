"""Desktop working-tree preflight; report categories only, no source snippets."""
from __future__ import annotations

import json
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import Event, Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .core import scan, Report

BG, PANEL, FIELD, TEXT, MUTED, ACCENT, LINE = "#151e27", "#253642", "#111922", "#edf3f7", "#a9becb", "#90ddd0", "#3b4e60"
WARN = "#ffd08a"
FONT = "Segoe UI"

DETAILS = {
    "PRIVATE_KEY_HEADER": "Private-key header marker. Review the selected line locally before publishing.",
    "SECRET_LIKE_ASSIGNMENT": "A configuration or quoted assignment resembles a credential. Value intentionally omitted.",
    "EMAIL_ADDRESS": "Possible personal or organizational contact address. Review whether exposure is intended.",
    "USER_HOME_PATH": "A likely account-specific local home-directory path.",
    "ABSOLUTE_LOCAL_PATH": "A likely absolute local filesystem path; consider whether it should be relative.",
    "SENSITIVE_FILENAME": "Sensitive-looking filename. Metadata-only; its contents were not opened.",
    "SENSITIVE_DIRECTORY_NAME": "Sensitive-looking directory. Metadata-only; its descendants were not scanned.",
    "SENSITIVE_NAME_REDACTED": "Filename/path component contained a recognized marker and was hidden. Contents not opened.",
    "LINK_EXCLUDED": "Link or reparse point excluded. Review what it would expose in your publishing workflow.",
    "DEPTH_EXCLUDED": "Directory depth safety limit reached; descendants not scanned.",
}


class RepoCleanroomWindow:
    def __init__(self, window, initial=None):
        self.window = window
        self.window.title("RepoCleanroom")
        self.window.geometry("1120x735")
        self.window.minsize(760, 550)
        self.window.configure(bg=BG)
        self.queue = SimpleQueue()
        self.stop = Event()
        self.report: Report | None = None
        self.running = False
        self.rows = {}
        self.root_path = tk.StringVar(value=str(initial or ""))
        self.status = tk.StringVar(value="Select an explicit local working tree. Git history is not scanned.")
        self.file_count = tk.StringVar(value="—")
        self.finding_count = tk.StringVar(value="—")
        self.sensitive_count = tk.StringVar(value="—")
        self.scope_count = tk.StringVar(value="—")
        self.filter = tk.StringVar(value="")
        self.category = tk.StringVar(value="All findings")
        self.detail = tk.StringVar(value="Select a review marker. Raw matched values are never displayed.")

        style = ttk.Style(window)
        style.theme_use("clam")
        style.configure(".", font=(FONT, 10), background=BG, foreground=TEXT, fieldbackground=FIELD,
                        bordercolor=LINE, lightcolor=LINE, darkcolor=LINE)
        style.configure("Card.TFrame", background=PANEL)
        style.configure("Muted.TLabel", foreground=MUTED, background=BG)
        style.configure("Card.TLabel", foreground=TEXT, background=PANEL)
        style.configure("CardMuted.TLabel", foreground=MUTED, background=PANEL)
        style.configure("TEntry", padding=8, foreground=TEXT, insertcolor=TEXT)
        style.configure("TButton", padding=(12, 9), background=LINE, foreground=TEXT, borderwidth=0)
        style.map("TButton", background=[("active", "#53697b"), ("disabled", PANEL)],
                  foreground=[("disabled", "#748396")])
        style.configure("Primary.TButton", background=ACCENT, foreground="#10232b", font=(FONT, 10, "bold"))
        style.map("Primary.TButton", background=[("active", "#bcefe6"), ("disabled", LINE)],
                  foreground=[("disabled", MUTED)])
        style.configure("Treeview", background=FIELD, fieldbackground=FIELD, foreground=TEXT,
                        bordercolor=LINE, rowheight=31, font=(FONT, 10))
        style.configure("Treeview.Heading", background=PANEL, foreground=MUTED, padding=(8, 8),
                        font=(FONT, 9, "bold"), relief="flat")
        style.map("Treeview", background=[("selected", "#385469")])
        style.configure("Horizontal.TProgressbar", troughcolor=FIELD, background=ACCENT, bordercolor=LINE)

        main = ttk.Frame(window, padding=(22, 18))
        main.pack(fill="both", expand=True)
        header = ttk.Frame(main)
        header.pack(fill="x")
        ttk.Label(header, text="RepoCleanroom", font=(FONT, 25, "bold")).pack(side="left")
        ttk.Label(header, text="WORKING-TREE PREFLIGHT  /  0.1", style="Muted.TLabel", font=(FONT, 9, "bold")).pack(side="right", pady=(9, 0))
        ttk.Label(main, text="Review likely secrets and local identity markers before you publish.",
                  style="Muted.TLabel", font=(FONT, 11)).pack(anchor="w", pady=(0, 15))

        controls = ttk.Frame(main, style="Card.TFrame", padding=(12, 10))
        controls.pack(fill="x")
        self.entry = ttk.Entry(controls, textvariable=self.root_path)
        self.entry.pack(side="left", fill="x", expand=True)
        self.browse_button = ttk.Button(controls, text="Browse…", command=self.browse)
        self.browse_button.pack(side="left", padx=8)
        self.start_button = ttk.Button(controls, text="Review working tree", style="Primary.TButton", command=self.start)
        self.start_button.pack(side="left")
        self.cancel_button = ttk.Button(controls, text="Cancel", command=self.cancel, state="disabled")
        self.cancel_button.pack(side="left", padx=(8, 0))

        cards = ttk.Frame(main)
        cards.pack(fill="x", pady=12)
        for col, (title, var) in enumerate([("TEXT FILES CHECKED", self.file_count), ("REVIEW SIGNALS", self.finding_count),
                                            ("SENSITIVE EXCLUSIONS", self.sensitive_count), ("SCOPE", self.scope_count)]):
            card = ttk.Frame(cards, style="Card.TFrame", padding=(12, 8))
            card.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 6, 0))
            cards.columnconfigure(col, weight=1)
            ttk.Label(card, text=title, style="CardMuted.TLabel", font=(FONT, 9, "bold")).pack(anchor="w")
            ttk.Label(card, textvariable=var, style="Card.TLabel", font=(FONT, 18, "bold")).pack(anchor="w")

        tools = ttk.Frame(main)
        tools.pack(fill="x", pady=(0, 8))
        ttk.Label(tools, text="Review markers", font=(FONT, 14, "bold")).pack(side="left")
        self.progress = ttk.Progressbar(tools, mode="indeterminate", length=90)
        self.progress.pack(side="right")
        self.export_button = ttk.Button(tools, text="Export redacted JSON", command=self.export, state="disabled")
        self.export_button.pack(side="right", padx=8)
        ttk.Entry(tools, width=19, textvariable=self.filter).pack(side="right")
        ttk.Label(tools, text="Filter", style="Muted.TLabel").pack(side="right", padx=6)
        self.kind_box = ttk.Combobox(tools, state="readonly", textvariable=self.category, values=["All findings"], width=23)
        self.kind_box.pack(side="right", padx=8)

        table_frame = ttk.Frame(main)
        table_frame.pack(fill="both", expand=True)
        self.table = ttk.Treeview(table_frame, show="headings", columns=("file", "line", "category"), selectmode="browse")
        for key, title, width in [("file", "Relative file or folder", 430), ("line", "Line", 100), ("category", "Review category", 320)]:
            self.table.heading(key, text=title)
            self.table.column(key, width=width, minwidth=85, stretch=(key == "file"))
        sy = ttk.Scrollbar(table_frame, orient="vertical", command=self.table.yview)
        sx = ttk.Scrollbar(table_frame, orient="horizontal", command=self.table.xview)
        self.table.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        self.table.grid(row=0, column=0, sticky="nsew")
        sy.grid(row=0, column=1, sticky="ns")
        sx.grid(row=1, column=0, sticky="ew")
        table_frame.rowconfigure(0, weight=1)
        table_frame.columnconfigure(0, weight=1)
        self.table.tag_configure("sensitive", foreground=WARN)
        self.table.bind("<<TreeviewSelect>>", self.inspect)
        self.table.bind("<Control-c>", self.copy_row)

        detail_frame = ttk.Frame(main, style="Card.TFrame", padding=(12, 9))
        detail_frame.pack(fill="x", pady=(10, 4))
        label = ttk.Label(detail_frame, textvariable=self.detail, style="CardMuted.TLabel", wraplength=950)
        label.pack(fill="x")
        detail_frame.bind("<Configure>", lambda e: label.configure(wraplength=max(200, e.width - 30)))
        ttk.Label(main, textvariable=self.status, style="Muted.TLabel", wraplength=950).pack(anchor="w", pady=(4, 0))
        for var in (self.filter, self.category):
            var.trace_add("write", lambda *_: self.render_rows())
        window.bind("<Escape>", lambda _: self.cancel())
        window.protocol("WM_DELETE_WINDOW", self.close)

    def browse(self):
        chosen = filedialog.askdirectory(parent=self.window)
        if chosen:
            self.root_path.set(chosen)

    def start(self):
        if self.running:
            return
        path = self.root_path.get().strip()
        if not path:
            messagebox.showwarning("RepoCleanroom", "Choose a local working tree.", parent=self.window)
            return
        self.report = None
        self.render_rows()
        self.running = True
        self.stop.clear()
        for widget in (self.entry, self.browse_button, self.start_button, self.export_button):
            widget.configure(state="disabled")
        self.cancel_button.configure(state="normal")
        self.progress.start(14)
        self.status.set("Inspecting selected working-tree metadata and bounded text…")
        self.detail.set("Matching values are omitted from all findings.")

        def worker():
            try:
                result = scan(Path(path), cancelled=self.stop.is_set,
                              progress=lambda value: self.queue.put(("progress", value)))
                self.queue.put(("done", result))
            except ValueError as error:
                self.queue.put(("error", str(error)))
            except OSError:
                self.queue.put(("error", "Could not access the selected working tree."))
            except Exception:
                self.queue.put(("error", "Review failed unexpectedly."))
        Thread(target=worker, daemon=True).start()
        self.window.after(80, self.poll)

    def cancel(self):
        if self.running:
            self.stop.set()
            self.cancel_button.configure(state="disabled")
            self.status.set("Stopping…")

    def poll(self):
        while True:
            try:
                event, value = self.queue.get_nowait()
            except Empty:
                break
            if event == "progress":
                self.status.set(f"Inspected {value:,} entries…")
                continue
            self.running = False
            self.progress.stop()
            for widget in (self.entry, self.browse_button, self.start_button):
                widget.configure(state="normal")
            self.cancel_button.configure(state="disabled")
            if event == "error":
                self.status.set(value)
                self.detail.set(value)
            else:
                self.report = value
                self.file_count.set(str(value.scanned_files))
                self.finding_count.set(str(value.total_findings))
                self.sensitive_count.set(str(value.skipped_sensitive))
                partial = value.truncated or value.cancelled or value.findings_truncated or bool(value.skipped_unreadable)
                self.scope_count.set("Partial" if partial else "Bounded tree")
                self.kind_box.configure(values=["All findings"] + sorted(value.categories))
                self.category.set("All findings")
                self.render_rows()
                self.export_button.configure(state="normal")
                self.status.set(f"{value.visited:,} entries · history {value.skipped_history} excluded · "
                                f"{value.skipped_unsupported:,} unsupported · {value.skipped_large:,} large · No publication or changes.")
                self.detail.set("No raw values are shown. Review the original files locally. A zero-finding scan is not proof of safe publication.")
            return
        if self.running:
            self.window.after(80, self.poll)

    def render_rows(self):
        children = self.table.get_children()
        if children:
            self.table.delete(*children)
        self.rows.clear()
        if self.report is None:
            return
        query = self.filter.get().strip().casefold()
        category = self.category.get()
        for finding in self.report.findings:
            if query not in (finding.file + " " + finding.category).casefold():
                continue
            if category != "All findings" and category != finding.category:
                continue
            row = self.table.insert("", "end", values=(finding.file, finding.line if finding.line is not None else "Metadata",
                                                        finding.category),
                                    tags=("sensitive",) if "SECRET" in finding.category or "TOKEN" in finding.category or "PRIVATE_KEY" in finding.category else ())
            self.rows[row] = finding
            if len(self.rows) >= 3000:
                break

    def inspect(self, _event=None):
        selection = self.table.selection()
        if selection and selection[0] in self.rows:
            finding = self.rows[selection[0]]
            description = DETAILS.get(finding.category, "Credential-like pattern. Review the source locally; matching values are intentionally omitted.")
            self.detail.set(f"{finding.file} · {finding.line if finding.line is not None else 'metadata'}\n{description}")

    def copy_row(self, _event=None):
        selection = self.table.selection()
        if selection and selection[0] in self.rows:
            from dataclasses import asdict
            self.window.clipboard_clear()
            self.window.clipboard_append(json.dumps(asdict(self.rows[selection[0]]), ensure_ascii=True))

    def export(self):
        if self.report is None:
            return
        path = filedialog.asksaveasfilename(parent=self.window, defaultextension=".json", filetypes=[("Redacted JSON", "*.json")])
        if path:
            try:
                with Path(path).open("x", encoding="utf-8") as output:
                    json.dump(self.report.as_dict(), output, ensure_ascii=True, indent=2)
                self.status.set("Redacted report exported. Relative paths may still require review.")
            except OSError:
                messagebox.showerror("RepoCleanroom", "Could not create a new report file.", parent=self.window)

    def close(self):
        self.stop.set()
        self.window.destroy()


def run(initial=None):
    root = tk.Tk()
    RepoCleanroomWindow(root, initial)
    root.mainloop()

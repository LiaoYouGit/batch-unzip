"""批量递归解压工具桌面界面（基于 tkinter）。"""

from __future__ import annotations

import os
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Optional

from . import __version__
from .backends import find_7z_executable
from .engine import BatchSummary, BatchUnzipEngine, ExtractOptions, ProgressEvent


class BatchUnzipApp:
    """批量递归解压 GUI 主窗口。"""

    def __init__(self, root: tk.Tk, initial_source: Optional[str] = None) -> None:
        self.root = root
        self.root.title(f"批量递归解压工具 v{__version__}")
        self.root.geometry("880x740")
        self.root.minsize(780, 600)

        self._event_queue: queue.Queue[ProgressEvent | tuple[str, object]] = queue.Queue()
        self._cancel_event: Optional[threading.Event] = None
        self._worker: Optional[threading.Thread] = None
        self._running = False

        # 表单变量
        self.source_var = tk.StringVar()
        self.output_var = tk.StringVar()
        self.recursive_scan_var = tk.BooleanVar(value=True)
        self.recursive_extract_var = tk.BooleanVar(value=True)
        self.create_subfolder_var = tk.BooleanVar(value=True)
        self.flatten_var = tk.BooleanVar(value=False)
        self.delete_nested_var = tk.BooleanVar(value=False)
        self.delete_source_var = tk.BooleanVar(value=False)
        self.overwrite_var = tk.BooleanVar(value=True)
        self.prompt_pwd_var = tk.BooleanVar(value=True)
        self.guess_pwd_var = tk.BooleanVar(value=True)
        self.sidecar_var = tk.BooleanVar(value=True)
        self.max_depth_var = tk.IntVar(value=10)
        self.status_var = tk.StringVar(value="就绪")

        self._build_ui()
        self._update_engine_hint()
        if initial_source:
            self._apply_initial_source(Path(initial_source))
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _apply_initial_source(self, src: Path) -> None:
        """预填拖拽 / 命令行传入的源路径。"""
        self.source_var.set(str(src))
        if not self.output_var.get().strip():
            base = src.parent if src.is_file() else src
            self.output_var.set(str(base / "extracted"))

    def _build_ui(self) -> None:
        pad = {"padx": 10, "pady": 6}

        main = ttk.Frame(self.root, padding=10)
        main.pack(fill=tk.BOTH, expand=True)

        # 1) 路径选择区
        path_frame = ttk.LabelFrame(main, text="1. 选择源与目标路径", padding=10)
        path_frame.pack(fill=tk.X, pady=(0, 8))
        path_frame.columnconfigure(1, weight=1)

        ttk.Label(path_frame, text="源路径：").grid(row=0, column=0, sticky=tk.W, pady=4)
        ttk.Entry(path_frame, textvariable=self.source_var).grid(
            row=0, column=1, sticky=tk.EW, padx=(4, 6), pady=4
        )
        src_btns = ttk.Frame(path_frame)
        src_btns.grid(row=0, column=2, sticky=tk.E)
        ttk.Button(src_btns, text="选文件夹", width=9, command=self._pick_source_dir).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        ttk.Button(src_btns, text="选压缩包", width=9, command=self._pick_source_file).pack(
            side=tk.LEFT
        )

        ttk.Label(path_frame, text="解压到：").grid(row=1, column=0, sticky=tk.W, pady=4)
        ttk.Entry(path_frame, textvariable=self.output_var).grid(
            row=1, column=1, sticky=tk.EW, padx=(4, 6), pady=4
        )
        out_btns = ttk.Frame(path_frame)
        out_btns.grid(row=1, column=2, sticky=tk.E)
        ttk.Button(out_btns, text="选择目录", width=9, command=self._pick_output_dir).pack(
            side=tk.LEFT, padx=(0, 4)
        )
        ttk.Button(out_btns, text="打开目录", width=9, command=self._open_output_dir).pack(
            side=tk.LEFT
        )

        # 2) 密码自动输入区
        pwd_frame = ttk.LabelFrame(
            main, text="2. 解压密码（每行一个，自动依次尝试；留空则仅解压无密码包）", padding=10
        )
        pwd_frame.pack(fill=tk.X, pady=(0, 8))

        pwd_top = ttk.Frame(pwd_frame)
        pwd_top.pack(fill=tk.X)

        self.pwd_text = tk.Text(pwd_top, height=4, wrap=tk.NONE, font=("Consolas", 10))
        self.pwd_text.pack(side=tk.LEFT, fill=tk.X, expand=True)
        pwd_scroll = ttk.Scrollbar(pwd_top, orient=tk.VERTICAL, command=self.pwd_text.yview)
        pwd_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.pwd_text.configure(yscrollcommand=pwd_scroll.set)

        pwd_bar = ttk.Frame(pwd_frame)
        pwd_bar.pack(fill=tk.X, pady=(6, 0))
        ttk.Checkbutton(
            pwd_bar,
            text="密码本不匹配时，自动从压缩包名/文件夹名提取（如 xxx[abc123].zip、密码：abc）",
            variable=self.guess_pwd_var,
        ).pack(side=tk.LEFT)
        ttk.Button(pwd_bar, text="清空", width=7, command=self._clear_passwords).pack(
            side=tk.RIGHT
        )
        ttk.Button(pwd_bar, text="从文件导入密码本", command=self._import_password_file).pack(
            side=tk.RIGHT, padx=(0, 6)
        )

        ttk.Checkbutton(
            pwd_frame,
            text="自动读取压缩包同目录下的 password.txt / 密码.txt（每行一个，或「文件名 密码」）",
            variable=self.sidecar_var,
        ).pack(anchor=tk.W, pady=(2, 0))

        # 3) 选项区
        opt_frame = ttk.LabelFrame(main, text="3. 解压选项", padding=10)
        opt_frame.pack(fill=tk.X, pady=(0, 8))

        ttk.Checkbutton(
            opt_frame, text="递归解压子压缩包（套娃自动展开）", variable=self.recursive_extract_var
        ).grid(row=0, column=0, sticky=tk.W, padx=(0, 16), pady=2)
        ttk.Checkbutton(
            opt_frame, text="扫描源文件夹的子目录", variable=self.recursive_scan_var
        ).grid(row=0, column=1, sticky=tk.W, padx=(0, 16), pady=2)
        ttk.Checkbutton(
            opt_frame, text="为每个压缩包建同名子文件夹", variable=self.create_subfolder_var
        ).grid(row=0, column=2, sticky=tk.W, pady=2)

        ttk.Checkbutton(
            opt_frame, text="解压后删除中间子压缩包", variable=self.delete_nested_var
        ).grid(row=1, column=0, sticky=tk.W, padx=(0, 16), pady=2)
        ttk.Checkbutton(
            opt_frame, text="同名文件直接覆盖", variable=self.overwrite_var
        ).grid(row=1, column=1, sticky=tk.W, padx=(0, 16), pady=2)
        ttk.Checkbutton(
            opt_frame, text="解压后删除原始源压缩包", variable=self.delete_source_var
        ).grid(row=1, column=2, sticky=tk.W, pady=2)

        ttk.Checkbutton(
            opt_frame,
            text="不保留任何文件夹（所有文件直接输出到目标目录）",
            variable=self.flatten_var,
        ).grid(row=2, column=0, columnspan=3, sticky=tk.W, pady=(4, 0))

        depth_row = ttk.Frame(opt_frame)
        depth_row.grid(row=3, column=0, columnspan=3, sticky=tk.W, pady=(6, 0))
        ttk.Checkbutton(
            depth_row,
            text="密码均不匹配时弹窗询问（输入的密码会自动用于后续压缩包）",
            variable=self.prompt_pwd_var,
        ).pack(side=tk.LEFT, padx=(0, 18))
        ttk.Label(depth_row, text="最大递归层数：").pack(side=tk.LEFT)
        ttk.Spinbox(
            depth_row, from_=1, to=50, width=5, textvariable=self.max_depth_var
        ).pack(side=tk.LEFT)
        self.engine_hint_label = ttk.Label(depth_row, text="", foreground="#555555")
        self.engine_hint_label.pack(side=tk.LEFT, padx=(18, 0))

        # 4) 操作按钮与进度条
        ctrl_frame = ttk.Frame(main)
        ctrl_frame.pack(fill=tk.X, pady=(0, 6))

        self.start_btn = ttk.Button(
            ctrl_frame, text="开始批量解压", width=16, command=self._start
        )
        self.start_btn.pack(side=tk.LEFT)
        self.stop_btn = ttk.Button(
            ctrl_frame, text="停止", width=10, command=self._stop, state=tk.DISABLED
        )
        self.stop_btn.pack(side=tk.LEFT, padx=(8, 0))
        ttk.Button(ctrl_frame, text="清空日志", width=10, command=self._clear_log).pack(
            side=tk.RIGHT
        )

        self.progress = ttk.Progressbar(main, mode="determinate")
        self.progress.pack(fill=tk.X, pady=(0, 4))

        ttk.Label(main, textvariable=self.status_var, anchor=tk.W).pack(
            fill=tk.X, pady=(0, 6)
        )

        # 5) 日志输出区
        log_frame = ttk.LabelFrame(main, text="运行日志", padding=6)
        log_frame.pack(fill=tk.BOTH, expand=True)

        self.log_text = tk.Text(
            log_frame,
            wrap=tk.WORD,
            state=tk.DISABLED,
            font=("Consolas", 9),
            background="#1e1e1e",
            foreground="#d4d4d4",
        )
        self.log_text.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        log_scroll = ttk.Scrollbar(log_frame, orient=tk.VERTICAL, command=self.log_text.yview)
        log_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.log_text.configure(yscrollcommand=log_scroll.set)

        self.log_text.tag_configure("info", foreground="#9cdcfe")
        self.log_text.tag_configure("start", foreground="#dcdcaa")
        self.log_text.tag_configure("try_pwd", foreground="#c586c0")
        self.log_text.tag_configure("success", foreground="#4ec9b0")
        self.log_text.tag_configure("error", foreground="#f48771")
        self.log_text.tag_configure("skip", foreground="#ce9178")
        self.log_text.tag_configure("done", foreground="#b5cea8")

        _ = pad

    def _update_engine_hint(self) -> None:
        exe = find_7z_executable()
        if exe:
            self.engine_hint_label.configure(text=f"已检测到 7-Zip（支持 zip/7z/rar/分卷/AES 等）")
        else:
            self.engine_hint_label.configure(
                text="未检测到 7-Zip（使用 Python 内置引擎，建议安装 7-Zip 以支持 rar/AES）"
            )

    def _pick_source_dir(self) -> None:
        chosen = filedialog.askdirectory(title="选择包含压缩包的文件夹")
        if chosen:
            self.source_var.set(chosen)
            if not self.output_var.get().strip():
                self.output_var.set(str(Path(chosen) / "extracted"))

    def _pick_source_file(self) -> None:
        chosen = filedialog.askopenfilename(
            title="选择压缩包文件",
            filetypes=[
                (
                    "压缩文件",
                    "*.zip *.7z *.rar *.tar *.gz *.tgz *.bz2 *.xz *.zst *.cab *.iso *.001",
                ),
                ("所有文件", "*.*"),
            ],
        )
        if chosen:
            self.source_var.set(chosen)
            if not self.output_var.get().strip():
                p = Path(chosen)
                self.output_var.set(str(p.parent / "extracted"))

    def _pick_output_dir(self) -> None:
        chosen = filedialog.askdirectory(title="选择解压文件存储目录")
        if chosen:
            self.output_var.set(chosen)

    def _open_output_dir(self) -> None:
        out = self.output_var.get().strip()
        if not out:
            messagebox.showinfo("提示", "请先选择解压目标目录。")
            return
        p = Path(out)
        if not p.exists():
            messagebox.showwarning("提示", f"目标目录尚不存在：\n{p}")
            return
        if sys.platform == "win32":
            os.startfile(str(p))  # type: ignore[attr-defined]

    def _import_password_file(self) -> None:
        chosen = filedialog.askopenfilename(
            title="选择密码本文本文件（每行一个密码）",
            filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")],
        )
        if not chosen:
            return
        try:
            content = Path(chosen).read_text(encoding="utf-8-sig")
        except OSError as exc:
            messagebox.showerror("读取失败", f"无法读取密码本：{exc}")
            return
        existing = self.pwd_text.get("1.0", tk.END).strip()
        if existing:
            self.pwd_text.insert(tk.END, "\n" + content.strip() + "\n")
        else:
            self.pwd_text.insert("1.0", content.strip() + "\n")

    def _clear_passwords(self) -> None:
        self.pwd_text.delete("1.0", tk.END)

    def _clear_log(self) -> None:
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def _append_log(self, tag: str, text: str) -> None:
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.insert(tk.END, text + "\n", tag)
        self.log_text.see(tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def _get_passwords(self) -> list[str]:
        raw = self.pwd_text.get("1.0", tk.END)
        return [line.rstrip("\r\n") for line in raw.splitlines() if line.rstrip("\r\n")]

    def _prompt_password_from_worker(self, archive_path: Path) -> Optional[str]:
        """在后台线程中请求主线程弹出密码输入框（经事件队列，避免跨线程操作 tk）。"""
        reply: "queue.Queue[Optional[str]]" = queue.Queue()
        self._event_queue.put(("__PROMPT__", archive_path, reply))
        return reply.get()

    def _handle_prompt(self, archive_path: Path, reply: "queue.Queue[Optional[str]]") -> None:
        """主线程：弹出密码输入框，并把结果回传给后台线程。"""
        try:
            pwd = simpledialog.askstring(
                "需要解压密码",
                f"密码本中的密码均不匹配以下压缩包，请输入密码\n（留空或取消则跳过）：\n\n{archive_path.name}",
                show="*",
                parent=self.root,
            )
        except tk.TclError:
            pwd = None
        if pwd:
            self.pwd_text.insert(tk.END, f"\n{pwd}")
            self._append_log("info", f"已手动输入密码并加入密码本：{archive_path.name}")
        reply.put(pwd or None)

    def _start(self) -> None:
        if self._running:
            return

        src_str = self.source_var.get().strip()
        out_str = self.output_var.get().strip()
        if not src_str:
            messagebox.showwarning("缺少源路径", "请先选择要解压的文件夹或压缩包。")
            return
        if not out_str:
            messagebox.showwarning("缺少目标目录", "请先选择解压文件的存储路径。")
            return

        src_path = Path(src_str)
        if not src_path.exists():
            messagebox.showerror("路径不存在", f"源路径不存在：\n{src_path}")
            return

        if self.delete_source_var.get():
            ok = messagebox.askyesno(
                "确认删除源压缩包",
                "已勾选“解压后删除原始源压缩包”，解压成功后将永久删除原始压缩包。\n是否继续？",
            )
            if not ok:
                return

        try:
            max_depth = max(0, int(self.max_depth_var.get()))
        except (ValueError, tk.TclError):
            max_depth = 10

        options = ExtractOptions(
            source_path=src_path,
            output_dir=Path(out_str),
            passwords=self._get_passwords(),
            recursive_scan_source=self.recursive_scan_var.get(),
            recursive_extract=self.recursive_extract_var.get(),
            max_depth=max_depth,
            create_subfolder=self.create_subfolder_var.get(),
            flatten=self.flatten_var.get(),
            delete_nested_archives=self.delete_nested_var.get(),
            delete_source_archives=self.delete_source_var.get(),
            overwrite=self.overwrite_var.get(),
            guess_password_from_name=self.guess_pwd_var.get(),
            read_sidecar_password_file=self.sidecar_var.get(),
        )

        self._running = True
        self._cancel_event = threading.Event()
        self.start_btn.configure(state=tk.DISABLED)
        self.stop_btn.configure(state=tk.NORMAL)
        self.progress.configure(value=0, maximum=100)
        self.status_var.set("正在扫描并解压...")
        self._append_log("info", "=" * 60)

        prompt_cb = self._prompt_password_from_worker if self.prompt_pwd_var.get() else None

        def _worker() -> None:
            engine = BatchUnzipEngine(
                options=options,
                on_event=lambda ev: self._event_queue.put(ev),
                password_prompt=prompt_cb,
                cancel_event=self._cancel_event,
            )
            summary = engine.run()
            self._event_queue.put(("__SUMMARY__", summary))

        self._worker = threading.Thread(target=_worker, daemon=True)
        self._worker.start()
        self.root.after(80, self._poll_events)

    def _stop(self) -> None:
        if self._cancel_event is not None:
            self._cancel_event.set()
            self.status_var.set("正在停止...")
            self.stop_btn.configure(state=tk.DISABLED)

    def _poll_events(self) -> None:
        finished = False
        try:
            while True:
                item = self._event_queue.get_nowait()
                if isinstance(item, tuple) and item[0] == "__SUMMARY__":
                    self._on_finished(item[1])  # type: ignore[arg-type]
                    finished = True
                    break
                if isinstance(item, tuple) and item[0] == "__PROMPT__":
                    self._handle_prompt(item[1], item[2])  # type: ignore[arg-type]
                    continue
                if isinstance(item, ProgressEvent):
                    self._handle_event(item)
        except queue.Empty:
            pass

        if not finished and self._running:
            self.root.after(80, self._poll_events)

    def _handle_event(self, ev: ProgressEvent) -> None:
        self._append_log(ev.kind, ev.message)
        total = ev.processed + ev.queued
        if total > 0:
            self.progress.configure(maximum=total, value=ev.processed)
            self.status_var.set(f"进度：{ev.processed} / {total}（队列剩余 {ev.queued}）")
        elif ev.kind == "done":
            self.progress.configure(maximum=100, value=100)
            self.status_var.set(ev.message)

    def _on_finished(self, summary: BatchSummary) -> None:
        self._running = False
        self.start_btn.configure(state=tk.NORMAL)
        self.stop_btn.configure(state=tk.DISABLED)
        if not summary.cancelled:
            self.progress.configure(maximum=max(1, summary.total), value=max(1, summary.total))
        self.status_var.set(
            f"{'已取消' if summary.cancelled else '完成'}：共 {summary.total} 个，成功 {summary.succeeded}，失败 {summary.failed}"
        )

    def _on_close(self) -> None:
        if self._running:
            if not messagebox.askyesno("确认退出", "当前正在解压中，确定要停止并退出吗？"):
                return
            if self._cancel_event is not None:
                self._cancel_event.set()
        self.root.destroy()


def run_gui(initial_source: Optional[str] = None) -> int:
    root = tk.Tk()
    try:
        ttk.Style().theme_use("vista")
    except tk.TclError:
        pass
    BatchUnzipApp(root, initial_source=initial_source)
    root.mainloop()
    return 0

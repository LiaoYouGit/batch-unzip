"""批量与递归解压核心引擎。"""

from __future__ import annotations

import threading
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional, Sequence

from .archive_utils import (
    dedupe_passwords,
    find_related_volume_files,
    is_archive_file,
    is_stream_archive,
    scan_archives,
    strip_archive_name,
)
from .backends import ExtractStatus, extract_archive_with_passwords, find_7z_executable
from .passwords import guess_passwords_from_name, read_sidecar_passwords


@dataclass
class ExtractOptions:
    """批量解压配置项。"""

    source_path: Path
    output_dir: Path
    passwords: list[str] = field(default_factory=list)
    recursive_scan_source: bool = True  # 源为文件夹时是否递归扫描子目录
    recursive_extract: bool = True  # 是否递归解压子压缩包
    max_depth: int = 10  # 最大递归层数
    create_subfolder: bool = True  # 每个压缩包是否创建同名子目录
    flatten: bool = False  # 不保留压缩包内的文件夹层级，只保留文件（平铺输出）
    delete_nested_archives: bool = False  # 解压成功后是否删除解出来的中间子压缩包
    delete_source_archives: bool = False  # 解压成功后是否删除原始源压缩包
    overwrite: bool = True  # 文件冲突时是否覆盖
    seven_zip_path: Optional[str] = None  # 自定义 7z.exe 路径（为空则自动检测）
    # 密码自动输入：密码本全部不匹配时，再从名称 / 同目录密码文件中提取候选
    guess_password_from_name: bool = True  # 从压缩包名及其所在文件夹名提取（如 xxx[abc123].zip、密码：abc）
    read_sidecar_password_file: bool = True  # 读取压缩包同目录下的 password.txt / 密码.txt


@dataclass
class ArchiveRecord:
    """单个压缩包的处理记录。"""

    archive_path: Path
    dest_dir: Path
    depth: int
    status: ExtractStatus
    used_password: Optional[str] = None
    backend: str = ""
    message: str = ""
    extracted_count: int = 0


@dataclass
class BatchSummary:
    """批量解压汇总结果。"""

    total: int = 0
    succeeded: int = 0
    failed: int = 0
    wrong_password: int = 0
    skipped: int = 0
    cancelled: bool = False
    records: list[ArchiveRecord] = field(default_factory=list)


@dataclass
class ProgressEvent:
    """引擎向 UI / CLI 推送的进度事件。"""

    kind: str  # "info" | "start" | "try_pwd" | "success" | "error" | "skip" | "done"
    message: str
    archive_path: Optional[Path] = None
    depth: int = 0
    processed: int = 0
    queued: int = 0


@dataclass
class _QueueItem:
    archive_path: Path
    dest_dir: Path
    depth: int
    is_nested: bool


class BatchUnzipEngine:
    """批量递归解压引擎。"""

    def __init__(
        self,
        options: ExtractOptions,
        on_event: Optional[Callable[[ProgressEvent], None]] = None,
        password_prompt: Optional[Callable[[Path], Optional[str]]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> None:
        self.options = options
        self.on_event = on_event
        self.password_prompt = password_prompt
        self.cancel_event = cancel_event or threading.Event()
        self._passwords: list[str] = dedupe_passwords(options.passwords)
        self._seven_zip = find_7z_executable(options.seven_zip_path)
        self._invalid_7z_path: Optional[str] = None
        if options.seven_zip_path and not self._seven_zip:
            self._invalid_7z_path = options.seven_zip_path

    @property
    def seven_zip_path(self) -> Optional[str]:
        return self._seven_zip

    def _emit(
        self,
        kind: str,
        message: str,
        archive_path: Optional[Path] = None,
        depth: int = 0,
        processed: int = 0,
        queued: int = 0,
    ) -> None:
        if self.on_event is not None:
            self.on_event(
                ProgressEvent(
                    kind=kind,
                    message=message,
                    archive_path=archive_path,
                    depth=depth,
                    processed=processed,
                    queued=queued,
                )
            )

    def _promote_password(self, pwd: str) -> None:
        """将刚命中的密码提升到首位，加速后续同密码压缩包的解压。"""
        if not pwd:
            return
        if pwd in self._passwords:
            self._passwords.remove(pwd)
        self._passwords.insert(0, pwd)

    def _candidates_for(self, archive: Path) -> list[str]:
        """得到某个压缩包的密码尝试序列：密码本（上次命中的优先）+ 自动提取的候选。"""
        extra: list[str] = []
        if self.options.guess_password_from_name:
            # 压缩包自身名称优先，其次是其所在文件夹的名称
            extra.extend(guess_passwords_from_name(archive))
            if archive.parent != archive:
                extra.extend(guess_passwords_from_name(archive.parent))
        if self.options.read_sidecar_password_file:
            extra.extend(read_sidecar_passwords(archive))
        return dedupe_passwords(list(self._passwords) + extra)

    def _compute_initial_dest(self, archive: Path, source: Path, output_dir: Path) -> Path:
        """计算顶层压缩包的输出目录。"""
        # 扁平化模式：不保留源目录相对路径、不建同名子目录，所有文件直接落到 output_dir 根目录
        if self.options.flatten:
            return output_dir

        if source.is_dir():
            base = output_dir / archive.parent.relative_to(source)
        else:
            base = output_dir

        # 单文件流式压缩（data.csv.gz -> data.csv）直接落在同级目录，不套子目录
        if self.options.create_subfolder and not is_stream_archive(archive):
            return base / strip_archive_name(archive)
        return base

    def _compute_nested_dest(self, archive: Path) -> Path:
        """计算嵌套子压缩包的输出目录（就在子压缩包所在位置展开）。"""
        if self.options.flatten:
            return archive.parent
        if self.options.create_subfolder and not is_stream_archive(archive):
            return archive.parent / strip_archive_name(archive)
        return archive.parent

    def _delete_archive_files(self, archive: Path) -> None:
        for p in find_related_volume_files(archive):
            try:
                if p.exists():
                    p.unlink()
            except OSError:
                pass

    def run(self) -> BatchSummary:
        """执行批量与递归解压，返回汇总结果。"""
        summary = BatchSummary()
        source = self.options.source_path.resolve()
        output_dir = self.options.output_dir.resolve()

        if not source.exists():
            self._emit("error", f"源路径不存在：{source}")
            return summary

        if source.is_file() and not is_archive_file(source):
            self._emit("error", f"所选文件不是支持的压缩包格式：{source.name}")
            return summary

        output_dir.mkdir(parents=True, exist_ok=True)

        if self._seven_zip:
            self._emit("info", f"解压引擎：7-Zip ({self._seven_zip})")
        else:
            if self._invalid_7z_path:
                self._emit("error", f"指定的 7z 路径不存在：{self._invalid_7z_path}，已改用 Python 内置引擎")
            self._emit("info", "未检测到 7-Zip，将使用 Python 内置引擎（仅支持 zip/tar/gz/7z）")

        # 输出目录若位于源目录内部，扫描时必须排除，否则会把上次解出的子压缩包再次当作顶层任务
        exclude: list[Path] = []
        try:
            output_dir.relative_to(source)
            exclude.append(output_dir)
        except ValueError:
            pass

        initial_archives = scan_archives(
            source, recursive=self.options.recursive_scan_source, exclude_dirs=exclude
        )
        if not initial_archives:
            self._emit("info", "未在选定路径下发现可解压的压缩包。")
            self._emit("done", "完成（共 0 个压缩包）", processed=0, queued=0)
            return summary

        queue: deque[_QueueItem] = deque()
        seen_paths: set[str] = set()

        for arc in initial_archives:
            key = str(arc.resolve()).lower()
            if key in seen_paths:
                continue
            seen_paths.add(key)
            dest = self._compute_initial_dest(arc, source, output_dir)
            queue.append(_QueueItem(archive_path=arc, dest_dir=dest, depth=0, is_nested=False))

        self._emit(
            "info",
            f"共发现 {len(queue)} 个初始压缩包，开始解压...",
            processed=0,
            queued=len(queue),
        )

        processed = 0

        while queue:
            if self.cancel_event.is_set():
                summary.cancelled = True
                self._emit("info", "任务已取消。", processed=processed, queued=len(queue))
                break

            item = queue.popleft()
            depth_tag = f"[第 {item.depth + 1} 层] " if item.depth > 0 else ""

            if item.depth > self.options.max_depth:
                summary.skipped += 1
                self._emit(
                    "skip",
                    f"{depth_tag}已达到最大递归深度 ({self.options.max_depth})，跳过：{item.archive_path.name}",
                    archive_path=item.archive_path,
                    depth=item.depth,
                    processed=processed,
                    queued=len(queue),
                )
                continue

            self._emit(
                "start",
                f"{depth_tag}正在解压：{item.archive_path.name} -> {item.dest_dir}",
                archive_path=item.archive_path,
                depth=item.depth,
                processed=processed,
                queued=len(queue),
            )

            candidates = self._candidates_for(item.archive_path)

            def _on_try(idx: int, total: int) -> None:
                self._emit(
                    "try_pwd",
                    f"{depth_tag}自动尝试密码 ({idx}/{total})：{item.archive_path.name}",
                    archive_path=item.archive_path,
                    depth=item.depth,
                    processed=processed,
                    queued=len(queue),
                )

            result = extract_archive_with_passwords(
                archive_path=item.archive_path,
                dest_dir=item.dest_dir,
                passwords=candidates,
                seven_zip_path=self._seven_zip,
                overwrite=self.options.overwrite,
                flatten=self.options.flatten,
                cancel_event=self.cancel_event,
                on_try_password=_on_try,
            )

            # 若密码本全部失败，且配置了交互式密码回调，则询问用户新密码并立即重试
            tried_prompts: set[str] = set()
            while (
                result.status == ExtractStatus.WRONG_PASSWORD
                and self.password_prompt is not None
                and not self.cancel_event.is_set()
                and len(tried_prompts) < 10
            ):
                new_pwd = self.password_prompt(item.archive_path)
                if not new_pwd or new_pwd in tried_prompts:
                    break
                tried_prompts.add(new_pwd)
                self._promote_password(new_pwd)
                result = extract_archive_with_passwords(
                    archive_path=item.archive_path,
                    dest_dir=item.dest_dir,
                    passwords=[new_pwd],
                    seven_zip_path=self._seven_zip,
                    overwrite=self.options.overwrite,
                    flatten=self.options.flatten,
                    cancel_event=self.cancel_event,
                )

            processed += 1
            summary.total += 1

            record = ArchiveRecord(
                archive_path=item.archive_path,
                dest_dir=item.dest_dir,
                depth=item.depth,
                status=result.status,
                used_password=result.used_password,
                backend=result.backend,
                message=result.message,
                extracted_count=len(result.extracted_files),
            )
            summary.records.append(record)

            if result.status == ExtractStatus.CANCELLED:
                summary.cancelled = True
                self._emit("info", "任务已取消。", processed=processed, queued=len(queue))
                break

            if result.status == ExtractStatus.OK:
                summary.succeeded += 1
                if result.used_password:
                    self._promote_password(result.used_password)
                    pwd_note = "（已自动匹配密码）"
                else:
                    pwd_note = ""

                self._emit(
                    "success",
                    f"{depth_tag}解压成功：{item.archive_path.name}（{len(result.extracted_files)} 个文件）{pwd_note}",
                    archive_path=item.archive_path,
                    depth=item.depth,
                    processed=processed,
                    queued=len(queue),
                )

                # 查找本次新解压出的嵌套子压缩包，加入递归队列
                if self.options.recursive_extract:
                    nested_added = 0
                    for extracted_file in sorted(result.extracted_files, key=lambda p: str(p).lower()):
                        if not is_archive_file(extracted_file):
                            continue
                        child_key = str(extracted_file.resolve()).lower()
                        if child_key in seen_paths:
                            continue
                        seen_paths.add(child_key)
                        queue.append(
                            _QueueItem(
                                archive_path=extracted_file,
                                dest_dir=self._compute_nested_dest(extracted_file),
                                depth=item.depth + 1,
                                is_nested=True,
                            )
                        )
                        nested_added += 1

                    if nested_added > 0:
                        self._emit(
                            "info",
                            f"{depth_tag}在 {item.archive_path.name} 中发现 {nested_added} 个子压缩包，已加入递归队列",
                            archive_path=item.archive_path,
                            depth=item.depth + 1,
                            processed=processed,
                            queued=len(queue),
                        )

                # 按需清理已解压的压缩包
                if item.is_nested and self.options.delete_nested_archives:
                    self._delete_archive_files(item.archive_path)
                elif (not item.is_nested) and self.options.delete_source_archives:
                    self._delete_archive_files(item.archive_path)

            elif result.status == ExtractStatus.WRONG_PASSWORD:
                summary.failed += 1
                summary.wrong_password += 1
                self._emit(
                    "error",
                    f"{depth_tag}密码不匹配：{item.archive_path.name}（{result.message}）",
                    archive_path=item.archive_path,
                    depth=item.depth,
                    processed=processed,
                    queued=len(queue),
                )
            else:
                summary.failed += 1
                self._emit(
                    "error",
                    f"{depth_tag}解压失败：{item.archive_path.name}（{result.message}）",
                    archive_path=item.archive_path,
                    depth=item.depth,
                    processed=processed,
                    queued=len(queue),
                )

        status_text = "已取消" if summary.cancelled else "全部完成"
        self._emit(
            "done",
            f"{status_text}：共处理 {summary.total} 个，成功 {summary.succeeded} 个，失败 {summary.failed} 个（密码错误 {summary.wrong_password} 个）",
            processed=processed,
            queued=0,
        )
        return summary

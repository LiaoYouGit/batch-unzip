"""解压后端：优先使用 7-Zip（支持 zip/7z/rar/分卷/AES 加密等全格式），
并结合 Python 标准库（tarfile/zipfile）与可选 py7zr 作为补充与回退。
"""

from __future__ import annotations

import os
import bz2
import gzip
import lzma
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import zipfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable, Optional, Sequence

from .archive_utils import get_archive_ext, is_safe_member_path, is_tar_family, strip_archive_name

# Windows 下隐藏子进程黑框
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# 7z 常见安装路径
_COMMON_7Z_PATHS: tuple[str, ...] = (
    r"C:\Program Files\7-Zip\7z.exe",
    r"C:\Program Files (x86)\7-Zip\7z.exe",
    r"C:\Program Files\7-Zip-Zstandard\7z.exe",
    r"D:\Program Files\7-Zip\7z.exe",
)

class ExtractStatus(Enum):
    OK = "ok"
    WRONG_PASSWORD = "wrong_password"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass
class ExtractResult:
    status: ExtractStatus
    used_password: Optional[str] = None
    backend: str = ""
    message: str = ""
    extracted_files: list[Path] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.extracted_files is None:
            self.extracted_files = []


def find_7z_executable(custom_path: Optional[str] = None) -> Optional[str]:
    """查找可用的 7z 可执行文件路径。

    custom_path 为 None：自动检测；为字符串：只使用该路径（空字符串或不存在则视为不使用 7z）。
    """
    if custom_path is not None:
        p = Path(custom_path)
        return str(p) if p.is_file() else None

    for name in ("7z", "7za", "7zr"):
        found = shutil.which(name)
        if found:
            return found

    if sys.platform == "win32":
        for candidate in _COMMON_7Z_PATHS:
            if os.path.isfile(candidate):
                return candidate

    return None


def _summarize_output(text: str) -> str:
    """从 7z 输出中提取最后几行有意义的错误信息。"""
    err_lines = [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("7-Zip")
    ]
    return " | ".join(err_lines[-4:]) if err_lines else ""


def _run_7z_once(
    seven_zip: str,
    archive_path: Path,
    stage_dir: Path,
    password: str,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[ExtractStatus, str]:
    """调用一次 7z.exe 解压到 stage_dir。"""
    cmd = [
        seven_zip,
        "x",
        "-y",
        "-sccUTF-8",
        f"-p{password}",
        f"-o{stage_dir}",
        "--",
        str(archive_path),
    ]

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=_CREATE_NO_WINDOW,
        )
    except OSError as exc:
        return ExtractStatus.FAILED, f"无法启动 7z: {exc}"

    cancelled = False
    while True:
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            break

        try:
            stdout_bytes, stderr_bytes = proc.communicate(timeout=0.15)
            break
        except subprocess.TimeoutExpired:
            continue

    if cancelled:
        for stream in (proc.stdout, proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except Exception:
                pass
        return ExtractStatus.CANCELLED, "用户已取消"

    combined = (stdout_bytes + b"\n" + stderr_bytes).decode("utf-8", errors="replace")
    low = combined.lower()
    rc = proc.returncode

    if rc in (0, 1):
        # 0 = 成功；1 = 仅有非致命警告（例如归档尾部有冗余数据），文件已解出
        if "wrong password" in low or "cannot open encrypted archive" in low:
            return ExtractStatus.WRONG_PASSWORD, "密码错误"
        return ExtractStatus.OK, ""

    if "wrong password" in low or "cannot open encrypted archive" in low:
        return ExtractStatus.WRONG_PASSWORD, "密码错误"

    if "crc failed" in low or "data error" in low:
        if password:
            return ExtractStatus.WRONG_PASSWORD, "密码错误（校验失败）"
        return ExtractStatus.FAILED, "数据校验失败（文件可能已损坏）"

    summary = _summarize_output(combined)
    if "can't open as archive" in low:
        summary = "无法识别为压缩包（文件损坏或格式不支持）"
    elif not summary:
        summary = f"7z 退出码 {rc}"
    return ExtractStatus.FAILED, summary


def _extract_tar_python(
    archive_path: Path,
    stage_dir: Path,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[ExtractStatus, str]:
    """用 Python 标准库 tarfile 一步解压 tar / tar.gz / tar.bz2 / tar.xz。"""
    try:
        with tarfile.open(archive_path, "r:*") as tf:
            members = tf.getmembers()
            for member in members:
                if cancel_event is not None and cancel_event.is_set():
                    return ExtractStatus.CANCELLED, "用户已取消"
                if member.issym() or member.islnk():
                    # 跳过符号链接/硬链接，防止跳出目标目录
                    continue
                if not is_safe_member_path(stage_dir, member.name):
                    return ExtractStatus.FAILED, f"检测到不安全路径（Zip Slip）: {member.name}"
                if sys.version_info >= (3, 12):
                    tf.extract(member, path=stage_dir, set_attrs=False, filter="data")
                else:
                    tf.extract(member, path=stage_dir, set_attrs=False)
        return ExtractStatus.OK, ""
    except (tarfile.TarError, OSError) as exc:
        return ExtractStatus.FAILED, f"tarfile 解压失败: {exc}"


def _extract_zip_python(
    archive_path: Path,
    stage_dir: Path,
    password: str,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[ExtractStatus, str]:
    """用 Python 标准库 zipfile 解压（回退方案）。

    若安装了可选依赖 pyzipper，则自动改用它以支持 AES 加密的 zip。
    """
    try:
        import pyzipper as zip_mod  # type: ignore

        backend_tag = "pyzipper"
    except ImportError:
        import zipfile as zip_mod  # type: ignore

        backend_tag = "zipfile"

    pwd_bytes = password.encode("utf-8") if password else None
    try:
        with zip_mod.ZipFile(archive_path, "r") as zf:  # type: ignore[attr-defined]
            for info in zf.infolist():  # type: ignore[attr-defined]
                if cancel_event is not None and cancel_event.is_set():
                    return ExtractStatus.CANCELLED, "用户已取消"
                if not is_safe_member_path(stage_dir, info.filename):
                    return ExtractStatus.FAILED, f"检测到不安全路径（Zip Slip）: {info.filename}"
                zf.extract(info, path=stage_dir, pwd=pwd_bytes)  # type: ignore[attr-defined]
        return ExtractStatus.OK, ""
    except RuntimeError as exc:
        msg = str(exc).lower()
        if "password" in msg or "encrypted" in msg:
            return ExtractStatus.WRONG_PASSWORD, "密码错误"
        if "compression method" in msg or "compress_type" in msg:
            return ExtractStatus.FAILED, "不支持的压缩/加密方式（如 AES），请安装 7-Zip"
        return ExtractStatus.FAILED, f"{backend_tag} 解压失败: {exc}"
    except zipfile.BadZipFile as exc:
        msg = str(exc).lower()
        if "password" in msg:
            return ExtractStatus.WRONG_PASSWORD, "密码错误"
        return ExtractStatus.FAILED, f"{backend_tag} 解压失败: {exc}"
    except (NotImplementedError, EOFError, OSError) as exc:
        msg = str(exc).lower()
        if "password" in msg:
            return ExtractStatus.WRONG_PASSWORD, "密码错误"
        if "compression" in msg or "encrypt" in msg:
            return ExtractStatus.FAILED, "不支持的压缩/加密方式（如 AES），请安装 7-Zip"
        return ExtractStatus.FAILED, f"{backend_tag} 解压失败: {exc}"


def _extract_7z_python(
    archive_path: Path,
    stage_dir: Path,
    password: str,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[ExtractStatus, str]:
    """可选使用 py7zr 解压 .7z（当系统未安装 7z.exe 时的回退）。"""
    try:
        import py7zr  # type: ignore
    except ImportError:
        return ExtractStatus.FAILED, "未找到 7z.exe 且未安装 py7zr（pip install py7zr）"

    if cancel_event is not None and cancel_event.is_set():
        return ExtractStatus.CANCELLED, "用户已取消"

    try:
        with py7zr.SevenZipFile(archive_path, mode="r", password=password or None) as sz:
            for name in sz.getnames():
                if not is_safe_member_path(stage_dir, name):
                    return ExtractStatus.FAILED, f"检测到不安全路径（Zip Slip）: {name}"
            sz.extractall(path=stage_dir)
        return ExtractStatus.OK, ""
    except Exception as exc:  # py7zr 的异常体系不稳定，统一按名称/消息归类
        exc_name = type(exc).__name__
        msg = str(exc).lower()
        if exc_name == "PasswordRequired" or "password is required" in msg:
            return ExtractStatus.WRONG_PASSWORD, "密码错误"
        if exc_name in ("Bad7zFile", "ArchiveError") or "invalid block data" in msg:
            if password:
                return ExtractStatus.WRONG_PASSWORD, "密码错误"
            return ExtractStatus.FAILED, "文件损坏或不是有效的 7z 压缩包"
        return ExtractStatus.FAILED, f"py7zr 解压失败: {exc}"


def _extract_stream_python(
    archive_path: Path,
    stage_dir: Path,
    cancel_event: Optional[threading.Event] = None,
) -> tuple[ExtractStatus, str]:
    """用 Python 标准库解压单文件流式压缩（.gz / .bz2 / .xz / .lzma），产出去掉扩展名的文件。"""
    ext = get_archive_ext(archive_path)
    if ext == ".gz":
        opener = gzip.open
    elif ext == ".bz2":
        opener = bz2.open
    elif ext in (".xz", ".lzma"):
        opener = lzma.open
    else:
        return ExtractStatus.FAILED, "未检测到 7-Zip，Python 引擎不支持该格式（如 .zst）"

    target = stage_dir / strip_archive_name(archive_path)
    if not target.name or target.name.startswith("."):
        target = stage_dir / (archive_path.name + ".out")
    try:
        with opener(archive_path, "rb") as src, open(target, "wb") as dst:  # type: ignore[operator]
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    return ExtractStatus.CANCELLED, "用户已取消"
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                dst.write(chunk)
        return ExtractStatus.OK, ""
    except (OSError, EOFError, lzma.LZMAError) as exc:
        return ExtractStatus.FAILED, f"解压失败（文件可能已损坏）: {exc}"


def _move_stage_to_dest(
    stage_dir: Path,
    dest_dir: Path,
    overwrite: bool = True,
    flatten: bool = False,
) -> list[Path]:
    """将临时目录中的所有文件移动到 dest_dir，返回最终落盘的文件路径列表。

    flatten=True 时忽略压缩包内的子目录层级，所有文件直接平铺到 dest_dir。
    """
    dest_dir.mkdir(parents=True, exist_ok=True)
    moved_files: list[Path] = []

    def _ensure_dir(path: Path) -> None:
        try:
            path.mkdir(parents=True, exist_ok=True)
        except (FileExistsError, NotADirectoryError):
            if not overwrite:
                raise
            # 目标位置被同名文件占用：覆盖模式下移除该文件
            if path.is_file() or path.is_symlink():
                path.unlink()
            path.mkdir(parents=True, exist_ok=True)

    for root, dirs, files in os.walk(stage_dir):
        if flatten:
            target_root = dest_dir
        else:
            rel_root = Path(root).relative_to(stage_dir)
            target_root = dest_dir / rel_root
            _ensure_dir(target_root)
            for dname in dirs:
                _ensure_dir(target_root / dname)

        for fname in files:
            src_file = Path(root) / fname
            dst_file = target_root / fname
            if dst_file.exists():
                if overwrite:
                    if dst_file.is_dir():
                        shutil.rmtree(dst_file)
                    else:
                        dst_file.unlink()
                else:
                    dst_file = _unique_path(dst_file)
            shutil.move(str(src_file), str(dst_file))
            moved_files.append(dst_file)

    return moved_files


def _unique_path(path: Path) -> Path:
    """当不覆盖且目标文件已存在时，生成不冲突的文件名。"""
    stem = path.stem
    suffix = path.suffix
    parent = path.parent
    idx = 1
    while True:
        candidate = parent / f"{stem} ({idx}){suffix}"
        if not candidate.exists():
            return candidate
        idx += 1


def extract_archive_with_passwords(
    archive_path: Path,
    dest_dir: Path,
    passwords: Sequence[str],
    seven_zip_path: Optional[str] = None,
    overwrite: bool = True,
    flatten: bool = False,
    cancel_event: Optional[threading.Event] = None,
    on_try_password: Optional[Callable[[int, int], None]] = None,
) -> ExtractResult:
    """使用自动密码尝试解压单个压缩包到 dest_dir。

    策略：
    1. tar 家族直接用 Python tarfile 一步解压（无密码，避免 7z 残留中间 .tar）。
    2. 其余格式优先使用 7z.exe；若未安装 7z.exe，则对 .zip/.7z 回退到 Python 库。
    3. 先尝试空密码（无加密）；若提示需要密码或密码错误，则依次自动尝试 passwords。
    4. 每次尝试都在独立的临时目录中进行，成功后再移入 dest_dir，确保失败不留垃圾。
    """
    existed_before = dest_dir.exists()
    dest_dir.mkdir(parents=True, exist_ok=True)

    def _cleanup_empty_dest() -> None:
        if not existed_before:
            try:
                if dest_dir.exists() and not any(dest_dir.iterdir()):
                    dest_dir.rmdir()
            except OSError:
                pass

    # 1) tar 家族优先一步解压
    if is_tar_family(archive_path):
        stage = Path(tempfile.mkdtemp(prefix=".bz_stage_", dir=str(dest_dir)))
        try:
            status, msg = _extract_tar_python(archive_path, stage, cancel_event)
            if status == ExtractStatus.OK:
                files = _move_stage_to_dest(stage, dest_dir, overwrite=overwrite, flatten=flatten)
                return ExtractResult(
                    status=ExtractStatus.OK,
                    used_password=None,
                    backend="tarfile",
                    extracted_files=files,
                )
            if status == ExtractStatus.CANCELLED:
                return ExtractResult(status=ExtractStatus.CANCELLED, backend="tarfile", message=msg)
            # tarfile 失败时，如果有 7z 则继续往下走 7z 尝试
            if not seven_zip_path:
                return ExtractResult(status=status, backend="tarfile", message=msg)
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    # 2) 选择后端
    ext = get_archive_ext(archive_path)
    if seven_zip_path:
        backend_name = "7z"
    elif ext == ".zip":
        backend_name = "zipfile"
    elif ext == ".7z":
        backend_name = "py7zr"
    elif ext in (".gz", ".bz2", ".xz", ".lzma"):
        backend_name = "stream"
    else:
        return ExtractResult(
            status=ExtractStatus.FAILED,
            backend="none",
            message=f"未检测到 7-Zip，无法解压 {ext or archive_path.name} 格式，请安装 7-Zip",
        )

    # 构造尝试序列：空密码 + 用户提供的密码列表
    attempts: list[str] = [""] + [p for p in passwords if p]
    total_pwds = len(attempts) - 1

    last_status = ExtractStatus.FAILED
    last_msg = ""

    for idx, pwd in enumerate(attempts):
        if cancel_event is not None and cancel_event.is_set():
            return ExtractResult(status=ExtractStatus.CANCELLED, backend=backend_name, message="用户已取消")

        if idx > 0 and on_try_password is not None:
            on_try_password(idx, total_pwds)

        stage = Path(tempfile.mkdtemp(prefix=".bz_stage_", dir=str(dest_dir)))
        try:
            if backend_name == "7z":
                status, msg = _run_7z_once(seven_zip_path, archive_path, stage, pwd, cancel_event)  # type: ignore[arg-type]
            elif backend_name == "zipfile":
                status, msg = _extract_zip_python(archive_path, stage, pwd, cancel_event)
            elif backend_name == "stream":
                status, msg = _extract_stream_python(archive_path, stage, cancel_event)
            else:
                status, msg = _extract_7z_python(archive_path, stage, pwd, cancel_event)

            if status == ExtractStatus.OK:
                files = _move_stage_to_dest(stage, dest_dir, overwrite=overwrite, flatten=flatten)
                return ExtractResult(
                    status=ExtractStatus.OK,
                    used_password=pwd if pwd else None,
                    backend=backend_name,
                    extracted_files=files,
                )

            if status == ExtractStatus.CANCELLED:
                return ExtractResult(status=ExtractStatus.CANCELLED, backend=backend_name, message=msg)

            last_status = status
            last_msg = msg

            # 非密码错误（例如损坏、格式不支持、Zip Slip）直接终止，无需继续试密码
            if status != ExtractStatus.WRONG_PASSWORD:
                break
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    if last_status == ExtractStatus.WRONG_PASSWORD:
        if total_pwds == 0:
            last_msg = "压缩包已加密，但未提供解压密码"
        else:
            last_msg = f"已自动尝试 {total_pwds} 个密码，均不匹配"

    _cleanup_empty_dest()
    return ExtractResult(
        status=last_status,
        backend=backend_name,
        message=last_msg,
    )

"""压缩包识别、分卷过滤、目标目录计算与路径安全工具。"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Iterable

# 复合扩展名（优先匹配，全部小写）
COMPOUND_ARCHIVE_EXTS: tuple[str, ...] = (
    ".tar.gz",
    ".tar.bz2",
    ".tar.xz",
    ".tar.zst",
    ".tar.lzma",
    ".tar.lz",
)

# 单扩展名压缩格式（全部小写）
SINGLE_ARCHIVE_EXTS: frozenset[str] = frozenset(
    {
        ".zip",
        ".7z",
        ".rar",
        ".tar",
        ".tgz",
        ".tbz2",
        ".tbz",
        ".txz",
        ".tzst",
        ".gz",
        ".bz2",
        ".xz",
        ".lzma",
        ".zst",
        ".cab",
        ".iso",
        ".arj",
        ".lzh",
        ".cpio",
    }
)

# tar 家族（无密码，可直接用 Python tarfile 一步解开，避免 7z 残留中间 .tar）
TAR_FAMILY_EXTS: frozenset[str] = frozenset(
    {
        ".tar",
        ".tar.gz",
        ".tgz",
        ".tar.bz2",
        ".tbz2",
        ".tbz",
        ".tar.xz",
        ".txz",
    }
)

# 分卷正则：
# 1) xxx.part1.rar / xxx.part01.rar / xxx.part001.rar（首卷是数字 == 1）
_RE_PART_RAR = re.compile(r"^(.+)\.part(\d+)\.rar$", re.IGNORECASE)
# 2) xxx.7z.001 / xxx.zip.001 / xxx.rar.001（首卷是 001）
_RE_SPLIT_NUM = re.compile(r"^(.+\.(?:7z|zip|rar|tar|gz|bz2|xz))\.(\d{3})$", re.IGNORECASE)
# 3) xxx.z01 / xxx.z02（zip 分卷的后续卷，主卷是 .zip）
_RE_ZIP_NEXT = re.compile(r"^(.+)\.z(\d{2,3})$", re.IGNORECASE)
# 4) xxx.r00 / xxx.r01（旧式 rar 分卷的后续卷，主卷是 .rar）
_RE_RAR_NEXT = re.compile(r"^(.+)\.r(\d{2,3})$", re.IGNORECASE)


def get_archive_ext(path: Path) -> str:
    """返回识别到的压缩包扩展名（小写），不是压缩包则返回空字符串。"""
    name_lower = path.name.lower()

    # 排除分卷的后续卷（只从首卷/主卷解压）
    if _RE_ZIP_NEXT.match(name_lower) or _RE_RAR_NEXT.match(name_lower):
        return ""

    m_split = _RE_SPLIT_NUM.match(name_lower)
    if m_split:
        vol_num = int(m_split.group(2))
        return f".{m_split.group(2)}" if vol_num == 1 else ""

    m_part = _RE_PART_RAR.match(name_lower)
    if m_part:
        vol_num = int(m_part.group(2))
        return ".rar" if vol_num == 1 else ""

    for ext in COMPOUND_ARCHIVE_EXTS:
        if name_lower.endswith(ext) and len(name_lower) > len(ext):
            return ext

    suffix = path.suffix.lower()
    if suffix in SINGLE_ARCHIVE_EXTS:
        return suffix

    return ""


def is_archive_file(path: Path) -> bool:
    """判断路径是否为可解压的压缩包文件（自动跳过分卷后续卷）。"""
    if not path.is_file():
        return False
    return bool(get_archive_ext(path))


def is_tar_family(path: Path) -> bool:
    """判断是否为 Python tarfile 可一步解压的 tar 家族压缩包。"""
    return get_archive_ext(path) in TAR_FAMILY_EXTS


# 单文件流式压缩（解压后是“去掉扩展名的单个文件”，不应套子目录）
STREAM_EXTS: frozenset[str] = frozenset({".gz", ".bz2", ".xz", ".zst", ".lzma", ".lz"})


def is_stream_archive(path: Path) -> bool:
    """判断是否为单文件流式压缩包（如 data.csv.gz、log.xz）。"""
    return get_archive_ext(path) in STREAM_EXTS


def strip_archive_name(path: Path) -> str:
    """去掉压缩包扩展名（含 .tar.gz / .part01.rar / .7z.001），返回用作子目录名的基名。"""
    name = path.name

    m_part = _RE_PART_RAR.match(name)
    if m_part:
        return m_part.group(1)

    m_split = _RE_SPLIT_NUM.match(name)
    if m_split:
        base_with_ext = m_split.group(1)
        return Path(base_with_ext).stem

    name_lower = name.lower()
    for ext in COMPOUND_ARCHIVE_EXTS:
        if name_lower.endswith(ext):
            return name[: -len(ext)]

    return path.stem or name


def find_related_volume_files(archive_path: Path) -> list[Path]:
    """查找与首卷同目录的关联分卷文件（用于删除源压缩包时一并清理）。"""
    parent = archive_path.parent
    name = archive_path.name
    result = [archive_path]

    m_part = _RE_PART_RAR.match(name)
    if m_part:
        prefix = m_part.group(1).lower()
        for p in parent.iterdir():
            if p == archive_path or not p.is_file():
                continue
            m = _RE_PART_RAR.match(p.name)
            if m and m.group(1).lower() == prefix:
                result.append(p)
        return result

    m_split = _RE_SPLIT_NUM.match(name)
    if m_split:
        prefix = m_split.group(1).lower()
        for p in parent.iterdir():
            if p == archive_path or not p.is_file():
                continue
            m = _RE_SPLIT_NUM.match(p.name)
            if m and m.group(1).lower() == prefix:
                result.append(p)
        return result

    if archive_path.suffix.lower() == ".zip":
        stem_lower = archive_path.stem.lower()
        for p in parent.iterdir():
            if p == archive_path or not p.is_file():
                continue
            m = _RE_ZIP_NEXT.match(p.name)
            if m and m.group(1).lower() == stem_lower:
                result.append(p)
        return result

    if archive_path.suffix.lower() == ".rar":
        stem_lower = archive_path.stem.lower()
        for p in parent.iterdir():
            if p == archive_path or not p.is_file():
                continue
            m = _RE_RAR_NEXT.match(p.name)
            if m and m.group(1).lower() == stem_lower:
                result.append(p)
        return result

    return result


def is_safe_member_path(dest_dir: Path, member_name: str) -> bool:
    """检查压缩包成员路径是否安全，防止 Zip Slip（路径穿越到目标目录之外）。"""
    if not member_name:
        return False
    # 拒绝绝对路径或盘符路径
    norm = member_name.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return False
    dest_resolved = dest_dir.resolve()
    target = (dest_resolved / norm).resolve()
    try:
        target.relative_to(dest_resolved)
        return True
    except ValueError:
        return False


def scan_archives(
    root: Path, recursive: bool = True, exclude_dirs: Iterable[Path] = ()
) -> list[Path]:
    """扫描文件或目录中的压缩包，返回按路径排序的列表。

    exclude_dirs：扫描时跳过的目录（例如位于源目录内部的输出目录）。
    """
    if root.is_file():
        return [root] if is_archive_file(root) else []
    if not root.is_dir():
        return []

    excluded = {str(Path(d).resolve()).lower() for d in exclude_dirs}

    def _walk_error(exc: OSError) -> None:
        return

    found: list[Path] = []
    if recursive:
        for dirpath, dirnames, filenames in os.walk(root, onerror=_walk_error, followlinks=False):
            # 跳过排除目录与符号链接目录，避免循环
            dirnames[:] = [
                dname
                for dname in dirnames
                if not (Path(dirpath) / dname).is_symlink()
                and str((Path(dirpath) / dname).resolve()).lower() not in excluded
            ]
            base = Path(dirpath)
            for fname in filenames:
                p = base / fname
                if is_archive_file(p):
                    found.append(p)
    else:
        for p in root.iterdir():
            if is_archive_file(p):
                found.append(p)

    found.sort(key=lambda p: str(p).lower())
    return found


def dedupe_passwords(passwords: Iterable[str]) -> list[str]:
    """去重密码列表并保持顺序，去除纯换行但保留密码前后的有效空格。"""
    seen: set[str] = set()
    result: list[str] = []
    for pwd in passwords:
        cleaned = pwd.rstrip("\r\n")
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)
        result.append(cleaned)
    return result

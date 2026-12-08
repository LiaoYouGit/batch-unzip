"""密码候选来源：除用户提供的密码本外，还能从文件名 / 文件夹名 / 同目录密码文件中自动提取。"""

from __future__ import annotations

import re
from pathlib import Path

from .archive_utils import get_archive_ext, strip_archive_name

# 密码允许的字符（可见 ASCII，不含空白与路径分隔符）
_PWD_CHARS = r"[A-Za-z0-9!@#$%^&*_.+\-~]{1,32}"

# 中文标签：密码abc / 提取码：abc / 解压密码=abc / 密码是abc
_RE_LABELED_CN = re.compile(
    r"(?:解压密码|压缩密码|密码|口令|提取码|访问码|解压码|提取密码)\s*[:：=＝是为]?\s*(" + _PWD_CHARS + r")"
)

# 英文标签：password=abc / pwd: abc / pass abc（带单词边界，避免匹配 passing / Pass_123）
_RE_LABELED_EN = re.compile(
    r"(?<![A-Za-z0-9_])(?:password|passwd|pwd|pass|unlock|key)(?![A-Za-z0-9_])\s*[:：=＝]?\s*(" + _PWD_CHARS + r")",
    re.IGNORECASE,
)

# 括号内的内容：xxx[abc123] / xxx【abc123】 / xxx(abc123)
_RE_BRACKETED = re.compile(r"[\[【（(]([^\[\]【】（）()\s]{1,32})[\]】）)]")

# 明显不是密码的括号内容：分辨率、画质/编码标签、集数、日期、版本号等
_RE_NOT_PASSWORD = re.compile(
    r"""(?xi)
    ^\d{3,5}[xX×]\d{3,5}$                      # 1920x1080
    | ^(mp4|mkv|av1?|mov|wmv|flv|rmvb|mp3|flac|wav|ape|pdf|epub|mobi|azw3?|docx?|xlsx?|pptx?|psd|ttf|otf|srt|ass|zip|rar|7z)$
    | ^(hd|fhd|uhd|4k|8k|2k|1080[ip]?|720p|480p|bd|bdrip|dvd|bluray|blu-?ray|web-?rip|web-?dl|hdtv|remux|hdr10?\+?|dv|hevc|avc|x26[45]|h\.?26[45]|10bit|8bit|cc|sub)$
    | ^(中字|中文|中英|双语|字幕|高清|超清|标清|完结|全集|连载|国语|粤语|英语|日语|原声|配音|无损|有声|漫画|小说|动画|电影|剧集|综艺|上下|上|下)$
    | ^第?[0-9一二三四五六七八九十百零〇]+[集话期部章季卷回]$
    | ^[sS]\d{1,2}([eE]\d{1,3})?$ | ^[eE][pP]?\d{1,3}$
    | ^\d{4}([-_.]?\d{1,2}[-_.]?\d{1,2})?$          # 日期
    | ^v?\d+(\.\d+){1,3}$                           # 版本号
    | ^(vol|part|cd|disc|track|no)[. _-]?\d+$
    """
)

# 压缩包同目录下的密码本文件名（小写比较）
_SIDECAR_NAMES: frozenset[str] = frozenset(
    {
        "password.txt",
        "passwords.txt",
        "pwd.txt",
        "pass.txt",
        "密码.txt",
        "解压密码.txt",
        "压缩包密码.txt",
        "提取码.txt",
    }
)

_SIDECAR_MAX_BYTES = 64 * 1024


def _clean(text: str) -> str:
    return text.strip().strip("\"'`")


def _is_plausible_password(value: str) -> bool:
    """判断括号内容是否像一个密码（排除分辨率、标签、集数等）。"""
    if not value or len(value) > 32:
        return False
    # 密码通常是可见 ASCII 字符；含中文、空格、路径分隔符的直接排除
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in value):
        return False
    if _RE_NOT_PASSWORD.match(value):
        return False
    return True


def _name_without_archive_ext(path: Path) -> str:
    """得到用于提取密码的名称：压缩包去掉后缀，文件夹原样。"""
    if path.is_dir() or not get_archive_ext(path):
        return path.name
    return strip_archive_name(path)


def _extract_from_text(text: str) -> list[str]:
    """从一段名称文本中提取密码候选（带标签的优先，其次括号内容）。"""
    found: list[str] = []
    seen: set[str] = set()

    for regex in (_RE_LABELED_CN, _RE_LABELED_EN):
        for m in regex.finditer(text):
            value = _clean(m.group(1))
            if value and value not in seen:
                seen.add(value)
                found.append(value)

    for m in _RE_BRACKETED.finditer(text):
        value = _clean(m.group(1))
        if value and value not in seen and _is_plausible_password(value):
            seen.add(value)
            found.append(value)

    return found


def guess_passwords_from_name(path: Path) -> list[str]:
    """从文件或文件夹名称中提取密码候选（保持出现顺序，已去重）。

    支持的形式：
      - 名称[abc123].zip / 名称【abc123】.zip / 名称(abc123).zip
      - 名称 密码abc123.zip / 名称 提取码：xyz.zip / name password=abc.zip
    """
    return _extract_from_text(_name_without_archive_ext(path))


def read_sidecar_passwords(archive_path: Path) -> list[str]:
    """读取压缩包同目录下的密码本文件（password.txt / 密码.txt 等）。

    每行一个密码；也兼容「文件名 密码」「文件名,密码」「name.zip: 密码」等写法。
    """
    parent = archive_path.parent
    result: list[str] = []
    try:
        entries = sorted(parent.iterdir(), key=lambda p: p.name.lower())
    except OSError:
        return result

    for entry in entries:
        if not entry.is_file() or entry.name.lower() not in _SIDECAR_NAMES:
            continue
        try:
            if entry.stat().st_size > _SIDECAR_MAX_BYTES:
                continue
            data = entry.read_bytes()
        except OSError:
            continue

        text: str | None = None
        for enc in ("utf-8-sig", "gbk", "utf-16"):
            try:
                text = data.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        if text is None:
            text = data.decode("utf-8", errors="replace")

        for raw_line in text.splitlines():
            line = raw_line.strip("﻿ \t\r\n")
            if not line or line.startswith("#"):
                continue

            # 「xxx 密码: abc」/「xxx.zip 提取码abc」
            labeled = _extract_from_text(line)
            if labeled:
                result.extend(labeled)
                continue

            # 「name.zip 123456」「name.zip,123456」「name.zip:123456」 -> 取最后一个字段
            fields = re.split(r"[\s,，;；:：\t]+", line)
            last = _clean(fields[-1])
            if last and len(last) <= 64 and not any(ch.isspace() for ch in last):
                result.append(last)

    seen: set[str] = set()
    uniq: list[str] = []
    for pwd in result:
        if pwd not in seen:
            seen.add(pwd)
            uniq.append(pwd)
    return uniq

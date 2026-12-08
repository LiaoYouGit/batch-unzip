# -*- coding: utf-8 -*-
"""批量递归解压工具的自动化测试。

运行方式（在项目根目录）：
    python -m unittest discover -s tests -v

说明：
- 加密 zip 固件由本文件内置的最小 ZipCrypto 写入器生成，不依赖外部软件；
- .7z / .rar / 分卷 相关用例仅在检测到 7-Zip / WinRAR 时运行，否则跳过；
- 同一批核心用例会分别在「7z 引擎」和「纯 Python 回退引擎」下各跑一遍。
"""

from __future__ import annotations

import io
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import zlib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from batch_unzip.archive_utils import (  # noqa: E402
    find_related_volume_files,
    get_archive_ext,
    is_archive_file,
    is_safe_member_path,
    scan_archives,
    strip_archive_name,
)
from batch_unzip.backends import ExtractStatus, find_7z_executable  # noqa: E402
from batch_unzip.engine import BatchUnzipEngine, ExtractOptions  # noqa: E402
from batch_unzip.passwords import (  # noqa: E402
    guess_passwords_from_name,
    read_sidecar_passwords,
)

SEVEN_ZIP = find_7z_executable()
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def _find_rar() -> str | None:
    for candidate in (
        r"C:\Program Files\WinRAR\Rar.exe",
        r"C:\Program Files (x86)\WinRAR\Rar.exe",
        shutil.which("rar") or "",
    ):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


RAR = _find_rar()


# ---------------------------------------------------------------------------
# 固件生成工具
# ---------------------------------------------------------------------------

_CRCTABLE: list[int] = []
for _i in range(256):
    _c = _i
    for _ in range(8):
        _c = (_c >> 1) ^ (0xEDB88320 if _c & 1 else 0)
    _CRCTABLE.append(_c)


class _ZipCrypto:
    """传统 PKWARE ZipCrypto 流加密（仅供测试生成固件）。"""

    def __init__(self, pwd: bytes) -> None:
        self.k0, self.k1, self.k2 = 0x12345678, 0x23456789, 0x34567890
        for b in pwd:
            self._update(b)

    def _update(self, b: int) -> None:
        self.k0 = _CRCTABLE[(self.k0 ^ b) & 0xFF] ^ (self.k0 >> 8)
        self.k1 = ((self.k1 + (self.k0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        self.k2 = _CRCTABLE[(self.k2 ^ (self.k1 >> 24)) & 0xFF] ^ (self.k2 >> 8)

    def _stream_byte(self) -> int:
        t = (self.k2 | 2) & 0xFFFF
        return ((t * (t ^ 1)) >> 8) & 0xFF

    def encrypt(self, data: bytes) -> bytes:
        out = bytearray()
        for b in data:
            k = self._stream_byte()
            self._update(b)
            out.append(b ^ k)
        return bytes(out)


def write_zipcrypto_zip(path: Path, members: dict[str, bytes], password: str) -> None:
    """手写一个 ZipCrypto 加密的 zip（store 方式），用于不依赖外部工具生成加密固件。"""
    pwd = password.encode("utf-8")
    central = bytearray()
    with open(path, "wb") as f:
        for name, data in members.items():
            name_b = name.encode("utf-8")
            crc = zlib.crc32(data) & 0xFFFFFFFF
            flags = 0x0001 | 0x0800  # 加密 + UTF-8 文件名
            header_offset = f.tell()

            cipher = _ZipCrypto(pwd)
            # 12 字节加密头：前 11 字节任意，最后 1 字节为 CRC 高字节（未使用数据描述符时的校验方式）
            plain_header = bytes(range(11)) + bytes([(crc >> 24) & 0xFF])
            payload = cipher.encrypt(plain_header + data)

            local = struct.pack(
                "<4sHHHHHIIIHH",
                b"PK\x03\x04",
                20,
                flags,
                0,
                0,
                0,
                crc,
                len(payload),
                len(data),
                len(name_b),
                0,
            )
            f.write(local + name_b + payload)

            central += (
                struct.pack(
                    "<4sHHHHHHIIIHHHHHII",
                    b"PK\x01\x02",
                    20,
                    20,
                    flags,
                    0,
                    0,
                    0,
                    crc,
                    len(payload),
                    len(data),
                    len(name_b),
                    0,
                    0,
                    0,
                    0,
                    0,
                    header_offset,
                )
                + name_b
            )
        cd_offset = f.tell()
        f.write(central)
        f.write(
            struct.pack(
                "<4sHHHHIIH",
                b"PK\x05\x06",
                0,
                0,
                len(members),
                len(members),
                len(central),
                cd_offset,
                0,
            )
        )


def make_zip(path: Path, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)


def make_tar_gz(path: Path, members: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def make_nested_tree(base: Path) -> None:
    """生成三层嵌套固件：a.zip { hello.txt, inner/b.zip { data.txt, c.tar.gz { deep.txt } } }"""
    build = base / "_build"
    build.mkdir(parents=True, exist_ok=True)
    make_tar_gz(build / "c.tar.gz", {"deep.txt": b"deep\n"})
    make_zip(build / "b.zip", {"data.txt": b"data\n", "c.tar.gz": (build / "c.tar.gz").read_bytes()})
    make_zip(
        base / "a.zip",
        {"hello.txt": b"hello\n", "inner/b.zip": (build / "b.zip").read_bytes()},
    )
    shutil.rmtree(build)


def run_7z(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [SEVEN_ZIP or "", *args],  # type: ignore[list-item]
        cwd=str(cwd) if cwd else None,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        creationflags=NO_WINDOW,
        timeout=120,
    )


def run_rar(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [RAR or "", *args],  # type: ignore[list-item]
        cwd=str(cwd) if cwd else None,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        creationflags=NO_WINDOW,
        timeout=120,
    )


def run_engine(
    source: Path,
    output: Path,
    passwords: list[str] | None = None,
    use_7z: bool = True,
    **overrides,
) -> tuple[object, list[str]]:
    """便捷运行引擎，返回 (summary, 事件消息列表)。"""
    events: list[str] = []
    options = ExtractOptions(
        source_path=source,
        output_dir=output,
        passwords=passwords or [],
        seven_zip_path=(SEVEN_ZIP if use_7z else ""),
        **overrides,
    )
    engine = BatchUnzipEngine(options=options, on_event=lambda ev: events.append(f"{ev.kind}: {ev.message}"))
    summary = engine.run()
    return summary, events


# ---------------------------------------------------------------------------
# archive_utils / passwords 单元测试
# ---------------------------------------------------------------------------

class ArchiveUtilsTests(unittest.TestCase):
    def test_get_archive_ext(self) -> None:
        cases = {
            "a.zip": ".zip",
            "a.ZIP": ".zip",
            "a.7z": ".7z",
            "a.rar": ".rar",
            "a.tar": ".tar",
            "a.tar.gz": ".tar.gz",
            "a.TAR.GZ": ".tar.gz",
            "a.tgz": ".tgz",
            "a.tar.bz2": ".tar.bz2",
            "a.txz": ".txz",
            "a.gz": ".gz",
            "a.csv.gz": ".gz",
            "a.xz": ".xz",
            "a.zst": ".zst",
            "a.iso": ".iso",
            # 分卷：只有首卷/主卷被识别
            "x.part1.rar": ".rar",
            "x.part01.rar": ".rar",
            "x.part2.rar": "",
            "x.7z.001": ".001",
            "x.7z.002": "",
            "y.zip.001": ".001",
            "y.zip.002": "",
            "z.z01": "",
            "z.z02": "",
            "w.r00": "",
            # 非压缩包
            "notes.txt": "",
            "archive.zip.txt": "",
            "file.zipx": "",
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(get_archive_ext(Path(name)), expected)

    def test_strip_archive_name(self) -> None:
        cases = {
            "a.zip": "a",
            "a.tar.gz": "a",
            "a.tgz": "a",
            "x.part1.rar": "x",
            "x.part01.rar": "x",
            "x.7z.001": "x",
            "data.csv.gz": "data.csv",
            "中文 名称.zip": "中文 名称",
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(strip_archive_name(Path(name)), expected)

    def test_is_safe_member_path(self) -> None:
        dest = Path(tempfile.mkdtemp(prefix="bz-safe-"))
        self.addCleanup(shutil.rmtree, dest, ignore_errors=True)
        self.assertTrue(is_safe_member_path(dest, "a/b.txt"))
        self.assertTrue(is_safe_member_path(dest, "./a.txt"))
        self.assertFalse(is_safe_member_path(dest, "../evil.txt"))
        self.assertFalse(is_safe_member_path(dest, "a/../../evil.txt"))
        self.assertFalse(is_safe_member_path(dest, "/abs.txt"))
        self.assertFalse(is_safe_member_path(dest, "C:/Windows/evil.txt"))
        self.assertFalse(is_safe_member_path(dest, "a\\..\\..\\evil.txt"))
        self.assertFalse(is_safe_member_path(dest, ""))

    def test_scan_skips_followup_volumes(self) -> None:
        d = Path(tempfile.mkdtemp(prefix="bz-scan-"))
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        for name in ("a.zip", "b.part1.rar", "b.part2.rar", "c.7z.001", "c.7z.002", "d.z01", "e.txt"):
            (d / name).write_bytes(b"x")
        (d / "sub").mkdir()
        (d / "sub" / "f.zip").write_bytes(b"x")
        found = scan_archives(d)
        self.assertEqual([p.name for p in found], ["a.zip", "b.part1.rar", "c.7z.001", "f.zip"])
        self.assertFalse(is_archive_file(d / "e.txt"))

    def test_find_related_volume_files(self) -> None:
        d = Path(tempfile.mkdtemp(prefix="bz-vol-"))
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        for name in ("a.zip", "a.z02", "a.z03", "b.part1.rar", "b.part2.rar", "b.part3.rar", "other.zip"):
            (d / name).write_bytes(b"x")
        self.assertEqual(
            set(p.name for p in find_related_volume_files(d / "a.zip")),
            {"a.zip", "a.z02", "a.z03"},
        )
        self.assertEqual(
            set(p.name for p in find_related_volume_files(d / "b.part1.rar")),
            {"b.part1.rar", "b.part2.rar", "b.part3.rar"},
        )
        self.assertEqual([p.name for p in find_related_volume_files(d / "other.zip")], ["other.zip"])


class PasswordGuessTests(unittest.TestCase):
    def test_guess_from_name(self) -> None:
        cases = {
            "测试[abc123].zip": ["abc123"],
            "测试【abc123】.zip": ["abc123"],
            "测试(abc123).zip": ["abc123"],
            "测试（abc123）.zip": ["abc123"],
            "名称 密码xyz789.zip": ["xyz789"],
            "名称 提取码：abc-1.zip": ["abc-1"],
            "名称 解压密码=Pass_123.7z": ["Pass_123"],
            "name password=abc123.zip": ["abc123"],
            "name pwd: q1w2e3.rar": ["q1w2e3"],
            "name pass 123456.zip": ["123456"],
            "x.part1.rar": [],
            "x[abc].part1.rar": ["abc"],
            "x[abc].7z.001": ["abc"],
            "x[abc].tar.gz": ["abc"],
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(guess_passwords_from_name(Path(name)), expected)

    def test_guess_rejects_non_password_brackets(self) -> None:
        cases = [
            "电影[1080p].zip",
            "视频[1920x1080].mp4.zip",
            "节目[第01集].zip",
            "软件[v2.1.0].zip",
            "相册[2024].zip",
            "文档[中文].zip",
            "bypass123.zip",
            "passing123.zip",
        ]
        for name in cases:
            with self.subTest(name=name):
                self.assertEqual(guess_passwords_from_name(Path(name)), [])

    def test_read_sidecar_passwords(self) -> None:
        d = Path(tempfile.mkdtemp(prefix="bz-side-"))
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        (d / "password.txt").write_bytes("q1w2e3\nabc def\n".encode("gbk"))
        (d / "a.zip").write_bytes(b"x")
        self.assertEqual(read_sidecar_passwords(d / "a.zip"), ["q1w2e3", "def"])

        (d / "password.txt").write_text("one.zip 111111\ntwo.zip,222222\n# comment\n\nthird 333\n", encoding="utf-8")
        self.assertEqual(read_sidecar_passwords(d / "a.zip"), ["111111", "222222", "333"])

        (d / "password.txt").unlink()
        self.assertEqual(read_sidecar_passwords(d / "a.zip"), [])


# ---------------------------------------------------------------------------
# 引擎测试（核心用例在 7z 引擎与纯 Python 引擎下各跑一遍）
# ---------------------------------------------------------------------------

class EngineTestBase(unittest.TestCase):
    USE_7Z = True

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="bz-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, True, shutil.rmtree.__self__ if False else None)  # type: ignore[arg-type]
        self.src = self.tmp / "src"
        self.out = self.tmp / "out"
        self.src.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, source: Path | None = None, output: Path | None = None, passwords=None, **kw):
        if not self.USE_7Z and not SEVEN_ZIP:
            pass
        return run_engine(source or self.src, output or self.out, passwords, use_7z=self.USE_7Z, **kw)

    # --- 用例 -------------------------------------------------------------

    def test_folder_source_recursive_nested(self) -> None:
        make_nested_tree(self.src)
        summary, events = self._run()
        self.assertEqual((summary.total, summary.succeeded, summary.failed), (3, 3, 0), events)
        self.assertEqual((self.out / "a" / "hello.txt").read_text(), "hello\n")
        self.assertEqual((self.out / "a" / "inner" / "b" / "data.txt").read_text(), "data\n")
        self.assertEqual((self.out / "a" / "inner" / "b" / "c" / "deep.txt").read_text(), "deep\n")
        # 默认保留中间子压缩包
        self.assertTrue((self.out / "a" / "inner" / "b.zip").exists())
        self.assertTrue((self.src / "a.zip").exists(), "原始源压缩包必须保留")

    def test_single_file_source(self) -> None:
        make_nested_tree(self.src)
        summary, events = self._run(source=self.src / "a.zip")
        self.assertEqual((summary.total, summary.succeeded), (3, 3), events)
        self.assertTrue((self.out / "a" / "hello.txt").exists())
        self.assertTrue((self.out / "a" / "inner" / "b" / "c" / "deep.txt").exists())

    def test_folder_source_keeps_relative_structure(self) -> None:
        (self.src / "sub" / "deeper").mkdir(parents=True)
        make_zip(self.src / "top.zip", {"t.txt": b"t\n"})
        make_zip(self.src / "sub" / "x.zip", {"x.txt": b"x\n"})
        make_zip(self.src / "sub" / "deeper" / "y.zip", {"y.txt": b"y\n"})
        summary, events = self._run()
        self.assertEqual(summary.succeeded, 3, events)
        self.assertTrue((self.out / "top" / "t.txt").exists())
        self.assertTrue((self.out / "sub" / "x" / "x.txt").exists())
        self.assertTrue((self.out / "sub" / "deeper" / "y" / "y.txt").exists())

    def test_no_scan_subdirs(self) -> None:
        (self.src / "sub").mkdir()
        make_zip(self.src / "top.zip", {"t.txt": b"t\n"})
        make_zip(self.src / "sub" / "x.zip", {"x.txt": b"x\n"})
        summary, _ = self._run(recursive_scan_source=False)
        self.assertEqual(summary.total, 1)
        self.assertTrue((self.out / "top" / "t.txt").exists())
        self.assertFalse((self.out / "sub").exists())

    def test_password_list_autotry(self) -> None:
        enc = self.src / "enc"
        enc.mkdir()
        write_zipcrypto_zip(enc / "pw1.zip", {"s1.txt": b"one\n"}, "123456")
        write_zipcrypto_zip(enc / "pw2.zip", {"s2.txt": b"two\n"}, "abc")
        write_zipcrypto_zip(enc / "bad.zip", {"s3.txt": b"three\n"}, "unknown")
        summary, events = self._run(passwords=["zzz", "123456", "abc"])
        self.assertEqual((summary.succeeded, summary.failed, summary.wrong_password), (2, 1, 1), events)
        self.assertEqual((self.out / "enc" / "pw1" / "s1.txt").read_text(), "one\n")
        self.assertEqual((self.out / "enc" / "pw2" / "s2.txt").read_text(), "two\n")
        by_name = {r.archive_path.name: r for r in summary.records}
        self.assertEqual(by_name["pw1.zip"].used_password, "123456")
        self.assertEqual(by_name["pw2.zip"].used_password, "abc")
        self.assertEqual(by_name["bad.zip"].status, ExtractStatus.WRONG_PASSWORD)
        self.assertFalse((self.out / "enc" / "bad").exists() and any((self.out / "enc" / "bad").iterdir()))

    def test_encrypted_without_password_reports_clearly(self) -> None:
        write_zipcrypto_zip(self.src / "enc.zip", {"s.txt": b"x\n"}, "123456")
        summary, events = self._run()
        self.assertEqual((summary.failed, summary.wrong_password), (1, 1), events)
        self.assertIn("未提供解压密码", summary.records[0].message)

    def test_wrong_password_reports_clearly(self) -> None:
        write_zipcrypto_zip(self.src / "enc.zip", {"s.txt": b"x\n"}, "123456")
        summary, _ = self._run(passwords=["nope"])
        self.assertEqual(summary.wrong_password, 1)
        self.assertIn("尝试", summary.records[0].message)

    def test_guess_password_from_filename(self) -> None:
        write_zipcrypto_zip(self.src / "测试[abc123].zip", {"a.txt": b"a\n"}, "abc123")
        write_zipcrypto_zip(self.src / "名称 提取码xyz789.zip", {"b.txt": b"b\n"}, "xyz789")
        make_zip(self.src / "电影[1080p].zip", {"c.txt": b"c\n"})
        summary, events = self._run()
        self.assertEqual(summary.succeeded, 3, events)
        by_name = {r.archive_path.name: r for r in summary.records}
        self.assertEqual(by_name["测试[abc123].zip"].used_password, "abc123")
        self.assertEqual(by_name["名称 提取码xyz789.zip"].used_password, "xyz789")
        self.assertIsNone(by_name["电影[1080p].zip"].used_password)

    def test_guess_password_disabled(self) -> None:
        write_zipcrypto_zip(self.src / "测试[abc123].zip", {"a.txt": b"a\n"}, "abc123")
        summary, _ = self._run(guess_password_from_name=False)
        self.assertEqual(summary.wrong_password, 1)

    def test_sidecar_password_file(self) -> None:
        (self.src / "密码.txt").write_text("q1w2e3\n", encoding="utf-8")
        write_zipcrypto_zip(self.src / "p1.zip", {"a.txt": b"a\n"}, "q1w2e3")
        summary, events = self._run()
        self.assertEqual(summary.succeeded, 1, events)
        self.assertEqual(summary.records[0].used_password, "q1w2e3")

    def test_password_prompt_callback(self) -> None:
        write_zipcrypto_zip(self.src / "enc.zip", {"s.txt": b"x\n"}, "123456")
        asked: list[str] = []

        def prompt(path: Path) -> str | None:
            asked.append(path.name)
            return "123456"

        options = ExtractOptions(
            source_path=self.src, output_dir=self.out, seven_zip_path=(SEVEN_ZIP if self.USE_7Z else "")
        )
        engine = BatchUnzipEngine(options=options, password_prompt=prompt)
        summary = engine.run()
        self.assertEqual(asked, ["enc.zip"])
        self.assertEqual(summary.succeeded, 1)

    def test_fake_archive_fails_without_crash(self) -> None:
        (self.src / "fake.zip").write_bytes(b"this is not a zip file at all")
        (self.src / "ok.zip").parent.mkdir(exist_ok=True)
        make_zip(self.src / "ok.zip", {"ok.txt": b"ok\n"})
        summary, events = self._run()
        self.assertEqual((summary.succeeded, summary.failed), (1, 1), events)
        rec = {r.archive_path.name: r for r in summary.records}
        self.assertEqual(rec["fake.zip"].status, ExtractStatus.FAILED)
        self.assertTrue((self.out / "ok" / "ok.txt").exists())

    def test_zip_slip_is_blocked(self) -> None:
        make_zip(self.src / "evil.zip", {"../evil.txt": b"evil\n", "/abs-evil.txt": b"evil\n", "ok.txt": b"ok\n"})
        summary, _ = self._run()
        self.assertFalse((self.tmp / "evil.txt").exists(), "Zip Slip 必须被拦截")
        self.assertFalse((self.tmp / "abs-evil.txt").exists())
        # 7z 会自动净化路径继续解压；Python 引擎则直接拒绝整个压缩包
        if self.USE_7Z:
            self.assertEqual(summary.succeeded, 1)
        else:
            self.assertEqual(summary.failed, 1)

    def test_delete_nested_archives(self) -> None:
        make_nested_tree(self.src)
        summary, _ = self._run(delete_nested_archives=True)
        self.assertEqual(summary.succeeded, 3)
        self.assertFalse((self.out / "a" / "inner" / "b.zip").exists())
        self.assertFalse((self.out / "a" / "inner" / "b" / "c.tar.gz").exists())
        self.assertTrue((self.out / "a" / "hello.txt").exists())
        self.assertTrue((self.src / "a.zip").exists())

    def test_delete_source_archives(self) -> None:
        make_zip(self.src / "a.zip", {"a.txt": b"a\n"})
        summary, _ = self._run(delete_source_archives=True)
        self.assertEqual(summary.succeeded, 1)
        self.assertFalse((self.src / "a.zip").exists())
        self.assertTrue((self.out / "a" / "a.txt").exists())

    def test_no_recursive(self) -> None:
        make_nested_tree(self.src)
        summary, _ = self._run(recursive_extract=False)
        self.assertEqual(summary.total, 1)
        self.assertTrue((self.out / "a" / "inner" / "b.zip").exists())
        self.assertFalse((self.out / "a" / "inner" / "b").exists())

    def test_max_depth_limit(self) -> None:
        make_nested_tree(self.src)
        summary, _ = self._run(max_depth=0)
        self.assertEqual(summary.total, 1)
        self.assertEqual(summary.skipped, 1)
        self.assertTrue((self.out / "a" / "inner" / "b.zip").exists())

    def test_no_subfolder(self) -> None:
        make_nested_tree(self.src)
        summary, events = self._run(create_subfolder=False)
        self.assertEqual(summary.succeeded, 3, events)
        self.assertTrue((self.out / "hello.txt").exists())
        self.assertTrue((self.out / "inner" / "data.txt").exists())
        self.assertTrue((self.out / "inner" / "deep.txt").exists())

    def test_flatten_strips_inner_folders_and_nested(self) -> None:
        (self.src / "sub_a" / "sub_b").mkdir(parents=True)
        make_zip(
            self.src / "sub_a" / "sub_b" / "deep.zip",
            {
                "l1/l2/l3/file1.txt": b"one\n",
                "l1/empty_dir/": b"",
                "a/b/file2.txt": b"two\n",
            },
        )
        make_nested_tree(self.src)
        summary, events = self._run(flatten=True, delete_nested_archives=True)
        self.assertEqual(summary.succeeded, 4, events)
        # 无论源压缩包在几层子目录、无论是否嵌套子压缩包，最终全部文件直接平铺在 out 根目录，零文件夹
        self.assertEqual(
            sorted(p.name for p in self.out.iterdir()),
            ["data.txt", "deep.txt", "file1.txt", "file2.txt", "hello.txt"],
        )
        self.assertTrue(all(p.is_file() for p in self.out.iterdir()))

    def test_flatten_duplicate_filenames_no_overwrite(self) -> None:
        make_zip(
            self.src / "dup.zip",
            {"dir1/same.txt": b"first\n", "dir2/same.txt": b"second\n"},
        )
        summary, events = self._run(flatten=True, overwrite=False, create_subfolder=False)
        self.assertEqual(summary.succeeded, 1, events)
        names = sorted(p.name for p in self.out.iterdir())
        self.assertEqual(names, ["same (1).txt", "same.txt"])

    def test_overwrite_false_renames(self) -> None:
        make_zip(self.src / "a.zip", {"hello.txt": b"new\n"})
        (self.out / "a").mkdir(parents=True)
        (self.out / "a" / "hello.txt").write_text("old\n")
        summary, _ = self._run(overwrite=False)
        self.assertEqual(summary.succeeded, 1)
        self.assertEqual((self.out / "a" / "hello.txt").read_text(), "old\n")
        self.assertEqual((self.out / "a" / "hello (1).txt").read_text(), "new\n")

    def test_overwrite_true_replaces(self) -> None:
        make_zip(self.src / "a.zip", {"hello.txt": b"new\n"})
        (self.out / "a").mkdir(parents=True)
        (self.out / "a" / "hello.txt").write_text("old\n")
        summary, _ = self._run(overwrite=True)
        self.assertEqual(summary.succeeded, 1)
        self.assertEqual((self.out / "a" / "hello.txt").read_text(), "new\n")

    def test_output_dir_inside_source_dir(self) -> None:
        make_nested_tree(self.src)
        write_zipcrypto_zip(self.src / "enc.zip", {"s.txt": b"x\n"}, "pw")
        out = self.src / "extracted"
        summary, events = self._run(output=out, passwords=["pw"])
        self.assertEqual(summary.total, 4, events)
        # 第二次运行：输出目录里已有解出的子压缩包，不能被再次当成顶层任务
        summary2, events2 = self._run(output=out, passwords=["pw"])
        self.assertEqual(summary2.total, 4, events2)

    def test_stream_gz_keeps_name_without_subfolder(self) -> None:
        import gzip

        (self.src / "data.csv.gz").write_bytes(gzip.compress(b"col1,col2\n1,2\n"))
        summary, events = self._run()
        self.assertEqual(summary.succeeded, 1, events)
        self.assertTrue((self.out / "data.csv").exists(), "单文件 .gz 应直接解出 data.csv，不套子目录")
        self.assertEqual((self.out / "data.csv").read_bytes(), b"col1,col2\n1,2\n")

    def test_stream_gz_wrapping_zip_is_recursed(self) -> None:
        import gzip

        make_zip(self.src / "inner.zip", {"inner.txt": b"inner\n"})
        (self.src / "inner.zip.gz").write_bytes(gzip.compress((self.src / "inner.zip").read_bytes()))
        (self.src / "inner.zip").unlink()
        summary, events = self._run()
        self.assertEqual(summary.succeeded, 2, events)
        self.assertTrue((self.out / "inner" / "inner.txt").exists())

    def test_tar_gz_one_step(self) -> None:
        make_tar_gz(self.src / "t.tar.gz", {"a/b.txt": b"b\n", "c.txt": b"c\n"})
        summary, events = self._run()
        self.assertEqual(summary.succeeded, 1, events)
        self.assertTrue((self.out / "t" / "a" / "b.txt").exists())
        self.assertFalse((self.out / "t.tar").exists(), "不应残留中间 .tar")

    def test_cancelled_before_start(self) -> None:
        make_zip(self.src / "a.zip", {"a.txt": b"a\n"})
        options = ExtractOptions(source_path=self.src, output_dir=self.out)
        engine = BatchUnzipEngine(options=options)
        engine.cancel_event.set()
        summary = engine.run()
        self.assertTrue(summary.cancelled)
        self.assertEqual(summary.total, 0)

    def test_cancel_after_first_success(self) -> None:
        for i in range(3):
            make_zip(self.src / f"{i}.zip", {"a.txt": b"a\n"})
        cancel = threading.Event()

        def on_event(ev) -> None:
            if ev.kind == "success":
                cancel.set()

        options = ExtractOptions(
            source_path=self.src, output_dir=self.out, seven_zip_path=(SEVEN_ZIP if self.USE_7Z else "")
        )
        engine = BatchUnzipEngine(options=options, on_event=on_event, cancel_event=cancel)
        summary = engine.run()
        self.assertTrue(summary.cancelled)
        self.assertEqual(summary.succeeded, 1)
        self.assertEqual(summary.total, 1)

    def test_nonexistent_source(self) -> None:
        summary, events = self._run(source=self.tmp / "nope")
        self.assertEqual(summary.total, 0)
        self.assertTrue(any("不存在" in e for e in events))

    def test_no_archives_found(self) -> None:
        (self.src / "readme.txt").write_text("hi")
        summary, events = self._run()
        self.assertEqual(summary.total, 0)
        self.assertTrue(any("未在选定路径下发现" in e for e in events))

    def test_stage_dirs_are_cleaned(self) -> None:
        make_nested_tree(self.src)
        self._run()
        leftovers = [p for p in self.out.rglob(".bz_stage_*")]
        self.assertEqual(leftovers, [])


class Engine7zTests(EngineTestBase):
    USE_7Z = True

    @classmethod
    def setUpClass(cls) -> None:
        if not SEVEN_ZIP:
            raise unittest.SkipTest("未检测到 7-Zip，跳过 7z 引擎测试")

    def test_encrypted_7z_with_filename_encryption(self) -> None:
        work = self.src / "work"
        work.mkdir()
        (work / "secret.txt").write_text("secret\n", encoding="utf-8")
        run_7z(["a", "-t7z", "-pSecret123", "-mhe=on", str(self.src / "enc.7z"), "secret.txt"], cwd=work)
        shutil.rmtree(work)
        summary, events = self._run()
        self.assertEqual((summary.failed, summary.wrong_password), (1, 1), events)
        self.assertNotIn("secret\n", "\n".join(events))

        out2 = self.tmp / "out2"
        summary2, events2 = self._run(output=out2, passwords=["nope", "Secret123"])
        self.assertEqual(summary2.succeeded, 1, events2)
        self.assertEqual((out2 / "enc" / "secret.txt").read_text(encoding="utf-8"), "secret\n")
        self.assertEqual(summary2.records[0].used_password, "Secret123")

    def test_chinese_password_and_filenames_via_7z(self) -> None:
        work = self.src / "work"
        (work / "中文 目录").mkdir(parents=True)
        (work / "中文 目录" / "文件 名.txt").write_text("中文内容", encoding="utf-8")
        r = run_7z(["a", "-t7z", "-sccUTF-8", "-p密码ABC", str(self.src / "中文包.7z"), "中文 目录"], cwd=work)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
        shutil.rmtree(work)
        summary, events = self._run(passwords=["密码ABC"])
        self.assertEqual(summary.succeeded, 1, events)
        self.assertEqual((self.out / "中文包" / "中文 目录" / "文件 名.txt").read_text(encoding="utf-8"), "中文内容")

    def test_split_7z_volumes(self) -> None:
        work = self.src / "work"
        work.mkdir()
        (work / "big.bin").write_bytes(os.urandom(4096 + 500))
        run_7z(["a", "-t7z", "-v1k", str(self.src / "big.7z"), "big.bin"], cwd=work)
        shutil.rmtree(work)
        vols = sorted(p.name for p in self.src.iterdir())
        self.assertEqual(vols, ["big.7z.001", "big.7z.002", "big.7z.003", "big.7z.004", "big.7z.005"])
        summary, events = self._run()
        self.assertEqual(summary.total, 1, "只有 .001 被当作入口")
        self.assertEqual(summary.succeeded, 1, events)
        self.assertEqual((self.out / "big" / "big.bin").stat().st_size, 4096 + 500)

    def test_split_volumes_deleted_with_source(self) -> None:
        work = self.src / "work"
        work.mkdir()
        (work / "big.bin").write_bytes(os.urandom(4096 + 500))
        run_7z(["a", "-t7z", "-v1k", str(self.src / "big.7z"), "big.bin"], cwd=work)
        shutil.rmtree(work)
        self._run(delete_source_archives=True)
        self.assertEqual([p.name for p in self.src.iterdir()], [])

    @unittest.skipUnless(RAR, "未检测到 WinRAR，跳过 rar 测试")
    def test_rar_encrypted(self) -> None:
        work = self.src / "work"
        work.mkdir()
        (work / "r.txt").write_text("rar\n")
        run_rar(["a", "-idq", "-ep", "-p123456", str(self.src / "r.rar"), "r.txt"], cwd=work)
        shutil.rmtree(work)
        self.assertTrue((self.src / "r.rar").exists(), "WinRAR 未能创建 rar 固件")
        summary, events = self._run(passwords=["123456"])
        self.assertEqual(summary.succeeded, 1, events)
        self.assertEqual(summary.records[0].used_password, "123456")
        self.assertEqual((self.out / "r" / "r.txt").read_text(), "rar\n")

    @unittest.skipUnless(RAR, "未检测到 WinRAR，跳过 rar 分卷测试")
    def test_rar_split_volumes(self) -> None:
        work = self.src / "work"
        work.mkdir()
        (work / "big.bin").write_bytes(os.urandom(4096 + 500))
        run_rar(["a", "-idq", "-ep", "-v1k", "-m0", str(self.src / "big.rar"), "big.bin"], cwd=work)
        shutil.rmtree(work)
        vols = sorted(p.name for p in self.src.iterdir())
        self.assertTrue(vols and vols[0] == "big.part1.rar", vols)
        summary, events = self._run()
        self.assertEqual(summary.total, 1, "只有 part1 被当作入口")
        self.assertEqual(summary.succeeded, 1, events)
        self.assertEqual((self.out / "big" / "big.bin").stat().st_size, 4096 + 500)

    def test_nested_encrypted_zip_inside_7z(self) -> None:
        write_zipcrypto_zip(self.src / "inner.zip", {"s.txt": b"s\n"}, "innerpw")
        r = run_7z(["a", "-t7z", str(self.src / "outer.7z"), "inner.zip"], cwd=self.src)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace"))
        (self.src / "inner.zip").unlink()
        summary, events = self._run(passwords=["innerpw"])
        self.assertEqual((summary.succeeded, summary.failed), (2, 0), events)
        self.assertTrue((self.out / "outer" / "inner" / "s.txt").exists())


class EnginePythonFallbackTests(EngineTestBase):
    """不使用 7z.exe，验证纯 Python 回退引擎。"""

    USE_7Z = False

    def test_rar_without_7z_reports_engine_needed(self) -> None:
        (self.src / "x.rar").write_bytes(b"Rar!\x1a\x07\x00")
        summary, _ = self._run()
        self.assertEqual(summary.failed, 1)
        self.assertIn("7-Zip", summary.records[0].message)

    def test_no_7z_path_warning(self) -> None:
        make_zip(self.src / "a.zip", {"a.txt": b"a\n"})
        events: list[str] = []
        options = ExtractOptions(source_path=self.src, output_dir=self.out, seven_zip_path=r"C:\no\such\7z.exe")
        engine = BatchUnzipEngine(options=options, on_event=lambda ev: events.append(ev.message))
        summary = engine.run()
        self.assertEqual(summary.succeeded, 1)
        self.assertTrue(any("已改用 Python 内置引擎" in e for e in events))


# ---------------------------------------------------------------------------
# 命令行入口
# ---------------------------------------------------------------------------

class CliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="bz-cli-"))
        self.addCleanup(shutil.rmtree, self.tmp, True, None)
        self.src = self.tmp / "src"
        self.out = self.tmp / "out"
        self.src.mkdir()

    def test_cli_success_and_password(self) -> None:
        from batch_unzip.cli import run_cli

        make_zip(self.src / "a.zip", {"a.txt": b"a\n"})
        write_zipcrypto_zip(self.src / "e.zip", {"e.txt": b"e\n"}, "pw123")
        rc = run_cli(["-s", str(self.src), "-o", str(self.out), "-p", "pw123"])
        self.assertEqual(rc, 0)
        self.assertTrue((self.out / "a" / "a.txt").exists())
        self.assertTrue((self.out / "e" / "e.txt").exists())

    def test_cli_failure_exit_code_and_password_file(self) -> None:
        from batch_unzip.cli import run_cli

        write_zipcrypto_zip(self.src / "e.zip", {"e.txt": b"e\n"}, "pw123")
        write_zipcrypto_zip(self.src / "f.zip", {"f.txt": b"f\n"}, "nope")
        pf = self.tmp / "pw.txt"
        pf.write_text("wrong\npw123\n", encoding="utf-8")
        rc = run_cli(["-s", str(self.src), "-o", str(self.out), "--password-file", str(pf)])
        self.assertEqual(rc, 1)
        self.assertTrue((self.out / "e" / "e.txt").exists())
        self.assertFalse((self.out / "f").exists())

    def test_cli_flatten(self) -> None:
        from batch_unzip.cli import run_cli

        make_zip(self.src / "deep.zip", {"a/b/c/leaf.txt": b"leaf\n"})
        rc = run_cli(["-s", str(self.src), "-o", str(self.out), "--flatten", "--no-subfolder"])
        self.assertEqual(rc, 0)
        self.assertEqual([p.name for p in self.out.iterdir()], ["leaf.txt"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

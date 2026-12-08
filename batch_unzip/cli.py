"""命令行入口：支持脚本化批量递归解压。"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from .engine import BatchUnzipEngine, ExtractOptions, ProgressEvent


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="batch-unzip",
        description="批量递归解压工具（支持文件夹/单文件、子压缩包递归、自动密码尝试）",
    )
    parser.add_argument(
        "-s",
        "--source",
        required=True,
        help="源压缩文件或包含压缩包的文件夹路径",
    )
    parser.add_argument(
        "-o",
        "--output",
        required=True,
        help="解压文件存储的目标文件夹路径",
    )
    parser.add_argument(
        "-p",
        "--password",
        action="append",
        default=[],
        help="解压密码（可重复传入多个 -p 组成自动尝试密码列表）",
    )
    parser.add_argument(
        "--password-file",
        help="密码本文件路径（UTF-8 编码，每行一个密码）",
    )
    parser.add_argument(
        "--no-recursive",
        action="store_true",
        help="不递归解压嵌套子压缩包",
    )
    parser.add_argument(
        "--no-scan-subdirs",
        action="store_true",
        help="源为文件夹时，不扫描子目录中的压缩包",
    )
    parser.add_argument(
        "--no-subfolder",
        action="store_true",
        help="不为每个压缩包创建同名子目录，直接解压到目标目录",
    )
    parser.add_argument(
        "--flatten",
        action="store_true",
        help="不保留压缩包内的文件夹层级，只保留最底层文件（平铺输出）",
    )
    parser.add_argument(
        "--delete-nested",
        action="store_true",
        help="解压成功后删除解出来的中间子压缩包（默认保留）",
    )
    parser.add_argument(
        "--delete-source",
        action="store_true",
        help="解压成功后删除原始源压缩包（谨慎使用）",
    )
    parser.add_argument(
        "--no-overwrite",
        action="store_true",
        help="目标文件已存在时不覆盖，自动重命名",
    )
    parser.add_argument(
        "--no-guess-password",
        action="store_true",
        help="不从压缩包名/文件夹名中自动提取密码（如 xxx[abc123].zip）",
    )
    parser.add_argument(
        "--no-sidecar",
        action="store_true",
        help="不读取压缩包同目录下的 password.txt / 密码.txt",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=10,
        help="最大递归解压层数（默认 10）",
    )
    parser.add_argument(
        "--7z",
        dest="seven_zip_path",
        help="手动指定 7z.exe 路径",
    )
    return parser


def _load_password_file(path: Path) -> list[str]:
    if not path.is_file():
        raise FileNotFoundError(f"密码本文件不存在: {path}")
    return [
        line.rstrip("\r\n")
        for line in path.read_text(encoding="utf-8-sig").splitlines()
        if line.rstrip("\r\n")
    ]


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    passwords = list(args.password)
    if args.password_file:
        try:
            passwords.extend(_load_password_file(Path(args.password_file)))
        except OSError as exc:
            print(f"[错误] {exc}", file=sys.stderr)
            return 2

    options = ExtractOptions(
        source_path=Path(args.source),
        output_dir=Path(args.output),
        passwords=passwords,
        recursive_scan_source=not args.no_scan_subdirs,
        recursive_extract=not args.no_recursive,
        max_depth=max(0, args.max_depth),
        create_subfolder=not args.no_subfolder,
        flatten=args.flatten,
        delete_nested_archives=args.delete_nested,
        delete_source_archives=args.delete_source,
        overwrite=not args.no_overwrite,
        seven_zip_path=args.seven_zip_path,
        guess_password_from_name=not args.no_guess_password,
        read_sidecar_password_file=not args.no_sidecar,
    )

    def _on_event(ev: ProgressEvent) -> None:
        prefix = {
            "info": "[信息]",
            "start": "[解压]",
            "try_pwd": "[密码]",
            "success": "[成功]",
            "error": "[失败]",
            "skip": "[跳过]",
            "done": "[完成]",
        }.get(ev.kind, "[日志]")
        print(f"{prefix} {ev.message}", flush=True)

    engine = BatchUnzipEngine(options=options, on_event=_on_event)
    summary = engine.run()

    if summary.cancelled:
        return 130
    return 0 if summary.failed == 0 else 1

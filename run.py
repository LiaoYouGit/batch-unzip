"""批量递归解压工具 —— 程序入口。

用法：
    python run.py                      # 无参数：启动图形界面
    python run.py --gui                # 同上
    python run.py --gui --source 路径   # 启动界面并预填源路径（拖拽到 bat 上时使用）
    python run.py -s 源路径 -o 目标路径 [-p 密码]...   # 命令行模式
"""

from __future__ import annotations

import os
import sys
from typing import Optional

# 允许直接双击 / 拖拽运行本文件
if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _parse_gui_args(argv: list[str]) -> Optional[str]:
    """从 --gui 后的参数里取出源路径（支持 --source 路径，或直接跟一个路径）。"""
    rest = argv[1:]
    if "--source" in rest:
        idx = rest.index("--source")
        if idx + 1 < len(rest):
            return rest[idx + 1]
    if rest and not rest[0].startswith("-"):
        return rest[0]
    return None


def main(argv: Optional[list[str]] = None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    if not argv or argv[0] in ("--gui", "-g"):
        from batch_unzip.gui import run_gui

        return run_gui(initial_source=_parse_gui_args(argv))

    # 直接把文件夹/压缩包拖到 exe 图标上时，argv 仅包含该路径，自动打开 GUI 并预填源路径
    if len(argv) == 1 and not argv[0].startswith("-"):
        from batch_unzip.gui import run_gui

        return run_gui(initial_source=argv[0])

    from batch_unzip.cli import run_cli

    return run_cli(argv)


if __name__ == "__main__":
    sys.exit(main())

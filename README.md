# 批量递归解压工具 (batch-unzip)

用于批量解压选定的单个压缩包或整个文件夹内的所有压缩包，自动递归展开嵌套的子压缩包，并支持解压密码自动输入。

## 功能特性

- **单文件 / 文件夹批量解压**：可选择单个压缩包，也可选择文件夹（递归扫描子目录并保持相对目录结构）。
- **子压缩包递归展开**：解压后自动识别新产出的子压缩包并继续递归解压（支持设置最大递归层数，默认 10 层）。
- **解压密码自动输入**：
  - 支持在界面或命令行输入多个密码（密码本），自动依次尝试；最近命中的密码自动置顶以加速同密码批量解压。
  - 支持从 `.txt` 密码本文件导入。
  - 自动从压缩包名 / 所在文件夹名中提取密码（如 `资源[abc123].zip`、`资料 密码：xyz789.7z`、`pack password=123456.rar`）。
  - 自动读取压缩包同目录下的 `password.txt` / `密码.txt` 等密码文件。
  - GUI 模式下，密码本均不匹配时可弹窗询问新密码，输入后自动加入后续密码本。
- **全格式与分卷支持**：优先自动调用本机已安装的 **7-Zip**（支持 `zip / 7z / rar / tar / tar.gz / tgz / tar.bz2 / tar.xz / gz / bz2 / xz / zst / cab / iso` 及分卷压缩 `.part1.rar` / `.7z.001` / `.zip + .z01`）；未安装 7-Zip 时自动回退到 Python 内置引擎（`zipfile` / `tarfile` / `gzip` / `bz2` / `lzma` / 可选 `py7zr`）。
- **安全与整洁**：临时目录中转解压，失败不留残余；内置路径穿越（Zip Slip）防护；输出目录位于源目录内部时自动排除，避免重复扫描。

## 快速使用

### 1. 图形界面（推荐）

- 双击 `启动界面.bat` 打开图形界面；
- 或直接把文件夹 / 压缩包拖到 `拖拽到此处解压.bat` 上，打开界面并自动预填源路径；
- 也可在终端运行：
  ```bash
  python run.py
  ```

### 2. 命令行模式

```bash
# 批量递归解压整个文件夹
python run.py -s "D:\downloads" -o "D:\extracted"

# 传入多个自动尝试密码
python run.py -s "D:\downloads" -o "D:\extracted" -p 123456 -p abcdef

# 从密码本文件读取密码，并在解压后清理中间子压缩包
python run.py -s "D:\pack.7z" -o "D:\out" --password-file passwords.txt --delete-nested

# 查看全部参数
python run.py --help
```

## 目录结构

```
batch-unzip/
├── run.py                    # 程序入口（无参数启动 GUI，带参数走 CLI）
├── 启动界面.bat               # Windows 双击启动（无黑框）
├── 拖拽到此处解压.bat          # Windows 拖拽文件夹/压缩包启动
├── requirements.txt          # 可选依赖（仅在无 7-Zip 时需要）
├── batch_unzip/
│   ├── archive_utils.py      # 压缩包识别、分卷过滤、路径安全
│   ├── backends.py           # 7-Zip 主后端 + Python 回退后端
│   ├── passwords.py          # 名称 / 同目录密码文件自动提取
│   ├── engine.py             # 批量与递归解压核心引擎
│   ├── cli.py                # 命令行接口
│   └── gui.py                # tkinter 桌面界面
└── tests/
    └── test_engine.py        # 自动化测试（106 项）
```

## 运行测试

```bash
python -m unittest discover -s tests -v
```

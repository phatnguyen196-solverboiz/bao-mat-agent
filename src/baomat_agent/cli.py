import argparse
import sys
from pathlib import Path

from .engine import InputError, scan
from .report import render, visible


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser(prog="bao-mat", description="Đọc bằng chứng bảo mật web trên máy.")
    commands = parser.add_subparsers(dest="command", required=True)
    cmd = commands.add_parser("scan", help="Phân tích mã nguồn, cấu hình và bản chụp header.")
    cmd.add_argument("path", nargs="?", help="Thư mục hoặc tệp ứng dụng.")
    cmd.add_argument("--headers", action="append", default=[], metavar="TỆP",
                     help="Một bản chụp header HTTP. Có thể dùng nhiều lần.")
    cmd.add_argument("--format", choices=("json", "markdown"), default="markdown", help="Định dạng kết quả.")
    cmd.add_argument("--output", type=Path, metavar="TỆP", help="Ghi UTF-8 vào một tệp mới.")
    args = parser.parse_args(argv)
    try:
        report = scan(args.path, args.headers)
        result = render(report, args.format)
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n", errors="backslashreplace") as dest:
                dest.write(result)
        else:
            sys.stdout.write(result)
        return 0
    except FileExistsError:
        message = "Tệp kết quả đã tồn tại. Tùy chọn --output nhận tên tệp mới."
    except InputError as exc:
        message = visible(str(exc))
    except OSError:
        message = "Không thể ghi kết quả. Kiểm tra thư mục đích và quyền ghi."
    print(f"Lỗi · {message}", file=sys.stderr)
    return 2

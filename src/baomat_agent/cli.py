import argparse
import sys
from pathlib import Path

from . import __version__
from .comparison import compare_reports, render_comparison
from .engine import read_saved_report, scan
from .report import render, visible


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser(prog="bao-mat", description="Đọc bằng chứng bảo mật web trên máy.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    cmd = commands.add_parser("scan", help="Phân tích mã nguồn, cấu hình và bản chụp header.")
    cmd.add_argument("path", nargs="?", help="Thư mục hoặc tệp ứng dụng.")
    cmd.add_argument("--headers", action="append", default=[], metavar="TỆP",
                     help="Một bản chụp header HTTP. Có thể dùng nhiều lần.")
    cmd.add_argument("--har", action="append", default=[], metavar="TỆP",
                     help="Bản ghi HAR 1.2 đã lưu từ trình duyệt. Có thể dùng nhiều lần.")
    comparison = commands.add_parser("compare", help="So sánh hai báo cáo JSON đã lưu.")
    comparison.add_argument("before", metavar="TRƯỚC", help="Báo cáo JSON của lần trước.")
    comparison.add_argument("after", metavar="SAU", help="Báo cáo JSON của lần sau.")
    for command in (cmd, comparison):
        command.add_argument("--format", choices=("json", "markdown"), default="markdown", help="Định dạng kết quả.")
        command.add_argument("--output", type=Path, metavar="TỆP", help="Ghi UTF-8 vào một tệp mới.")
    args = parser.parse_args(argv)
    try:
        if args.command == "scan":
            result = render(scan(args.path, args.headers, args.har), args.format)
        else:
            delta = compare_reports(read_saved_report(args.before), read_saved_report(args.after))
            result = render_comparison(delta, args.format)
        if args.output:
            with args.output.open("x", encoding="utf-8", newline="\n", errors="backslashreplace") as dest:
                dest.write(result)
        else:
            sys.stdout.write(result)
        return 0
    except FileExistsError:
        message = "Tệp kết quả đã tồn tại. Tùy chọn --output nhận tên tệp mới."
    except ValueError as exc:
        message = visible(str(exc))
    except OSError:
        message = "Không thể ghi kết quả. Kiểm tra thư mục đích và quyền ghi."
    print(f"Lỗi · {message}", file=sys.stderr)
    return 2

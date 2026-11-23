"""Chạy từ bản giải nén bằng thư viện chuẩn của Python."""

import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
    from baomat_agent.cli import main

    raise SystemExit(main())

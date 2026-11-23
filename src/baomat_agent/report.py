"""Hiển thị báo cáo từ một dữ liệu chung cho Markdown và JSON."""

import html
import json
import re
import unicodedata

from .engine import LEVEL, ROLES, STATUS


def visible(text):
    return "".join(c if unicodedata.category(c) not in {"Cc", "Cf", "Cs", "Zl", "Zp"}
                   else f"\\u{ord(c):04x}" for c in text)


def _md(value):
    escaped = html.escape(visible(str(value)), quote=False)
    return re.sub(r"([\\\x60*_|{}\[\]()#!~])", r"\\\1", escaped)


def render(report, fmt):
    if fmt == "json":
        return json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    summary = report["summary"]
    lines = ["# Báo cáo bảo mật web", "", f"**Phạm vi** · {_md(report['scope'])}", "",
             "| Điểm yếu | Điểm mạnh | Cần xác minh |", "|---:|---:|---:|",
             f"| {summary['weakness']} | {summary['strength']} | {summary['review']} |", "",
             "## Phạm vi đã đọc", "", "| Nhóm kiểm tra | Đầu vào đã xử lý | Lỗi đọc nội dung |",
             "|---|---:|---:|"]
    for role, run in report["coverage"].items():
        lines.append(f"| {ROLES[role][0]} | {len(run['files'])} | {len(run['errors'])} |")
    for role, run in report["coverage"].items():
        for error in run["errors"]:
            lines.extend(["", f"- {_md(error['path'])} — {_md(error['reason'])}"])
    for capture in report["coverage"]["web_http"].get("har", []):
        lines.extend(["", f"**{_md(capture['path'])}** · {capture['processed']} phản hồi đã phân tích."])
        if capture["omitted"]:
            lines.append("")
            lines.extend(f"- {_md(reason)} · {count} mục" for reason, count in capture["omitted"].items())
    if report["entry_limit_reached"]:
        lines.extend(["", "**Phạm vi bị giới hạn.** Đã dừng liệt kê ở 25.000 mục."])
    if report["skipped"]:
        lines.extend(["", "### Mục đã bỏ qua", ""])
        for reason, item in sorted(report["skipped"].items()):
            examples = ", ".join(_md(p) for p in item["examples"])
            lines.append(f"- {_md(reason)} · {item['count']} mục. Ví dụ gồm {examples}.")
    for status, heading in STATUS.items():
        lines.extend(["", f"## {heading}", ""])
        selected = [f for f in report["findings"] if f["status"] == status]
        if not selected:
            lines.append("Chưa ghi nhận mục nào từ bằng chứng đã xử lý.")
        for f in selected:
            location = _md(f["path"]) + (f" · dòng {f['line']}" if f["line"] else "")
            if "evidence_pointer" in f:
                location += " · " + _md(f["evidence_pointer"])
            lines.extend([f"### {_md(f['rule_id'])} · {_md(f['title'])}", "",
                          f"{LEVEL[f['severity']]} · {ROLES[f['agent']][0]} · {location}", "",
                          f"- **Bằng chứng** — {_md(f['evidence'])}",
                          f"- **Tác động** — {_md(f['impact'])}",
                          f"- **Điều kiện và phạm vi** — {_md(f['conditions'])}", ""])
    lines.extend(["", "## Giới hạn của kết quả", ""])
    lines.extend(f"- {item}" for item in report["limitations"])
    return "\n".join(lines).rstrip() + "\n"

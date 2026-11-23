"""Đối chiếu các quan sát trong hai báo cáo JSON v1."""

import json
import re
from collections import Counter, defaultdict

from .engine import LEVEL, ROLES, STATUS
from .report import _md, visible

CATEGORIES = {
    "new": "Mới ghi nhận",
    "changed": "Nội dung đánh giá thay đổi",
    "no_longer_observed": "Không còn ghi nhận trong đầu vào đã đọc lại",
    "unassessed": "Thiếu đầu vào để đối chiếu",
    "persistent": "Ghi nhận ở cả hai lần",
}
DETAIL = ("status", "severity", "evidence", "impact", "conditions")
COMPARE_FIELDS = ("rule_id", *DETAIL)
# Mỗi bộ đọc xuất tối đa một kết quả cho mỗi kiểm soát này trong một đầu vào.
SINGLE_CONTROLS = {
    "web_deployment": dict.fromkeys(("CFG-001", "CFG-002", "CFG-003", "CFG-004"), "docker_user"),
    "web_http": dict.fromkeys(("HTTP-001", "HTTP-002", "HTTP-003", "HTTP-004", "HTTP-005"), "hsts"),
}
BAD_REPORT = "Cần hai báo cáo JSON phiên bản 1 do lệnh scan tạo, có phạm vi và phát hiện hợp lệ."


def _require(valid):
    if not valid:
        raise ValueError(BAD_REPORT)


def _string(value):
    return isinstance(value, str) and bool(value)


def _count(value):
    return type(value) is int and value >= 0


def _check(report):
    _require(isinstance(report, dict) and type(report.get("schema_version")) is int
             and report["schema_version"] == 1 and _string(report.get("scope")))
    version = report.get("analyzer_version")
    _require(version is None or (isinstance(version, str)
                                 and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,63}", version)))
    coverage = report.get("coverage")
    _require(isinstance(coverage, dict) and set(coverage) == set(ROLES))
    files = {}
    for role, run in coverage.items():
        _require(isinstance(run, dict) and isinstance(run.get("files"), list)
                 and all(_string(p) for p in run["files"]) and isinstance(run.get("errors"), list))
        files[role] = set(run["files"])
        for error in run["errors"]:
            _require(isinstance(error, dict) and _string(error.get("path")) and _string(error.get("reason")))
        har = run.get("har", [])
        _require(isinstance(har, list))
        for capture in har:
            _require(isinstance(capture, dict) and _string(capture.get("path"))
                     and _count(capture.get("processed")) and isinstance(capture.get("omitted"), dict)
                     and all(_count(n) for n in capture["omitted"].values()))
    skipped = report.get("skipped")
    _require(isinstance(skipped, dict) and type(report.get("entry_limit_reached")) is bool)
    for item in skipped.values():
        _require(isinstance(item, dict) and _count(item.get("count"))
                 and isinstance(item.get("examples"), list) and all(_string(p) for p in item["examples"]))
    _require(isinstance(report.get("findings"), list))
    for f in report["findings"]:
        _require(isinstance(f, dict) and _string(f.get("agent")) and f["agent"] in ROLES
                 and _string(f.get("rule_id")) and re.fullmatch(r"[A-Z][A-Z0-9]{0,15}-[0-9]{1,8}", f["rule_id"])
                 and _string(f.get("path")) and f["path"] in files[f["agent"]]
                 and "line" in f and (f["line"] is None or type(f["line"]) is int and f["line"] >= 1)
                 and all(_string(f.get(k)) for k in DETAIL) and f["status"] in STATUS and f["severity"] in LEVEL)
        if "evidence_pointer" in f:
            value = f["evidence_pointer"]
            _require(isinstance(value, str))
            pointer = re.fullmatch(r"/log/entries/(0|[1-9][0-9]{0,8})/response/headers"
                                   r"(?:/(?:0|[1-9][0-9]{0,8}))?", value)
            entry = re.search(r"#entry-([1-9][0-9]{0,8})$", f["path"])
            _require(f["agent"] == "web_http" and f["line"] is None and pointer and entry
                     and int(pointer[1]) + 1 == int(entry[1]))
    return files


def _groups(report):
    groups = defaultdict(list)
    for f in report["findings"]:
        anchor = ""
        if f["agent"] == "web_access":
            anchor = re.match(r"Mục thứ [0-9]{1,9} trong paths(?:, (?:GET|POST|PUT|PATCH|DELETE|TRACE|HEAD|OPTIONS)\b)?",
                              f["evidence"])
        elif f["agent"] == "web_deployment":
            anchor = re.match(r"/spec/(?:template/spec/)?(?:containers|initContainers|ephemeralContainers)"
                              r"/[0-9]{1,9}/securityContext/(?:privileged|readOnlyRootFilesystem)\b", f["evidence"])
        control = SINGLE_CONTROLS.get(f["agent"], {}).get(f["rule_id"])
        group = groups[f["agent"], f["path"], control or f["rule_id"], anchor.group() if anchor else ""]
        _require(control is None or not group)
        group.append(f)
    return groups


def _side(f):
    if f is None:
        return None
    fields = ("rule_id", "line", "status", "severity", "evidence_pointer")
    return {k: f[k] for k in fields if k in f}


def _pair(left, right):
    """Ghép theo nội dung và số lần xuất hiện. Dòng chỉ dùng để hiển thị."""
    buckets = defaultdict(list)
    for f in sorted(right, key=lambda item: item["line"] or 0, reverse=True):
        buckets[tuple(f[k] for k in COMPARE_FIELDS)].append(f)
    remaining = []
    for f in sorted(left, key=lambda item: item["line"] or 0):
        same = buckets.get(tuple(f[k] for k in COMPARE_FIELDS))
        if same:
            yield "persistent", f, same.pop()
        else:
            remaining.append(f)
    others = [f for bucket in buckets.values() for f in reversed(bucket)]
    if len(remaining) == len(others) == 1:
        # Nhiều quan sát trong một nhóm có thể là các cookie/điểm gọi khác nhau.
        if (len(left) == len(right) == 1 or remaining[0]["evidence"] == others[0]["evidence"]):
            yield "changed", remaining[0], others[0]
            return
    by_evidence_old, by_evidence_new = defaultdict(list), defaultdict(list)
    for f in remaining:
        by_evidence_old[f["evidence"]].append(f)
    for f in others:
        by_evidence_new[f["evidence"]].append(f)
    for evidence in sorted(by_evidence_old.keys() | by_evidence_new.keys()):
        previous, current = by_evidence_old[evidence], by_evidence_new[evidence]
        # Ghép số lần xuất hiện khi cả hai phía đều có một cách đánh giá duy nhất.
        paired = 0
        if (len({tuple(f[k] for k in DETAIL) for f in previous}) == 1
                and len({tuple(f[k] for k in DETAIL) for f in current}) == 1):
            paired = min(len(previous), len(current))
            for old, new in zip(previous[:paired], current[:paired]):
                yield "changed", old, new
        for f in previous[paired:]:
            yield "no_longer_observed", f, None
        for f in current[paired:]:
            yield "new", None, f


def _coverage(before, after, old_files, new_files):
    by_role = {}
    for role in ROLES:
        runs = [report["coverage"][role] for report in (before, after)]
        errors = [{e["path"]: e["reason"] for e in run["errors"]} for run in runs]
        by_role[role] = {
            "added_files": [visible(p) for p in sorted(new_files[role] - old_files[role])],
            "missing_files": [visible(p) for p in sorted(old_files[role] - new_files[role])],
            "errors_before": len(errors[0]), "errors_after": len(errors[1]),
            "errors_changed": errors[0] != errors[1],
        }
    captures = [r["coverage"]["web_http"].get("har", []) for r in (before, after)]
    har_counts = [{"captures": len(h), "processed": sum(c["processed"] for c in h),
                   "omitted": sum(sum(c["omitted"].values()) for c in h)} for h in captures]
    return {
        "roles": by_role, "scope_label_changed": before["scope"] != after["scope"],
        "analyzer_before": before.get("analyzer_version"), "analyzer_after": after.get("analyzer_version"),
        "skipped_before": sum(i["count"] for i in before["skipped"].values()),
        "skipped_after": sum(i["count"] for i in after["skipped"].values()),
        "skipped_changed": before["skipped"] != after["skipped"],
        "limit_before": before["entry_limit_reached"], "limit_after": after["entry_limit_reached"],
        "har_changed": captures[0] != captures[1], "har_before": har_counts[0], "har_after": har_counts[1],
    }


def compare_reports(before: dict, after: dict) -> dict:
    old_files, new_files = _check(before), _check(after)
    old_groups, new_groups = _groups(before), _groups(after)
    changes = []
    for key in sorted(old_groups.keys() | new_groups.keys()):
        role, path, _, anchor = key
        for state, old, new in _pair(old_groups.get(key, []), new_groups.get(key, [])):
            if state == "no_longer_observed" and path not in new_files[role]:
                state = "unassessed"
            changes.append({
                "state": state, "agent": role, "path": visible(path), "rule_id": (new or old)["rule_id"],
                "locator": anchor or None, "before": _side(old), "after": _side(new),
                "previously_covered": path in old_files[role], "currently_covered": path in new_files[role],
                "changed_fields": [k for k in COMPARE_FIELDS if old[k] != new[k]] if state == "changed" else [],
            })
    counts = Counter(x["state"] for x in changes)
    return {
        "comparison_version": 1, "summary": {k: counts[k] for k in CATEGORIES}, "changes": changes,
        "coverage": _coverage(before, after, old_files, new_files),
        "limitations": [
            "Các nhóm mô tả thay đổi giữa hai báo cáo. Dữ liệu đầu vào và phiên bản bộ quy tắc có thể khác nhau.",
            "Dòng mã dịch chuyển vẫn có thể cho cùng quan sát. Với nhiều mục giống nhau, chỉ số lần xuất hiện có thể đối chiếu.",
            "Vị trí mục trong HAR và đặc tả, thứ tự thêm bản chụp và dòng cookie có thể thay đổi. Cùng vị trí chưa xác nhận cùng tài nguyên.",
            "Bản sau thiếu một phát hiện có thể do bằng chứng hoặc quy tắc thay đổi. Trạng thái của hệ thống đang chạy cần bằng chứng riêng.",
        ],
    }


FIELDS_VI = {"rule_id": "mã quy tắc", "status": "loại đánh giá", "severity": "mức ảnh hưởng", "evidence": "bằng chứng",
             "impact": "tác động", "conditions": "điều kiện"}


def _format_side(f):
    if f is None:
        return "—"
    line = f" · dòng {f['line']}" if f["line"] else ""
    pointer = " · " + f["evidence_pointer"] if "evidence_pointer" in f else ""
    return f"{STATUS[f['status']]} · {LEVEL[f['severity']]}{line}{pointer}"


def render_comparison(delta: dict, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(delta, ensure_ascii=False, indent=2) + "\n"
    if fmt != "markdown":
        raise ValueError("Định dạng so sánh phải là markdown hoặc json.")
    c = delta["coverage"]
    lines = ["# So sánh hai lần đánh giá bảo mật", "", "| Quan sát | Số lượng |", "|---|---:|"]
    lines.extend(f"| {title} | {delta['summary'][k]} |" for k, title in CATEGORIES.items())
    lines += ["", "## Thay đổi phạm vi", "",
              "| Nhóm | Tệp thêm | Tệp thiếu | Lỗi trước → sau |", "|---|---:|---:|---|"]
    for role, stats in c["roles"].items():
        error_counts = f"{stats['errors_before']} → {stats['errors_after']}"
        if stats["errors_changed"]:
            error_counts += " (có thay đổi)"
        lines.append(f"| {ROLES[role][0]} | {len(stats['added_files'])} | {len(stats['missing_files'])} | {error_counts} |")
    lines += ["", f"- Phiên bản bộ quy tắc · {_md(c['analyzer_before'] or 'chưa ghi')} → {_md(c['analyzer_after'] or 'chưa ghi')}.",
              f"- Mục bỏ qua · {c['skipped_before']} → {c['skipped_after']}."
              + (" Danh sách hoặc số lượng đã thay đổi." if c["skipped_changed"] else "")]
    if c["limit_before"] or c["limit_after"]:
        flag = lambda value: "đã chạm" if value else "chưa chạm"
        lines.append(f"- Giới hạn liệt kê · {flag(c['limit_before'])} → {flag(c['limit_after'])}.")
    if c["scope_label_changed"]:
        lines.append("- Hai báo cáo sử dụng tên phạm vi khác nhau.")
    if c["har_before"]["captures"] or c["har_after"]["captures"]:
        h1, h2 = c["har_before"], c["har_after"]
        lines.append(f"- Bản chụp HAR · {h1['captures']} → {h2['captures']} tệp, "
                     f"{h1['processed']} → {h2['processed']} phản hồi đã đọc, "
                     f"{h1['omitted']} → {h2['omitted']} mục bỏ qua."
                     + (" Dữ liệu phạm vi HAR đã thay đổi." if c["har_changed"] else ""))
    for state, title in CATEGORIES.items():
        subset = [item for item in delta["changes"] if item["state"] == state]
        if not subset:
            continue
        lines += ["", f"## {title}", "", "| Quy tắc và vị trí | Trước | Sau | Ghi chú |", "|---|---|---|---|"]
        for item in subset:
            notes = ", ".join(FIELDS_VI[k] for k in item["changed_fields"])
            if not item["previously_covered"]:
                notes = "Đầu vào mới được đọc."
            if not item["currently_covered"]:
                notes = "Lần sau chưa xử lý đầu vào này."
            position = _md(item["path"])
            if item["locator"]:
                position += " · " + _md(item["locator"])
            rule = item["rule_id"]
            if "rule_id" in item["changed_fields"]:
                rule = f"{item['before']['rule_id']} → {item['after']['rule_id']}"
            lines.append(f"| {rule} · {position} | {_format_side(item['before'])} | "
                         f"{_format_side(item['after'])} | {notes or '—'} |")
    lines += ["", "## Giới hạn đối chiếu", ""] + ["- " + text for text in delta["limitations"]]
    return "\n".join(lines) + "\n"

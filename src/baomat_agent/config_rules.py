"""Kiểm tra cấu hình triển khai và một bản chụp header phản hồi ngoại tuyến."""

import re
from pathlib import PurePosixPath

from .json_input import read_json
from .models import Finding


_TOKEN = r"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_FIELD_NAME = re.compile(_TOKEN, re.ASCII)
_BAD_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_STATUS_LINE = re.compile(r"HTTP/(?:1\.[01]|[23](?:\.0)?) ([1-5][0-9]{2})(?: [^\r\n]*)?")
_HTTP_ERROR = "Bản chụp phải chứa header của đúng một phản hồi HTTP, có thể kèm dòng trạng thái ở đầu."
_POD_KINDS = {
    ("v1", "Pod"),
    ("apps/v1", "Deployment"),
    ("apps/v1", "StatefulSet"),
    ("apps/v1", "DaemonSet"),
    ("batch/v1", "Job"),
}


def _is_dockerfile(name: str) -> bool:
    if name.endswith(".dockerignore"):
        return False
    return name == "dockerfile" or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def supports_config(path: str) -> bool:
    name = PurePosixPath(path.replace("\\", "/")).name.lower()
    if name in {"package.json", "package-lock.json"}:
        return False
    return _is_dockerfile(name) or name.endswith(".json")


def _dockerfile(path: str, content: str) -> list[Finding]:
    stage_line = None
    user = None
    pending = ""
    start = 0
    for number, raw in enumerate(content.splitlines(), 1):
        part = raw.strip()
        custom_escape = re.fullmatch(r"#\s*escape\s*=\s*`", part, flags=re.I)
        if custom_escape or ("<<" in part and not part.startswith("#")):
            return [Finding("CFG-004", "review", "info", "Dockerfile dùng cú pháp cần đọc thêm",
                            path, number, "Có heredoc hoặc chỉ thị đổi ký tự nối dòng.",
                            "Quyền của tiến trình trong ảnh cuối chưa được xác định.",
                            "Kết quả phụ thuộc vào lệnh USER của stage được triển khai.")]
        if not part or part.startswith("#"):
            continue
        if not pending:
            start = number
        if part.endswith("\\"):
            pending += part[:-1] + " "
            continue
        instruction = (pending + part).split(None, 1)
        pending = ""
        if len(instruction) != 2:
            if instruction[0].upper() in {"FROM", "USER"}:
                return [Finding("CFG-004", "review", "info", "Chỉ thị Dockerfile thiếu đối số",
                                path, start, "Một chỉ thị FROM hoặc USER thiếu đối số.",
                                "Không xác định được người dùng của ảnh cuối từ tệp này.",
                                "Đánh giá quyền phụ thuộc vào một Dockerfile hoàn chỉnh.")]
            continue
        command, argument = instruction
        if command.upper() == "FROM":
            stage_line, user = start, None
        elif command.upper() == "USER" and stage_line is not None:
            user = (argument.strip(), start)

    if stage_line is None or pending:
        return [Finding("CFG-004", "review", "info", "Chưa xác định được stage cuối",
                        path, stage_line, "Tệp thiếu FROM hoặc còn dòng lệnh chưa kết thúc.",
                        "Chưa biết UID mà cấu hình này sẽ sử dụng.",
                        "Đánh giá quyền phụ thuộc vào một Dockerfile hoàn chỉnh.")]
    if user is not None:
        identity, line = user
        simple = re.fullmatch(r"(root|[0-9]{1,10})(?::[A-Za-z0-9_.-]+)?", identity)
        if simple:
            uid = simple.group(1)
            if uid == "root" or int(uid) == 0:
                return [Finding("CFG-001", "weakness", "medium", "Stage cuối chọn tài khoản root",
                                path, line, "USER cuối cùng trong stage chọn root hoặc UID 0.",
                                "Tiến trình có thể truy cập tài nguyên trong container bằng quyền root.",
                                "Áp dụng với ảnh Linux dùng stage cuối và giữ cấu hình người dùng khi chạy.")]
            if int(uid) < 4294967295:
                return [Finding("CFG-002", "strength", "info", "Stage cuối chọn UID khác 0",
                                path, line, "USER cuối cùng trong stage khai báo UID số khác 0.",
                                "Tiến trình khởi động với danh tính người dùng thường trong container Linux.",
                                "Áp dụng khi triển khai stage cuối và giữ nguyên UID của ảnh.")]
    return [Finding("CFG-003", "review", "info", "UID của ảnh triển khai cần được xác định thêm",
                    path, user[1] if user else stage_line,
                    "Stage cuối dùng danh tính kế thừa, tên tài khoản hoặc biểu thức cần phân giải.",
                    "Quyền truy cập của tiến trình phụ thuộc vào UID thực tế.",
                    "Ảnh nền, cơ sở dữ liệu tài khoản và cấu hình runtime quyết định UID.")]


def is_supported_workload(obj: object) -> bool:
    if not isinstance(obj, dict):
        return False
    kind, version = obj.get("kind"), obj.get("apiVersion")
    return isinstance(kind, str) and isinstance(version, str) and (version, kind) in _POD_KINDS


def _kubernetes(path: str, content: str) -> list[Finding]:
    try:
        obj = read_json(content)
    except ValueError as exc:
        return [Finding("CFG-005", "review", "info", "Chưa đọc được cấu hình JSON",
                        path, None, str(exc),
                        "Chưa thể nhận dạng và kiểm tra cấu hình triển khai trong tệp này.",
                        "Chỉ manifest JSON Kubernetes thuộc nhóm workload được hỗ trợ có đánh giá cấu hình.")]
    if not is_supported_workload(obj):
        return []
    spec = obj.get("spec")
    pointer = "/spec"
    if obj["kind"] != "Pod":
        template = spec.get("template") if isinstance(spec, dict) else None
        spec = template.get("spec") if isinstance(template, dict) else None
        pointer += "/template/spec"
    if not isinstance(spec, dict) or not isinstance(spec.get("containers"), list) or not spec["containers"]:
        return [Finding("CFG-006", "review", "info", "Manifest thiếu đặc tả container",
                        path, None, f"Không thấy danh sách container hợp lệ tại {pointer}/containers.",
                        "Chưa xác định được quyền của workload từ manifest.",
                        "Kết quả phụ thuộc vào đặc tả Pod sau khi triển khai.")]
    target_os = spec.get("os")
    if isinstance(target_os, dict) and target_os.get("name") == "windows":
        return [Finding("CFG-007", "review", "info", "Manifest chọn Windows cho Pod",
                        path, None, f"{pointer}/os/name chọn Windows.",
                        "Bộ quy tắc container Linux chưa đánh giá các đặc quyền của workload Windows.",
                        "Mức cô lập phụ thuộc vào cấu hình Windows của Pod và runtime trên node.")]
    findings = []
    for group in ("containers", "initContainers", "ephemeralContainers"):
        containers = spec.get(group, [])
        if not isinstance(containers, list):
            continue
        for index, container in enumerate(containers):
            context = container.get("securityContext") if isinstance(container, dict) else None
            if not isinstance(context, dict):
                continue
            location = f"{pointer}/{group}/{index}/securityContext/"
            if context.get("privileged") is True:
                findings.append(Finding("CFG-101", "weakness", "high", "Container yêu cầu chế độ đặc quyền",
                                        path, None, location + "privileged = true.",
                                        "Tiến trình trong container có thể tiếp cận nhiều thiết bị và chức năng của máy chủ.",
                                        "Workload chạy trên Linux và cụm chấp nhận yêu cầu đặc quyền trong manifest."))
            if context.get("readOnlyRootFilesystem") is True:
                capabilities = context.get("capabilities")
                added = capabilities.get("add", []) if isinstance(capabilities, dict) else []
                mount_privilege = isinstance(added, list) and any(cap in ("SYS_ADMIN", "ALL") for cap in added)
                if context.get("privileged") is True or mount_privilege:
                    findings.append(Finding("CFG-103", "review", "medium", "Quyền mount ảnh hưởng đến filesystem chỉ đọc",
                                            path, None, location + "readOnlyRootFilesystem đi cùng quyền đặc biệt.",
                                            "Tiến trình có thể thay đổi cấu hình mount và làm giảm hiệu lực của chế độ chỉ đọc.",
                                            "Tác động phụ thuộc vào capability thực tế, namespace và chính sách của runtime."))
                else:
                    findings.append(Finding("CFG-102", "strength", "info", "Container khai báo root filesystem chỉ đọc",
                                            path, None, location + "readOnlyRootFilesystem = true.",
                                            "Hạn chế việc sửa tệp trên hệ thống tệp gốc của container.",
                                            "Áp dụng khi runtime thực thi cấu hình này. Volume gắn riêng có chế độ ghi độc lập."))
    return findings


def analyze_config(path: str, content: str) -> list[Finding]:
    if not supports_config(path):
        return []
    name = PurePosixPath(path.replace("\\", "/")).name.lower()
    if _is_dockerfile(name):
        return _dockerfile(path, content)
    return _kubernetes(path, content)


def _header_block(content: str) -> tuple[dict[str, list[tuple[int, str]]], int | None]:
    lines = content.removeprefix("\ufeff").replace("\r\n", "\n").split("\n")
    while lines and lines[-1] == "":
        lines.pop()
    headers: dict[str, list[tuple[int, str]]] = {}
    status = None
    for number, line in enumerate(lines, 1):
        if _BAD_CONTROL.search(line):
            raise ValueError(_HTTP_ERROR)
        match = _STATUS_LINE.fullmatch(line) if number == 1 else None
        if match:
            status = int(match.group(1))
            if status < 200:
                raise ValueError("Bản chụp chỉ có trạng thái HTTP tạm thời. Phân tích yêu cầu một phản hồi cuối cùng.")
            continue
        name, colon, value = line.partition(":")
        if not colon or not _FIELD_NAME.fullmatch(name):
            raise ValueError(_HTTP_ERROR)
        headers.setdefault(name.lower(), []).append((number, value.strip(" \t")))
    request_fields = {"host", "origin", "referer", "user-agent", "authorization", "cookie", "accept"}
    if not headers or (status is None and headers.keys() <= request_fields):
        raise ValueError(_HTTP_ERROR)
    return headers, status


def _hsts(path: str, entries: list[tuple[int, str]]) -> Finding:
    if not entries:
        return Finding("HTTP-001", "review", "info", "Bản chụp thiếu header HSTS",
                       path, None, "Không thấy Strict-Transport-Security trong phản hồi.",
                       "Từ phản hồi này chưa thể xác định thời hạn trình duyệt ghi nhớ HTTPS.",
                       "HSTS áp dụng cho tên miền qua HTTPS. Host có thể đã có chính sách được lưu hoặc nạp trước.")
    line, value = entries[0]
    directives = {}
    simple = len(entries) == 1 and value.isascii()
    for token in value.split(";"):
        if not token.strip():
            continue
        name, _, arg = token.partition("=")
        key = name.strip().lower()
        if key in directives:
            simple = False
        if key in {"includesubdomains", "preload"}:
            simple = simple and "=" not in token
        elif key != "max-age":
            simple = False
        directives[key] = arg.strip()
    lifetime = re.fullmatch(r'([0-9]+)|"([0-9]+)"', directives.get("max-age", ""))
    if not simple or lifetime is None:
        return Finding("HTTP-002", "review", "info", "Chưa xác định được hiệu lực HSTS",
                       path, line, "Header lặp, thiếu max-age hợp lệ hoặc có chỉ thị ngoài phạm vi bộ phân tích.",
                       "Chưa xác định được chính sách HTTPS trình duyệt sẽ lưu.",
                       "Cần xét cú pháp header và giao thức truyền thực tế.")
    if not (lifetime.group(1) or lifetime.group(2)).strip("0"):
        return Finding("HTTP-003", "weakness", "medium", "Phản hồi yêu cầu gỡ thời hạn HSTS",
                       path, line, "Strict-Transport-Security đặt max-age bằng 0.",
                       "Trình duyệt có thể xóa chính sách HTTPS động của host.",
                       "Header đến qua HTTPS hợp lệ. Chính sách từ miền cha hoặc danh sách nạp trước vẫn có thể áp dụng.")
    return Finding("HTTP-004", "strength", "info", "Phản hồi khai báo thời hạn HSTS dương",
                   path, line, "Strict-Transport-Security có một chỉ thị max-age lớn hơn 0.",
                   "Trình duyệt có thể ghi nhớ yêu cầu dùng HTTPS trong thời gian được khai báo.",
                   "Cần phản hồi qua HTTPS hợp lệ cho tên miền. Bản chụp không chứa thông tin xác minh đường truyền.")


def _html_csp(path: str, entries: list[tuple[int, str]], report_only: bool) -> list[Finding]:
    if not entries:
        evidence = "Chỉ thấy header CSP chế độ báo cáo." if report_only else "Không thấy header Content-Security-Policy."
        return [Finding("HTTP-011", "review", "low", "Phản hồi HTML thiếu header CSP thực thi",
                        path, None, evidence, "Chưa thấy lớp giới hạn nội dung qua header CSP trên tài liệu này.",
                        "Mức ảnh hưởng phụ thuộc nội dung trang, chính sách meta và cách ứng dụng xử lý dữ liệu.")]
    for line, value in entries:
        for policy in value.split(","):
            if not policy.isascii():
                continue
            for directive in policy.split(";"):
                tokens = directive.lower().split()
                if not tokens or tokens[0] != "frame-ancestors":
                    continue
                if tokens[1:] in (["'none'"], ["'self'"]):
                    return [Finding("HTTP-012", "strength", "info", "CSP giới hạn trang có thể nhúng tài liệu",
                                    path, line, "Chính sách thực thi có frame-ancestors chỉ cho cùng nguồn hoặc chặn mọi nguồn.",
                                    "Giới hạn khả năng hiển thị tài liệu trong khung của nguồn khác.",
                                    "Áp dụng cho tài liệu HTML trong bản chụp và trình duyệt thực thi CSP.")]
                break  # CSP uses the first occurrence of a directive within each policy.
    return []


def _cookie(path: str, line: int, value: str) -> list[Finding]:
    first, *attributes = value.split(";")
    name, eq, cookie_value = first.partition("=")
    octets = r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*"
    valid = bool(eq and _FIELD_NAME.fullmatch(name.strip()) and
                 re.fullmatch(f'(?:{octets}|"{octets}")', cookie_value.strip()))
    flags = set()
    for attribute in attributes:
        key, eq, attr_value = attribute.strip().partition("=")
        if not key:
            if eq:
                valid = False
            continue
        key = key.strip().lower()
        if not _FIELD_NAME.fullmatch(key) or re.search(r",\s*" + _TOKEN + r"\s*=", attr_value):
            valid = False
        if key in {"secure", "httponly"}:
            valid = valid and not eq
            flags.add(key)
    if not valid:
        return [Finding("HTTP-020", "review", "info", "Cookie có cú pháp chưa được hỗ trợ",
                        path, line, "Dòng Set-Cookie không tách được thành một cookie và các thuộc tính hợp lệ.",
                        "Chưa thể đánh giá cờ bảo vệ trên dòng này.",
                        "Đánh giá phụ thuộc vào cách trình duyệt xử lý header thực tế.")]
    findings = []
    if "secure" not in flags:
        findings.append(Finding("HTTP-021", "weakness", "medium", "Cookie thiếu cờ Secure",
                                path, line, "Một dòng Set-Cookie không khai báo Secure.",
                                "Trình duyệt có thể gửi cookie qua kết nối HTTP phù hợp với phạm vi của cookie.",
                                "Cookie được lưu, có giá trị nhạy cảm và trình duyệt thực hiện yêu cầu HTTP tới host."))
    if "httponly" not in flags:
        findings.append(Finding("HTTP-022", "review", "low", "Cookie cho phép JavaScript đọc nếu được lưu",
                                path, line, "Một dòng Set-Cookie không khai báo HttpOnly.",
                                "Mã chạy trong trang có thể đọc cookie khi đường dẫn và miền phù hợp.",
                                "Tác động phụ thuộc vào dữ liệu chứa trong cookie và nhu cầu truy cập của mã phía trình duyệt."))
    if flags == {"secure", "httponly"}:
        findings.append(Finding("HTTP-023", "strength", "info", "Cookie khai báo cả Secure và HttpOnly",
                                path, line, "Hai cờ bảo vệ cùng xuất hiện trên một dòng Set-Cookie.",
                                "Hạn chế gửi cookie qua HTTP và hạn chế truy cập từ JavaScript.",
                                "Phạm vi đánh giá là cookie ở dòng này khi trình duyệt chấp nhận và lưu nó."))
    return findings


def analyze_headers(path: str, content: str) -> list[Finding]:
    """Đọc trường phản hồi dạng văn bản; mỗi Set-Cookie trên một dòng riêng."""
    headers, status = _header_block(content)
    findings = [_hsts(path, headers.get("strict-transport-security", []))]
    types = headers.get("content-type", [])
    if len(types) == 1:
        mime = types[0][1].partition(";")[0].strip(" \t").lower()
        document = status is None or status not in {204, 205} and not 300 <= status < 400
        if mime in {"text/html", "application/xhtml+xml"} and document:
            findings.extend(_html_csp(path, headers.get("content-security-policy", []),
                                      "content-security-policy-report-only" in headers))
    options = headers.get("x-content-type-options", [])
    if len(options) == 1 and options[0][1].lower() == "nosniff":
        findings.append(Finding("HTTP-013", "strength", "info", "Phản hồi khai báo nosniff",
                                path, options[0][0], "X-Content-Type-Options có giá trị nosniff.",
                                "Trình duyệt kiểm tra kiểu MIME khi tải script và stylesheet.",
                                "Áp dụng cho tài nguyên trong phản hồi và trình duyệt hỗ trợ header này."))
    for line, value in headers.get("set-cookie", []):
        findings.extend(_cookie(path, line, value))
    return findings

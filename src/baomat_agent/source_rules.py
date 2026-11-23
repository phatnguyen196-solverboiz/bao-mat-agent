"""Quy tắc ngoại tuyến cho mã Python và tệp khai báo phụ thuộc."""

import ast
import base64
import binascii
import re
from pathlib import PurePosixPath

from .json_input import read_json
from .models import Finding


def _kind(path: str) -> str | None:
    name = PurePosixPath(path.replace("\\", "/")).name.lower()
    if name.endswith(".py"):
        return "python"
    if name in {"package.json", "package-lock.json"}:
        return name
    if name == "requirements.txt" or (name.startswith("requirements-") and name.endswith(".txt")):
        return "requirements"
    return None


def supports_source(path: str) -> bool:
    return _kind(path) is not None


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def _scope_nodes(scope):
    pending = list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        yield node
        if not isinstance(node, _SCOPES):
            pending.extend(ast.iter_child_nodes(node))


def _import_aliases(scope, nodes, inherited: dict[str, str]) -> dict[str, str]:
    """Chỉ tin import trực tiếp trong phạm vi từ vựng, bỏ tên bị gán lại."""
    imports = dict(inherited)
    local_imports = {}
    excluded = set()
    body = scope.body if isinstance(scope.body, list) else []
    direct_imports = {id(node) for node in body if isinstance(node, (ast.Import, ast.ImportFrom))}
    for node in nodes:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                name = alias.asname or alias.name.split(".")[0]
                if isinstance(node, ast.ImportFrom) and alias.name == "*":
                    return {}
                if id(node) not in direct_imports:
                    excluded.add(name)
                    continue
                if isinstance(node, ast.ImportFrom):
                    if node.level:
                        excluded.add(name)
                        continue
                    target = f"{node.module}.{alias.name}"
                else:
                    target = alias.name if alias.asname else name
                if name in local_imports and local_imports[name] != target:
                    excluded.add(name)
                local_imports[name] = target
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            excluded.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            excluded.add(node.name)
        elif isinstance(node, ast.arg):
            excluded.add(node.arg)
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            excluded.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            excluded.add(node.rest)
    imports.update(local_imports)
    return {name: target for name, target in imports.items() if name not in excluded}


def _qualified_name(expr: ast.expr, imports: dict[str, str]) -> str:
    parts = []
    while isinstance(expr, ast.Attribute):
        parts.append(expr.attr)
        expr = expr.value
    if not isinstance(expr, ast.Name) or expr.id not in imports:
        return ""
    return ".".join([imports[expr.id], *reversed(parts)])


_REQUESTS = {
    f"requests.{method}"
    for method in ("request", "get", "post", "put", "patch", "delete", "head", "options")
}
_SUBPROCESS = {
    f"subprocess.{method}"
    for method in ("run", "Popen", "call", "check_call", "check_output")
}


def _python_call(path: str, call: ast.Call, name: str) -> Finding | None:
    line = call.lineno
    keywords = {item.arg: item.value for item in call.keywords}
    if name in _REQUESTS:
        position = 1 if name == "requests.request" else 0
        url = keywords.get("url")
        if url is None and len(call.args) > position:
            url = call.args[position]
        if isinstance(url, ast.Constant) and isinstance(url.value, str) and url.value.lower().startswith("http://"):
            return None
        verify = keywords.get("verify")
        if isinstance(verify, ast.Constant) and verify.value is False:
            return Finding(
                "SRC-01", "weakness", "medium", "Tắt xác minh chứng chỉ TLS", path, line,
                "Lời gọi HTTP của requests đặt verify=False.",
                "Kết nối HTTPS có thể chấp nhận máy chủ mang chứng chỉ không hợp lệ.",
                "Có tác động khi nhánh này gửi yêu cầu HTTPS và bên thứ ba có thể can thiệp đường truyền.",
            )
        if isinstance(verify, ast.Constant) and verify.value is True:
            return Finding(
                "SRC-02", "strength", "info", "Bật xác minh chứng chỉ trong lời gọi HTTPS", path, line,
                "Lời gọi của requests khai báo rõ verify=True.",
                "Khi dùng HTTPS, requests kiểm tra danh tính máy chủ dựa trên kho chứng chỉ tin cậy.",
                "Chỉ ghi nhận tham số của lời gọi này. Đích đến và kho chứng chỉ thực tế phụ thuộc môi trường.",
            )
    if name in _SUBPROCESS:
        shell = keywords.get("shell")
        command = call.args[0] if call.args else keywords.get("args")
        constant_command = isinstance(command, ast.Constant) or (
            isinstance(command, (ast.List, ast.Tuple))
            and all(isinstance(part, ast.Constant) for part in command.elts)
        )
        if isinstance(shell, ast.Constant) and shell.value is True and command is not None and not constant_command:
            return Finding(
                "SRC-03", "review", "medium", "Lệnh shell lấy từ biểu thức động", path, line,
                "Lời gọi subprocess bật shell=True và truyền lệnh qua một biểu thức.",
                "Dữ liệu bên ngoài có thể làm thay đổi lệnh mà tiến trình ứng dụng thực thi.",
                "Mức phơi nhiễm phụ thuộc nguồn giá trị của lệnh, bên kiểm soát chúng và cách xử lý trước lời gọi.",
            )
    if name in {"pickle.load", "pickle.loads"}:
        return Finding(
            "SRC-04", "review", "medium", "Đọc dữ liệu bằng pickle", path, line,
            "Phát hiện lời gọi giải tuần tự hóa của thư viện pickle.",
            "Nội dung được đọc có thể khiến tiến trình chạy hành vi do bên tạo dữ liệu lựa chọn.",
            "Rủi ro phụ thuộc việc bên ngoài có thể thay đổi dữ liệu trước khi ứng dụng đọc hay không.",
        )
    if name in {"hmac.compare_digest", "secrets.compare_digest"}:
        return Finding(
            "SRC-05", "strength", "info", "Dùng phép so sánh hạn chế rò rỉ qua thời gian", path, line,
            "Mã Python gọi hàm compare_digest của thư viện chuẩn.",
            "Hàm giảm thông tin lộ qua thời gian so sánh nội dung hai giá trị.",
            "Phạm vi là phép so sánh ở dòng này. Loại, độ dài dữ liệu và toàn bộ luồng xác thực chưa được đánh giá.",
        )
    if name == "html.escape":
        return Finding(
            "SRC-06", "strength", "info", "Mã hóa ký tự đặc biệt của HTML", path, line,
            "Mã Python gọi hàm html.escape của thư viện chuẩn.",
            "Ký tự đánh dấu trong chuỗi đầu vào được chuyển thành thực thể HTML.",
            "Tác dụng bảo vệ phụ thuộc việc dùng kết quả trong ngữ cảnh văn bản HTML. "
            "Quy tắc chỉ xác nhận lời gọi hàm.",
        )
    return None


def _python(path: str, content: str) -> list[Finding]:
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError) as exc:
        raise ValueError("Không phân tích được cú pháp Python.") from exc
    result = []
    pending = [(tree, {}, set())]
    while pending:
        scope, inherited, previously_overwritten = pending.pop()
        nodes = list(_scope_nodes(scope))
        imports = _import_aliases(scope, nodes, inherited)
        ignored_results = {id(node.value) for node in nodes if isinstance(node, ast.Expr)}
        overwritten = previously_overwritten | {
            _qualified_name(node, imports) for node in nodes
            if isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del))
        }
        for node in nodes:
            if isinstance(node, _SCOPES):
                outer = inherited if isinstance(scope, ast.ClassDef) else imports
                pending.append((node, outer, overwritten))
            elif isinstance(node, ast.Call):
                target = _qualified_name(node.func, imports)
                if target in overwritten:
                    continue
                if id(node) in ignored_results and target in {
                    "html.escape", "hmac.compare_digest", "secrets.compare_digest"
                }:
                    continue
                finding = _python_call(path, node, target)
                if finding:
                    result.append(finding)
    return sorted(result, key=lambda item: item.line or 0)


_PLAIN_URL = re.compile(r"^(?:git\+)?http://", re.IGNORECASE)
_PIP_URL = re.compile(
    r"^(?:"
    r"--(?:index-url|extra-index-url|find-links|editable|requirement|constraint)(?:\s+|=)"
    r"|-[iferc]\s*"
    r"|[a-z0-9][a-z0-9._-]*(?:\s*\[[a-z0-9_.,\s-]+\])?\s*@\s*"
    r")?(?:(?:git|hg|bzr|svn)\+)?http://",
    re.IGNORECASE,
)


def _cleartext(path: str, line: int | None, evidence: str) -> Finding:
    return Finding(
        "DEP-01", "weakness", "medium", "Nguồn phụ thuộc dùng HTTP không mã hóa", path, line,
        evidence, "Nội dung tải về có thể bị đọc hoặc thay đổi trên đường truyền.",
        "Việc thay đổi nội dung ảnh hưởng đến bản dựng khi trình cài đặt dùng nguồn này "
        "và không phát hiện hoặc chặn nội dung thay thế.",
    )


def _requirements(path: str, content: str) -> list[Finding]:
    findings = []
    for line, text in enumerate(content.splitlines(), 1):
        entry = re.split(r"(?:^|\s)#", text, maxsplit=1)[0].strip()
        if _PIP_URL.match(entry):
            findings.append(_cleartext(path, line, "Một mục phụ thuộc hoặc tùy chọn nguồn tải có URL dùng HTTP."))
        elif re.match(r"^--trusted-host(?:\s+|=)\S+", entry):
            findings.append(Finding(
                "DEP-02", "review", "medium", "pip được cấu hình tin cậy một máy chủ", path, line,
                "Tệp phụ thuộc chứa tùy chọn --trusted-host.",
                "pip có thể chấp nhận nguồn tải qua HTTP hoặc kết nối không có chứng chỉ hợp lệ.",
                "Phụ thuộc vào máy chủ mà pip thực sự truy cập và cách xác minh gói trong quy trình cài đặt.",
            ))
    return findings


def _has_sha_integrity(value: object) -> bool:
    if not isinstance(value, str):
        return False
    sizes = {"sha256": 32, "sha384": 48, "sha512": 64}
    for token in value.split():
        algorithm, _, encoded = token.partition("-")
        if algorithm in sizes and len(encoded) <= 88:
            try:
                decoded = base64.b64decode(encoded, validate=True)
            except (ValueError, binascii.Error):
                continue
            if len(decoded) == sizes[algorithm]:
                return True
    return False


def _npm(path: str, content: str, kind: str) -> list[Finding]:
    manifest = read_json(content)
    if not isinstance(manifest, dict):
        raise ValueError("Cấu trúc gốc của tệp phụ thuộc phải là một đối tượng JSON.")
    if kind == "package.json":
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            deps = manifest.get(section, {})
            if not isinstance(deps, dict) or not all(isinstance(value, str) for value in deps.values()):
                raise ValueError("Một nhóm phụ thuộc npm có cấu trúc không hợp lệ.")
            if any(_PLAIN_URL.match(value) for value in deps.values()):
                return [_cleartext(path, None, "Một nhóm phụ thuộc npm trỏ trực tiếp đến URL dùng HTTP.")]
        return []

    packages = manifest.get("packages")
    version = manifest.get("lockfileVersion")
    if type(version) is not int or version not in (2, 3) or not isinstance(packages, dict):
        raise ValueError("Chỉ hỗ trợ lockfile npm định dạng v2 hoặc v3 có bảng packages.")
    plain_count = secure_count = digest_count = 0
    for location, item in packages.items():
        if not isinstance(item, dict):
            raise ValueError("Một mục packages của lockfile npm có cấu trúc không hợp lệ.")
        if "link" in item and type(item["link"]) is not bool:
            raise ValueError("Thuộc tính link của mục npm phải là giá trị logic.")
        if not location or item.get("link") is True:
            continue
        resolved = item.get("resolved")
        if not isinstance(resolved, str):
            continue
        if _PLAIN_URL.match(resolved):
            plain_count += 1
        elif resolved.lower().startswith("https://"):
            secure_count += 1
            if _has_sha_integrity(item.get("integrity")):
                digest_count += 1
    findings = []
    if plain_count:
        findings.append(_cleartext(path, None, f"{plain_count} mục của lockfile có địa chỉ tải dùng HTTP."))
    if secure_count and secure_count == digest_count:
        findings.append(Finding(
            "DEP-03", "strength", "info", "Các mục tải qua HTTPS trong lockfile có mã toàn vẹn", path, None,
            f"Cả {secure_count} mục có resolved dùng HTTPS đều có integrity dạng SHA-256, SHA-384 hoặc SHA-512.",
            "Trình cài đặt có dữ liệu để đối chiếu nội dung tải về với bản ghi trong lockfile.",
            "Chỉ kiểm tra định dạng mã toàn vẹn của nhóm mục trên. Hiệu lực phụ thuộc lockfile tin cậy và cách cài đặt.",
        ))
    return findings


def analyze_source(path: str, content: str) -> list[Finding]:
    kind = _kind(path)
    if kind == "python":
        return _python(path, content)
    if kind == "requirements":
        return _requirements(path, content)
    if kind in {"package.json", "package-lock.json"}:
        return _npm(path, content, kind)
    return []

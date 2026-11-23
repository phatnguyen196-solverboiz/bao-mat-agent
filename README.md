# Bảo Mật Agent

Bốn agent cùng đọc bằng chứng bảo mật của một website hoặc ứng dụng. Báo cáo tiếng Việt trả lời ba câu hỏi. Ứng dụng đang bảo vệ điều gì? Điểm yếu nằm ở đâu? Trong điều kiện nào điểm yếu đó có thể gây ảnh hưởng?

## Giao việc cho các agent trong Codex

Mở **thư mục repo này** làm dự án trong Codex. Đặt bản sao mã nguồn hoặc cấu hình vào `evidence/app/` và header đã lưu vào `evidence/headers.txt`. Cũng có thể chỉ định đường dẫn khác. Gửi yêu cầu sau trong chat của dự án.

> Dùng bốn agent web_source, web_deployment, web_http và web_access theo AGENTS.md để đánh giá evidence/app và evidence/headers.txt. Tổng hợp điểm yếu, điểm mạnh và các mục cần xác minh. Với từng mục, ghi bằng chứng, tác động và điều kiện để tác động xảy ra.

| Agent | Câu hỏi phụ trách |
|---|---|
| `web_source` | Dữ liệu từ đâu đi tới thao tác nhạy cảm? Lời gọi nào đã có biện pháp bảo vệ? |
| `web_deployment` | Tiến trình khởi động với quyền nào? Cấu hình trong ảnh và manifest có thống nhất không? |
| `web_http` | Trình duyệt nhận chính sách nào trên từng phản hồi? Cookie nào có cờ bảo vệ? |
| `web_access` | Ai có thể đọc hoặc sửa đối tượng nào? Đường dẫn xử lý có thực thi hợp đồng API không? |

Agent điều phối đối chiếu bằng chứng giữa các vai trò. Ví dụ, một API có thể khai báo yêu cầu đăng nhập nhưng mã nguồn mới cho biết truy vấn có ràng buộc người dùng với bản ghi. Mỗi hồ sơ là một tệp TOML trong `.codex/agents/`. Môi trường Codex phụ trách việc gọi mô hình. [Quy trình điều phối](AGENTS.md) · [Tài liệu subagent của Codex](https://learn.chatgpt.com/docs/agent-configuration/subagents)

## Chạy CLI ngay

Cần Python 3.10 trở lên. Từ thư mục chứa `audit.py`, chạy bộ ví dụ bằng lệnh sau. CLI dùng thư viện chuẩn, chạy bốn bộ quy tắc song song tại máy và xuất Markdown mặc định. Không cần API key.

```console
python audit.py scan examples/app --headers examples/headers.txt
```

| Bằng chứng đang có | Lệnh |
|---|---|
| Một thư mục mã nguồn và cấu hình | `python audit.py scan evidence/app` |
| Chỉ một phản hồi của web | `python audit.py scan --headers evidence/headers.txt` |
| Hai phản hồi ở hai trạng thái khác nhau | `python audit.py scan --headers login.txt --headers account.txt` |
| Một phiên duyệt web đã xuất từ trình duyệt | `python audit.py scan --har examples/navigation.har` |
| Mã ứng dụng cùng bản ghi trình duyệt | `python audit.py scan examples/app --har examples/navigation.har` |
| Một tệp đặc tả API | `python audit.py scan evidence/openapi.json` |
| Kết quả JSON lưu vào tệp mới | `python audit.py scan examples/app --headers examples/headers.txt --format json --output ket-qua.json` |

Để cài CLI vào môi trường Python, có thể dùng `python -m pip install -e .` rồi chạy `bao-mat scan …` hoặc `python -m baomat_agent scan …`. Cài gói cần setuptools 64 trở lên làm công cụ dựng. Cách chạy bằng `audit.py` dùng ngay từ bản giải nén.

### Khi chỉ có quyền xem web

Trong Chrome DevTools, mở **Network**, thực hiện luồng sử dụng cần đánh giá rồi chọn **Export HAR (sanitized)**. Lưu tệp tại máy và truyền đường dẫn qua `--har`. Mỗi phản hồi được giữ riêng. Báo cáo ghi số mục đã xử lý, số mục bỏ qua và lý do. Bản xuất đã lọc có thể thiếu `Set-Cookie`, nên việc thiếu header này chưa cho biết website có sử dụng cookie hay không. [Hướng dẫn xuất HAR của Chrome](https://developer.chrome.com/docs/devtools/network/reference/#save-as-har)

Chỉ các thuộc tính cần để đánh giá chính sách phản hồi được chuyển cho bộ quy tắc. Báo cáo giữ tên tệp bạn cung cấp và tham chiếu như `har/01/navigation.har#entry-2`. Trường `evidence_pointer` có thể là `/log/entries/1/response/headers/1`, tức header thứ hai của phản hồi thứ hai trong HAR gốc. Khi xét một header vắng mặt, con trỏ dẫn đến toàn bộ danh sách header của phản hồi đó. URL, nội dung yêu cầu/phản hồi và giá trị cookie không xuất hiện trong phát hiện. [Tệp HAR mẫu](examples/navigation.har) · [Báo cáo từ tệp HAR mẫu](examples/bao-cao-har.md)

Trong Developer Tools của trình duyệt, mở **Network**, chọn phản hồi muốn đánh giá rồi sao chép phần **Response Headers** vào tệp UTF-8. Mỗi dòng có dạng `Tên-Header: giá trị`. Dòng trạng thái HTTP ở đầu là tùy chọn. Dùng một tệp cho mỗi phản hồi, giữ mỗi `Set-Cookie` trên dòng riêng và giữ nguyên các cờ. Thay giá trị cookie hoặc token bằng `REDACTED` trước khi giao tệp cho agent. Dùng tên tệp để phân biệt trang đăng nhập, trang tài khoản và phản hồi API. [Xem bản chụp mẫu](examples/headers.txt)

## CLI nhận biết những gì?

| Hiện vật | Điều được kiểm tra |
|---|---|
| Python | Cây cú pháp của các lời gọi được nhận diện, gồm xác minh chứng chỉ trong `requests`, shell với lệnh động, đọc pickle, so sánh digest và mã hóa văn bản HTML. |
| `requirements.txt`, `requirements-*.txt`, `package.json`, `package-lock.json` v2/v3 | Giao thức tải gói, tùy chọn tin cậy máy chủ của pip và mã toàn vẹn của các mục tải qua HTTPS trong lockfile npm. |
| Dockerfile | Lệnh `USER` của stage cuối, trường hợp kế thừa danh tính từ ảnh nền hoặc cần phân giải thêm. |
| Kubernetes JSON | Đặc quyền và cấu hình hệ thống tệp gốc của container trong Pod, Deployment, StatefulSet, DaemonSet và Job thuộc các phiên bản API được hỗ trợ. |
| Header phản hồi và HAR | HSTS, một số chỉ thị CSP cho tài liệu HTML, `nosniff`, cờ `Secure`/`HttpOnly` trên từng cookie và điều kiện trình duyệt cho phép đọc phản hồi qua CORS. |
| OpenAPI 3.0/3.1 JSON | Yêu cầu xác thực ở gốc hoặc ghi đè theo thao tác, phương án cho phép ẩn danh và tham chiếu chưa thể giải nghĩa. [Quy tắc security của OpenAPI](https://spec.openapis.org/oas/v3.1.1.html#security-requirement-object) |

Với JavaScript/TypeScript, Java, PHP, YAML và các công nghệ khác, agent có thể đọc mã theo hướng dẫn trong hồ sơ tương ứng. Phạm vi của CLI hẹp hơn phần đọc mã theo ngữ cảnh. Logic nghiệp vụ, quyền theo từng đối tượng, cấu hình thật tại cổng xác thực và tình trạng bản vá của thư viện cần bằng chứng riêng. Một bản chụp chỉ đại diện cho phản hồi đã lưu.

Trong HAR mẫu, một phản hồi API khai báo cả `Access-Control-Allow-Origin: *` và `Access-Control-Allow-Credentials: true`. Trình duyệt từ chối cho mã ở origin khác đọc phản hồi này khi chế độ credentials là `include`. Ở chế độ khác, dấu sao có thể phù hợp với một tài nguyên công khai. Vì thế báo cáo ghi nhận điều kiện chia sẻ và mục cần xác minh. Với HSTS, dữ liệu HAR còn giúp phân biệt phản hồi qua HTTP hoặc tới địa chỉ IP với phản hồi HTTPS tới một tên miền. [Tiêu chuẩn Fetch](https://fetch.spec.whatwg.org/#cors-protocol-and-credentials) · [RFC 6797, mục 8.1](https://www.rfc-editor.org/rfc/rfc6797#section-8.1)

## So sánh hai lần đánh giá

Tạo báo cáo JSON ở mỗi lần đánh giá. Ví dụ sau giả sử đã lưu hai bản sao ứng dụng vào `lan-1/app` và `lan-2/app`. Dùng tên, vị trí tương đối của các tệp và thứ tự truyền bản chụp nhất quán giữa hai lần.

```console
python audit.py scan lan-1/app --format json --output truoc.json
python audit.py scan lan-2/app --format json --output sau.json
python audit.py compare truoc.json sau.json
```

Lệnh `compare` cũng nhận `--format json` và `--output`. Nó đối chiếu các phát hiện, tệp đã xử lý, lỗi đọc, phiên bản bộ quy tắc và phần đã bỏ qua. Di chuyển số dòng của cùng bằng chứng vẫn có thể cho cùng kết quả. Khi lần sau thiếu cả tệp nguồn, mục cũ chuyển sang nhóm **thiếu đầu vào để đối chiếu**. Số thứ tự entry trong hai HAR độc lập có thể trỏ tới hai tài nguyên khác nhau, vì vậy chỉ dùng kết quả so sánh đó để đối chiếu những gì từng bản ghi đã quan sát.

## Đọc kết quả

**Điểm yếu** ghi nhận một cấu hình hoặc hành vi cụ thể cùng điều kiện để nó tạo rủi ro. **Điểm mạnh** ghi nhận biện pháp bảo vệ trong phạm vi có bằng chứng. **Cần xác minh** dành cho trường hợp còn thiếu dữ kiện như nguồn dữ liệu đầu vào hoặc quyền thực tế ở máy chủ. Mức ảnh hưởng và khả năng xác nhận là hai thông tin riêng.

Trong bộ mẫu, Dockerfile chọn UID 0 ở stage cuối. Kết quả được xếp vào điểm yếu với giả định hệ thống chạy ảnh Linux và giữ thiết lập người dùng của ảnh. Đặc tả OpenAPI khai báo xác thực cho thao tác đọc ghi chú. Đây là điểm mạnh của **đặc tả**. Trạng thái thực thi ở cổng xác thực vẫn cần đối chiếu. [Báo cáo CLI từ bộ mẫu](examples/bao-cao-mau.md)

JSON dùng `schema_version: 1`. Mỗi phần tử trong `findings` có `agent`, `rule_id`, `status`, `severity`, `title`, `path`, `line`, `evidence`, `impact` và `conditions`. Trường `line` có thể là `null`, khi đó bằng chứng có thể chỉ tới khóa JSON, mục trong `paths` hoặc header vắng mặt. `summary` đếm các phát hiện theo loại. `coverage` liệt kê tệp từng bộ đọc đã xử lý và các lỗi. Tên dạng `headers/02/account.txt` ghi thứ tự bản chụp riêng biệt đã truyền. `skipped`, `entry_limit_reached` và `limitations` cho biết phần còn nằm ngoài kết quả.

CLI đọc UTF-8. Lệnh `scan` đọc tối đa 2 MiB mỗi tệp thông thường, 16 MiB mỗi tệp HAR và 32 MiB tổng cộng. Mỗi lượt quét giới hạn 2.000 tệp đầu vào, 2.000 phản hồi HTTP và 25.000 mục được liệt kê. Bộ đọc HAR 1.2 xét 256 entry đầu tiên của mỗi tệp, tối đa 256 header mỗi entry. Entry lỗi, phản hồi 304 phụ thuộc cache và các mục vượt giới hạn có số đếm riêng. Lệnh `compare` nhận báo cáo JSON schema 1, tối đa 32 MiB mỗi bản, kể cả báo cáo từ phiên bản 1.0.

Quá giới hạn, lỗi mã nguồn, loại tệp chưa hỗ trợ, thư mục phụ thuộc/bản dựng và liên kết được ghi nhận trong phạm vi. Tệp `--headers` sai định dạng hoặc `--har` sai cấu trúc gốc sẽ dừng lệnh trước khi ghi kết quả. Mã thoát `0` nghĩa là đã tạo kết quả, `2` là lỗi tham số, đầu vào bắt buộc hoặc đầu ra. `--output` ghi tệp mới trong thư mục đã tồn tại.

## Chạy kiểm thử

Từ thư mục gốc của repo trong PowerShell.

```powershell
$env:PYTHONPATH = "src"
python -m unittest discover -s tests -v
```

Trên macOS và Linux, chạy `PYTHONPATH=src python -m unittest discover -s tests -v`.

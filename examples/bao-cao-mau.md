# Báo cáo bảo mật web

**Phạm vi** · app

| Điểm yếu | Điểm mạnh | Cần xác minh |
|---:|---:|---:|
| 1 | 3 | 2 |

## Phạm vi đã đọc

| Nhóm kiểm tra | Đầu vào đã xử lý | Lỗi đọc nội dung |
|---|---:|---:|
| Mã nguồn và phụ thuộc | 1 | 0 |
| Cấu hình triển khai | 1 | 0 |
| Phản hồi HTTP và trình duyệt | 1 | 0 |
| Xác thực và phân quyền | 1 | 0 |

## Điểm yếu

### CFG-001 · Stage cuối chọn tài khoản root

Trung bình · Cấu hình triển khai · Dockerfile · dòng 4

- **Bằng chứng** — USER cuối cùng trong stage chọn root hoặc UID 0.
- **Tác động** — Tiến trình có thể truy cập tài nguyên trong container bằng quyền root.
- **Điều kiện và phạm vi** — Áp dụng với ảnh Linux dùng stage cuối và giữ cấu hình người dùng khi chạy.


## Điểm mạnh

### HTTP-013 · Phản hồi khai báo nosniff

Thông tin · Phản hồi HTTP và trình duyệt · headers/01/headers.txt · dòng 3

- **Bằng chứng** — X-Content-Type-Options có giá trị nosniff.
- **Tác động** — Trình duyệt kiểm tra kiểu MIME khi tải script và stylesheet.
- **Điều kiện và phạm vi** — Áp dụng cho tài nguyên trong phản hồi và trình duyệt hỗ trợ header này.

### SRC-06 · Mã hóa ký tự đặc biệt của HTML

Thông tin · Mã nguồn và phụ thuộc · notes.py · dòng 35

- **Bằng chứng** — Mã Python gọi hàm html.escape của thư viện chuẩn.
- **Tác động** — Ký tự đánh dấu trong chuỗi đầu vào được chuyển thành thực thể HTML.
- **Điều kiện và phạm vi** — Tác dụng bảo vệ phụ thuộc việc dùng kết quả trong ngữ cảnh văn bản HTML. Quy tắc chỉ xác nhận lời gọi hàm.

### API-01 · Đặc tả yêu cầu xác thực

Thông tin · Xác thực và phân quyền · openapi.json

- **Bằng chứng** — Mục thứ 1 trong paths, GET. Kế thừa cấp tài liệu. Mọi phương án trong security đều nêu cơ chế xác thực có khai báo tại chỗ.
- **Tác động** — Nhóm phát triển có thể đối chiếu yêu cầu xác thực của thao tác với middleware.
- **Điều kiện và phạm vi** — Bằng chứng thuộc hợp đồng API. Việc thực thi và quyền đối với từng bản ghi còn phụ thuộc ứng dụng.


## Cần xác minh

### HTTP-011 · Phản hồi HTML thiếu header CSP thực thi

Thấp · Phản hồi HTTP và trình duyệt · headers/01/headers.txt

- **Bằng chứng** — Không thấy header Content-Security-Policy.
- **Tác động** — Chưa thấy lớp giới hạn nội dung qua header CSP trên tài liệu này.
- **Điều kiện và phạm vi** — Mức ảnh hưởng phụ thuộc nội dung trang, chính sách meta và cách ứng dụng xử lý dữ liệu.

### HTTP-001 · Bản chụp thiếu header HSTS

Thông tin · Phản hồi HTTP và trình duyệt · headers/01/headers.txt

- **Bằng chứng** — Không thấy Strict-Transport-Security trong phản hồi.
- **Tác động** — Từ phản hồi này chưa thể xác định thời hạn trình duyệt ghi nhớ HTTPS.
- **Điều kiện và phạm vi** — HSTS áp dụng cho tên miền qua HTTPS. Host có thể đã có chính sách được lưu hoặc nạp trước.


## Giới hạn của kết quả

- Kết quả mô tả các tệp và phản hồi được cung cấp. Cấu hình đang chạy có thể khác.
- Bộ quy tắc chưa xác minh quyền theo từng bản ghi, luồng nghiệp vụ, tình trạng bản vá hay sự cố xâm nhập.
- Số phát hiện bằng 0 chỉ cho biết các quy tắc đã chạy không tạo ra phát hiện.

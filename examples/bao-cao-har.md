# Báo cáo bảo mật web

**Phạm vi** · Chỉ các bản chụp HTTP

| Điểm yếu | Điểm mạnh | Cần xác minh |
|---:|---:|---:|
| 0 | 3 | 2 |

## Phạm vi đã đọc

| Nhóm kiểm tra | Đầu vào đã xử lý | Lỗi đọc nội dung |
|---|---:|---:|
| Mã nguồn và phụ thuộc | 0 | 0 |
| Cấu hình triển khai | 0 | 0 |
| Phản hồi HTTP và trình duyệt | 2 | 0 |
| Xác thực và phân quyền | 0 | 0 |

**har/01/navigation.har** · 2 phản hồi đã phân tích.

## Điểm yếu

Chưa ghi nhận mục nào từ bằng chứng đã xử lý.

## Điểm mạnh

### HTTP-004 · Phản hồi khai báo thời hạn HSTS dương

Thông tin · Phản hồi HTTP và trình duyệt · har/01/navigation.har\#entry-1 · /log/entries/0/response/headers/2

- **Bằng chứng** — Strict-Transport-Security có một chỉ thị max-age lớn hơn 0.
- **Tác động** — Trình duyệt có thể ghi nhớ yêu cầu dùng HTTPS trong thời gian được khai báo.
- **Điều kiện và phạm vi** — Cần phản hồi qua HTTPS hợp lệ cho tên miền. Bản chụp không chứa thông tin xác minh đường truyền.

### HTTP-012 · CSP giới hạn trang có thể nhúng tài liệu

Thông tin · Phản hồi HTTP và trình duyệt · har/01/navigation.har\#entry-1 · /log/entries/0/response/headers/1

- **Bằng chứng** — Chính sách thực thi có frame-ancestors chỉ cho cùng nguồn hoặc chặn mọi nguồn.
- **Tác động** — Giới hạn khả năng hiển thị tài liệu trong khung của nguồn khác.
- **Điều kiện và phạm vi** — Áp dụng cho tài liệu HTML trong bản chụp và trình duyệt thực thi CSP.

### HTTP-013 · Phản hồi khai báo nosniff

Thông tin · Phản hồi HTTP và trình duyệt · har/01/navigation.har\#entry-1 · /log/entries/0/response/headers/3

- **Bằng chứng** — X-Content-Type-Options có giá trị nosniff.
- **Tác động** — Trình duyệt kiểm tra kiểu MIME khi tải script và stylesheet.
- **Điều kiện và phạm vi** — Áp dụng cho tài nguyên trong phản hồi và trình duyệt hỗ trợ header này.


## Cần xác minh

### HTTP-001 · Bản chụp thiếu header HSTS

Thông tin · Phản hồi HTTP và trình duyệt · har/01/navigation.har\#entry-2 · /log/entries/1/response/headers

- **Bằng chứng** — Không thấy Strict-Transport-Security trong phản hồi.
- **Tác động** — Từ phản hồi này chưa thể xác định thời hạn trình duyệt ghi nhớ HTTPS.
- **Điều kiện và phạm vi** — HSTS áp dụng cho tên miền qua HTTPS. Host có thể đã có chính sách được lưu hoặc nạp trước.

### HTTP-034 · CORS khai báo chia sẻ cho mọi origin

Thông tin · Phản hồi HTTP và trình duyệt · har/01/navigation.har\#entry-2 · /log/entries/1/response/headers/1

- **Bằng chứng** — Access-Control-Allow-Origin là dấu sao. Access-Control-Allow-Credentials khai báo true.
- **Tác động** — Origin bất kỳ có thể đọc qua CORS khi chế độ credentials khác include. Ở chế độ include, trình duyệt từ chối dấu sao.
- **Điều kiện và phạm vi** — Việc đọc dữ liệu còn phụ thuộc yêu cầu thực tế, bước preflight nếu có và nội dung phản hồi. Tài nguyên có thể được chủ đích công khai.


## Giới hạn của kết quả

- Kết quả mô tả các tệp và phản hồi được cung cấp. Cấu hình đang chạy có thể khác.
- Bộ quy tắc chưa xác minh quyền theo từng bản ghi, luồng nghiệp vụ, tình trạng bản vá hay sự cố xâm nhập.
- Số phát hiện bằng 0 chỉ cho biết các quy tắc đã chạy không tạo ra phát hiện.
- Bản xuất HAR có thể lược bỏ header và cookie. Số thứ tự entry chỉ định vị phản hồi trong lần ghi đó.

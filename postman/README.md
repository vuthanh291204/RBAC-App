# Chạy bộ kiểm thử RBAC

Import `RBAC_APP.postman_collection.json` theo định dạng Postman Collection v2.1. Chọn Run collection, giữ nguyên thứ tự thư mục 00–05 và chạy một lượt. Kết quả của mỗi bước chuẩn bị cũng có một assertion riêng, vì vậy số assertion lớn hơn 24.

## Cấu hình

- `baseUrl` mặc định là `http://localhost:3001/api/v1`. Để đo trên bản triển khai, đặt biến môi trường Postman này thành `https://rbac-app-backend-6nxh.onrender.com/api/v1`, bỏ dấu gạch chéo cuối.
- Bốn tiền tố tài khoản là `super_admin`, `user_manager`, `auditor` và `member`. Với mỗi tiền tố, đặt biến `<tiền_tố>_password` trong môi trường riêng. Thay `<tiền_tố>_email` nếu dùng các tài khoản kiểm thử khác địa chỉ mẫu.
- Dùng bốn tài khoản đang hoạt động với đúng vai trò. T04 cần có ít nhất một tài khoản active chứa “nguyen” trong email hoặc họ tên. Bộ dữ liệu seed của dự án có địa chỉ phù hợp. Chỉ dùng seed trên cơ sở dữ liệu thử mới vì script xóa dữ liệu trước khi tạo mẫu.
- Các ID và token được giữ bằng `pm.variables` trong một lượt chạy. Vì vậy hãy chạy cả collection, kể cả bước chuẩn bị. Xuất bảng tổng kết hoặc chụp màn hình Runner để lập báo cáo, che token và mật khẩu.

## Đọc kết quả

T06 tạo người dùng cho T07–T14 và T16–T17. T13 phải có hai lần gán cùng trả 204 rồi đếm đúng một vai trò auditor. T15 tạo tài khoản quản lý A riêng, xác nhận A đọc được danh sách trước khi gỡ vai trò, sau đó dùng lại token vừa cấp. T17 kiểm tra thêm việc đọc và đăng nhập sau khi xóa. T21 tạo một vai trò tùy chỉnh và gán cho A trước khi yêu cầu xóa.

Mỗi lượt chạy có mã ngẫu nhiên trong email và mã vai trò. Thư mục cuối gỡ liên kết, xóa vai trò tùy chỉnh và xóa mềm A. Dịch vụ vẫn lưu bản ghi đã xóa mềm và nhật ký thao tác theo thiết kế. Nếu lượt chạy dừng giữa chừng, tra mã lượt chạy trong request để nhận diện đúng dữ liệu thử còn lại. Đọc lỗi đầu tiên theo thứ tự, đặc biệt là lỗi đăng nhập hoặc lỗi tìm vai trò, trước khi kết luận những ca phụ thuộc bị lỗi.


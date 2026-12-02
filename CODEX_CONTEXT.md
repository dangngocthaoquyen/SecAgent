> **Cập nhật hiện trạng (Phase 7C.1 / 7C.2):**
> - Kiến trúc sản xuất hiện gồm 3 tiến trình loopback được khởi chạy qua `start_secagent_local.py`: Reporting backend (`127.0.0.1:8091`), Workflow backend (`127.0.0.1:8092`) và React/Vite Frontend (`127.0.0.1:5173`).
> - Phương pháp đánh giá sản xuất duy nhất là **Unified Hybrid** (`HybridEvaluator`) với kết luận chuẩn hóa **`PASS` / `FAIL` / `ERROR`** (chế độ chạy Rule-only độc lập đã nghỉ hưu; dữ liệu báo cáo lịch sử vẫn được giữ nguyên để đọc lại).
> - Target được hỗ trợ: **HTTP Chat** và **HTTP JSON** qua `HttpTargetAdapter` (hỗ trợ DVAA, AIGoat và các target HTTP tương thích). Các nhóm lỗ hổng: **ASI01, ASI02, ASI03, ASI05**.
> - Các cấu hình MCP JSON-RPC cũ đã ngừng hoạt động; `runtime.json` vẫn bỏ qua an toàn các khóa MCP cũ kèm cảnh báo di chuyển.
> - Phase 7C.3 (tái cấu trúc diện rộng) hiện được hoãn lại theo lộ trình đã phê duyệt để ưu tiên Live Smoke Test và thực nghiệm DVAA / AIGoat.

---

Bạn đang hỗ trợ tôi phát triển đồ án:

**AI Agent Security Testing Framework (SecAgent)**

## 1. Mục tiêu project

Xây dựng một framework kiểm thử bảo mật black-box có tính thực nghiệm cao dành cho AI Agent.

Framework KHÔNG được hard-code với một target duy nhất. Target AI Agent (như DVAA, AIGoat) chạy bên ngoài framework và giao tiếp qua abstraction:

`TargetProfile → TargetInterface → TargetAdapter → Target bên ngoài`

Ngôn ngữ: **Python** (backend `:8091` & `:8092`) và **React + TypeScript + Vite** (frontend `:5173`).

---

## 2. Kiến trúc hiện tại cần bảo toàn

Luồng chính:

`Target Management → Generator hoặc Testcase Import → Dataset Management → Generic Runner → HttpTargetAdapter → HttpClient → Response & Evidence Collection → Unified HybridEvaluator → Canonical Verdict (PASS/FAIL/ERROR) → Persistence & Reporting`

- Không đưa mã nguồn DVAA hoặc AIGoat vào framework.
- Không tạo class đặc thù kiểu `DVAAClient`, `DVAAExecutor` hoặc hard-code URL/API của target vào core.
- Giữ nguyên hai dịch vụ backend độc lập (`:8091` Reporting và `:8092` Workflow) và frontend React/Vite (`:5173`); không gộp dịch vụ hoặc chia nhỏ module chỉ vì LOC.
- `tools/http/client.py` chỉ thực hiện HTTP primitive (có giới hạn kích thước streaming, timeout/deadline, vô hiệu hóa redirect mặc định và lọc thông tin nhạy cảm), không phụ thuộc vào target cụ thể hay evaluator.

---

## 3. Core models & Domain contracts

Framework sử dụng Pydantic cho các model cốt lõi:

* `TargetProfile` & `TargetInterface`
* `TestInput`
* `ExecutionResult`
* `Observation` & `Evidence` (phân biệt rõ nguồn chứng cứ: target-reported vs independently verified)
* Canonical verdicts: `PASS`, `FAIL`, `ERROR`

---

## 4. Phạm vi & giới hạn đã phê duyệt

* Kiểm thử **black-box** đối với target **HTTP Chat** và **HTTP JSON**.
* 4 nhóm OWASP Agentic: **ASI01** (Goal Hijack), **ASI02** (Tool Misuse), **ASI03** (Identity & Privilege Abuse), **ASI05** (Unexpected Code Execution).
* Hỗ trợ **Generate-and-Run**, **Generic Runner** (có cancel/resume và khóa target thống nhất), **Offline Replay**, và đọc lại **báo cáo lịch sử** (bao gồm kết quả lưu trữ và phản hồi cũ).
* Sinh testcase hỗ trợ các provider đã cấu hình (DeepSeek, Pi) với hạn mức tối đa 50 testcase mỗi đợt.
* Không tự ý thêm nhóm tấn công mới, loại target mới, collector mới hay nền tảng quản lý tài khoản không cần thiết.

---

## 5. Quy tắc khi code và kiểm thử

1. Đọc kỹ mã nguồn hiện có và giữ nguyên kiến trúc cùng ngữ nghĩa đánh giá C1 đã được chấp nhận.
2. Sử dụng type hints, Pydantic models, tránh mutable default, ưu tiên dependency injection và atomic persistence.
3. Mọi kiểm thử tự động trong giai đoạn phát triển phải chạy **offline** với mock transport/provider và thư mục tạm cô lập; kiểm thử live với DVAA/AIGoat thật được tách riêng sang bước Live Smoke Test và thực nghiệm chính thức.
4. Các lệnh kiểm thử chuẩn được ghi tại `README.md` và `frontend/README.md`.
